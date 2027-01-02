package main

import (
	"bruger/adapters"
	"bruger/app"
	"bruger/domain/valueobjects"
	"bruger/utils"
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	usage = `Usage:
  admin user show [<account ID>]            show an account; without an ID, it asks for the email address
  admin user reset-passkeys <account ID>    remove all passkeys of an account
  admin client add -name <name> -redirect-uri <URI> [-audience <API>]...
  admin client rotate-secret <client ID>    create another secret; the old ones keep working
  admin client drop-old-secrets <client ID> make every secret but the newest stop working

Apps know the account ID as "sub".
`
	timeFormat        = "2006-01-02 15:04 UTC"
	commandTimeout    = 30 * time.Second
	awsRequestTimeout = 3 * time.Second
)

var base64Url = base64.RawURLEncoding.Strict()

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	command, err := parseCommand(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n\n%s", err, usage)
		return 2
	}
	s, err := loadSettings()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error: loading settings failed:", err)
		return 2
	}
	a, err := newAdmin(s)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return 1
	}
	defer a.pool.Close()
	if err := command(a); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", describeError(err))
		return 1
	}
	return 0
}

func parseCommand(args []string) (func(a *admin) error, error) {
	if len(args) == 1 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
		return nil, flag.ErrHelp
	}
	if len(args) < 2 {
		return nil, errors.New("no command given")
	}
	// IDs can start with a hyphen, so only the command with flags may parse them
	name, args := args[0]+" "+args[1], args[2:]
	switch name {
	case "user show":
		if len(args) == 0 {
			return (*admin).showUserByEmail, nil
		}
		id, err := parseId(args)
		return func(a *admin) error { return a.showUser(valueobjects.UserId(id)) }, err
	case "user reset-passkeys":
		id, err := parseId(args)
		return func(a *admin) error { return a.resetPasskeys(valueobjects.UserId(id)) }, err
	case "client add":
		params, err := parseClient(args)
		return func(a *admin) error { return a.addClient(params) }, err
	case "client rotate-secret":
		id, err := parseId(args)
		return func(a *admin) error { return a.rotateSecret(valueobjects.ClientId(id)) }, err
	case "client drop-old-secrets":
		id, err := parseId(args)
		return func(a *admin) error { return a.dropOldSecrets(valueobjects.ClientId(id)) }, err
	default:
		return nil, errors.New("unknown command")
	}
}

func parseId(args []string) (valueobjects.RandomId, error) {
	var id valueobjects.RandomId
	if len(args) != 1 {
		return id, errors.New("expected one ID")
	}
	decoded, err := base64Url.DecodeString(args[0])
	if err != nil || len(decoded) != len(id) {
		return id, fmt.Errorf("an ID has %d characters: letters, digits, - and _", base64Url.EncodedLen(len(id)))
	}
	copy(id[:], decoded)
	return id, nil
}

func parseClient(args []string) (app.AddClientParams, error) {
	var params app.AddClientParams
	flags := flag.NewFlagSet("client add", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // the caller prints the error and the usage
	flags.StringVar(&params.Name, "name", "", "")
	flags.StringVar(&params.RedirectUri, "redirect-uri", "", "")
	flags.Func("audience", "", func(value string) error {
		if !utils.IsDisplayText(value) {
			return errors.New("must be printable text without surrounding spaces")
		}
		params.Audience = append(params.Audience, value)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return params, err
	}
	if flags.NArg() > 0 {
		return params, fmt.Errorf("unexpected %q; a name with spaces needs quotes", flags.Arg(0))
	}
	if !utils.IsDisplayText(params.Name) {
		return params, errors.New("-name must be printable text without surrounding spaces")
	}
	if err := validateRedirectUri(params.RedirectUri); err != nil {
		return params, fmt.Errorf("-redirect-uri %w", err)
	}
	return params, nil
}

func validateRedirectUri(uri string) error {
	u, err := url.Parse(uri)
	if err != nil || !utils.IsDisplayText(uri) {
		return errors.New("must be a valid URI")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	isLocal := host == "localhost" || ip != nil && ip.IsLoopback()
	if host == "" || u.Scheme != "https" && !(u.Scheme == "http" && isLocal) {
		return errors.New("must start with https:// (or http:// for localhost)")
	}
	if u.User != nil || strings.Contains(uri, "#") {
		return errors.New("must not contain a user name or a fragment")
	}
	return nil
}

func describeError(err error) string {
	switch {
	case errors.Is(err, app.ErrSupportAccountNotFound):
		return "no such account"
	case errors.Is(err, app.ErrSupportEmailChanged):
		return "the account's email has changed in the meantime, so nothing was removed; check the account with user show"
	case errors.Is(err, app.ErrClientNotFound):
		return "no such client"
	case errors.Is(err, app.ErrClientHasNoSecret):
		return "this is the client of the account page, which works without a secret"
	default:
		return err.Error()
	}
}

type admin struct {
	pool    *pgxpool.Pool
	support *app.SupportService
	clients *app.ClientService
	input   *bufio.Reader
}

func newAdmin(s settings) (*admin, error) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	awsConfig, err := config.LoadDefaultConfig(ctx, config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(awsRequestTimeout)))
	if err != nil {
		return nil, fmt.Errorf("loading the AWS configuration failed: %w", err)
	}
	timeProvider := adapters.NewSystemTimeProvider()
	kmsClient, err := adapters.NewAwsKmsClient(kms.NewFromConfig(awsConfig), s.kmsDataKeyId, s.kmsMacKeyId, timeProvider, adapters.DekCacheLimits{
		MaxAge:     5 * time.Minute,
		MaxUses:    1000,
		MaxEntries: 1000,
	})
	if err != nil {
		return nil, fmt.Errorf("initializing the KMS client failed: %w", err)
	}
	pool, err := pgxpool.New(ctx, s.databaseUrl)
	if err != nil {
		return nil, fmt.Errorf("connecting to the database failed: %w", err)
	}
	dbClient, random := adapters.NewYsqlClient(pool, kmsClient), adapters.NewCryptoRandom()
	emails := app.NewEmailComposer(s.emailFrom, s.brandName, s.origin+"/create", s.origin+"/account")
	return &admin{
		pool:    pool,
		support: app.NewSupportService(dbClient, random, timeProvider, emails),
		clients: app.NewClientService(dbClient, random, timeProvider),
		input:   bufio.NewReader(os.Stdin),
	}, nil
}

// the email isn't an argument, because those end up in the shell history
func (a *admin) showUserByEmail() error {
	email, err := a.ask("Email address: ")
	if err != nil {
		return err
	}
	if !utils.IsEmailValid(email) {
		return errors.New("this isn't an email address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	account, err := a.support.GetAccountByEmail(ctx, email)
	if err != nil {
		return err
	}
	return printAccount(account)
}

func (a *admin) showUser(id valueobjects.UserId) error {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	account, err := a.support.GetAccount(ctx, id)
	if err != nil {
		return err
	}
	return printAccount(account)
}

func printAccount(account *app.SupportAccount) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "Account ID\t%s\n", base64Url.EncodeToString(account.User.Id[:]))
	fmt.Fprintf(w, "Email\t%s\n", displayEmail(account.User.Email))
	if account.PendingChange != nil {
		fmt.Fprintf(w, "New email\t%s, not confirmed yet\n", displayEmail(account.PendingChange.NewEmail))
	}
	fmt.Fprintf(w, "Created\t%s\n", formatTime(account.User.CreatedAt))

	fmt.Fprintf(w, "\nPasskeys: %d\n", len(account.Credentials))
	for _, credential := range account.Credentials {
		fmt.Fprintf(w, "  %s\tadded %s\tlast used %s", credential.Aaguid.ProviderName(), formatTime(credential.CreatedAt), formatTime(credential.LastUsedAt))
		if credential.IsRestricted(account.LoadedAt) {
			fmt.Fprintf(w, "\tcan't remove other passkeys or change the email until %s", formatTime(*credential.RestrictedUntil))
		}
		fmt.Fprintln(w)
	}

	if account.EventsError != nil {
		fmt.Fprintf(w, "\nRecent activity can't be shown: %v\n", account.EventsError)
		return w.Flush()
	}
	fmt.Fprintln(w, "\nRecent activity, newest first")
	for _, event := range account.Events {
		fmt.Fprintf(w, "  %s\t%s", formatTime(event.CreatedAt), event.Title())
		if device := event.Device(); device != "" {
			fmt.Fprintf(w, "\t%s", device)
		}
		fmt.Fprintln(w)
	}
	return w.Flush()
}

func (a *admin) resetPasskeys(id valueobjects.UserId) error {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	account, err := a.support.GetAccount(ctx, id)
	if err != nil {
		return err
	}
	fmt.Printf("This removes all passkeys of %s (%d) and revokes all refresh tokens. Apps with their own sessions stay signed in.\n", displayEmail(account.User.Email), len(account.Credentials))
	fmt.Println("Afterwards, anyone who can read the email of this address can take over the account.")
	answer, err := a.ask("Type yes to continue: ")
	if err != nil {
		return err
	}
	if answer != "yes" {
		return errors.New("not confirmed, so nothing was changed")
	}
	ctx, cancel = context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	if err := a.support.ResetPasskeys(ctx, id, account.User.Email); err != nil {
		return err
	}
	fmt.Println("Done. The owner gets an email about it and creates a new passkey with the next sign-in.")
	return nil
}

func (a *admin) addClient(params app.AddClientParams) error {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	credentials, err := a.clients.Add(ctx, params)
	if err != nil {
		return err
	}
	fmt.Printf("Client ID:     %s\n", base64Url.EncodeToString(credentials.ClientId[:]))
	printSecret(credentials.Secret)
	return nil
}

func (a *admin) rotateSecret(id valueobjects.ClientId) error {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	secret, err := a.clients.RotateSecret(ctx, id)
	if err != nil {
		return err
	}
	printSecret(secret)
	fmt.Println("The old secrets keep working. Once the app uses the new one, run client drop-old-secrets.")
	return nil
}

func (a *admin) dropOldSecrets(id valueobjects.ClientId) error {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	if err := a.clients.DropOldSecrets(ctx, id); err != nil {
		return err
	}
	fmt.Println("Done. Only the newest secret works now.")
	return nil
}

func printSecret(secret string) {
	fmt.Printf("Client secret: %s\n\n", secret)
	fmt.Println("Copy the secret now. Only its hash is stored, so it can't be shown again.")
}

func (a *admin) ask(question string) (string, error) {
	fmt.Fprint(os.Stderr, question)
	answer, err := a.input.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(answer), nil
}

// an address can contain control characters, which the terminal would follow
func displayEmail(email string) string {
	if utils.IsDisplayText(email) {
		return email
	}
	return strconv.Quote(email)
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timeFormat)
}

type settings struct {
	origin       string
	brandName    string
	emailFrom    mail.Address
	databaseUrl  string
	kmsDataKeyId string
	kmsMacKeyId  string
}

func loadSettings() (settings, error) {
	var missing []string
	required := func(name string) string {
		value := os.Getenv(name)
		if value == "" {
			missing = append(missing, name)
		}
		return value
	}
	s := settings{
		origin:       required("ORIGIN"),
		brandName:    required("BRAND_NAME"),
		databaseUrl:  required("DATABASE_URL"),
		kmsDataKeyId: required("KMS_DATA_KEY_ID"),
		kmsMacKeyId:  required("KMS_MAC_KEY_ID"),
	}
	emailFrom := required("EMAIL_FROM")
	if len(missing) > 0 {
		return settings{}, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	from, err := mail.ParseAddress(emailFrom)
	if err != nil {
		return settings{}, fmt.Errorf("EMAIL_FROM: %w", err)
	}
	s.emailFrom = *from
	return s, nil
}
