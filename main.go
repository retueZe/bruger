//go:generate go tool templ generate
//go:generate go run build.go

package main

import (
	"bruger/adapters"
	"bruger/app"
	"bruger/controllers"
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// for each instance: 30 emails a minute are 43,200 a day, and SES allows about 50,000 by default
	emailBudgetBurst  = 300
	emailBudgetRefill = 2 * time.Second

	newPasskeyPeriod  = 72 * time.Hour
	accountUndoTtl    = 7 * 24 * time.Hour
	monitorInterval   = time.Minute
	requestTimeout    = 20 * time.Second
	awsRequestTimeout = 3 * time.Second // without it, requests wait for as long as the user does when KMS cannot be reached
)

func main() {
	utils.InitLogging()
	if len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		if err := healthcheck(); err != nil {
			fatal("health check failed", err)
		}
		return
	}

	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		fatal("loading the certificate failed", err)
	}

	s, err := loadSettings()
	if err != nil {
		fatal("loading settings failed", err)
	}
	deps, err := newDependencies(s)
	if err != nil {
		fatal("initializing dependencies failed", err)
	}
	defer deps.close()
	if err := deps.metrics.Listen(s.metricsAddr); err != nil {
		fatal("serving metrics failed", err)
	}
	ctx, stopMonitor := context.WithCancel(context.Background())
	defer stopMonitor()
	go monitor(ctx, app.NewMonitorService(deps.dbClient, deps.timeProvider, deps.metrics))

	sv := &http.Server{
		Addr:              s.listenAddr,
		Handler:           newRouter(s, deps),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelError),
	}

	errc := make(chan error, 1)
	go func() {
		errc <- sv.ListenAndServeTLS("", "")
	}()
	slog.Info("listening", "address", sv.Addr, "domains", cert.Leaf.DNSNames)

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errc:
		fatal("serving requests failed", err)
	case <-c:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := sv.Shutdown(shutdownCtx); err != nil {
		fatal("shutting down failed", err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		fatal("serving requests failed", err)
	}
}

func fatal(message string, err error) {
	slog.Error(message, "error", err)
	os.Exit(1)
}

func monitor(ctx context.Context, service *app.MonitorService) {
	ticker := time.NewTicker(monitorInterval)
	defer ticker.Stop()
	for {
		if err := service.Run(ctx); err != nil && ctx.Err() == nil {
			slog.Error("measuring the database failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func healthcheck() error {
	host, port, err := net.SplitHostPort(os.Getenv("LISTEN_ADDR"))
	if err != nil {
		return fmt.Errorf("LISTEN_ADDR: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "localhost"
	}
	certPem, err := os.ReadFile("cert.pem")
	if err != nil {
		return err
	}
	block, _ := pem.Decode(certPem)
	if block == nil {
		return errors.New("cert.pem: no PEM block")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("cert.pem: %w", err)
	}
	if len(leaf.DNSNames) == 0 {
		return errors.New("cert.pem: no DNS names")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:    roots,
			ServerName: leaf.DNSNames[0],
			MinVersion: tls.VersionTLS12,
		}},
	}
	resp, err := client.Get("https://" + net.JoinHostPort(host, port) + "/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

type settings struct {
	listenAddr            string
	metricsAddr           string
	origin                string
	rpId                  string
	brandName             string
	emailFrom             mail.Address
	databaseUrl           string
	kmsDataKeyId          string
	kmsMacKeyId           string
	tokenSigningKeys      []adapters.TokenSigningKey
	tokenActiveKeyId      string
	tokenSigningAlgorithm string
	accountClientId       valueobjects.ClientId
}

func (s settings) accountUrl() string {
	return s.origin + "/account"
}

func (s settings) accountRedirectUri() string {
	return s.accountUrl() + "/callback"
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
		listenAddr:            required("LISTEN_ADDR"),
		metricsAddr:           required("METRICS_ADDR"),
		origin:                required("ORIGIN"),
		rpId:                  required("RP_ID"),
		brandName:             required("BRAND_NAME"),
		databaseUrl:           required("DATABASE_URL"),
		kmsDataKeyId:          required("KMS_DATA_KEY_ID"),
		kmsMacKeyId:           required("KMS_MAC_KEY_ID"),
		tokenActiveKeyId:      required("TOKEN_ACTIVE_KEY_ID"),
		tokenSigningAlgorithm: optional("TOKEN_SIGNING_ALGORITHM", adapters.TokenAlgorithmEs256),
	}
	tokenSigningKeys := required("TOKEN_SIGNING_KEYS")
	emailFrom := required("EMAIL_FROM")
	accountClientId := required("ACCOUNT_CLIENT_ID")
	if len(missing) > 0 {
		return settings{}, fmt.Errorf("missing environment variables: %s", strings.Join(missing, ", "))
	}
	if _, _, err := net.SplitHostPort(s.listenAddr); err != nil {
		return settings{}, fmt.Errorf("LISTEN_ADDR: %w", err)
	}
	originHost, err := validateOrigin(s.origin)
	if err != nil {
		return settings{}, fmt.Errorf("ORIGIN: %w", err)
	}
	if !isDomainName(s.rpId) {
		return settings{}, errors.New("RP_ID: must be a lowercase domain name")
	}
	if originHost != s.rpId && !strings.HasSuffix(originHost, "."+s.rpId) {
		return settings{}, fmt.Errorf("RP_ID: %s is not %s or its subdomain", originHost, s.rpId)
	}
	if strings.Contains(s.kmsMacKeyId, "alias/") {
		return settings{}, errors.New("KMS_MAC_KEY_ID: must be a key ID or key ARN, not an alias")
	}
	if s.tokenSigningKeys, err = adapters.ParseTokenSigningKeys(tokenSigningKeys); err != nil {
		return settings{}, fmt.Errorf("TOKEN_SIGNING_KEYS: %w", err)
	}
	if !isDisplayText(s.brandName) {
		return settings{}, errors.New("BRAND_NAME: must be printable text without surrounding spaces")
	}
	from, err := mail.ParseAddress(emailFrom)
	if err != nil {
		return settings{}, fmt.Errorf("EMAIL_FROM: %w", err)
	}
	s.emailFrom = *from
	clientId, err := base64.RawURLEncoding.Strict().DecodeString(accountClientId)
	if err != nil || copy(s.accountClientId[:], clientId) != len(clientId) || len(clientId) != len(s.accountClientId) {
		return settings{}, fmt.Errorf("ACCOUNT_CLIENT_ID: must be %d bytes in base64url", len(s.accountClientId))
	}
	return s, nil
}

func optional(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func validateOrigin(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" {
		return "", errors.New("scheme must be https")
	}
	host := strings.ToLower(u.Hostname())
	if !isDomainName(host) {
		return "", errors.New("host must be a domain name")
	}
	canonical := "https://" + host
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("port is out of range")
		}
		if n != 443 {
			canonical += ":" + strconv.Itoa(n)
		}
	}
	if origin != canonical {
		return "", fmt.Errorf("must be written as %s", canonical)
	}
	return host, nil
}

func isDomainName(name string) bool {
	if len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func isDisplayText(s string) bool {
	if s == "" || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

type dependencies struct {
	dbClient     ports.DbClient
	emailBudget  *utils.TokenBucket
	random       ports.Random
	timeProvider ports.TimeProvider
	tokenSigner  ports.TokenSigner
	metrics      *adapters.PrometheusMetrics
	ping         func(ctx context.Context) error
	close        func()
}

func newDependencies(s settings) (*dependencies, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, s.databaseUrl)
	if err != nil {
		return nil, fmt.Errorf("creating database pool: %w", err)
	}
	deps, err := newDependenciesWithPool(ctx, s, pool)
	if err != nil {
		pool.Close()
		return nil, err
	}
	return deps, nil
}

func newDependenciesWithPool(ctx context.Context, s settings, pool *pgxpool.Pool) (*dependencies, error) {
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("connecting to database: %w", err)
	}

	awsConfig, err := config.LoadDefaultConfig(ctx, config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(awsRequestTimeout)))
	if err != nil {
		return nil, fmt.Errorf("loading AWS configuration: %w", err)
	}
	metrics := adapters.NewPrometheusMetrics()
	kmsApi := kms.NewFromConfig(awsConfig, metrics.InstrumentKms)
	timeProvider := adapters.NewSystemTimeProvider()

	kmsClient, err := adapters.NewAwsKmsClient(kmsApi, s.kmsDataKeyId, s.kmsMacKeyId, timeProvider, adapters.DekCacheLimits{
		MaxAge:     5 * time.Minute,
		MaxUses:    1 << 20,
		MaxEntries: 10_000,
	})
	if err != nil {
		return nil, err
	}
	if _, _, err := kmsClient.GenerateDek(ctx); err != nil {
		return nil, fmt.Errorf("generating data key with %s: %w", s.kmsDataKeyId, err)
	}
	if _, err := kmsClient.GenerateMac(ctx, []byte("startup")); err != nil {
		return nil, fmt.Errorf("generating MAC with %s: %w", s.kmsMacKeyId, err)
	}
	dbClient := adapters.NewYsqlClient(pool, kmsClient)
	if err := dbClient.CheckEmailMac(ctx); err != nil {
		return nil, fmt.Errorf("checking user email MACs with %s: %w", s.kmsMacKeyId, err)
	}

	if err := checkAccountClient(ctx, s, dbClient); err != nil {
		return nil, fmt.Errorf("checking the account page client: %w", err)
	}
	if err := app.NewPartitionService(dbClient, timeProvider).CheckCurrentMonth(ctx); err != nil {
		return nil, fmt.Errorf("checking security event partitions: %w", err)
	}

	tokenSigner, err := adapters.NewAwsKmsTokenSigner(ctx, kmsApi, s.tokenSigningKeys, s.tokenActiveKeyId, s.tokenSigningAlgorithm)
	if err != nil {
		return nil, err
	}
	signature, err := tokenSigner.Sign(ctx, []byte("startup"))
	if err != nil {
		return nil, fmt.Errorf("signing with %s: %w", s.tokenActiveKeyId, err)
	}
	if !tokenSigner.Verify(s.tokenActiveKeyId, []byte("startup"), signature) {
		return nil, fmt.Errorf("signing with %s: signature does not verify with its public key", s.tokenActiveKeyId)
	}

	emailBudget := utils.NewTokenBucket(emailBudgetBurst, emailBudgetRefill, timeProvider.Now)
	metrics.ReportEmailBudget(emailBudget.Available)

	return &dependencies{
		dbClient:     metrics.InstrumentDbClient(dbClient),
		emailBudget:  emailBudget,
		random:       adapters.NewCryptoRandom(),
		timeProvider: timeProvider,
		tokenSigner:  tokenSigner,
		metrics:      metrics,
		ping:         pool.Ping,
		close:        pool.Close,
	}, nil
}

func checkAccountClient(ctx context.Context, s settings, dbClient ports.DbClient) error {
	var client *entities.Client
	err := dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		var err error
		client, err = conn.Client().Get(ctx, s.accountClientId)
		return err
	})
	switch {
	case err != nil:
		return err
	case client == nil:
		return errors.New("no client has the ID in ACCOUNT_CLIENT_ID")
	case client.RedirectUri != s.accountRedirectUri():
		return fmt.Errorf("its redirect URI is %s, want %s", client.RedirectUri, s.accountRedirectUri())
	case len(client.HashedSecrets) > 0:
		return errors.New("it must not have a secret")
	default:
		return nil
	}
}

func newRouter(s settings, deps *dependencies) http.Handler {
	authorizeService := app.NewAuthorizeService(deps.dbClient, deps.random, deps.timeProvider, 15*time.Minute)
	createService := app.NewCreateService(deps.dbClient, deps.random, deps.timeProvider, 5)
	passkeyVerifier := app.NewPasskeyVerifier(s.rpId, s.origin)
	emailComposer := app.NewEmailComposer(s.emailFrom, s.brandName, s.origin+"/create", s.accountUrl())
	verificationLimiter := app.NewVerificationLimiter(deps.emailBudget, deps.timeProvider, deps.metrics, []app.EmailVerificationLimit{
		{Window: time.Hour, MaxCount: 3},
		{Window: 24 * time.Hour, MaxCount: 10},
	})
	loginService := app.NewLoginService(deps.dbClient, deps.random, deps.timeProvider, passkeyVerifier, emailComposer, 5*time.Minute, newPasskeyPeriod)
	emailService := app.NewEmailService(deps.dbClient, deps.random, deps.timeProvider, verificationLimiter, emailComposer)
	tokenService := app.NewTokenService(deps.dbClient, deps.random, deps.timeProvider, deps.tokenSigner, deps.metrics, s.origin, app.TokenLifetimes{
		AccessToken:      10 * time.Minute,
		IdToken:          10 * time.Minute,
		RefreshTokenIdle: 30 * 24 * time.Hour,
		SessionMax:       90 * 24 * time.Hour,
	})
	revokeService := app.NewRevokeService(deps.dbClient, deps.random, deps.timeProvider)
	userinfoService := app.NewUserinfoService(deps.dbClient, deps.timeProvider, deps.tokenSigner, s.origin)
	accountService := app.NewAccountService(deps.dbClient, deps.random, deps.timeProvider, passkeyVerifier, emailComposer, s.accountClientId, time.Hour, accountUndoTtl)
	emailChangeService := app.NewEmailChangeService(deps.dbClient, deps.random, deps.timeProvider, passkeyVerifier, verificationLimiter, emailComposer, time.Hour, accountUndoTtl)
	undoService := app.NewUndoService(deps.dbClient, deps.random, deps.timeProvider, emailComposer)

	authorizeController := controllers.NewAuthorizeController(authorizeService, deps.metrics, s.origin, s.rpId, s.brandName)
	createController := controllers.NewCreateController(createService, s.rpId, s.brandName)
	passkeyController := controllers.NewPasskeyController(loginService, deps.metrics, s.origin, s.rpId)
	emailController := controllers.NewEmailController(emailService)
	tokenController := controllers.NewTokenController(tokenService, deps.metrics, s.brandName)
	revokeController := controllers.NewRevokeController(revokeService, s.brandName)
	userinfoController := controllers.NewUserinfoController(userinfoService, s.brandName)
	accountController := controllers.NewAccountController(accountService, s.accountClientId, s.accountRedirectUri(), s.rpId, s.brandName)
	emailChangeController := controllers.NewEmailChangeController(emailChangeService, s.brandName)
	undoController := controllers.NewUndoController(undoService, s.brandName)
	healthController := controllers.NewHealthController(deps.ping)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /authorize", authorizeController.Get)
	mux.HandleFunc("POST /authorize", authorizeController.Get)
	mux.HandleFunc("POST /email", emailController.Post)
	mux.HandleFunc("GET /create", createController.Get)
	mux.HandleFunc("POST /login", passkeyController.Post)
	mux.HandleFunc("POST /token", tokenController.Post)
	mux.HandleFunc("POST /revoke", revokeController.Post)
	mux.HandleFunc("GET /userinfo", userinfoController.Post)
	mux.HandleFunc("POST /userinfo", userinfoController.Post)
	mux.HandleFunc("GET /account", accountController.Get)
	mux.HandleFunc("GET /account/callback", accountController.Callback)
	mux.HandleFunc("GET /account/email/confirm", emailChangeController.Confirm)
	mux.HandleFunc("GET /account/undo", undoController.Get)
	mux.HandleFunc("GET /health", healthController.Get)

	sameOrigin := http.NewCrossOriginProtection()
	handleSameOrigin := func(pattern string, handler http.HandlerFunc) {
		mux.Handle(pattern, sameOrigin.Handler(handler))
	}
	handleSameOrigin("POST /account/sign-out", accountController.SignOut)
	handleSameOrigin("POST /account/passkeys", accountController.AddPasskey)
	handleSameOrigin("POST /account/passkeys/remove", accountController.RemovePasskey)
	handleSameOrigin("POST /account/email", emailChangeController.Request)
	handleSameOrigin("POST /account/undo", undoController.Post)
	handler := controllers.WithTimeout(controllers.WithAccessLog(mux, deps.metrics.HttpRequestFinished), requestTimeout)
	return controllers.WithRequestInfo(handler)
}
