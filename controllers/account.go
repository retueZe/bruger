package controllers

import (
	"bruger/app"
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/pages"
	"bruger/utils"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	accountDateFormat = "2 Jan 2006"
	accountTimeFormat = "2 Jan 2006 at 15:04 UTC"
	eventTimeFormat   = "2 Jan, 15:04"

	signInAgainLabel              = "Sign in"
	signInFailedMessage           = "This sign-in has expired or was already used."
	signedOutMessage              = "You're signed out of this page. Apps you signed in to on this device may still be signed in, so sign out of them too."
	accountSessionEndedMessage    = "Your session on this page has ended. Reload the page to sign in again."
	outdatedAccountPageMessage    = "This page is out of date. Reload it and try again."
	foreignPasskeyMessage         = "This passkey doesn't belong to this account. Use one of the passkeys listed here."
	unusablePasskeyMessage        = "This passkey can't be used anymore. Use a different passkey."
	restrictedPasskeyMessage      = "The passkey you confirmed with is too new for this. Use an older one, or wait until the date shown next to it."
	passkeyAlreadyRemovedMessage  = "This passkey was already removed. Reload the page."
	lastPasskeyMessage            = "You can't remove your only passkey. Add another one first."
	passkeyAlreadyAddedMessage    = "This passkey was already added."
	sameEmailMessage              = "This is already your email."
	unreadableAccountInputMessage = "Your request couldn't be read. Reload the page and try again."
)

type AccountController struct {
	service     *app.AccountService
	clientId    valueobjects.ClientId
	redirectUri string
	rpId        string
	brand       string
}

func NewAccountController(service *app.AccountService, clientId valueobjects.ClientId, redirectUri string, rpId string, brand string) *AccountController {
	return &AccountController{service, clientId, redirectUri, rpId, brand}
}

func (c *AccountController) Get(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	if !isNavigation(r) {
		http.Error(w, "Invalid request: not a page navigation.", http.StatusForbidden)
		return
	}
	sessionId := readAccountSessionId(r)
	if sessionId == nil {
		c.startSignIn(w, r)
		return
	}
	account, err := c.service.Get(r.Context(), *sessionId)
	if errors.Is(err, app.ErrAccountSessionNotFound) {
		c.startSignIn(w, r)
		return
	}
	if err != nil {
		renderAccountFailure(w, r, "loading the account page", err)
		return
	}
	props, err := c.accountProps(account)
	if err != nil {
		renderAccountFailure(w, r, "loading the account page", err)
		return
	}
	render(w, r, http.StatusOK, pages.Account(props))
}

func (c *AccountController) startSignIn(w http.ResponseWriter, r *http.Request) {
	codeVerifier := c.service.NewCodeVerifier()
	codeChallenge := sha256.Sum256([]byte(codeVerifier))
	query := url.Values{
		"client_id":             {base64Url.EncodeToString(c.clientId[:])},
		"redirect_uri":          {c.redirectUri},
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"code_challenge":        {base64Url.EncodeToString(codeChallenge[:])},
		"code_challenge_method": {"S256"},
	}
	setCookie(w, accountVerifierCookie, codeVerifier)
	http.Redirect(w, r, "/authorize?"+query.Encode(), http.StatusFound)
}

func (c *AccountController) Callback(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	rawCode, _ := single(r.URL.Query(), "code")
	code, ok := parseRandomToken(rawCode)
	verifier, err := r.Cookie(accountVerifierCookie)
	if !ok || err != nil {
		c.renderSignInFailed(w, r)
		return
	}
	sessionId, err := c.service.SignIn(r.Context(), code, verifier.Value)
	if err != nil {
		if !utils.IsAny(err, app.ErrAccountCodeNotFound, app.ErrAccountCodeExpired, app.ErrAccountCodeVerifierMismatch) {
			renderAccountFailure(w, r, "signing in to the account page", err)
			return
		}
		slog.InfoContext(r.Context(), "signing in to the account page was refused", "error", err)
		c.renderSignInFailed(w, r)
		return
	}
	clearCookie(w, accountVerifierCookie)
	setCookie(w, accountSessionCookie, base64Url.EncodeToString(sessionId[:]))
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (c *AccountController) renderSignInFailed(w http.ResponseWriter, r *http.Request) {
	render(w, r, http.StatusBadRequest, pages.AccountMessage(pages.AccountMessageProps{
		Brand:       c.brand,
		Title:       "Sign in to your account",
		Message:     signInFailedMessage,
		IsError:     true,
		SignInLabel: signInAgainLabel,
	}))
}

func (c *AccountController) SignOut(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	clearCookie(w, accountSessionCookie)
	if sessionId := readAccountSessionId(r); sessionId != nil {
		if err := c.service.SignOut(r.Context(), *sessionId); err != nil {
			renderAccountFailure(w, r, "signing out of the account page", err)
			return
		}
	}
	render(w, r, http.StatusOK, pages.AccountMessage(pages.AccountMessageProps{
		Brand:       c.brand,
		Title:       "Signed out",
		Message:     signedOutMessage,
		SignInLabel: signInAgainLabel,
	}))
}

func (c *AccountController) AddPasskey(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	sessionId, assertion, ok := readConfirmedChange(w, r)
	if !ok {
		return
	}
	registration, ok := parseRegistration(r.PostForm, "new_")
	if !ok {
		renderPasskeyError(w, r, unreadablePasskeyMessage)
		return
	}
	err := c.service.AddPasskey(r.Context(), app.AddPasskeyParams{
		SessionId:    sessionId,
		Assertion:    assertion,
		Registration: registration,
		Browser:      utils.BrowserName(r.UserAgent()),
	})
	finishAccountChange(w, r, "adding a passkey", err)
}

func (c *AccountController) RemovePasskey(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	sessionId, assertion, ok := readConfirmedChange(w, r)
	if !ok {
		return
	}
	credentialId, ok := decodeField(r.PostForm, "passkey", true)
	if !ok {
		renderPasskeyError(w, r, unreadableAccountInputMessage)
		return
	}
	err := c.service.RemovePasskey(r.Context(), app.RemovePasskeyParams{
		SessionId:    sessionId,
		Assertion:    assertion,
		CredentialId: credentialId,
		Browser:      utils.BrowserName(r.UserAgent()),
	})
	finishAccountChange(w, r, "removing a passkey", err)
}

func (c *AccountController) accountProps(account *app.Account) (pages.AccountProps, error) {
	accepted := newAcceptedPasskeys(c.rpId, account.AcceptedPasskeys())
	acceptedJson, err := json.Marshal(accepted)
	if err != nil {
		return pages.AccountProps{}, err
	}
	props := pages.AccountProps{
		Brand:            c.brand,
		Email:            account.User.Email,
		RpId:             c.rpId,
		Challenge:        base64Url.EncodeToString(account.Challenge[:]),
		UserId:           accepted.UserId,
		Algorithms:       passkeyAlgorithms(),
		CredentialIds:    strings.Join(accepted.CredentialIds, ","),
		AcceptedPasskeys: string(acceptedJson),
		Passkeys:         make([]pages.AccountPasskeyProps, len(account.Credentials)),
		SignIns:          make([]pages.AccountSignInProps, len(account.SignIns)),
		Events:           make([]pages.AccountEventProps, len(account.Events)),
		EventsFailed:     account.EventsFailed,
	}
	if account.PendingChange != nil {
		props.NewEmail = account.PendingChange.NewEmail
	}
	for i, credential := range account.Credentials {
		passkey := pages.AccountPasskeyProps{
			Id:         accepted.CredentialIds[i],
			Name:       credential.Aaguid.ProviderName(),
			AddedAt:    formatAccountDate(credential.CreatedAt),
			LastUsedAt: formatAccountDate(credential.LastUsedAt),
			IsCurrent:  string(credential.Id) == string(account.CredentialId),
		}
		if credential.IsRestricted(account.LoadedAt) {
			passkey.RestrictedUntil = credential.RestrictedUntil.UTC().Format(accountTimeFormat)
		}
		props.Passkeys[i] = passkey
	}
	for i, signIn := range account.SignIns {
		props.SignIns[i] = pages.AccountSignInProps{
			ClientName: signIn.ClientName,
			At:         formatAccountDate(signIn.AuthenticatedAt),
			Passkey:    describePasskey(signIn.Credential),
		}
	}
	for i, event := range account.Events {
		props.Events[i] = describeEvent(event)
	}
	return props, nil
}

func describeEvent(event app.AccountEvent) pages.AccountEventProps {
	clientName := event.ClientName
	if clientName == "" {
		clientName = "an app"
	}
	props := pages.AccountEventProps{
		At:     event.CreatedAt.UTC().Format(eventTimeFormat),
		Device: utils.BrowserName(event.UserAgent),
	}
	if event.Ip != "" {
		props.Device += ", " + event.Ip
	}
	switch event.Type {
	case valueobjects.SecurityEventAccountCreated:
		props.Title = "Account created"
	case valueobjects.SecurityEventAccountChangesUndone:
		props.Title = "Changes undone"
	case valueobjects.SecurityEventEmailChanged:
		props.Title = "Email changed"
	case valueobjects.SecurityEventPasskeyRegistered:
		props.Title = "Passkey added"
	case valueobjects.SecurityEventPasskeyDeleted:
		props.Title = "Passkey removed"
	case valueobjects.SecurityEventLoginSucceeded:
		props.Title = "Signed in to " + clientName
	case valueobjects.SecurityEventLoginRejected:
		props.Title = "Rejected sign-in to " + clientName
		props.IsRejected = true

	// these requests come from the app's server, so its address and browser say nothing about the user
	case valueobjects.SecurityEventSessionRevoked:
		props.Title = "Session ended in " + clientName
		props.Device = ""
	case valueobjects.SecurityEventTokenCodeReplayed:
		props.Title = "Session ended in " + clientName + ", because its sign-in code was used twice"
		props.Device = ""

	default:
		props.Title = "Other activity"
	}
	return props
}

func describePasskey(credential *entities.Credential) string {
	return credential.Aaguid.ProviderName() + " added " + formatAccountDate(credential.CreatedAt)
}

func formatAccountDate(t time.Time) string {
	return t.UTC().Format(accountDateFormat)
}

func readAccountSessionId(r *http.Request) *valueobjects.AccountSessionId {
	cookie, err := r.Cookie(accountSessionCookie)
	if err != nil {
		return nil
	}
	token, ok := parseRandomToken(cookie.Value)
	if !ok {
		return nil
	}
	sessionId := valueobjects.AccountSessionId(token)
	return &sessionId
}

func readConfirmedChange(w http.ResponseWriter, r *http.Request) (valueobjects.AccountSessionId, app.PasskeyAssertion, bool) {
	sessionId := readAccountSessionId(r)
	if sessionId == nil {
		renderPasskeyError(w, r, accountSessionEndedMessage)
		return valueobjects.AccountSessionId{}, app.PasskeyAssertion{}, false
	}
	if !parseForm(w, r) {
		renderPasskeyError(w, r, unreadablePasskeyMessage)
		return valueobjects.AccountSessionId{}, app.PasskeyAssertion{}, false
	}
	assertion, ok := parseAssertion(r.PostForm)
	if !ok {
		renderPasskeyError(w, r, unreadablePasskeyMessage)
		return valueobjects.AccountSessionId{}, app.PasskeyAssertion{}, false
	}
	return *sessionId, assertion, true
}

func finishAccountChange(w http.ResponseWriter, r *http.Request, action string, err error) {
	if err == nil {
		w.Header().Set("HX-Refresh", "true")
		w.WriteHeader(http.StatusOK)
		return
	}
	message, ok := accountErrorMessage(err)
	if !ok {
		renderAccountFailure(w, r, action, err)
		return
	}
	slog.InfoContext(r.Context(), action+" was refused", "error", err)
	renderPasskeyError(w, r, message)
}

func renderAccountFailure(w http.ResponseWriter, r *http.Request, action string, err error) {
	utils.LogError(r.Context(), action+" failed", "error", err)
	renderServerError(w, r)
}

func accountErrorMessage(err error) (string, bool) {
	switch {
	case errors.Is(err, app.ErrAccountSessionNotFound):
		return accountSessionEndedMessage, true
	case errors.Is(err, app.ErrPasskeyChallengeMismatch):
		return outdatedAccountPageMessage, true
	case errors.Is(err, app.ErrPasskeyNotFound):
		return foreignPasskeyMessage, true
	case errors.Is(err, app.ErrPasskeyUserNotVerified):
		return userNotVerifiedMessage, true
	case errors.Is(err, app.ErrPasskeyRejected):
		return unusablePasskeyMessage, true
	case errors.Is(err, app.ErrPasskeyAlreadyExists):
		return passkeyAlreadyAddedMessage, true
	case errors.Is(err, app.ErrAccountPasskeyRestricted):
		return restrictedPasskeyMessage, true
	case errors.Is(err, app.ErrAccountPasskeyNotFound):
		return passkeyAlreadyRemovedMessage, true
	case errors.Is(err, app.ErrAccountLastPasskey):
		return lastPasskeyMessage, true
	case errors.Is(err, app.ErrEmailInvalid):
		return invalidEmailMessage, true
	case errors.Is(err, app.ErrEmailRecipientLimit):
		return recipientLimitMessage, true
	case errors.Is(err, app.ErrEmailUnavailable):
		return emailUnavailableMessage, true
	case errors.Is(err, app.ErrEmailChangeSameEmail):
		return sameEmailMessage, true
	case isUnverifiedPasskey(err):
		return unverifiedPasskeyMessage, true
	default:
		return "", false
	}
}
