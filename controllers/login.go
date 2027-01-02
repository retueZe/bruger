package controllers

import (
	"bruger/app"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
)

const (
	sessionExpiredMessage   = "Your sign-in session has expired. Go back to the app and sign in again."
	unknownPasskeyMessage   = "This passkey isn't registered here. Use your email to create a new one."
	outdatedPageMessage     = "This page is out of date. Continue in the tab you opened from the email link, or go back to the app and sign in again."
	emailNotVerifiedMessage = "Verify your email before creating a passkey."
	rejectedPasskeyMessage  = "This passkey can't be used to sign in anymore. Use a different passkey."
	emailChangedMessage     = "This account now uses a different email. Go back to the app and sign in again."
	accountUndoneMessage    = "All passkeys of this account were removed after you started signing in. Go back to the app and sign in again."
	accountCreatedMessage   = "An account for this email was just created. Sign in, or open a new email link to add this device."
)

type LoginController struct {
	service   *app.LoginService
	telemetry ports.Telemetry
	issuer    string
	rpId      string
}

func NewPasskeyController(service *app.LoginService, telemetry ports.Telemetry, issuer string, rpId string) *LoginController {
	return &LoginController{service, telemetry, issuer, rpId}
}

func (c *LoginController) Post(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	sessionId, ok := readSessionId(r)
	if !ok {
		c.refuse(w, r, ports.LoginSessionExpired, sessionExpiredMessage)
		return
	}
	if !parseForm(w, r) {
		c.refuse(w, r, ports.LoginPasskeyInvalid, unreadablePasskeyMessage)
		return
	}
	loginParams, ok := parseLoginParams(r, sessionId)
	if !ok {
		c.refuse(w, r, ports.LoginPasskeyInvalid, unreadablePasskeyMessage)
		return
	}

	result, err := c.service.Login(r.Context(), loginParams)
	if err != nil {
		outcome, message := describeLoginError(err)
		if outcome == ports.LoginFailed {
			utils.LogError(r.Context(), "signing in failed", "error", err)
			c.telemetry.LoginFinished(outcome)
			renderServerError(w, r)
			return
		}
		slog.InfoContext(r.Context(), "signing in was refused", "error", err)
		if errors.Is(err, app.ErrPasskeyNotFound) {
			w.Header().Set("HX-Trigger", `{"unknown-passkey":{"credentialId":"`+base64Url.EncodeToString(loginParams.Assertion.CredentialId)+`"}}`)
		}
		c.refuse(w, r, outcome, message)
		return
	}
	if loginParams.Registration != nil {
		c.telemetry.LoginFinished(ports.LoginRegistered)
	} else {
		c.telemetry.LoginFinished(ports.LoginSucceeded)
	}

	query := url.Values{"code": {base64Url.EncodeToString(result.Code[:])}, "iss": {c.issuer}}
	if result.Session.State != "" {
		query.Set("state", result.Session.State)
	}
	location, err := withQuery(result.Client.RedirectUri, query)
	if err != nil {
		slog.ErrorContext(r.Context(), "parsing a registered redirect URI failed", "error", err)
		renderServerError(w, r)
		return
	}

	if err := setAcceptedPasskeysTrigger(w, c.rpId, result.Passkeys); err != nil {
		slog.ErrorContext(r.Context(), "listing accepted passkeys failed", "error", err)
	}
	clearSessionCookie(w)
	w.Header().Set("HX-Redirect", location)
	w.WriteHeader(http.StatusOK)
}

func (c *LoginController) refuse(w http.ResponseWriter, r *http.Request, outcome ports.LoginOutcome, message string) {
	c.telemetry.LoginFinished(outcome)
	renderPasskeyError(w, r, message)
}

func parseLoginParams(r *http.Request, sessionId valueobjects.AuthorizationSessionId) (app.LoginParams, bool) {
	p := app.LoginParams{SessionId: sessionId, Browser: utils.BrowserName(r.UserAgent())}
	userHandle, ok := single(r.PostForm, "user_handle")
	if !ok {
		return app.LoginParams{}, false
	}
	if userHandle != "" {
		assertion, ok := parseAssertion(r.PostForm)
		p.Assertion = &assertion
		return p, ok
	}
	registration, ok := parseRegistration(r.PostForm, "")
	p.Registration = &registration
	return p, ok
}

func describeLoginError(err error) (ports.LoginOutcome, string) {
	switch {
	case utils.IsAny(err, app.ErrLoginSessionNotFound, app.ErrLoginSessionExpired, app.ErrLoginClientNotFound):
		return ports.LoginSessionExpired, sessionExpiredMessage
	case errors.Is(err, app.ErrPasskeyChallengeMismatch):
		return ports.LoginSessionExpired, outdatedPageMessage
	case errors.Is(err, app.ErrPasskeyNotFound):
		return ports.LoginPasskeyNotFound, unknownPasskeyMessage
	case errors.Is(err, app.ErrPasskeyUserNotVerified):
		return ports.LoginPasskeyInvalid, userNotVerifiedMessage
	case errors.Is(err, app.ErrLoginEmailNotVerified):
		return ports.LoginRefused, emailNotVerifiedMessage
	case errors.Is(err, app.ErrPasskeyRejected):
		return ports.LoginPasskeyRejected, rejectedPasskeyMessage
	case errors.Is(err, app.ErrLoginEmailChanged):
		return ports.LoginRefused, emailChangedMessage
	case errors.Is(err, app.ErrLoginAccountUndone):
		return ports.LoginRefused, accountUndoneMessage
	case errors.Is(err, app.ErrLoginEmailReserved):
		return ports.LoginRefused, reservedMessage
	case errors.Is(err, app.ErrLoginAccountCreatedConcurrently):
		return ports.LoginRefused, accountCreatedMessage
	case errors.Is(err, app.ErrPasskeyAlreadyExists), isUnverifiedPasskey(err):
		return ports.LoginPasskeyInvalid, unverifiedPasskeyMessage
	default:
		return ports.LoginFailed, ""
	}
}
