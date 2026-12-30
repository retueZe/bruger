package controllers

import (
	"bruger/app"
	"bruger/domain/valueobjects"
	"bruger/utils"
	"errors"
	"log"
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
	accountUndoneMessage    = "The changes to this account were undone after you started signing in. Go back to the app and sign in again."
	accountCreatedMessage   = "An account for this email was just created. Sign in, or open a new email link to add this device."
)

type LoginController struct {
	service *app.LoginService
	rpId    string
}

func NewPasskeyController(service *app.LoginService, rpId string) *LoginController {
	return &LoginController{service, rpId}
}

func (c *LoginController) Post(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	sessionId, ok := readSessionId(r)
	if !ok {
		renderPasskeyError(w, r, sessionExpiredMessage)
		return
	}
	if !parseForm(w, r) {
		renderPasskeyError(w, r, unreadablePasskeyMessage)
		return
	}
	loginParams, ok := parseLoginParams(r, sessionId)
	if !ok {
		renderPasskeyError(w, r, unreadablePasskeyMessage)
		return
	}

	result, err := c.service.Login(r.Context(), loginParams)
	if err != nil {
		log.Printf("passkey: %v", err)
		message, ok := loginErrorMessage(err)
		if !ok {
			http.Error(w, "Something went wrong. Please try again later.", http.StatusInternalServerError)
			return
		}
		if errors.Is(err, app.ErrPasskeyNotFound) {
			w.Header().Set("HX-Trigger", `{"unknown-passkey":{"credentialId":"`+base64Url.EncodeToString(loginParams.Assertion.CredentialId)+`"}}`)
		}
		renderPasskeyError(w, r, message)
		return
	}

	query := url.Values{"code": {base64Url.EncodeToString(result.Code[:])}}
	if result.Session.State != "" {
		query.Set("state", result.Session.State)
	}
	location, err := withQuery(result.Client.RedirectUri, query)
	if err != nil {
		log.Printf("passkey: registered redirect URI: %v", err)
		http.Error(w, "Something went wrong. Please try again later.", http.StatusInternalServerError)
		return
	}

	if err := setAcceptedPasskeysTrigger(w, c.rpId, result.Passkeys); err != nil {
		log.Printf("passkey: accepted passkeys: %v", err)
	}
	clearSessionCookie(w)
	w.Header().Set("HX-Redirect", location)
	w.WriteHeader(http.StatusOK)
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

func loginErrorMessage(err error) (string, bool) {
	switch {
	case utils.IsAny(err, app.ErrLoginSessionNotFound, app.ErrLoginSessionExpired, app.ErrLoginClientNotFound):
		return sessionExpiredMessage, true
	case errors.Is(err, app.ErrPasskeyChallengeMismatch):
		return outdatedPageMessage, true
	case errors.Is(err, app.ErrPasskeyNotFound):
		return unknownPasskeyMessage, true
	case errors.Is(err, app.ErrPasskeyUserNotVerified):
		return userNotVerifiedMessage, true
	case errors.Is(err, app.ErrLoginEmailNotVerified):
		return emailNotVerifiedMessage, true
	case errors.Is(err, app.ErrPasskeyRejected):
		return rejectedPasskeyMessage, true
	case errors.Is(err, app.ErrLoginEmailChanged):
		return emailChangedMessage, true
	case errors.Is(err, app.ErrLoginAccountUndone):
		return accountUndoneMessage, true
	case errors.Is(err, app.ErrLoginEmailReserved):
		return reservedMessage, true
	case errors.Is(err, app.ErrLoginAccountCreatedConcurrently):
		return accountCreatedMessage, true
	case errors.Is(err, app.ErrPasskeyAlreadyExists), isUnverifiedPasskey(err):
		return unverifiedPasskeyMessage, true
	default:
		return "", false
	}
}
