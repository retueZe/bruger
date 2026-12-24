package controllers

import (
	"bruger/app"
	"bruger/components"
	"bruger/domain/valueobjects"
	"bruger/utils"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
)

const (
	sessionExpiredMessage    = "Your sign-in session has expired. Go back to the app and sign in again."
	unreadablePasskeyMessage = "Your passkey response couldn't be read. Please try again."
	unverifiedPasskeyMessage = "Your passkey couldn't be verified. Please try again."
	unknownPasskeyMessage    = "This passkey isn't registered here. Use your email to create a new one."
	outdatedPageMessage      = "This page is out of date. Continue in the tab you opened from the email link, or go back to the app and sign in again."
	userNotVerifiedMessage   = "Your device didn't confirm it's you. Try again and unlock it with your PIN, fingerprint or face."
	emailNotVerifiedMessage  = "Verify your email before creating a passkey."
	rejectedPasskeyMessage   = "This passkey can't be used to sign in anymore. Use a different passkey."
	emailChangedMessage      = "This account now uses a different email. Go back to the app and sign in again."
	accountCreatedMessage    = "An account for this email was just created. Sign in, or open a new email link to add this device."
)

type LoginController struct {
	service *app.LoginService
}

func NewPasskeyController(service *app.LoginService) *LoginController {
	return &LoginController{service}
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
	loginParams, ok := parseLoginParams(r.PostForm, sessionId)
	if !ok {
		renderPasskeyError(w, r, unreadablePasskeyMessage)
		return
	}

	code, session, client, err := c.service.Login(r.Context(), loginParams)
	if err != nil {
		log.Printf("passkey: %v", err)
		message, ok := loginErrorMessage(err)
		if !ok {
			http.Error(w, "Something went wrong. Please try again later.", http.StatusInternalServerError)
			return
		}
		if errors.Is(err, app.ErrLoginCredentialNotFound) {
			w.Header().Set("HX-Trigger", `{"unknown-passkey":{"credentialId":"`+base64Url.EncodeToString(loginParams.CredentialId)+`"}}`)
		}
		renderPasskeyError(w, r, message)
		return
	}

	query := url.Values{"code": {base64Url.EncodeToString(code[:])}}
	if session.State != "" {
		query.Set("state", session.State)
	}
	location, err := withQuery(client.RedirectUri, query)
	if err != nil {
		log.Printf("passkey: registered redirect URI: %v", err)
		http.Error(w, "Something went wrong. Please try again later.", http.StatusInternalServerError)
		return
	}

	clearSessionCookie(w)
	w.Header().Set("HX-Redirect", location)
	w.WriteHeader(http.StatusOK)
}

func renderPasskeyError(w http.ResponseWriter, r *http.Request, message string) {
	render(w, r, http.StatusUnprocessableEntity, components.PasskeyError(message))
}

func parseLoginParams(form url.Values, sessionId valueobjects.AuthorizationSessionId) (app.LoginParams, bool) {
	p := app.LoginParams{SessionId: sessionId}
	var ok bool
	if p.CredentialId, ok = decodeField(form, "credential_id", true); !ok {
		return app.LoginParams{}, false
	}
	if p.ClientDataJson, ok = decodeField(form, "client_data_json", true); !ok {
		return app.LoginParams{}, false
	}
	if p.AuthenticatorData, ok = decodeField(form, "authenticator_data", true); !ok {
		return app.LoginParams{}, false
	}
	if p.Signature, ok = decodeField(form, "signature", false); !ok {
		return app.LoginParams{}, false
	}
	if p.PublicKey, ok = decodeField(form, "public_key", false); !ok {
		return app.LoginParams{}, false
	}

	userHandle, ok := decodeField(form, "user_handle", false)
	if !ok {
		return app.LoginParams{}, false
	}
	if userHandle != nil {
		var userId valueobjects.UserId
		if len(userHandle) != len(userId) {
			return app.LoginParams{}, false
		}
		copy(userId[:], userHandle)
		p.UserId = &userId
	}

	rawAlgorithm, ok := single(form, "public_key_algorithm")
	if !ok {
		return app.LoginParams{}, false
	}
	if rawAlgorithm != "" {
		algorithm, err := strconv.Atoi(rawAlgorithm)
		if err != nil {
			return app.LoginParams{}, false
		}
		if method, ok := valueobjects.PasskeyMethodFromCoseAlgorithm(algorithm); ok {
			p.PasskeyMethod = &method
		}
	}
	return p, true
}

func decodeField(form url.Values, name string, required bool) ([]byte, bool) {
	value, ok := single(form, name)
	if !ok {
		return nil, false
	}
	if value == "" {
		return nil, !required
	}
	data, err := base64Url.DecodeString(value)
	return data, err == nil
}

func loginErrorMessage(err error) (string, bool) {
	switch {
	case utils.IsAny(err, app.ErrLoginSessionNotFound, app.ErrLoginSessionExpired, app.ErrLoginClientNotFound):
		return sessionExpiredMessage, true
	case errors.Is(err, app.ErrLoginChallengeMismatch):
		return outdatedPageMessage, true
	case errors.Is(err, app.ErrLoginCredentialNotFound):
		return unknownPasskeyMessage, true
	case errors.Is(err, app.ErrLoginUserNotVerified):
		return userNotVerifiedMessage, true
	case errors.Is(err, app.ErrLoginEmailNotVerified):
		return emailNotVerifiedMessage, true
	case errors.Is(err, app.ErrLoginCredentialRejected):
		return rejectedPasskeyMessage, true
	case errors.Is(err, app.ErrLoginEmailChanged):
		return emailChangedMessage, true
	case errors.Is(err, app.ErrLoginAccountCreatedConcurrently):
		return accountCreatedMessage, true
	case utils.IsAny(err,
		app.ErrLoginMalformedClientData,
		app.ErrLoginMalformedAuthenticatorData,
		app.ErrLoginCeremonyMismatch,
		app.ErrLoginOriginMismatch,
		app.ErrLoginRpIdMismatch,
		app.ErrLoginInvalidSignature,
		app.ErrLoginCredentialIdMismatch,
		app.ErrLoginUnsupportedPasskeyMethod,
		app.ErrLoginPasskeyMethodMismatch,
		app.ErrLoginCredentialAlreadyExists,
	):
		return unverifiedPasskeyMessage, true
	default:
		return "", false
	}
}
