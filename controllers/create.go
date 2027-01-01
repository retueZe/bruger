package controllers

import (
	"bruger/app"
	"bruger/pages"
	"bruger/utils"
	"errors"
	"log/slog"
	"net/http"
	"strings"
)

const (
	invalidLinkMessage  = "This link is invalid or has already been used."
	expiredLinkMessage  = "This link has expired. Go back to the app and sign in again to get a new one."
	usedUpLinkMessage   = "This link can't be used anymore. Go back to the app and sign in again to get a new one."
	otherBrowserMessage = "Open this link in the same browser where you started signing in."
	reservedMessage     = "This address was recently removed from an account, so it can't be used for a new one yet. If the account is yours, open the link in the email about that change to get it back."
)

type CreateController struct {
	service *app.CreateService
	rpId    string
	brand   string
}

func NewCreateController(service *app.CreateService, rpId string, brand string) *CreateController {
	return &CreateController{service, rpId, brand}
}

func (c *CreateController) Get(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	rawCode, _ := single(r.URL.Query(), "code")
	code, ok := parseRandomToken(rawCode)
	if !ok {
		c.renderError(w, r, invalidLinkMessage)
		return
	}
	sessionId, ok := readSessionId(r)
	if !ok {
		c.renderError(w, r, otherBrowserMessage)
		return
	}

	result, err := c.service.Create(r.Context(), sessionId, code)
	if err != nil {
		message, ok := createErrorMessage(err)
		if !ok {
			utils.LogError(r.Context(), "opening an email link failed", "error", err)
			renderServerError(w, r)
			return
		}
		slog.InfoContext(r.Context(), "opening an email link was refused", "error", err)
		c.renderError(w, r, message)
		return
	}

	session := result.Session
	render(w, r, http.StatusOK, pages.Create(pages.CreateProps{
		Brand:              c.brand,
		Email:              *session.Email,
		RpId:               c.rpId,
		Challenge:          base64Url.EncodeToString(session.AuthenticatorChallenge[:]),
		UserId:             base64Url.EncodeToString(session.UserId[:]),
		UserExists:         result.UserExists,
		Algorithms:         passkeyAlgorithms(),
		ExcludeCredentials: strings.Join(encodeCredentialIds(result.CredentialIds), ","),
	}))
}

func (c *CreateController) renderError(w http.ResponseWriter, r *http.Request, message string) {
	render(w, r, http.StatusBadRequest, pages.CreateError(c.brand, message))
}

func createErrorMessage(err error) (string, bool) {
	switch {
	case errors.Is(err, app.ErrCreateEmailSessionNotFound):
		return invalidLinkMessage, true
	case errors.Is(err, app.ErrCreateEmailSessionExpired):
		return expiredLinkMessage, true
	case errors.Is(err, app.ErrCreateEmailCodeActivationAttemptCountLimitExceeded):
		return usedUpLinkMessage, true
	case utils.IsAny(err, app.ErrCreateAuthorizationSessionNotFound, app.ErrCreateSessionsMismatch):
		return otherBrowserMessage, true
	case errors.Is(err, app.ErrCreateEmailReserved):
		return reservedMessage, true
	case errors.Is(err, app.ErrCreateAccountUndone):
		return accountUndoneMessage, true
	default:
		return "", false
	}
}
