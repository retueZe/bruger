package controllers

import (
	"bruger/app"
	"bruger/pages"
	"errors"
	"log/slog"
	"net/http"
	"strings"
)

const (
	changeEmailTitle          = "Change your email"
	expiredChangeMessage      = "This link has expired. Change the email on your account page again to get a new one."
	signInFirstMessage        = "Sign in to your account first, then open this link again."
	otherAccountMessage       = "This link belongs to another account. Sign out, sign in to that account, then open the link again."
	emailTakenMessage         = "This address can't be used. It belongs to another account, or was recently removed from one."
	signInToYourAccountButton = "Sign in to your account"
)

type EmailChangeController struct {
	service *app.EmailChangeService
	brand   string
}

func NewEmailChangeController(service *app.EmailChangeService, brand string) *EmailChangeController {
	return &EmailChangeController{service, brand}
}

func (c *EmailChangeController) Request(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	sessionId, assertion, ok := readConfirmedChange(w, r)
	if !ok {
		return
	}
	email, _ := single(r.PostForm, "email")
	err := c.service.Request(r.Context(), app.RequestEmailChangeParams{
		SessionId: sessionId,
		Assertion: assertion,
		NewEmail:  strings.TrimSpace(email),
	})
	finishAccountChange(w, r, "changing the email", err)
}

func (c *EmailChangeController) Confirm(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	if !isNavigation(r) {
		http.Error(w, "Invalid request: not a page navigation.", http.StatusForbidden)
		return
	}
	rawCode, _ := single(r.URL.Query(), "code")
	code, ok := parseRandomToken(rawCode)
	if !ok {
		c.renderError(w, r, app.ErrEmailChangeNotFound)
		return
	}
	if err := c.service.Confirm(r.Context(), readAccountSessionId(r), code); err != nil {
		c.renderError(w, r, err)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (c *EmailChangeController) renderError(w http.ResponseWriter, r *http.Request, err error) {
	props := pages.AccountMessageProps{Brand: c.brand, Title: changeEmailTitle, IsError: true}
	switch {
	case errors.Is(err, app.ErrEmailChangeNotFound):
		props.Message = invalidLinkMessage
	case errors.Is(err, app.ErrEmailChangeExpired):
		props.Message = expiredChangeMessage
	case errors.Is(err, app.ErrEmailChangeEmailTaken):
		props.Message = emailTakenMessage
	case errors.Is(err, app.ErrEmailChangeOtherAccount):
		props.Message = otherAccountMessage
		props.CanSignOut = true
	case errors.Is(err, app.ErrAccountSessionNotFound):
		props.Message = signInFirstMessage
		props.IsError = false
		props.SignInLabel = signInToYourAccountButton
	default:
		renderAccountFailure(w, r, "confirming an email change", err)
		return
	}
	slog.InfoContext(r.Context(), "confirming an email change was refused", "error", err)
	render(w, r, http.StatusBadRequest, pages.AccountMessage(props))
}
