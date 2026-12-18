package controllers

import (
	"bruger/app"
	"bruger/pages"
	"bruger/utils"
	"errors"
	"log"
	"net/http"
	"strings"
)

const (
	invalidEmailMessage     = "Enter a valid email address."
	emailVerifiedMessage    = "Your email is already verified. Continue in the tab you opened from the email link."
	recipientLimitMessage   = "Too many verification emails were sent to this address. Try again later."
	emailUnavailableMessage = "We can't send emails right now. Try again in a few minutes."
)

type EmailController struct {
	service *app.EmailService
}

func NewEmailController(service *app.EmailService) *EmailController {
	return &EmailController{service}
}

func (c *EmailController) Post(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	if !parseForm(w, r) {
		renderEmailForm(w, r, http.StatusUnprocessableEntity, pages.EmailFormProps{Error: invalidEmailMessage})
		return
	}
	rawEmail, _ := single(r.PostForm, "email")
	email := strings.TrimSpace(rawEmail)
	sessionId, ok := readSessionId(r)
	if !ok {
		renderEmailForm(w, r, http.StatusUnprocessableEntity, pages.EmailFormProps{Email: email, Error: sessionExpiredMessage})
		return
	}

	err := c.service.Set(r.Context(), sessionId, email)
	switch {
	case errors.Is(err, app.ErrEmailInvalid):
		renderEmailForm(w, r, http.StatusUnprocessableEntity, pages.EmailFormProps{Email: rawEmail, Error: invalidEmailMessage})
	case utils.IsAny(err, app.ErrEmailSessionNotFound, app.ErrEmailSessionExpired):
		renderEmailForm(w, r, http.StatusUnprocessableEntity, pages.EmailFormProps{Email: email, Error: sessionExpiredMessage})
	case errors.Is(err, app.ErrEmailForbidden):
		renderEmailForm(w, r, http.StatusUnprocessableEntity, pages.EmailFormProps{Email: email, Error: emailVerifiedMessage})
	case errors.Is(err, app.ErrEmailRecipientLimit):
		renderEmailForm(w, r, http.StatusUnprocessableEntity, pages.EmailFormProps{Email: email, Error: recipientLimitMessage})
	case errors.Is(err, app.ErrEmailUnavailable):
		renderEmailForm(w, r, http.StatusUnprocessableEntity, pages.EmailFormProps{Email: email, Error: emailUnavailableMessage})
	case err != nil:
		log.Printf("email: %v", err)
		http.Error(w, "Something went wrong. Please try again later.", http.StatusInternalServerError)
	default:
		renderEmailForm(w, r, http.StatusOK, pages.EmailFormProps{Email: email, Sent: true})
	}
}

func renderEmailForm(w http.ResponseWriter, r *http.Request, status int, props pages.EmailFormProps) {
	render(w, r, status, pages.EmailForm(props))
}
