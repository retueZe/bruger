package controllers

import (
	"bruger/app"
	"bruger/pages"
	"errors"
	"log"
	"net/http"
)

const (
	undoTitle          = "Undo changes"
	expiredUndoMessage = "This link has expired, so the changes can't be undone anymore."
	undoneMessage      = "The changes are undone. Sign in with the address this link was sent to, and create a new passkey."
)

type UndoController struct {
	service *app.UndoService
	brand   string
}

func NewUndoController(service *app.UndoService, brand string) *UndoController {
	return &UndoController{service, brand}
}

// Mail scanners open every link, and this one needs no session. So a script submits the page, because most scanners don't run scripts.
func (c *UndoController) Get(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	code, _ := single(r.URL.Query(), "code")
	render(w, r, http.StatusOK, pages.Undo(c.brand, code))
}

func (c *UndoController) Post(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	if !parseForm(w, r) {
		c.renderError(w, r, app.ErrUndoNotFound)
		return
	}
	rawCode, _ := single(r.PostForm, "code")
	code, ok := parseRandomToken(rawCode)
	if !ok {
		c.renderError(w, r, app.ErrUndoNotFound)
		return
	}
	if err := c.service.Undo(r.Context(), code); err != nil {
		c.renderError(w, r, err)
		return
	}
	render(w, r, http.StatusOK, pages.AccountMessage(pages.AccountMessageProps{
		Brand:       c.brand,
		Title:       "Changes undone",
		Message:     undoneMessage,
		SignInLabel: signInAgainLabel,
	}))
}

func (c *UndoController) renderError(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("undo: %v", err)
	props := pages.AccountMessageProps{Brand: c.brand, Title: undoTitle, IsError: true}
	switch {
	case errors.Is(err, app.ErrUndoNotFound):
		props.Message = invalidLinkMessage
	case errors.Is(err, app.ErrUndoExpired):
		props.Message = expiredUndoMessage
	default:
		http.Error(w, "Something went wrong. Please try again later.", http.StatusInternalServerError)
		return
	}
	render(w, r, http.StatusBadRequest, pages.AccountMessage(props))
}
