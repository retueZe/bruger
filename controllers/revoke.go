package controllers

import (
	"bruger/app"
	"bruger/utils"
	"errors"
	"net/http"
	"strings"
)

type RevokeController struct {
	service   *app.RevokeService
	challenge string
}

func NewRevokeController(service *app.RevokeService, realm string) *RevokeController {
	return &RevokeController{service, basicChallenge(realm)}
}

func (c *RevokeController) Post(w http.ResponseWriter, r *http.Request) {
	setTokenHeaders(w)

	if !parseForm(w, r) {
		writeOAuthError(w, r, c.challenge, invalidRequest("the request body is malformed"))
		return
	}
	credentials, failure := readClientCredentials(r)
	if failure != nil {
		writeOAuthError(w, r, c.challenge, failure)
		return
	}
	rawToken, failure := requiredParam(r.PostForm, "token")
	if failure != nil {
		writeOAuthError(w, r, c.challenge, failure)
		return
	}
	hint, ok := single(r.PostForm, "token_type_hint")
	if !ok {
		writeOAuthError(w, r, c.challenge, invalidRequest("token_type_hint is repeated"))
		return
	}

	refreshToken := parseRefreshToken(rawToken)
	err := c.service.Revoke(r.Context(), app.RevokeParams{
		Client:        credentials,
		RefreshToken:  refreshToken,
		IsAccessToken: refreshToken == nil && (hint == "access_token" || strings.Count(rawToken, ".") == 2),
	})
	switch {
	case errors.Is(err, app.ErrRevokeInvalidClient):
		writeOAuthError(w, r, c.challenge, invalidClient())
	case errors.Is(err, app.ErrRevokeUnsupportedTokenType):
		writeOAuthError(w, r, c.challenge, &oauthError{http.StatusBadRequest, "unsupported_token_type", "only refresh tokens can be revoked"})
	case err != nil:
		utils.LogError(r.Context(), "revoking a token failed", "error", err)
		writeOAuthError(w, r, c.challenge, serverError())
	default:
		w.WriteHeader(http.StatusOK)
	}
}
