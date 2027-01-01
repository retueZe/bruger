package controllers

import (
	"bruger/app"
	"bruger/ports"
	"bruger/utils"
	"errors"
	"net/http"
	"net/url"
)

type TokenController struct {
	service   *app.TokenService
	telemetry ports.Telemetry
	challenge string
}

func NewTokenController(service *app.TokenService, telemetry ports.Telemetry, realm string) *TokenController {
	return &TokenController{service, telemetry, basicChallenge(realm)}
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IdToken      string `json:"id_token"`
	Scope        string `json:"scope"`
}

func (c *TokenController) Post(w http.ResponseWriter, r *http.Request) {
	setTokenHeaders(w)

	if !parseForm(w, r) {
		c.fail(w, r, invalidRequest("the request body is malformed"))
		return
	}
	credentials, failure := readClientCredentials(r)
	if failure != nil {
		c.fail(w, r, failure)
		return
	}
	grantType, failure := requiredParam(r.PostForm, "grant_type")
	if failure != nil {
		c.fail(w, r, failure)
		return
	}

	var tokens *app.TokenSet
	var err error
	switch grantType {
	case "authorization_code":
		var p app.ExchangeCodeParams
		if p, failure = parseExchangeCodeParams(r.PostForm, credentials); failure != nil {
			c.fail(w, r, failure)
			return
		}
		tokens, err = c.service.ExchangeCode(r.Context(), p)
	case "refresh_token":
		rawRefreshToken, failure := requiredParam(r.PostForm, "refresh_token")
		if failure != nil {
			c.fail(w, r, failure)
			return
		}
		tokens, err = c.service.Refresh(r.Context(), app.RefreshParams{
			Client:       credentials,
			RefreshToken: parseRefreshToken(rawRefreshToken),
		})
	default:
		c.fail(w, r, &oauthError{http.StatusBadRequest, "unsupported_grant_type", "only authorization_code and refresh_token are supported"})
		return
	}
	if err != nil {
		failure := tokenFailure(err)
		logOAuthFailure(r, "token request", failure, err, "client_id", base64Url.EncodeToString(credentials.ClientId[:]))
		c.fail(w, r, failure)
		return
	}

	writeJson(w, r, http.StatusOK, tokenResponse{
		AccessToken:  tokens.AccessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(tokens.ExpiresIn.Seconds()),
		RefreshToken: base64Url.EncodeToString(tokens.RefreshToken[:]),
		IdToken:      tokens.IdToken,
		Scope:        grantedScope,
	})
}

func (c *TokenController) fail(w http.ResponseWriter, r *http.Request, failure *oauthError) {
	c.telemetry.TokenRequestFailed(failure.code)
	writeOAuthError(w, r, c.challenge, failure)
}

func parseExchangeCodeParams(form url.Values, credentials app.ClientCredentials) (app.ExchangeCodeParams, *oauthError) {
	rawCode, failure := requiredParam(form, "code")
	if failure != nil {
		return app.ExchangeCodeParams{}, failure
	}
	redirectUri, failure := requiredParam(form, "redirect_uri")
	if failure != nil {
		return app.ExchangeCodeParams{}, failure
	}
	codeVerifier, failure := requiredParam(form, "code_verifier")
	if failure != nil {
		return app.ExchangeCodeParams{}, failure
	}
	p := app.ExchangeCodeParams{
		Client:       credentials,
		RedirectUri:  redirectUri,
		CodeVerifier: codeVerifier,
	}
	if code, ok := parseRandomToken(rawCode); ok {
		p.Code = &code
	}
	return p, nil
}

func tokenFailure(err error) *oauthError {
	switch {
	case errors.Is(err, app.ErrTokenInvalidClient):
		return invalidClient()
	case utils.IsAny(err,
		app.ErrTokenCodeNotFound,
		app.ErrTokenCodeExpired,
		app.ErrTokenCodeRedeemed,
		app.ErrTokenRedirectUriMismatch,
		app.ErrTokenCodeVerifierMismatch,
		app.ErrTokenUserNotFound,
		app.ErrTokenSessionNotFound,
		app.ErrTokenSessionExpired,
	):
		return &oauthError{http.StatusBadRequest, "invalid_grant", "The authorization grant is invalid, expired, or revoked."}
	default:
		return serverError()
	}
}
