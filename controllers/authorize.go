package controllers

import (
	"bruger/app"
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/pages"
	"bruger/ports"
	"bruger/utils"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	maxStateLength = 512
	maxNonceLength = 512

	// grantedScope is the same for every client. Other requested scopes are ignored.
	grantedScope = "openid email"
)

var base64Url = base64.RawURLEncoding.Strict()

type AuthorizeController struct {
	service   *app.AuthorizeService
	telemetry ports.Telemetry
	issuer    string
	rpId      string
	brand     string
}

func NewAuthorizeController(service *app.AuthorizeService, telemetry ports.Telemetry, issuer string, rpId string, brand string) *AuthorizeController {
	return &AuthorizeController{service, telemetry, issuer, rpId, brand}
}

func (c *AuthorizeController) Get(w http.ResponseWriter, r *http.Request) {
	setPageHeaders(w)

	if !isNavigation(r) {
		http.Error(w, "Invalid authorization request: not a page navigation.", http.StatusForbidden)
		return
	}

	params, ok := readAuthorizeParams(w, r)
	if !ok {
		http.Error(w, "Invalid authorization request: the parameters are malformed.", http.StatusBadRequest)
		return
	}

	prologueParams, err := parsePrologueParams(params)
	if err != nil {
		http.Error(w, "Invalid authorization request: "+err.Error()+".", http.StatusBadRequest)
		return
	}
	client, err := c.service.AuthorizePrologue(r.Context(), prologueParams)
	switch {
	case errors.Is(err, app.AuthorizeErrorUnauthorizedClient):
		http.Error(w, "Invalid authorization request: the client is not registered.", http.StatusBadRequest)
		return
	case errors.Is(err, app.AuthorizeErrorInvalidRequestUri):
		http.Error(w, "Invalid authorization request: redirect_uri does not match the client's registered redirect URI.", http.StatusBadRequest)
		return
	case err != nil:
		utils.LogError(r.Context(), "reading the client failed", "error", err)
		renderServerError(w, r)
		return
	}
	redirectUri := client.RedirectUri

	state, ok := single(params, "state")
	if !ok {
		c.redirectError(w, r, redirectUri, "", newFailure(app.AuthorizeErrorInvalidRequest, "state is repeated"))
		return
	}
	bodyParams, failure := parseBodyParams(params, client, state)
	if failure != nil {
		c.redirectError(w, r, redirectUri, state, failure)
		return
	}
	sessionId, challenge, err := c.service.AuthorizeBody(r.Context(), bodyParams)
	if err != nil {
		utils.LogError(r.Context(), "starting a sign-in failed", "error", err)
		c.redirectError(w, r, redirectUri, state, newFailure(app.AuthorizeErrorServerError, ""))
		return
	}

	setSessionCookie(w, sessionId)
	render(w, r, http.StatusOK, pages.Authorize(pages.AuthorizeProps{
		Brand:      c.brand,
		ClientName: client.Name,
		RpId:       c.rpId,
		Challenge:  base64Url.EncodeToString(challenge[:]),
	}))
}

// readAuthorizeParams reads the body of a POST request, which OpenID Connect allows besides GET.
func readAuthorizeParams(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if r.Method == http.MethodPost {
		ok := parseForm(w, r)
		return r.PostForm, ok
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	return query, err == nil
}

func isNavigation(r *http.Request) bool {
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" && dest != "document" {
		return false
	}
	return !strings.HasPrefix(r.Header.Get("Sec-Purpose"), "prefetch") && r.Header.Get("Purpose") != "prefetch"
}

func parsePrologueParams(q url.Values) (app.AuthorizePrologueParams, error) {
	rawClientId, ok := single(q, "client_id")
	if !ok {
		return app.AuthorizePrologueParams{}, errors.New("client_id is repeated")
	}
	if rawClientId == "" {
		return app.AuthorizePrologueParams{}, errors.New("client_id is missing")
	}
	clientId, ok := parseClientId(rawClientId)
	if !ok {
		return app.AuthorizePrologueParams{}, errors.New("client_id is malformed")
	}

	rawRedirectUri, ok := single(q, "redirect_uri")
	if !ok {
		return app.AuthorizePrologueParams{}, errors.New("redirect_uri is repeated")
	}
	if rawRedirectUri == "" {
		return app.AuthorizePrologueParams{}, errors.New("redirect_uri is missing")
	}

	return app.AuthorizePrologueParams{
		ClientId:    clientId,
		RedirectUri: rawRedirectUri,
	}, nil
}

func parseBodyParams(q url.Values, client *entities.Client, state string) (app.AuthorizeBodyParams, *authorizeFailure) {
	if len(state) > maxStateLength {
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "state is too long")
	}

	// the values inside a request object would override the other parameters, so it can't be ignored
	if q.Get("request") != "" {
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorRequestNotSupported, "")
	}
	if q.Get("request_uri") != "" {
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorRequestUriNotSupported, "")
	}

	responseType, ok := single(q, "response_type")
	switch {
	case !ok:
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "response_type is repeated")
	case responseType == "":
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "response_type is missing")
	case responseType != "code":
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorUnsupportedResponseType, "only response_type=code is supported")
	}

	scope, ok := single(q, "scope")
	switch {
	case !ok:
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "scope is repeated")
	case !slices.Contains(strings.Fields(scope), "openid"):
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidScope, "scope must include openid")
	case !slices.Contains(strings.Fields(scope), "email"):
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidScope, "scope must include email")
	}

	rawCodeChallenge, ok := single(q, "code_challenge")
	switch {
	case !ok:
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "code_challenge is repeated")
	case rawCodeChallenge == "":
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "code_challenge is required")
	}
	codeChallengeMethod, ok := single(q, "code_challenge_method")
	switch {
	case !ok:
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "code_challenge_method is repeated")
	case codeChallengeMethod != "S256":
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "code_challenge_method must be S256")
	}
	codeChallenge, ok := parseCodeChallenge(rawCodeChallenge)
	if !ok {
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "code_challenge is malformed")
	}

	nonce, ok := single(q, "nonce")
	switch {
	case !ok:
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "nonce is repeated")
	case len(nonce) > maxNonceLength:
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "nonce is too long")
	}

	prompt, ok := single(q, "prompt")
	if !ok {
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "prompt is repeated")
	}
	if prompts := strings.Split(prompt, " "); slices.Contains(prompts, "none") {
		if len(prompts) > 1 {
			return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorInvalidRequest, "prompt=none cannot be combined with other values")
		}
		return app.AuthorizeBodyParams{}, newFailure(app.AuthorizeErrorLoginRequired, "every sign-in requires a passkey")
	}

	return app.AuthorizeBodyParams{
		Client:        client,
		State:         state,
		Nonce:         nonce,
		CodeChallenge: codeChallenge,
	}, nil
}

type authorizeFailure struct {
	code        error
	description string
}

func newFailure(code error, description string) *authorizeFailure {
	return &authorizeFailure{code, description}
}

func (c *AuthorizeController) redirectError(w http.ResponseWriter, r *http.Request, redirectUri string, state string, f *authorizeFailure) {
	query := url.Values{"error": {f.code.Error()}, "iss": {c.issuer}}
	if f.description != "" {
		query.Set("error_description", f.description)
	}
	if state != "" {
		query.Set("state", state)
	}
	location, err := withQuery(redirectUri, query)
	if err != nil {
		slog.ErrorContext(r.Context(), "parsing a registered redirect URI failed", "error", err)
		renderServerError(w, r)
		return
	}
	if !hasClientLeft(r) {
		c.telemetry.AuthorizeRequestFailed(f.code.Error())
	}
	http.Redirect(w, r, location, http.StatusSeeOther)
}

func single(q url.Values, key string) (value string, ok bool) {
	switch v := q[key]; len(v) {
	case 0:
		return "", true
	case 1:
		return v[0], true
	default:
		return "", false
	}
}

func parseClientId(s string) (valueobjects.ClientId, bool) {
	var id valueobjects.ClientId
	ok := decodeFixed(s, id[:])
	return id, ok
}

func parseRandomToken(s string) (valueobjects.RandomToken, bool) {
	var token valueobjects.RandomToken
	ok := decodeFixed(s, token[:])
	return token, ok
}

func parseCodeChallenge(s string) (valueobjects.Sha256Hash, bool) {
	var digest valueobjects.Sha256Hash
	ok := decodeFixed(s, digest[:])
	return digest, ok
}
