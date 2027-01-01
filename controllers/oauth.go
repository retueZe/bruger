package controllers

import (
	"bruger/app"
	"bruger/domain/valueobjects"
	"bruger/utils"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
)

type oauthError struct {
	status      int
	code        string
	description string
}

func invalidRequest(description string) *oauthError {
	return &oauthError{http.StatusBadRequest, "invalid_request", description}
}

func invalidClient() *oauthError {
	return &oauthError{http.StatusUnauthorized, "invalid_client", "Client authentication failed."}
}

func invalidToken() *oauthError {
	return &oauthError{http.StatusUnauthorized, "invalid_token", "The access token is invalid or expired."}
}

func missingToken() *oauthError {
	return &oauthError{status: http.StatusUnauthorized}
}

func serverError() *oauthError {
	return &oauthError{http.StatusInternalServerError, "server_error", ""}
}

func setTokenHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
}

func basicChallenge(realm string) string {
	return "Basic realm=" + quotedString(realm)
}

func bearerChallenge(realm string) string {
	return "Bearer realm=" + quotedString(realm)
}

func quotedString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func writeOAuthError(w http.ResponseWriter, r *http.Request, challenge string, e *oauthError) {
	if e.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	writeErrorBody(w, r, e)
}

func writeBearerError(w http.ResponseWriter, r *http.Request, challenge string, e *oauthError) {
	if e.code == "" {
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(e.status)
		return
	}
	if e.status < http.StatusInternalServerError {
		challenge += `, error="` + e.code + `"`
		if e.description != "" {
			challenge += ", error_description=" + quotedString(e.description)
		}
		w.Header().Set("WWW-Authenticate", challenge)
	}
	writeErrorBody(w, r, e)
}

func writeErrorBody(w http.ResponseWriter, r *http.Request, e *oauthError) {
	writeJson(w, r, e.status, struct {
		Error       string `json:"error"`
		Description string `json:"error_description,omitempty"`
	}{e.code, e.description})
}

// logOAuthFailure logs the real reason, because the client gets a vague one.
func logOAuthFailure(r *http.Request, action string, failure *oauthError, err error, attrs ...any) {
	attrs = append(attrs, "error", err)
	if failure.status >= http.StatusInternalServerError {
		utils.LogError(r.Context(), action+" failed", attrs...)
	} else {
		slog.InfoContext(r.Context(), action+" failed", attrs...)
	}
}

func writeJson(w http.ResponseWriter, r *http.Request, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		utils.LogError(r.Context(), "writing JSON failed", "error", err)
	}
}

func requiredParam(form url.Values, name string) (string, *oauthError) {
	value, ok := single(form, name)
	switch {
	case !ok:
		return "", invalidRequest(name + " is repeated")
	case value == "":
		return "", invalidRequest(name + " is missing")
	default:
		return value, nil
	}
}

func readClientCredentials(r *http.Request) (app.ClientCredentials, *oauthError) {
	formId, idOk := single(r.PostForm, "client_id")
	formSecret, secretOk := single(r.PostForm, "client_secret")
	if !idOk || !secretOk {
		return app.ClientCredentials{}, invalidRequest("client credentials are repeated")
	}
	rawId, secret := formId, formSecret
	if r.Header.Get("Authorization") != "" {
		basicId, basicSecret, ok := r.BasicAuth()
		if !ok {
			return app.ClientCredentials{}, invalidClient()
		}
		if formSecret != "" {
			return app.ClientCredentials{}, invalidRequest("use only one client authentication method")
		}
		decodedId, idErr := url.QueryUnescape(basicId)
		decodedSecret, secretErr := url.QueryUnescape(basicSecret)
		if idErr != nil || secretErr != nil {
			return app.ClientCredentials{}, invalidClient()
		}
		if formId != "" && formId != decodedId {
			return app.ClientCredentials{}, invalidRequest("client_id does not match the authenticated client")
		}
		rawId, secret = decodedId, decodedSecret
	}
	if rawId == "" || secret == "" {
		return app.ClientCredentials{}, invalidClient()
	}
	clientId, ok := parseClientId(rawId)
	if !ok {
		return app.ClientCredentials{}, invalidClient()
	}
	return app.ClientCredentials{ClientId: clientId, Secret: secret}, nil
}

func readBearerToken(r *http.Request) (string, *oauthError) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", missingToken()
	}
	if len(values) > 1 {
		return "", invalidRequest("the Authorization header is repeated")
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", missingToken()
	}
	token = strings.TrimLeft(token, " ")
	if token == "" {
		return "", invalidRequest("the access token is missing")
	}
	return token, nil
}

func parseRefreshToken(s string) *valueobjects.RandomToken {
	token, ok := parseRandomToken(s)
	if !ok {
		return nil
	}
	return &token
}
