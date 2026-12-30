package controllers

import (
	"bruger/domain/valueobjects"
	"log"
	"net/http"
	"net/url"

	"github.com/a-h/templ"
)

const (
	authorizationSessionCookie = "__Host-authorization_session"
	accountSessionCookie       = "__Host-account_session"
	accountVerifierCookie      = "__Host-account_code_verifier"
	maxFormSize                = 64 << 10
)

func setPageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
}

func render(w http.ResponseWriter, r *http.Request, status int, component templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := component.Render(r.Context(), w); err != nil {
		log.Printf("render: %v", err)
	}
}

func parseForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormSize)
	return r.ParseForm() == nil
}

func setSessionCookie(w http.ResponseWriter, sessionId valueobjects.AuthorizationSessionId) {
	setCookie(w, authorizationSessionCookie, base64Url.EncodeToString(sessionId[:]))
}

func clearSessionCookie(w http.ResponseWriter) {
	clearCookie(w, authorizationSessionCookie)
}

func setCookie(w http.ResponseWriter, name string, value string) {
	http.SetCookie(w, hostCookie(name, value, 0))
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, hostCookie(name, "", -1))
}

func hostCookie(name string, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

func readSessionId(r *http.Request) (valueobjects.AuthorizationSessionId, bool) {
	var sessionId valueobjects.AuthorizationSessionId
	cookie, err := r.Cookie(authorizationSessionCookie)
	if err != nil {
		return sessionId, false
	}
	ok := decodeFixed(cookie.Value, sessionId[:])
	return sessionId, ok
}

func decodeFixed(s string, dst []byte) bool {
	if len(s) != base64Url.EncodedLen(len(dst)) {
		return false
	}
	n, err := base64Url.Decode(dst, []byte(s))
	return err == nil && n == len(dst)
}

func withQuery(rawUri string, values url.Values) (string, error) {
	u, err := url.Parse(rawUri)
	if err != nil {
		return "", err
	}
	query := u.Query()
	for key, value := range values {
		query[key] = value
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}
