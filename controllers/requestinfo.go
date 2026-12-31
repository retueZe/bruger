package controllers

import (
	"bruger/app"
	"net/http"
	"net/netip"
	"strings"
)

const maxUserAgentSize = 256

func WithRequestInfo(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(app.WithRequestInfo(r.Context(), app.RequestInfo{
			Ip:        clientIp(r),
			UserAgent: truncate(r.UserAgent(), maxUserAgentSize),
		})))
	})
}

// clientIp reads the entry added by our proxy, which is the last one. The client can send any others.
func clientIp(r *http.Request) string {
	forwardedFor := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	ip, err := netip.ParseAddr(strings.TrimSpace(forwardedFor[strings.LastIndex(forwardedFor, ",")+1:]))
	if err != nil {
		return ""
	}
	return ip.Unmap().String()
}

func truncate(s string, size int) string {
	return strings.ToValidUTF8(s[:min(len(s), size)], "")
}
