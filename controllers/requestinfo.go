package controllers

import (
	"bruger/app"
	"bruger/utils"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/netip"
	"strings"
)

const (
	maxUserAgentSize = 256
	requestIdHeader  = "X-Request-Id"
	requestIdSize    = 16
)

func WithRequestInfo(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := requestId(r)
		w.Header().Set(requestIdHeader, id)
		ctx := app.WithRequestInfo(utils.WithRequestId(r.Context(), id), app.RequestInfo{
			Ip:        clientIp(r),
			UserAgent: truncate(r.UserAgent(), maxUserAgentSize),
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requestId is the ID that our proxy gave the request and writes into its own log.
func requestId(r *http.Request) string {
	id := r.Header.Get(requestIdHeader)
	if decoded, err := hex.DecodeString(id); err == nil && len(decoded) == requestIdSize {
		return id
	}
	var random [requestIdSize]byte
	rand.Read(random[:])
	return hex.EncodeToString(random[:])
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
