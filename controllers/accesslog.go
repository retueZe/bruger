package controllers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"
)

const (
	healthRoute    = "GET /health"
	unmatchedRoute = "unmatched"

	// nginx logs the same status when the client closes the connection before the response
	statusClientClosedRequest = 499
)

// WithAccessLog takes a mux, because only the mux knows which route a request matched.
func WithAccessLog(mux *http.ServeMux, observe func(route string, status int, duration time.Duration)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		recorder := &statusRecorder{w, http.StatusOK}
		hasFinished := false
		defer func() {
			duration := time.Since(start)
			route := r.Pattern
			if route == "" {
				route = unmatchedRoute
			}
			status := recorder.status
			if !hasFinished {
				status = http.StatusInternalServerError // a panic
			} else if status >= http.StatusInternalServerError && route != healthRoute && hasClientLeft(r) {
				// not for health checks: a probe leaves because the database takes too long
				status = statusClientClosedRequest
			}
			if route != healthRoute {
				slog.InfoContext(r.Context(), "request", "route", route, "method", r.Method, "status", status, "duration_ms", duration.Milliseconds())
			}
			observe(route, status, duration)
		}()
		mux.ServeHTTP(recorder, r)
		hasFinished = true
	})
}

// hasClientLeft is false when the request ran out of time, because that is our fault.
func hasClientLeft(r *http.Request) bool {
	return errors.Is(r.Context().Err(), context.Canceled)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}
