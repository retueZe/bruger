package utils

import (
	"context"
	"errors"
	"log/slog"
	"os"
)

type requestIdKey struct{}

func WithRequestId(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIdKey{}, id)
}

func RequestId(ctx context.Context) string {
	id, _ := ctx.Value(requestIdKey{}).(string)
	return id
}

// InitLogging makes every log line JSON. Lines logged with the context of a request include its ID.
func InitLogging() {
	slog.SetDefault(slog.New(requestIdHandler{slog.NewJSONHandler(os.Stdout, nil)}))
}

// LogError logs a failure while handling a request. If the client has left, that is what made the work fail, and it isn't
// an error.
func LogError(ctx context.Context, message string, args ...any) {
	level := slog.LevelError
	if errors.Is(ctx.Err(), context.Canceled) {
		level = slog.LevelInfo
	}
	slog.Log(ctx, level, message, args...)
}

type requestIdHandler struct {
	slog.Handler
}

func (h requestIdHandler) Handle(ctx context.Context, record slog.Record) error {
	if id := RequestId(ctx); id != "" {
		record.AddAttrs(slog.String("request_id", id))
	}
	return h.Handler.Handle(ctx, record)
}

func (h requestIdHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return requestIdHandler{h.Handler.WithAttrs(attrs)}
}

func (h requestIdHandler) WithGroup(name string) slog.Handler {
	return requestIdHandler{h.Handler.WithGroup(name)}
}
