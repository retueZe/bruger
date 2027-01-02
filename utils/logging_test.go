package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"
)

func captureLog(t *testing.T) func() map[string]any {
	t.Helper()
	var buffer bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(requestIdHandler{slog.NewJSONHandler(&buffer, nil)}))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return func() map[string]any {
		t.Helper()
		var line map[string]any
		if err := json.Unmarshal(buffer.Bytes(), &line); err != nil {
			t.Fatalf("log %q: %v", buffer.String(), err)
		}
		buffer.Reset()
		return line
	}
}

func TestLogLinesIncludeTheRequestId(t *testing.T) {
	readLine := captureLog(t)
	ctx := WithRequestId(context.Background(), "abc")

	slog.InfoContext(ctx, "message")
	if line := readLine(); line["request_id"] != "abc" {
		t.Errorf("got %v", line)
	}
	slog.With("key", "value").InfoContext(ctx, "message")
	if line := readLine(); line["request_id"] != "abc" || line["key"] != "value" {
		t.Errorf("with attributes: got %v", line)
	}
	slog.Default().WithGroup("group").InfoContext(ctx, "message")
	if group, _ := readLine()["group"].(map[string]any); group["request_id"] != "abc" {
		t.Errorf("with a group: got %v", group)
	}
	slog.Info("message")
	if line := readLine(); line["request_id"] != nil {
		t.Errorf("outside a request: got %v", line)
	}
}

func TestLogErrorLevel(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	timedOut, stop := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer stop()
	tests := []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"still waiting", context.Background(), "ERROR"},
		{"the client has left", cancelled, "INFO"},
		{"we were too slow", timedOut, "ERROR"},
	}
	readLine := captureLog(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			LogError(tt.ctx, "failed", "key", "value")
			if line := readLine(); line["level"] != tt.want || line["msg"] != "failed" || line["key"] != "value" {
				t.Errorf("got %v, want level %s", line, tt.want)
			}
		})
	}
}
