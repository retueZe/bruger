package ports

import (
	"testing"
	"time"
)

func TestSendEmailOutboxEventDataIsExpired(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	later := now.Add(time.Nanosecond)
	tests := []struct {
		name      string
		expiresAt *time.Time
		want      bool
	}{
		{"never expires", nil, false},
		{"expires later", &later, false},
		{"expires now", &now, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := SendEmailOutboxEventData{ExpiresAt: tt.expiresAt}
			if got := data.IsExpired(now); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
