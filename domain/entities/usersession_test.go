package entities

import (
	"testing"
	"time"
)

func TestUserSessionNextExpiresAt(t *testing.T) {
	const idle, longest = 30 * 24 * time.Hour, 90 * 24 * time.Hour
	session := UserSession{CreatedAt: testNow}
	tests := []struct {
		name string
		now  time.Time
		want time.Time
	}{
		{"new session", testNow, testNow.Add(idle)},
		{"used later", testNow.Add(10 * 24 * time.Hour), testNow.Add(40 * 24 * time.Hour)},
		{"near the longest lifetime", testNow.Add(80 * 24 * time.Hour), testNow.Add(longest)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := session.NextExpiresAt(tt.now, idle, longest); !got.Equal(tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
