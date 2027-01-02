package entities

import (
	"testing"
	"time"
)

var testNow = time.Date(2027, 1, 2, 15, 4, 5, 0, time.UTC)

func TestIsExpired(t *testing.T) {
	entities := map[string]interface{ IsExpired(now time.Time) bool }{
		"account session":       &AccountSession{ExpiresAt: testNow},
		"account undo":          &AccountUndo{ExpiresAt: testNow},
		"authorization code":    &AuthorizationCode{ExpiresAt: testNow},
		"authorization session": &AuthorizationSession{ExpiresAt: testNow},
		"email change":          &EmailChange{ExpiresAt: testNow},
		"user session":          &UserSession{ExpiresAt: testNow},
	}
	for name, entity := range entities {
		t.Run(name, func(t *testing.T) {
			if entity.IsExpired(testNow) {
				t.Error("expired at its last moment")
			}
			if !entity.IsExpired(testNow.Add(time.Nanosecond)) {
				t.Error("not expired after its last moment")
			}
		})
	}
}
