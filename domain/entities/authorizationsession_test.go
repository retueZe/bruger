package entities

import (
	"bruger/domain/valueobjects"
	"testing"
)

func TestAuthorizationSessionEmail(t *testing.T) {
	email, userId, code := "ann@example.com", valueobjects.UserId{1}, valueobjects.Sha256Hash{2}
	tests := []struct {
		name         string
		session      AuthorizationSession
		isVerified   bool
		hasEmailCode bool
	}{
		{"new", AuthorizationSession{}, false, false},
		{"email sent", AuthorizationSession{Email: &email, HashedEmailCode: &code}, false, true},
		{"link opened", AuthorizationSession{Email: &email, HashedEmailCode: &code, UserId: &userId}, true, true},
		{"user without an email", AuthorizationSession{UserId: &userId}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.session.IsEmailVerified(); got != tt.isVerified {
				t.Errorf("IsEmailVerified() = %v", got)
			}
			if got := tt.session.CanChangeEmail(); got == tt.isVerified {
				t.Errorf("CanChangeEmail() = %v", got)
			}
			if got := tt.session.HasEmailCode(); got != tt.hasEmailCode {
				t.Errorf("HasEmailCode() = %v", got)
			}
		})
	}
}

func TestAuthorizationSessionEmailCodeAttempts(t *testing.T) {
	session := AuthorizationSession{EmailCodeActivationAttemptCount: 4}
	if session.EmailCodeAttemptsExhausted(5) {
		t.Error("exhausted after 4 of 5 attempts")
	}
	session.EmailCodeActivationAttemptCount++
	if !session.EmailCodeAttemptsExhausted(5) {
		t.Error("not exhausted after 5 of 5 attempts")
	}
}
