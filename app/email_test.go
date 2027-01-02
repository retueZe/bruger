package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"crypto/sha256"
	"testing"
	"time"
)

var testEmailLimits = []EmailVerificationLimit{{time.Hour, 2}, {24 * time.Hour, 3}}

// limiter has a budget of one email per minute.
func (e *testEnv) limiter() *VerificationLimiter {
	return NewVerificationLimiter(utils.NewTokenBucket(1, time.Minute, e.clock.Now), e.clock, e.telemetry, testEmailLimits)
}

func (e *testEnv) emailService() *EmailService {
	return NewEmailService(e.db, e.random, e.clock, e.limiter(), e.emails)
}

func TestSetEmail(t *testing.T) {
	e := newTestEnv(t)
	id, before := e.addAuthorizationSession("", nil)
	e.clock.now = testNow.Add(time.Minute)
	e.failWrites(1)
	service := e.emailService()
	checkError(t, service.Set(t.Context(), id, "Ann+1@bruger.test"), nil)
	checkEqual(t, "budget", service.limiter.budget.Available(), 0)

	code := e.emailCode()
	want := *before
	email, hashedCode := "Ann+1@bruger.test", valueobjects.Sha256Hash(sha256.Sum256(code[:]))
	want.Email, want.HashedEmailCode = &email, &hashedCode
	checkEqual(t, "session", e.db.authorizationSessions[before.HashedId], want)
	e.checkEmail("Ann+1@bruger.test", "Verify your email")
	checkEqual(t, "end of the email", e.email().ExpiresAt, &before.ExpiresAt)

	hashedRecipient := valueobjects.Sha256Hash(sha256.Sum256([]byte("ann@bruger.test")))
	for _, limit := range testEmailLimits {
		window := entities.NewEmailVerificationWindow(hashedRecipient, limit.Window, e.clock.now)
		checkEqual(t, "window", e.db.windows[fakeWindowKey{hashedRecipient, limit.Window, window.Start.UnixNano()}], *window)
	}
}

func TestSetAnotherEmail(t *testing.T) {
	e := newTestEnv(t)
	id, session := e.addAuthorizationSession("bob@bruger.test", nil)
	oldCode := valueobjects.Sha256Hash{1}
	e.updateAuthorizationSession(session.HashedId, func(s *entities.AuthorizationSession) {
		s.HashedEmailCode, s.EmailCodeActivationAttemptCount = &oldCode, 5
	})
	checkError(t, e.emailService().Set(t.Context(), id, "ann@bruger.test"), nil)
	got := e.db.authorizationSessions[session.HashedId]
	checkEqual(t, "email", *got.Email, "ann@bruger.test")
	checkEqual(t, "attempts", got.EmailCodeActivationAttemptCount, 0)
	if *got.HashedEmailCode == oldCode {
		t.Error("the old link still works")
	}
}

func TestSetEmailErrors(t *testing.T) {
	tests := []struct {
		name    string
		email   string
		prepare func(e *testEnv, hashedId valueobjects.Sha256Hash)
		want    error
	}{
		{"invalid email", "ann", nil, ErrEmailInvalid},
		{"unknown session", "", func(e *testEnv, hashedId valueobjects.Sha256Hash) {
			clear(e.db.authorizationSessions)
		}, ErrEmailSessionNotFound},
		{"expired session", "", func(e *testEnv, hashedId valueobjects.Sha256Hash) {
			e.clock.now = testNow.Add(15*time.Minute + 1)
		}, ErrEmailSessionExpired},
		{"already verified", "", func(e *testEnv, hashedId valueobjects.Sha256Hash) {
			e.verifySession(hashedId)
		}, ErrEmailForbidden},
		{"verified in the meantime", "", func(e *testEnv, hashedId valueobjects.Sha256Hash) {
			e.beforeWrite(func() { e.verifySession(hashedId) })
		}, ErrEmailForbidden},
		{"too many conflicts", "", func(e *testEnv, hashedId valueobjects.Sha256Hash) {
			e.failWrites(5)
		}, ports.ErrTransactionOutOfRetries},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			id, session := e.addAuthorizationSession("bob@bruger.test", nil)
			service := e.emailService()
			if tt.prepare != nil {
				tt.prepare(e, session.HashedId)
			}
			email := tt.email
			if email == "" {
				email = "ann@bruger.test"
			}
			checkError(t, service.Set(t.Context(), id, email), tt.want)
			checkEqual(t, "emails", len(e.db.outbox), 0)
			checkEqual(t, "windows", len(e.db.windows), 0)
			checkEqual(t, "budget", service.limiter.budget.Available(), 1)
		})
	}
	t.Run("no budget", func(t *testing.T) {
		e := newTestEnv(t)
		id, _ := e.addAuthorizationSession("", nil)
		service := e.emailService()
		checkError(t, service.limiter.take(t.Context()), nil)
		checkError(t, service.Set(t.Context(), id, "ann@bruger.test"), ErrEmailUnavailable)
		checkEqual(t, "budget", service.limiter.budget.Available(), 0)
	})
	testBrokenDb(t, func(e *testEnv) func() error {
		id, _ := e.addAuthorizationSession("", nil)
		return func() error { return e.emailService().Set(t.Context(), id, "ann@bruger.test") }
	})
}

func (e *testEnv) verifySession(hashedId valueobjects.Sha256Hash) {
	e.updateAuthorizationSession(hashedId, func(s *entities.AuthorizationSession) { s.UserId = &valueobjects.UserId{1} })
}
