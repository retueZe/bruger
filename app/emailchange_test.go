package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"crypto/sha256"
	"testing"
	"time"
)

func (e *testEnv) emailChangeService() *EmailChangeService {
	return NewEmailChangeService(e.db, e.random, e.clock, e.verifier, e.limiter(), e.emails, time.Hour, testUndoTtl)
}

func (e *testEnv) emailChangeParams(passkey *testPasskey, newEmail string) RequestEmailChangeParams {
	id := e.addAccountSession(passkey)
	return RequestEmailChangeParams{id, passkey.assert(e.accountChallenge(id)), newEmail}
}

func TestRequestEmailChange(t *testing.T) {
	e := newTestEnv(t)
	user := e.addUser("ann@bruger.test")
	passkey := e.addPasskey(user)
	passkey.signCount = 3
	e.addEmailChange(user, "typo@bruger.test")
	params := e.emailChangeParams(passkey, "New@bruger.test")
	e.failWrites(1)
	service := e.emailChangeService()
	checkError(t, service.Request(t.Context(), params), nil)
	checkEqual(t, "budget", service.limiter.budget.Available(), 0)
	code := e.emailCode()
	change := entities.EmailChange{
		UserId:     user.Id,
		HashedCode: sha256.Sum256(code[:]),
		NewEmail:   "New@bruger.test",
		CreatedAt:  testNow,
		ExpiresAt:  testNow.Add(time.Hour),
	}
	checkEqual(t, "changes", e.db.emailChanges, map[valueobjects.UserId]entities.EmailChange{user.Id: change})
	e.checkEmail("New@bruger.test", "Confirm your new email")
	checkEqual(t, "end of the email", e.email().ExpiresAt, &change.ExpiresAt)
	checkEqual(t, "windows", len(e.db.windows), len(testEmailLimits))
	checkEqual(t, "sign count", e.db.credentials[string(passkey.id)].SignCount, 3)
	checkEqual(t, "user", e.db.users[user.Id], *user)
	checkError(t, e.emailChangeService().Request(t.Context(), params), ErrPasskeyChallengeMismatch)
}

func TestRequestEmailChangeErrors(t *testing.T) {
	restrictedUntil := testNow.Add(1)
	tests := []struct {
		name   string
		change func(e *testEnv, passkey *testPasskey, p *RequestEmailChangeParams)
		want   error
	}{
		{"invalid email", func(e *testEnv, passkey *testPasskey, p *RequestEmailChangeParams) { p.NewEmail = "new" }, ErrEmailInvalid},
		{"unknown session", func(e *testEnv, passkey *testPasskey, p *RequestEmailChangeParams) { p.SessionId[0]++ }, ErrAccountSessionNotFound},
		{"not confirmed", func(e *testEnv, passkey *testPasskey, p *RequestEmailChangeParams) {
			p.Assertion.Signature = nil
		}, ErrPasskeyInvalidSignature},
		{"with a new passkey", func(e *testEnv, passkey *testPasskey, p *RequestEmailChangeParams) {
			e.updateCredential(passkey.id, func(c *entities.Credential) { c.RestrictedUntil = &restrictedUntil })
		}, ErrAccountPasskeyRestricted},
		{"same email", func(e *testEnv, passkey *testPasskey, p *RequestEmailChangeParams) { p.NewEmail = "ANN@bruger.test" }, ErrEmailChangeSameEmail},
		{"too many emails", func(e *testEnv, passkey *testPasskey, p *RequestEmailChangeParams) {
			window := entities.NewEmailVerificationWindow(sha256.Sum256([]byte("new@bruger.test")), time.Hour, testNow)
			window.SendCount = 2
			e.db.windows[fakeWindowKey{window.HashedRecipient, time.Hour, window.Start.UnixNano()}] = *window
		}, ErrEmailRecipientLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			passkey := e.addPasskey(e.addUser("ann@bruger.test"))
			params := e.emailChangeParams(passkey, "new@bruger.test")
			tt.change(e, passkey, &params)
			service := e.emailChangeService()
			checkError(t, service.Request(t.Context(), params), tt.want)
			checkEqual(t, "changes", len(e.db.emailChanges), 0)
			checkEqual(t, "emails", len(e.db.outbox), 0)
			checkEqual(t, "budget", service.limiter.budget.Available(), 1)
		})
	}
	t.Run("no budget", func(t *testing.T) {
		e := newTestEnv(t)
		params := e.emailChangeParams(e.addPasskey(e.addUser("ann@bruger.test")), "new@bruger.test")
		service := e.emailChangeService()
		checkError(t, service.limiter.take(t.Context()), nil)
		checkError(t, service.Request(t.Context(), params), ErrEmailUnavailable)
		checkEqual(t, "budget", service.limiter.budget.Available(), 0)
	})
	testBrokenDb(t, func(e *testEnv) func() error {
		params := e.emailChangeParams(e.addPasskey(e.addUser("ann@bruger.test")), "new@bruger.test")
		return func() error { return e.emailChangeService().Request(t.Context(), params) }
	})
}

func TestConfirmEmailChange(t *testing.T) {
	for _, newEmail := range []string{"new@bruger.test", "ANN@bruger.test"} {
		t.Run(newEmail, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			passkey := e.addPasskey(user)
			id := e.addAccountSession(passkey)
			code, _ := e.addEmailChange(user, newEmail)
			_, own := e.addUndo(user, newEmail) // reserves the address only for others
			e.clock.now = testNow.Add(time.Minute)
			e.failWrites(1)
			checkError(t, e.emailChangeService().Confirm(t.Context(), &id, code), nil)

			checkEqual(t, "email", e.db.users[user.Id].Email, newEmail)
			checkEqual(t, "changes", len(e.db.emailChanges), 0)
			undoCode := e.emailCode()
			hashedCode := valueobjects.Sha256Hash(sha256.Sum256(undoCode[:]))
			checkEqual(t, "undo links", e.db.undos, map[valueobjects.Sha256Hash]entities.AccountUndo{
				own.HashedCode: *own,
				hashedCode: {
					HashedCode: hashedCode, UserId: user.Id, Email: "ann@bruger.test",
					CreatedAt: e.clock.now, ExpiresAt: e.clock.now.Add(testUndoTtl),
				},
			})
			e.checkEmail("ann@bruger.test", "The email of your Bruger account was changed")
			checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
				Id: e.db.events[0].Id, UserId: user.Id, Type: valueobjects.SecurityEventEmailChanged, CreatedAt: e.clock.now,
			}})
			checkError(t, e.emailChangeService().Confirm(t.Context(), &id, code), ErrEmailChangeNotFound)
		})
	}
}

func TestConfirmEmailChangeErrors(t *testing.T) {
	type sessionId = valueobjects.AccountSessionId
	takeEmail := func(e *testEnv) { e.addUser("NEW@bruger.test") }
	reserveEmail := func(e *testEnv) { e.addUndo(e.addUser("bob@bruger.test"), "NEW@bruger.test") }
	tests := []struct {
		name    string
		prepare func(e *testEnv, id **sessionId)
		want    error
	}{
		{"unknown link", func(e *testEnv, id **sessionId) { clear(e.db.emailChanges) }, ErrEmailChangeNotFound},
		{"expired link", func(e *testEnv, id **sessionId) { e.clock.now = testNow.Add(time.Hour + 1) }, ErrEmailChangeExpired},
		{"signed out", func(e *testEnv, id **sessionId) { *id = nil }, ErrAccountSessionNotFound},
		{"unknown session", func(e *testEnv, id **sessionId) { *id = &sessionId{} }, ErrAccountSessionNotFound},
		{"another account", func(e *testEnv, id **sessionId) {
			other := e.addAccountSession(e.addPasskey(e.addUser("bob@bruger.test")))
			*id = &other
		}, ErrEmailChangeOtherAccount},
		{"email taken", func(e *testEnv, id **sessionId) { takeEmail(e) }, ErrEmailChangeEmailTaken},
		{"email reserved", func(e *testEnv, id **sessionId) { reserveEmail(e) }, ErrEmailChangeEmailTaken},
		{"email taken in the meantime", func(e *testEnv, id **sessionId) {
			e.beforeWrite(func() { takeEmail(e) })
		}, ErrEmailChangeEmailTaken},
		{"link opened twice at once", func(e *testEnv, id **sessionId) {
			e.beforeWrite(func() { clear(e.db.emailChanges) })
		}, ErrEmailChangeNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			accountSessionId := e.addAccountSession(e.addPasskey(user))
			id := &accountSessionId
			code, _ := e.addEmailChange(user, "new@bruger.test")
			tt.prepare(e, &id)
			checkError(t, e.emailChangeService().Confirm(t.Context(), id, code), tt.want)
			checkEqual(t, "user", e.db.users[user.Id], *user)
			checkEqual(t, "emails", len(e.db.outbox), 0)
			checkEqual(t, "events", len(e.db.events), 0)
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		user := e.addUser("ann@bruger.test")
		id := e.addAccountSession(e.addPasskey(user))
		code, _ := e.addEmailChange(user, "new@bruger.test")
		return func() error { return e.emailChangeService().Confirm(t.Context(), &id, code) }
	})
}
