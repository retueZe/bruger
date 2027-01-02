package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"testing"
	"time"
)

func (e *testEnv) supportService() *SupportService {
	return NewSupportService(e.db, e.random, e.clock, e.emails)
}

func TestSupportGetAccount(t *testing.T) {
	e := newTestEnv(t)
	user := e.addUser("ann@bruger.test")
	passkey := e.addPasskey(user)
	e.addPasskey(e.addUser("bob@bruger.test"))
	_, change := e.addEmailChange(user, "new@bruger.test")
	event := entities.SecurityEvent{UserId: user.Id, Type: valueobjects.SecurityEventLoginSucceeded, ClientId: &e.client.Id, CreatedAt: testNow}
	e.db.events = []entities.SecurityEvent{event}
	want := &SupportAccount{
		User:          user,
		Credentials:   []entities.Credential{e.db.credentials[string(passkey.id)]},
		Events:        []AccountEvent{{event, "Notes"}},
		PendingChange: change,
		LoadedAt:      testNow,
	}
	byId, err := e.supportService().GetAccount(t.Context(), user.Id)
	checkError(t, err, nil)
	checkEqual(t, "by ID", byId, want)
	byEmail, err := e.supportService().GetAccountByEmail(t.Context(), "Ann@bruger.test")
	checkError(t, err, nil)
	checkEqual(t, "by email", byEmail, want)

	_, err = e.supportService().GetAccount(t.Context(), valueobjects.UserId{9})
	checkError(t, err, ErrSupportAccountNotFound)
	_, err = e.supportService().GetAccountByEmail(t.Context(), "eve@bruger.test")
	checkError(t, err, ErrSupportAccountNotFound)
}

func TestSupportGetAccountWithBrokenDb(t *testing.T) {
	testBrokenDb(t, func(e *testEnv) func() error {
		user := e.addUser("ann@bruger.test")
		return func() error {
			account, err := e.supportService().GetAccount(t.Context(), user.Id)
			if err == nil && e.db.brokenCall <= len(e.db.calls) {
				checkError(t, account.EventsError, errFakeDb)
			}
			return err
		}
	}, "SecurityEvent.ListLatestByUser")
	testBrokenDb(t, func(e *testEnv) func() error {
		e.addUser("ann@bruger.test")
		return func() error {
			_, err := e.supportService().GetAccountByEmail(t.Context(), "ann@bruger.test")
			return err
		}
	}, "SecurityEvent.ListLatestByUser")
}

func TestResetPasskeys(t *testing.T) {
	e := newTestEnv(t)
	user, other := e.addUser("ann@bruger.test"), e.addUser("bob@bruger.test")
	passkey, otherPasskey := e.addPasskey(user), e.addPasskey(other)
	e.addPasskey(user)
	e.addUserSession(passkey)
	e.addAccountSession(passkey)
	e.addEmailChange(user, "new@bruger.test")
	_, sameEmail := e.addUndo(user, "Ann@bruger.test")
	_, previousEmail := e.addUndo(user, "old@bruger.test")
	e.clock.now = testNow.Add(time.Minute)
	e.failWrites(1)
	checkError(t, e.supportService().ResetPasskeys(t.Context(), user.Id, "ann@bruger.test"), nil)

	checkEqual(t, "passkeys", e.db.credentials, map[string]entities.Credential{
		string(otherPasskey.id): e.db.credentials[string(otherPasskey.id)],
	})
	checkEqual(t, "sessions", len(e.db.userSessions)+len(e.db.accountSessions), 0)
	checkEqual(t, "pending changes", len(e.db.emailChanges), 0)
	checkEqual(t, "undone at", e.db.users[user.Id].UndoneAt, &e.clock.now)
	if e.hasUndo(sameEmail) || !e.hasUndo(previousEmail) {
		t.Errorf("got undo links %+v, want only the one to the previous address", e.db.undos)
	}
	checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
		Id: e.db.events[0].Id, UserId: user.Id, Type: valueobjects.SecurityEventPasskeysReset, CreatedAt: e.clock.now,
	}})
	e.checkEmail("ann@bruger.test", "All passkeys of your Bruger account were removed")
}

func TestResetPasskeysErrors(t *testing.T) {
	changeEmail := func(e *testEnv) {
		for id := range e.db.users {
			e.updateUser(id, func(u *entities.User) { u.Email = "eve@bruger.test" })
		}
	}
	tests := []struct {
		name    string
		prepare func(e *testEnv)
		want    error
	}{
		{"deleted user", func(e *testEnv) { clear(e.db.users) }, ErrSupportAccountNotFound},
		{"email changed", changeEmail, ErrSupportEmailChanged},
		{"email changed in the meantime", func(e *testEnv) {
			e.beforeWrite(func() { changeEmail(e) })
		}, ErrSupportEmailChanged},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			passkey := e.addPasskey(user)
			tt.prepare(e)
			checkError(t, e.supportService().ResetPasskeys(t.Context(), user.Id, "ann@bruger.test"), tt.want)
			if !e.hasPasskey(passkey) || len(e.db.events) != 0 || len(e.db.outbox) != 0 {
				t.Errorf("got %+v, want no change", e.db.fakeState)
			}
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		user := e.addUser("ann@bruger.test")
		return func() error { return e.supportService().ResetPasskeys(t.Context(), user.Id, user.Email) }
	})
}
