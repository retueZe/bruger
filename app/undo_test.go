package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"testing"
	"time"
)

func (e *testEnv) undoService() *UndoService {
	return NewUndoService(e.db, e.random, e.clock, e.emails)
}

func TestUndo(t *testing.T) {
	for _, currentEmail := range []string{"eve@bruger.test", "ANN@bruger.test"} {
		t.Run(currentEmail, func(t *testing.T) {
			e := newTestEnv(t)
			user, other := e.addUser(currentEmail), e.addUser("bob@bruger.test")
			passkey, otherPasskey := e.addPasskey(user), e.addPasskey(other)
			e.addUserSession(passkey)
			e.addAccountSession(passkey)
			e.addEmailChange(user, "eve2@bruger.test")
			e.addEmailChange(other, "bob2@bruger.test")
			undoAt := func(age time.Duration, user *entities.User, email string) (valueobjects.RandomToken, *entities.AccountUndo) {
				e.clock.now = testNow.Add(-age)
				return e.addUndo(user, email)
			}
			_, older := undoAt(4*time.Hour, user, "first@bruger.test")
			_, olderToSameEmail := undoAt(3*time.Hour, user, "Ann@bruger.test")
			code, undo := undoAt(2*time.Hour, user, "ann@bruger.test")
			_, newer := undoAt(time.Hour, user, "eve@bruger.test")
			_, others := undoAt(time.Hour, other, "bob1@bruger.test")
			e.clock.now = testNow

			e.failWrites(1)
			checkError(t, e.undoService().Undo(t.Context(), code), nil)
			got := e.db.users[user.Id]
			checkEqual(t, "email", got.Email, "ann@bruger.test")
			checkEqual(t, "undone at", got.UndoneAt, &testNow)
			if e.hasPasskey(passkey) || !e.hasPasskey(otherPasskey) {
				t.Errorf("got passkeys %+v", e.db.credentials)
			}
			checkEqual(t, "sessions", len(e.db.userSessions)+len(e.db.accountSessions), 0)
			for name, link := range map[string]struct {
				undo *entities.AccountUndo
				want bool
			}{
				"older":             {older, true},
				"older, same email": {olderToSameEmail, false},
				"used":              {undo, false},
				"newer":             {newer, false},
				"someone else's":    {others, true},
			} {
				if e.hasUndo(link.undo) != link.want {
					t.Errorf("%s link: got kept: %v, want %v", name, !link.want, link.want)
				}
			}
			if _, ok := e.db.emailChanges[user.Id]; ok || len(e.db.emailChanges) != 1 {
				t.Errorf("got email changes %+v", e.db.emailChanges)
			}
			checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
				Id: e.db.events[0].Id, UserId: user.Id, Type: valueobjects.SecurityEventAccountChangesUndone, CreatedAt: testNow,
			}})
			if currentEmail == "ANN@bruger.test" {
				checkEqual(t, "emails", len(e.db.outbox), 0)
			} else {
				e.checkEmail("eve@bruger.test", "The changes to your Bruger account were undone")
			}
			checkError(t, e.undoService().Undo(t.Context(), code), ErrUndoNotFound)
		})
	}
}

func TestUndoErrors(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(e *testEnv, undo *entities.AccountUndo)
		want    error
	}{
		{"unknown link", func(e *testEnv, undo *entities.AccountUndo) { clear(e.db.undos) }, ErrUndoNotFound},
		{"expired link", func(e *testEnv, undo *entities.AccountUndo) { e.clock.now = undo.ExpiresAt.Add(1) }, ErrUndoExpired},
		{"deleted user", func(e *testEnv, undo *entities.AccountUndo) { clear(e.db.users) }, ErrUndoNotFound},
		{"link opened twice at once", func(e *testEnv, undo *entities.AccountUndo) {
			e.beforeWrite(func() { clear(e.db.undos) })
		}, ErrUndoNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("eve@bruger.test")
			passkey := e.addPasskey(user)
			code, undo := e.addUndo(user, "ann@bruger.test")
			tt.prepare(e, undo)
			checkError(t, e.undoService().Undo(t.Context(), code), tt.want)
			if !e.hasPasskey(passkey) || len(e.db.events) != 0 || len(e.db.outbox) != 0 {
				t.Errorf("got %+v, want no change", e.db.fakeState)
			}
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		code, _ := e.addUndo(e.addUser("eve@bruger.test"), "ann@bruger.test")
		return func() error { return e.undoService().Undo(t.Context(), code) }
	})
}
