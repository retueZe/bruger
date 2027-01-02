package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

const testMaxAttempts = 3

func (e *testEnv) createService() *CreateService {
	return NewCreateService(e.db, e.random, e.clock, testMaxAttempts)
}

// addEmailSession starts a sign-in whose email has been sent, but not opened.
func (e *testEnv) addEmailSession(email string) (valueobjects.AuthorizationSessionId, valueobjects.RandomToken, *entities.AuthorizationSession) {
	id, session := e.addAuthorizationSession(email, nil)
	code := e.random.GenerateToken()
	hashedCode := valueobjects.Sha256Hash(sha256.Sum256(code[:]))
	session.HashedEmailCode = &hashedCode
	e.db.authorizationSessions[session.HashedId] = *session
	return id, code, session
}

func TestCreateForNewUser(t *testing.T) {
	e := newTestEnv(t)
	id, code, before := e.addEmailSession("ann@bruger.test")
	result, err := e.createService().Create(t.Context(), id, code)
	checkError(t, err, nil)
	if result.UserExists || result.CredentialIds != nil {
		t.Errorf("got %+v, want no user", result)
	}
	saved := e.db.authorizationSessions[before.HashedId]
	checkEqual(t, "session", result.Session, &saved)
	if !saved.IsEmailVerified() || saved.AuthenticatorChallenge == before.AuthenticatorChallenge {
		t.Errorf("got %+v, want a user ID and a new challenge", saved)
	}

	// opening the link again changes nothing
	state := e.db.fakeState.clone()
	e.db.calls = nil
	again, err := e.createService().Create(t.Context(), id, code)
	checkError(t, err, nil)
	checkEqual(t, "second result", again, result)
	checkEqual(t, "state", e.db.fakeState, state)
	checkEqual(t, "transactions", slices.Contains(e.db.calls, "Transact"), false)
}

func TestCreateForExistingUser(t *testing.T) {
	e := newTestEnv(t)
	user := e.addUser("Ann@bruger.test")
	first := e.addPasskey(user)
	e.addPasskey(e.addUser("bob@bruger.test"))
	e.clock.now = testNow.Add(time.Minute)
	second := e.addPasskey(user)
	e.addUndo(user, "ann@bruger.test") // reserves the address for its owner
	id, code, _ := e.addEmailSession("ann@bruger.test")
	result, err := e.createService().Create(t.Context(), id, code)
	checkError(t, err, nil)
	checkEqual(t, "user exists", result.UserExists, true)
	checkEqual(t, "user", *result.Session.UserId, user.Id)
	checkEqual(t, "passkeys", result.CredentialIds, [][]byte{first.id, second.id})
}

func TestCreateOpenedTwiceAtOnce(t *testing.T) {
	e := newTestEnv(t)
	id, code, session := e.addEmailSession("ann@bruger.test")
	var first CreateResult
	e.beforeWrite(func() {
		var err error
		first, err = e.createService().Create(t.Context(), id, code)
		checkError(t, err, nil)
	})
	second, err := e.createService().Create(t.Context(), id, code)
	checkError(t, err, nil)
	checkEqual(t, "result", second, first)
	checkEqual(t, "attempts", e.db.authorizationSessions[session.HashedId].EmailCodeActivationAttemptCount, 0)
}

func TestCreateErrors(t *testing.T) {
	type session = entities.AuthorizationSession
	tests := []struct {
		name         string
		prepare      func(e *testEnv, hashedId valueobjects.Sha256Hash, id *valueobjects.AuthorizationSessionId, code *valueobjects.RandomToken)
		want         error
		wantAttempts uint32
	}{
		{"unknown code", func(e *testEnv, _ valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, code *valueobjects.RandomToken) {
			code[0]++
		}, ErrCreateEmailSessionNotFound, 0},
		{"no email", func(e *testEnv, hashedId valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.updateAuthorizationSession(hashedId, func(s *session) { s.Email = nil })
		}, ErrCreateEmailMissing, 0},
		{"expired", func(e *testEnv, _ valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.clock.now = testNow.Add(15*time.Minute + 1)
		}, ErrCreateEmailSessionExpired, 0},
		{"opened again after it expired", func(e *testEnv, hashedId valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.verifySession(hashedId)
			e.clock.now = testNow.Add(15*time.Minute + 1)
		}, ErrCreateEmailSessionExpired, 0},
		{"opened again without attempts left", func(e *testEnv, hashedId valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.verifySession(hashedId)
			e.updateAuthorizationSession(hashedId, func(s *session) { s.EmailCodeActivationAttemptCount = testMaxAttempts })
		}, ErrCreateEmailCodeActivationAttemptCountLimitExceeded, testMaxAttempts},
		{"no attempts left", func(e *testEnv, hashedId valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.updateAuthorizationSession(hashedId, func(s *session) { s.EmailCodeActivationAttemptCount = testMaxAttempts })
		}, ErrCreateEmailCodeActivationAttemptCountLimitExceeded, testMaxAttempts},
		{"another browser", func(e *testEnv, _ valueobjects.Sha256Hash, id *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			*id = valueobjects.AuthorizationSessionId{}
		}, ErrCreateAuthorizationSessionNotFound, 1},
		{"another session", func(e *testEnv, _ valueobjects.Sha256Hash, id *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			*id, _ = e.addAuthorizationSession("", nil)
		}, ErrCreateSessionsMismatch, 1},
		{"another session, last attempt used in the meantime", func(e *testEnv, hashedId valueobjects.Sha256Hash, id *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			*id, _ = e.addAuthorizationSession("", nil)
			e.beforeWrite(func() {
				e.updateAuthorizationSession(hashedId, func(s *session) { s.EmailCodeActivationAttemptCount = testMaxAttempts })
			})
		}, ErrCreateEmailCodeActivationAttemptCountLimitExceeded, testMaxAttempts},
		{"another session, verified in the meantime without attempts left", func(e *testEnv, hashedId valueobjects.Sha256Hash, id *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			*id, _ = e.addAuthorizationSession("", nil)
			e.beforeWrite(func() {
				e.updateAuthorizationSession(hashedId, func(s *session) {
					s.UserId, s.EmailCodeActivationAttemptCount = &valueobjects.UserId{1}, testMaxAttempts
				})
			})
		}, ErrCreateEmailCodeActivationAttemptCountLimitExceeded, testMaxAttempts},
		{"last attempt used in the meantime", func(e *testEnv, hashedId valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.beforeWrite(func() {
				e.updateAuthorizationSession(hashedId, func(s *session) { s.EmailCodeActivationAttemptCount = testMaxAttempts })
			})
		}, ErrCreateEmailCodeActivationAttemptCountLimitExceeded, testMaxAttempts},
		{"email changed in the meantime", func(e *testEnv, hashedId valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.beforeWrite(func() {
				e.updateAuthorizationSession(hashedId, func(s *session) { s.HashedEmailCode = &valueobjects.Sha256Hash{1} })
			})
		}, ErrCreateEmailSessionNotFound, 0},
		{"expired in the meantime", func(e *testEnv, hashedId valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.beforeWrite(func() {
				e.updateAuthorizationSession(hashedId, func(s *session) { s.ExpiresAt = testNow.Add(-1) })
			})
		}, ErrCreateEmailSessionExpired, 0},
		{"reserved email", func(e *testEnv, _ valueobjects.Sha256Hash, _ *valueobjects.AuthorizationSessionId, _ *valueobjects.RandomToken) {
			e.addUndo(e.addUser("bob@bruger.test"), "ann@bruger.test")
		}, ErrCreateEmailReserved, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			id, code, session := e.addEmailSession("ann@bruger.test")
			tt.prepare(e, session.HashedId, &id, &code)
			_, err := e.createService().Create(t.Context(), id, code)
			checkError(t, err, tt.want)
			got := e.db.authorizationSessions[session.HashedId]
			checkEqual(t, "attempts", got.EmailCodeActivationAttemptCount, tt.wantAttempts)
			checkEqual(t, "challenge", got.AuthenticatorChallenge, session.AuthenticatorChallenge)
		})
	}
}

func TestCreateRetriesConflicts(t *testing.T) {
	tests := []struct {
		name             string
		conflicts        int
		isAnotherSession bool
		want             error
		wantAttempts     uint32
	}{
		{"verified", 4, false, nil, 0},
		{"another session", 4, true, ErrCreateSessionsMismatch, 1},
		{"too many conflicts", 5, false, ports.ErrTransactionOutOfRetries, 0},
		{"another session, too many conflicts", 5, true, ports.ErrTransactionOutOfRetries, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			id, code, session := e.addEmailSession("ann@bruger.test")
			if tt.isAnotherSession {
				id, _ = e.addAuthorizationSession("", nil)
			}
			e.failWrites(tt.conflicts)
			result, err := e.createService().Create(t.Context(), id, code)
			checkError(t, err, tt.want)
			got := e.db.authorizationSessions[session.HashedId]
			checkEqual(t, "verified", got.IsEmailVerified(), tt.want == nil)
			checkEqual(t, "attempts", got.EmailCodeActivationAttemptCount, tt.wantAttempts)
			if tt.want == nil {
				checkEqual(t, "session", result.Session, &got)
			}
		})
	}
}

func TestCreateAfterUndo(t *testing.T) {
	for age, want := range map[time.Duration]error{0: ErrCreateAccountUndone, 1: nil} {
		e := newTestEnv(t)
		user := e.addUser("ann@bruger.test")
		undoneAt := testNow.Add(-age)
		e.updateUser(user.Id, func(u *entities.User) { u.UndoneAt = &undoneAt })
		id, code, _ := e.addEmailSession("ann@bruger.test")
		_, err := e.createService().Create(t.Context(), id, code)
		checkError(t, err, want)
	}
}

func TestCreateWithBrokenDb(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(e *testEnv, id *valueobjects.AuthorizationSessionId)
		want    error // once the database works again
	}{
		{"new user", func(e *testEnv, id *valueobjects.AuthorizationSessionId) {}, nil},
		{"existing user", func(e *testEnv, id *valueobjects.AuthorizationSessionId) {
			e.addPasskey(e.addUser("ann@bruger.test"))
		}, nil},
		{"another session", func(e *testEnv, id *valueobjects.AuthorizationSessionId) {
			*id, _ = e.addAuthorizationSession("", nil)
		}, ErrCreateSessionsMismatch},
		{"opened twice at once", func(e *testEnv, id *valueobjects.AuthorizationSessionId) {
			e.beforeWrite(func() {
				for hashedId := range e.db.authorizationSessions {
					e.verifySession(hashedId)
				}
			})
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var open func() error
			testEachBrokenCall(t, func(e *testEnv) func() error {
				id, code, _ := e.addEmailSession("ann@bruger.test")
				tt.prepare(e, &id)
				open = func() error {
					_, err := e.createService().Create(t.Context(), id, code)
					return err
				}
				return func() error {
					err := open()
					if tt.want != nil && errors.Is(err, tt.want) {
						return nil
					}
					return err
				}
			}, func(e *testEnv, broken string, err error) error {
				if !errors.Is(err, errFakeDb) {
					return fmt.Errorf("got error %v, want %v", err, errFakeDb)
				}
				if err := open(); !errors.Is(err, tt.want) {
					return fmt.Errorf("opened again: got error %v, want %v", err, tt.want)
				}
				return nil
			})
		})
	}
}
