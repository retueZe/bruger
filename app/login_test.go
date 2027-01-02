package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"crypto/sha256"
	"slices"
	"testing"
	"time"
)

const testNewPasskeyPeriod = 72 * time.Hour

func (e *testEnv) loginService() *LoginService {
	return NewLoginService(e.db, e.random, e.clock, e.verifier, e.emails, 5*time.Minute, testNewPasskeyPeriod)
}

func (e *testEnv) signIn(id valueobjects.AuthorizationSessionId, passkey *testPasskey) LoginParams {
	assertion := passkey.assert(e.db.authorizationSessions[sha256.Sum256(id[:])].AuthenticatorChallenge)
	return LoginParams{SessionId: id, Assertion: &assertion, Browser: "Firefox"}
}

func (e *testEnv) signUp(id valueobjects.AuthorizationSessionId, passkey *testPasskey) LoginParams {
	registration := passkey.register(e.db.authorizationSessions[sha256.Sum256(id[:])].AuthenticatorChallenge)
	return LoginParams{SessionId: id, Registration: &registration, Browser: "Firefox"}
}

func (e *testEnv) checkLoginResult(result LoginResult, session *entities.AuthorizationSession, passkey *testPasskey) {
	e.t.Helper()
	checkEqual(e.t, "session", result.Session, session)
	checkEqual(e.t, "client", result.Client, e.client)
	hashedCode := valueobjects.Sha256Hash(sha256.Sum256(result.Code[:]))
	checkEqual(e.t, "codes", e.db.codes, map[valueobjects.Sha256Hash]entities.AuthorizationCode{hashedCode: {
		HashedValue:   hashedCode,
		UserId:        passkey.userId,
		ClientId:      e.client.Id,
		CredentialId:  passkey.id,
		CodeChallenge: session.CodeChallenge,
		Nonce:         session.Nonce,
		CreatedAt:     e.clock.now,
		ExpiresAt:     e.clock.now.Add(5 * time.Minute),
	}})
	if _, ok := e.db.authorizationSessions[session.HashedId]; ok {
		e.t.Error("the session can be used again")
	}
}

func TestSignIn(t *testing.T) {
	e := newTestEnv(t)
	user := e.addUser("ann@bruger.test")
	passkey, other := e.addPasskey(user), e.addPasskey(user)
	e.clock.now = testNow.Add(time.Hour)
	id, session := e.addAuthorizationSession("", nil)
	passkey.signCount = 7
	e.failWrites(1)
	ctx := WithRequestInfo(t.Context(), RequestInfo{"192.0.2.1", "Mozilla/5.0"})
	result, err := e.loginService().Login(ctx, e.signIn(id, passkey))
	checkError(t, err, nil)
	e.checkLoginResult(result, session, passkey)
	checkEqual(t, "accepted passkeys", result.Passkeys, &AcceptedPasskeys{user.Id, user.Email, [][]byte{passkey.id, other.id}})
	credential := e.db.credentials[string(passkey.id)]
	checkEqual(t, "sign count", credential.SignCount, 7)
	checkEqual(t, "last use", credential.LastUsedAt, e.clock.now)
	checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
		Id:           e.db.events[0].Id,
		UserId:       user.Id,
		Type:         valueobjects.SecurityEventLoginSucceeded,
		ClientId:     &e.client.Id,
		CredentialId: passkey.id,
		Ip:           "192.0.2.1",
		UserAgent:    "Mozilla/5.0",
		CreatedAt:    e.clock.now,
	}})
	checkEqual(t, "emails", len(e.db.outbox), 0)
}

func TestSignUp(t *testing.T) {
	e := newTestEnv(t)
	userId := valueobjects.UserId(e.random.GenerateId())
	id, session := e.addAuthorizationSession("Ann@bruger.test", &userId)
	passkey := e.newPasskey(userId)
	e.failWrites(1)
	result, err := e.loginService().Login(t.Context(), e.signUp(id, passkey))
	checkError(t, err, nil)
	e.checkLoginResult(result, session, passkey)
	checkEqual(t, "users", e.db.users, map[valueobjects.UserId]entities.User{
		userId: {Id: userId, Email: "Ann@bruger.test", CreatedAt: testNow},
	})
	if !e.hasPasskey(passkey) || e.db.credentials[string(passkey.id)].RestrictedUntil != nil {
		t.Errorf("got %+v, want an unrestricted passkey", e.db.credentials)
	}
	checkEqual(t, "events", e.eventTypes(), []valueobjects.SecurityEventType{
		valueobjects.SecurityEventAccountCreated, valueobjects.SecurityEventPasskeyRegistered,
	})
	if e.db.events[0].Id == e.db.events[1].Id {
		t.Error("both events have the same ID")
	}
	checkEqual(t, "emails", len(e.db.outbox), 0)
}

func TestAddPasskeyByEmail(t *testing.T) {
	restrictedUntil := testNow.Add(testNewPasskeyPeriod)
	tests := []struct {
		name         string
		passkeyCount int
		want         *time.Time
	}{
		{"has a passkey", 1, &restrictedUntil},
		{"lost all passkeys", 0, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			for range tt.passkeyCount {
				e.addPasskey(user)
			}
			id, session := e.addAuthorizationSession("Ann@bruger.test", &user.Id)
			passkey := e.newPasskey(user.Id)
			e.failWrites(1)
			result, err := e.loginService().Login(t.Context(), e.signUp(id, passkey))
			checkError(t, err, nil)
			e.checkLoginResult(result, session, passkey)
			checkEqual(t, "accepted passkeys", len(result.Passkeys.CredentialIds), tt.passkeyCount+1)
			checkEqual(t, "restricted until", e.db.credentials[string(passkey.id)].RestrictedUntil, tt.want)
			checkEqual(t, "events", e.eventTypes(), []valueobjects.SecurityEventType{valueobjects.SecurityEventPasskeyRegistered})
			e.checkEmail("ann@bruger.test", "A passkey was added to your Bruger account")
		})
	}
}

func TestLoginErrors(t *testing.T) {
	type session = entities.AuthorizationSession
	tests := []struct {
		name    string
		prepare func(e *testEnv, s *session, user *entities.User)
		// one of them, with the error that it gets
		signIn error
		signUp error
	}{
		{
			name:    "unknown session",
			prepare: func(e *testEnv, s *session, user *entities.User) { clear(e.db.authorizationSessions) },
			signIn:  ErrLoginSessionNotFound,
			signUp:  ErrLoginSessionNotFound,
		},
		{
			name:    "expired session",
			prepare: func(e *testEnv, s *session, user *entities.User) { e.clock.now = s.ExpiresAt.Add(1) },
			signIn:  ErrLoginSessionExpired,
			signUp:  ErrLoginSessionExpired,
		},
		{
			name:    "deleted client",
			prepare: func(e *testEnv, s *session, user *entities.User) { delete(e.db.clients, s.ClientId) },
			signIn:  ErrLoginClientNotFound,
			signUp:  ErrLoginClientNotFound,
		},
		{
			name: "email not verified",
			prepare: func(e *testEnv, s *session, user *entities.User) {
				e.updateAuthorizationSession(s.HashedId, func(s *session) { s.UserId = nil })
			},
			signUp: ErrLoginEmailNotVerified,
		},
		{
			name: "another challenge",
			prepare: func(e *testEnv, s *session, user *entities.User) {
				e.updateAuthorizationSession(s.HashedId, func(s *session) { s.AuthenticatorChallenge[9]++ })
			},
			signIn: ErrPasskeyChallengeMismatch,
			signUp: ErrPasskeyChallengeMismatch,
		},
		{
			name: "account has another email",
			prepare: func(e *testEnv, s *session, user *entities.User) {
				e.updateUser(user.Id, func(u *entities.User) { u.Email = "other@bruger.test" })
			},
			signUp: ErrLoginEmailChanged,
		},
		{
			name: "changes undone",
			prepare: func(e *testEnv, s *session, user *entities.User) {
				e.updateUser(user.Id, func(u *entities.User) { u.UndoneAt = &testNow })
			},
			signUp: ErrLoginAccountUndone,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for name, want := range map[string]error{"sign-in": tt.signIn, "sign-up": tt.signUp} {
				if want == nil {
					continue
				}
				t.Run(name, func(t *testing.T) {
					e := newTestEnv(t)
					user := e.addUser("ann@bruger.test")
					passkey := e.addPasskey(user)
					id, session := e.addAuthorizationSession(user.Email, &user.Id)
					params := e.signIn(id, passkey)
					if name == "sign-up" {
						params = e.signUp(id, e.newPasskey(user.Id))
					}
					tt.prepare(e, session, user)
					state := e.db.fakeState.clone()
					_, err := e.loginService().Login(t.Context(), params)
					checkError(t, err, want)
					checkEqual(t, "state", e.db.fakeState, state)
				})
			}
		})
	}
}

// each change happens right before the first attempt to save the sign-in
func TestLoginConflicts(t *testing.T) {
	annId := valueobjects.UserId{1}
	tests := []struct {
		name    string
		isNew   bool // Ann has no account yet
		signUp  bool
		change  func(e *testEnv, passkey *testPasskey)
		want    error
		wantNew []valueobjects.SecurityEventType
	}{
		{
			name:   "same request twice",
			change: func(e *testEnv, passkey *testPasskey) { clear(e.db.authorizationSessions) },
			want:   ErrLoginSessionNotFound,
		},
		{
			name: "passkey used elsewhere with a higher sign count",
			change: func(e *testEnv, passkey *testPasskey) {
				e.updateCredential(passkey.id, func(c *entities.Credential) { c.SignCount = 9 })
			},
			want:    ErrPasskeyRejected,
			wantNew: []valueobjects.SecurityEventType{valueobjects.SecurityEventLoginRejected},
		},
		{
			name:   "passkey deleted",
			change: func(e *testEnv, passkey *testPasskey) { clear(e.db.credentials) },
			want:   ErrPasskeyNotFound,
		},
		{
			name:  "account created in another tab",
			isNew: true, signUp: true,
			change: func(e *testEnv, passkey *testPasskey) {
				e.db.users[annId] = entities.User{Id: annId, Email: "ann@bruger.test"}
			},
			want: ErrLoginUserAlreadyExists,
		},
		{
			name:  "account created with the same email",
			isNew: true, signUp: true,
			change: func(e *testEnv, passkey *testPasskey) { e.addUser("ANN@bruger.test") },
			want:   ErrLoginAccountCreatedConcurrently,
		},
		{
			name:  "email reserved",
			isNew: true, signUp: true,
			change: func(e *testEnv, passkey *testPasskey) { e.addUndo(e.addUser("bob@bruger.test"), "ann@bruger.test") },
			want:   ErrLoginEmailReserved,
		},
		{
			name:   "email changed",
			signUp: true,
			change: func(e *testEnv, passkey *testPasskey) {
				e.updateUser(annId, func(u *entities.User) { u.Email = "other@bruger.test" })
			},
			want: ErrLoginEmailChanged,
		},
		{
			name:   "changes undone",
			signUp: true,
			change: func(e *testEnv, passkey *testPasskey) {
				e.updateUser(annId, func(u *entities.User) { u.UndoneAt = &testNow })
			},
			want: ErrLoginAccountUndone,
		},
		{
			name:   "passkey already exists",
			signUp: true,
			change: func(e *testEnv, passkey *testPasskey) {
				e.db.credentials[string(passkey.id)] = entities.Credential{Id: passkey.id, UserId: annId}
			},
			want: ErrPasskeyAlreadyExists,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			if !tt.isNew {
				e.db.users[annId] = entities.User{Id: annId, Email: "ann@bruger.test", CreatedAt: testNow}
			}
			id, _ := e.addAuthorizationSession("ann@bruger.test", &annId)
			passkey := e.newPasskey(annId)
			params := e.signUp(id, passkey)
			if !tt.signUp {
				passkey = e.addPasskey(&entities.User{Id: annId})
				passkey.signCount = 5
				params = e.signIn(id, passkey)
			}
			e.beforeWrite(func() { tt.change(e, passkey) })
			_, err := e.loginService().Login(t.Context(), params)
			checkError(t, err, tt.want)
			checkEqual(t, "events", e.eventTypes(), tt.wantNew)
			checkEqual(t, "codes", len(e.db.codes), 0)
			checkEqual(t, "emails", len(e.db.outbox), 0)
		})
	}
}

func TestRejectedPasskeyIsRecorded(t *testing.T) {
	checkLogs := captureLogs(t)
	for _, isRecorded := range []bool{true, false} {
		e := newTestEnv(t)
		user := e.addUser("ann@bruger.test")
		passkey := e.addPasskey(user)
		id, session := e.addAuthorizationSession("", nil)
		params := e.signIn(id, passkey)
		params.Assertion.Signature = nil
		if !isRecorded {
			e.db.beforeWrites = []func() error{func() error { return errFakeDb }}
		}
		_, err := e.loginService().Login(t.Context(), params)
		checkError(t, err, ErrPasskeyInvalidSignature)
		if !isRecorded {
			checkLogs("ERROR recording a rejected passkey failed: " + errFakeDb.Error())
			continue
		}
		checkLogs()
		checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
			Id:           e.db.events[0].Id,
			UserId:       user.Id,
			Type:         valueobjects.SecurityEventLoginRejected,
			ClientId:     &session.ClientId,
			CredentialId: passkey.id,
			Reason:       "invalid_signature",
			CreatedAt:    testNow,
		}})
	}
}

func TestLoginWithBrokenDb(t *testing.T) {
	tests := map[string]func(e *testEnv) LoginParams{
		"sign-in": func(e *testEnv) LoginParams {
			passkey := e.addPasskey(e.addUser("ann@bruger.test"))
			id, _ := e.addAuthorizationSession("", nil)
			return e.signIn(id, passkey)
		},
		"new user": func(e *testEnv) LoginParams {
			id, _ := e.addAuthorizationSession("ann@bruger.test", &valueobjects.UserId{1})
			return e.signUp(id, e.newPasskey(valueobjects.UserId{1}))
		},
		"new passkey": func(e *testEnv) LoginParams {
			user := e.addUser("ann@bruger.test")
			id, _ := e.addAuthorizationSession("ann@bruger.test", &user.Id)
			return e.signUp(id, e.newPasskey(user.Id))
		},
	}
	for name, prepare := range tests {
		t.Run(name, func(t *testing.T) {
			testBrokenDb(t, func(e *testEnv) func() error {
				params := prepare(e)
				e.failWrites(1) // what follows a conflict can fail too
				return func() error {
					_, err := e.loginService().Login(t.Context(), params)
					return err
				}
			})
			e := newTestEnv(t)
			params := prepare(e)
			e.failWrites(5)
			_, err := e.loginService().Login(t.Context(), params)
			checkError(t, err, ports.ErrTransactionOutOfRetries)
		})
	}
}

func TestLoginWithoutAcceptedPasskeys(t *testing.T) {
	e := newTestEnv(t)
	passkey := e.addPasskey(e.addUser("ann@bruger.test"))
	login := func() *AcceptedPasskeys {
		id, _ := e.addAuthorizationSession("", nil)
		result, err := e.loginService().Login(t.Context(), e.signIn(id, passkey))
		checkError(t, err, nil)
		return result.Passkeys
	}
	if login() == nil {
		t.Error("got no passkeys")
	}
	checkError(t, e.db.Connect(t.Context(), func(conn ports.DbConnection) error {
		withoutPasskeys := e.addUser("bob@bruger.test")
		for _, userId := range []valueobjects.UserId{withoutPasskeys.Id, {9}} {
			if got := e.loginService().acceptedPasskeys(t.Context(), conn, userId); got != nil {
				t.Errorf("got %+v, want none", got)
			}
		}
		return nil
	}), nil)
	e.db.calls = nil
	login()
	transact := slices.Index(e.db.calls, "Transact") + 1
	checkLogs := captureLogs(t)
	for i, want := range []string{
		"ERROR reading the user for password managers failed: " + errFakeDb.Error(),
		"ERROR reading passkeys for password managers failed: " + errFakeDb.Error(),
	} {
		e.db.calls, e.db.brokenCall = nil, transact+1+i
		if got := login(); got != nil {
			t.Errorf("got %+v, want none", got)
		}
		checkLogs(want)
	}
}
