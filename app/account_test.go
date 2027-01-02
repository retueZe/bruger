package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
	"time"
)

const testUndoTtl = 72 * time.Hour

func (e *testEnv) accountService() *AccountService {
	return NewAccountService(e.db, e.random, e.clock, e.verifier, e.emails, e.client.Id, time.Hour, testUndoTtl)
}

func TestAccountSignIn(t *testing.T) {
	e := newTestEnv(t)
	passkey := e.addPasskey(e.addUser("ann@bruger.test"))
	value, _ := e.addAuthorizationCode(passkey, e.client.Id)
	e.failWrites(1)
	id, err := e.accountService().SignIn(t.Context(), value, testCodeVerifier)
	checkError(t, err, nil)
	hashedId := valueobjects.Sha256Hash(sha256.Sum256(id[:]))
	challenge := e.accountChallenge(id)
	if challenge == (valueobjects.Challenge{}) {
		t.Error("got no challenge")
	}
	checkEqual(t, "sessions", e.db.accountSessions, map[valueobjects.Sha256Hash]entities.AccountSession{hashedId: {
		HashedId:               hashedId,
		UserId:                 passkey.userId,
		CredentialId:           passkey.id,
		AuthenticatorChallenge: challenge,
		CreatedAt:              testNow,
		ExpiresAt:              testNow.Add(time.Hour),
	}})
	_, err = e.accountService().SignIn(t.Context(), value, testCodeVerifier)
	checkError(t, err, ErrAccountCodeNotFound)

	checkError(t, e.accountService().SignOut(t.Context(), valueobjects.AccountSessionId{}), nil)
	checkEqual(t, "sessions", len(e.db.accountSessions), 1)
	e.failWrites(1)
	checkError(t, e.accountService().SignOut(t.Context(), id), nil)
	checkEqual(t, "sessions", len(e.db.accountSessions), 0)
}

func TestAccountSignInErrors(t *testing.T) {
	tests := []struct {
		name     string
		prepare  func(e *testEnv, code *entities.AuthorizationCode)
		verifier string
		want     error
	}{
		{"unknown code", func(e *testEnv, code *entities.AuthorizationCode) { clear(e.db.codes) }, testCodeVerifier, ErrAccountCodeNotFound},
		{"code of another client", func(e *testEnv, code *entities.AuthorizationCode) {
			code.ClientId[0]++
			e.db.codes[code.HashedValue] = *code
		}, testCodeVerifier, ErrAccountCodeNotFound},
		{"redeemed code", func(e *testEnv, code *entities.AuthorizationCode) {
			code.UserSessionId = &valueobjects.UserSessionId{1}
			e.db.codes[code.HashedValue] = *code
		}, testCodeVerifier, ErrAccountCodeNotFound},
		{"expired code", func(e *testEnv, code *entities.AuthorizationCode) { e.clock.now = code.ExpiresAt.Add(1) }, testCodeVerifier, ErrAccountCodeExpired},
		{"another code verifier", func(e *testEnv, code *entities.AuthorizationCode) {}, strings.Repeat("w", 43), ErrAccountCodeVerifierMismatch},
		{"used twice at once", func(e *testEnv, code *entities.AuthorizationCode) {
			e.beforeWrite(func() { clear(e.db.codes) })
		}, testCodeVerifier, ErrAccountCodeNotFound},
		{"passkey deleted in the meantime", func(e *testEnv, code *entities.AuthorizationCode) {
			e.beforeWrite(func() { e.db.deleteCredentials(func(c entities.Credential) bool { return true }) })
		}, testCodeVerifier, ErrAccountCodeNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			value, code := e.addAuthorizationCode(e.addPasskey(e.addUser("ann@bruger.test")), e.client.Id)
			tt.prepare(e, code)
			_, err := e.accountService().SignIn(t.Context(), value, tt.verifier)
			checkError(t, err, tt.want)
			checkEqual(t, "sessions", len(e.db.accountSessions), 0)
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		value, _ := e.addAuthorizationCode(e.addPasskey(e.addUser("ann@bruger.test")), e.client.Id)
		return func() error {
			_, err := e.accountService().SignIn(t.Context(), value, testCodeVerifier)
			return err
		}
	})
	testBrokenDb(t, func(e *testEnv) func() error {
		id := e.addAccountSession(e.addPasskey(e.addUser("ann@bruger.test")))
		return func() error { return e.accountService().SignOut(t.Context(), id) }
	})
}

func TestNewCodeVerifier(t *testing.T) {
	e := newTestEnv(t)
	verifier := e.accountService().NewCodeVerifier()
	code := entities.AuthorizationCode{CodeChallenge: sha256.Sum256([]byte(verifier))}
	if !code.MatchesCodeVerifier(verifier) {
		t.Errorf("%q is no code verifier", verifier)
	}
	if again := e.accountService().NewCodeVerifier(); again == verifier {
		t.Error("got the same one twice")
	}
}

func TestGetAccount(t *testing.T) {
	e := newTestEnv(t)
	user, other := e.addUser("ann@bruger.test"), e.addUser("bob@bruger.test")
	passkey, otherPasskey := e.addPasskey(user), e.addPasskey(other)
	e.addUserSession(passkey)
	e.addUserSession(otherPasskey)
	mail := e.addClient("Mail")
	deletedClient := valueobjects.ClientId{9}
	e.clock.now = testNow.Add(time.Minute)
	for _, clientId := range []valueobjects.ClientId{mail.Id, deletedClient} {
		_, session := e.addUserSession(passkey)
		session.ClientId = clientId
		e.db.userSessions[session.Id] = *session
	}
	_, change := e.addEmailChange(user, "new@bruger.test")

	e.clock.now = testNow.Add(2 * time.Minute)
	addEvent := func(userId valueobjects.UserId, eventType valueobjects.SecurityEventType, clientId *valueobjects.ClientId, age time.Duration) entities.SecurityEvent {
		event := entities.SecurityEvent{Id: e.random.GenerateId(), UserId: userId, Type: eventType, ClientId: clientId, CreatedAt: e.clock.now.Add(-age)}
		e.db.events = append(e.db.events, event)
		return event
	}
	signedIn := addEvent(user.Id, valueobjects.SecurityEventLoginSucceeded, &mail.Id, 2)
	revoked := addEvent(user.Id, valueobjects.SecurityEventSessionRevoked, &deletedClient, 1)
	emailChanged := addEvent(user.Id, valueobjects.SecurityEventEmailChanged, nil, 3)
	addEvent(user.Id, valueobjects.SecurityEventSessionCreated, &mail.Id, 1)
	addEvent(other.Id, valueobjects.SecurityEventLoginSucceeded, &mail.Id, 1)
	addEvent(user.Id, valueobjects.SecurityEventLoginSucceeded, &mail.Id, SecurityEventRetention)

	id := e.addAccountSession(passkey)
	account, err := e.accountService().Get(t.Context(), id)
	checkError(t, err, nil)
	credential := e.db.credentials[string(passkey.id)]
	checkEqual(t, "account", account, &Account{
		User:          user,
		Challenge:     e.accountChallenge(id),
		CredentialId:  passkey.id,
		Credentials:   []entities.Credential{credential},
		SignIns:       []AccountSignIn{{"Mail", testNow.Add(time.Minute), &credential}, {"Notes", testNow, &credential}},
		Events:        []AccountEvent{{revoked, ""}, {signedIn, "Mail"}, {emailChanged, ""}},
		PendingChange: change,
		LoadedAt:      e.clock.now,
	})
	checkEqual(t, "accepted passkeys", account.AcceptedPasskeys(), &AcceptedPasskeys{user.Id, user.Email, [][]byte{passkey.id}})

	e.clock.now = change.ExpiresAt.Add(1)
	id = e.addAccountSession(passkey)
	account, err = e.accountService().Get(t.Context(), id)
	checkError(t, err, nil)
	if account.PendingChange != nil {
		t.Errorf("got the expired change %+v", account.PendingChange)
	}
}

func TestGetAccountReadsEachClientOnce(t *testing.T) {
	e := newTestEnv(t)
	passkey := e.addPasskey(e.addUser("ann@bruger.test"))
	for range 3 {
		e.addUserSession(passkey)
		e.db.events = append(e.db.events, entities.SecurityEvent{
			Id: e.random.GenerateId(), UserId: passkey.userId, Type: valueobjects.SecurityEventLoginSucceeded, ClientId: &e.client.Id, CreatedAt: testNow,
		})
	}
	account, err := e.accountService().Get(t.Context(), e.addAccountSession(passkey))
	checkError(t, err, nil)
	checkEqual(t, "sign-ins", len(account.SignIns), 3)
	checkEqual(t, "events", len(account.Events), 3)
	checkEqual(t, "reads", strings.Count(strings.Join(e.db.calls, " "), "Client.Get"), 1)
}

func TestGetAccountErrors(t *testing.T) {
	e := newTestEnv(t)
	_, err := e.accountService().Get(t.Context(), valueobjects.AccountSessionId{})
	checkError(t, err, ErrAccountSessionNotFound)
	user := e.addUser("ann@bruger.test")
	id := e.addAccountSession(e.addPasskey(user))
	e.clock.now = testNow.Add(time.Hour + 1)
	_, err = e.accountService().Get(t.Context(), id)
	checkError(t, err, ErrAccountSessionNotFound)
	e.clock.now = testNow
	delete(e.db.users, user.Id)
	_, err = e.accountService().Get(t.Context(), id)
	checkError(t, err, ErrAccountSessionNotFound)

	testBrokenDb(t, func(e *testEnv) func() error {
		passkey := e.addPasskey(e.addUser("ann@bruger.test"))
		e.addUserSession(passkey)
		id := e.addAccountSession(passkey)
		return func() error {
			_, err := e.accountService().Get(t.Context(), id)
			return err
		}
	}, "SecurityEvent.ListLatestByUser")
}

func TestGetAccountWithoutEvents(t *testing.T) {
	get := func(brokenCall int) (*testEnv, *Account) {
		e := newTestEnv(t)
		passkey := e.addPasskey(e.addUser("ann@bruger.test"))
		e.db.events = []entities.SecurityEvent{{UserId: passkey.userId, ClientId: &e.client.Id, CreatedAt: testNow}}
		id := e.addAccountSession(passkey)
		e.db.brokenCall = brokenCall
		account, err := e.accountService().Get(t.Context(), id)
		checkError(t, err, nil)
		return e, account
	}
	checkLogs := captureLogs(t)
	e, account := get(0)
	if account.EventsFailed || len(account.Events) != 1 {
		t.Errorf("got %+v, want an event", account)
	}
	checkLogs()
	events := slices.Index(e.db.calls, "SecurityEvent.ListLatestByUser") + 1
	for _, broken := range []int{events, events + 1} { // the second one reads the client
		e, account := get(broken)
		if !account.EventsFailed || account.Events != nil || len(account.Credentials) != 1 {
			t.Errorf("%s: got %+v, want an account without events", e.db.calls[broken-1], account)
		}
		checkLogs("ERROR listing security events failed: " + errFakeDb.Error())
	}
}

func (e *testEnv) addPasskeyParams(id valueobjects.AccountSessionId, passkey *testPasskey, added *testPasskey) AddPasskeyParams {
	challenge := e.accountChallenge(id)
	return AddPasskeyParams{id, passkey.assert(challenge), added.register(challenge), "Firefox"}
}

func TestAddPasskey(t *testing.T) {
	restrictedUntil := testNow.Add(time.Hour)
	expired := testNow
	tests := []struct {
		name            string
		restrictedUntil *time.Time
		want            *time.Time
	}{
		{"with a passkey", nil, nil},
		{"with a new passkey", &restrictedUntil, &restrictedUntil},
		{"with a passkey that was new", &expired, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			passkey, added := e.addPasskey(user), e.newPasskey(user.Id)
			e.updateCredential(passkey.id, func(c *entities.Credential) { c.RestrictedUntil = tt.restrictedUntil })
			id := e.addAccountSession(passkey)
			passkey.signCount = 3
			params := e.addPasskeyParams(id, passkey, added)
			e.failWrites(1)
			checkError(t, e.accountService().AddPasskey(t.Context(), params), nil)
			if !e.hasPasskey(added) {
				t.Fatal("the passkey isn't saved")
			}
			checkEqual(t, "restricted until", e.db.credentials[string(added.id)].RestrictedUntil, tt.want)
			checkEqual(t, "sign count", e.db.credentials[string(passkey.id)].SignCount, 3)
			checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
				Id: e.db.events[0].Id, UserId: user.Id, Type: valueobjects.SecurityEventPasskeyRegistered, CredentialId: added.id, CreatedAt: testNow,
			}})
			e.checkEmail("ann@bruger.test", "A passkey was added to your Bruger account")
			checkError(t, e.accountService().AddPasskey(t.Context(), params), ErrPasskeyChallengeMismatch)
		})
	}
}

func TestAddPasskeyErrors(t *testing.T) {
	tests := []struct {
		name   string
		change func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams)
		want   error
	}{
		{"unknown session", func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams) {
			p.SessionId[0]++
		}, ErrAccountSessionNotFound},
		{"not confirmed", func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams) {
			p.Assertion.Signature = nil
		}, ErrPasskeyInvalidSignature},
		{"passkey for another challenge", func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams) {
			p.Registration = added.register(valueobjects.Challenge{})
		}, ErrPasskeyChallengeMismatch},
		{"passkey already exists", func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams) {
			e.db.credentials[string(added.id)] = entities.Credential{Id: added.id, UserId: user.Id}
		}, ErrPasskeyAlreadyExists},
		{"same request twice at once", func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams) {
			e.beforeWrite(func() {
				for hashedId, session := range e.db.accountSessions {
					session.AuthenticatorChallenge[0]++
					e.db.accountSessions[hashedId] = session
				}
			})
		}, ErrPasskeyChallengeMismatch},
		{"passkey already exists now", func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams) {
			e.beforeWrite(func() { e.db.credentials[string(added.id)] = entities.Credential{Id: added.id, UserId: user.Id} })
		}, ErrPasskeyAlreadyExists},
		{"changes undone, passkeys not yet deleted", func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams) {
			e.updateUser(user.Id, func(u *entities.User) { u.UndoneAt = &testNow })
		}, ports.ErrTransactionOutOfRetries},
		{"changes undone in the meantime", func(e *testEnv, user *entities.User, added *testPasskey, p *AddPasskeyParams) {
			code, _ := e.addUndo(user, user.Email)
			e.beforeWrite(func() { checkError(e.t, e.undoService().Undo(e.t.Context(), code), nil) })
		}, ErrAccountSessionNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			passkey, added := e.addPasskey(user), e.newPasskey(user.Id)
			params := e.addPasskeyParams(e.addAccountSession(passkey), passkey, added)
			tt.change(e, user, added, &params)
			checkError(t, e.accountService().AddPasskey(t.Context(), params), tt.want)
			if e.db.credentials[string(added.id)].PublicKey != nil {
				t.Error("the passkey is saved")
			}
			checkEqual(t, "emails", len(e.db.outbox), 0)
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		user := e.addUser("ann@bruger.test")
		passkey := e.addPasskey(user)
		params := e.addPasskeyParams(e.addAccountSession(passkey), passkey, e.newPasskey(user.Id))
		return func() error { return e.accountService().AddPasskey(t.Context(), params) }
	})
}

func (e *testEnv) removePasskeyParams(id valueobjects.AccountSessionId, passkey *testPasskey, removed *testPasskey) RemovePasskeyParams {
	return RemovePasskeyParams{id, passkey.assert(e.accountChallenge(id)), removed.id, "Firefox"}
}

func TestRemovePasskey(t *testing.T) {
	restrictedUntil := testNow.Add(time.Hour)
	tests := []struct {
		name         string
		isOwn        bool
		isRestricted bool // the removed passkey
		wantUndo     bool
	}{
		{"another passkey", false, false, true},
		{"another new passkey", false, true, false},
		{"own passkey", true, false, true},
		{"own new passkey", true, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			passkey, other := e.addPasskey(user), e.addPasskey(user)
			removed, kept := other, passkey
			if tt.isOwn {
				removed, kept = passkey, other
			}
			if tt.isRestricted {
				e.updateCredential(removed.id, func(c *entities.Credential) { c.RestrictedUntil = &restrictedUntil })
			}
			e.addEmailChange(user, "new@bruger.test")
			e.addUserSession(removed)
			id := e.addAccountSession(passkey)
			passkey.signCount = 3
			params := e.removePasskeyParams(id, passkey, removed)
			e.failWrites(1)
			checkError(t, e.accountService().RemovePasskey(t.Context(), params), nil)
			if e.hasPasskey(removed) || !e.hasPasskey(kept) {
				t.Errorf("got %+v", e.db.credentials)
			}
			if !tt.isOwn {
				checkEqual(t, "sign count", e.db.credentials[string(passkey.id)].SignCount, 3)
			}
			checkEqual(t, "pending changes", len(e.db.emailChanges), 0)
			checkEqual(t, "sessions of the passkey", len(e.db.userSessions), 0)
			checkEqual(t, "events", e.db.events, []entities.SecurityEvent{{
				Id: e.db.events[0].Id, UserId: user.Id, Type: valueobjects.SecurityEventPasskeyDeleted, CredentialId: removed.id, CreatedAt: testNow,
			}})
			e.checkEmail("ann@bruger.test", "A passkey was removed from your Bruger account")
			if !tt.wantUndo {
				checkEqual(t, "undo links", len(e.db.undos), 0)
				checkEqual(t, "link", e.email().Message.Button.Link, testOrigin+"/account")
				return
			}
			code := e.emailCode()
			hashedCode := valueobjects.Sha256Hash(sha256.Sum256(code[:]))
			checkEqual(t, "undo links", e.db.undos, map[valueobjects.Sha256Hash]entities.AccountUndo{hashedCode: {
				HashedCode: hashedCode, UserId: user.Id, Email: user.Email, CreatedAt: testNow, ExpiresAt: testNow.Add(testUndoTtl),
			}})
		})
	}
}

func TestRemovePasskeyErrors(t *testing.T) {
	restrictedUntil := testNow.Add(1)
	tests := []struct {
		name   string
		change func(e *testEnv, passkey *testPasskey, removed *testPasskey, p *RemovePasskeyParams)
		want   error
	}{
		{"expired session", func(e *testEnv, passkey *testPasskey, removed *testPasskey, p *RemovePasskeyParams) {
			e.clock.now = testNow.Add(time.Hour + 1)
		}, ErrAccountSessionNotFound},
		{"not confirmed", func(e *testEnv, passkey *testPasskey, removed *testPasskey, p *RemovePasskeyParams) {
			p.Assertion.Signature = nil
		}, ErrPasskeyInvalidSignature},
		{"with a new passkey", func(e *testEnv, passkey *testPasskey, removed *testPasskey, p *RemovePasskeyParams) {
			e.updateCredential(passkey.id, func(c *entities.Credential) { c.RestrictedUntil = &restrictedUntil })
		}, ErrAccountPasskeyRestricted},
		{"someone else's passkey", func(e *testEnv, passkey *testPasskey, removed *testPasskey, p *RemovePasskeyParams) {
			p.CredentialId = e.addPasskey(e.addUser("bob@bruger.test")).id
		}, ErrAccountPasskeyNotFound},
		{"last passkey", func(e *testEnv, passkey *testPasskey, removed *testPasskey, p *RemovePasskeyParams) {
			delete(e.db.credentials, string(removed.id))
			p.CredentialId = passkey.id
		}, ErrAccountLastPasskey},
		{"last passkey now", func(e *testEnv, passkey *testPasskey, removed *testPasskey, p *RemovePasskeyParams) {
			p.CredentialId = passkey.id
			e.beforeWrite(func() { delete(e.db.credentials, string(removed.id)) })
		}, ErrAccountLastPasskey},
		{"already removed in the meantime", func(e *testEnv, passkey *testPasskey, removed *testPasskey, p *RemovePasskeyParams) {
			e.beforeWrite(func() { delete(e.db.credentials, string(removed.id)) })
		}, ErrAccountPasskeyNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			passkey, removed := e.addPasskey(user), e.addPasskey(user)
			params := e.removePasskeyParams(e.addAccountSession(passkey), passkey, removed)
			tt.change(e, passkey, removed, &params)
			checkError(t, e.accountService().RemovePasskey(t.Context(), params), tt.want)
			if !e.hasPasskey(passkey) || len(e.db.undos) != 0 || len(e.db.events) != 0 || len(e.db.outbox) != 0 {
				t.Errorf("got %+v, want no change", e.db.fakeState)
			}
		})
	}
	testBrokenDb(t, func(e *testEnv) func() error {
		user := e.addUser("ann@bruger.test")
		passkey, removed := e.addPasskey(user), e.addPasskey(user)
		params := e.removePasskeyParams(e.addAccountSession(passkey), passkey, removed)
		return func() error { return e.accountService().RemovePasskey(t.Context(), params) }
	})
}

func TestAccountEvent(t *testing.T) {
	firefox := "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
	tests := []struct {
		event      AccountEvent
		wantTitle  string
		wantDevice string
	}{
		{event(valueobjects.SecurityEventAccountCreated, "Mail"), "Account created", "Firefox on Linux, 192.0.2.1"},
		{event(valueobjects.SecurityEventAccountChangesUndone, ""), "Changes undone", "Firefox on Linux, 192.0.2.1"},
		{event(valueobjects.SecurityEventPasskeysReset, ""), "All passkeys removed by support", ""},
		{event(valueobjects.SecurityEventEmailChanged, ""), "Email changed", "Firefox on Linux, 192.0.2.1"},
		{event(valueobjects.SecurityEventPasskeyRegistered, "Mail"), "Passkey added", "Firefox on Linux, 192.0.2.1"},
		{event(valueobjects.SecurityEventPasskeyDeleted, ""), "Passkey removed", "Firefox on Linux, 192.0.2.1"},
		{event(valueobjects.SecurityEventLoginSucceeded, "Mail"), "Signed in to Mail", "Firefox on Linux, 192.0.2.1"},
		{event(valueobjects.SecurityEventLoginSucceeded, ""), "Signed in to an app", "Firefox on Linux, 192.0.2.1"},
		{event(valueobjects.SecurityEventLoginRejected, "Mail"), "Rejected sign-in to Mail", "Firefox on Linux, 192.0.2.1"},
		{event(valueobjects.SecurityEventSessionRevoked, "Mail"), "Session ended in Mail", ""},
		{event(valueobjects.SecurityEventTokenCodeReplayed, "Mail"), "Session ended in Mail, because its sign-in code was used twice", ""},
		{event("new.type", "Mail"), "Other activity", "Firefox on Linux, 192.0.2.1"},
	}
	for _, tt := range tests {
		t.Run(string(tt.event.Type), func(t *testing.T) {
			tt.event.Ip, tt.event.UserAgent = "192.0.2.1", firefox
			checkEqual(t, "title", tt.event.Title(), tt.wantTitle)
			checkEqual(t, "device", tt.event.Device(), tt.wantDevice)
		})
	}
	withoutIp := AccountEvent{SecurityEvent: entities.SecurityEvent{UserAgent: firefox}}
	checkEqual(t, "device without an IP", withoutIp.Device(), "Firefox on Linux")
}

func event(eventType valueobjects.SecurityEventType, clientName string) AccountEvent {
	return AccountEvent{entities.SecurityEvent{Type: eventType}, clientName}
}
