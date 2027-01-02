package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testRpId   = "bruger.test"
	testOrigin = "https://bruger.test"
	testSecret = "secret"
)

var (
	testNow          = time.Date(2027, 1, 2, 15, 4, 5, 0, time.UTC)
	testCodeVerifier = strings.Repeat("v", 43)
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	m.Run()
}

// captureLogs returns a function that checks the levels and messages that were logged since its last call.
func captureLogs(t *testing.T) (check func(want ...string)) {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	return func(want ...string) {
		t.Helper()
		var got []string
		for line := range bytes.Lines(logs.Bytes()) {
			var record struct{ Level, Msg, Error string }
			checkError(t, json.Unmarshal(line, &record), nil)
			got = append(got, strings.TrimSuffix(record.Level+" "+record.Msg+": "+record.Error, ": "))
		}
		logs.Reset()
		checkEqual(t, "logs", got, want)
	}
}

func checkError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got error %v, want %v", got, want)
	}
}

func checkEqual[T any](t *testing.T, name string, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
	}
}

// testEnv has an app that users can sign in to, and everything that the services need.
type testEnv struct {
	t         *testing.T
	db        *fakeDb
	clock     *fakeClock
	random    *fakeRandom
	signer    *fakeSigner
	telemetry *fakeTelemetry
	emails    *EmailComposer
	verifier  *PasskeyVerifier
	client    *entities.Client
}

func newTestEnv(t *testing.T) *testEnv {
	e := &testEnv{
		t:         t,
		db:        newFakeDb(),
		clock:     &fakeClock{testNow},
		random:    &fakeRandom{},
		signer:    &fakeSigner{},
		telemetry: &fakeTelemetry{},
		emails:    NewEmailComposer(mail.Address{Address: "noreply@bruger.test"}, "Bruger", testOrigin+"/create", testOrigin+"/account"),
		verifier:  NewPasskeyVerifier(testRpId, testOrigin),
	}
	e.client = e.addClient("Notes")
	return e
}

func (e *testEnv) addClient(name string) *entities.Client {
	client := entities.Client{
		Id:            valueobjects.ClientId(e.random.GenerateId()),
		Name:          name,
		Audience:      []string{"https://api.test"},
		HashedSecrets: []valueobjects.Sha256Hash{sha256.Sum256([]byte(testSecret))},
		RedirectUri:   "https://app.test/callback",
		CreatedAt:     e.clock.now,
	}
	e.db.clients[client.Id] = client
	return &client
}

func (e *testEnv) credentials() ClientCredentials {
	return ClientCredentials{e.client.Id, testSecret}
}

func (e *testEnv) addUser(email string) *entities.User {
	user := entities.User{Id: valueobjects.UserId(e.random.GenerateId()), Email: email, CreatedAt: e.clock.now}
	e.db.users[user.Id] = user
	return &user
}

func (e *testEnv) updateUser(id valueobjects.UserId, update func(u *entities.User)) {
	user := e.db.users[id]
	update(&user)
	e.db.users[id] = user
}

// addPasskey gives the user a passkey that was created at the current time.
func (e *testEnv) addPasskey(user *entities.User) *testPasskey {
	passkey := e.newPasskey(user.Id)
	credential := entities.Credential{
		Id:         passkey.id,
		UserId:     user.Id,
		Method:     valueobjects.PasskeyMethodEs256,
		PublicKey:  passkey.publicKey(),
		CreatedAt:  e.clock.now,
		LastUsedAt: e.clock.now,
	}
	e.db.credentials[string(passkey.id)] = credential
	return passkey
}

func (e *testEnv) updateCredential(id []byte, update func(c *entities.Credential)) {
	credential := e.db.credentials[string(id)]
	update(&credential)
	e.db.credentials[string(id)] = credential
}

func (e *testEnv) hasPasskey(p *testPasskey) bool {
	_, ok := e.db.credentials[string(p.id)]
	return ok
}

// addAuthorizationSession starts a sign-in. Its email is verified if there is a user.
func (e *testEnv) addAuthorizationSession(email string, userId *valueobjects.UserId) (valueobjects.AuthorizationSessionId, *entities.AuthorizationSession) {
	id := valueobjects.AuthorizationSessionId(e.random.GenerateToken())
	session := entities.AuthorizationSession{
		HashedId:               sha256.Sum256(id[:]),
		ClientId:               e.client.Id,
		State:                  "state",
		Nonce:                  "nonce",
		CodeChallenge:          sha256.Sum256([]byte(testCodeVerifier)),
		UserId:                 userId,
		AuthenticatorChallenge: e.random.GenerateChallenge(),
		CreatedAt:              e.clock.now,
		ExpiresAt:              e.clock.now.Add(15 * time.Minute),
	}
	if email != "" {
		session.Email = &email
	}
	e.db.authorizationSessions[session.HashedId] = session
	return id, &session
}

func (e *testEnv) updateAuthorizationSession(hashedId valueobjects.Sha256Hash, update func(s *entities.AuthorizationSession)) {
	session := e.db.authorizationSessions[hashedId]
	update(&session)
	e.db.authorizationSessions[hashedId] = session
}

func (e *testEnv) addAuthorizationCode(passkey *testPasskey, clientId valueobjects.ClientId) (valueobjects.RandomToken, *entities.AuthorizationCode) {
	value := e.random.GenerateToken()
	code := entities.AuthorizationCode{
		HashedValue:   sha256.Sum256(value[:]),
		UserId:        passkey.userId,
		ClientId:      clientId,
		CredentialId:  passkey.id,
		CodeChallenge: sha256.Sum256([]byte(testCodeVerifier)),
		Nonce:         "nonce",
		CreatedAt:     e.clock.now,
		ExpiresAt:     e.clock.now.Add(5 * time.Minute),
	}
	e.db.codes[code.HashedValue] = code
	return value, &code
}

func (e *testEnv) addUserSession(passkey *testPasskey) (valueobjects.RandomToken, *entities.UserSession) {
	refreshToken := e.random.GenerateToken()
	session := entities.UserSession{
		Id:                 valueobjects.UserSessionId(e.random.GenerateId()),
		UserId:             passkey.userId,
		ClientId:           e.client.Id,
		CredentialId:       passkey.id,
		HashedRefreshToken: sha256.Sum256(refreshToken[:]),
		AuthenticatedAt:    e.clock.now,
		CreatedAt:          e.clock.now,
		ExpiresAt:          e.clock.now.Add(time.Hour),
	}
	e.db.userSessions[session.Id] = session
	return refreshToken, &session
}

func (e *testEnv) addAccountSession(passkey *testPasskey) valueobjects.AccountSessionId {
	id := valueobjects.AccountSessionId(e.random.GenerateToken())
	session := entities.AccountSession{
		HashedId:               sha256.Sum256(id[:]),
		UserId:                 passkey.userId,
		CredentialId:           passkey.id,
		AuthenticatorChallenge: e.random.GenerateChallenge(),
		CreatedAt:              e.clock.now,
		ExpiresAt:              e.clock.now.Add(time.Hour),
	}
	e.db.accountSessions[session.HashedId] = session
	return id
}

func (e *testEnv) accountChallenge(id valueobjects.AccountSessionId) valueobjects.Challenge {
	return e.db.accountSessions[sha256.Sum256(id[:])].AuthenticatorChallenge
}

func (e *testEnv) addEmailChange(user *entities.User, newEmail string) (valueobjects.RandomToken, *entities.EmailChange) {
	code := e.random.GenerateToken()
	change := entities.EmailChange{
		UserId:     user.Id,
		HashedCode: sha256.Sum256(code[:]),
		NewEmail:   newEmail,
		CreatedAt:  e.clock.now,
		ExpiresAt:  e.clock.now.Add(time.Hour),
	}
	e.db.emailChanges[user.Id] = change
	return code, &change
}

func (e *testEnv) addUndo(user *entities.User, email string) (valueobjects.RandomToken, *entities.AccountUndo) {
	code := e.random.GenerateToken()
	undo := entities.AccountUndo{
		HashedCode: sha256.Sum256(code[:]),
		UserId:     user.Id,
		Email:      email,
		CreatedAt:  e.clock.now,
		ExpiresAt:  e.clock.now.Add(72 * time.Hour),
	}
	e.db.undos[undo.HashedCode] = undo
	return code, &undo
}

func (e *testEnv) hasUndo(undo *entities.AccountUndo) bool {
	_, ok := e.db.undos[undo.HashedCode]
	return ok
}

func (e *testEnv) eventTypes() []valueobjects.SecurityEventType {
	var types []valueobjects.SecurityEventType
	for _, event := range e.db.events {
		types = append(types, event.Type)
	}
	return types
}

// email returns the only email that waits to be sent.
func (e *testEnv) email() ports.SendEmailOutboxEventData {
	e.t.Helper()
	if len(e.db.outbox) != 1 {
		e.t.Fatalf("got %d emails, want 1", len(e.db.outbox))
	}
	return e.db.outbox[0].Data.(ports.SendEmailOutboxEventData)
}

func (e *testEnv) checkEmail(to string, subject string) {
	e.t.Helper()
	message := e.email().Message
	checkEqual(e.t, "recipient", message.To.Address, to)
	checkEqual(e.t, "subject", message.SubjectLine, subject)
}

// emailCode returns the code in the link of the only email.
func (e *testEnv) emailCode() (code valueobjects.RandomToken) {
	e.t.Helper()
	link, err := url.Parse(e.email().Message.Button.Link)
	if err != nil || !decodeJwtBytes(link.Query().Get("code"), code[:]) {
		e.t.Fatalf("no code in %v", link)
	}
	return code
}

func conflict() error {
	return ports.ErrTransactionFailed
}

// failWrites makes the next writes fail as if other transactions got in their way.
func (e *testEnv) failWrites(count int) {
	e.db.beforeWrites = slices.Repeat([]func() error{conflict}, count)
}

// beforeWrite runs change right before the next write, as if another request was faster.
func (e *testEnv) beforeWrite(change func()) {
	e.db.beforeWrites = []func() error{func() error {
		change()
		return nil
	}}
}

// testEachBrokenCall repeats an action with another of its database calls failing each time, until none of them does.
func testEachBrokenCall(t *testing.T, prepare func(e *testEnv) (action func() error), check func(e *testEnv, broken string, err error) error) {
	t.Helper()
	for i := 1; ; i++ {
		e := newTestEnv(t)
		action := prepare(e)
		e.db.brokenCall = i
		err := action()
		if len(e.db.calls) < i {
			checkError(t, err, nil)
			return
		}
		broken := e.db.calls[i-1]
		if err := check(e, broken, err); err != nil {
			t.Errorf("call %d, %s: %v", i, broken, err)
		}
	}
}

// testBrokenDb expects the action to return the error of a broken call and save nothing, unless its change was already saved.
func testBrokenDb(t *testing.T, prepare func(e *testEnv) (action func() error), tolerated ...string) {
	t.Helper()
	var before fakeState
	testEachBrokenCall(t, func(e *testEnv) func() error {
		action := prepare(e)
		before = e.db.fakeState.clone()
		return action
	}, func(e *testEnv, broken string, err error) error {
		wasSaved := !reflect.DeepEqual(e.db.brokenState, before)
		switch {
		case wasSaved || slices.Contains(tolerated, broken):
			return err
		case !errors.Is(err, errFakeDb):
			return fmt.Errorf("got error %v, want %v", err, errFakeDb)
		case !reflect.DeepEqual(e.db.fakeState, before):
			return errors.New("the change is saved despite the error")
		default:
			return nil
		}
	})
}

// testPasskey does the part of the browser and the authenticator.
type testPasskey struct {
	t         *testing.T
	key       *ecdsa.PrivateKey
	id        []byte
	userId    valueobjects.UserId
	signCount uint32

	flags       byte
	rpId        string
	origin      string
	crossOrigin bool
}

const (
	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagAttested       = 0x40
)

func (e *testEnv) newPasskey(userId valueobjects.UserId) *testPasskey {
	e.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		e.t.Fatal(err)
	}
	id := e.random.GenerateId()
	return &testPasskey{t: e.t, key: key, id: id[:], userId: userId, flags: flagUserPresent | flagUserVerified, rpId: testRpId, origin: testOrigin}
}

func (p *testPasskey) publicKey() []byte {
	p.t.Helper()
	encoded, err := x509.MarshalPKIXPublicKey(p.key.Public())
	if err != nil {
		p.t.Fatal(err)
	}
	return encoded
}

func (p *testPasskey) clientData(ceremony valueobjects.ClientDataType, challenge valueobjects.Challenge) []byte {
	p.t.Helper()
	encoded, err := json.Marshal(map[string]any{
		"type":        ceremony,
		"challenge":   jwtEncoding.EncodeToString(challenge[:]),
		"origin":      p.origin,
		"crossOrigin": p.crossOrigin,
	})
	if err != nil {
		p.t.Fatal(err)
	}
	return encoded
}

func (p *testPasskey) authenticatorData(flags byte) []byte {
	rpIdHash := sha256.Sum256([]byte(p.rpId))
	return binary.BigEndian.AppendUint32(append(rpIdHash[:], flags), p.signCount)
}

func (p *testPasskey) assert(challenge valueobjects.Challenge) PasskeyAssertion {
	p.t.Helper()
	clientData, authData := p.clientData(valueobjects.ClientDataTypeGet, challenge), p.authenticatorData(p.flags)
	clientDataHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(slices.Concat(authData, clientDataHash[:]))
	signature, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		p.t.Fatal(err)
	}
	return PasskeyAssertion{p.id, clientData, authData, signature, &p.userId}
}

func (p *testPasskey) register(challenge valueobjects.Challenge) PasskeyRegistration {
	p.t.Helper()
	method := valueobjects.PasskeyMethodEs256
	authData := slices.Concat(p.authenticatorData(p.flags|flagAttested), make([]byte, 16), []byte{0, byte(len(p.id))}, p.id, []byte("key"))
	return PasskeyRegistration{p.id, p.clientData(valueobjects.ClientDataTypeCreate, challenge), authData, p.publicKey(), &method}
}
