package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"time"
)

const (
	maxListedSignIns = 50
	maxListedEvents  = 20
)

var (
	ErrAccountCodeNotFound         = errors.New("account service: authorization code not found")
	ErrAccountCodeExpired          = errors.New("account service: authorization code expired")
	ErrAccountCodeVerifierMismatch = errors.New("account service: code verifier mismatch")
	ErrAccountSessionNotFound      = errors.New("account service: session not found")
	ErrAccountPasskeyRestricted    = errors.New("account service: passkey is too new for this change")
	ErrAccountPasskeyNotFound      = errors.New("account service: passkey to remove not found")
	ErrAccountLastPasskey          = errors.New("account service: the last passkey can't be removed")
)

type Account struct {
	User          *entities.User
	Challenge     valueobjects.Challenge
	CredentialId  []byte
	Credentials   []entities.Credential
	SignIns       []AccountSignIn
	Events        []AccountEvent
	EventsFailed  bool
	PendingChange *entities.EmailChange
	LoadedAt      time.Time
}

func (a *Account) AcceptedPasskeys() *AcceptedPasskeys {
	ids := make([][]byte, len(a.Credentials))
	for i, credential := range a.Credentials {
		ids[i] = credential.Id
	}
	return &AcceptedPasskeys{a.User.Id, a.User.Email, ids}
}

type AccountSignIn struct {
	ClientName      string
	AuthenticatedAt time.Time
	Credential      *entities.Credential
}

type AccountEvent struct {
	entities.SecurityEvent
	ClientName string
}

func (e AccountEvent) Title() string {
	clientName := e.ClientName
	if clientName == "" {
		clientName = "an app"
	}
	switch e.Type {
	case valueobjects.SecurityEventAccountCreated:
		return "Account created"
	case valueobjects.SecurityEventAccountChangesUndone:
		return "Changes undone"
	case valueobjects.SecurityEventPasskeysReset:
		return "All passkeys removed by support"
	case valueobjects.SecurityEventEmailChanged:
		return "Email changed"
	case valueobjects.SecurityEventPasskeyRegistered:
		return "Passkey added"
	case valueobjects.SecurityEventPasskeyDeleted:
		return "Passkey removed"
	case valueobjects.SecurityEventLoginSucceeded:
		return "Signed in to " + clientName
	case valueobjects.SecurityEventLoginRejected:
		return "Rejected sign-in to " + clientName
	case valueobjects.SecurityEventSessionRevoked:
		return "Session ended in " + clientName
	case valueobjects.SecurityEventTokenCodeReplayed:
		return "Session ended in " + clientName + ", because its sign-in code was used twice"
	default:
		return "Other activity"
	}
}

// Device is empty if the user's browser didn't send the request.
func (e AccountEvent) Device() string {
	switch e.Type {
	case valueobjects.SecurityEventPasskeysReset, valueobjects.SecurityEventSessionRevoked, valueobjects.SecurityEventTokenCodeReplayed:
		return ""
	}
	device := utils.BrowserName(e.UserAgent)
	if e.Ip != "" {
		device += ", " + e.Ip
	}
	return device
}

type AddPasskeyParams struct {
	SessionId    valueobjects.AccountSessionId
	Assertion    PasskeyAssertion
	Registration PasskeyRegistration
	Browser      string
}

type RemovePasskeyParams struct {
	SessionId    valueobjects.AccountSessionId
	Assertion    PasskeyAssertion
	CredentialId []byte
	Browser      string
}

type AccountService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
	verifier     *PasskeyVerifier
	emails       *EmailComposer
	clientId     valueobjects.ClientId
	sessionTtl   time.Duration
	undoTtl      time.Duration
}

func NewAccountService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, verifier *PasskeyVerifier, emails *EmailComposer, clientId valueobjects.ClientId, sessionTtl time.Duration, undoTtl time.Duration) *AccountService {
	return &AccountService{dbClient, random, timeProvider, verifier, emails, clientId, sessionTtl, undoTtl}
}

func (s *AccountService) NewCodeVerifier() string {
	verifier := s.random.GenerateChallenge()
	return base64.RawURLEncoding.EncodeToString(verifier[:])
}

func (s *AccountService) SignIn(ctx context.Context, code valueobjects.RandomToken, codeVerifier string) (valueobjects.AccountSessionId, error) {
	sessionId := valueobjects.AccountSessionId(s.random.GenerateToken())
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			now := s.timeProvider.Now()
			hashedCode := sha256.Sum256(code[:])
			authorizationCode, err := conn.AuthorizationCode().Get(ctx, hashedCode)
			if err != nil {
				return err
			}
			if authorizationCode == nil || authorizationCode.ClientId != s.clientId || authorizationCode.IsRedeemed() {
				return ErrAccountCodeNotFound
			}
			if authorizationCode.IsExpired(now) {
				return ErrAccountCodeExpired
			}
			if !authorizationCode.MatchesCodeVerifier(codeVerifier) {
				return ErrAccountCodeVerifierMismatch
			}
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				tx.Credential().EnsureExists(authorizationCode.CredentialId)
				tx.AuthorizationCode().Delete(hashedCode, now)
				tx.AccountSession().Create(&entities.AccountSession{
					HashedId:               sha256.Sum256(sessionId[:]),
					UserId:                 authorizationCode.UserId,
					CredentialId:           authorizationCode.CredentialId,
					AuthenticatorChallenge: s.random.GenerateChallenge(),
					CreatedAt:              now,
					ExpiresAt:              now.Add(s.sessionTtl),
				})
			})
			return err
		})
	})
	return sessionId, err
}

func (s *AccountService) SignOut(ctx context.Context, sessionId valueobjects.AccountSessionId) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			_, err := conn.Transact(ctx, func(tx ports.Transaction) {
				tx.AccountSession().Delete(sha256.Sum256(sessionId[:]))
			})
			return err
		})
	})
}

func (s *AccountService) Get(ctx context.Context, sessionId valueobjects.AccountSessionId) (*Account, error) {
	var account *Account
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		now := s.timeProvider.Now()
		session, user, err := getAccountSession(ctx, conn, sessionId, now)
		if err != nil {
			return err
		}
		credentials, err := conn.Credential().ListByUser(ctx, user.Id)
		if err != nil {
			return err
		}
		clients := newClientCache(conn)
		signIns, err := listSignIns(ctx, conn, clients, user.Id, credentials, now)
		if err != nil {
			return err
		}
		// users remove stolen passkeys on this page, so it has to work without the events too
		events, eventsErr := listEvents(ctx, conn, clients, user.Id, now)
		if eventsErr != nil {
			utils.LogError(ctx, "listing security events failed", "error", eventsErr)
		}
		change, err := getPendingChange(ctx, conn, user.Id, now)
		if err != nil {
			return err
		}
		account = &Account{
			User:          user,
			Challenge:     session.AuthenticatorChallenge,
			CredentialId:  session.CredentialId,
			Credentials:   credentials,
			SignIns:       signIns,
			Events:        events,
			EventsFailed:  eventsErr != nil,
			PendingChange: change,
			LoadedAt:      now,
		}
		return nil
	})
	return account, err
}

func (s *AccountService) AddPasskey(ctx context.Context, params AddPasskeyParams) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			now := s.timeProvider.Now()
			confirmed, err := confirmChange(ctx, conn, s.verifier, params.SessionId, params.Assertion, now)
			if err != nil {
				return err
			}
			credential, err := s.verifier.verifyRegistration(params.Registration, confirmed.user.Id, confirmed.session.AuthenticatorChallenge, now)
			if err != nil {
				return err
			}
			existing, err := conn.Credential().Get(ctx, credential.Id)
			if err != nil {
				return err
			}
			if existing != nil {
				return ErrPasskeyAlreadyExists
			}
			if confirmed.credential.IsRestricted(now) {
				credential.RestrictedUntil = confirmed.credential.RestrictedUntil
			}
			emailMessage := s.emails.passkeyAdded(confirmed.user.Email, credential, params.Browser, "", now)
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				// first, so that the new passkey can't escape an undo or a reset that is removing all of them
				tx.User().EnsureEmailUnchanged(confirmed.user.Id, confirmed.user.Email, confirmed.session.CreatedAt)
				confirmed.record(tx, s.random.GenerateChallenge(), now)
				tx.Credential().Create(credential)
				recordSecurityEvent(ctx, tx, s.random, entities.SecurityEvent{
					UserId:       confirmed.user.Id,
					Type:         valueobjects.SecurityEventPasskeyRegistered,
					CredentialId: credential.Id,
					CreatedAt:    now,
				})
				tx.OutboxEvent().SendEmail(s.random.GenerateId(), &ports.SendEmailOutboxEventData{
					Message: emailMessage,
				}, now)
			})
			return err
		})
	})
}

func (s *AccountService) RemovePasskey(ctx context.Context, params RemovePasskeyParams) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			now := s.timeProvider.Now()
			confirmed, err := confirmChange(ctx, conn, s.verifier, params.SessionId, params.Assertion, now)
			if err != nil {
				return err
			}
			isOwnRemoval := bytes.Equal(params.CredentialId, confirmed.credential.Id)
			if confirmed.credential.IsRestricted(now) && !isOwnRemoval {
				return ErrAccountPasskeyRestricted
			}
			credentials, err := conn.Credential().ListByUser(ctx, confirmed.user.Id)
			if err != nil {
				return err
			}
			removed := findCredential(credentials, params.CredentialId)
			if removed == nil {
				return ErrAccountPasskeyNotFound
			}
			if len(credentials) == 1 {
				return ErrAccountLastPasskey
			}

			var undo *entities.AccountUndo
			var undoCode *valueobjects.RandomToken
			undoExpiresAt := now.Add(s.undoTtl)
			if !removed.IsRestricted(now) {
				code := s.random.GenerateToken()
				undoCode = &code
				undo = &entities.AccountUndo{
					HashedCode: sha256.Sum256(code[:]),
					UserId:     confirmed.user.Id,
					Email:      confirmed.user.Email,
					CreatedAt:  now,
					ExpiresAt:  undoExpiresAt,
				}
			}
			emailMessage := s.emails.passkeyRemoved(confirmed.user.Email, removed, params.Browser, undoCode, undoExpiresAt, now)
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				confirmed.record(tx, s.random.GenerateChallenge(), now)
				tx.Credential().DeleteUnlessLast(removed.Id, confirmed.user.Id)
				tx.EmailChange().DeleteByUser(confirmed.user.Id) // the removed passkey may have requested it
				if undo != nil {
					tx.AccountUndo().Create(undo)
				}
				recordSecurityEvent(ctx, tx, s.random, entities.SecurityEvent{
					UserId:       confirmed.user.Id,
					Type:         valueobjects.SecurityEventPasskeyDeleted,
					CredentialId: removed.Id,
					CreatedAt:    now,
				})
				tx.OutboxEvent().SendEmail(s.random.GenerateId(), &ports.SendEmailOutboxEventData{
					Message: emailMessage,
				}, now)
			})
			return err
		})
	})
}

type confirmedChange struct {
	session    *entities.AccountSession
	user       *entities.User
	credential *entities.Credential
}

func confirmChange(ctx context.Context, conn ports.DbConnection, verifier *PasskeyVerifier, sessionId valueobjects.AccountSessionId, assertion PasskeyAssertion, now time.Time) (*confirmedChange, error) {
	session, user, err := getAccountSession(ctx, conn, sessionId, now)
	if err != nil {
		return nil, err
	}
	credential, err := verifier.verifyAssertion(ctx, conn, assertion, user.Id, session.AuthenticatorChallenge, now)
	if err != nil {
		return nil, err
	}
	return &confirmedChange{session, user, credential}, nil
}

func (c *confirmedChange) record(tx ports.Transaction, nextChallenge valueobjects.Challenge, now time.Time) {
	tx.AccountSession().ReplaceChallenge(c.session.HashedId, c.session.AuthenticatorChallenge, nextChallenge, now)
	tx.Credential().RecordAssertion(c.credential)
}

func getAccountSession(ctx context.Context, conn ports.DbConnection, sessionId valueobjects.AccountSessionId, now time.Time) (*entities.AccountSession, *entities.User, error) {
	session, err := conn.AccountSession().Get(ctx, sha256.Sum256(sessionId[:]))
	if err != nil {
		return nil, nil, err
	}
	if session == nil || session.IsExpired(now) {
		return nil, nil, ErrAccountSessionNotFound
	}
	user, err := conn.User().Get(ctx, session.UserId)
	if err != nil {
		return nil, nil, err
	}
	if user == nil {
		return nil, nil, ErrAccountSessionNotFound
	}
	return session, user, nil
}

func getPendingChange(ctx context.Context, conn ports.DbConnection, userId valueobjects.UserId, now time.Time) (*entities.EmailChange, error) {
	change, err := conn.EmailChange().GetByUser(ctx, userId)
	if change == nil || err != nil || change.IsExpired(now) {
		return nil, err
	}
	return change, nil
}

func listSignIns(ctx context.Context, conn ports.DbConnection, clients clientCache, userId valueobjects.UserId, credentials []entities.Credential, now time.Time) ([]AccountSignIn, error) {
	sessions, err := conn.UserSession().ListLatestByUser(ctx, userId, maxListedSignIns, now)
	if err != nil {
		return nil, err
	}
	signIns := make([]AccountSignIn, 0, len(sessions))
	for _, session := range sessions {
		client, err := clients.get(ctx, session.ClientId)
		if err != nil {
			return nil, err
		}
		credential := findCredential(credentials, session.CredentialId)
		if client == nil || credential == nil {
			continue
		}
		signIns = append(signIns, AccountSignIn{client.Name, session.AuthenticatedAt, credential})
	}
	return signIns, nil
}

func listEvents(ctx context.Context, conn ports.DbConnection, clients clientCache, userId valueobjects.UserId, now time.Time) ([]AccountEvent, error) {
	// a new session is left out, because it only repeats the sign-in before it
	events, err := conn.SecurityEvent().ListLatestByUser(ctx, userId, valueobjects.SecurityEventSessionCreated, maxListedEvents, now.Add(-SecurityEventRetention))
	if err != nil {
		return nil, err
	}
	accountEvents := make([]AccountEvent, len(events))
	for i, event := range events {
		accountEvents[i].SecurityEvent = event
		if event.ClientId == nil {
			continue
		}
		client, err := clients.get(ctx, *event.ClientId)
		if err != nil {
			return nil, err
		}
		if client != nil {
			accountEvents[i].ClientName = client.Name
		}
	}
	return accountEvents, nil
}

type clientCache struct {
	conn    ports.DbConnection
	clients map[valueobjects.ClientId]*entities.Client
}

func newClientCache(conn ports.DbConnection) clientCache {
	return clientCache{conn, map[valueobjects.ClientId]*entities.Client{}}
}

func (c clientCache) get(ctx context.Context, id valueobjects.ClientId) (*entities.Client, error) {
	if client, ok := c.clients[id]; ok {
		return client, nil
	}
	client, err := c.conn.Client().Get(ctx, id)
	if err == nil {
		c.clients[id] = client
	}
	return client, err
}

func findCredential(credentials []entities.Credential, id []byte) *entities.Credential {
	i := slices.IndexFunc(credentials, func(c entities.Credential) bool {
		return bytes.Equal(c.Id, id)
	})
	if i < 0 {
		return nil
	}
	return &credentials[i]
}
