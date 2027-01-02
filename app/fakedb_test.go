package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"bytes"
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"time"
)

var (
	errFakeDb         = errors.New("fake database: broken")
	errFakeForeignKey = errors.New("fake database: foreign key violation")
)

// fakeDb keeps everything in memory and follows the rules of db/schema.sql and the statements in adapters/db.go: unique values,
// foreign keys with their cascades, and writes that fail the whole transaction if they don't find their row.
type fakeDb struct {
	fakeState
	months         []time.Time
	detachedMonths []time.Time // tables that have the name of a partition but aren't one

	beforeWrites []func() error // each runs once, before one write, as if someone else was faster
	calls        []string
	brokenCall   int       // the number of the call that fails, starting at 1
	brokenState  fakeState // what was saved when it failed
}

type fakeState struct {
	clients               map[valueobjects.ClientId]entities.Client
	users                 map[valueobjects.UserId]entities.User
	credentials           map[string]entities.Credential
	userSessions          map[valueobjects.UserSessionId]entities.UserSession
	codes                 map[valueobjects.Sha256Hash]entities.AuthorizationCode
	authorizationSessions map[valueobjects.Sha256Hash]entities.AuthorizationSession
	windows               map[fakeWindowKey]entities.EmailVerificationWindow
	accountSessions       map[valueobjects.Sha256Hash]entities.AccountSession
	emailChanges          map[valueobjects.UserId]entities.EmailChange
	undos                 map[valueobjects.Sha256Hash]entities.AccountUndo
	events                []entities.SecurityEvent
	outbox                []entities.OutboxEvent
}

type fakeWindowKey struct {
	hashedRecipient valueobjects.Sha256Hash
	length          time.Duration
	start           int64
}

func newFakeDb() *fakeDb {
	return &fakeDb{
		clients:               map[valueobjects.ClientId]entities.Client{},
		users:                 map[valueobjects.UserId]entities.User{},
		credentials:           map[string]entities.Credential{},
		userSessions:          map[valueobjects.UserSessionId]entities.UserSession{},
		codes:                 map[valueobjects.Sha256Hash]entities.AuthorizationCode{},
		authorizationSessions: map[valueobjects.Sha256Hash]entities.AuthorizationSession{},
		windows:               map[fakeWindowKey]entities.EmailVerificationWindow{},
		accountSessions:       map[valueobjects.Sha256Hash]entities.AccountSession{},
		emailChanges:          map[valueobjects.UserId]entities.EmailChange{},
		undos:                 map[valueobjects.Sha256Hash]entities.AccountUndo{},
	}
}

func (s *fakeState) clone() fakeState {
	return fakeState{
		clients:               maps.Clone(s.clients),
		users:                 maps.Clone(s.users),
		credentials:           maps.Clone(s.credentials),
		userSessions:          maps.Clone(s.userSessions),
		codes:                 maps.Clone(s.codes),
		authorizationSessions: maps.Clone(s.authorizationSessions),
		windows:               maps.Clone(s.windows),
		accountSessions:       maps.Clone(s.accountSessions),
		emailChanges:          maps.Clone(s.emailChanges),
		undos:                 maps.Clone(s.undos),
		events:                slices.Clone(s.events),
		outbox:                slices.Clone(s.outbox),
	}
}

func (s *fakeState) deleteCredentials(matches func(c entities.Credential) bool) int64 {
	var count int64
	for id, credential := range s.credentials {
		if !matches(credential) {
			continue
		}
		delete(s.credentials, id)
		count++
		maps.DeleteFunc(s.userSessions, func(_ valueobjects.UserSessionId, session entities.UserSession) bool {
			return bytes.Equal(session.CredentialId, credential.Id)
		})
		maps.DeleteFunc(s.codes, func(_ valueobjects.Sha256Hash, code entities.AuthorizationCode) bool {
			return bytes.Equal(code.CredentialId, credential.Id)
		})
		maps.DeleteFunc(s.accountSessions, func(_ valueobjects.Sha256Hash, session entities.AccountSession) bool {
			return bytes.Equal(session.CredentialId, credential.Id)
		})
	}
	return count
}

func (s *fakeState) userByEmail(email string) *entities.User {
	for _, user := range s.users {
		if utils.NormalizeEmail(user.Email) == utils.NormalizeEmail(email) {
			return &user
		}
	}
	return nil
}

func (s *fakeState) isEmailReserved(email string, exceptUserId *valueobjects.UserId, now time.Time) bool {
	for _, undo := range s.undos {
		if utils.NormalizeEmail(undo.Email) == utils.NormalizeEmail(email) && (exceptUserId == nil || undo.UserId != *exceptUserId) && !undo.IsExpired(now) {
			return true
		}
	}
	return false
}

// call fails if this is the broken one.
func (d *fakeDb) call(name string) error {
	d.calls = append(d.calls, name)
	if len(d.calls) == d.brokenCall {
		d.brokenState = d.fakeState.clone()
		return errFakeDb
	}
	return nil
}

func (d *fakeDb) write(name string) error {
	if err := d.call(name); err != nil || len(d.beforeWrites) == 0 {
		return err
	}
	before := d.beforeWrites[0]
	d.beforeWrites = d.beforeWrites[1:]
	return before()
}

func (d *fakeDb) Connect(ctx context.Context, cb func(conn ports.DbConnection) error) error {
	if err := d.call("Connect"); err != nil {
		return err
	}
	return cb(fakeConnection{d})
}

type fakeConnection struct {
	d *fakeDb
}

func (c fakeConnection) Client() ports.ClientReadRepository { return fakeClientReads{c.d} }
func (c fakeConnection) User() ports.UserReadRepository     { return fakeUserReads{c.d} }
func (c fakeConnection) Credential() ports.CredentialReadRepository {
	return fakeCredentialReads{c.d}
}
func (c fakeConnection) UserSession() ports.UserSessionReadRepository {
	return fakeUserSessionReads{c.d}
}
func (c fakeConnection) AuthorizationCode() ports.AuthorizationCodeReadRepository {
	return fakeCodeReads{c.d}
}
func (c fakeConnection) AuthorizationSession() ports.AuthorizationSessionReadRepository {
	return fakeAuthorizationSessionReads{c.d}
}
func (c fakeConnection) EmailVerificationWindow() ports.EmailVerificationWindowReadRepository {
	return fakeWindowReads{c.d}
}
func (c fakeConnection) AccountSession() ports.AccountSessionReadRepository {
	return fakeAccountSessionReads{c.d}
}
func (c fakeConnection) EmailChange() ports.EmailChangeReadRepository {
	return fakeEmailChangeReads{c.d}
}
func (c fakeConnection) AccountUndo() ports.AccountUndoReadRepository { return fakeUndoReads{c.d} }
func (c fakeConnection) SecurityEvent() ports.SecurityEventReadRepository {
	return fakeEventReads{c.d}
}
func (c fakeConnection) SecurityEventPartition() ports.SecurityEventPartitionRepository {
	return fakePartitions{c.d}
}
func (c fakeConnection) OutboxEvent() ports.OutboxEventReadRepository { return fakeOutboxReads{c.d} }

func (c fakeConnection) Transact(ctx context.Context, cb func(tx ports.Transaction)) (int64, error) {
	if err := c.d.write("Transact"); err != nil {
		return 0, err
	}
	tx := &fakeTransaction{}
	cb(tx)
	return c.d.commit(tx)
}

func (c fakeConnection) TransactOutboxEvents(ctx context.Context, limit int, shouldListDead bool, now time.Time, cb func(ctx context.Context, items []entities.OutboxEvent, tx ports.Transaction)) (int64, error) {
	if err := c.d.call("TransactOutboxEvents"); err != nil {
		return 0, err
	}
	var items []entities.OutboxEvent
	for _, event := range c.d.outbox {
		if event.IsDead == shouldListDead && !event.FiresAt.After(now) {
			items = append(items, event)
		}
	}
	slices.SortStableFunc(items, func(a, b entities.OutboxEvent) int { return a.FiresAt.Compare(b.FiresAt) })
	items = items[:min(len(items), limit)]
	if len(items) == 0 {
		return 0, nil
	}
	tx := &fakeTransaction{}
	cb(ctx, items, tx)
	return c.d.commit(tx)
}

func (d *fakeDb) commit(tx *fakeTransaction) (int64, error) {
	state := d.fakeState.clone()
	var total int64
	for _, op := range tx.ops {
		count, err := op(&state)
		if err != nil {
			return 0, err
		}
		total += count
	}
	d.fakeState = state
	return total, nil
}

func fakeGet[K comparable, V any](d *fakeDb, name string, items map[K]V, key K) (*V, error) {
	if err := d.call(name); err != nil {
		return nil, err
	}
	if item, ok := items[key]; ok {
		return &item, nil
	}
	return nil, nil
}

func fakeFind[K comparable, V any](d *fakeDb, name string, items map[K]V, matches func(item V) bool) (*V, error) {
	if err := d.call(name); err != nil {
		return nil, err
	}
	for _, item := range items {
		if matches(item) {
			return &item, nil
		}
	}
	return nil, nil
}

type fakeClientReads struct{ d *fakeDb }

func (r fakeClientReads) Get(ctx context.Context, id valueobjects.ClientId) (*entities.Client, error) {
	return fakeGet(r.d, "Client.Get", r.d.clients, id)
}

type fakeUserReads struct{ d *fakeDb }

func (r fakeUserReads) Get(ctx context.Context, id valueobjects.UserId) (*entities.User, error) {
	return fakeGet(r.d, "User.Get", r.d.users, id)
}

func (r fakeUserReads) GetByEmail(ctx context.Context, email string) (*entities.User, error) {
	if err := r.d.call("User.GetByEmail"); err != nil {
		return nil, err
	}
	return r.d.userByEmail(email), nil
}

type fakeCredentialReads struct{ d *fakeDb }

func (r fakeCredentialReads) Get(ctx context.Context, id []byte) (*entities.Credential, error) {
	return fakeGet(r.d, "Credential.Get", r.d.credentials, string(id))
}

func (r fakeCredentialReads) ListByUser(ctx context.Context, userId valueobjects.UserId) ([]entities.Credential, error) {
	if err := r.d.call("Credential.ListByUser"); err != nil {
		return nil, err
	}
	return r.list(userId), nil
}

func (r fakeCredentialReads) ListIdsByUser(ctx context.Context, userId valueobjects.UserId) ([][]byte, error) {
	if err := r.d.call("Credential.ListIdsByUser"); err != nil {
		return nil, err
	}
	var ids [][]byte
	for _, credential := range r.list(userId) {
		ids = append(ids, credential.Id)
	}
	return ids, nil
}

func (r fakeCredentialReads) list(userId valueobjects.UserId) []entities.Credential {
	var credentials []entities.Credential
	for _, credential := range r.d.credentials {
		if credential.UserId == userId {
			credentials = append(credentials, credential)
		}
	}
	slices.SortFunc(credentials, func(a, b entities.Credential) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), bytes.Compare(a.Id, b.Id))
	})
	return credentials
}

type fakeUserSessionReads struct{ d *fakeDb }

func (r fakeUserSessionReads) Get(ctx context.Context, hashedRefreshToken valueobjects.Sha256Hash) (*entities.UserSession, error) {
	return fakeFind(r.d, "UserSession.Get", r.d.userSessions, func(s entities.UserSession) bool {
		return s.HashedRefreshToken == hashedRefreshToken
	})
}

func (r fakeUserSessionReads) GetById(ctx context.Context, id valueobjects.UserSessionId) (*entities.UserSession, error) {
	return fakeGet(r.d, "UserSession.GetById", r.d.userSessions, id)
}

func (r fakeUserSessionReads) ListLatestByUser(ctx context.Context, userId valueobjects.UserId, limit int, now time.Time) ([]entities.UserSession, error) {
	if err := r.d.call("UserSession.ListLatestByUser"); err != nil {
		return nil, err
	}
	var sessions []entities.UserSession
	for _, session := range r.d.userSessions {
		if session.UserId == userId && !session.IsExpired(now) {
			sessions = append(sessions, session)
		}
	}
	slices.SortFunc(sessions, func(a, b entities.UserSession) int {
		return cmp.Or(b.AuthenticatedAt.Compare(a.AuthenticatedAt), bytes.Compare(a.Id[:], b.Id[:]))
	})
	return sessions[:min(len(sessions), limit)], nil
}

type fakeCodeReads struct{ d *fakeDb }

func (r fakeCodeReads) Get(ctx context.Context, hashedValue valueobjects.Sha256Hash) (*entities.AuthorizationCode, error) {
	return fakeGet(r.d, "AuthorizationCode.Get", r.d.codes, hashedValue)
}

type fakeAuthorizationSessionReads struct{ d *fakeDb }

func (r fakeAuthorizationSessionReads) Get(ctx context.Context, hashedId valueobjects.Sha256Hash) (*entities.AuthorizationSession, error) {
	return fakeGet(r.d, "AuthorizationSession.Get", r.d.authorizationSessions, hashedId)
}

func (r fakeAuthorizationSessionReads) GetByHashedEmailCode(ctx context.Context, hashedEmailCode valueobjects.Sha256Hash) (*entities.AuthorizationSession, error) {
	return fakeFind(r.d, "AuthorizationSession.GetByHashedEmailCode", r.d.authorizationSessions, func(s entities.AuthorizationSession) bool {
		return s.HashedEmailCode != nil && *s.HashedEmailCode == hashedEmailCode
	})
}

type fakeWindowReads struct{ d *fakeDb }

func (r fakeWindowReads) Get(ctx context.Context, hashedRecipient valueobjects.Sha256Hash, length time.Duration, start time.Time) (*entities.EmailVerificationWindow, error) {
	return fakeGet(r.d, "EmailVerificationWindow.Get", r.d.windows, fakeWindowKey{hashedRecipient, length, start.UnixNano()})
}

type fakeAccountSessionReads struct{ d *fakeDb }

func (r fakeAccountSessionReads) Get(ctx context.Context, hashedId valueobjects.Sha256Hash) (*entities.AccountSession, error) {
	return fakeGet(r.d, "AccountSession.Get", r.d.accountSessions, hashedId)
}

type fakeEmailChangeReads struct{ d *fakeDb }

func (r fakeEmailChangeReads) GetByUser(ctx context.Context, userId valueobjects.UserId) (*entities.EmailChange, error) {
	return fakeGet(r.d, "EmailChange.GetByUser", r.d.emailChanges, userId)
}

func (r fakeEmailChangeReads) GetByHashedCode(ctx context.Context, hashedCode valueobjects.Sha256Hash) (*entities.EmailChange, error) {
	return fakeFind(r.d, "EmailChange.GetByHashedCode", r.d.emailChanges, func(c entities.EmailChange) bool {
		return c.HashedCode == hashedCode
	})
}

type fakeUndoReads struct{ d *fakeDb }

func (r fakeUndoReads) Get(ctx context.Context, hashedCode valueobjects.Sha256Hash) (*entities.AccountUndo, error) {
	return fakeGet(r.d, "AccountUndo.Get", r.d.undos, hashedCode)
}

func (r fakeUndoReads) IsEmailReserved(ctx context.Context, email string, exceptUserId *valueobjects.UserId, now time.Time) (bool, error) {
	if err := r.d.call("AccountUndo.IsEmailReserved"); err != nil {
		return false, err
	}
	return r.d.isEmailReserved(email, exceptUserId, now), nil
}

type fakeEventReads struct{ d *fakeDb }

func (r fakeEventReads) ListLatestByUser(ctx context.Context, userId valueobjects.UserId, exceptType valueobjects.SecurityEventType, limit int, since time.Time) ([]entities.SecurityEvent, error) {
	if err := r.d.call("SecurityEvent.ListLatestByUser"); err != nil {
		return nil, err
	}
	var events []entities.SecurityEvent
	for _, event := range r.d.events {
		if event.UserId == userId && event.Type != exceptType && event.CreatedAt.After(since) {
			events = append(events, event)
		}
	}
	slices.SortFunc(events, func(a, b entities.SecurityEvent) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), bytes.Compare(b.Id[:], a.Id[:]))
	})
	return events[:min(len(events), limit)], nil
}

type fakePartitions struct{ d *fakeDb }

func (r fakePartitions) ListMonths(ctx context.Context) ([]time.Time, error) {
	if err := r.d.call("SecurityEventPartition.ListMonths"); err != nil {
		return nil, err
	}
	return slices.Clone(r.d.months), nil
}

func (r fakePartitions) Create(ctx context.Context, month time.Time) error {
	if err := r.d.write("SecurityEventPartition.Create"); err != nil {
		return err
	}
	if !containsMonth(r.d.detachedMonths, month) {
		r.d.months = append(r.d.months, month)
	}
	return nil
}

func (r fakePartitions) Drop(ctx context.Context, month time.Time) error {
	if err := r.d.write("SecurityEventPartition.Drop"); err != nil {
		return err
	}
	r.d.months = slices.DeleteFunc(slices.Clone(r.d.months), month.Equal)
	return nil
}

type fakeOutboxReads struct{ d *fakeDb }

func (r fakeOutboxReads) GetOldestFiresAt(ctx context.Context) (*time.Time, error) {
	if err := r.d.call("OutboxEvent.GetOldestFiresAt"); err != nil {
		return nil, err
	}
	var oldest *time.Time
	for _, event := range r.d.outbox {
		if !event.IsDead && (oldest == nil || event.FiresAt.Before(*oldest)) {
			oldest = &event.FiresAt
		}
	}
	return oldest, nil
}

func (r fakeOutboxReads) CountDead(ctx context.Context) (int64, error) {
	if err := r.d.call("OutboxEvent.CountDead"); err != nil {
		return 0, err
	}
	var count int64
	for _, event := range r.d.outbox {
		if event.IsDead {
			count++
		}
	}
	return count, nil
}

type fakeTransaction struct {
	ops []func(s *fakeState) (int64, error)
}

func (t *fakeTransaction) Client() ports.ClientWriteRepository { return fakeClientWrites{t} }
func (t *fakeTransaction) User() ports.UserWriteRepository     { return fakeUserWrites{t} }
func (t *fakeTransaction) Credential() ports.CredentialWriteRepository {
	return fakeCredentialWrites{t}
}
func (t *fakeTransaction) UserSession() ports.UserSessionWriteRepository {
	return fakeUserSessionWrites{t}
}
func (t *fakeTransaction) AuthorizationCode() ports.AuthorizationCodeWriteRepository {
	return fakeCodeWrites{t}
}
func (t *fakeTransaction) AuthorizationSession() ports.AuthorizationSessionWriteRepository {
	return fakeAuthorizationSessionWrites{t}
}
func (t *fakeTransaction) EmailVerificationWindow() ports.EmailVerificationWindowWriteRepository {
	return fakeWindowWrites{t}
}
func (t *fakeTransaction) AccountSession() ports.AccountSessionWriteRepository {
	return fakeAccountSessionWrites{t}
}
func (t *fakeTransaction) EmailChange() ports.EmailChangeWriteRepository {
	return fakeEmailChangeWrites{t}
}
func (t *fakeTransaction) AccountUndo() ports.AccountUndoWriteRepository { return fakeUndoWrites{t} }
func (t *fakeTransaction) SecurityEvent() ports.SecurityEventWriteRepository {
	return fakeEventWrites{t}
}
func (t *fakeTransaction) OutboxEvent() ports.OutboxEventWriteRepository { return fakeOutboxWrites{t} }

func (t *fakeTransaction) add(op func(s *fakeState) (int64, error)) {
	t.ops = append(t.ops, op)
}

// mustAffect adds a write that fails the transaction if it returns false.
func (t *fakeTransaction) mustAffect(op func(s *fakeState) bool) {
	t.add(func(s *fakeState) (int64, error) {
		if !op(s) {
			return 0, ports.ErrTransactionFailed
		}
		return 1, nil
	})
}

func fakeInsert[K comparable, V any](items map[K]V, key K, item V) bool {
	if _, ok := items[key]; ok {
		return false
	}
	items[key] = item
	return true
}

func fakeUpdate[K comparable, V any](items map[K]V, key K, update func(item *V) bool) bool {
	item, ok := items[key]
	if !ok || !update(&item) {
		return false
	}
	items[key] = item
	return true
}

func fakeDelete[K comparable, V any](items map[K]V, matches func(item V) bool) int64 {
	before := len(items)
	maps.DeleteFunc(items, func(_ K, item V) bool { return matches(item) })
	return int64(before - len(items))
}

func fakeDeleteExpired[K comparable, V any](items map[K]V, expiresAt func(item V) time.Time, before time.Time, limit int) int64 {
	return fakeDelete(items, func(item V) bool {
		if limit == 0 || !expiresAt(item).Before(before) {
			return false
		}
		limit--
		return true
	})
}

type fakeClientWrites struct{ t *fakeTransaction }

func (r fakeClientWrites) Create(item *entities.Client) {
	client := *item
	r.t.mustAffect(func(s *fakeState) bool { return fakeInsert(s.clients, client.Id, client) })
}

func (r fakeClientWrites) AddSecret(id valueobjects.ClientId, hashedSecret valueobjects.Sha256Hash) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeUpdate(s.clients, id, func(c *entities.Client) bool {
			c.HashedSecrets = append(slices.Clone(c.HashedSecrets), hashedSecret)
			return true
		})
	})
}

func (r fakeClientWrites) DeleteOldSecrets(id valueobjects.ClientId) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeUpdate(s.clients, id, func(c *entities.Client) bool {
			c.HashedSecrets = slices.Clone(c.HashedSecrets[len(c.HashedSecrets)-1:])
			return true
		})
	})
}

type fakeUserWrites struct{ t *fakeTransaction }

func (r fakeUserWrites) Create(item *entities.User) {
	user := *item
	r.t.mustAffect(func(s *fakeState) bool {
		return s.userByEmail(user.Email) == nil && fakeInsert(s.users, user.Id, user)
	})
}

func (r fakeUserWrites) UpdateEmail(id valueobjects.UserId, email string) {
	r.t.mustAffect(func(s *fakeState) bool {
		if owner := s.userByEmail(email); owner != nil && owner.Id != id {
			return false
		}
		return fakeUpdate(s.users, id, func(u *entities.User) bool {
			u.Email = email
			return true
		})
	})
}

func (r fakeUserWrites) RecordUndo(id valueobjects.UserId, now time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeUpdate(s.users, id, func(u *entities.User) bool {
			u.UndoneAt = &now
			return true
		})
	})
}

func (r fakeUserWrites) EnsureEmailUnchanged(id valueobjects.UserId, email string, since time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		user, ok := s.users[id]
		return ok && utils.NormalizeEmail(user.Email) == utils.NormalizeEmail(email) && !user.IsUndoneSince(since)
	})
}

type fakeCredentialWrites struct{ t *fakeTransaction }

func (r fakeCredentialWrites) EnsureExists(id []byte) {
	r.t.mustAffect(func(s *fakeState) bool {
		_, ok := s.credentials[string(id)]
		return ok
	})
}

func (r fakeCredentialWrites) Create(item *entities.Credential) {
	credential := *item
	r.t.add(func(s *fakeState) (int64, error) {
		if _, ok := s.users[credential.UserId]; !ok {
			return 0, errFakeForeignKey
		}
		if !fakeInsert(s.credentials, string(credential.Id), credential) {
			return 0, ports.ErrTransactionFailed
		}
		return 1, nil
	})
}

func (r fakeCredentialWrites) RecordAssertion(item *entities.Credential) {
	credential := *item
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeUpdate(s.credentials, string(credential.Id), func(c *entities.Credential) bool {
			if c.SignCount >= credential.SignCount && (c.SignCount != 0 || credential.SignCount != 0) {
				return false
			}
			c.SignCount, c.BackedUp, c.LastUsedAt = credential.SignCount, credential.BackedUp, credential.LastUsedAt
			return true
		})
	})
}

func (r fakeCredentialWrites) DeleteUnlessLast(id []byte, userId valueobjects.UserId) {
	r.t.mustAffect(func(s *fakeState) bool {
		count := 0
		for _, credential := range s.credentials {
			if credential.UserId == userId {
				count++
			}
		}
		return count > 1 && s.deleteCredentials(func(c entities.Credential) bool {
			return bytes.Equal(c.Id, id) && c.UserId == userId
		}) > 0
	})
}

func (r fakeCredentialWrites) DeleteByUser(userId valueobjects.UserId) {
	r.t.add(func(s *fakeState) (int64, error) {
		return s.deleteCredentials(func(c entities.Credential) bool { return c.UserId == userId }), nil
	})
}

type fakeUserSessionWrites struct{ t *fakeTransaction }

func (r fakeUserSessionWrites) Create(item *entities.UserSession) {
	session := *item
	r.t.add(func(s *fakeState) (int64, error) {
		if _, ok := s.credentials[string(session.CredentialId)]; !ok {
			return 0, errFakeForeignKey
		}
		if !fakeInsert(s.userSessions, session.Id, session) {
			return 0, ports.ErrTransactionFailed
		}
		return 1, nil
	})
}

func (r fakeUserSessionWrites) Extend(id valueobjects.UserSessionId, oldHashedRefreshToken valueobjects.Sha256Hash, newHashedRefreshToken valueobjects.Sha256Hash, expiresAt time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeUpdate(s.userSessions, id, func(session *entities.UserSession) bool {
			if session.HashedRefreshToken != oldHashedRefreshToken {
				return false
			}
			session.HashedRefreshToken, session.ExpiresAt = newHashedRefreshToken, expiresAt
			return true
		})
	})
}

func (r fakeUserSessionWrites) Delete(id valueobjects.UserSessionId) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeDelete(s.userSessions, func(session entities.UserSession) bool { return session.Id == id }) > 0
	})
}

func (r fakeUserSessionWrites) DeleteExpired(before time.Time, limit int) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDeleteExpired(s.userSessions, func(session entities.UserSession) time.Time { return session.ExpiresAt }, before, limit), nil
	})
}

type fakeCodeWrites struct{ t *fakeTransaction }

func (r fakeCodeWrites) Create(item *entities.AuthorizationCode) {
	code := *item
	r.t.add(func(s *fakeState) (int64, error) {
		if _, ok := s.credentials[string(code.CredentialId)]; !ok {
			return 0, errFakeForeignKey
		}
		if !fakeInsert(s.codes, code.HashedValue, code) {
			return 0, ports.ErrTransactionFailed
		}
		return 1, nil
	})
}

func (r fakeCodeWrites) Redeem(hashedValue valueobjects.Sha256Hash, userSessionId valueobjects.UserSessionId, now time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeUpdate(s.codes, hashedValue, func(code *entities.AuthorizationCode) bool {
			if code.IsRedeemed() || code.IsExpired(now) {
				return false
			}
			code.UserSessionId = &userSessionId
			return true
		})
	})
}

func (r fakeCodeWrites) Delete(hashedValue valueobjects.Sha256Hash, now time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeDelete(s.codes, func(code entities.AuthorizationCode) bool {
			return code.HashedValue == hashedValue && !code.IsRedeemed() && !code.IsExpired(now)
		}) > 0
	})
}

func (r fakeCodeWrites) DeleteExpired(before time.Time, limit int) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDeleteExpired(s.codes, func(code entities.AuthorizationCode) time.Time { return code.ExpiresAt }, before, limit), nil
	})
}

type fakeAuthorizationSessionWrites struct{ t *fakeTransaction }

func (r fakeAuthorizationSessionWrites) Create(item *entities.AuthorizationSession) {
	session := *item
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeInsert(s.authorizationSessions, session.HashedId, session)
	})
}

func (r fakeAuthorizationSessionWrites) Delete(hashedId valueobjects.Sha256Hash) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeDelete(s.authorizationSessions, func(session entities.AuthorizationSession) bool { return session.HashedId == hashedId }) > 0
	})
}

func (r fakeAuthorizationSessionWrites) DeleteExpired(before time.Time, limit int) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDeleteExpired(s.authorizationSessions, func(session entities.AuthorizationSession) time.Time { return session.ExpiresAt }, before, limit), nil
	})
}

func (r fakeAuthorizationSessionWrites) IncreaseEmailCodeActivationAttemptCount(hashedCode valueobjects.Sha256Hash, maxCount uint32, now time.Time) {
	r.updateByCode(hashedCode, maxCount, now, func(session *entities.AuthorizationSession) bool {
		session.EmailCodeActivationAttemptCount++
		return true
	})
}

func (r fakeAuthorizationSessionWrites) ActivateEmailCode(hashedCode valueobjects.Sha256Hash, userId valueobjects.UserId, authChallenge valueobjects.Challenge, maxCount uint32, now time.Time) {
	r.updateByCode(hashedCode, maxCount, now, func(session *entities.AuthorizationSession) bool {
		if session.UserId != nil {
			return false
		}
		session.UserId, session.AuthenticatorChallenge = &userId, authChallenge
		return true
	})
}

func (r fakeAuthorizationSessionWrites) updateByCode(hashedCode valueobjects.Sha256Hash, maxCount uint32, now time.Time, update func(session *entities.AuthorizationSession) bool) {
	r.t.mustAffect(func(s *fakeState) bool {
		for hashedId, session := range s.authorizationSessions {
			if session.HashedEmailCode != nil && *session.HashedEmailCode == hashedCode {
				return !session.EmailCodeAttemptsExhausted(maxCount) && !session.IsExpired(now) && fakeUpdate(s.authorizationSessions, hashedId, update)
			}
		}
		return false
	})
}

func (r fakeAuthorizationSessionWrites) UpdateEmail(hashedId valueobjects.Sha256Hash, email string, hashedCode valueobjects.Sha256Hash, now time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeUpdate(s.authorizationSessions, hashedId, func(session *entities.AuthorizationSession) bool {
			if session.UserId != nil || session.IsExpired(now) {
				return false
			}
			session.Email, session.HashedEmailCode, session.EmailCodeActivationAttemptCount = &email, &hashedCode, 0
			return true
		})
	})
}

type fakeWindowWrites struct{ t *fakeTransaction }

func (r fakeWindowWrites) IncreaseSendCount(item *entities.EmailVerificationWindow, maxCount uint32) {
	window := *item
	r.t.mustAffect(func(s *fakeState) bool {
		key := fakeWindowKey{window.HashedRecipient, window.Length, window.Start.UnixNano()}
		return fakeInsert(s.windows, key, window) || fakeUpdate(s.windows, key, func(w *entities.EmailVerificationWindow) bool {
			w.SendCount++
			return w.SendCount <= maxCount
		})
	})
}

func (r fakeWindowWrites) DeleteExpired(before time.Time, limit int) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDeleteExpired(s.windows, func(w entities.EmailVerificationWindow) time.Time { return w.ExpiresAt }, before, limit), nil
	})
}

type fakeAccountSessionWrites struct{ t *fakeTransaction }

func (r fakeAccountSessionWrites) Create(item *entities.AccountSession) {
	session := *item
	r.t.add(func(s *fakeState) (int64, error) {
		if _, ok := s.credentials[string(session.CredentialId)]; !ok {
			return 0, errFakeForeignKey
		}
		if !fakeInsert(s.accountSessions, session.HashedId, session) {
			return 0, ports.ErrTransactionFailed
		}
		return 1, nil
	})
}

func (r fakeAccountSessionWrites) ReplaceChallenge(hashedId valueobjects.Sha256Hash, oldChallenge valueobjects.Challenge, newChallenge valueobjects.Challenge, now time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeUpdate(s.accountSessions, hashedId, func(session *entities.AccountSession) bool {
			if session.AuthenticatorChallenge != oldChallenge || session.IsExpired(now) {
				return false
			}
			session.AuthenticatorChallenge = newChallenge
			return true
		})
	})
}

func (r fakeAccountSessionWrites) Delete(hashedId valueobjects.Sha256Hash) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDelete(s.accountSessions, func(session entities.AccountSession) bool { return session.HashedId == hashedId }), nil
	})
}

func (r fakeAccountSessionWrites) DeleteExpired(before time.Time, limit int) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDeleteExpired(s.accountSessions, func(session entities.AccountSession) time.Time { return session.ExpiresAt }, before, limit), nil
	})
}

type fakeEmailChangeWrites struct{ t *fakeTransaction }

func (r fakeEmailChangeWrites) Save(item *entities.EmailChange) {
	change := *item
	r.t.add(func(s *fakeState) (int64, error) {
		s.emailChanges[change.UserId] = change
		return 1, nil
	})
}

func (r fakeEmailChangeWrites) Delete(hashedCode valueobjects.Sha256Hash, now time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeDelete(s.emailChanges, func(c entities.EmailChange) bool { return c.HashedCode == hashedCode && !c.IsExpired(now) }) > 0
	})
}

func (r fakeEmailChangeWrites) DeleteByUser(userId valueobjects.UserId) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDelete(s.emailChanges, func(c entities.EmailChange) bool { return c.UserId == userId }), nil
	})
}

func (r fakeEmailChangeWrites) DeleteExpired(before time.Time, limit int) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDeleteExpired(s.emailChanges, func(c entities.EmailChange) time.Time { return c.ExpiresAt }, before, limit), nil
	})
}

type fakeUndoWrites struct{ t *fakeTransaction }

func (r fakeUndoWrites) EnsureEmailNotReserved(email string, now time.Time) {
	r.t.mustAffect(func(s *fakeState) bool { return !s.isEmailReserved(email, nil, now) })
}

func (r fakeUndoWrites) Create(item *entities.AccountUndo) {
	undo := *item
	r.t.mustAffect(func(s *fakeState) bool {
		for _, other := range s.undos {
			if other.UserId == undo.UserId && !undo.CreatedAt.After(other.CreatedAt) {
				undo.CreatedAt = other.CreatedAt.Add(time.Microsecond)
			}
		}
		return fakeInsert(s.undos, undo.HashedCode, undo)
	})
}

func (r fakeUndoWrites) Delete(hashedCode valueobjects.Sha256Hash, now time.Time) {
	r.t.mustAffect(func(s *fakeState) bool {
		return fakeDelete(s.undos, func(u entities.AccountUndo) bool { return u.HashedCode == hashedCode && !u.IsExpired(now) }) > 0
	})
}

func (r fakeUndoWrites) DeleteNewer(userId valueobjects.UserId, than time.Time) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDelete(s.undos, func(u entities.AccountUndo) bool { return u.UserId == userId && u.CreatedAt.After(than) }), nil
	})
}

func (r fakeUndoWrites) DeleteByEmail(userId valueobjects.UserId, email string) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDelete(s.undos, func(u entities.AccountUndo) bool {
			return u.UserId == userId && utils.NormalizeEmail(u.Email) == utils.NormalizeEmail(email)
		}), nil
	})
}

func (r fakeUndoWrites) DeleteExpired(before time.Time, limit int) {
	r.t.add(func(s *fakeState) (int64, error) {
		return fakeDeleteExpired(s.undos, func(u entities.AccountUndo) time.Time { return u.ExpiresAt }, before, limit), nil
	})
}

type fakeEventWrites struct{ t *fakeTransaction }

func (r fakeEventWrites) Create(item *entities.SecurityEvent) {
	event := *item
	r.t.add(func(s *fakeState) (int64, error) {
		if _, ok := s.users[event.UserId]; !ok {
			return 0, errFakeForeignKey
		}
		s.events = append(s.events, event)
		return 1, nil
	})
}

type fakeOutboxWrites struct{ t *fakeTransaction }

func (r fakeOutboxWrites) SendEmail(id valueobjects.RandomId, data *ports.SendEmailOutboxEventData, now time.Time) {
	event := entities.OutboxEvent{Id: id, Data: *data, FiresAt: now, CreatedAt: now}
	r.t.add(func(s *fakeState) (int64, error) {
		s.outbox = append(s.outbox, event)
		return 1, nil
	})
}

func (r fakeOutboxWrites) Delete(id valueobjects.RandomId) {
	r.t.add(func(s *fakeState) (int64, error) {
		before := len(s.outbox)
		s.outbox = slices.DeleteFunc(s.outbox, func(e entities.OutboxEvent) bool { return e.Id == id })
		return int64(before - len(s.outbox)), nil
	})
}

func (r fakeOutboxWrites) NextAttempt(id valueobjects.RandomId, firesAt time.Time) {
	r.update(id, func(e *entities.OutboxEvent) { e.FiresAt = firesAt })
}

func (r fakeOutboxWrites) MarkAsDead(id valueobjects.RandomId) {
	r.update(id, func(e *entities.OutboxEvent) { e.IsDead = true })
}

func (r fakeOutboxWrites) update(id valueobjects.RandomId, update func(e *entities.OutboxEvent)) {
	r.t.add(func(s *fakeState) (int64, error) {
		for i := range s.outbox {
			if s.outbox[i].Id == id {
				s.outbox[i].AttemptCount++
				update(&s.outbox[i])
				return 1, nil
			}
		}
		return 0, nil
	})
}
