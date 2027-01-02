package adapters

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var _ ports.DbClient = (*YsqlClient)(nil)

const outboxSaveTimeout = 10 * time.Second

var errEmailMacMismatch = errors.New("stored email MAC does not match the configured MAC key")

type YsqlClient struct {
	pool *pgxpool.Pool
	kms  ports.KmsClient
}

func NewYsqlClient(pool *pgxpool.Pool, kms ports.KmsClient) *YsqlClient {
	return &YsqlClient{pool, kms}
}

func (c *YsqlClient) Connect(ctx context.Context, cb func(conn ports.DbConnection) error) error {
	return c.pool.AcquireFunc(ctx, func(conn *pgxpool.Conn) error {
		return cb(&ysqlConnection{conn, c.kms})
	})
}

func (c *YsqlClient) CheckEmailMac(ctx context.Context) error {
	return c.pool.AcquireFunc(ctx, func(conn *pgxpool.Conn) error {
		var (
			id, storedMac []byte
			env           envelope
			userId        valueobjects.UserId
			data          userData
		)
		found, err := (&ysqlConnection{conn, c.kms}).get(ctx,
			`SELECT id, email_mac, encrypted_data, encrypted_dek FROM "user" LIMIT 1`,
			nil,
			&id, &storedMac, &env.encryptedData, &env.encryptedDek,
		)
		if !found || err != nil {
			return err
		}
		if err := copyExact(userId[:], id); err != nil {
			return err
		}
		if err := openEnvelope(ctx, c.kms, userAad(userId), env, &data); err != nil {
			return err
		}
		mac, err := userEmailMac(ctx, c.kms, data.Email)
		if err != nil {
			return err
		}
		if !bytes.Equal(mac, storedMac) {
			return errEmailMacMismatch
		}
		return nil
	})
}

type ysqlConnection struct {
	conn *pgxpool.Conn
	kms  ports.KmsClient
}

func (c *ysqlConnection) Client() ports.ClientReadRepository {
	return clientReadRepository{c}
}

func (c *ysqlConnection) User() ports.UserReadRepository {
	return userReadRepository{c}
}

func (c *ysqlConnection) Credential() ports.CredentialReadRepository {
	return credentialReadRepository{c}
}

func (c *ysqlConnection) UserSession() ports.UserSessionReadRepository {
	return userSessionReadRepository{c}
}

func (c *ysqlConnection) AuthorizationCode() ports.AuthorizationCodeReadRepository {
	return authorizationCodeReadRepository{c}
}

func (c *ysqlConnection) AuthorizationSession() ports.AuthorizationSessionReadRepository {
	return authorizationSessionReadRepository{c}
}

func (c *ysqlConnection) EmailVerificationWindow() ports.EmailVerificationWindowReadRepository {
	return emailVerificationWindowReadRepository{c}
}

func (c *ysqlConnection) AccountSession() ports.AccountSessionReadRepository {
	return accountSessionReadRepository{c}
}

func (c *ysqlConnection) EmailChange() ports.EmailChangeReadRepository {
	return emailChangeReadRepository{c}
}

func (c *ysqlConnection) AccountUndo() ports.AccountUndoReadRepository {
	return accountUndoReadRepository{c}
}

func (c *ysqlConnection) SecurityEvent() ports.SecurityEventReadRepository {
	return securityEventReadRepository{c}
}

func (c *ysqlConnection) SecurityEventPartition() ports.SecurityEventPartitionRepository {
	return securityEventPartitionRepository{c}
}

func (c *ysqlConnection) OutboxEvent() ports.OutboxEventReadRepository {
	return outboxEventReadRepository{c}
}

func (c *ysqlConnection) Transact(ctx context.Context, cb func(tx ports.Transaction)) (int64, error) {
	t := &ysqlTransaction{kms: c.kms}
	cb(t)
	stmts, err := t.prepare(ctx)
	if len(stmts) == 0 || err != nil {
		return 0, err
	}

	tx, err := c.conn.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	return commit(ctx, tx, stmts)
}

func (c *ysqlConnection) TransactOutboxEvents(ctx context.Context, limit int, shouldListDead bool, now time.Time, cb func(ctx context.Context, items []entities.OutboxEvent, tx ports.Transaction)) (int64, error) {
	tx, err := c.conn.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	items, err := c.lockOutboxEvents(ctx, tx, limit, shouldListDead, now)
	if len(items) == 0 || err != nil {
		return 0, err
	}
	t := &ysqlTransaction{kms: c.kms}
	cb(ctx, items, t)

	// the events are already handled, so the results must be saved even if ctx is cancelled
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), outboxSaveTimeout)
	defer cancel()
	stmts, err := t.prepare(saveCtx)
	if len(stmts) == 0 || err != nil {
		return 0, err
	}
	return commit(saveCtx, tx, stmts)
}

func (c *ysqlConnection) lockOutboxEvents(ctx context.Context, tx pgx.Tx, limit int, shouldListDead bool, now time.Time) ([]entities.OutboxEvent, error) {
	rows, err := tx.Query(ctx,
		`SELECT id, type, encrypted_data, encrypted_dek, dead, attempt_count, fires_at, created_at FROM outbox_event WHERE dead = $1 AND fires_at <= $2 ORDER BY fires_at LIMIT $3 FOR UPDATE SKIP LOCKED`,
		shouldListDead, now, limit,
	)
	if err != nil {
		return nil, transactionError(err)
	}
	type encryptedEvent struct {
		entities.OutboxEvent
		eventType string
		env       envelope
	}
	encrypted, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (encryptedEvent, error) {
		var (
			id []byte
			e  encryptedEvent
		)
		if err := row.Scan(&id, &e.eventType, &e.env.encryptedData, &e.env.encryptedDek, &e.IsDead, &e.AttemptCount, &e.FiresAt, &e.CreatedAt); err != nil {
			return e, err
		}
		return e, copyExact(e.Id[:], id)
	})
	if err != nil {
		return nil, transactionError(err)
	}

	items := make([]entities.OutboxEvent, len(encrypted))
	for i, e := range encrypted {
		items[i] = e.OutboxEvent
		items[i].Data, err = openOutboxEventData(ctx, c.kms, e.Id, e.eventType, e.env)
		if errors.Is(err, errKmsFailed) {
			return nil, err
		}
		if err != nil {
			items[i].Data = ports.InvalidOutboxEventData{Error: err}
		}
	}
	return items, nil
}

func (c *ysqlConnection) get(ctx context.Context, sql string, args []any, dest ...any) (bool, error) {
	err := c.conn.QueryRow(ctx, sql, args...).Scan(dest...)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

type statement struct {
	sql        string
	args       []any
	mustAffect bool
}

type operation func(ctx context.Context) (statement, error)

// commit doesn't send the statements as one batch, because then YugabyteDB can't retry the ones that had to wait for a locked row.
func commit(ctx context.Context, tx pgx.Tx, stmts []statement) (int64, error) {
	var rowsAffected int64
	for _, s := range stmts {
		tag, err := tx.Exec(ctx, s.sql, s.args...)
		if err != nil {
			return 0, transactionError(err)
		}
		if s.mustAffect && tag.RowsAffected() == 0 {
			return 0, ports.ErrTransactionFailed
		}
		rowsAffected += tag.RowsAffected()
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, transactionError(err)
	}
	return rowsAffected, nil
}

func transactionError(err error) error {
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch pgErr.Code {
		case "23505", "40001", "40P01":
			return fmt.Errorf("%w: %w", ports.ErrTransactionFailed, err)
		}
	}
	return err
}

type ysqlTransaction struct {
	kms ports.KmsClient
	ops []operation
}

func (t *ysqlTransaction) prepare(ctx context.Context) ([]statement, error) {
	stmts := make([]statement, len(t.ops))
	for i, op := range t.ops {
		s, err := op(ctx)
		if err != nil {
			return nil, err
		}
		stmts[i] = s
	}
	return stmts, nil
}

func (t *ysqlTransaction) add(s statement) {
	t.ops = append(t.ops, func(context.Context) (statement, error) {
		return s, nil
	})
}

func (t *ysqlTransaction) addFunc(op operation) {
	t.ops = append(t.ops, op)
}

func (t *ysqlTransaction) Client() ports.ClientWriteRepository {
	return clientWriteRepository{t}
}

func (t *ysqlTransaction) User() ports.UserWriteRepository {
	return userWriteRepository{t}
}

func (t *ysqlTransaction) Credential() ports.CredentialWriteRepository {
	return credentialWriteRepository{t}
}

func (t *ysqlTransaction) UserSession() ports.UserSessionWriteRepository {
	return userSessionWriteRepository{t}
}

func (t *ysqlTransaction) AuthorizationCode() ports.AuthorizationCodeWriteRepository {
	return authorizationCodeWriteRepository{t}
}

func (t *ysqlTransaction) AuthorizationSession() ports.AuthorizationSessionWriteRepository {
	return authorizationSessionWriteRepository{t}
}

func (t *ysqlTransaction) EmailVerificationWindow() ports.EmailVerificationWindowWriteRepository {
	return emailVerificationWindowWriteRepository{t}
}

func (t *ysqlTransaction) AccountSession() ports.AccountSessionWriteRepository {
	return accountSessionWriteRepository{t}
}

func (t *ysqlTransaction) EmailChange() ports.EmailChangeWriteRepository {
	return emailChangeWriteRepository{t}
}

func (t *ysqlTransaction) AccountUndo() ports.AccountUndoWriteRepository {
	return accountUndoWriteRepository{t}
}

func (t *ysqlTransaction) SecurityEvent() ports.SecurityEventWriteRepository {
	return securityEventWriteRepository{t}
}

func (t *ysqlTransaction) OutboxEvent() ports.OutboxEventWriteRepository {
	return outboxEventWriteRepository{t}
}

type clientReadRepository struct {
	c *ysqlConnection
}

func (r clientReadRepository) Get(ctx context.Context, id valueobjects.ClientId) (*entities.Client, error) {
	var (
		name, redirectUri string
		audience          []string
		hashedSecrets     [][]byte
		createdAt         time.Time
	)
	found, err := r.c.get(ctx,
		`SELECT name, audience, hashed_secrets, redirect_uri, created_at FROM client WHERE id = $1`,
		[]any{id[:]},
		&name, &audience, &hashedSecrets, &redirectUri, &createdAt,
	)
	if !found || err != nil {
		return nil, err
	}
	client := &entities.Client{
		Id:            id,
		Name:          name,
		Audience:      audience,
		HashedSecrets: make([]valueobjects.Sha256Hash, len(hashedSecrets)),
		RedirectUri:   redirectUri,
		CreatedAt:     createdAt,
	}
	for i, hashedSecret := range hashedSecrets {
		if err := copyExact(client.HashedSecrets[i][:], hashedSecret); err != nil {
			return nil, err
		}
	}
	return client, nil
}

type clientWriteRepository struct {
	t *ysqlTransaction
}

func (r clientWriteRepository) Create(item *entities.Client) {
	client := *item
	hashedSecrets := make([][]byte, len(client.HashedSecrets))
	for i, hashedSecret := range client.HashedSecrets {
		hashedSecrets[i] = hashedSecret[:]
	}
	r.t.add(statement{
		sql:  `INSERT INTO client (id, name, audience, hashed_secrets, redirect_uri, created_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		args: []any{client.Id[:], client.Name, append([]string{}, client.Audience...), hashedSecrets, client.RedirectUri, client.CreatedAt},
	})
}

func (r clientWriteRepository) AddSecret(id valueobjects.ClientId, hashedSecret valueobjects.Sha256Hash) {
	r.t.add(statement{
		sql:        `UPDATE client SET hashed_secrets = array_append(hashed_secrets, $2) WHERE id = $1`,
		args:       []any{id[:], hashedSecret[:]},
		mustAffect: true,
	})
}

func (r clientWriteRepository) DeleteOldSecrets(id valueobjects.ClientId) {
	r.t.add(statement{
		sql:        `UPDATE client SET hashed_secrets = hashed_secrets[cardinality(hashed_secrets):] WHERE id = $1`,
		args:       []any{id[:]},
		mustAffect: true,
	})
}

type userData struct {
	Email string `json:"email"`
}

func userAad(id valueobjects.UserId) []byte {
	return associatedData("user", "encrypted_data", id[:])
}

func userEmailMac(ctx context.Context, kms ports.KmsClient, email string) ([]byte, error) {
	mac, err := kms.GenerateMac(ctx, []byte(utils.NormalizeEmail(email)))
	if err != nil {
		return nil, fmt.Errorf("generating email mac: %w", err)
	}
	return mac, nil
}

const selectUser = `SELECT id, encrypted_data, encrypted_dek, created_at, undone_at FROM "user"`

type userReadRepository struct {
	c *ysqlConnection
}

func (r userReadRepository) Get(ctx context.Context, id valueobjects.UserId) (*entities.User, error) {
	return r.get(ctx, selectUser+` WHERE id = $1`, id[:])
}

func (r userReadRepository) GetByEmail(ctx context.Context, email string) (*entities.User, error) {
	mac, err := userEmailMac(ctx, r.c.kms, email)
	if err != nil {
		return nil, err
	}
	return r.get(ctx, selectUser+` WHERE email_mac = $1`, mac)
}

func (r userReadRepository) get(ctx context.Context, sql string, key []byte) (*entities.User, error) {
	var (
		id   []byte
		env  envelope
		data userData
		user entities.User
	)
	found, err := r.c.get(ctx, sql, []any{key},
		&id, &env.encryptedData, &env.encryptedDek, &user.CreatedAt, &user.UndoneAt,
	)
	if !found || err != nil {
		return nil, err
	}
	if err := copyExact(user.Id[:], id); err != nil {
		return nil, err
	}
	if err := openEnvelope(ctx, r.c.kms, userAad(user.Id), env, &data); err != nil {
		return nil, err
	}
	user.Email = data.Email
	return &user, nil
}

type userWriteRepository struct {
	t *ysqlTransaction
}

func (r userWriteRepository) Create(item *entities.User) {
	user := *item
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		mac, err := userEmailMac(ctx, r.t.kms, user.Email)
		if err != nil {
			return statement{}, err
		}
		env, err := sealEnvelope(ctx, r.t.kms, userAad(user.Id), userData{Email: user.Email})
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql:  `INSERT INTO "user" (id, email_mac, encrypted_data, encrypted_dek, created_at) VALUES ($1, $2, $3, $4, $5)`,
			args: []any{user.Id[:], mac, env.encryptedData, env.encryptedDek, user.CreatedAt},
		}, nil
	})
}

func (r userWriteRepository) UpdateEmail(id valueobjects.UserId, email string) {
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		mac, err := userEmailMac(ctx, r.t.kms, email)
		if err != nil {
			return statement{}, err
		}
		env, err := sealEnvelope(ctx, r.t.kms, userAad(id), userData{Email: email})
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql:        `UPDATE "user" SET email_mac = $2, encrypted_data = $3, encrypted_dek = $4 WHERE id = $1`,
			args:       []any{id[:], mac, env.encryptedData, env.encryptedDek},
			mustAffect: true,
		}, nil
	})
}

func (r userWriteRepository) RecordUndo(id valueobjects.UserId, now time.Time) {
	r.t.add(statement{
		sql:        `UPDATE "user" SET undone_at = $2 WHERE id = $1`,
		args:       []any{id[:], now},
		mustAffect: true,
	})
}

func (r userWriteRepository) EnsureEmailUnchanged(id valueobjects.UserId, email string, since time.Time) {
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		mac, err := userEmailMac(ctx, r.t.kms, email)
		if err != nil {
			return statement{}, err
		}
		return statement{
			// locked, so that the email can't change before this transaction commits
			sql:        `SELECT 1 FROM "user" WHERE id = $1 AND email_mac = $2 AND (undone_at IS NULL OR undone_at < $3) FOR SHARE`,
			args:       []any{id[:], mac, since},
			mustAffect: true,
		}, nil
	})
}

const selectCredential = `SELECT id, user_id, method, public_key, aaguid, sign_count, backup_eligible, backed_up, created_at, last_used_at, restricted_until FROM credential`

type credentialReadRepository struct {
	c *ysqlConnection
}

func (r credentialReadRepository) Get(ctx context.Context, id []byte) (*entities.Credential, error) {
	credentials, err := r.list(ctx, selectCredential+` WHERE id = $1`, id)
	if len(credentials) == 0 || err != nil {
		return nil, err
	}
	return &credentials[0], nil
}

func (r credentialReadRepository) ListByUser(ctx context.Context, userId valueobjects.UserId) ([]entities.Credential, error) {
	return r.list(ctx, selectCredential+` WHERE user_id = $1 ORDER BY created_at, id`, userId[:])
}

func (r credentialReadRepository) list(ctx context.Context, sql string, key []byte) ([]entities.Credential, error) {
	rows, err := r.c.conn.Query(ctx, sql, key)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (entities.Credential, error) {
		var (
			userId, aaguid []byte
			method         string
			signCount      int64
			credential     entities.Credential
		)
		if err := row.Scan(
			&credential.Id, &userId, &method, &credential.PublicKey, &aaguid, &signCount,
			&credential.BackupEligible, &credential.BackedUp, &credential.CreatedAt, &credential.LastUsedAt, &credential.RestrictedUntil,
		); err != nil {
			return entities.Credential{}, err
		}
		if err := errors.Join(
			copyExact(credential.UserId[:], userId),
			copyExact(credential.Aaguid[:], aaguid),
		); err != nil {
			return entities.Credential{}, err
		}
		var err error
		if credential.Method, err = parsePasskeyMethod(method); err != nil {
			return entities.Credential{}, err
		}
		if credential.SignCount, err = toUint32(signCount); err != nil {
			return entities.Credential{}, err
		}
		return credential, nil
	})
}

func (r credentialReadRepository) ListIdsByUser(ctx context.Context, userId valueobjects.UserId) ([][]byte, error) {
	rows, err := r.c.conn.Query(ctx, `SELECT id FROM credential WHERE user_id = $1`, userId[:])
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[[]byte])
}

type credentialWriteRepository struct {
	t *ysqlTransaction
}

func (r credentialWriteRepository) EnsureExists(id []byte) {
	r.t.add(statement{
		sql:        `SELECT 1 FROM credential WHERE id = $1 FOR KEY SHARE`,
		args:       []any{id},
		mustAffect: true,
	})
}

func (r credentialWriteRepository) Create(item *entities.Credential) {
	credential := *item
	r.t.add(statement{
		sql: `INSERT INTO credential (id, user_id, method, public_key, aaguid, sign_count, backup_eligible, backed_up, created_at, last_used_at, restricted_until) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		args: []any{
			credential.Id, credential.UserId[:], string(credential.Method), credential.PublicKey, credential.Aaguid[:],
			int64(credential.SignCount), credential.BackupEligible, credential.BackedUp,
			credential.CreatedAt, credential.LastUsedAt, credential.RestrictedUntil,
		},
	})
}

func (r credentialWriteRepository) RecordAssertion(item *entities.Credential) {
	credential := *item
	r.t.add(statement{
		sql:        `UPDATE credential SET sign_count = $2, backed_up = $3, last_used_at = $4 WHERE id = $1 AND (sign_count < $2 OR (sign_count = 0 AND $2 = 0))`,
		args:       []any{credential.Id, int64(credential.SignCount), credential.BackedUp, credential.LastUsedAt},
		mustAffect: true,
	})
}

func (r credentialWriteRepository) DeleteUnlessLast(id []byte, userId valueobjects.UserId) {
	r.t.add(statement{
		// locked, so that two removals at once can't each count the passkey the other one removes
		sql: `WITH locked AS (SELECT id FROM credential WHERE user_id = $2 FOR UPDATE)
			DELETE FROM credential WHERE id = $1 AND user_id = $2 AND (SELECT count(*) FROM locked) > 1`,
		args:       []any{id, userId[:]},
		mustAffect: true,
	})
}

func (r credentialWriteRepository) DeleteByUser(userId valueobjects.UserId) {
	r.t.add(statement{
		sql:  `DELETE FROM credential WHERE user_id = $1`,
		args: []any{userId[:]},
	})
}

const selectUserSession = `SELECT id, user_id, client_id, credential_id, hashed_refresh_token, authenticated_at, created_at, expires_at FROM user_session`

type userSessionReadRepository struct {
	c *ysqlConnection
}

func (r userSessionReadRepository) Get(ctx context.Context, hashedRefreshToken valueobjects.Sha256Hash) (*entities.UserSession, error) {
	return r.get(ctx, selectUserSession+` WHERE hashed_refresh_token = $1`, hashedRefreshToken[:])
}

func (r userSessionReadRepository) GetById(ctx context.Context, id valueobjects.UserSessionId) (*entities.UserSession, error) {
	return r.get(ctx, selectUserSession+` WHERE id = $1`, id[:])
}

func (r userSessionReadRepository) ListLatestByUser(ctx context.Context, userId valueobjects.UserId, limit int, now time.Time) ([]entities.UserSession, error) {
	return r.list(ctx, selectUserSession+` WHERE user_id = $1 AND expires_at >= $2 ORDER BY authenticated_at DESC, id LIMIT $3`, userId[:], now, limit)
}

func (r userSessionReadRepository) get(ctx context.Context, sql string, args ...any) (*entities.UserSession, error) {
	sessions, err := r.list(ctx, sql, args...)
	if len(sessions) == 0 || err != nil {
		return nil, err
	}
	return &sessions[0], nil
}

func (r userSessionReadRepository) list(ctx context.Context, sql string, args ...any) ([]entities.UserSession, error) {
	rows, err := r.c.conn.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (entities.UserSession, error) {
		var (
			id, userId, clientId, hashedRefreshToken []byte
			session                                  entities.UserSession
		)
		if err := row.Scan(
			&id, &userId, &clientId, &session.CredentialId, &hashedRefreshToken,
			&session.AuthenticatedAt, &session.CreatedAt, &session.ExpiresAt,
		); err != nil {
			return entities.UserSession{}, err
		}
		return session, errors.Join(
			copyExact(session.Id[:], id),
			copyExact(session.UserId[:], userId),
			copyExact(session.ClientId[:], clientId),
			copyExact(session.HashedRefreshToken[:], hashedRefreshToken),
		)
	})
}

type userSessionWriteRepository struct {
	t *ysqlTransaction
}

func (r userSessionWriteRepository) Create(item *entities.UserSession) {
	session := *item
	r.t.add(statement{
		sql: `INSERT INTO user_session (id, user_id, client_id, credential_id, hashed_refresh_token, authenticated_at, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		args: []any{
			session.Id[:], session.UserId[:], session.ClientId[:], session.CredentialId, session.HashedRefreshToken[:],
			session.AuthenticatedAt, session.CreatedAt, session.ExpiresAt,
		},
	})
}

func (r userSessionWriteRepository) Extend(id valueobjects.UserSessionId, oldHashedRefreshToken valueobjects.Sha256Hash, newHashedRefreshToken valueobjects.Sha256Hash, expiresAt time.Time) {
	r.t.add(statement{
		sql:        `UPDATE user_session SET hashed_refresh_token = $3, expires_at = $4 WHERE id = $1 AND hashed_refresh_token = $2`,
		args:       []any{id[:], oldHashedRefreshToken[:], newHashedRefreshToken[:], expiresAt},
		mustAffect: true,
	})
}

func (r userSessionWriteRepository) Delete(id valueobjects.UserSessionId) {
	r.t.add(statement{
		sql:        `DELETE FROM user_session WHERE id = $1`,
		args:       []any{id[:]},
		mustAffect: true,
	})
}

func (r userSessionWriteRepository) DeleteExpired(before time.Time, limit int) {
	r.t.add(statement{
		sql:  `DELETE FROM user_session WHERE expires_at < $1 AND id IN (SELECT id FROM user_session WHERE expires_at < $1 LIMIT $2)`,
		args: []any{before, limit},
	})
}

type authorizationCodeData struct {
	CodeChallenge []byte `json:"code_challenge"`
	Nonce         string `json:"nonce"`
}

func authorizationCodeAad(hashedValue valueobjects.Sha256Hash) []byte {
	return associatedData("authorization_code", "encrypted_data", hashedValue[:])
}

type authorizationCodeReadRepository struct {
	c *ysqlConnection
}

func (r authorizationCodeReadRepository) Get(ctx context.Context, hashedValue valueobjects.Sha256Hash) (*entities.AuthorizationCode, error) {
	var (
		userId, clientId, credentialId, userSessionId []byte
		createdAt, expiresAt                          time.Time
		env                                           envelope
	)
	found, err := r.c.get(ctx,
		`SELECT user_id, client_id, credential_id, user_session_id, created_at, expires_at, encrypted_data, encrypted_dek FROM authorization_code WHERE hashed_value = $1`,
		[]any{hashedValue[:]},
		&userId, &clientId, &credentialId, &userSessionId, &createdAt, &expiresAt, &env.encryptedData, &env.encryptedDek,
	)
	if !found || err != nil {
		return nil, err
	}
	code := &entities.AuthorizationCode{HashedValue: hashedValue, CredentialId: credentialId, CreatedAt: createdAt, ExpiresAt: expiresAt}
	if err := errors.Join(
		copyExact(code.UserId[:], userId),
		copyExact(code.ClientId[:], clientId),
	); err != nil {
		return nil, err
	}
	if code.UserSessionId, err = optionalUserSessionId(userSessionId); err != nil {
		return nil, err
	}
	var data authorizationCodeData
	if err := openEnvelope(ctx, r.c.kms, authorizationCodeAad(hashedValue), env, &data); err != nil {
		return nil, err
	}
	code.Nonce = data.Nonce
	if err := copyExact(code.CodeChallenge[:], data.CodeChallenge); err != nil {
		return nil, err
	}
	return code, nil
}

type authorizationCodeWriteRepository struct {
	t *ysqlTransaction
}

func (r authorizationCodeWriteRepository) Create(item *entities.AuthorizationCode) {
	code := *item
	userSessionId := userSessionIdBytes(code.UserSessionId)
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		env, err := sealEnvelope(ctx, r.t.kms, authorizationCodeAad(code.HashedValue), authorizationCodeData{
			CodeChallenge: code.CodeChallenge[:],
			Nonce:         code.Nonce,
		})
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql: `INSERT INTO authorization_code (hashed_value, user_id, client_id, credential_id, user_session_id, created_at, expires_at, encrypted_data, encrypted_dek) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			args: []any{
				code.HashedValue[:], code.UserId[:], code.ClientId[:], code.CredentialId, userSessionId,
				code.CreatedAt, code.ExpiresAt, env.encryptedData, env.encryptedDek,
			},
		}, nil
	})
}

func (r authorizationCodeWriteRepository) Redeem(hashedValue valueobjects.Sha256Hash, userSessionId valueobjects.UserSessionId, now time.Time) {
	r.t.add(statement{
		sql:        `UPDATE authorization_code SET user_session_id = $2 WHERE hashed_value = $1 AND user_session_id IS NULL AND expires_at >= $3`,
		args:       []any{hashedValue[:], userSessionId[:], now},
		mustAffect: true,
	})
}

func (r authorizationCodeWriteRepository) Delete(hashedValue valueobjects.Sha256Hash, now time.Time) {
	r.t.add(statement{
		sql:        `DELETE FROM authorization_code WHERE hashed_value = $1 AND user_session_id IS NULL AND expires_at >= $2`,
		args:       []any{hashedValue[:], now},
		mustAffect: true,
	})
}

func (r authorizationCodeWriteRepository) DeleteExpired(before time.Time, limit int) {
	r.t.add(statement{
		sql:  `DELETE FROM authorization_code WHERE expires_at < $1 AND hashed_value IN (SELECT hashed_value FROM authorization_code WHERE expires_at < $1 LIMIT $2)`,
		args: []any{before, limit},
	})
}

type authorizationSessionData struct {
	ClientId      []byte `json:"client_id"`
	State         string `json:"state"`
	Nonce         string `json:"nonce"`
	CodeChallenge []byte `json:"code_challenge"`
}

type authorizationSessionEmailData struct {
	Email string `json:"email"`
}

func authorizationSessionAad(hashedId valueobjects.Sha256Hash) []byte {
	return associatedData("authorization_session", "encrypted_data", hashedId[:])
}

func authorizationSessionEmailAad(hashedId valueobjects.Sha256Hash) []byte {
	return associatedData("authorization_session", "email_encrypted_data", hashedId[:])
}

const selectAuthorizationSession = `SELECT hashed_id, encrypted_data, encrypted_dek, email_encrypted_data, email_encrypted_dek, user_id, hashed_email_code, email_code_activation_attempt_count, authenticator_challenge, created_at, expires_at FROM authorization_session`

type authorizationSessionReadRepository struct {
	c *ysqlConnection
}

func (r authorizationSessionReadRepository) Get(ctx context.Context, hashedId valueobjects.Sha256Hash) (*entities.AuthorizationSession, error) {
	return r.get(ctx, selectAuthorizationSession+` WHERE hashed_id = $1`, hashedId[:])
}

func (r authorizationSessionReadRepository) GetByHashedEmailCode(ctx context.Context, hashedEmailCode valueobjects.Sha256Hash) (*entities.AuthorizationSession, error) {
	return r.get(ctx, selectAuthorizationSession+` WHERE hashed_email_code = $1`, hashedEmailCode[:])
}

func (r authorizationSessionReadRepository) get(ctx context.Context, sql string, key []byte) (*entities.AuthorizationSession, error) {
	var (
		hashedId, userId, hashedEmailCode, authenticatorChallenge []byte
		env, emailEnv                                             envelope
		attemptCount                                              uint32
		createdAt, expiresAt                                      time.Time
	)
	found, err := r.c.get(ctx, sql, []any{key},
		&hashedId, &env.encryptedData, &env.encryptedDek, &emailEnv.encryptedData, &emailEnv.encryptedDek,
		&userId, &hashedEmailCode, &attemptCount, &authenticatorChallenge, &createdAt, &expiresAt,
	)
	if !found || err != nil {
		return nil, err
	}
	session := &entities.AuthorizationSession{EmailCodeActivationAttemptCount: attemptCount, CreatedAt: createdAt, ExpiresAt: expiresAt}
	if err := errors.Join(
		copyExact(session.HashedId[:], hashedId),
		copyExact(session.AuthenticatorChallenge[:], authenticatorChallenge),
	); err != nil {
		return nil, err
	}
	if session.UserId, err = optionalUserId(userId); err != nil {
		return nil, err
	}
	if session.HashedEmailCode, err = optionalSha256Hash(hashedEmailCode); err != nil {
		return nil, err
	}

	var data authorizationSessionData
	if err := openEnvelope(ctx, r.c.kms, authorizationSessionAad(session.HashedId), env, &data); err != nil {
		return nil, err
	}
	session.State = data.State
	session.Nonce = data.Nonce
	if err := errors.Join(
		copyExact(session.ClientId[:], data.ClientId),
		copyExact(session.CodeChallenge[:], data.CodeChallenge),
	); err != nil {
		return nil, err
	}

	if !emailEnv.isEmpty() {
		var emailData authorizationSessionEmailData
		if err := openEnvelope(ctx, r.c.kms, authorizationSessionEmailAad(session.HashedId), emailEnv, &emailData); err != nil {
			return nil, err
		}
		session.Email = &emailData.Email
	}
	return session, nil
}

type authorizationSessionWriteRepository struct {
	t *ysqlTransaction
}

func (r authorizationSessionWriteRepository) Create(item *entities.AuthorizationSession) {
	session := *item
	var email *string
	if session.Email != nil {
		value := *session.Email
		email = &value
	}
	userId := userIdBytes(session.UserId)
	hashedEmailCode := sha256HashBytes(session.HashedEmailCode)
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		env, err := sealEnvelope(ctx, r.t.kms, authorizationSessionAad(session.HashedId), authorizationSessionData{
			ClientId:      session.ClientId[:],
			State:         session.State,
			Nonce:         session.Nonce,
			CodeChallenge: session.CodeChallenge[:],
		})
		if err != nil {
			return statement{}, err
		}
		var emailEnv envelope
		if email != nil {
			emailEnv, err = sealEnvelope(ctx, r.t.kms, authorizationSessionEmailAad(session.HashedId), authorizationSessionEmailData{Email: *email})
			if err != nil {
				return statement{}, err
			}
		}
		return statement{
			sql: `INSERT INTO authorization_session (hashed_id, encrypted_data, encrypted_dek, email_encrypted_data, email_encrypted_dek, user_id, hashed_email_code, email_code_activation_attempt_count, authenticator_challenge, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			args: []any{
				session.HashedId[:], env.encryptedData, env.encryptedDek, emailEnv.encryptedData, emailEnv.encryptedDek,
				userId, hashedEmailCode, session.EmailCodeActivationAttemptCount, session.AuthenticatorChallenge[:],
				session.CreatedAt, session.ExpiresAt,
			},
		}, nil
	})
}

func (r authorizationSessionWriteRepository) Delete(hashedId valueobjects.Sha256Hash) {
	r.t.add(statement{
		sql:        `DELETE FROM authorization_session WHERE hashed_id = $1`,
		args:       []any{hashedId[:]},
		mustAffect: true,
	})
}

func (r authorizationSessionWriteRepository) DeleteExpired(before time.Time, limit int) {
	r.t.add(statement{
		sql:  `DELETE FROM authorization_session WHERE expires_at < $1 AND hashed_id IN (SELECT hashed_id FROM authorization_session WHERE expires_at < $1 LIMIT $2)`,
		args: []any{before, limit},
	})
}

func (r authorizationSessionWriteRepository) IncreaseEmailCodeActivationAttemptCount(hashedCode valueobjects.Sha256Hash, maxCount uint32, now time.Time) {
	r.t.add(statement{
		sql:        `UPDATE authorization_session SET email_code_activation_attempt_count = email_code_activation_attempt_count + 1 WHERE hashed_email_code = $1 AND email_code_activation_attempt_count < $2 AND expires_at >= $3`,
		args:       []any{hashedCode[:], int64(maxCount), now},
		mustAffect: true,
	})
}

func (r authorizationSessionWriteRepository) ActivateEmailCode(hashedCode valueobjects.Sha256Hash, userId valueobjects.UserId, authChallenge valueobjects.Challenge, maxCount uint32, now time.Time) {
	r.t.add(statement{
		sql:        `UPDATE authorization_session SET user_id = $2, authenticator_challenge = $3 WHERE hashed_email_code = $1 AND user_id IS NULL AND email_code_activation_attempt_count < $4 AND expires_at >= $5`,
		args:       []any{hashedCode[:], userId[:], authChallenge[:], int64(maxCount), now},
		mustAffect: true,
	})
}

func (r authorizationSessionWriteRepository) UpdateEmail(hashedId valueobjects.Sha256Hash, email string, hashedCode valueobjects.Sha256Hash, now time.Time) {
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		env, err := sealEnvelope(ctx, r.t.kms, authorizationSessionEmailAad(hashedId), authorizationSessionEmailData{Email: email})
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql:        `UPDATE authorization_session SET email_encrypted_data = $2, email_encrypted_dek = $3, hashed_email_code = $4, email_code_activation_attempt_count = 0 WHERE hashed_id = $1 AND user_id IS NULL AND expires_at >= $5`,
			args:       []any{hashedId[:], env.encryptedData, env.encryptedDek, hashedCode[:], now},
			mustAffect: true,
		}, nil
	})
}

type emailVerificationWindowReadRepository struct {
	c *ysqlConnection
}

func (r emailVerificationWindowReadRepository) Get(ctx context.Context, hashedRecipient valueobjects.Sha256Hash, length time.Duration, start time.Time) (*entities.EmailVerificationWindow, error) {
	var (
		sendCount            uint32
		createdAt, expiresAt time.Time
	)
	found, err := r.c.get(ctx,
		`SELECT send_count, created_at, expires_at FROM email_verification_window WHERE hashed_recipient = $1 AND window_seconds = $2 AND window_start = $3`,
		[]any{hashedRecipient[:], windowSeconds(length), start},
		&sendCount, &createdAt, &expiresAt,
	)
	if !found || err != nil {
		return nil, err
	}
	window := &entities.EmailVerificationWindow{
		HashedRecipient: hashedRecipient,
		Length:          length,
		Start:           start,
		SendCount:       sendCount,
		CreatedAt:       createdAt,
		ExpiresAt:       expiresAt,
	}
	return window, nil
}

type emailVerificationWindowWriteRepository struct {
	t *ysqlTransaction
}

func (r emailVerificationWindowWriteRepository) IncreaseSendCount(item *entities.EmailVerificationWindow, maxCount uint32) {
	window := *item
	r.t.add(statement{
		sql: `INSERT INTO email_verification_window (hashed_recipient, window_seconds, window_start, send_count, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (hashed_recipient, window_seconds, window_start) DO UPDATE SET send_count = email_verification_window.send_count + 1
			WHERE email_verification_window.send_count < $7`,
		args: []any{
			window.HashedRecipient[:], windowSeconds(window.Length), window.Start, int64(window.SendCount),
			window.CreatedAt, window.ExpiresAt, int64(maxCount),
		},
		mustAffect: true,
	})
}

func (r emailVerificationWindowWriteRepository) DeleteExpired(before time.Time, limit int) {
	r.t.add(statement{
		sql:  `DELETE FROM email_verification_window WHERE expires_at < $1 AND (hashed_recipient, window_seconds, window_start) IN (SELECT hashed_recipient, window_seconds, window_start FROM email_verification_window WHERE expires_at < $1 LIMIT $2)`,
		args: []any{before, limit},
	})
}

type accountSessionReadRepository struct {
	c *ysqlConnection
}

func (r accountSessionReadRepository) Get(ctx context.Context, hashedId valueobjects.Sha256Hash) (*entities.AccountSession, error) {
	var userId, authenticatorChallenge []byte
	session := &entities.AccountSession{HashedId: hashedId}
	found, err := r.c.get(ctx,
		`SELECT user_id, credential_id, authenticator_challenge, created_at, expires_at FROM account_session WHERE hashed_id = $1`,
		[]any{hashedId[:]},
		&userId, &session.CredentialId, &authenticatorChallenge, &session.CreatedAt, &session.ExpiresAt,
	)
	if !found || err != nil {
		return nil, err
	}
	if err := errors.Join(
		copyExact(session.UserId[:], userId),
		copyExact(session.AuthenticatorChallenge[:], authenticatorChallenge),
	); err != nil {
		return nil, err
	}
	return session, nil
}

type accountSessionWriteRepository struct {
	t *ysqlTransaction
}

func (r accountSessionWriteRepository) Create(item *entities.AccountSession) {
	session := *item
	r.t.add(statement{
		sql: `INSERT INTO account_session (hashed_id, user_id, credential_id, authenticator_challenge, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		args: []any{
			session.HashedId[:], session.UserId[:], session.CredentialId, session.AuthenticatorChallenge[:],
			session.CreatedAt, session.ExpiresAt,
		},
	})
}

func (r accountSessionWriteRepository) ReplaceChallenge(hashedId valueobjects.Sha256Hash, oldChallenge valueobjects.Challenge, newChallenge valueobjects.Challenge, now time.Time) {
	r.t.add(statement{
		sql:        `UPDATE account_session SET authenticator_challenge = $3 WHERE hashed_id = $1 AND authenticator_challenge = $2 AND expires_at >= $4`,
		args:       []any{hashedId[:], oldChallenge[:], newChallenge[:], now},
		mustAffect: true,
	})
}

func (r accountSessionWriteRepository) Delete(hashedId valueobjects.Sha256Hash) {
	r.t.add(statement{
		sql:  `DELETE FROM account_session WHERE hashed_id = $1`,
		args: []any{hashedId[:]},
	})
}

func (r accountSessionWriteRepository) DeleteExpired(before time.Time, limit int) {
	r.t.add(statement{
		sql:  `DELETE FROM account_session WHERE expires_at < $1 AND hashed_id IN (SELECT hashed_id FROM account_session WHERE expires_at < $1 LIMIT $2)`,
		args: []any{before, limit},
	})
}

type emailChangeData struct {
	NewEmail string `json:"new_email"`
}

func emailChangeAad(userId valueobjects.UserId) []byte {
	return associatedData("email_change", "encrypted_data", userId[:])
}

const selectEmailChange = `SELECT user_id, hashed_code, encrypted_data, encrypted_dek, created_at, expires_at FROM email_change`

type emailChangeReadRepository struct {
	c *ysqlConnection
}

func (r emailChangeReadRepository) GetByUser(ctx context.Context, userId valueobjects.UserId) (*entities.EmailChange, error) {
	return r.get(ctx, selectEmailChange+` WHERE user_id = $1`, userId[:])
}

func (r emailChangeReadRepository) GetByHashedCode(ctx context.Context, hashedCode valueobjects.Sha256Hash) (*entities.EmailChange, error) {
	return r.get(ctx, selectEmailChange+` WHERE hashed_code = $1`, hashedCode[:])
}

func (r emailChangeReadRepository) get(ctx context.Context, sql string, key []byte) (*entities.EmailChange, error) {
	var (
		userId, hashedCode []byte
		env                envelope
		data               emailChangeData
		change             entities.EmailChange
	)
	found, err := r.c.get(ctx, sql, []any{key},
		&userId, &hashedCode, &env.encryptedData, &env.encryptedDek, &change.CreatedAt, &change.ExpiresAt,
	)
	if !found || err != nil {
		return nil, err
	}
	if err := errors.Join(
		copyExact(change.UserId[:], userId),
		copyExact(change.HashedCode[:], hashedCode),
	); err != nil {
		return nil, err
	}
	if err := openEnvelope(ctx, r.c.kms, emailChangeAad(change.UserId), env, &data); err != nil {
		return nil, err
	}
	change.NewEmail = data.NewEmail
	return &change, nil
}

type emailChangeWriteRepository struct {
	t *ysqlTransaction
}

func (r emailChangeWriteRepository) Save(item *entities.EmailChange) {
	change := *item
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		env, err := sealEnvelope(ctx, r.t.kms, emailChangeAad(change.UserId), emailChangeData{NewEmail: change.NewEmail})
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql: `INSERT INTO email_change (user_id, hashed_code, encrypted_data, encrypted_dek, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (user_id) DO UPDATE SET hashed_code = EXCLUDED.hashed_code, encrypted_data = EXCLUDED.encrypted_data,
				encrypted_dek = EXCLUDED.encrypted_dek, created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at`,
			args: []any{change.UserId[:], change.HashedCode[:], env.encryptedData, env.encryptedDek, change.CreatedAt, change.ExpiresAt},
		}, nil
	})
}

func (r emailChangeWriteRepository) Delete(hashedCode valueobjects.Sha256Hash, now time.Time) {
	r.t.add(statement{
		sql:        `DELETE FROM email_change WHERE hashed_code = $1 AND expires_at >= $2`,
		args:       []any{hashedCode[:], now},
		mustAffect: true,
	})
}

func (r emailChangeWriteRepository) DeleteByUser(userId valueobjects.UserId) {
	r.t.add(statement{
		sql:  `DELETE FROM email_change WHERE user_id = $1`,
		args: []any{userId[:]},
	})
}

func (r emailChangeWriteRepository) DeleteExpired(before time.Time, limit int) {
	r.t.add(statement{
		sql:  `DELETE FROM email_change WHERE expires_at < $1 AND user_id IN (SELECT user_id FROM email_change WHERE expires_at < $1 LIMIT $2)`,
		args: []any{before, limit},
	})
}

type accountUndoData struct {
	Email string `json:"email"`
}

func accountUndoAad(hashedCode valueobjects.Sha256Hash) []byte {
	return associatedData("account_undo", "encrypted_data", hashedCode[:])
}

type accountUndoReadRepository struct {
	c *ysqlConnection
}

func (r accountUndoReadRepository) Get(ctx context.Context, hashedCode valueobjects.Sha256Hash) (*entities.AccountUndo, error) {
	var (
		userId []byte
		env    envelope
		data   accountUndoData
	)
	undo := &entities.AccountUndo{HashedCode: hashedCode}
	found, err := r.c.get(ctx,
		`SELECT user_id, encrypted_data, encrypted_dek, created_at, expires_at FROM account_undo WHERE hashed_code = $1`,
		[]any{hashedCode[:]},
		&userId, &env.encryptedData, &env.encryptedDek, &undo.CreatedAt, &undo.ExpiresAt,
	)
	if !found || err != nil {
		return nil, err
	}
	if err := copyExact(undo.UserId[:], userId); err != nil {
		return nil, err
	}
	if err := openEnvelope(ctx, r.c.kms, accountUndoAad(hashedCode), env, &data); err != nil {
		return nil, err
	}
	undo.Email = data.Email
	return undo, nil
}

func (r accountUndoReadRepository) IsEmailReserved(ctx context.Context, email string, exceptUserId *valueobjects.UserId, now time.Time) (bool, error) {
	mac, err := userEmailMac(ctx, r.c.kms, email)
	if err != nil {
		return false, err
	}
	var reserved bool
	_, err = r.c.get(ctx,
		`SELECT EXISTS (SELECT 1 FROM account_undo WHERE email_mac = $1 AND ($2::bytea IS NULL OR user_id <> $2) AND expires_at >= $3)`,
		[]any{mac, userIdBytes(exceptUserId), now},
		&reserved,
	)
	return reserved, err
}

type accountUndoWriteRepository struct {
	t *ysqlTransaction
}

func (r accountUndoWriteRepository) EnsureEmailNotReserved(email string, now time.Time) {
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		mac, err := userEmailMac(ctx, r.t.kms, email)
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql:        `SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM account_undo WHERE email_mac = $1 AND expires_at >= $2)`,
			args:       []any{mac, now},
			mustAffect: true,
		}, nil
	})
}

func (r accountUndoWriteRepository) Create(item *entities.AccountUndo) {
	undo := *item
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		mac, err := userEmailMac(ctx, r.t.kms, undo.Email)
		if err != nil {
			return statement{}, err
		}
		env, err := sealEnvelope(ctx, r.t.kms, accountUndoAad(undo.HashedCode), accountUndoData{Email: undo.Email})
		if err != nil {
			return statement{}, err
		}
		return statement{
			// clocks of two backends can differ, but a later link must never look older
			sql: `INSERT INTO account_undo (hashed_code, user_id, email_mac, encrypted_data, encrypted_dek, created_at, expires_at)
				VALUES ($1, $2, $3, $4, $5, GREATEST($6, (SELECT max(created_at) + interval '1 microsecond' FROM account_undo WHERE user_id = $2)), $7)`,
			args: []any{undo.HashedCode[:], undo.UserId[:], mac, env.encryptedData, env.encryptedDek, undo.CreatedAt, undo.ExpiresAt},
		}, nil
	})
}

func (r accountUndoWriteRepository) Delete(hashedCode valueobjects.Sha256Hash, now time.Time) {
	r.t.add(statement{
		sql:        `DELETE FROM account_undo WHERE hashed_code = $1 AND expires_at >= $2`,
		args:       []any{hashedCode[:], now},
		mustAffect: true,
	})
}

func (r accountUndoWriteRepository) DeleteNewer(userId valueobjects.UserId, than time.Time) {
	r.t.add(statement{
		sql:  `DELETE FROM account_undo WHERE user_id = $1 AND created_at > $2`,
		args: []any{userId[:], than},
	})
}

func (r accountUndoWriteRepository) DeleteByEmail(userId valueobjects.UserId, email string) {
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		mac, err := userEmailMac(ctx, r.t.kms, email)
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql:  `DELETE FROM account_undo WHERE user_id = $1 AND email_mac = $2`,
			args: []any{userId[:], mac},
		}, nil
	})
}

func (r accountUndoWriteRepository) DeleteExpired(before time.Time, limit int) {
	r.t.add(statement{
		sql:  `DELETE FROM account_undo WHERE expires_at < $1 AND hashed_code IN (SELECT hashed_code FROM account_undo WHERE expires_at < $1 LIMIT $2)`,
		args: []any{before, limit},
	})
}

type securityEventData struct {
	Ip        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func securityEventAad(id valueobjects.RandomId) []byte {
	return associatedData("security_event", "encrypted_data", id[:])
}

type securityEventReadRepository struct {
	c *ysqlConnection
}

func (r securityEventReadRepository) ListLatestByUser(ctx context.Context, userId valueobjects.UserId, exceptType valueobjects.SecurityEventType, limit int, since time.Time) ([]entities.SecurityEvent, error) {
	rows, err := r.c.conn.Query(ctx,
		`SELECT id, type, client_id, credential_id, encrypted_data, encrypted_dek, created_at FROM security_event WHERE user_id = $1 AND created_at > $2 AND type <> $3 ORDER BY created_at DESC, id DESC LIMIT $4`,
		userId[:], since, exceptType, limit,
	)
	if err != nil {
		return nil, err
	}
	var envs []envelope
	events, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (entities.SecurityEvent, error) {
		var (
			id, clientId []byte
			env          envelope
		)
		event := entities.SecurityEvent{UserId: userId}
		if err := row.Scan(&id, &event.Type, &clientId, &event.CredentialId, &env.encryptedData, &env.encryptedDek, &event.CreatedAt); err != nil {
			return event, err
		}
		envs = append(envs, env)
		var err error
		if event.ClientId, err = optionalClientId(clientId); err != nil {
			return event, err
		}
		return event, copyExact(event.Id[:], id)
	})
	if err != nil {
		return nil, err
	}
	for i := range events {
		var data securityEventData
		if err := openEnvelope(ctx, r.c.kms, securityEventAad(events[i].Id), envs[i], &data); err != nil {
			return nil, err
		}
		events[i].Ip = data.Ip
		events[i].UserAgent = data.UserAgent
		events[i].Reason = data.Reason
	}
	return events, nil
}

type securityEventWriteRepository struct {
	t *ysqlTransaction
}

func (r securityEventWriteRepository) Create(item *entities.SecurityEvent) {
	event := *item
	clientId := clientIdBytes(event.ClientId)
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		env, err := sealEnvelope(ctx, r.t.kms, securityEventAad(event.Id), securityEventData{
			Ip:        event.Ip,
			UserAgent: event.UserAgent,
			Reason:    event.Reason,
		})
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql: `INSERT INTO security_event (user_id, created_at, id, type, client_id, credential_id, encrypted_data, encrypted_dek) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			args: []any{
				event.UserId[:], event.CreatedAt, event.Id[:], string(event.Type), clientId, event.CredentialId,
				env.encryptedData, env.encryptedDek,
			},
		}, nil
	})
}

const (
	securityEventPartitionPrefix = "security_event_"
	securityEventPartitionMonth  = "2006_01"
	partitionBoundFormat         = "2006-01-02 15:04:05Z07:00"
)

func securityEventPartitionName(month time.Time) string {
	return securityEventPartitionPrefix + month.UTC().Format(securityEventPartitionMonth)
}

type securityEventPartitionRepository struct {
	c *ysqlConnection
}

func (r securityEventPartitionRepository) ListMonths(ctx context.Context) ([]time.Time, error) {
	rows, err := r.c.conn.Query(ctx, `SELECT p.relname FROM pg_inherits i JOIN pg_class p ON p.oid = i.inhrelid WHERE i.inhparent = 'security_event'::regclass ORDER BY p.relname`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (time.Time, error) {
		var name string
		if err := row.Scan(&name); err != nil {
			return time.Time{}, err
		}
		return time.Parse(securityEventPartitionMonth, strings.TrimPrefix(name, securityEventPartitionPrefix))
	})
}

// DDL can't take bind parameters. The names and bounds are safe, because they are only formatted dates.
func (r securityEventPartitionRepository) Create(ctx context.Context, month time.Time) error {
	month = month.UTC()
	return r.exec(ctx, fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s PARTITION OF security_event FOR VALUES FROM ('%s') TO ('%s')`,
		securityEventPartitionName(month), month.Format(partitionBoundFormat), month.AddDate(0, 1, 0).Format(partitionBoundFormat),
	))
}

func (r securityEventPartitionRepository) Drop(ctx context.Context, month time.Time) error {
	return r.exec(ctx, `DROP TABLE IF EXISTS `+securityEventPartitionName(month))
}

func (r securityEventPartitionRepository) exec(ctx context.Context, sql string) error {
	_, err := r.c.conn.Exec(ctx, sql)
	return transactionError(err)
}

const outboxEventTypeSendEmail = "send_email"

type sendEmailData struct {
	From        emailAddressData   `json:"from"`
	To          emailAddressData   `json:"to"`
	Cc          []emailAddressData `json:"cc,omitempty"`
	Bcc         []emailAddressData `json:"bcc,omitempty"`
	SubjectLine string             `json:"subject_line"`
	Paragraphs  []string           `json:"paragraphs"`
	Button      *emailButtonData   `json:"button,omitempty"`
	ExpiresAt   *time.Time         `json:"expires_at,omitempty"`
}

type emailAddressData struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

type emailButtonData struct {
	Text string `json:"text"`
	Link string `json:"link"`
}

func outboxEventAad(id valueobjects.RandomId) []byte {
	return associatedData("outbox_event", "encrypted_data", id[:])
}

func openOutboxEventData(ctx context.Context, kms ports.KmsClient, id valueobjects.RandomId, eventType string, env envelope) (entities.OutboxEventData, error) {
	switch eventType {
	case outboxEventTypeSendEmail:
		var data sendEmailData
		if err := openEnvelope(ctx, kms, outboxEventAad(id), env, &data); err != nil {
			return nil, err
		}
		return ports.SendEmailOutboxEventData{
			Message: ports.EmailMessage{
				From:        mail.Address(data.From),
				To:          mail.Address(data.To),
				Cc:          mapSlice(data.Cc, func(a emailAddressData) mail.Address { return mail.Address(a) }),
				Bcc:         mapSlice(data.Bcc, func(a emailAddressData) mail.Address { return mail.Address(a) }),
				SubjectLine: data.SubjectLine,
				Paragraphs:  data.Paragraphs,
				Button:      (*ports.EmailButton)(data.Button),
			},
			ExpiresAt: data.ExpiresAt,
		}, nil
	default:
		return nil, fmt.Errorf("unknown outbox event type %q", eventType)
	}
}

type outboxEventReadRepository struct {
	c *ysqlConnection
}

func (r outboxEventReadRepository) GetOldestFiresAt(ctx context.Context) (*time.Time, error) {
	var firesAt time.Time
	found, err := r.c.get(ctx, `SELECT fires_at FROM outbox_event WHERE dead = false ORDER BY fires_at LIMIT 1`, nil, &firesAt)
	if !found || err != nil {
		return nil, err
	}
	return &firesAt, nil
}

func (r outboxEventReadRepository) CountDead(ctx context.Context) (int64, error) {
	var count int64
	_, err := r.c.get(ctx, `SELECT count(*) FROM outbox_event WHERE dead = true`, nil, &count)
	return count, err
}

type outboxEventWriteRepository struct {
	t *ysqlTransaction
}

func (r outboxEventWriteRepository) SendEmail(id valueobjects.RandomId, data *ports.SendEmailOutboxEventData, now time.Time) {
	r.create(id, outboxEventTypeSendEmail, sendEmailData{
		From:        emailAddressData(data.Message.From),
		To:          emailAddressData(data.Message.To),
		Cc:          mapSlice(data.Message.Cc, func(a mail.Address) emailAddressData { return emailAddressData(a) }),
		Bcc:         mapSlice(data.Message.Bcc, func(a mail.Address) emailAddressData { return emailAddressData(a) }),
		SubjectLine: data.Message.SubjectLine,
		Paragraphs:  data.Message.Paragraphs,
		Button:      (*emailButtonData)(data.Message.Button),
		ExpiresAt:   data.ExpiresAt,
	}, now)
}

func (r outboxEventWriteRepository) create(id valueobjects.RandomId, eventType string, data any, now time.Time) {
	r.t.addFunc(func(ctx context.Context) (statement, error) {
		env, err := sealEnvelope(ctx, r.t.kms, outboxEventAad(id), data)
		if err != nil {
			return statement{}, err
		}
		return statement{
			sql:  `INSERT INTO outbox_event (id, type, encrypted_data, encrypted_dek, fires_at, created_at) VALUES ($1, $2, $3, $4, $5, $5)`,
			args: []any{id[:], eventType, env.encryptedData, env.encryptedDek, now},
		}, nil
	})
}

func (r outboxEventWriteRepository) Delete(id valueobjects.RandomId) {
	r.t.add(statement{
		sql:  `DELETE FROM outbox_event WHERE id = $1`,
		args: []any{id[:]},
	})
}

func (r outboxEventWriteRepository) NextAttempt(id valueobjects.RandomId, firesAt time.Time) {
	r.t.add(statement{
		sql:  `UPDATE outbox_event SET attempt_count = attempt_count + 1, fires_at = $2 WHERE id = $1`,
		args: []any{id[:], firesAt},
	})
}

func (r outboxEventWriteRepository) MarkAsDead(id valueobjects.RandomId) {
	r.t.add(statement{
		sql:  `UPDATE outbox_event SET attempt_count = attempt_count + 1, dead = true WHERE id = $1`,
		args: []any{id[:]},
	})
}

func mapSlice[T, U any](items []T, f func(T) U) []U {
	mapped := make([]U, len(items))
	for i, item := range items {
		mapped[i] = f(item)
	}
	return mapped
}

func windowSeconds(length time.Duration) int64 {
	return int64(length / time.Second)
}

func parsePasskeyMethod(s string) (valueobjects.PasskeyMethod, error) {
	for _, m := range valueobjects.PasskeyMethods() {
		if string(m) == s {
			return m, nil
		}
	}
	return "", fmt.Errorf("unknown passkey method %q", s)
}

func toUint32(v int64) (uint32, error) {
	if v < 0 || v > math.MaxUint32 {
		return 0, fmt.Errorf("value %d is out of uint32 range", v)
	}
	return uint32(v), nil
}

func copyExact(dst, src []byte) error {
	if len(src) != len(dst) {
		return fmt.Errorf("got %d bytes, want %d", len(src), len(dst))
	}
	copy(dst, src)
	return nil
}

func optionalClientId(src []byte) (*valueobjects.ClientId, error) {
	if src == nil {
		return nil, nil
	}
	var id valueobjects.ClientId
	if err := copyExact(id[:], src); err != nil {
		return nil, err
	}
	return &id, nil
}

func optionalUserId(src []byte) (*valueobjects.UserId, error) {
	if src == nil {
		return nil, nil
	}
	var id valueobjects.UserId
	if err := copyExact(id[:], src); err != nil {
		return nil, err
	}
	return &id, nil
}

func optionalUserSessionId(src []byte) (*valueobjects.UserSessionId, error) {
	if src == nil {
		return nil, nil
	}
	var id valueobjects.UserSessionId
	if err := copyExact(id[:], src); err != nil {
		return nil, err
	}
	return &id, nil
}

func optionalSha256Hash(src []byte) (*valueobjects.Sha256Hash, error) {
	if src == nil {
		return nil, nil
	}
	var hash valueobjects.Sha256Hash
	if err := copyExact(hash[:], src); err != nil {
		return nil, err
	}
	return &hash, nil
}

func clientIdBytes(id *valueobjects.ClientId) []byte {
	if id == nil {
		return nil
	}
	value := *id
	return value[:]
}

func userIdBytes(id *valueobjects.UserId) []byte {
	if id == nil {
		return nil
	}
	value := *id
	return value[:]
}

func userSessionIdBytes(id *valueobjects.UserSessionId) []byte {
	if id == nil {
		return nil
	}
	value := *id
	return value[:]
}

func sha256HashBytes(hash *valueobjects.Sha256Hash) []byte {
	if hash == nil {
		return nil
	}
	value := *hash
	return value[:]
}
