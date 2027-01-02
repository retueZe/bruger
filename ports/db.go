package ports

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"context"
	"errors"
	"time"
)

var (
	ErrTransactionFailed       = errors.New("transaction failed")
	ErrTransactionOutOfRetries = errors.New("transaction out of retries")
)

type DbClient interface {
	Connect(ctx context.Context, cb func(conn DbConnection) error) error
}
type DbConnection interface {
	Client() ClientReadRepository
	User() UserReadRepository
	Credential() CredentialReadRepository
	UserSession() UserSessionReadRepository
	AuthorizationCode() AuthorizationCodeReadRepository
	AuthorizationSession() AuthorizationSessionReadRepository
	EmailVerificationWindow() EmailVerificationWindowReadRepository
	AccountSession() AccountSessionReadRepository
	EmailChange() EmailChangeReadRepository
	AccountUndo() AccountUndoReadRepository
	SecurityEvent() SecurityEventReadRepository
	SecurityEventPartition() SecurityEventPartitionRepository
	OutboxEvent() OutboxEventReadRepository
	Transact(ctx context.Context, cb func(tx Transaction)) (int64, error)
	TransactOutboxEvents(ctx context.Context, limit int, shouldListDead bool, now time.Time, cb func(ctx context.Context, items []entities.OutboxEvent, tx Transaction)) (int64, error)
}

type ClientReadRepository interface {
	Get(ctx context.Context, id valueobjects.ClientId) (*entities.Client, error)
}
type UserReadRepository interface {
	Get(ctx context.Context, id valueobjects.UserId) (*entities.User, error)
	GetByEmail(ctx context.Context, email string) (*entities.User, error)
}
type CredentialReadRepository interface {
	Get(ctx context.Context, id []byte) (*entities.Credential, error)
	ListByUser(ctx context.Context, userId valueobjects.UserId) ([]entities.Credential, error)
	ListIdsByUser(ctx context.Context, userId valueobjects.UserId) ([][]byte, error)
}
type UserSessionReadRepository interface {
	Get(ctx context.Context, hashedRefreshToken valueobjects.Sha256Hash) (*entities.UserSession, error)
	GetById(ctx context.Context, id valueobjects.UserSessionId) (*entities.UserSession, error)
	ListLatestByUser(ctx context.Context, userId valueobjects.UserId, limit int, now time.Time) ([]entities.UserSession, error)
}
type AuthorizationCodeReadRepository interface {
	Get(ctx context.Context, hashedValue valueobjects.Sha256Hash) (*entities.AuthorizationCode, error)
}
type AuthorizationSessionReadRepository interface {
	Get(ctx context.Context, hashedId valueobjects.Sha256Hash) (*entities.AuthorizationSession, error)
	GetByHashedEmailCode(ctx context.Context, hashedEmailCode valueobjects.Sha256Hash) (*entities.AuthorizationSession, error)
}
type EmailVerificationWindowReadRepository interface {
	Get(ctx context.Context, hashedRecipient valueobjects.Sha256Hash, length time.Duration, start time.Time) (*entities.EmailVerificationWindow, error)
}
type AccountSessionReadRepository interface {
	Get(ctx context.Context, hashedId valueobjects.Sha256Hash) (*entities.AccountSession, error)
}
type EmailChangeReadRepository interface {
	GetByUser(ctx context.Context, userId valueobjects.UserId) (*entities.EmailChange, error)
	GetByHashedCode(ctx context.Context, hashedCode valueobjects.Sha256Hash) (*entities.EmailChange, error)
}
type AccountUndoReadRepository interface {
	Get(ctx context.Context, hashedCode valueobjects.Sha256Hash) (*entities.AccountUndo, error)
	IsEmailReserved(ctx context.Context, email string, exceptUserId *valueobjects.UserId, now time.Time) (bool, error)
}
type SecurityEventReadRepository interface {
	ListLatestByUser(ctx context.Context, userId valueobjects.UserId, exceptType valueobjects.SecurityEventType, limit int, since time.Time) ([]entities.SecurityEvent, error)
}

// SecurityEventPartitionRepository identifies a partition by the first moment of its month in UTC.
type SecurityEventPartitionRepository interface {
	ListMonths(ctx context.Context) ([]time.Time, error)
	Create(ctx context.Context, month time.Time) error
	Drop(ctx context.Context, month time.Time) error
}

type OutboxEventReadRepository interface {
	// GetOldestFiresAt returns nil if every event is dead.
	GetOldestFiresAt(ctx context.Context) (*time.Time, error)
	CountDead(ctx context.Context) (int64, error)
}

type Transaction interface {
	Client() ClientWriteRepository
	User() UserWriteRepository
	Credential() CredentialWriteRepository
	UserSession() UserSessionWriteRepository
	AuthorizationCode() AuthorizationCodeWriteRepository
	AuthorizationSession() AuthorizationSessionWriteRepository
	EmailVerificationWindow() EmailVerificationWindowWriteRepository
	AccountSession() AccountSessionWriteRepository
	EmailChange() EmailChangeWriteRepository
	AccountUndo() AccountUndoWriteRepository
	SecurityEvent() SecurityEventWriteRepository
	OutboxEvent() OutboxEventWriteRepository
}
type ClientWriteRepository interface {
	Create(item *entities.Client)
	AddSecret(id valueobjects.ClientId, hashedSecret valueobjects.Sha256Hash)
	// DeleteOldSecrets keeps only the secret that was added last.
	DeleteOldSecrets(id valueobjects.ClientId)
}
type UserWriteRepository interface {
	Create(item *entities.User)
	UpdateEmail(id valueobjects.UserId, email string)
	RecordUndo(id valueobjects.UserId, now time.Time)
	// EnsureEmailUnchanged also fails if an undo has happened since then, even one that restored the same email.
	EnsureEmailUnchanged(id valueobjects.UserId, email string, since time.Time)
}
type CredentialWriteRepository interface {
	// EnsureExists has to come before creating rows that refer to the credential.
	// It waits for a removal in progress, while their foreign keys would fail.
	EnsureExists(id []byte)
	Create(item *entities.Credential)
	RecordAssertion(item *entities.Credential)
	DeleteUnlessLast(id []byte, userId valueobjects.UserId)
	DeleteByUser(userId valueobjects.UserId)
}
type UserSessionWriteRepository interface {
	Create(item *entities.UserSession)
	Extend(id valueobjects.UserSessionId, oldHashedRefreshToken valueobjects.Sha256Hash, newHashedRefreshToken valueobjects.Sha256Hash, expiresAt time.Time)
	Delete(id valueobjects.UserSessionId)
	DeleteExpired(before time.Time, limit int)
}
type AuthorizationCodeWriteRepository interface {
	Create(item *entities.AuthorizationCode)
	Redeem(hashedValue valueobjects.Sha256Hash, userSessionId valueobjects.UserSessionId, now time.Time)
	Delete(hashedValue valueobjects.Sha256Hash, now time.Time)
	DeleteExpired(before time.Time, limit int)
}
type AuthorizationSessionWriteRepository interface {
	Create(item *entities.AuthorizationSession)
	Delete(hashedId valueobjects.Sha256Hash)
	DeleteExpired(before time.Time, limit int)
	IncreaseEmailCodeActivationAttemptCount(hashedCode valueobjects.Sha256Hash, maxCount uint32, now time.Time)
	ActivateEmailCode(hashedCode valueobjects.Sha256Hash, userId valueobjects.UserId, authChallenge valueobjects.Challenge, maxCount uint32, now time.Time)
	UpdateEmail(hashedId valueobjects.Sha256Hash, email string, hashedCode valueobjects.Sha256Hash, now time.Time)
}
type EmailVerificationWindowWriteRepository interface {
	IncreaseSendCount(item *entities.EmailVerificationWindow, maxCount uint32)
	DeleteExpired(before time.Time, limit int)
}
type AccountSessionWriteRepository interface {
	Create(item *entities.AccountSession)
	ReplaceChallenge(hashedId valueobjects.Sha256Hash, oldChallenge valueobjects.Challenge, newChallenge valueobjects.Challenge, now time.Time)
	Delete(hashedId valueobjects.Sha256Hash)
	DeleteExpired(before time.Time, limit int)
}
type EmailChangeWriteRepository interface {
	Save(item *entities.EmailChange)
	Delete(hashedCode valueobjects.Sha256Hash, now time.Time)
	DeleteByUser(userId valueobjects.UserId)
	DeleteExpired(before time.Time, limit int)
}
type AccountUndoWriteRepository interface {
	EnsureEmailNotReserved(email string, now time.Time)
	Create(item *entities.AccountUndo)
	Delete(hashedCode valueobjects.Sha256Hash, now time.Time)
	DeleteNewer(userId valueobjects.UserId, than time.Time)
	DeleteByEmail(userId valueobjects.UserId, email string)
	DeleteExpired(before time.Time, limit int)
}
type SecurityEventWriteRepository interface {
	Create(item *entities.SecurityEvent)
}
type InvalidOutboxEventData struct {
	Error error
}
type OutboxEventWriteRepository interface {
	SendEmail(id valueobjects.RandomId, data *SendEmailOutboxEventData, now time.Time)

	Delete(id valueobjects.RandomId)
	NextAttempt(id valueobjects.RandomId, firesAt time.Time)
	MarkAsDead(id valueobjects.RandomId)
}
