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
	ListIdsByUser(ctx context.Context, userId valueobjects.UserId) ([][]byte, error)
}
type UserSessionReadRepository interface {
	Get(ctx context.Context, hashedRefreshToken valueobjects.Sha256Hash) (*entities.UserSession, error)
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

type Transaction interface {
	User() UserWriteRepository
	Credential() CredentialWriteRepository
	UserSession() UserSessionWriteRepository
	AuthorizationCode() AuthorizationCodeWriteRepository
	AuthorizationSession() AuthorizationSessionWriteRepository
	EmailVerificationWindow() EmailVerificationWindowWriteRepository
	OutboxEvent() OutboxEventWriteRepository
}
type UserWriteRepository interface {
	Create(item *entities.User)
}
type CredentialWriteRepository interface {
	Create(item *entities.Credential)
	RecordAssertion(item *entities.Credential)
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
type InvalidOutboxEventData struct {
	Error error
}
type OutboxEventWriteRepository interface {
	SendEmail(id valueobjects.RandomId, data *SendEmailOutboxEventData, now time.Time)

	Delete(id valueobjects.RandomId)
	NextAttempt(id valueobjects.RandomId, firesAt time.Time)
	MarkAsDead(id valueobjects.RandomId)
}
