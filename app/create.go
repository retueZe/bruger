package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"crypto/sha256"
	"errors"
)

var (
	ErrCreateEmailSessionNotFound                         = errors.New("create service: email session not found")
	ErrCreateEmailMissing                                 = errors.New("create service: email session has no email")
	ErrCreateEmailSessionExpired                          = errors.New("create service: email session expired")
	ErrCreateEmailCodeActivationAttemptCountLimitExceeded = errors.New("create service: email code activation attempt count limit exceeded")
	ErrCreateAuthorizationSessionNotFound                 = errors.New("create service: authorization session not found")
	ErrCreateSessionsMismatch                             = errors.New("create service: sessions mismatch")
	ErrCreateEmailReserved                                = errors.New("create service: email is reserved for undoing a change")
	ErrCreateAccountUndone                                = errors.New("create service: account changes undone since the session started")
)

type CreateResult struct {
	Session       *entities.AuthorizationSession
	UserExists    bool
	CredentialIds [][]byte
}

type CreateService struct {
	dbClient                           ports.DbClient
	random                             ports.Random
	timeProvider                       ports.TimeProvider
	maxEmailCodeActivationAttemptCount uint32
}

func NewCreateService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, maxEmailCodeActivationAttemptCount uint32) *CreateService {
	return &CreateService{dbClient, random, timeProvider, maxEmailCodeActivationAttemptCount}
}

func (s *CreateService) Create(ctx context.Context, sessionId valueobjects.AuthorizationSessionId, emailCode valueobjects.RandomToken) (CreateResult, error) {
	var result CreateResult
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		var session *entities.AuthorizationSession
		err := retryTransaction(func() error {
			var err error
			session, err = s.activate(ctx, conn, sessionId, emailCode)
			return err
		})
		if err != nil {
			return err
		}
		user, err := conn.User().Get(ctx, *session.UserId)
		if err != nil {
			return err
		}
		if user != nil && user.IsUndoneSince(session.CreatedAt) {
			return ErrCreateAccountUndone
		}
		result = CreateResult{Session: session, UserExists: user != nil}
		if user != nil {
			result.CredentialIds, err = conn.Credential().ListIdsByUser(ctx, user.Id)
		}
		return err
	})
	return result, err
}

func (s *CreateService) activate(ctx context.Context, conn ports.DbConnection, sessionId valueobjects.AuthorizationSessionId, emailCode valueobjects.RandomToken) (*entities.AuthorizationSession, error) {
	now := s.timeProvider.Now()
	hashedEmailCode := sha256.Sum256(emailCode[:])
	emailSession, err := conn.AuthorizationSession().GetByHashedEmailCode(ctx, hashedEmailCode)
	if err != nil {
		return nil, err
	}
	if emailSession == nil || !emailSession.HasEmailCode() {
		return nil, ErrCreateEmailSessionNotFound
	}
	if emailSession.Email == nil {
		return nil, ErrCreateEmailMissing
	}
	if emailSession.IsExpired(now) {
		return nil, ErrCreateEmailSessionExpired
	}
	if emailSession.EmailCodeAttemptsExhausted(s.maxEmailCodeActivationAttemptCount) {
		return nil, ErrCreateEmailCodeActivationAttemptCountLimitExceeded
	}

	hashedSessionId := sha256.Sum256(sessionId[:])
	authSession, err := conn.AuthorizationSession().Get(ctx, hashedSessionId)
	if err != nil {
		return nil, err
	}
	if authSession == nil || authSession.HashedId != emailSession.HashedId {
		_, err := conn.Transact(ctx, func(tx ports.Transaction) {
			tx.AuthorizationSession().IncreaseEmailCodeActivationAttemptCount(hashedEmailCode, s.maxEmailCodeActivationAttemptCount, now)
		})
		if err != nil {
			return nil, err
		}
		if authSession == nil {
			return nil, ErrCreateAuthorizationSessionNotFound
		}
		return nil, ErrCreateSessionsMismatch
	}
	if emailSession.IsEmailVerified() {
		return emailSession, nil
	}

	user, err := conn.User().GetByEmail(ctx, *emailSession.Email)
	if err != nil {
		return nil, err
	}
	userId := valueobjects.UserId(s.random.GenerateId())
	if user != nil {
		userId = user.Id
	} else {
		reserved, err := conn.AccountUndo().IsEmailReserved(ctx, *emailSession.Email, nil, now)
		if err != nil {
			return nil, err
		}
		if reserved {
			return nil, ErrCreateEmailReserved
		}
	}
	emailSession.UserId = &userId
	emailSession.AuthenticatorChallenge = s.random.GenerateChallenge()
	_, err = conn.Transact(ctx, func(tx ports.Transaction) {
		tx.AuthorizationSession().ActivateEmailCode(hashedEmailCode, userId, emailSession.AuthenticatorChallenge, s.maxEmailCodeActivationAttemptCount, now)
	})
	if err != nil {
		return nil, err
	}
	return emailSession, nil
}
