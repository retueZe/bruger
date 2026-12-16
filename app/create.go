package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/sha256"
	"errors"
)

var (
	ErrCreateEmailSessionNotFound                         = errors.New("create service: email session not found")
	ErrCreateEmailSessionExpired                          = errors.New("create service: email session expired")
	ErrCreateEmailCodeActivationAttemptCountLimitExceeded = errors.New("create service: email code activation attempt count limit exceeded")
	ErrCreateAuthorizationSessionNotFound                 = errors.New("create service: authorization session not found")
	ErrCreateSessionsMismatch                             = errors.New("create service: sessions mismatch")
)

type CreateService struct {
	dbClient                           ports.DbClient
	random                             ports.Random
	timeProvider                       ports.TimeProvider
	maxEmailCodeActivationAttemptCount uint32
}

func NewCreateService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, maxEmailCodeActivationAttemptCount uint32) *CreateService {
	return &CreateService{dbClient, random, timeProvider, maxEmailCodeActivationAttemptCount}
}

func (s *CreateService) Create(ctx context.Context, sessionId valueobjects.AuthorizationSessionId, emailCode valueobjects.RandomToken) (*entities.AuthorizationSession, error) {
	var emailSession *entities.AuthorizationSession
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		now := s.timeProvider.Now()
		hashedEmailCode := sha256.Sum256(emailCode[:])
		var err error
		emailSession, err = conn.AuthorizationSession().GetByHashedEmailCode(ctx, hashedEmailCode)
		if err != nil {
			return err
		}
		if emailSession == nil || !emailSession.HasEmailCode() {
			return ErrCreateEmailSessionNotFound
		}
		if emailSession.IsExpired(now) {
			return ErrCreateEmailSessionExpired
		}
		if emailSession.EmailCodeAttemptsExhausted(s.maxEmailCodeActivationAttemptCount) {
			return ErrCreateEmailCodeActivationAttemptCountLimitExceeded
		}

		err = func() error {
			hashedSessionId := sha256.Sum256(sessionId[:])
			authSession, err := conn.AuthorizationSession().Get(ctx, hashedSessionId)
			if err != nil {
				return err
			}
			if authSession == nil {
				return ErrCreateAuthorizationSessionNotFound
			}
			if authSession.HashedId != emailSession.HashedId {
				return ErrCreateSessionsMismatch
			}
			if emailSession.IsEmailVerified() {
				return nil
			}
			userId := valueobjects.UserId(s.random.GenerateId())
			emailSession.UserId = &userId
			emailSession.AuthenticatorChallenge = s.random.GenerateChallenge()
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				tx.AuthorizationSession().ActivateEmailCode(hashedEmailCode, userId, emailSession.AuthenticatorChallenge, s.maxEmailCodeActivationAttemptCount, now)
			})
			return err
		}()

		if err != nil {
			if !utils.IsAny(err, ports.ErrTransactionFailed, ErrCreateAuthorizationSessionNotFound, ErrCreateSessionsMismatch) {
				return err
			}
			var err0 error
			if errors.Is(err, ports.ErrTransactionFailed) {
				err0 = err
			} else {
				_, err0 = conn.Transact(ctx, func(tx ports.Transaction) {
					tx.AuthorizationSession().IncreaseEmailCodeActivationAttemptCount(hashedEmailCode, s.maxEmailCodeActivationAttemptCount, now)
				})
			}
			if err0 != nil {
				if errors.Is(err0, ports.ErrTransactionFailed) {
					current, err1 := conn.AuthorizationSession().GetByHashedEmailCode(ctx, hashedEmailCode)
					if err1 != nil {
						return err1
					}
					if current == nil || !current.HasEmailCode() {
						return ErrCreateEmailSessionNotFound
					}
					if current.IsExpired(now) {
						return ErrCreateEmailSessionExpired
					}
					if errors.Is(err, ports.ErrTransactionFailed) && current.IsEmailVerified() && !current.EmailCodeAttemptsExhausted(s.maxEmailCodeActivationAttemptCount) {
						emailSession = current
						return nil
					}
					return ErrCreateEmailCodeActivationAttemptCountLimitExceeded
				}
				return err0
			}
			return err
		}
		return nil
	})
	return emailSession, err
}
