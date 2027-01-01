package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

var (
	ErrEmailChangeSameEmail    = errors.New("email change service: the account already uses this email")
	ErrEmailChangeNotFound     = errors.New("email change service: change not found")
	ErrEmailChangeExpired      = errors.New("email change service: change expired")
	ErrEmailChangeOtherAccount = errors.New("email change service: change belongs to another account")
	ErrEmailChangeEmailTaken   = errors.New("email change service: the new email is taken or reserved")
)

type RequestEmailChangeParams struct {
	SessionId valueobjects.AccountSessionId
	Assertion PasskeyAssertion
	NewEmail  string
}

type EmailChangeService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
	verifier     *PasskeyVerifier
	limiter      *VerificationLimiter
	emails       *EmailComposer
	changeTtl    time.Duration
	undoTtl      time.Duration
}

func NewEmailChangeService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, verifier *PasskeyVerifier, limiter *VerificationLimiter, emails *EmailComposer, changeTtl time.Duration, undoTtl time.Duration) *EmailChangeService {
	return &EmailChangeService{dbClient, random, timeProvider, verifier, limiter, emails, changeTtl, undoTtl}
}

func (s *EmailChangeService) Request(ctx context.Context, params RequestEmailChangeParams) error {
	if !utils.IsEmailValid(params.NewEmail) {
		return ErrEmailInvalid
	}
	if err := s.limiter.take(ctx); err != nil {
		return err
	}
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			return s.request(ctx, conn, params)
		})
	})
	if err != nil {
		s.limiter.refund()
	}
	return err
}

func (s *EmailChangeService) request(ctx context.Context, conn ports.DbConnection, params RequestEmailChangeParams) error {
	now := s.timeProvider.Now()
	confirmed, err := confirmChange(ctx, conn, s.verifier, params.SessionId, params.Assertion, now)
	if err != nil {
		return err
	}
	if confirmed.credential.IsRestricted(now) {
		return ErrAccountPasskeyRestricted
	}
	if utils.NormalizeEmail(params.NewEmail) == utils.NormalizeEmail(confirmed.user.Email) {
		return ErrEmailChangeSameEmail
	}
	windows, err := s.limiter.check(ctx, conn, params.NewEmail, now)
	if err != nil {
		return err
	}

	code := s.random.GenerateToken()
	change := &entities.EmailChange{
		UserId:     confirmed.user.Id,
		HashedCode: sha256.Sum256(code[:]),
		NewEmail:   params.NewEmail,
		CreatedAt:  now,
		ExpiresAt:  now.Add(s.changeTtl),
	}
	emailMessage := s.emails.emailChangeRequested(change.NewEmail, code, change.ExpiresAt)
	_, err = conn.Transact(ctx, func(tx ports.Transaction) {
		confirmed.record(tx, s.random.GenerateChallenge(), now)
		s.limiter.record(tx, windows)
		tx.EmailChange().Save(change)
		tx.OutboxEvent().SendEmail(s.random.GenerateId(), &ports.SendEmailOutboxEventData{
			Message:   emailMessage,
			ExpiresAt: &change.ExpiresAt,
		}, now)
	})
	return err
}

func (s *EmailChangeService) Confirm(ctx context.Context, sessionId *valueobjects.AccountSessionId, code valueobjects.RandomToken) error {
	return s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			now := s.timeProvider.Now()
			user, change, err := s.get(ctx, conn, sessionId, code, now)
			if err != nil {
				return err
			}
			owner, err := conn.User().GetByEmail(ctx, change.NewEmail)
			if err != nil {
				return err
			}
			isReserved, err := conn.AccountUndo().IsEmailReserved(ctx, change.NewEmail, &user.Id, now)
			if err != nil {
				return err
			}
			if isReserved || owner != nil && owner.Id != user.Id {
				return ErrEmailChangeEmailTaken
			}

			undoCode := s.random.GenerateToken()
			undo := &entities.AccountUndo{
				HashedCode: sha256.Sum256(undoCode[:]),
				UserId:     user.Id,
				Email:      user.Email,
				CreatedAt:  now,
				ExpiresAt:  now.Add(s.undoTtl),
			}
			emailMessage := s.emails.emailChanged(user.Email, undoCode, undo.ExpiresAt, now)
			_, err = conn.Transact(ctx, func(tx ports.Transaction) {
				tx.User().UpdateEmail(user.Id, change.NewEmail)
				tx.EmailChange().Delete(change.HashedCode, now)
				tx.AccountUndo().Create(undo)
				recordSecurityEvent(ctx, tx, s.random, entities.SecurityEvent{
					UserId:    user.Id,
					Type:      valueobjects.SecurityEventEmailChanged,
					CreatedAt: now,
				})
				tx.OutboxEvent().SendEmail(s.random.GenerateId(), &ports.SendEmailOutboxEventData{
					Message: emailMessage,
				}, now)
			})
			return err
		})
	})
}

func (s *EmailChangeService) get(ctx context.Context, conn ports.DbConnection, sessionId *valueobjects.AccountSessionId, code valueobjects.RandomToken, now time.Time) (*entities.User, *entities.EmailChange, error) {
	change, err := conn.EmailChange().GetByHashedCode(ctx, sha256.Sum256(code[:]))
	if err != nil {
		return nil, nil, err
	}
	if change == nil {
		return nil, nil, ErrEmailChangeNotFound
	}
	if change.IsExpired(now) {
		return nil, nil, ErrEmailChangeExpired
	}
	if sessionId == nil {
		return nil, nil, ErrAccountSessionNotFound
	}
	_, user, err := getAccountSession(ctx, conn, *sessionId, now)
	if err != nil {
		return nil, nil, err
	}
	if user.Id != change.UserId {
		return nil, nil, ErrEmailChangeOtherAccount
	}
	return user, change, nil
}
