package app

import (
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/sha256"
	"errors"
)

var (
	ErrEmailSessionNotFound = errors.New("email service: session not found")
	ErrEmailSessionExpired  = errors.New("email service: session expired")
	ErrEmailForbidden       = errors.New("email service: forbidden")
	ErrEmailInvalid         = errors.New("email service: invalid email")
	ErrEmailRecipientLimit  = errors.New("email service: recipient limit reached")
	ErrEmailUnavailable     = errors.New("email service: sending is unavailable")
)

type EmailService struct {
	dbClient     ports.DbClient
	random       ports.Random
	timeProvider ports.TimeProvider
	limiter      *VerificationLimiter
	emails       *EmailComposer
}

func NewEmailService(dbClient ports.DbClient, random ports.Random, timeProvider ports.TimeProvider, limiter *VerificationLimiter, emails *EmailComposer) *EmailService {
	return &EmailService{dbClient, random, timeProvider, limiter, emails}
}

func (s *EmailService) Set(ctx context.Context, sessionId valueobjects.AuthorizationSessionId, email string) error {
	if !utils.IsEmailValid(email) {
		return ErrEmailInvalid
	}
	if err := s.limiter.take(ctx); err != nil {
		return err
	}

	hashedSessionId := sha256.Sum256(sessionId[:])
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		return retryTransaction(func() error {
			return s.updateEmail(ctx, conn, hashedSessionId, email)
		})
	})
	if err != nil {
		s.limiter.refund()
	}
	return err
}

func (s *EmailService) updateEmail(ctx context.Context, conn ports.DbConnection, hashedSessionId valueobjects.Sha256Hash, email string) error {
	now := s.timeProvider.Now()
	session, err := conn.AuthorizationSession().Get(ctx, hashedSessionId)
	if err != nil {
		return err
	}
	if session == nil {
		return ErrEmailSessionNotFound
	}
	if session.IsExpired(now) {
		return ErrEmailSessionExpired
	}
	if !session.CanChangeEmail() {
		return ErrEmailForbidden
	}
	windows, err := s.limiter.check(ctx, conn, email, now)
	if err != nil {
		return err
	}

	emailCode := s.random.GenerateToken()
	hashedEmailCode := sha256.Sum256(emailCode[:])
	emailMessage := s.emails.verification(email, emailCode, session.ExpiresAt)
	eventId := s.random.GenerateId()
	_, err = conn.Transact(ctx, func(tx ports.Transaction) {
		tx.AuthorizationSession().UpdateEmail(hashedSessionId, email, hashedEmailCode, now)
		s.limiter.record(tx, windows)
		tx.OutboxEvent().SendEmail(eventId, &ports.SendEmailOutboxEventData{
			Message:   emailMessage,
			ExpiresAt: &session.ExpiresAt,
		}, now)
	})
	return err
}
