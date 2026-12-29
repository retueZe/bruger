package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"log"
	"net/mail"
	"sync/atomic"
	"time"
)

const budgetReportInterval = time.Minute

var (
	ErrEmailSessionNotFound = errors.New("email service: session not found")
	ErrEmailSessionExpired  = errors.New("email service: session expired")
	ErrEmailForbidden       = errors.New("email service: forbidden")
	ErrEmailInvalid         = errors.New("email service: invalid email")
	ErrEmailRecipientLimit  = errors.New("email service: recipient limit reached")
	ErrEmailUnavailable     = errors.New("email service: sending is unavailable")
)

type EmailVerificationLimit struct {
	Window   time.Duration
	MaxCount uint32
}

type EmailService struct {
	dbClient           ports.DbClient
	budget             *utils.TokenBucket
	random             ports.Random
	timeProvider       ports.TimeProvider
	from               mail.Address
	createUrl          string
	verificationLimits []EmailVerificationLimit
	budgetReportedAt   atomic.Int64
}

func NewEmailService(dbClient ports.DbClient, budget *utils.TokenBucket, random ports.Random, timeProvider ports.TimeProvider, from mail.Address, createUrl string, verificationLimits []EmailVerificationLimit) *EmailService {
	return &EmailService{
		dbClient:           dbClient,
		budget:             budget,
		random:             random,
		timeProvider:       timeProvider,
		from:               from,
		createUrl:          createUrl,
		verificationLimits: verificationLimits,
	}
}

func (s *EmailService) Set(ctx context.Context, sessionId valueobjects.AuthorizationSessionId, email string) error {
	if !utils.IsEmailValid(email) {
		return ErrEmailInvalid
	}

	if !s.budget.Take() {
		s.reportBudgetExhausted()
		return ErrEmailUnavailable
	}

	hashedSessionId := sha256.Sum256(sessionId[:])
	hashedRecipient := sha256.Sum256([]byte(utils.CanonicalEmail(email)))
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		for range 5 {
			err := s.updateEmail(ctx, conn, hashedSessionId, hashedRecipient, email)
			if !errors.Is(err, ports.ErrTransactionFailed) {
				return err
			}
		}
		return ports.ErrTransactionOutOfRetries
	})
	if err != nil {
		s.budget.Refund()
	}
	return err
}

func (s *EmailService) reportBudgetExhausted() {
	now := s.timeProvider.Now().UnixNano()
	last := s.budgetReportedAt.Load()
	if now-last < int64(budgetReportInterval) || !s.budgetReportedAt.CompareAndSwap(last, now) {
		return
	}
	log.Print("email service: send budget exhausted, refusing verification emails")
}

func (s *EmailService) updateEmail(ctx context.Context, conn ports.DbConnection, hashedSessionId, hashedRecipient valueobjects.Sha256Hash, email string) error {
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

	windows := make([]*entities.EmailVerificationWindow, len(s.verificationLimits))
	for i, limit := range s.verificationLimits {
		windows[i] = entities.NewEmailVerificationWindow(hashedRecipient, limit.Window, now)
		current, err := conn.EmailVerificationWindow().Get(ctx, hashedRecipient, limit.Window, windows[i].Start)
		if err != nil {
			return err
		}
		if current != nil && current.IsExhausted(limit.MaxCount) {
			return ErrEmailRecipientLimit
		}
	}

	emailCode := s.random.GenerateToken()
	hashedEmailCode := sha256.Sum256(emailCode[:])
	eventId := s.random.GenerateId()
	_, err = conn.Transact(ctx, func(tx ports.Transaction) {
		tx.AuthorizationSession().UpdateEmail(hashedSessionId, email, hashedEmailCode, now)
		for i, limit := range s.verificationLimits {
			tx.EmailVerificationWindow().IncreaseSendCount(windows[i], limit.MaxCount)
		}
		tx.OutboxEvent().SendEmail(eventId, &ports.SendEmailOutboxEventData{
			Header:    s.newVerificationEmail(email, emailCode),
			ExpiresAt: &session.ExpiresAt,
		}, now)
	})
	return err
}

func (s *EmailService) newVerificationEmail(to string, emailCode valueobjects.RandomToken) ports.EmailHeader {
	link := s.createUrl + "?code=" + base64.RawURLEncoding.EncodeToString(emailCode[:])
	return ports.EmailHeader{
		From:          s.from,
		To:            mail.Address{Address: to},
		SubjectLine:   "Email verification",
		PlainTextBody: "Your email verification code link " + link + ".",
		HtmlBody:      "<div>Your email verification code <a href=\"" + html.EscapeString(link) + "\">link</a>.</div>",
	}
}
