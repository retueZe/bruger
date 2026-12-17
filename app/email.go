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
	"net/mail"
	"time"
)

var (
	ErrEmailSessionNotFound = errors.New("email service: session not found")
	ErrEmailSessionExpired  = errors.New("email service: session expired")
	ErrEmailForbidden       = errors.New("email service: forbidden")
	ErrEmailInvalid         = errors.New("email service: invalid email")
	ErrEmailRecipientLimit  = errors.New("email service: recipient limit reached")
)

type EmailVerificationLimit struct {
	Window   time.Duration
	MaxCount uint32
}

type EmailService struct {
	dbClient           ports.DbClient
	emailClient        ports.EmailClient
	random             ports.Random
	timeProvider       ports.TimeProvider
	from               mail.Address
	createUrl          string
	verificationLimits []EmailVerificationLimit
}

func NewEmailService(dbClient ports.DbClient, emailClient ports.EmailClient, random ports.Random, timeProvider ports.TimeProvider, from mail.Address, createUrl string, verificationLimits []EmailVerificationLimit) *EmailService {
	return &EmailService{dbClient, emailClient, random, timeProvider, from, createUrl, verificationLimits}
}

func (s *EmailService) Set(ctx context.Context, sessionId valueobjects.AuthorizationSessionId, email string) error {
	if !utils.IsEmailValid(email) {
		return ErrEmailInvalid
	}

	hashedSessionId := sha256.Sum256(sessionId[:])
	hashedRecipient := sha256.Sum256([]byte(utils.CanonicalEmail(email)))
	var emailCode valueobjects.RandomToken
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		for range 5 {
			var err error
			emailCode, err = s.updateEmail(ctx, conn, hashedSessionId, hashedRecipient, email)
			if !errors.Is(err, ports.ErrTransactionFailed) {
				return err
			}
		}
		return ports.ErrTransactionOutOfRetries
	})
	if err != nil {
		return err
	}

	// reconcilation path: user clicks the "send email" button again
	link := s.createUrl + "?code=" + base64.RawURLEncoding.EncodeToString(emailCode[:])
	err = s.emailClient.Send(ctx, &ports.EmailHeader{
		From: s.from,
		To: mail.Address{
			Name:    "",
			Address: email,
		},
		SubjectLine:   "Email verification",
		PlainTextBody: "Your email verification code link " + link + ".",
		HtmlBody:      "<div>Your email verification code <a href=\"" + html.EscapeString(link) + "\">link</a>.</div>",
	}, nil)
	return err
}

func (s *EmailService) updateEmail(ctx context.Context, conn ports.DbConnection, hashedSessionId, hashedRecipient valueobjects.Sha256Hash, email string) (valueobjects.RandomToken, error) {
	now := s.timeProvider.Now()
	session, err := conn.AuthorizationSession().Get(ctx, hashedSessionId)
	if err != nil {
		return valueobjects.RandomToken{}, err
	}
	if session == nil {
		return valueobjects.RandomToken{}, ErrEmailSessionNotFound
	}
	if session.IsExpired(now) {
		return valueobjects.RandomToken{}, ErrEmailSessionExpired
	}
	if !session.CanChangeEmail() {
		return valueobjects.RandomToken{}, ErrEmailForbidden
	}

	windows := make([]*entities.EmailVerificationWindow, len(s.verificationLimits))
	for i, limit := range s.verificationLimits {
		windows[i] = entities.NewEmailVerificationWindow(hashedRecipient, limit.Window, now)
		current, err := conn.EmailVerificationWindow().Get(ctx, hashedRecipient, limit.Window, windows[i].Start)
		if err != nil {
			return valueobjects.RandomToken{}, err
		}
		if current != nil && current.IsExhausted(limit.MaxCount) {
			return valueobjects.RandomToken{}, ErrEmailRecipientLimit
		}
	}

	emailCode := s.random.GenerateToken()
	hashedEmailCode := sha256.Sum256(emailCode[:])
	_, err = conn.Transact(ctx, func(tx ports.Transaction) {
		tx.AuthorizationSession().UpdateEmail(hashedSessionId, email, hashedEmailCode, now)
		for i, limit := range s.verificationLimits {
			tx.EmailVerificationWindow().IncreaseSendCount(windows[i], limit.MaxCount)
		}
	})
	return emailCode, err
}
