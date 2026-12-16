package app

import (
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bruger/utils"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html"
	"net/mail"
)

var (
	ErrEmailSessionNotFound = errors.New("email service: session not found")
	ErrEmailSessionExpired  = errors.New("email service: session expired")
	ErrEmailForbidden       = errors.New("email service: forbidden")
	ErrEmailInvalid         = errors.New("email service: invalid email")
)

type EmailService struct {
	dbClient     ports.DbClient
	emailClient  ports.EmailClient
	random       ports.Random
	timeProvider ports.TimeProvider
	from         mail.Address
	createUrl    string
}

func NewEmailService(dbClient ports.DbClient, emailClient ports.EmailClient, random ports.Random, timeProvider ports.TimeProvider, from mail.Address, createUrl string) *EmailService {
	return &EmailService{dbClient, emailClient, random, timeProvider, from, createUrl}
}

func (s *EmailService) Set(ctx context.Context, sessionId valueobjects.AuthorizationSessionId, email string) error {
	if !utils.IsEmailValid(email) {
		return ErrEmailInvalid
	}

	var emailCode valueobjects.RandomToken
	err := s.dbClient.Connect(ctx, func(conn ports.DbConnection) error {
		now := s.timeProvider.Now()
		hashedSessionId := sha256.Sum256(sessionId[:])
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

		emailCode = s.random.GenerateToken()
		hashedEmailCode := sha256.Sum256(emailCode[:])
		_, err = conn.Transact(ctx, func(tx ports.Transaction) {
			tx.AuthorizationSession().UpdateEmail(hashedSessionId, email, hashedEmailCode, now)
		})
		return err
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
