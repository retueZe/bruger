package ports

import (
	"bruger/domain/valueobjects"
	"context"
	"net/mail"
	"time"
)

type EmailMessage struct {
	MessageId   *valueobjects.RandomId
	From        mail.Address
	To          mail.Address
	Cc          []mail.Address
	Bcc         []mail.Address
	SubjectLine string
	Paragraphs  []string // may contain line breaks
	Button      *EmailButton
}
type EmailButton struct {
	Text string
	Link string
}

type EmailClient interface {
	Send(ctx context.Context, message *EmailMessage) error
}

type SendEmailOutboxEventData struct {
	Message   EmailMessage
	ExpiresAt *time.Time
}

func (d *SendEmailOutboxEventData) IsExpired(now time.Time) bool {
	return d.ExpiresAt != nil && !now.Before(*d.ExpiresAt)
}
