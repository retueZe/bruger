package ports

import (
	"bruger/domain/valueobjects"
	"context"
	"io"
	"net/mail"
	"time"
)

type EmailHeader struct {
	MessageId     *valueobjects.RandomId
	From          mail.Address
	To            mail.Address
	Cc            []mail.Address
	Bcc           []mail.Address
	SubjectLine   string
	HtmlBody      string
	PlainTextBody string
}
type EmailAttachmentHeader struct {
	Filename    string
	ContentType string
	Size        int64
}

type EmailClient interface {
	Send(ctx context.Context, header *EmailHeader, cb func(builder EmailBuilder)) error
}
type EmailBuilder interface {
	Attachment(header *EmailAttachmentHeader, cb func(ctx context.Context, w io.Writer) error)
}

type SendEmailOutboxEventData struct {
	Header    EmailHeader
	ExpiresAt *time.Time
}

func (d *SendEmailOutboxEventData) IsExpired(now time.Time) bool {
	return d.ExpiresAt != nil && !now.Before(*d.ExpiresAt)
}
