package adapters

import (
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"
)

const base64LineLength = 76

var _ ports.EmailClient = (*SmtpEmailClient)(nil)

type SmtpEmailClient struct {
	addr      string
	auth      smtp.Auth
	tlsConfig *tls.Config
}

func NewSmtpEmailClient(addr string, auth smtp.Auth, tlsConfig *tls.Config) *SmtpEmailClient {
	return &SmtpEmailClient{addr, auth, tlsConfig}
}

func (c *SmtpEmailClient) Send(ctx context.Context, header *ports.EmailHeader, cb func(builder ports.EmailBuilder)) error {
	if strings.ContainsAny(header.SubjectLine, "\r\n") {
		return errors.New("subject line contains a line break")
	}
	if err := checkAddresses("sender", header.From); err != nil {
		return err
	}
	recipients := slices.Concat([]mail.Address{header.To}, header.Cc, header.Bcc)
	if err := checkAddresses("recipient", recipients...); err != nil {
		return err
	}
	builder := &smtpEmailBuilder{}
	if cb != nil {
		cb(builder)
	}

	host, _, err := net.SplitHostPort(c.addr)
	if err != nil {
		return err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			conn.Close()
			return err
		}
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return smtpError("greeting", err)
	}
	defer client.Close()

	if c.tlsConfig != nil {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("smtp server does not support STARTTLS")
		}
		if err := client.StartTLS(c.tlsConfig); err != nil {
			return smtpError("STARTTLS", err)
		}
	}
	if c.auth != nil {
		if err := client.Auth(c.auth); err != nil {
			return smtpError("AUTH", err)
		}
	}
	if err := client.Mail(header.From.Address); err != nil {
		return smtpError("MAIL", err)
	}
	for _, recipient := range recipients {
		if err := client.Rcpt(recipient.Address); err != nil {
			return smtpError("RCPT", err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return smtpError("DATA", err)
	}
	if err := writeMessage(ctx, w, header, builder.attachments); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return smtpError("DATA", err)
	}
	client.Quit() // the message is already accepted, an error here must not cause a resend
	return nil
}

func smtpError(stage string, err error) error {
	if err == nil {
		return nil
	}
	if reply, ok := errors.AsType[*textproto.Error](err); ok {
		return fmt.Errorf("smtp %s: server replied %s", stage, replyCode(reply))
	}
	return fmt.Errorf("smtp %s: %w", stage, err)
}

func replyCode(reply *textproto.Error) string {
	code := strconv.Itoa(reply.Code)
	if status, _, _ := strings.Cut(reply.Msg, " "); isEnhancedStatusCode(status) {
		return code + " " + status
	}
	return code
}

func isEnhancedStatusCode(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 3 || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}

type smtpAttachment struct {
	header *ports.EmailAttachmentHeader
	cb     func(ctx context.Context, w io.Writer) error
}

type smtpEmailBuilder struct {
	attachments []smtpAttachment
}

func (b *smtpEmailBuilder) Attachment(header *ports.EmailAttachmentHeader, cb func(ctx context.Context, w io.Writer) error) {
	b.attachments = append(b.attachments, smtpAttachment{header, cb})
}

func checkAddresses(role string, addresses ...mail.Address) error {
	for _, address := range addresses {
		parsed, err := mail.ParseAddress(address.String())
		if err != nil || parsed.Address != address.Address {
			return fmt.Errorf("invalid %s address", role)
		}
	}
	return nil
}

func writeMessage(ctx context.Context, w io.Writer, header *ports.EmailHeader, attachments []smtpAttachment) error {
	messageId, err := newMessageId(header.MessageId, header.From.Address)
	if err != nil {
		return err
	}
	var b strings.Builder
	writeHeaderLine(&b, "From", header.From.String())
	writeHeaderLine(&b, "To", header.To.String())
	if len(header.Cc) > 0 {
		writeHeaderLine(&b, "Cc", joinAddresses(header.Cc))
	}
	writeHeaderLine(&b, "Subject", mime.QEncoding.Encode("utf-8", header.SubjectLine))
	writeHeaderLine(&b, "Date", time.Now().Format(time.RFC1123Z))
	writeHeaderLine(&b, "Message-ID", messageId)
	writeHeaderLine(&b, "MIME-Version", "1.0")

	bodyHeader, writeBody, err := newBody(header)
	if err != nil {
		return err
	}
	if len(attachments) == 0 {
		for key, values := range bodyHeader {
			for _, value := range values {
				writeHeaderLine(&b, key, value)
			}
		}
		b.WriteString("\r\n")
		if _, err := io.WriteString(w, b.String()); err != nil {
			return err
		}
		return writeBody(w)
	}

	mixed := multipart.NewWriter(w)
	writeHeaderLine(&b, "Content-Type", mime.FormatMediaType("multipart/mixed", map[string]string{"boundary": mixed.Boundary()}))
	b.WriteString("\r\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	part, err := mixed.CreatePart(bodyHeader)
	if err != nil {
		return err
	}
	if err := writeBody(part); err != nil {
		return err
	}
	for _, attachment := range attachments {
		if err := writeAttachment(ctx, mixed, attachment); err != nil {
			return err
		}
	}
	return mixed.Close()
}

func newBody(header *ports.EmailHeader) (textproto.MIMEHeader, func(w io.Writer) error, error) {
	var texts []textBody
	if header.PlainTextBody != "" || header.HtmlBody == "" {
		texts = append(texts, textBody{"text/plain", header.PlainTextBody})
	}
	if header.HtmlBody != "" {
		texts = append(texts, textBody{"text/html", header.HtmlBody})
	}
	if len(texts) == 1 {
		return texts[0].header(), texts[0].write, nil
	}

	boundary, err := newBoundary()
	if err != nil {
		return nil, nil, err
	}
	bodyHeader := textproto.MIMEHeader{}
	bodyHeader.Set("Content-Type", mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": boundary}))
	return bodyHeader, func(w io.Writer) error {
		alternative := multipart.NewWriter(w)
		if err := alternative.SetBoundary(boundary); err != nil {
			return err
		}
		for _, text := range texts {
			part, err := alternative.CreatePart(text.header())
			if err != nil {
				return err
			}
			if err := text.write(part); err != nil {
				return err
			}
		}
		return alternative.Close()
	}, nil
}

type textBody struct {
	contentType string
	content     string
}

func (t textBody) header() textproto.MIMEHeader {
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", mime.FormatMediaType(t.contentType, map[string]string{"charset": "utf-8"}))
	h.Set("Content-Transfer-Encoding", "quoted-printable")
	return h
}

func (t textBody) write(w io.Writer) error {
	qp := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(qp, t.content); err != nil {
		return err
	}
	return qp.Close()
}

func writeAttachment(ctx context.Context, mixed *multipart.Writer, attachment smtpAttachment) error {
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", attachmentContentType(attachment.header))
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": attachment.header.Filename}))
	h.Set("Content-Transfer-Encoding", "base64")
	part, err := mixed.CreatePart(h)
	if err != nil {
		return err
	}
	encoder := base64.NewEncoder(base64.StdEncoding, &lineWrapper{w: part})
	if err := attachment.cb(ctx, encoder); err != nil {
		return err
	}
	return encoder.Close()
}

func attachmentContentType(header *ports.EmailAttachmentHeader) string {
	mediaType, params, err := mime.ParseMediaType(header.ContentType)
	if err != nil {
		mediaType, params = "application/octet-stream", map[string]string{}
	}
	if header.Filename != "" {
		params["name"] = header.Filename
	}
	if value := mime.FormatMediaType(mediaType, params); value != "" {
		return value
	}
	return "application/octet-stream"
}

type lineWrapper struct {
	w io.Writer
	n int
}

func (l *lineWrapper) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		if l.n == base64LineLength {
			if _, err := io.WriteString(l.w, "\r\n"); err != nil {
				return written, err
			}
			l.n = 0
		}
		chunk := min(len(p), base64LineLength-l.n)
		n, err := l.w.Write(p[:chunk])
		written += n
		l.n += n
		if err != nil {
			return written, err
		}
		p = p[chunk:]
	}
	return written, nil
}

func writeHeaderLine(b *strings.Builder, key, value string) {
	b.WriteString(key)
	b.WriteString(": ")
	b.WriteString(value)
	b.WriteString("\r\n")
}

func joinAddresses(addresses []mail.Address) string {
	values := make([]string, len(addresses))
	for i := range addresses {
		values[i] = addresses[i].String()
	}
	return strings.Join(values, ", ")
}

func newMessageId(id *valueobjects.RandomId, from string) (string, error) {
	if id == nil {
		id = &valueobjects.RandomId{}
		if _, err := rand.Read(id[:]); err != nil {
			return "", err
		}
	}
	domain := from[strings.LastIndexByte(from, '@')+1:]
	return "<" + hex.EncodeToString(id[:]) + "@" + domain + ">", nil
}

func newBoundary() (string, error) {
	var boundary [24]byte
	if _, err := rand.Read(boundary[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(boundary[:]), nil
}
