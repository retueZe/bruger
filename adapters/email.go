package adapters

import (
	"bruger/domain/valueobjects"
	"bruger/ports"
	"context"
	"crypto/rand"
	"crypto/tls"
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

var _ ports.EmailClient = (*SmtpEmailClient)(nil)

type SmtpEmailClient struct {
	addr      string
	auth      smtp.Auth
	tlsConfig *tls.Config
}

func NewSmtpEmailClient(addr string, auth smtp.Auth, tlsConfig *tls.Config) *SmtpEmailClient {
	return &SmtpEmailClient{addr, auth, tlsConfig}
}

func (c *SmtpEmailClient) Send(ctx context.Context, message *ports.EmailMessage) error {
	if strings.ContainsAny(message.SubjectLine, "\r\n") {
		return errors.New("subject line contains a line break")
	}
	if err := checkAddresses("sender", message.From); err != nil {
		return err
	}
	recipients := slices.Concat([]mail.Address{message.To}, message.Cc, message.Bcc)
	if err := checkAddresses("recipient", recipients...); err != nil {
		return err
	}
	htmlBody, err := emailHtml(ctx, message)
	if err != nil {
		return fmt.Errorf("rendering html: %w", err)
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
	if err := client.Mail(message.From.Address); err != nil {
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
	if err := writeMessage(w, message, htmlBody); err != nil {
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

func checkAddresses(role string, addresses ...mail.Address) error {
	for _, address := range addresses {
		parsed, err := mail.ParseAddress(address.String())
		if err != nil || parsed.Address != address.Address {
			return fmt.Errorf("invalid %s address", role)
		}
	}
	return nil
}

func writeMessage(w io.Writer, message *ports.EmailMessage, htmlBody string) error {
	messageId, err := newMessageId(message.MessageId, message.From.Address)
	if err != nil {
		return err
	}
	var b strings.Builder
	writeHeaderLine(&b, "From", message.From.String())
	writeHeaderLine(&b, "To", message.To.String())
	if len(message.Cc) > 0 {
		writeHeaderLine(&b, "Cc", joinAddresses(message.Cc))
	}
	writeHeaderLine(&b, "Subject", mime.QEncoding.Encode("utf-8", message.SubjectLine))
	writeHeaderLine(&b, "Date", time.Now().Format(time.RFC1123Z))
	writeHeaderLine(&b, "Message-ID", messageId)
	writeHeaderLine(&b, "MIME-Version", "1.0")

	alternative := multipart.NewWriter(w)
	writeHeaderLine(&b, "Content-Type", mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": alternative.Boundary()}))
	b.WriteString("\r\n")
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	if err := writeBody(alternative, "text/plain", emailPlainText(message)); err != nil {
		return err
	}
	if err := writeBody(alternative, "text/html", htmlBody); err != nil {
		return err
	}
	return alternative.Close()
}

func writeBody(w *multipart.Writer, contentType string, content string) error {
	h := textproto.MIMEHeader{}
	h.Set("Content-Type", mime.FormatMediaType(contentType, map[string]string{"charset": "utf-8"}))
	h.Set("Content-Transfer-Encoding", "quoted-printable")
	part, err := w.CreatePart(h)
	if err != nil {
		return err
	}
	qp := quotedprintable.NewWriter(part)
	if _, err := io.WriteString(qp, content); err != nil {
		return err
	}
	return qp.Close()
}

func emailHtml(ctx context.Context, message *ports.EmailMessage) (string, error) {
	var b strings.Builder
	err := emailLayout(message).Render(ctx, &b)
	return b.String(), err
}

func emailPlainText(message *ports.EmailMessage) string {
	blocks := slices.Clone(message.Paragraphs)
	if message.Button != nil {
		blocks = append(blocks, message.Button.Text+":\n"+message.Button.Link)
	}
	return strings.Join(blocks, "\n\n") + "\n"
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
