package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestEmailComposer(t *testing.T) {
	c := newTestEnv(t).emails
	code := valueobjects.RandomToken{0xff, 0xfe}
	encodedCode := "__4AAAAAAAAAAAAAAAAAAA"
	until := time.Date(2027, 1, 5, 9, 30, 0, 0, time.FixedZone("", 3600))
	restrictedUntil := until
	passkey, newPasskey := &entities.Credential{}, &entities.Credential{RestrictedUntil: &restrictedUntil}
	accountPage := ports.EmailButton{Text: "Open your account page", Link: testOrigin + "/account"}
	undoButton := ports.EmailButton{Text: "Undo changes", Link: testOrigin + "/account/undo?code=" + encodedCode}
	tests := []struct {
		name        string
		message     ports.EmailMessage
		wantSubject string
		wantButton  ports.EmailButton
		want        []string // parts of the text, in this order
		wantNot     string
	}{
		{
			name:        "verification",
			message:     c.verification("ann@bruger.test", code, until),
			wantSubject: "Verify your email",
			wantButton:  ports.EmailButton{Text: "Verify email", Link: testOrigin + "/create?code=" + encodedCode},
			want:        []string{"works until 5 January 2027 at 08:30 UTC", "didn't ask for this"},
		},
		{
			name:        "passkey added while signing in",
			message:     c.passkeyAdded("ann@bruger.test", newPasskey, "Firefox on Linux", "Notes", testNow),
			wantSubject: "A passkey was added to your Bruger account",
			wantButton:  accountPage,
			want: []string{
				"Browser: Firefox on Linux", "Added: 2 January 2027 at 15:04 UTC", "while signing in to Notes",
				"1. Change your email password", "2. Remove the passkey on your account page before 5 January 2027 at 08:30 UTC",
			},
		},
		{
			name:        "passkey added on the account page",
			message:     c.passkeyAdded("ann@bruger.test", passkey, "Firefox on Linux", "", testNow),
			wantSubject: "A passkey was added to your Bruger account",
			wantButton:  accountPage,
			want:        []string{"Added from: Your account page", "1. Change your email password", "2. Remove every passkey you don't recognize"},
			wantNot:     "while signing in",
		},
		{
			name:        "passkey removed",
			message:     c.passkeyRemoved("ann@bruger.test", passkey, "Firefox on Linux", &code, until, testNow),
			wantSubject: "A passkey was removed from your Bruger account",
			wantButton:  undoButton,
			want: []string{
				"Browser: Firefox on Linux", "Removed: 2 January 2027 at 15:04 UTC",
				"1. Change your email password", `2. Press "Undo changes" before 5 January 2027 at 08:30 UTC`, "3. Sign in with this address",
			},
		},
		{
			name:        "new passkey removed",
			message:     c.passkeyRemoved("ann@bruger.test", newPasskey, "Firefox on Linux", nil, until, testNow),
			wantSubject: "A passkey was removed from your Bruger account",
			wantButton:  accountPage,
			want:        []string{"Removed: 2 January 2027 at 15:04 UTC", "1. Change your email password", "2. Check your passkeys"},
			wantNot:     "Undo",
		},
		{
			name:        "email change requested",
			message:     c.emailChangeRequested("ann@bruger.test", code, until),
			wantSubject: "Confirm your new email",
			wantButton:  ports.EmailButton{Text: "Confirm email", Link: testOrigin + "/account/email/confirm?code=" + encodedCode},
			want:        []string{"makes ann@bruger.test the email of your Bruger account", "works until 5 January 2027 at 08:30 UTC", "didn't ask for this"},
		},
		{
			name:        "email changed",
			message:     c.emailChanged("ann@bruger.test", code, until, testNow),
			wantSubject: "The email of your Bruger account was changed",
			wantButton:  undoButton,
			want:        []string{"Changed: 2 January 2027 at 15:04 UTC", "1. Change your email password", "before 5 January 2027 at 08:30 UTC"},
		},
		{
			name:        "changes undone",
			message:     c.changesUndone("ann@bruger.test", testNow),
			wantSubject: "The changes to your Bruger account were undone",
			wantButton:  accountPage,
			want:        []string{"All passkeys were removed", "Undone: 2 January 2027 at 15:04 UTC", "1. Change the password of the previous address", "2. Sign in"},
		},
		{
			name:        "passkeys reset",
			message:     c.passkeysReset("ann@bruger.test", testNow),
			wantSubject: "All passkeys of your Bruger account were removed",
			wantButton:  accountPage,
			want:        []string{"support team removed them", "Removed: 2 January 2027 at 15:04 UTC", "1. Change your email password", "2. Sign in"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkEqual(t, "from", tt.message.From, mail.Address{Address: "noreply@bruger.test"})
			checkEqual(t, "to", tt.message.To, mail.Address{Address: "ann@bruger.test"})
			checkEqual(t, "subject", tt.message.SubjectLine, tt.wantSubject)
			checkEqual(t, "button", tt.message.Button, &tt.wantButton)
			text := strings.Join(tt.message.Paragraphs, "\n")
			rest := text
			for _, part := range tt.want {
				_, after, found := strings.Cut(rest, part)
				if !found {
					t.Errorf("no %q at its place in:\n%s", part, text)
				}
				rest = after
			}
			if tt.wantNot != "" && strings.Contains(text, tt.wantNot) {
				t.Errorf("unexpected %q in:\n%s", tt.wantNot, text)
			}
		})
	}
}
