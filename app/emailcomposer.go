package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"encoding/base64"
	"fmt"
	"net/mail"
	"slices"
	"time"
)

const (
	emailTimeFormat = "2 January 2006 at 15:04 UTC"
	unrequestedText = "If you didn't ask for this, you can ignore this email."
	secureInboxStep = "Change your email password first, so that nobody else can read your email."
	undoButtonText  = "Undo changes"
)

type EmailComposer struct {
	from       mail.Address
	brandName  string
	createUrl  string
	accountUrl string
}

func NewEmailComposer(from mail.Address, brandName string, createUrl string, accountUrl string) *EmailComposer {
	return &EmailComposer{from, brandName, createUrl, accountUrl}
}

func (c *EmailComposer) verification(to string, code valueobjects.RandomToken, expiresAt time.Time) ports.EmailMessage {
	return c.compose(to, "Verify your email", []string{
		fmt.Sprintf("Open the link in the browser where you started signing in, then create a passkey. It works until %s.", formatEmailTime(expiresAt)),
		unrequestedText,
	}, ports.EmailButton{Text: "Verify email", Link: c.createUrl + "?code=" + encodeEmailCode(code)})
}

func (c *EmailComposer) passkeyAdded(to string, credential *entities.Credential, browser string, clientName string, now time.Time) ports.EmailMessage {
	addedFrom := "Your account page"
	if clientName != "" {
		addedFrom = "A link sent to this address, while signing in to " + clientName
	}
	removeStep := "Remove every passkey you don't recognize on your account page."
	if credential.IsRestricted(now) {
		removeStep = fmt.Sprintf("Remove the passkey on your account page before %s. Until then, it can't remove your other passkeys or change your email.", formatEmailTime(*credential.RestrictedUntil))
	}
	return c.compose(to, fmt.Sprintf("A passkey was added to your %s account", c.brandName), slices.Concat(
		[]string{
			"The passkey can now be used to sign in to your account.",
			fmt.Sprintf("Name: %s\nBrowser: %s\nAdded: %s\nAdded from: %s", credential.Aaguid.ProviderName(), browser, formatEmailTime(now), addedFrom),
		},
		stepsIfUnexpected(secureInboxStep, removeStep),
	), c.accountPageButton())
}

func (c *EmailComposer) passkeyRemoved(to string, credential *entities.Credential, browser string, undoCode *valueobjects.RandomToken, undoExpiresAt time.Time, now time.Time) ports.EmailMessage {
	steps := stepsIfUnexpected(secureInboxStep, "Check your passkeys on your account page.")
	button := c.accountPageButton()
	if undoCode != nil {
		steps = undoSteps(undoExpiresAt)
		button = c.undoButton(*undoCode)
	}
	return c.compose(to, fmt.Sprintf("A passkey was removed from your %s account", c.brandName), slices.Concat(
		[]string{
			"The passkey can't be used to sign in anymore.",
			fmt.Sprintf("Name: %s\nBrowser: %s\nRemoved: %s", credential.Aaguid.ProviderName(), browser, formatEmailTime(now)),
		},
		steps,
	), button)
}

func (c *EmailComposer) emailChangeRequested(to string, code valueobjects.RandomToken, expiresAt time.Time) ports.EmailMessage {
	return c.compose(to, "Confirm your new email", []string{
		fmt.Sprintf("This makes %s the email of your %s account.", to, c.brandName),
		fmt.Sprintf("Open the link in the browser where you're signed in to your account page. It works until %s.", formatEmailTime(expiresAt)),
		unrequestedText,
	}, ports.EmailButton{Text: "Confirm email", Link: c.accountUrl + "/email/confirm?code=" + encodeEmailCode(code)})
}

func (c *EmailComposer) emailChanged(to string, undoCode valueobjects.RandomToken, undoExpiresAt time.Time, now time.Time) ports.EmailMessage {
	return c.compose(to, fmt.Sprintf("The email of your %s account was changed", c.brandName), slices.Concat(
		[]string{
			"Your account now uses a different address, so this one can't be used to sign in anymore.",
			"Changed: " + formatEmailTime(now),
		},
		undoSteps(undoExpiresAt),
	), c.undoButton(undoCode))
}

// the owner may have left the previous address because someone else reads it
func (c *EmailComposer) changesUndone(to string, now time.Time) ports.EmailMessage {
	return c.compose(to, fmt.Sprintf("The changes to your %s account were undone", c.brandName), slices.Concat(
		[]string{
			"Someone opened the undo link we sent to your account's previous address. The account uses that address again, so this one can't be used to sign in anymore. All passkeys were removed.",
			"Undone: " + formatEmailTime(now),
		},
		stepsIfUnexpected(
			"Change the password of the previous address first, so that nobody else can read its email.",
			"Sign in with that address and create a new passkey.",
		),
	), c.accountPageButton())
}

func (c *EmailComposer) passkeysReset(to string, now time.Time) ports.EmailMessage {
	return c.compose(to, fmt.Sprintf("All passkeys of your %s account were removed", c.brandName), []string{
		"Our support team removed them. To sign in again, enter this address and create a new passkey.",
		"Removed: " + formatEmailTime(now),
		"If you didn't ask for this, do these two things right away. Until you have a new passkey, anyone who can read your email can take over your account.",
		"1. " + secureInboxStep,
		"2. Sign in and create a new passkey.",
	}, c.accountPageButton())
}

func (c *EmailComposer) accountPageButton() ports.EmailButton {
	return ports.EmailButton{Text: "Open your account page", Link: c.accountUrl}
}

func (c *EmailComposer) undoButton(code valueobjects.RandomToken) ports.EmailButton {
	return ports.EmailButton{Text: undoButtonText, Link: c.accountUrl + "/undo?code=" + encodeEmailCode(code)}
}

func (c *EmailComposer) compose(to string, subject string, paragraphs []string, button ports.EmailButton) ports.EmailMessage {
	return ports.EmailMessage{
		From:        c.from,
		To:          mail.Address{Address: to},
		SubjectLine: subject,
		Paragraphs:  paragraphs,
		Button:      &button,
	}
}

// opening the link undoes the changes right away, so the email has to say what that does
func undoSteps(expiresAt time.Time) []string {
	return stepsIfUnexpected(
		secureInboxStep,
		fmt.Sprintf("Press \"%s\" before %s. This address becomes the account's email, and all passkeys are removed right away, yours too, because we can't tell which ones aren't yours.", undoButtonText, formatEmailTime(expiresAt)),
		"Sign in with this address and create a new passkey.",
	)
}

func stepsIfUnexpected(steps ...string) []string {
	paragraphs := []string{"If this was you, you don't need to do anything. If it wasn't:"}
	for i, step := range steps {
		paragraphs = append(paragraphs, fmt.Sprintf("%d. %s", i+1, step))
	}
	return paragraphs
}

func formatEmailTime(t time.Time) string {
	return t.UTC().Format(emailTimeFormat)
}

func encodeEmailCode(code valueobjects.RandomToken) string {
	return base64.RawURLEncoding.EncodeToString(code[:])
}
