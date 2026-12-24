package utils

import (
	"net/mail"
	"strings"

	"golang.org/x/net/idna"
)

const (
	MaxEmailLength          = 254
	MaxEmailLocalPartLength = 64
)

func IsEmailValid(email string) bool {
	if len(email) > MaxEmailLength {
		return false
	}
	at := strings.LastIndexByte(email, '@')
	if at < 1 || at > MaxEmailLocalPartLength {
		return false
	}
	address, err := mail.ParseAddress(email)
	return err == nil && address.Name == "" && address.Address == email
}

// NormalizeEmail decides which addresses are the same account. MACs of its
// results are stored, so changing the rules makes existing users unfindable.
func NormalizeEmail(email string) string {
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return email
	}
	domain, err := idna.Lookup.ToASCII(email[at+1:])
	if err != nil {
		return email
	}
	return email[:at+1] + domain
}

// CanonicalEmail merges aliases of the same mailbox. It is for rate limiting
// only, where merging too much is harmless.
func CanonicalEmail(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return strings.ToLower(email)
	}
	local, domain := strings.ToLower(email[:at]), strings.ToLower(email[at+1:])
	if plus := strings.IndexByte(local, '+'); plus > 0 {
		local = local[:plus]
	}
	if domain == "googlemail.com" {
		domain = "gmail.com"
	}
	if domain == "gmail.com" {
		local = strings.ReplaceAll(local, ".", "")
	}
	return local + "@" + domain
}
