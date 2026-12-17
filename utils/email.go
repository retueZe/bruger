package utils

import (
	"net/mail"
	"strings"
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
