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
