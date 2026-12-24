package valueobjects

import (
	"encoding/binary"
	"errors"
	"slices"
)

const (
	authenticatorDataHeaderSize         = 32 + 1 + 4
	authenticatorDataAaguidSize         = len(Aaguid{})
	authenticatorDataMaxCredentialId    = 1023
	authenticatorDataFlagUserPresent    = 1 << 0
	authenticatorDataFlagUserVerified   = 1 << 2
	authenticatorDataFlagBackupEligible = 1 << 3
	authenticatorDataFlagBackedUp       = 1 << 4
	authenticatorDataFlagAttested       = 1 << 6
	authenticatorDataFlagExtensions     = 1 << 7
)

var errMalformedAuthenticatorData = errors.New("malformed authenticator data")

type AuthenticatorData struct {
	RpIdHash       Sha256Hash
	UserPresent    bool
	UserVerified   bool
	BackupEligible bool
	BackedUp       bool
	SignCount      uint32
	Aaguid         Aaguid
	CredentialId   []byte
}

func ParseAuthenticatorData(raw []byte) (AuthenticatorData, error) {
	if len(raw) < authenticatorDataHeaderSize {
		return AuthenticatorData{}, errMalformedAuthenticatorData
	}
	flags := raw[32]
	data := AuthenticatorData{
		UserPresent:    flags&authenticatorDataFlagUserPresent != 0,
		UserVerified:   flags&authenticatorDataFlagUserVerified != 0,
		BackupEligible: flags&authenticatorDataFlagBackupEligible != 0,
		BackedUp:       flags&authenticatorDataFlagBackedUp != 0,
		SignCount:      binary.BigEndian.Uint32(raw[33:authenticatorDataHeaderSize]),
	}
	if data.BackedUp && !data.BackupEligible {
		return AuthenticatorData{}, errMalformedAuthenticatorData
	}
	copy(data.RpIdHash[:], raw[:32])
	rest := raw[authenticatorDataHeaderSize:]

	switch {
	case flags&authenticatorDataFlagAttested != 0:
		if len(rest) < authenticatorDataAaguidSize+2 {
			return AuthenticatorData{}, errMalformedAuthenticatorData
		}
		copy(data.Aaguid[:], rest)
		n := int(binary.BigEndian.Uint16(rest[authenticatorDataAaguidSize:]))
		rest = rest[authenticatorDataAaguidSize+2:]
		if n == 0 || n > authenticatorDataMaxCredentialId || len(rest) <= n {
			return AuthenticatorData{}, errMalformedAuthenticatorData
		}
		data.CredentialId = slices.Clone(rest[:n])
	case flags&authenticatorDataFlagExtensions != 0:
		if len(rest) == 0 {
			return AuthenticatorData{}, errMalformedAuthenticatorData
		}
	default:
		if len(rest) != 0 {
			return AuthenticatorData{}, errMalformedAuthenticatorData
		}
	}
	return data, nil
}
