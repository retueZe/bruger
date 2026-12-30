package entities

import (
	"bruger/domain/valueobjects"
	"crypto/sha256"
	"crypto/subtle"
	"time"
)

const (
	minCodeVerifierLength = 43
	maxCodeVerifierLength = 128
)

type AuthorizationCode struct {
	HashedValue   valueobjects.Sha256Hash
	UserId        valueobjects.UserId
	ClientId      valueobjects.ClientId
	CredentialId  []byte
	CodeChallenge valueobjects.Sha256Hash
	Nonce         string
	UserSessionId *valueobjects.UserSessionId
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

func (c *AuthorizationCode) IsExpired(now time.Time) bool {
	return c.ExpiresAt.Before(now)
}

func (c *AuthorizationCode) IsRedeemed() bool {
	return c.UserSessionId != nil
}

func (c *AuthorizationCode) MatchesCodeVerifier(verifier string) bool {
	if !isCodeVerifier(verifier) {
		return false
	}
	hashed := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare(hashed[:], c.CodeChallenge[:]) == 1
}

func isCodeVerifier(s string) bool {
	if len(s) < minCodeVerifierLength || len(s) > maxCodeVerifierLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-', c == '.', c == '_', c == '~':
		default:
			return false
		}
	}
	return true
}
