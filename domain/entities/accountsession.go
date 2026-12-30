package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type AccountSession struct {
	HashedId               valueobjects.Sha256Hash
	UserId                 valueobjects.UserId
	CredentialId           []byte
	AuthenticatorChallenge valueobjects.Challenge
	CreatedAt              time.Time
	ExpiresAt              time.Time
}

func (s *AccountSession) IsExpired(now time.Time) bool {
	return s.ExpiresAt.Before(now)
}
