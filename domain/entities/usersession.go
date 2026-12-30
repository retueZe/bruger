package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type UserSession struct {
	Id                 valueobjects.UserSessionId
	UserId             valueobjects.UserId
	ClientId           valueobjects.ClientId
	CredentialId       []byte
	HashedRefreshToken valueobjects.Sha256Hash
	AuthenticatedAt    time.Time
	CreatedAt          time.Time
	ExpiresAt          time.Time
}

func (s *UserSession) IsExpired(now time.Time) bool {
	return s.ExpiresAt.Before(now)
}

func (s *UserSession) NextExpiresAt(now time.Time, idleTtl, maxLifetime time.Duration) time.Time {
	idle := now.Add(idleTtl)
	absolute := s.CreatedAt.Add(maxLifetime)
	if idle.Before(absolute) {
		return idle
	}
	return absolute
}
