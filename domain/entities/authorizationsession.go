package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type AuthorizationSession struct {
	HashedId                        valueobjects.Sha256Hash
	ClientId                        valueobjects.ClientId
	State                           string
	Nonce                           string
	CodeChallenge                   valueobjects.Sha256Hash
	Email                           *string
	UserId                          *valueobjects.UserId
	HashedEmailCode                 *valueobjects.Sha256Hash
	EmailCodeActivationAttemptCount uint32
	AuthenticatorChallenge          valueobjects.Challenge
	CreatedAt                       time.Time
	ExpiresAt                       time.Time
}

func (s *AuthorizationSession) IsExpired(now time.Time) bool {
	return s.ExpiresAt.Before(now)
}
func (s *AuthorizationSession) IsEmailVerified() bool {
	return s.UserId != nil && s.Email != nil
}
func (s *AuthorizationSession) CanChangeEmail() bool {
	return !s.IsEmailVerified()
}
func (s *AuthorizationSession) HasEmailCode() bool {
	return s.HashedEmailCode != nil
}
func (s *AuthorizationSession) EmailCodeAttemptsExhausted(maxCount uint32) bool {
	return s.EmailCodeActivationAttemptCount >= maxCount
}
