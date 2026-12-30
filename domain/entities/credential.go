package entities

import (
	"bruger/domain/valueobjects"
	"errors"
	"time"
)

var (
	ErrCredentialSignCountNotIncreased    = errors.New("credential sign count did not increase")
	ErrCredentialBackupEligibilityChanged = errors.New("credential backup eligibility changed")
)

type Credential struct {
	Id              []byte
	UserId          valueobjects.UserId
	Method          valueobjects.PasskeyMethod
	PublicKey       []byte
	Aaguid          valueobjects.Aaguid
	SignCount       uint32
	BackupEligible  bool
	BackedUp        bool
	CreatedAt       time.Time
	LastUsedAt      time.Time
	RestrictedUntil *time.Time
}

func NewCredential(userId valueobjects.UserId, authData valueobjects.AuthenticatorData, method valueobjects.PasskeyMethod, publicKey []byte, now time.Time) *Credential {
	return &Credential{
		Id:             authData.CredentialId,
		UserId:         userId,
		Method:         method,
		PublicKey:      publicKey,
		Aaguid:         authData.Aaguid,
		SignCount:      authData.SignCount,
		BackupEligible: authData.BackupEligible,
		BackedUp:       authData.BackedUp,
		CreatedAt:      now,
		LastUsedAt:     now,
	}
}

func (c *Credential) IsRestricted(now time.Time) bool {
	return c.RestrictedUntil != nil && now.Before(*c.RestrictedUntil)
}

func (c *Credential) RecordAssertion(authData valueobjects.AuthenticatorData, now time.Time) error {
	if authData.BackupEligible != c.BackupEligible {
		return ErrCredentialBackupEligibilityChanged
	}
	if (authData.SignCount != 0 || c.SignCount != 0) && authData.SignCount <= c.SignCount {
		return ErrCredentialSignCountNotIncreased
	}
	c.SignCount = authData.SignCount
	c.BackedUp = authData.BackedUp
	c.LastUsedAt = now
	return nil
}
