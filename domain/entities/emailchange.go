package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type EmailChange struct {
	UserId     valueobjects.UserId
	HashedCode valueobjects.Sha256Hash
	NewEmail   string
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

func (c *EmailChange) IsExpired(now time.Time) bool {
	return c.ExpiresAt.Before(now)
}
