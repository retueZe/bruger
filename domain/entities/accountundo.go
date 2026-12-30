package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type AccountUndo struct {
	HashedCode valueobjects.Sha256Hash
	UserId     valueobjects.UserId
	Email      string
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

func (u *AccountUndo) IsExpired(now time.Time) bool {
	return u.ExpiresAt.Before(now)
}
