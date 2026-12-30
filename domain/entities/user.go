package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type User struct {
	Id        valueobjects.UserId
	Email     string
	CreatedAt time.Time
	UndoneAt  *time.Time
}

func (u *User) IsUndoneSince(t time.Time) bool {
	return u.UndoneAt != nil && !u.UndoneAt.Before(t)
}
