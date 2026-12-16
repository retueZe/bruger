package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type User struct {
	Id        valueobjects.UserId
	Email     string
	CreatedAt time.Time
}
