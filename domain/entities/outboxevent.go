package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type OutboxEvent struct {
	Id           valueobjects.RandomId
	Data         OutboxEventData
	IsDead       bool
	AttemptCount uint8
	FiresAt      time.Time
	CreatedAt    time.Time
}

type OutboxEventData any
