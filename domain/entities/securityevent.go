package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type SecurityEvent struct {
	Id           valueobjects.RandomId
	UserId       valueobjects.UserId
	Type         valueobjects.SecurityEventType
	ClientId     *valueobjects.ClientId
	CredentialId []byte
	Ip           string
	UserAgent    string
	Reason       string
	CreatedAt    time.Time
}
