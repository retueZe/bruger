package entities

import (
	"bruger/domain/valueobjects"
	"time"
)

type EmailVerificationWindow struct {
	HashedRecipient valueobjects.Sha256Hash
	Length          time.Duration
	Start           time.Time
	SendCount       uint32
	CreatedAt       time.Time
	ExpiresAt       time.Time
}

func NewEmailVerificationWindow(hashedRecipient valueobjects.Sha256Hash, length time.Duration, now time.Time) *EmailVerificationWindow {
	start := now.Truncate(length)
	return &EmailVerificationWindow{
		HashedRecipient: hashedRecipient,
		Length:          length,
		Start:           start,
		SendCount:       1,
		CreatedAt:       now,
		ExpiresAt:       start.Add(length),
	}
}

func (w *EmailVerificationWindow) IsExhausted(maxCount uint32) bool {
	return w.SendCount >= maxCount
}
