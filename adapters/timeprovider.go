package adapters

import (
	"bruger/ports"
	"time"
)

var _ ports.TimeProvider = (*SystemTimeProvider)(nil)

type SystemTimeProvider struct{}

func NewSystemTimeProvider() *SystemTimeProvider {
	return &SystemTimeProvider{}
}

func (p *SystemTimeProvider) Now() time.Time {
	return time.Now()
}
