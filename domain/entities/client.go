package entities

import (
	"bruger/domain/valueobjects"
	"crypto/sha256"
	"crypto/subtle"
	"time"
)

type Client struct {
	Id            valueobjects.ClientId
	Name          string
	Audience      []string
	HashedSecrets []valueobjects.Sha256Hash
	RedirectUri   string
	CreatedAt     time.Time
}

func (c *Client) HasSecret(secret string) bool {
	hashed := sha256.Sum256([]byte(secret))
	match := 0
	for _, candidate := range c.HashedSecrets {
		match |= subtle.ConstantTimeCompare(candidate[:], hashed[:])
	}
	return match == 1
}
