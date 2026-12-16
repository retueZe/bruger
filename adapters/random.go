package adapters

import (
	"bruger/domain/valueobjects"
	"bruger/ports"
	"crypto/rand"
)

var _ ports.Random = (*CryptoRandom)(nil)

type CryptoRandom struct{}

func NewCryptoRandom() *CryptoRandom {
	return &CryptoRandom{}
}

func (r *CryptoRandom) GenerateId() valueobjects.RandomId {
	var id valueobjects.RandomId
	rand.Read(id[:])
	return id
}

func (r *CryptoRandom) GenerateChallenge() valueobjects.Challenge {
	var challenge valueobjects.Challenge
	rand.Read(challenge[:])
	return challenge
}

func (r *CryptoRandom) GenerateToken() valueobjects.RandomToken {
	var token valueobjects.RandomToken
	rand.Read(token[:])
	return token
}
