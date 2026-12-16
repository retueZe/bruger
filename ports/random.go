package ports

import "bruger/domain/valueobjects"

type Random interface {
	GenerateId() valueobjects.RandomId
	GenerateChallenge() valueobjects.Challenge
	GenerateToken() valueobjects.RandomToken
}
