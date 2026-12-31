package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"
)

var (
	ErrPasskeyMalformedClientData        = errors.New("passkey: malformed client data")
	ErrPasskeyMalformedAuthenticatorData = errors.New("passkey: malformed authenticator data")
	ErrPasskeyCeremonyMismatch           = errors.New("passkey: ceremony mismatch")
	ErrPasskeyChallengeMismatch          = errors.New("passkey: challenge mismatch")
	ErrPasskeyOriginMismatch             = errors.New("passkey: origin mismatch")
	ErrPasskeyRpIdMismatch               = errors.New("passkey: RP ID mismatch")
	ErrPasskeyUserNotVerified            = errors.New("passkey: user not verified")
	ErrPasskeyNotFound                   = errors.New("passkey: credential not found")
	ErrPasskeyInvalidSignature           = errors.New("passkey: invalid signature")
	ErrPasskeyIdMismatch                 = errors.New("passkey: credential ID mismatch")
	ErrPasskeyUnsupportedMethod          = errors.New("passkey: unsupported method")
	ErrPasskeyMethodMismatch             = errors.New("passkey: method mismatch")
	ErrPasskeyRejected                   = errors.New("passkey: credential rejected")
	ErrPasskeyAlreadyExists              = errors.New("passkey: credential already exists")
)

const (
	rejectedForSignature         = "invalid_signature"
	rejectedForSignCount         = "sign_count_not_increased"
	rejectedForBackupEligibility = "backup_eligibility_changed"
)

type PasskeyAssertion struct {
	CredentialId      []byte
	ClientDataJson    []byte
	AuthenticatorData []byte
	Signature         []byte
	UserId            *valueobjects.UserId
}

type PasskeyRegistration struct {
	CredentialId      []byte
	ClientDataJson    []byte
	AuthenticatorData []byte
	PublicKey         []byte
	Method            *valueobjects.PasskeyMethod
}

type AcceptedPasskeys struct {
	UserId        valueobjects.UserId
	Email         string
	CredentialIds [][]byte
}

type PasskeyVerifier struct {
	rpIdHash valueobjects.Sha256Hash
	origin   string
}

func NewPasskeyVerifier(rpId string, origin string) *PasskeyVerifier {
	return &PasskeyVerifier{sha256.Sum256([]byte(rpId)), origin}
}

func (v *PasskeyVerifier) verifyAssertion(ctx context.Context, conn ports.DbConnection, assertion PasskeyAssertion, userId valueobjects.UserId, challenge valueobjects.Challenge, now time.Time) (*entities.Credential, error) {
	if err := v.verifyClientData(assertion.ClientDataJson, valueobjects.ClientDataTypeGet, challenge); err != nil {
		return nil, err
	}
	authData, err := v.verifyAuthenticatorData(assertion.AuthenticatorData)
	if err != nil {
		return nil, err
	}
	if assertion.UserId != nil && *assertion.UserId != userId {
		return nil, ErrPasskeyNotFound
	}
	credential, err := conn.Credential().Get(ctx, assertion.CredentialId)
	if err != nil {
		return nil, err
	}
	if credential == nil || credential.UserId != userId {
		return nil, ErrPasskeyNotFound
	}
	clientDataHash := sha256.Sum256(assertion.ClientDataJson)
	signedData := slices.Concat(assertion.AuthenticatorData, clientDataHash[:])
	if err := credential.Method.Verify(credential.PublicKey, signedData, assertion.Signature); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPasskeyInvalidSignature, err)
	}
	if err := credential.RecordAssertion(authData, now); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPasskeyRejected, err)
	}
	return credential, nil
}

// passkeyRejectionReason is empty unless err is a failed assertion of a passkey that exists.
func passkeyRejectionReason(err error) string {
	switch {
	case errors.Is(err, ErrPasskeyInvalidSignature):
		return rejectedForSignature
	case errors.Is(err, entities.ErrCredentialSignCountNotIncreased):
		return rejectedForSignCount
	case errors.Is(err, entities.ErrCredentialBackupEligibilityChanged):
		return rejectedForBackupEligibility
	default:
		return ""
	}
}

func (v *PasskeyVerifier) verifyRegistration(registration PasskeyRegistration, userId valueobjects.UserId, challenge valueobjects.Challenge, now time.Time) (*entities.Credential, error) {
	if err := v.verifyClientData(registration.ClientDataJson, valueobjects.ClientDataTypeCreate, challenge); err != nil {
		return nil, err
	}
	authData, err := v.verifyAuthenticatorData(registration.AuthenticatorData)
	if err != nil {
		return nil, err
	}
	if authData.CredentialId == nil || !bytes.Equal(authData.CredentialId, registration.CredentialId) {
		return nil, ErrPasskeyIdMismatch
	}
	if registration.Method == nil {
		return nil, ErrPasskeyUnsupportedMethod
	}
	if err := registration.Method.ValidatePublicKey(registration.PublicKey); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPasskeyMethodMismatch, err)
	}
	return entities.NewCredential(userId, authData, *registration.Method, registration.PublicKey, now), nil
}

func (v *PasskeyVerifier) verifyClientData(raw []byte, ceremony valueobjects.ClientDataType, challenge valueobjects.Challenge) error {
	clientData, err := valueobjects.ParseClientData(raw)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPasskeyMalformedClientData, err)
	}
	if clientData.Type != ceremony {
		return ErrPasskeyCeremonyMismatch
	}
	if !bytes.Equal(clientData.Challenge, challenge[:]) {
		return ErrPasskeyChallengeMismatch
	}
	if clientData.CrossOrigin || clientData.Origin != v.origin {
		return ErrPasskeyOriginMismatch
	}
	return nil
}

func (v *PasskeyVerifier) verifyAuthenticatorData(raw []byte) (valueobjects.AuthenticatorData, error) {
	authData, err := valueobjects.ParseAuthenticatorData(raw)
	if err != nil {
		return valueobjects.AuthenticatorData{}, fmt.Errorf("%w: %w", ErrPasskeyMalformedAuthenticatorData, err)
	}
	if authData.RpIdHash != v.rpIdHash {
		return valueobjects.AuthenticatorData{}, ErrPasskeyRpIdMismatch
	}
	if !authData.UserPresent || !authData.UserVerified {
		return valueobjects.AuthenticatorData{}, ErrPasskeyUserNotVerified
	}
	return authData, nil
}
