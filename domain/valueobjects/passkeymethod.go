package valueobjects

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
)

type PasskeyMethod string

const (
	PasskeyMethodEs256 PasskeyMethod = "ES256"
	PasskeyMethodRs256 PasskeyMethod = "RS256"
)

const (
	coseAlgorithmEs256 = -7
	coseAlgorithmRs256 = -257
	rsaMinKeyBits      = 2048
	rsaMaxKeyBits      = 8192
)

var errInvalidSignature = errors.New("invalid signature")

func PasskeyMethods() []PasskeyMethod {
	return []PasskeyMethod{PasskeyMethodEs256, PasskeyMethodRs256}
}

func PasskeyMethodFromCoseAlgorithm(algorithm int) (PasskeyMethod, bool) {
	for _, m := range PasskeyMethods() {
		if m.CoseAlgorithm() == algorithm {
			return m, true
		}
	}
	return "", false
}

func (m PasskeyMethod) CoseAlgorithm() int {
	switch m {
	case PasskeyMethodEs256:
		return coseAlgorithmEs256
	case PasskeyMethodRs256:
		return coseAlgorithmRs256
	default:
		return 0
	}
}

func (m PasskeyMethod) ValidatePublicKey(publicKey []byte) error {
	switch m {
	case PasskeyMethodEs256:
		_, err := parseEs256PublicKey(publicKey)
		return err
	case PasskeyMethodRs256:
		_, err := parseRs256PublicKey(publicKey)
		return err
	default:
		return fmt.Errorf("unsupported passkey method %q", m)
	}
}

func (m PasskeyMethod) Verify(publicKey, message, signature []byte) error {
	digest := sha256.Sum256(message)
	switch m {
	case PasskeyMethodEs256:
		key, err := parseEs256PublicKey(publicKey)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(key, digest[:], signature) {
			return errInvalidSignature
		}
		return nil
	case PasskeyMethodRs256:
		key, err := parseRs256PublicKey(publicKey)
		if err != nil {
			return err
		}
		if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
			return errInvalidSignature
		}
		return nil
	default:
		return fmt.Errorf("unsupported passkey method %q", m)
	}
}

func parseEs256PublicKey(publicKey []byte) (*ecdsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	ecdsaKey, ok := key.(*ecdsa.PublicKey)
	if !ok || ecdsaKey.Curve != elliptic.P256() {
		return nil, errors.New("public key is not an ECDSA P-256 key")
	}
	return ecdsaKey, nil
}

func parseRs256PublicKey(publicKey []byte) (*rsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not an RSA key")
	}
	if bits := rsaKey.N.BitLen(); bits < rsaMinKeyBits || bits > rsaMaxKeyBits {
		return nil, fmt.Errorf("RSA key size %d is outside %d-%d bits", bits, rsaMinKeyBits, rsaMaxKeyBits)
	}
	return rsaKey, nil
}
