package valueobjects

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"testing"
)

func newEcdsaKey(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newRsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, rsaMinKeyBits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func encodePublicKey(t *testing.T, key crypto.PublicKey) []byte {
	t.Helper()
	encoded, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestPasskeyMethodFromCoseAlgorithm(t *testing.T) {
	for algorithm, want := range map[int]PasskeyMethod{-7: PasskeyMethodEs256, -257: PasskeyMethodRs256} {
		got, ok := PasskeyMethodFromCoseAlgorithm(algorithm)
		if !ok || got != want || got.CoseAlgorithm() != algorithm {
			t.Errorf("%d: got %q, %v", algorithm, got, ok)
		}
	}
	for _, algorithm := range []int{0, -8, 7} {
		if got, ok := PasskeyMethodFromCoseAlgorithm(algorithm); ok {
			t.Errorf("%d: got %q", algorithm, got)
		}
	}
	if got := PasskeyMethod("other").CoseAlgorithm(); got != 0 {
		t.Errorf("unknown method: got %d", got)
	}
}

func TestPasskeyMethodVerify(t *testing.T) {
	message := []byte("message")
	digest := sha256.Sum256(message)
	tests := []struct {
		method PasskeyMethod
		key    crypto.Signer
		other  crypto.Signer
	}{
		{PasskeyMethodEs256, newEcdsaKey(t, elliptic.P256()), newEcdsaKey(t, elliptic.P256())},
		{PasskeyMethodRs256, newRsaKey(t), newRsaKey(t)},
	}
	for _, tt := range tests {
		t.Run(string(tt.method), func(t *testing.T) {
			publicKey := encodePublicKey(t, tt.key.Public())
			signature, err := tt.key.Sign(rand.Reader, digest[:], crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			if err := tt.method.Verify(publicKey, message, signature); err != nil {
				t.Errorf("valid signature: %v", err)
			}
			if err := tt.method.Verify(publicKey, []byte("other"), signature); err == nil {
				t.Error("accepted for another message")
			}
			if err := tt.method.Verify(encodePublicKey(t, tt.other.Public()), message, signature); err == nil {
				t.Error("accepted for another key")
			}
			if err := tt.method.Verify(publicKey, message, nil); err == nil {
				t.Error("accepted without a signature")
			}
			if err := tt.method.Verify([]byte("key"), message, signature); err == nil {
				t.Error("accepted for a malformed key")
			}
		})
	}
	if err := PasskeyMethod("other").Verify(encodePublicKey(t, tests[0].key.Public()), message, nil); err == nil {
		t.Error("accepted for an unknown method")
	}
}

func TestPasskeyMethodValidatePublicKey(t *testing.T) {
	p256 := encodePublicKey(t, newEcdsaKey(t, elliptic.P256()).Public())
	p384 := encodePublicKey(t, newEcdsaKey(t, elliptic.P384()).Public())
	rsaKey := func(bits uint) []byte {
		modulus := new(big.Int).SetBit(big.NewInt(1), int(bits)-1, 1)
		return encodePublicKey(t, &rsa.PublicKey{N: modulus, E: 65537})
	}
	tests := []struct {
		name   string
		method PasskeyMethod
		key    []byte
		want   bool
	}{
		{"ES256 with P-256", PasskeyMethodEs256, p256, true},
		{"ES256 with P-384", PasskeyMethodEs256, p384, false},
		{"ES256 with RSA", PasskeyMethodEs256, rsaKey(2048), false},
		{"ES256 with something else", PasskeyMethodEs256, []byte("key"), false},
		{"RS256 with the shortest key", PasskeyMethodRs256, rsaKey(2048), true},
		{"RS256 with the longest key", PasskeyMethodRs256, rsaKey(8192), true},
		{"RS256 with a short key", PasskeyMethodRs256, rsaKey(2047), false},
		{"RS256 with a long key", PasskeyMethodRs256, rsaKey(8193), false},
		{"RS256 with P-256", PasskeyMethodRs256, p256, false},
		{"RS256 with something else", PasskeyMethodRs256, []byte("key"), false},
		{"another method", "other", p256, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.method.ValidatePublicKey(tt.key); (err == nil) != tt.want {
				t.Errorf("got %v, want valid: %v", err, tt.want)
			}
		})
	}
}
