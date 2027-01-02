package entities

import (
	"bruger/domain/valueobjects"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestAuthorizationCodeMatchesCodeVerifier(t *testing.T) {
	// the example from RFC 7636, appendix B
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge, err := base64.RawURLEncoding.DecodeString("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
	if err != nil {
		t.Fatal(err)
	}
	code := AuthorizationCode{CodeChallenge: valueobjects.Sha256Hash(challenge)}
	if !code.MatchesCodeVerifier(verifier) {
		t.Error("the right verifier doesn't match")
	}
	if code.MatchesCodeVerifier("x" + verifier[1:]) {
		t.Error("another verifier matches")
	}
}

func TestAuthorizationCodeVerifierSyntax(t *testing.T) {
	tests := []struct {
		name     string
		verifier string
		want     bool
	}{
		{"shortest", strings.Repeat("a", 43), true},
		{"longest", strings.Repeat("a", 128), true},
		{"all characters", "ABCXYZabcxyz0189-._~" + strings.Repeat("a", 23), true},
		{"empty", "", false},
		{"too short", strings.Repeat("a", 42), false},
		{"too long", strings.Repeat("a", 129), false},
		{"another character", strings.Repeat("a", 42) + "+", false},
		{"not ASCII", strings.Repeat("a", 42) + "é", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code := AuthorizationCode{CodeChallenge: sha256.Sum256([]byte(tt.verifier))}
			if got := code.MatchesCodeVerifier(tt.verifier); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAuthorizationCodeIsRedeemed(t *testing.T) {
	if (&AuthorizationCode{}).IsRedeemed() {
		t.Error("a new code is redeemed")
	}
	if !(&AuthorizationCode{UserSessionId: &valueobjects.UserSessionId{}}).IsRedeemed() {
		t.Error("a code with a session isn't redeemed")
	}
}
