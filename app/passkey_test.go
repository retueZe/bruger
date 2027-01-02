package app

import (
	"bruger/domain/entities"
	"bruger/domain/valueobjects"
	"bruger/ports"
	"testing"
	"time"
)

func TestVerifyAssertion(t *testing.T) {
	challenge := valueobjects.Challenge{1, 2, 3}
	tests := []struct {
		name       string
		prepare    func(e *testEnv, p *testPasskey)
		alter      func(e *testEnv, p *testPasskey, a *PasskeyAssertion)
		want       error
		wantReason string
	}{
		{name: "valid"},
		{name: "no user ID", alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) { a.UserId = nil }},
		{
			name:  "malformed client data",
			alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) { a.ClientDataJson = []byte("{") },
			want:  ErrPasskeyMalformedClientData,
		},
		{
			name: "created instead of used",
			alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) {
				a.ClientDataJson = p.register(challenge).ClientDataJson
			},
			want: ErrPasskeyCeremonyMismatch,
		},
		{
			name: "another challenge",
			alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) {
				*a = p.assert(valueobjects.Challenge{1, 2, 4})
			},
			want: ErrPasskeyChallengeMismatch,
		},
		{
			name:    "another origin",
			prepare: func(e *testEnv, p *testPasskey) { p.origin = "https://evil.test" },
			want:    ErrPasskeyOriginMismatch,
		},
		{
			name:    "embedded in another origin",
			prepare: func(e *testEnv, p *testPasskey) { p.crossOrigin = true },
			want:    ErrPasskeyOriginMismatch,
		},
		{
			name:  "malformed authenticator data",
			alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) { a.AuthenticatorData = a.AuthenticatorData[1:] },
			want:  ErrPasskeyMalformedAuthenticatorData,
		},
		{
			name:    "another RP ID",
			prepare: func(e *testEnv, p *testPasskey) { p.rpId = "evil.test" },
			want:    ErrPasskeyRpIdMismatch,
		},
		{
			name:    "user not verified",
			prepare: func(e *testEnv, p *testPasskey) { p.flags = flagUserPresent },
			want:    ErrPasskeyUserNotVerified,
		},
		{
			name:    "user not present",
			prepare: func(e *testEnv, p *testPasskey) { p.flags = flagUserVerified },
			want:    ErrPasskeyUserNotVerified,
		},
		{
			name: "another user ID",
			alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) {
				a.UserId = &valueobjects.UserId{9}
			},
			want: ErrPasskeyNotFound,
		},
		{
			name:    "deleted passkey",
			prepare: func(e *testEnv, p *testPasskey) { delete(e.db.credentials, string(p.id)) },
			want:    ErrPasskeyNotFound,
		},
		{
			name: "someone else's passkey",
			alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) {
				*a = e.addPasskey(e.addUser("eve@bruger.test")).assert(challenge)
				a.UserId = &p.userId
			},
			want: ErrPasskeyNotFound,
		},
		{
			name: "signed with another key",
			alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) {
				a.Signature = e.newPasskey(p.userId).assert(challenge).Signature
			},
			want:       ErrPasskeyInvalidSignature,
			wantReason: "invalid_signature",
		},
		{
			name: "changed after signing",
			alter: func(e *testEnv, p *testPasskey, a *PasskeyAssertion) {
				p.signCount++
				a.AuthenticatorData = p.authenticatorData(p.flags)
			},
			want:       ErrPasskeyInvalidSignature,
			wantReason: "invalid_signature",
		},
		{
			name: "copied passkey",
			prepare: func(e *testEnv, p *testPasskey) {
				p.signCount = 4
				e.updateCredential(p.id, func(c *entities.Credential) { c.SignCount = 4 })
			},
			want:       ErrPasskeyRejected,
			wantReason: "sign_count_not_increased",
		},
		{
			name:       "changed backup eligibility",
			prepare:    func(e *testEnv, p *testPasskey) { p.flags |= flagBackupEligible },
			want:       ErrPasskeyRejected,
			wantReason: "backup_eligibility_changed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			user := e.addUser("ann@bruger.test")
			passkey := e.addPasskey(user)
			if tt.prepare != nil {
				tt.prepare(e, passkey)
			}
			assertion := passkey.assert(challenge)
			if tt.alter != nil {
				tt.alter(e, passkey, &assertion)
			}
			now := testNow.Add(time.Hour)
			var credential *entities.Credential
			err := e.db.Connect(t.Context(), func(conn ports.DbConnection) (err error) {
				credential, err = e.verifier.verifyAssertion(t.Context(), conn, assertion, user.Id, challenge, now)
				return err
			})
			checkError(t, err, tt.want)
			checkEqual(t, "reason", passkeyRejectionReason(err), tt.wantReason)
			if tt.want != nil {
				if credential != nil {
					t.Errorf("got a passkey despite the error: %+v", credential)
				}
				return
			}
			want := e.db.credentials[string(passkey.id)]
			want.LastUsedAt = now
			checkEqual(t, "passkey", credential, &want)
		})
	}
}

func TestVerifyRegistration(t *testing.T) {
	challenge := valueobjects.Challenge{1, 2, 3}
	tests := []struct {
		name    string
		prepare func(p *testPasskey)
		alter   func(p *testPasskey, r *PasskeyRegistration)
		want    error
	}{
		{name: "valid"},
		{
			name:  "malformed client data",
			alter: func(p *testPasskey, r *PasskeyRegistration) { r.ClientDataJson = nil },
			want:  ErrPasskeyMalformedClientData,
		},
		{
			name:  "used instead of created",
			alter: func(p *testPasskey, r *PasskeyRegistration) { r.ClientDataJson = p.assert(challenge).ClientDataJson },
			want:  ErrPasskeyCeremonyMismatch,
		},
		{
			name:  "malformed authenticator data",
			alter: func(p *testPasskey, r *PasskeyRegistration) { r.AuthenticatorData = nil },
			want:  ErrPasskeyMalformedAuthenticatorData,
		},
		{
			name:    "user not verified",
			prepare: func(p *testPasskey) { p.flags = flagUserPresent },
			want:    ErrPasskeyUserNotVerified,
		},
		{
			name:  "no passkey in the authenticator data",
			alter: func(p *testPasskey, r *PasskeyRegistration) { r.AuthenticatorData = p.authenticatorData(p.flags) },
			want:  ErrPasskeyIdMismatch,
		},
		{
			name:  "another ID",
			alter: func(p *testPasskey, r *PasskeyRegistration) { r.CredentialId = []byte{1} },
			want:  ErrPasskeyIdMismatch,
		},
		{
			name:  "unsupported method",
			alter: func(p *testPasskey, r *PasskeyRegistration) { r.Method = nil },
			want:  ErrPasskeyUnsupportedMethod,
		},
		{
			name: "key of another method",
			alter: func(p *testPasskey, r *PasskeyRegistration) {
				method := valueobjects.PasskeyMethodRs256
				r.Method = &method
			},
			want: ErrPasskeyMethodMismatch,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			passkey := e.newPasskey(valueobjects.UserId{1})
			if tt.prepare != nil {
				tt.prepare(passkey)
			}
			registration := passkey.register(challenge)
			if tt.alter != nil {
				tt.alter(passkey, &registration)
			}
			credential, err := e.verifier.verifyRegistration(registration, passkey.userId, challenge, testNow)
			checkError(t, err, tt.want)
			if tt.want != nil {
				return
			}
			checkEqual(t, "passkey", credential, &entities.Credential{
				Id:         passkey.id,
				UserId:     passkey.userId,
				Method:     valueobjects.PasskeyMethodEs256,
				PublicKey:  passkey.publicKey(),
				CreatedAt:  testNow,
				LastUsedAt: testNow,
			})
		})
	}
}
