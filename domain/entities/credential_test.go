package entities

import (
	"bruger/domain/valueobjects"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestNewCredential(t *testing.T) {
	authData := valueobjects.AuthenticatorData{
		CredentialId:   []byte{1},
		Aaguid:         valueobjects.Aaguid{2},
		SignCount:      3,
		BackupEligible: true,
		BackedUp:       true,
	}
	got := NewCredential(valueobjects.UserId{4}, authData, valueobjects.PasskeyMethodEs256, []byte{5}, testNow)
	want := &Credential{
		Id:             []byte{1},
		UserId:         valueobjects.UserId{4},
		Method:         valueobjects.PasskeyMethodEs256,
		PublicKey:      []byte{5},
		Aaguid:         valueobjects.Aaguid{2},
		SignCount:      3,
		BackupEligible: true,
		BackedUp:       true,
		CreatedAt:      testNow,
		LastUsedAt:     testNow,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestCredentialIsRestricted(t *testing.T) {
	if (&Credential{}).IsRestricted(testNow) {
		t.Error("restricted without an end")
	}
	credential := Credential{RestrictedUntil: &testNow}
	if !credential.IsRestricted(testNow.Add(-time.Nanosecond)) {
		t.Error("not restricted before the end")
	}
	if credential.IsRestricted(testNow) {
		t.Error("restricted at the end")
	}
}

func TestCredentialRecordAssertion(t *testing.T) {
	tests := []struct {
		name     string
		previous uint32
		next     uint32
		want     error
	}{
		{"no counter", 0, 0, nil},
		{"first use of the counter", 0, 1, nil},
		{"higher", 5, 9, nil},
		{"the same", 5, 5, ErrCredentialSignCountNotIncreased},
		{"lower", 5, 4, ErrCredentialSignCountNotIncreased},
		{"counter disappeared", 5, 0, ErrCredentialSignCountNotIncreased},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			credential := Credential{SignCount: tt.previous, BackupEligible: true}
			err := credential.RecordAssertion(valueobjects.AuthenticatorData{SignCount: tt.next, BackupEligible: true, BackedUp: true}, testNow)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			want := Credential{SignCount: tt.next, BackupEligible: true, BackedUp: true, LastUsedAt: testNow}
			if tt.want != nil {
				want = Credential{SignCount: tt.previous, BackupEligible: true}
			}
			if !reflect.DeepEqual(credential, want) {
				t.Errorf("got %+v, want %+v", credential, want)
			}
		})
	}
}

func TestCredentialBackupEligibilityNeverChanges(t *testing.T) {
	for _, isEligible := range []bool{false, true} {
		credential := Credential{BackupEligible: isEligible}
		err := credential.RecordAssertion(valueobjects.AuthenticatorData{BackupEligible: !isEligible}, testNow)
		if !errors.Is(err, ErrCredentialBackupEligibilityChanged) {
			t.Errorf("eligible before: %v: got %v", isEligible, err)
		}
	}
}
