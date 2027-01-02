package entities

import (
	"bruger/domain/valueobjects"
	"reflect"
	"testing"
	"time"
)

func TestNewEmailVerificationWindow(t *testing.T) {
	got := NewEmailVerificationWindow(valueobjects.Sha256Hash{1}, time.Hour, testNow)
	want := &EmailVerificationWindow{
		HashedRecipient: valueobjects.Sha256Hash{1},
		Length:          time.Hour,
		Start:           time.Date(2027, 1, 2, 15, 0, 0, 0, time.UTC),
		SendCount:       1,
		CreatedAt:       testNow,
		ExpiresAt:       time.Date(2027, 1, 2, 16, 0, 0, 0, time.UTC),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestEmailVerificationWindowIsExhausted(t *testing.T) {
	if (&EmailVerificationWindow{SendCount: 2}).IsExhausted(3) {
		t.Error("exhausted after 2 of 3 emails")
	}
	if !(&EmailVerificationWindow{SendCount: 3}).IsExhausted(3) {
		t.Error("not exhausted after 3 of 3 emails")
	}
}
