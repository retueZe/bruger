package valueobjects

import (
	"bytes"
	"reflect"
	"slices"
	"testing"
)

func TestParseAuthenticatorData(t *testing.T) {
	rpIdHash, aaguid, id := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 16), []byte{3, 4, 5}
	header := func(flags byte) []byte {
		return slices.Concat(rpIdHash, []byte{flags, 0, 0, 1, 2})
	}
	attested := func(idSize int, rest ...byte) []byte {
		return slices.Concat(header(0x45), aaguid, []byte{byte(idSize >> 8), byte(idSize)}, rest)
	}
	longId := make([]byte, 1024)

	valid := []struct {
		name string
		raw  []byte
		want AuthenticatorData
	}{
		{"no flags", header(0), AuthenticatorData{}},
		{"user present and verified", header(0x05), AuthenticatorData{UserPresent: true, UserVerified: true}},
		{"backup eligible", header(0x08), AuthenticatorData{BackupEligible: true}},
		{"backed up", header(0x18), AuthenticatorData{BackupEligible: true, BackedUp: true}},
		{"extensions", append(header(0x80), 0xa0), AuthenticatorData{}},
		{
			"new passkey", attested(3, 3, 4, 5, 0xa5),
			AuthenticatorData{UserPresent: true, UserVerified: true, Aaguid: Aaguid(aaguid), CredentialId: id},
		},
		{
			"longest ID", attested(1023, longId...),
			AuthenticatorData{UserPresent: true, UserVerified: true, Aaguid: Aaguid(aaguid), CredentialId: longId[:1023]},
		},
	}
	for _, tt := range valid {
		t.Run(tt.name, func(t *testing.T) {
			tt.want.RpIdHash, tt.want.SignCount = Sha256Hash(rpIdHash), 0x0102
			got, err := ParseAuthenticatorData(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}

	malformed := map[string][]byte{
		"empty":                          nil,
		"header too short":               header(0)[:36],
		"backed up but not eligible":     header(0x10),
		"more than the flags announce":   append(header(0x05), 0),
		"announced extensions missing":   header(0x80),
		"announced passkey missing":      header(0x45),
		"no size of the ID":              slices.Concat(header(0x45), aaguid, []byte{0}),
		"empty ID":                       attested(0, 0xa5),
		"ID too long":                    attested(1024, append(longId, 0xa5)...),
		"ID shorter than its size":       attested(4, 3, 4, 5),
		"no public key following the ID": attested(3, 3, 4, 5),
	}
	for name, raw := range malformed {
		t.Run(name, func(t *testing.T) {
			if got, err := ParseAuthenticatorData(raw); err == nil {
				t.Errorf("got %+v, want an error", got)
			}
		})
	}
}

func TestParsedCredentialIdIsACopy(t *testing.T) {
	raw := slices.Concat(make([]byte, 32), []byte{0x40, 0, 0, 0, 0}, make([]byte, 16), []byte{0, 1, 7, 0xa5})
	data, err := ParseAuthenticatorData(raw)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	if !bytes.Equal(data.CredentialId, []byte{7}) {
		t.Errorf("got %v", data.CredentialId)
	}
}
