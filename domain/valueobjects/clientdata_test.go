package valueobjects

import (
	"reflect"
	"testing"
)

func TestParseClientData(t *testing.T) {
	got, err := ParseClientData([]byte(`{"type":"webauthn.get","challenge":"AQL_","origin":"https://bruger.test","crossOrigin":true,"other":1}`))
	if err != nil {
		t.Fatal(err)
	}
	want := ClientData{Type: ClientDataTypeGet, Challenge: []byte{1, 2, 255}, Origin: "https://bruger.test", CrossOrigin: true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	malformed := map[string]string{
		"empty":                    ``,
		"not JSON":                 `webauthn.get`,
		"wrong type":               `{"type":1}`,
		"challenge in base64":      `{"challenge":"AQL/"}`,
		"challenge with padding":   `{"challenge":"AQ=="}`,
		"challenge with more bits": `{"challenge":"AR"}`,
	}
	for name, raw := range malformed {
		t.Run(name, func(t *testing.T) {
			if got, err := ParseClientData([]byte(raw)); err == nil {
				t.Errorf("got %+v, want an error", got)
			}
		})
	}
}
