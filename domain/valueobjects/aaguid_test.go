package valueobjects

import "testing"

func TestAaguidProviderName(t *testing.T) {
	onePassword := Aaguid{0xba, 0xda, 0x55, 0x66, 0xa7, 0xaa, 0x40, 0x1f, 0xbd, 0x96, 0x45, 0x61, 0x9a, 0x55, 0x12, 0x0d}
	if got := onePassword.ProviderName(); got != "1Password" {
		t.Errorf("got %q", got)
	}
	if got := (Aaguid{}).ProviderName(); got != "Passkey" {
		t.Errorf("unknown provider: got %q", got)
	}
}
