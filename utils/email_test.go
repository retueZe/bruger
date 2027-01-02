package utils

import (
	"strings"
	"testing"
)

func TestIsEmailValid(t *testing.T) {
	longestLocalPart := strings.Repeat("a", MaxEmailLocalPartLength)
	longestDomain := strings.Repeat("d", MaxEmailLength-MaxEmailLocalPartLength-len("@.test")) + ".test"
	tests := []struct {
		name  string
		email string
		want  bool
	}{
		{"simple", "ann@example.com", true},
		{"one letter", "a@example.com", true},
		{"plus", "ann+bruger@example.com", true},
		{"international", "ann@bücher.example", true},
		{"longest", longestLocalPart + "@" + longestDomain, true},
		{"local part too long", longestLocalPart + "a@example.com", false},
		{"too long", longestLocalPart + "@d" + longestDomain, false},
		{"empty", "", false},
		{"no at sign", "example.com", false},
		{"no local part", "@example.com", false},
		{"no domain", "ann@", false},
		{"with a name", "Ann <ann@example.com>", false},
		{"in brackets", "<ann@example.com>", false},
		{"surrounding space", " ann@example.com", false},
		{"two addresses", "ann@example.com, bob@example.com", false},
		{"line break", "ann@example.com\r\nBcc: bob@example.com", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsEmailValid(tt.email); got != tt.want {
				t.Errorf("IsEmailValid(%q) = %v, want %v", tt.email, got, tt.want)
			}
		})
	}
}

func TestNormalizeEmail(t *testing.T) {
	tests := []struct {
		name  string
		email string
		want  string
	}{
		{"case and spaces", " Ann@Example.COM ", "ann@example.com"},
		{"international domain", "ann@Bücher.example", "ann@xn--bcher-kva.example"},
		{"keeps what follows a plus", "ann+tag@example.com", "ann+tag@example.com"},
		{"keeps an invalid domain", "ann@exa mple.com", "ann@exa mple.com"},
		{"no at sign", "Ann", "ann"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizeEmail(tt.email); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCanonicalEmail(t *testing.T) {
	tests := []struct {
		name  string
		email string
		want  string
	}{
		{"case", "Ann@Example.COM", "ann@example.com"},
		{"drops what follows a plus", "ann+tag+more@example.com", "ann@example.com"},
		{"keeps a leading plus", "+ann@example.com", "+ann@example.com"},
		{"keeps dots", "a.n.n@example.com", "a.n.n@example.com"},
		{"drops dots for Gmail", "a.n.n+tag@gmail.com", "ann@gmail.com"},
		{"old name of Gmail", "a.nn@googlemail.com", "ann@gmail.com"},
		{"splits at the last at sign", `"a@b"@example.com`, `"a@b"@example.com`},
		{"no at sign", "Ann", "ann"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CanonicalEmail(tt.email); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
