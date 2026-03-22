package mailcheck

import (
	"testing"
)

func TestValidator(t *testing.T) {
	v := New(Config{
		PopularDomains: []string{"gmail.com", "yahoo.com"},
		BlockedTLDs:    []string{"xyz", "top"},
	})

	tests := []struct {
		email    string
		expected bool
	}{
		{"test@gmail.com", true},
		{"user@yahoo.com", true},
		{"spam@malware.xyz", false},
		{"junk@trash.top", false},
		{"invalid-email", false},
		{"random@verylongdomainnameovertwentyfivechars.com", false},
		{"consonant@bbbb.com", false},
	}

	for _, tt := range tests {
		if got := v.Validate(tt.email); got != tt.expected {
			t.Errorf("Validate(%q) = %v; want %v", tt.email, got, tt.expected)
		}
	}
}

func TestSuspiciousDomain(t *testing.T) {
	tests := []struct {
		domain   string
		expected bool
	}{
		{"example.com", false},
		{"verylongdomainnameovertwentyfivechars.com", true},
		{"bbbb.com", true},
		{"domain-with-too-many-hyphens-.com", true},
		{"domain1234.com", true},
	}

	for _, tt := range tests {
		if got := SuspiciousDomain(tt.domain); got != tt.expected {
			t.Errorf("SuspiciousDomain(%q) = %v; want %v", tt.domain, got, tt.expected)
		}
	}
}
