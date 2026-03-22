package mailcheck

import (
	"strings"
)

// isConsonant returns true if the byte is a consonant (for basic Latin alphabet).
func isConsonant(c byte) bool {
	switch c {
	case 'a', 'e', 'i', 'o', 'u', '.', '-':
		return false
	}
	return c >= 'a' && c <= 'z'
}

// SuspiciousDomain performs heuristic analysis on a domain name to detect
// patterns commonly associated with spam or generated domains (e.g., excessive
// length, repeated consonants, or unusual digit/hyphen counts).
func SuspiciousDomain(domain string) bool {
	if len(domain) > 25 {
		return true
	}

	digits := 0
	hyphens := 0
	consonants := 0

	for i := 0; i < len(domain); i++ {
		c := domain[i]

		if c >= '0' && c <= '9' {
			digits++
			if digits > 3 {
				return true
			}
			consonants = 0
			continue
		}

		if c == '-' {
			hyphens++
			if hyphens > 2 {
				return true
			}
			consonants = 0
			continue
		}

		if isConsonant(c) {
			consonants++
			if consonants >= 4 {
				return true
			}
		} else {
			consonants = 0
		}
	}

	return false
}

// GetParentDomain extracts the root domain and TLD from a given domain string.
// Example: "sub.example.com" -> "example.com"
func GetParentDomain(domain string) string {
	last := strings.LastIndexByte(domain, '.')
	if last < 0 {
		return domain
	}

	second := strings.LastIndexByte(domain[:last], '.')
	if second < 0 {
		return domain
	}

	return domain[second+1:]
}
