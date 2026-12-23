package xmc

import (
	"fmt"
	"math"
	"strings"
)

// WeakPasswordReason returns a short explanation when password is likely to
// be guessed offline, or "" when it passes the minimum strength check.
//
// This is only a startup warning, not a policy: the 26.4 password mode derives
// public X25519 keys from the password, so a captured connection is an offline
// password verifier. A long random password is the only useful defense.
func WeakPasswordReason(password string) string {
	if len(password) < 12 {
		return fmt.Sprintf("shorter than 12 bytes (%d)", len(password))
	}

	distinct := make(map[byte]struct{}, len(password))
	var lower, upper, digit, other bool
	for i := 0; i < len(password); i++ {
		b := password[i]
		distinct[b] = struct{}{}
		switch {
		case b >= 'a' && b <= 'z':
			lower = true
		case b >= 'A' && b <= 'Z':
			upper = true
		case b >= '0' && b <= '9':
			digit = true
		default:
			other = true
		}
	}
	if len(distinct) <= 4 {
		return fmt.Sprintf("only %d distinct characters", len(distinct))
	}

	charset := 0
	if lower {
		charset += 26
	}
	if upper {
		charset += 26
	}
	if digit {
		charset += 10
	}
	if other {
		charset += 33
	}
	if charset == 0 {
		return "no usable characters"
	}
	bits := float64(len(password)) * math.Log2(float64(charset))
	if bits < 60 {
		return fmt.Sprintf("estimated entropy %.0f bits is below 60", bits)
	}

	lowerPassword := strings.ToLower(password)
	for _, common := range []string{
		"password", "123456", "12345678", "qwerty", "letmein",
		"minecraft", "admin", "secret", "changeme",
	} {
		if strings.Contains(lowerPassword, common) {
			return fmt.Sprintf("contains the common weak sequence %q", common)
		}
	}
	return ""
}
