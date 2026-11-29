package domain

import (
	"errors"
	"io"
	"strings"
)

// TemporaryPasswordLength is the length of a generated temporary password.
const TemporaryPasswordLength = 16

// Temporary passwords use letters and digits that cannot be confused when
// read aloud or copied by hand: no 0/O, 1/l/I.
const (
	temporaryUpper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	temporaryLower  = "abcdefghijkmnopqrstuvwxyz"
	temporaryDigits = "23456789"
	// TemporaryPasswordAlphabet is every character a generated password may hold.
	TemporaryPasswordAlphabet = temporaryUpper + temporaryLower + temporaryDigits
)

// MinPasswordLength and MaxPasswordBytes are the Access password rule: at
// least eight characters and at most 72 bytes (the bcrypt input limit).
const (
	MinPasswordLength = 8
	MaxPasswordBytes  = 72
)

var errShortRandom = errors.New("temporary password: random source exhausted")

// GenerateTemporaryPassword draws a password of TemporaryPasswordLength
// characters from TemporaryPasswordAlphabet with uniform rejection sampling,
// holding at least one upper-case letter, one lower-case letter and one
// digit. random must be a cryptographic source (crypto/rand.Reader); tests
// inject a deterministic one.
func GenerateTemporaryPassword(random io.Reader) (string, error) {
	if random == nil {
		return "", errShortRandom
	}
	alphabet := TemporaryPasswordAlphabet
	// 256 - 256%57 keeps every character equally likely.
	limit := 256 - 256%len(alphabet)
	buf := make([]byte, 64)
	for attempt := 0; attempt < 64; attempt++ {
		out := make([]byte, 0, TemporaryPasswordLength)
		for len(out) < TemporaryPasswordLength {
			if _, err := io.ReadFull(random, buf); err != nil {
				return "", errShortRandom
			}
			for _, b := range buf {
				if int(b) < limit && len(out) < TemporaryPasswordLength {
					out = append(out, alphabet[int(b)%len(alphabet)])
				}
			}
		}
		password := string(out)
		if strings.ContainsAny(password, temporaryUpper) && strings.ContainsAny(password, temporaryLower) && strings.ContainsAny(password, temporaryDigits) {
			return password, nil
		}
	}
	return "", errShortRandom
}

// ValidPassword reports whether a chosen password satisfies the Access rule.
func ValidPassword(password string) bool {
	runes := 0
	for range password {
		runes++
	}
	return runes >= MinPasswordLength && len(password) <= MaxPasswordBytes
}
