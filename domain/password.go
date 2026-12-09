package domain

// MinPasswordLength and MaxPasswordBytes are the Access password rule: at
// least eight characters and at most 72 bytes (the bcrypt input limit).
const (
	MinPasswordLength = 8
	MaxPasswordBytes  = 72
)

// ValidPassword reports whether a chosen password satisfies the Access rule.
func ValidPassword(password string) bool {
	runes := 0
	for range password {
		runes++
	}
	return runes >= MinPasswordLength && len(password) <= MaxPasswordBytes
}
