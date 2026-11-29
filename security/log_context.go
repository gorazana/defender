package security

// LogContextKeys keeps private identity and enrolment values out of direct
// framework context logging. Samples identify the types, not individual guards.
func LogContextKeys() []any { return []any{validatedKey{}, enrolmentKey{}} }
