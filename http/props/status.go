package props

// AccessDeniedPage preserves the Access-specific denial text in the shared status page.
type AccessDeniedPage struct {
	Status AccessDeniedContent `json:"status"`
}
type AccessDeniedContent struct {
	Kicker  string `json:"kicker"`
	Heading string `json:"heading"`
	Body    string `json:"body"`
}
