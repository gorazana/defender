package props

import "github.com/gorazana/defender/domain"

// APIMessage preserves the single-field replies of the public account routes.
type APIMessage struct {
	Message string `json:"message"`
}

// APIAuthentication preserves the existing human/session response, including
// the domain user's numeric identifiers and its JSON-hidden credential fields.
// Fields follow the previous map encoder's sorted wire order.
type APIAuthentication struct {
	Data    *domain.User `json:"data"`
	Message string       `json:"message"`
}

type APICurrentUser struct {
	Data *domain.User `json:"data"`
}

type APITwoFactorRequired struct {
	Message   string `json:"message"`
	TwoFactor string `json:"two_factor"`
}

// APIExternalLink is one single sign-on link (provider and stable subject).
type APIExternalLink struct {
	ProviderLabel string `json:"provider_label"`
	ProviderID    string `json:"provider_id"`
	Subject       string `json:"subject"`
	CreatedAt     string `json:"created_at"`
}

type APIExternalLinks struct {
	Data []APIExternalLink `json:"data"`
}
