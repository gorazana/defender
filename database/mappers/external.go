package mappers

import (
	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/entities"
)

func ExternalLink(v entities.ExternalIdentity) contracts.ExternalLink {
	return contracts.ExternalLink{ProviderID: v.ProviderID, ProviderLabel: v.ProviderLabel, Subject: v.Subject, UserID: v.UserID, CreatedAt: v.CreatedAt}
}
func MemberExternalLink(v entities.MemberExternalIdentity) contracts.ExternalLink {
	return contracts.ExternalLink{ProviderID: v.ProviderID, ProviderLabel: v.ProviderLabel, Subject: v.Subject, UserID: v.UserID, CreatedAt: v.CreatedAt}
}
