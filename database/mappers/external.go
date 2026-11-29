package mappers

import (
	core "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/database/entities"
)

func ExternalLink(v entities.ExternalIdentity) core.ExternalLink {
	return core.ExternalLink{ProviderID: v.ProviderID, ProviderLabel: v.ProviderLabel, Subject: v.Subject, UserID: v.UserID, CreatedAt: v.CreatedAt}
}
func MemberExternalLink(v entities.MemberExternalIdentity) core.ExternalLink {
	return core.ExternalLink{ProviderID: v.ProviderID, ProviderLabel: v.ProviderLabel, Subject: v.Subject, UserID: v.UserID, CreatedAt: v.CreatedAt}
}
