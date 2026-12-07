package contracts

import (
	"context"

	"github.com/gorazana/core/contracts/security"
)

// APIPermissionCatalogueBinding resolves Defender's APIPermissionCatalogue
// (moved from core contracts, ADR-24 R86; the binding key is unchanged).
const APIPermissionCatalogueBinding = "access.api_permission_catalogue"

// APIPermissionCatalogue exposes an active human's currently granted
// definitions, for explicitly selecting delegable token scopes in either realm.
// Defender owns this read; API never imports Defender persistence or domain
// types.
type APIPermissionCatalogue interface {
	Available(context.Context, uint) ([]security.Permission, error)
}
