package gates

import (
	contractsaccess "github.com/goravel/framework/contracts/auth/access"
	contractslog "github.com/goravel/framework/contracts/log"
	coreauthz "github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/defender/contracts"
)

func RegisterPermissions(gate contractsaccess.Gate, definitions []corecontracts.PermissionDefinition, sessions contracts.Session, checker corecontracts.PermissionChecker, logger contractslog.Log) {
	coreauthz.RegisterPermissions(gate, definitions, sessions.UserID, checker, logger)
}
