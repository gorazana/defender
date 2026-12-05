package gates

import (
	"context"
	contractsaccess "github.com/goravel/framework/contracts/auth/access"
	"github.com/goravel/framework/contracts/foundation"
	contractslog "github.com/goravel/framework/contracts/log"
	coreauthz "github.com/gorazana/core/authz"
	corecontracts "github.com/gorazana/core/contracts"
	coresecurity "github.com/gorazana/core/contracts/security"
	"github.com/gorazana/defender/contracts"
	"reflect"
)

func RegisterPermissions(app foundation.Application, gate contractsaccess.Gate, owner string, definitions []coresecurity.Permission, sessions contracts.Session, checker corecontracts.PermissionChecker, logger contractslog.Log) error {
	var identity func(context.Context) (uint, error)
	if sessions != nil {
		value := reflect.ValueOf(sessions)
		missing := false
		switch value.Kind() {
		case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
			missing = value.IsNil()
		}
		if !missing {
			identity = sessions.UserID
		}
	}
	return coreauthz.RegisterPermissions(app, gate, owner, definitions, identity, checker, logger)
}
