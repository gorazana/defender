package providers

import (
	"context"
	"errors"

	"github.com/goravel/framework/contracts/foundation"
	frameworkfoundation "github.com/goravel/framework/foundation"

	corecontracts "github.com/gorazana/core/contracts"
	"github.com/gorazana/core/kernel/errs"
)

// unlinkAccountPerson runs after the existing account erasure. A genuinely
// absent Directory integration is optional; a broken installed service is not.
func unlinkAccountPerson(app foundation.Application, ctx context.Context, account uint) (err error) {
	const key = corecontracts.AccountPersonLinksBinding
	defer func() {
		if failure := recover(); failure != nil {
			cause, _ := failure.(error)
			err = integrationFailure(key, cause)
		}
	}()
	links, err := resolveIntegration[corecontracts.AccountPersonLinks](app, key)
	if err != nil {
		var missing *frameworkfoundation.BindingNotFoundError
		if errors.As(err, &missing) && missing != nil && missing.Key == key {
			declared := false
			for _, binding := range app.Bindings() {
				if name, ok := binding.(string); ok && name == key {
					declared = true
					break
				}
			}
			if !declared {
				return nil
			}
		}
		return err
	}
	if err := links.UnlinkAccount(ctx, account, 0); err != nil {
		return errs.From(err)
	}
	return nil
}
