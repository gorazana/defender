package controllers

import (
	contractshttp "github.com/goravel/framework/contracts/http"

	corehttp "github.com/gorazana/core/http"
)

// tr shows an "access.*" catalogue text in the reader's language.
func tr(ctx contractshttp.Context, key string, params ...map[string]any) string {
	var values map[string]any
	if len(params) > 0 {
		values = params[0]
	}
	return corehttp.Text(ctx, "access."+key, values)
}
