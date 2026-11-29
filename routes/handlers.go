package routes

import (
	contractshttp "github.com/goravel/framework/contracts/http"
	corehttp "github.com/gorazana/core/http"
	"github.com/gorazana/defender/http/controllers"
	"github.com/gorazana/defender/providers"
)

func accessHandler(handler func(*controllers.Controller, contractshttp.Context) contractshttp.Response) contractshttp.HandlerFunc {
	return func(ctx contractshttp.Context) contractshttp.Response {
		controller, err := providers.ControllerFor(ctx)
		if err != nil {
			return corehttp.ErrorResponse(ctx, err)
		}
		return handler(controller, ctx)
	}
}
func adminHandler(handler func(*controllers.AdminController, contractshttp.Context) contractshttp.Response) contractshttp.HandlerFunc {
	return func(ctx contractshttp.Context) contractshttp.Response {
		controller, err := providers.AdminControllerFor(ctx)
		if err != nil {
			return corehttp.ErrorResponse(ctx, err)
		}
		return handler(controller, ctx)
	}
}
