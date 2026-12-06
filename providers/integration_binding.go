package providers

import (
	"reflect"

	"github.com/goravel/framework/contracts/foundation"

	"github.com/gorazana/core/kernel/errs"
)

// mustRegisterIntegration is called only from a selected provider's Boot.
// Registry.Providers owns omission; a selected but broken service refuses boot.
func mustRegisterIntegration[T any](app foundation.Application, key string, register func(T) error) {
	defer func() {
		if failure := recover(); failure != nil {
			cause, _ := failure.(error)
			panic(integrationFailure(key, cause))
		}
	}()
	service, err := resolveIntegration[T](app, key)
	if err != nil {
		panic(err)
	}
	if err := register(service); err != nil {
		panic(err)
	}
}

// resolveIntegration is also used by the adapters' deferred runtime callbacks.
// Private factory details remain in the error chain, never in its public text.
func resolveIntegration[T any](app foundation.Application, key string) (service T, err error) {
	defer func() {
		if failure := recover(); failure != nil {
			cause, _ := failure.(error)
			var zero T
			service, err = zero, integrationFailure(key, cause)
		}
	}()
	if nilIntegrationValue(app) {
		return service, integrationFailure(key, nil)
	}
	value, failure := app.Make(key)
	if failure != nil {
		return service, integrationFailure(key, failure)
	}
	typed, ok := value.(T)
	if !ok || nilIntegrationValue(typed) {
		return service, integrationFailure(key, nil)
	}
	return typed, nil
}

func integrationFailure(key string, cause error) *errs.Error {
	const code = "access.integration.unavailable"
	failure := errs.New(errs.Unavailable, code, code)
	if cause != nil {
		failure = errs.Wrap(cause, errs.Unavailable, code)
		failure.Message = code
	}
	failure.Params = map[string]string{"binding": key}
	return failure
}

func nilIntegrationValue(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}
