package repositories

import "context"

// persistenceContext detaches the ORM's asynchronous rows waiter from a
// reusable HTTP wrapper, without detaching request cancellation or scope values.
// Goravel Context() snapshots those values onto the native request context.
func persistenceContext(ctx context.Context) context.Context {
	if request, ok := ctx.(interface{ Context() context.Context }); ok {
		return request.Context()
	}
	return ctx
}
