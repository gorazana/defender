package security

import (
	"context"

	coredatabase "github.com/gorazana/core/database"
	"github.com/gorazana/core/requestcontext"
)

// DetachAccountSend retains account and realm values for email work that
// outlives its HTTP request, without retaining Gin's pooled context or the
// request failure state that closes held database connections on completion.
func DetachAccountSend(ctx context.Context) context.Context {
	return context.WithValue(requestcontext.Detach(ctx), coredatabase.FailuresKey(), (*coredatabase.RequestFailures)(nil))
}
