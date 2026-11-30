package fixture

import (
	"testing"

	"app/bootstrap"
	"github.com/goravel/framework/contracts/foundation"
	"github.com/goravel/framework/database/driver"
)

// Boot releases the framework's cached SQL connections before the test
// removes the directory containing its database.
func Boot(t *testing.T) foundation.Application {
	t.Helper()
	t.Cleanup(driver.CloseConnections)
	return bootstrap.Boot()
}
