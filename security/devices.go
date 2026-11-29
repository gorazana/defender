package security

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"strings"
	"time"

	contractshttp "github.com/goravel/framework/contracts/http"

	"github.com/gorazana/defender/contracts"
	"github.com/gorazana/defender/database/repositories"
)

// Every signed-in session has an open entry in the realm's session index
// (account_sessions or member_account_sessions). Sign-in opens it and keeps
// its ID in the session; every identity check requires it to be open, so
// ending an entry — from the sessions list, a password change or a
// deactivation — signs that browser out on its next request.

func deviceKey(guard string) string { return "auth_" + guard + "_device" }

// Store is the realm-aware account store (tokens, session index, two-step
// verification).
func Store() repositories.AccountStore {
	return repositories.AccountStore{}
}

// Devices is the realm-aware session index.
func Devices() contracts.AccountSessions { return Store() }

// DeviceSummary names a browser and system from a user agent without
// keeping the user agent itself.
func DeviceSummary(agent string) string {
	browser, system := "", ""
	for _, b := range []struct{ token, name string }{{"Edg/", "Edge"}, {"OPR/", "Opera"}, {"Firefox/", "Firefox"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}} {
		if strings.Contains(agent, b.token) {
			browser = b.name
			break
		}
	}
	for _, o := range []struct{ token, name string }{{"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Windows", "Windows"}, {"Mac OS X", "macOS"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"}} {
		if strings.Contains(agent, o.token) {
			system = o.name
			break
		}
	}
	switch {
	case browser != "" && system != "":
		return browser + " · " + system
	case browser != "" || system != "":
		return browser + system
	}
	return ""
}

// peerAddress is the direct peer; forwarded headers are not trusted.
func peerAddress(request contractshttp.Context) string {
	address := request.Request().Origin().RemoteAddr
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	if len(address) > 64 {
		address = address[:64]
	}
	return address
}

// openDevice adds an index entry for a new sign-in and remembers it in the
// (already regenerated) session.
func openDevice(request contractshttp.Context, guard string, userID uint) error {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	id := hex.EncodeToString(b[:])
	device := DeviceSummary(request.Request().Header("User-Agent"))
	if err := Devices().Start(request, contracts.AccountSession{ID: id, UserID: userID, Device: device, Address: peerAddress(request), CreatedAt: time.Now().UTC()}); err != nil {
		return err
	}
	request.Request().Session().Put(deviceKey(guard), id)
	return nil
}

// deviceOpen reports whether this session's index entry is still open.
// A session without a device entry is closed; a store error is an error,
// never "closed" (PERF-F2).
func deviceOpen(request contractshttp.Context, guard string, userID uint) (bool, error) {
	id, _ := request.Request().Session().Get(deviceKey(guard)).(string)
	if id == "" {
		return false, nil
	}
	return Devices().Touch(request, id, userID, time.Now().UTC())
}

// closeDevice ends this session's entry when it signs out.
func closeDevice(request contractshttp.Context, guard string, userID uint) {
	if id, _ := request.Request().Session().Get(deviceKey(guard)).(string); id != "" && userID != 0 {
		_, _ = Devices().End(request, userID, id, contracts.EndedSignedOut, time.Now().UTC())
	}
}

// CurrentDevice returns the index entry of the signed-in session in ctx.
func CurrentDevice(ctx context.Context) string {
	request, err := sessionRequest(ctx)
	if err != nil {
		return ""
	}
	guard := landlordGuard
	if name, err := tenantGuardName(ctx); err == nil {
		guard = name
	}
	id, _ := request.Request().Session().Get(deviceKey(guard)).(string)
	return id
}
