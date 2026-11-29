package security

import (
	"context"
	"testing"

	coredatabase "github.com/gorazana/core/database"
)

type sendKey struct{}

// A background account email must not run as part of the request that
// started it: the request's failure state closes the connections its
// statements hold when the request ends (PERF-F2), which lost emails.
func TestDetachAccountSendDropsTheRequestFailureState(t *testing.T) {
	request, cancel := context.WithCancel(context.WithValue(context.Background(), sendKey{}, "kept"))
	request, failures := coredatabase.WithRequestFailures(request)
	if coredatabase.FailuresFrom(request) != failures {
		t.Fatal("the request has no failure state")
	}
	send := DetachAccountSend(request)
	cancel()
	if got := coredatabase.FailuresFrom(send); got != nil {
		t.Fatalf("the send still carries the request's failure state %p", got)
	}
	if send.Value(sendKey{}) != "kept" {
		t.Fatal("the send lost the request's values")
	}
	if background := context.WithoutCancel(send); background.Err() != nil {
		t.Fatalf("the background send is cancelled with the request: %v", background.Err())
	}
}
