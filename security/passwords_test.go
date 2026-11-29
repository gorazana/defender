package security

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	contractshash "github.com/goravel/framework/contracts/hash"
)

// slowHash records how many hash operations run at once.
type slowHash struct {
	contractshash.Hash
	running, peak atomic.Int32
	release       chan struct{}
}

func (h *slowHash) work() {
	now := h.running.Add(1)
	for {
		peak := h.peak.Load()
		if now <= peak || h.peak.CompareAndSwap(peak, now) {
			break
		}
	}
	<-h.release
	h.running.Add(-1)
}
func (h *slowHash) Make(string) (string, error) { h.work(); return "hash", nil }
func (h *slowHash) Check(string, string) bool   { h.work(); return true }

func TestPasswordHashingIsBounded(t *testing.T) {
	hash := &slowHash{release: make(chan struct{})}
	p := &Passwords{hash: hash, dummy: "dummy", slots: make(chan struct{}, 2), wait: time.Second}
	var wg sync.WaitGroup
	results := make(chan bool, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- p.Check("secret", "stored") }()
	}
	deadline := time.Now().Add(time.Second)
	for hash.running.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	if hash.running.Load() != 2 {
		t.Fatalf("%d hashes running, want 2", hash.running.Load())
	}
	close(hash.release)
	wg.Wait()
	close(results)
	for ok := range results {
		if !ok {
			t.Fatal("a queued check failed although a slot freed in time")
		}
	}
	if hash.peak.Load() != 2 {
		t.Fatalf("peak concurrency %d, want 2", hash.peak.Load())
	}
}

func TestPasswordHashingFailsClosedWhenBusy(t *testing.T) {
	p := &Passwords{hash: &slowHash{release: make(chan struct{})}, dummy: "dummy", slots: make(chan struct{}, 1), wait: 20 * time.Millisecond}
	p.slots <- struct{}{} // every slot held
	if p.Check("secret", "stored") {
		t.Fatal("check succeeded without a hashing slot")
	}
	if _, err := p.Make("secret"); !errors.Is(err, ErrHashingBusy) {
		t.Fatalf("make without a slot: %v", err)
	}
}

// recordingHash records the stored values passwords are checked against.
type recordingHash struct {
	contractshash.Hash
	mu      sync.Mutex
	checked []string
}

func (h *recordingHash) Make(string) (string, error) { return "dummy-hash", nil }
func (h *recordingHash) Check(_, hashed string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.checked = append(h.checked, hashed)
	return true
}

// SEC-015: an account without a usable password (SSO-only sentinel) pays
// the same hashing work as a real one and never matches.
func TestUnusablePasswordHashesUseTheDummy(t *testing.T) {
	hash := &recordingHash{}
	passwords, err := NewPasswords(hash)
	if err != nil {
		t.Fatal(err)
	}
	for _, stored := range []string{"", "!external-only", "!fixture"} {
		if passwords.Check("anything", stored) {
			t.Fatalf("%q matched", stored)
		}
	}
	if !passwords.Check("anything", "real-hash") {
		t.Fatal("a usable hash was not checked")
	}
	want := []string{"dummy-hash", "dummy-hash", "dummy-hash", "real-hash"}
	if len(hash.checked) != len(want) {
		t.Fatalf("checked %v, want %v", hash.checked, want)
	}
	for i := range want {
		if hash.checked[i] != want[i] {
			t.Fatalf("checked %v, want %v", hash.checked, want)
		}
	}
}
