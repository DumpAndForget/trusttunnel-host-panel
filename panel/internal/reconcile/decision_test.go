package reconcile

import (
	"context"
	"testing"
	"time"
)

// fakeApplier records which action the reconciler chose, so the SIGHUP-vs-restart
// decision can be asserted without a real endpoint.
type fakeApplier struct {
	validateErr error
	sighups     int
	restarts    int
	validates   int
	restartErr  error
}

func (f *fakeApplier) Validate(context.Context) error { f.validates++; return f.validateErr }
func (f *fakeApplier) Sighup(context.Context) error   { f.sighups++; return nil }
func (f *fakeApplier) Restart(context.Context) error {
	f.restarts++
	return f.restartErr
}

func TestRestartStormGuard(t *testing.T) {
	fa := &fakeApplier{}
	r := New(nil, fa, Config{MaxRestarts: 3, RestartWindow: time.Minute})

	// Three restarts inside the window are allowed.
	for i := 0; i < 3; i++ {
		if err := r.guardedRestart(context.Background()); err != nil {
			t.Fatalf("restart %d should be allowed: %v", i, err)
		}
	}
	// The fourth is refused rather than flapping the endpoint.
	if err := r.guardedRestart(context.Background()); err == nil {
		t.Fatal("fourth restart within the window should be refused")
	}
	if fa.restarts != 3 {
		t.Errorf("applier restarted %d times, want 3", fa.restarts)
	}
}

func TestRestartStormGuardWindowExpiry(t *testing.T) {
	fa := &fakeApplier{}
	r := New(nil, fa, Config{MaxRestarts: 1, RestartWindow: 50 * time.Millisecond})

	if err := r.guardedRestart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.guardedRestart(context.Background()); err == nil {
		t.Fatal("second immediate restart should be refused")
	}
	// After the window passes, restarts are allowed again.
	time.Sleep(70 * time.Millisecond)
	if err := r.guardedRestart(context.Background()); err != nil {
		t.Errorf("restart after window expiry should be allowed: %v", err)
	}
}

// TestDecisionMatrix exercises the production decideAction directly (not a copy).
func TestDecisionMatrix(t *testing.T) {
	cases := []struct {
		hosts, core bool
		want        string
	}{
		{false, false, actionNone},
		{true, false, actionSighup},  // cert renewal: tunnels survive
		{false, true, actionRestart}, // rules change: tunnels drop
		{true, true, actionRestart},  // both: restart covers hosts too
	}
	for _, tc := range cases {
		if got := decideAction(tc.hosts, tc.core); got != tc.want {
			t.Errorf("decideAction(hosts=%v, core=%v) = %q, want %q",
				tc.hosts, tc.core, got, tc.want)
		}
	}
}
