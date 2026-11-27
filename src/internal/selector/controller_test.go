package selector

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type egress struct {
	forwarding Mode
	dns        Mode
}

type invocation struct {
	action Action
	target Selection
	before egress
}

type fakeRunner struct {
	calls       []invocation
	allowed     egress
	upstreamDNS Mode
	fail        func(Action) error
}

func (r *fakeRunner) Run(ctx context.Context, action Action, target Selection) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.calls = append(r.calls, invocation{action: action, target: target, before: r.allowed})
	if r.fail != nil {
		if err := r.fail(action); err != nil {
			return err
		}
	}
	switch action {
	case CloseEgress:
		r.allowed = egress{}
	case ClearDNS:
		r.upstreamDNS = ""
	case PreparePath:
		r.upstreamDNS = target.Mode
	case OpenEgress:
		r.allowed = egress{forwarding: target.Mode, dns: target.Mode}
	}
	return nil
}

func startInDirect(t *testing.T) (*Controller, *fakeRunner) {
	t.Helper()
	runner := &fakeRunner{}
	controller := NewController(runner)
	if err := controller.EnterDirect(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertActions(t, runner, CloseEgress, ClearDNS, StopVPNs, PreparePath, VerifyPath, OpenEgress, VerifyLivePath)
	if want := (egress{forwarding: ModeDirect, dns: ModeDirect}); runner.allowed != want {
		t.Fatalf("Direct egress = %+v, want %+v", runner.allowed, want)
	}
	runner.calls = nil
	return controller, runner
}

func assertActions(t *testing.T, runner *fakeRunner, want ...Action) {
	t.Helper()
	var got []Action
	for _, call := range runner.calls {
		got = append(got, call.action)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("actions = %q, want %q", got, want)
	}
}

func assertBlocked(t *testing.T, controller *Controller, runner *fakeRunner, profile string) {
	t.Helper()
	want := Status{Requested: Selection{Mode: ModeVPNFixed, ProfileID: profile}, State: StateBlocked}
	if got := controller.Status(); got != want {
		t.Errorf("status = %+v, want %+v", got, want)
	}
	if runner.allowed != (egress{}) || runner.upstreamDNS != "" {
		t.Errorf("egress = %+v, upstream DNS = %q, want both closed", runner.allowed, runner.upstreamDNS)
	}
}

func TestDirectToVPNClosesWANAndDNSBeforeStartingTunnel(t *testing.T) {
	controller, runner := startInDirect(t)
	target := Selection{Mode: ModeVPNFixed, ProfileID: "us-ny-718"}
	if err := controller.SelectVPNFixed(context.Background(), target.ProfileID); err != nil {
		t.Fatal(err)
	}
	assertActions(t, runner, CloseEgress, ClearDNS, StartWireGuard, PreparePath, VerifyPath, OpenEgress, VerifyLivePath)
	for _, call := range runner.calls[1:6] {
		if call.before != (egress{}) {
			t.Errorf("egress before %q = %+v, want both closed", call.action, call.before)
		}
	}
	if got := runner.calls[2].target; got != target {
		t.Errorf("WireGuard start target = %+v, want %+v", got, target)
	}
	if want := (egress{forwarding: ModeVPNFixed, dns: ModeVPNFixed}); runner.allowed != want {
		t.Errorf("VPN egress = %+v, want %+v", runner.allowed, want)
	}
	if want := (Status{Requested: target, Effective: target, State: StateActive}); controller.Status() != want {
		t.Errorf("status = %+v, want %+v", controller.Status(), want)
	}
}

func TestFailedTunnelLeavesDirectBlocked(t *testing.T) {
	const profile = "us-ny-718"
	for _, failedAction := range []Action{StartWireGuard, VerifyPath} {
		t.Run(string(failedAction), func(t *testing.T) {
			controller, runner := startInDirect(t)
			tunnelErr := errors.New("tunnel unavailable")
			runner.fail = func(action Action) error {
				if action == failedAction {
					return tunnelErr
				}
				return nil
			}
			if err := controller.SelectVPNFixed(context.Background(), profile); !errors.Is(err, tunnelErr) {
				t.Fatalf("transition error = %v, want %v", err, tunnelErr)
			}
			want := []Action{CloseEgress, ClearDNS, StartWireGuard}
			if failedAction == VerifyPath {
				want = append(want, PreparePath, VerifyPath)
			}
			want = append(want, CloseEgress, ClearDNS)
			assertActions(t, runner, want...)
			assertBlocked(t, controller, runner, profile)
		})
	}
}

func TestGuardClosureFailurePreventsTunnelStart(t *testing.T) {
	controller, runner := startInDirect(t)
	guardErr := errors.New("guard update failed")
	runner.fail = func(action Action) error {
		if action == CloseEgress {
			return guardErr
		}
		return nil
	}
	if err := controller.SelectVPNFixed(context.Background(), "us-ny-718"); !errors.Is(err, guardErr) {
		t.Fatalf("transition error = %v, want %v", err, guardErr)
	}
	assertActions(t, runner, CloseEgress, CloseEgress, ClearDNS)
	if got := controller.Status(); got.State != StateUnverified || got.Effective != (Selection{}) {
		t.Errorf("status = %+v, want unverified egress", got)
	}
}

func TestCanceledLiveVerificationClosesEgress(t *testing.T) {
	controller, runner := startInDirect(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runner.fail = func(action Action) error {
		if action == VerifyLivePath {
			cancel()
		}
		return nil
	}
	const profile = "us-ny-718"
	if err := controller.SelectVPNFixed(ctx, profile); !errors.Is(err, context.Canceled) {
		t.Fatalf("transition error = %v, want cancellation", err)
	}
	assertActions(t, runner, CloseEgress, ClearDNS, StartWireGuard, PreparePath, VerifyPath, OpenEgress, VerifyLivePath, CloseEgress, ClearDNS)
	assertBlocked(t, controller, runner, profile)
}
