package selector

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type Mode string

const (
	ModeDirect   Mode = "direct"
	ModeVPNFixed Mode = "vpn-fixed"
)

type Selection struct {
	Mode      Mode
	ProfileID string
}

type State string

const (
	StateUnverified State = "UNVERIFIED"
	StateBlocked    State = "BLOCKED"
	StateActive     State = "ACTIVE"
)

// Status describes the last completed request. Effective is set only on success.
type Status struct {
	Requested Selection
	Effective Selection
	State     State
}

type Action string

const (
	// CloseEgress atomically closes all client forwarding and upstream DNS
	// egress, including the Direct fw4 allowlist. Local management stays open.
	CloseEgress Action = "close egress"
	// ClearDNS empties the managed upstream resolver list and reloads dnsmasq.
	ClearDNS Action = "clear upstream DNS"
	// StopVPNs confirms that all managed VPN backends have stopped.
	StopVPNs       Action = "stop VPN backends"
	StartWireGuard Action = "start WireGuard"
	// PreparePath sets the route and resolver for the selection with egress closed.
	PreparePath Action = "prepare path"
	// VerifyPath checks the selected route and guard, and in VPN mode requires
	// a successful tunnel-bound data-plane probe before client egress can open.
	VerifyPath Action = "verify path"
	// OpenEgress atomically opens forwarding and DNS for the verified selection.
	OpenEgress Action = "open egress"
	// VerifyLivePath checks fresh HTTPS and DNS after opening the selected path.
	VerifyLivePath Action = "verify live path"
)

// CommandRunner runs an action to completion or returns an error. It must
// honor cancellation, leaving no pending commands that can mutate the router
// after it returns. CloseEgress and ClearDNS are global and idempotent.
type CommandRunner interface {
	Run(ctx context.Context, action Action, target Selection) error
}

const commandTimeout = 15 * time.Second

type Controller struct {
	runner CommandRunner
	mu     sync.Mutex
	status Status
}

func NewController(runner CommandRunner) *Controller {
	return &Controller{runner: runner, status: Status{State: StateUnverified}}
}

func (c *Controller) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

// EnterDirect is reserved for an explicitly authorized local operator request.
func (c *Controller) EnterDirect(ctx context.Context) error {
	return c.transition(ctx, Selection{Mode: ModeDirect}, StopVPNs)
}

// SelectVPNFixed applies a pinned profile on startup or on a mode request.
func (c *Controller) SelectVPNFixed(ctx context.Context, profileID string) error {
	if strings.TrimSpace(profileID) == "" {
		return errors.New("VPN Fixed requires a profile ID")
	}
	target := Selection{Mode: ModeVPNFixed, ProfileID: profileID}
	return c.transition(ctx, target, StartWireGuard)
}

func (c *Controller) transition(ctx context.Context, target Selection, activate Action) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	c.status = Status{Requested: target, State: StateUnverified}

	steps := []Action{CloseEgress, ClearDNS, activate, PreparePath, VerifyPath, OpenEgress, VerifyLivePath}
	for _, action := range steps {
		if err := c.run(ctx, action, target); err != nil {
			return c.failClosed(ctx, err, target)
		}
	}
	c.status = Status{Requested: target, Effective: target, State: StateActive}
	return nil
}

func (c *Controller) failClosed(ctx context.Context, cause error, target Selection) error {
	// A canceled caller still needs its partial transition closed.
	cleanup := context.WithoutCancel(ctx)
	closeErr := c.run(cleanup, CloseEgress, target)
	clearErr := c.run(cleanup, ClearDNS, target)
	if closeErr == nil {
		c.status.State = StateBlocked
	}
	return errors.Join(cause, closeErr, clearErr)
}

func (c *Controller) run(ctx context.Context, action Action, target Selection) error {
	commandCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	if err := commandCtx.Err(); err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	if err := c.runner.Run(commandCtx, action, target); err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	if err := commandCtx.Err(); err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	return nil
}
