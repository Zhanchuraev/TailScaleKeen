package main

import (
	"errors"
	"fmt"
)

// A fresh installation has no service to control. For an update, S06 may
// report success before tailscaled exits, or fail because it already exited.
// The process check, not S06's exit status, gates all writes to client state.
func rollbackClientPair(probe func(string) (string, error), control func(string) error, restore func() error, wasRunning bool) error {
	active, err := probe("/")
	if err != nil {
		return fmt.Errorf("check tailscaled before rollback: %w", err)
	}
	if active != "" {
		if control == nil {
			return errors.New("unexpected running tailscaled, client files left in place")
		}
		stopErr := control("stop")
		active, err = probe("/")
		if err != nil {
			return errors.Join(stopErr, fmt.Errorf("verify tailscaled stopped: %w", err))
		}
		if active != "" {
			return errors.Join(stopErr, errors.New("tailscaled is still running, client files left in place"))
		}
	}
	if err := restore(); err != nil {
		return fmt.Errorf("incomplete client restore, restart cancelled: %w", err)
	}
	if control != nil && wasRunning {
		return control("start")
	}
	return nil
}
