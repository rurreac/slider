//go:build !windows

package client

import (
	"os"
	"os/signal"
	"syscall"
)

// resetIgnoredSignals undoes inherited SIG_IGN dispositions for the signals
// that terminal users send to the shells and commands this client spawns.
//
// A client started with these signals ignored (e.g. "nohup slider client &"
// or a background job of a non-interactive shell) keeps them ignored, and an
// ignored disposition survives execve, so every spawned shell would ignore
// Ctrl+C and friends. Catching them here instead makes execve reset them to
// the default action in children, while the client itself still discards
// them. Signals that were not ignored are left untouched, so a foreground
// client remains killable with Ctrl+C.
func resetIgnoredSignals() {
	var sigs []os.Signal
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGQUIT, syscall.SIGHUP} {
		if signal.Ignored(sig) {
			sigs = append(sigs, sig)
		}
	}
	if len(sigs) == 0 {
		return
	}

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, sigs...)
	go func() {
		for range ch {
		}
	}()
}
