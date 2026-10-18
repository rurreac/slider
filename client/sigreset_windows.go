//go:build windows

package client

// resetIgnoredSignals is a no-op on Windows, where spawned processes do not
// inherit ignored Unix signal dispositions.
func resetIgnoredSignals() {}
