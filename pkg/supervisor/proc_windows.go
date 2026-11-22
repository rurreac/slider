//go:build windows

package supervisor

import (
	"os/exec"
	"syscall"
)

// procAttr gives the child its own process group (no console of its own).
func procAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

// Windows has no SIGTERM: both steps end the process; the grace period in
// Stop still gives Wait a chance to collect it first.
func terminate(cmd *exec.Cmd) { _ = cmd.Process.Kill() }
func kill(cmd *exec.Cmd)      { _ = cmd.Process.Kill() }
