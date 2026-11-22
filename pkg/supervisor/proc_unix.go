//go:build !windows

package supervisor

import (
	"os/exec"
	"syscall"
)

// procAttr puts the child in its own process group so the whole tree can be
// signalled at once.
func procAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func pgidOf(cmd *exec.Cmd) int {
	pgid, err := syscall.Getpgid(cmd.Process.Pid)
	if err != nil {
		return cmd.Process.Pid
	}
	return pgid
}

// terminate asks the process group to exit (negative pid = whole group).
func terminate(cmd *exec.Cmd) { _ = syscall.Kill(-pgidOf(cmd), syscall.SIGTERM) }

// kill ends the process group outright.
func kill(cmd *exec.Cmd) { _ = syscall.Kill(-pgidOf(cmd), syscall.SIGKILL) }
