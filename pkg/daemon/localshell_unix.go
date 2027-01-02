//go:build !windows

package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/rurreac/slider/pkg/interpreter"

	"github.com/creack/pty"
)

// startLocalShell runs the user's login shell on a pseudo-terminal of the
// given size, the way a terminal emulator does. The app is launched by the
// Finder with a minimal environment, so the shell is a login shell (it sets
// its own PATH) and gets a UTF-8 locale when none is set.
func startLocalShell(cols, rows uint32, cwd string, extraEnv []string) (*localShell, error) {
	sh := os.Getenv("SHELL")
	if sh == "" {
		sh = "/bin/sh"
	}
	cmd := exec.Command(sh, "-l")
	cmd.Env = prependCtlBinDir(append(os.Environ(), "TERM=xterm-256color", "COLORTERM=truecolor", "TERM_PROGRAM=Slider"))
	cmd.Env = append(cmd.Env, extraEnv...)
	if os.Getenv("LANG") == "" && os.Getenv("LC_ALL") == "" && os.Getenv("LC_CTYPE") == "" {
		cmd.Env = append(cmd.Env, "LANG=en_US.UTF-8")
	}
	if cwd != "" {
		if info, err := os.Stat(cwd); err == nil && info.IsDir() {
			cmd.Dir = cwd
		}
	}
	if cmd.Dir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cmd.Dir = home
		}
	}
	cleanup, _, _ := interpreter.ApplyShellIntegration(cmd, sh)
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, fmt.Errorf("start %s: %w", sh, err)
	}
	return &localShell{
		io:     &ptyConn{File: f, cmd: cmd},
		resize: func(c, r uint32) error { return pty.Setsize(f, &pty.Winsize{Rows: uint16(r), Cols: uint16(c)}) },
		wait: func() error {
			err := cmd.Wait()
			if cleanup != nil {
				cleanup()
			}
			return err
		},
	}, nil
}

// ptyConn is the pty master; closing it hangs up the shell, and a shell that
// ignores the hangup is killed after a grace period.
type ptyConn struct {
	*os.File
	cmd *exec.Cmd
}

func (p *ptyConn) Close() error {
	err := p.File.Close()
	go func() {
		time.Sleep(2 * time.Second)
		if p.cmd.ProcessState == nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
	}()
	return err
}
