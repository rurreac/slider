//go:build windows

package daemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/rurreac/slider/pkg/interpreter"

	"github.com/rurreac/conpty"
)

// startLocalShell runs the user's shell on a pseudo console (ConPTY) of the
// given size. PowerShell 7 (pwsh) is preferred when installed, then Windows
// PowerShell, then the command processor. The console does not inherit a
// cursor position: there is nothing to inherit in a fresh terminal, and with
// that flag conhost shows nothing until the terminal answers a position
// query.
func startLocalShell(cols, rows uint32, cwd string, extraEnv []string) (*localShell, error) {
	sh, args := windowsShell()
	cmd := exec.Command(sh, args...)
	env := prependCtlBinDir(append(os.Environ(), "TERM=xterm-256color", "COLORTERM=truecolor", "TERM_PROGRAM=Slider"))
	env = append(env, extraEnv...)
	cmd.Env = env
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
	parts := make([]string, 0, len(cmd.Args))
	for _, a := range cmd.Args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	var opts []conpty.ConPtyOption
	if cmd.Dir != "" {
		opts = append(opts, conpty.WithWorkDir(cmd.Dir))
	}
	p, err := conpty.StartConPty(strings.Join(parts, " "), int(cols), int(rows), cmd.Env, opts...)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, fmt.Errorf("start %s: %w", sh, err)
	}
	return &localShell{
		io:     p,
		resize: func(c, r uint32) error { return p.Resize(int(c), int(r)) },
		wait: func() error {
			_, err := p.Wait(context.Background())
			if cleanup != nil {
				cleanup()
			}
			return err
		},
	}, nil
}

// windowsShell picks the shell to run and its arguments.
func windowsShell() (string, []string) {
	if p, err := exec.LookPath("pwsh.exe"); err == nil {
		return p, []string{"-NoLogo"}
	}
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return p, []string{"-NoLogo"}
	}
	if c := os.Getenv("COMSPEC"); c != "" {
		return c, nil
	}
	return "cmd.exe", nil
}
