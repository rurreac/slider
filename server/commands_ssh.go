package server

import (
	"errors"
	"fmt"
	"github.com/rurreac/slider/pkg/conf"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

const (
	// Console SSH Command
	sshCmd   = "ssh"
	sshDesc  = "Runs an local SSH server piped to an SSH Channel on a Session ID"
	sshUsage = "Usage: ssh [flags]"
)

// SSHCommand implements the 'ssh' command
type SSHCommand struct{}

func (c *SSHCommand) Name() string             { return sshCmd }
func (c *SSHCommand) Description() string      { return sshDesc }
func (c *SSHCommand) Usage() string            { return sshUsage }
func (c *SSHCommand) IsRemoteCompletion() bool { return false }
func (c *SSHCommand) Run(ctx *ExecutionContext, args []string) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	sshFlags := pflag.NewFlagSet(sshCmd, pflag.ContinueOnError)
	sshFlags.SetOutput(ui.Writer())

	sSession := sshFlags.IntP("session", "s", 0, "Session ID to establish SSH connection with")
	sPort := sshFlags.IntP("port", "p", 0, "Local port to forward SSH connection to")
	sKill := sshFlags.IntP("kill", "k", 0, "Kill SSH port forwarding to a Session ID")
	sExpose := sshFlags.BoolP("expose", "e", false, "Expose port to all interfaces")
	sAltShell := sshFlags.BoolP("alt-shell", "a", false, "Use the alternate shell")

	sshFlags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n", sshDesc)
		_, _ = fmt.Fprintf(ui.Writer(), "Usage: %s\n\n", sshUsage)
		sshFlags.PrintDefaults()
		_, _ = fmt.Fprintf(ui.Writer(), "\n")
	}

	if pErr := sshFlags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("flag error: %w", pErr)
	}

	// Validate one required
	if !sshFlags.Changed("session") && !sshFlags.Changed("kill") {
		return fmt.Errorf("one of the flags --session or --kill must be set")
	}

	// Validate mutual exclusion
	if sshFlags.Changed("session") && sshFlags.Changed("kill") {
		return fmt.Errorf("flags --session and --kill cannot be used together")
	}
	if sshFlags.Changed("kill") && sshFlags.Changed("port") {
		return fmt.Errorf("flags --kill and --port cannot be used together")
	}
	if sshFlags.Changed("kill") && sshFlags.Changed("expose") {
		return fmt.Errorf("flags --kill and --expose cannot be used together")
	}

	sessionID := *sSession + *sKill

	// Resolve Unified Sessions
	unifiedMap := svr.ResolveUnifiedSessions()
	val, ok := unifiedMap[int64(sessionID)]
	if !ok {
		return fmt.Errorf("unknown session ID %d", sessionID)
	}
	if strings.HasPrefix(val.Role, "operator") {
		return fmt.Errorf("ssh command not allowed against operator roles")
	}
	uSess := val

	session, sErr := svr.GetSession(int(uSess.ActualID))
	if sErr != nil {
		return fmt.Errorf("local session %d not found", uSess.ActualID)
	}

	if *sKill > 0 {
		if session.GetSSHInstance().IsEnabled() {
			if err := session.GetSSHInstance().Stop(); err != nil {
				return fmt.Errorf("error stopping SSH server: %w", err)
			}
			ui.PrintSuccess("SSH Endpoint gracefully stopped")
			return nil
		}
		ui.PrintInfo("No SSH Server on Session ID %d", *sKill)
		return nil
	}

	if *sSession > 0 {
		if session.GetSSHInstance().IsEnabled() {
			if port, pErr := session.GetSSHInstance().GetEndpointPort(); pErr == nil {
				return fmt.Errorf("ssh endpoint already running on port: %d", port)
			}
			return nil
		}
		ui.PrintInfo("Enabling SSH Endpoint in the background")

		notifier := make(chan error, 1)
		defer close(notifier)
		sshTicker := time.NewTicker(conf.EndpointTickerInterval)
		defer sshTicker.Stop()
		timeout := time.After(conf.Timeout)

		// Enable SSH Endpoint in the background
		go func() { _ = session.EnableSSH(*sPort, *sExpose, *sAltShell, notifier) }()

		for {
			select {
			case nErr := <-notifier:
				if nErr != nil {
					return fmt.Errorf("endpoint error: %w", nErr)
				}
			case <-sshTicker.C:
				port, sErr := session.GetSSHInstance().GetEndpointPort()
				if port == 0 || sErr != nil {
					continue
				}
				ui.PrintSuccess("SSH Endpoint running on port: %d", port)
				return nil
			case <-timeout:
				return fmt.Errorf("ssh endpoint reached timeout trying to start")
			}
		}
	}
	return nil
}
