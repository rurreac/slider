package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/sio"
	"github.com/rurreac/slider/pkg/types"

	"github.com/spf13/pflag"
	"golang.org/x/term"
)

const (
	// Console Shell Command
	shellCmd   = "shell"
	shellDesc  = "Binds to a client Shell"
	shellUsage = "Usage: shell [flags]"
)

// ShellCommand implements the 'shell' command
type ShellCommand struct{}

type InteractiveConsole struct {
	*Console
	*session.BidirectionalSession
	port         int
	tlsConfig    *tls.Config
	ui           UserInterface
	targetSystem string
}

func (c *ShellCommand) Name() string             { return shellCmd }
func (c *ShellCommand) Description() string      { return shellDesc }
func (c *ShellCommand) Usage() string            { return shellUsage }
func (c *ShellCommand) IsRemoteCompletion() bool { return false }
func (c *ShellCommand) Run(ctx *ExecutionContext, args []string) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	shellFlags := pflag.NewFlagSet(shellCmd, pflag.ContinueOnError)
	shellFlags.SetOutput(ui.Writer())

	sSession := shellFlags.IntP("session", "s", 0, "Target Session ID for the shell")
	sPort := shellFlags.IntP("port", "p", 0, "Use this port number as local Listener, otherwise randomly selected")
	sKill := shellFlags.IntP("kill", "k", 0, "Kill Shell Listener and Server on a Session ID")
	sInteractive := shellFlags.BoolP("interactive", "i", false, "Interactive mode, enters shell directly. Always TLS")
	sTls := shellFlags.BoolP("tls", "t", false, "Enable TLS for the Shell")
	sExpose := shellFlags.BoolP("expose", "e", false, "Expose port to all interfaces")
	sAltShell := shellFlags.BoolP("alt-shell", "a", false, "Use the alternate shell")
	sHub := shellFlags.StringP("hub", "H", "", "Target a hub handle")

	shellFlags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n", shellDesc)
		_, _ = fmt.Fprintf(ui.Writer(), "Usage: %s\n\n", shellUsage)
		shellFlags.PrintDefaults()
		_, _ = fmt.Fprintf(ui.Writer(), "\n")
	}

	if pErr := shellFlags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return pErr
	}

	// Reject positional arguments
	if len(shellFlags.Args()) > 0 {
		return fmt.Errorf("shell command does not accept positional arguments")
	}

	// Validate one required
	if !shellFlags.Changed("session") && !shellFlags.Changed("kill") {
		return fmt.Errorf("one of the flags --session or --kill must be set")
	}

	// Validate mutual exclusion
	if shellFlags.Changed("session") && shellFlags.Changed("kill") {
		return fmt.Errorf("flags --session and --kill cannot be used together")
	}
	if shellFlags.Changed("kill") && shellFlags.Changed("port") {
		return fmt.Errorf("flags --kill and --port cannot be used together")
	}
	if shellFlags.Changed("kill") && shellFlags.Changed("interactive") {
		return fmt.Errorf("flags --kill and --interactive cannot be used together")
	}
	if shellFlags.Changed("kill") && shellFlags.Changed("tls") {
		return fmt.Errorf("flags --kill and --tls cannot be used together")
	}
	if shellFlags.Changed("kill") && shellFlags.Changed("expose") {
		return fmt.Errorf("flags --kill and --expose cannot be used together")
	}
	if shellFlags.Changed("interactive") && shellFlags.Changed("expose") {
		return fmt.Errorf("flags --interactive and --expose cannot be used together")
	}
	if shellFlags.Changed("interactive") && shellFlags.Changed("tls") {
		return fmt.Errorf("flags --interactive and --tls cannot be used together")
	}

	sessionID := *sSession + *sKill
	// Resolve the target: local session, or a hub session via --hub.
	sess, err := svr.resolveSessionByHub(*sHub, int64(sessionID))
	if err != nil {
		return err
	}
	if sess.GetPeerRole().IsOperator() {
		return fmt.Errorf("shell command not allowed against operator roles")
	}

	if *sKill > 0 {
		if sess.GetShellInstance().IsEnabled() {
			if err := sess.GetShellInstance().Stop(); err != nil {
				return fmt.Errorf("error stopping shell server: %w", err)
			}
			ui.PrintSuccess("Shell Endpoint gracefully stopped")
			return nil
		}
		ui.PrintInfo("No Shell Server on Session ID %d", *sKill)
		return nil
	}

	if *sSession > 0 {
		return svr.enableShellOnSession(ui, sess, *sPort, *sExpose, *sTls, *sInteractive, *sAltShell)
	}
	return nil
}

// enableShellOnSession starts a shell endpoint for an already-resolved session.
// It is shared by the "shell" command and the SFTP console's shell/psh escapes,
// so it works for local, hub, and agent-over-hub sessions
func (s *server) enableShellOnSession(ui UserInterface, sess *session.BidirectionalSession, port int, expose, tlsOn, interactiveOn, altShell bool) error {
	if sess.GetShellInstance().IsEnabled() {
		if p, pErr := sess.GetShellInstance().GetEndpointPort(); pErr == nil {
			return fmt.Errorf("shell endpoint already running on port: %d", p)
		}
		return nil
	}

	if interactiveOn {
		// Interactive shell requires PTY so interrupts can safely return to the
		// console; refuse it when the target does not support PTY.
		if !sess.IsPtyOn() {
			return fmt.Errorf("target does not support shell in interactive mode")
		}
		ui.PrintInfo("Enabling Interactive Shell Endpoint in the background")
		tlsOn = true
	} else {
		ui.PrintInfo("Enabling Shell Endpoint in the background")
	}

	notifier := make(chan error, 1)
	defer close(notifier)
	shellTicker := time.NewTicker(conf.EndpointTickerInterval)
	defer shellTicker.Stop()
	timeout := time.After(conf.Timeout)

	// Capture current terminal size from console UI
	width, height := 80, 24
	if console, ok := ui.(*Console); ok {
		if rw, ok := console.ReadWriter.(interface{ Fd() uintptr }); ok {
			if w, h, err := term.GetSize(int(rw.Fd())); err == nil {
				width, height = w, h
			}
		}
	}
	sess.SetInitTermSize(types.TermDimensions{Width: uint32(width), Height: uint32(height)})

	go func() {
		_ = sess.EnableShell(port, expose, tlsOn, interactiveOn, altShell, notifier)
	}()

	for {
		select {
		case nErr := <-notifier:
			if nErr != nil {
				return fmt.Errorf("endpoint error: %w", nErr)
			}
		default:
		}

		select {
		case <-shellTicker.C:
			p, sErr := sess.GetShellInstance().GetEndpointPort()
			if p == 0 || sErr != nil {
				ui.FlatPrintf(".")
				continue
			}
			ui.PrintSuccess("Shell Endpoint running on port: %d", p)
			if interactiveOn {
				tlsConfig, ccErr := s.NewClientTlsConfig()
				if ccErr != nil {
					return fmt.Errorf("failed to create client TLS certificate: %w", ccErr)
				}
				console, ok := ui.(*Console)
				if !ok {
					return fmt.Errorf("UI is not a Console")
				}
				interactiveConf := &InteractiveConsole{
					Console:              console,
					BidirectionalSession: sess,
					port:                 p,
					tlsConfig:            tlsConfig,
					ui:                   ui,
					targetSystem:         sess.GetPeerInfo().System,
				}
				ui.PrintInfo("Connecting to Shell...")
				if intErr := interactiveConf.Run(); intErr != nil {
					return intErr
				}
			}
			return nil
		case <-timeout:
			return fmt.Errorf("shell endpoint reached timeout trying to start")
		}
	}
}

func (s *server) NewClientTlsConfig() (*tls.Config, error) {
	if s.CertificateAuthority == nil {
		return nil, errors.New("certificate authority not initialized")
	}

	cert, ccErr := s.CertificateAuthority.CreateCertificate(false)
	if ccErr != nil {
		return nil, ccErr
	}

	tlsConfig := s.CertificateAuthority.GetTLSClientConfig(cert)
	return tlsConfig, nil
}

func (ic *InteractiveConsole) Run() error {
	var conn net.Conn
	var dErr error

	conn, dErr = tls.Dial(
		"tcp",
		fmt.Sprintf("127.0.0.1:%d", ic.port),
		ic.tlsConfig,
	)
	if dErr != nil {
		return fmt.Errorf("failed to bind to port %d - %w", ic.port, dErr)
	}
	defer func() { _ = conn.Close() }()

	// When Shell is interactive, we want it to stop once we are done
	// Only stop after a successful connection
	defer func() {
		if ssErr := ic.GetShellInstance().Stop(); ssErr != nil {
			ic.ui.PrintDebug("Failed to stop shell session: %v", ssErr)
		}
		ic.ui.PrintInfo("Shell Endpoint gracefully stopped\n")
	}()

	ic.ui.PrintSuccess("Authenticated with mTLS")
	ic.ui.ScreenAlignment(os.Getenv(conf.SliderAlignConsoleShellEnvVar) == "true")

	// Signal channel to stop stdin reader when the connection errors/closes
	done := make(chan struct{})

	// Handle resize events from the console
	if ic.ResizeChan != nil {
		go func() {
			for {
				select {
				case <-done:
					return
				case size := <-ic.ResizeChan:
					if si := ic.GetShellInstance(); si != nil && si.IsEnabled() {
						si.Resize(size.Width, size.Height)
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Remote -> Local: copy from connection to stdout
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ic.ReadWriter, conn)
		// Signal stdin reader to stop
		close(done)
	}()

	// Local -> Remote: cancellable stdin copy using select(2)
	go func() {
		defer wg.Done()
		sio.CopyInteractiveCancellable(conn, ic.ReadWriter, done)
	}()

	wg.Wait()
	// Reset Console to ensure clean state
	ic.ui.Reset()
	return nil
}
