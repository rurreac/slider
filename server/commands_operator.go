package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"sort"
	"text/tabwriter"

	"github.com/rurreac/slider/pkg/scrypt"

	"github.com/spf13/pflag"
)

const (
	attachCmd   = "attach"
	attachDesc  = "Attaches to a hub to control its sessions"
	attachUsage = "Usage: attach [flags] <hub_url>"

	detachCmd   = "detach"
	detachDesc  = "Detaches from an attached hub"
	detachUsage = "Usage: detach <handle>"

	hubsCmd   = "hubs"
	hubsDesc  = "Lists attached hubs"
	hubsUsage = "Usage: hubs"
)

// AttachCommand connects the console to a hub.
type AttachCommand struct{}

func (c *AttachCommand) Name() string             { return attachCmd }
func (c *AttachCommand) Description() string      { return attachDesc }
func (c *AttachCommand) Usage() string            { return attachUsage }
func (c *AttachCommand) IsRemoteCompletion() bool { return false }
func (c *AttachCommand) Run(ctx *ExecutionContext, args []string) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	flags := pflag.NewFlagSet(attachCmd, pflag.ContinueOnError)
	flags.SetOutput(ui.Writer())
	key := flags.StringP("key", "k", "", "Hub key value (from its keypair) to authenticate as operator")
	dns := flags.StringP("dns", "d", "", "Use custom DNS resolver")
	tlsCA := flags.String("tls-ca", "", "CA PEM to verify the hub TLS certificate")
	tlsCert := flags.String("tls-cert", "", "TLS client certificate to present to the hub (mTLS)")
	tlsKey := flags.String("tls-key", "", "TLS client key for --tls-cert (mTLS)")
	flags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n", attachDesc)
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n\n", attachUsage)
		flags.PrintDefaults()
		_, _ = fmt.Fprintf(ui.Writer(), "\n")
	}

	if pErr := flags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return pErr
	}
	if flags.NArg() != 1 {
		return fmt.Errorf("exactly 1 argument required (hub URL), got %d", flags.NArg())
	}
	if *key == "" {
		return fmt.Errorf("a hub --key is required to authenticate as operator")
	}
	signer, sErr := scrypt.SignerFromKey(*key)
	if sErr != nil {
		return fmt.Errorf("invalid hub key: %w", sErr)
	}

	tlsConfig, tErr := buildOperatorTLSConfig(*tlsCA, *tlsCert, *tlsKey)
	if tErr != nil {
		return tErr
	}

	url := flags.Args()[0]
	ui.PrintInfo("Attaching to hub %s", url)

	hub, err := dialHub(url, signer, *dns, tlsConfig)
	if err != nil {
		return err
	}
	svr.addHub(hub)

	count, cErr := hub.sessionCount()
	if cErr != nil {
		ui.PrintWarn("Attached to %s, but failed to read session count: %v", hub.handle, cErr)
		return nil
	}
	ui.PrintSuccess("Attached to hub %s (%d session(s)). Use \"sessions\" to list them.", hub.handle, count)
	return nil
}

// buildOperatorTLSConfig turns the TLS flags into a *tls.Config for the "wss" transport.
func buildOperatorTLSConfig(caPath, certPath, keyPath string) (*tls.Config, error) {
	if certPath != "" && keyPath == "" {
		return nil, fmt.Errorf("--tls-cert requires --tls-key")
	}
	if keyPath != "" && certPath == "" {
		return nil, fmt.Errorf("--tls-key requires --tls-cert")
	}
	if caPath == "" && certPath == "" {
		return nil, nil
	}

	var tlsConfig *tls.Config
	if caPath != "" {
		caPem, rErr := os.ReadFile(caPath)
		if rErr != nil {
			return nil, fmt.Errorf("failed to read CA file %q: %w", caPath, rErr)
		}
		if len(caPem) == 0 {
			return nil, fmt.Errorf("CA file %q is empty", caPath)
		}
		tlsConfig = scrypt.GetTLSServerVerifiedConfig(caPem)
	} else {
		// A client certificate was provided without a CA. Still verify the hub,
		// but against the system roots.
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}

	if certPath != "" {
		cert, lErr := tls.LoadX509KeyPair(certPath, keyPath)
		if lErr != nil {
			return nil, fmt.Errorf("failed to load TLS client certificate: %w", lErr)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	return tlsConfig, nil
}

// DetachCommand closes an attached hub connection.
type DetachCommand struct{}

func (c *DetachCommand) Name() string             { return detachCmd }
func (c *DetachCommand) Description() string      { return detachDesc }
func (c *DetachCommand) Usage() string            { return detachUsage }
func (c *DetachCommand) IsRemoteCompletion() bool { return false }
func (c *DetachCommand) Run(ctx *ExecutionContext, args []string) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	flags := pflag.NewFlagSet(detachCmd, pflag.ContinueOnError)
	flags.SetOutput(ui.Writer())
	flags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n", detachDesc)
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n\n", detachUsage)
		flags.PrintDefaults()
		_, _ = fmt.Fprintf(ui.Writer(), "\n")
	}
	if pErr := flags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return pErr
	}
	if flags.NArg() != 1 {
		return fmt.Errorf("exactly 1 argument required (handle), got %d", flags.NArg())
	}
	handle := flags.Args()[0]
	if svr.removeHub(handle) {
		ui.PrintSuccess("Detached from hub %s", handle)
		return nil
	}
	return fmt.Errorf("no attached hub with handle %q", handle)
}

// writeHubRows writes one hub's session rows into a shared table
// and returns the number written. Rows use the hub handle in the
// Hub column; local-only columns are "--".
func (s *server) writeHubRows(tw *tabwriter.Writer, handle string) (int, error) {
	hub, ok := s.getHub(handle)
	if !ok {
		return 0, fmt.Errorf("no attached hub with handle %q", handle)
	}
	sessions, err := hub.listSessions()
	if err != nil {
		s.removeHubConn(hub)
		return 0, fmt.Errorf("failed to query hub %s: %w", handle, err)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ID < sessions[j].ID })
	for _, se := range sessions {
		conn := se.RemoteAddr
		if conn == "" {
			conn = "--"
		}
		_, _ = fmt.Fprintf(tw, "\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n",
			se.ID, handle, "--", fmt.Sprintf("%s/%s", se.Arch, se.System), se.Role, se.User,
			truncateHost(se.Hostname), "<-", conn, "--", "--/--", "--")
	}
	return len(sessions), nil
}

// HubsCommand lists attached hubs.
type HubsCommand struct{}

func (c *HubsCommand) Name() string             { return hubsCmd }
func (c *HubsCommand) Description() string      { return hubsDesc }
func (c *HubsCommand) Usage() string            { return hubsUsage }
func (c *HubsCommand) IsRemoteCompletion() bool { return false }
func (c *HubsCommand) Run(ctx *ExecutionContext, args []string) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	flags := pflag.NewFlagSet(hubsCmd, pflag.ContinueOnError)
	flags.SetOutput(ui.Writer())
	interactive := flags.StringP("interactive", "i", "", "Open an interactive SFTP console to a hub by handle")
	flags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n", hubsDesc)
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n\n", hubsUsage)
		flags.PrintDefaults()
		_, _ = fmt.Fprintf(ui.Writer(), "\n")
	}
	if pErr := flags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return pErr
	}
	if len(flags.Args()) > 0 {
		return fmt.Errorf("too many arguments")
	}

	if *interactive != "" {
		return svr.openHubConsole(ui, *interactive)
	}

	hubs := svr.listHubs()
	if len(hubs) == 0 {
		ui.PrintInfo("No hubs attached. Use \"attach\" to connect to one.")
		return nil
	}

	tw := new(tabwriter.Writer)
	tw.Init(ui.Writer(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "\n\tHandle\tURL\t\n")
	_, _ = fmt.Fprintf(tw, "\t------\t---\t\n")
	for _, hub := range hubs {
		_, _ = fmt.Fprintf(tw, "\t%s\t%s\t\n", hub.handle, hub.rawURL)
	}
	_, _ = fmt.Fprintln(tw)
	_ = tw.Flush()
	return nil
}

// openHubConsole starts an interactive SFTP console against the hub host itself
func (s *server) openHubConsole(ui UserInterface, handle string) error {
	sess, err := s.hubConsoleSessionFor(handle)
	if err != nil {
		return err
	}

	sftpCli, sErr := sess.NewSftpClient()
	if sErr != nil {
		return fmt.Errorf("failed to open SFTP to hub %s: %w", handle, sErr)
	}
	defer func() { _ = sftpCli.Close() }()

	console, ok := ui.(*Console)
	if !ok {
		return fmt.Errorf("UI is not a Console")
	}

	opt := SftpConsoleOptions{
		Session:     sess,
		SftpClient:  sftpCli,
		LatestDir:   sess.GetSftpWorkingDir(),
		RemoteInfo:  sess.GetPeerInfo(),
		PromptLabel: fmt.Sprintf("hub:%s", handle),
	}
	s.newSftpConsoleWithInterpreter(console, opt)
	console.setConsoleAutoComplete(s.commandRegistry, s.serverInterpreter)
	return nil
}
