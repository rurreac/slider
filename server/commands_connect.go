package server

import (
	"errors"
	"fmt"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/listener"
	"github.com/rurreac/slider/pkg/types"
	"time"

	"github.com/spf13/pflag"
)

const (
	// Console Connect Command
	connectCmd   = "connect"
	connectDesc  = "Establishes a connection to a Client"
	connectUsage = "Usage: connect [flags] <host_address:port>"
)

// ConnectCommand implements the 'connect' command
type ConnectCommand struct{}

func (c *ConnectCommand) Name() string             { return connectCmd }
func (c *ConnectCommand) Description() string      { return connectDesc }
func (c *ConnectCommand) Usage() string            { return connectUsage }
func (c *ConnectCommand) IsRemoteCompletion() bool { return false }
func (c *ConnectCommand) Run(ctx *ExecutionContext, args []string) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	connectFlags := pflag.NewFlagSet(connectCmd, pflag.ContinueOnError)
	connectFlags.SetOutput(ui.Writer())

	cCert := connectFlags.Int64P("cert-id", "i", 0, "Specify certID for SSH key authentication")
	cDNS := connectFlags.StringP("dns", "d", "", "Use custom DNS resolver")
	cProto := connectFlags.StringP("proto", "p", conf.Proto, "Use custom proto")
	cTlsCert := connectFlags.StringP("tls-cert", "t", "", "Use custom client TLS certificate")
	cTlsKey := connectFlags.StringP("tls-key", "k", "", "Use custom client TLS key")
	cHub := connectFlags.StringP("hub", "H", "", "Target an attached hub handle instead of the local hub")

	connectFlags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n", connectDesc)
		_, _ = fmt.Fprintf(ui.Writer(), "Usage: %s\n\n", connectUsage)
		connectFlags.PrintDefaults()
		_, _ = fmt.Fprintf(ui.Writer(), "\n")
	}

	if pErr := connectFlags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return pErr
	}

	// Validate exact args
	if connectFlags.NArg() != 1 {
		return fmt.Errorf("exactly 1 argument(s) required, got %d", connectFlags.NArg())
	}

	clientURL := connectFlags.Args()[0]
	cu, uErr := listener.ResolveURL(clientURL)
	if uErr != nil {
		return fmt.Errorf("failed to resolve URL: %w", uErr)
	}

	// --hub targets an attached hub: instruct it to dial the listener itself,
	// instead of connecting from the local hub.
	if *cHub != "" {
		return runConnectOnHub(ctx, *cHub, types.OperatorConnectRequest{
			URL:     cu.String(),
			CertID:  *cCert,
			DNS:     *cDNS,
			Proto:   *cProto,
			TLSCert: *cTlsCert,
			TLSKey:  *cTlsKey,
		})
	}

	// Servers always connect to a listening client as operator
	operation := conf.OperationGateway

	ui.PrintInfo("Establishing Connection to %s (Timeout: %s)", cu.String(), conf.Timeout)

	notifier := make(chan error, 1)
	ticker := time.NewTicker(conf.ConnectTickerInterval)
	defer ticker.Stop()
	timeout := time.After(conf.Timeout)

	go svr.newConnector(cu, notifier, *cCert, *cDNS, *cProto, *cTlsCert, *cTlsKey, operation)

	for {
		// Priority check: always check notifier first
		select {
		case err := <-notifier:
			if err != nil {
				return fmt.Errorf("connection failed: %w", err)
			}
			ui.PrintSuccess("Connection established")
			return nil
		default:
			// Non-blocking, fall through to ticker/timeout
		}

		// Then check ticker and timeout
		select {
		case <-ticker.C:
			ui.FlatPrintf(".")
		case <-timeout:
			return fmt.Errorf("connection timeout")
		}
	}
}

// runConnectOnHub instructs an attached hub to connect to a listening client,
// so an operator can drive a remote hub's "connect" by handle.
func runConnectOnHub(ctx *ExecutionContext, handle string, r types.OperatorConnectRequest) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	hub, ok := svr.getHub(handle)
	if !ok {
		return fmt.Errorf("no attached hub with handle %q", handle)
	}

	ui.PrintInfo("Instructing hub %s to connect to %s (Timeout: %s)", handle, r.URL, conf.Timeout)
	if err := hub.connectListener(r); err != nil {
		return fmt.Errorf("connection failed: %w", err)
	}
	ui.PrintSuccess("Connection established on hub %s", handle)
	return nil
}
