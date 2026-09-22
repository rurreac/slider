package server

import (
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/spf13/pflag"
)

const (
	// Console Registry Command
	registryCmd   = "registry"
	registryDesc  = "Lists Clients tracked in the persisted host registry"
	registryUsage = "Usage: registry [flags]"
)

// RegistryCommand implements the read-only 'registry' command. It shows the host
// catalog: clients that have connected, whether they are currently online, and
// when they were last seen. Attaching is done from the live view with
// 'sessions -i <id>'.
type RegistryCommand struct{}

func (c *RegistryCommand) Name() string             { return registryCmd }
func (c *RegistryCommand) Description() string      { return registryDesc }
func (c *RegistryCommand) Usage() string            { return registryUsage }
func (c *RegistryCommand) IsRemoteCompletion() bool { return false }

func (c *RegistryCommand) Run(ctx *ExecutionContext, args []string) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	if svr.registry == nil {
		return fmt.Errorf("host registry is not enabled (start the server with --registry)")
	}

	var showOffline bool
	registryFlags := pflag.NewFlagSet(registryCmd, pflag.ContinueOnError)
	registryFlags.SetOutput(ui.Writer())
	registryFlags.BoolVarP(&showOffline, "all", "a", false, "Include offline hosts")

	registryFlags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "Usage: %s\n\n", registryUsage)
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n\n", registryDesc)
		registryFlags.PrintDefaults()
	}

	if pErr := registryFlags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return pErr
	}
	if len(registryFlags.Args()) > 0 {
		return fmt.Errorf("too many arguments")
	}

	// Refresh from live sessions so the catalog reflects current connectivity.
	svr.reconcileRegistry(false)

	entries := svr.registry.list()

	online := 0
	tw := new(tabwriter.Writer)
	tw.Init(ui.Writer(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "\n\tHostID\tStatus\tSystem\tUser\tHostname\tCertID\tSession\tLastSeen\t")
	_, _ = fmt.Fprintf(tw, "\n\t------\t------\t------\t----\t--------\t------\t-------\t--------\t\n")

	for _, e := range entries {
		if e.Online {
			online++
		} else if !showOffline {
			continue
		}

		status := "offline"
		sessionID := "--"
		if e.Online {
			status = "online"
			sessionID = fmt.Sprintf("%d", e.SessionID)
		}
		certID := "--"
		if e.CertID != 0 {
			certID = fmt.Sprintf("%d", e.CertID)
		}
		hostname := e.Info.Hostname
		if len(hostname) > 20 {
			hostname = hostname[:20] + "..."
		}

		_, _ = fmt.Fprintf(tw, "\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n",
			e.HostID,
			status,
			fmt.Sprintf("%s/%s", e.Info.Arch, e.Info.System),
			e.Info.User,
			hostname,
			certID,
			sessionID,
			e.LastSeen.Format(time.RFC3339),
		)
	}
	_, _ = fmt.Fprintln(tw)
	_ = tw.Flush()

	ui.PrintInfo("Hosts: %d online, %d total\n", online, len(entries))
	return nil
}
