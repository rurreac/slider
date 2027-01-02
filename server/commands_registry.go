package server

import (
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/rurreac/slider/pkg/types"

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

	var (
		showOffline bool
		hubHandleID string
	)
	registryFlags := pflag.NewFlagSet(registryCmd, pflag.ContinueOnError)
	registryFlags.SetOutput(ui.Writer())
	registryFlags.BoolVarP(&showOffline, "all", "a", false, "Include offline hosts")
	registryFlags.StringVarP(&hubHandleID, "hub", "H", "", "Target an attached hub handle instead of the local registry")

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

	// When a hub handle is given, list that remote hub's registry over the
	// attached connection.
	if hubHandleID != "" {
		return runRegistryOnHub(ctx, hubHandleID, showOffline)
	}

	// Local listing requires a local host registry, which only exists with
	// --registry. Without it, point the user at an attached hub.
	if svr.registry == nil {
		ui.PrintWarn("Host registry is disabled; no local host catalog available")
		ui.PrintInfo("Use -H <hub> to list hosts on an attached hub")
		return nil
	}

	// Refresh from live sessions so the catalog reflects current connectivity.
	svr.reconcileRegistry(false)

	entries := svr.registry.list()
	hosts := make([]types.OperatorHostInfo, 0, len(entries))
	for _, e := range entries {
		hosts = append(hosts, types.OperatorHostInfo{
			HostID:    e.HostID,
			Online:    e.Online,
			Arch:      e.Info.Arch,
			System:    e.Info.System,
			User:      e.Info.User,
			Hostname:  e.Info.Hostname,
			CertID:    e.CertID,
			SessionID: e.SessionID,
			LastSeen:  e.LastSeen.Format(time.RFC3339),
		})
	}
	renderRegistryRows(ui, hosts, showOffline, "")
	return nil
}

// runRegistryOnHub lists an attached hub's host registry.
func runRegistryOnHub(ctx *ExecutionContext, handle string, showOffline bool) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	hub, ok := svr.getHub(handle)
	if !ok {
		return fmt.Errorf("no attached hub with handle %q", handle)
	}

	list, err := hub.listHosts()
	if err != nil {
		return err
	}
	if !list.Enabled {
		ui.PrintInfo("Host registry is not enabled on hub %s", handle)
		return nil
	}
	renderRegistryRows(ui, list.Hosts, showOffline, fmt.Sprintf(" on hub %s", handle))
	return nil
}

// renderRegistryRows prints the host table
func renderRegistryRows(ui UserInterface, hosts []types.OperatorHostInfo, showOffline bool, label string) {
	online := 0
	shown := make([]types.OperatorHostInfo, 0, len(hosts))
	for _, h := range hosts {
		if h.Online {
			online++
		} else if !showOffline {
			continue
		}
		shown = append(shown, h)
	}

	if len(shown) > 0 {
		tw := new(tabwriter.Writer)
		tw.Init(ui.Writer(), 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintf(tw, "\n\tHostID\tStatus\tSystem\tUser\tHostname\tCertID\tSession\tLastSeen\t")
		_, _ = fmt.Fprintf(tw, "\n\t------\t------\t------\t----\t--------\t------\t-------\t--------\t\n")
		for _, h := range shown {
			status := "offline"
			sessionID := "--"
			if h.Online {
				status = "online"
				sessionID = fmt.Sprintf("%d", h.SessionID)
			}
			certID := "--"
			if h.CertID != 0 {
				certID = fmt.Sprintf("%d", h.CertID)
			}
			hostname := h.Hostname
			if len(hostname) > 20 {
				hostname = hostname[:20] + "..."
			}
			_, _ = fmt.Fprintf(tw, "\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n",
				h.HostID,
				status,
				fmt.Sprintf("%s/%s", h.Arch, h.System),
				h.User,
				hostname,
				certID,
				sessionID,
				h.LastSeen,
			)
		}
		_, _ = fmt.Fprintln(tw)
		_ = tw.Flush()
	}

	ui.PrintInfo("Hosts%s: %d online, %d total\n", label, online, len(hosts))
}
