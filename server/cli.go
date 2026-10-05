package server

import (
	"os"
	"time"

	"slider/pkg/conf"

	"github.com/spf13/cobra"
)

// NewCommand creates the server cobra command.
func NewCommand() *cobra.Command {
	return newServerCommand("server", "Runs a Slider Server instance",
		`Creates a new Slider Server instance and waits for
incoming Slider Client connections on the defined port.

Interaction with Slider Clients can be performed through
its integrated Console by pressing CTR^C at any time.`, false)
}

// NewHubCommand creates the hub cobra command: a Server preset that always runs
// with authentication, CA store, colorless logs, headless mode and the host
// registry enabled. Those presets are not exposed as flags; every other Server
// flag remains available.
func NewHubCommand() *cobra.Command {
	return newServerCommand("hub", "Runs a Slider Server preset as a hub",
		`Runs a Slider Server preset as a hub: TLS, authentication, CA store, headless mode,
host registry, etc. are always enabled and cannot be changed here.
Every other Server flag remains available.

Because a hub serves TLS, --listener-cert and --listener-key are
required; use the "cert" command to issue them. `, true)
}

// NewConsoleCommand creates the console cobra command: a Server shortcut with
// "the server part" removed. It opens no listener and serves no clients; it
// drops straight into the Slider Console, from which the operator attaches to
// hubs ("attach <hub_url>") to control their sessions.
func NewConsoleCommand() *cobra.Command {
	var (
		verbose   string
		colorless bool
		jsonLog   bool
		callerLog bool
	)

	cmd := &cobra.Command{
		Use:   "console",
		Short: "Runs a standalone Slider Console",
		Long: `Runs a standalone Slider Console: a Server shortcut without the server part.

No listener is opened and no Client connections are served. The Console starts
immediately; use the "attach" command to connect to one or more hubs and control
their sessions.`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			RunConsole(&Config{
				Verbose:   verbose,
				Colorless: colorless,
				JsonLog:   jsonLog,
				CallerLog: callerLog,
			})
			return nil
		},
	}

	cmd.Flags().StringVar(&verbose, "verbose", "info", "Adds verbosity [debug|info|warn|error|off]")
	cmd.Flags().BoolVar(&colorless, "colorless", false, "Disables logging colors")
	cmd.Flags().BoolVar(&jsonLog, "json-log", false, "Enables JSON formatted logging")
	if conf.Version == "development" {
		cmd.Flags().BoolVar(&callerLog, "caller-log", false, "Display caller information in logs")
	}

	return cmd
}

// newServerCommand builds the server command. Allows a hub preset.
func newServerCommand(use, short, long string, hub bool) *cobra.Command {
	var (
		verbose        string
		address        string
		port           int
		keepalive      time.Duration
		colorless      bool
		auth           bool
		certJarFile    string
		caStore        bool
		caStorePath    string
		templatePath   string
		serverHeader   string
		httpRedirect   string
		statusCode     int
		httpVersion    bool
		httpHealth     bool
		customProto    string
		listenerCert   string
		listenerKey    string
		listenerCA     string
		jsonLog        bool
		callerLog      bool
		headless       bool
		httpConsole    bool
		registry       bool
		registryPath   string
		registryExpiry time.Duration
	)

	if hub {
		auth = true
		caStore = true
		colorless = true
		headless = true
		registry = true
	}

	cmd := &cobra.Command{
		Use:          use,
		Short:        short,
		Long:         long,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Build configuration from flags
			cfg := &Config{
				Verbose:        verbose,
				Address:        address,
				Port:           port,
				Keepalive:      keepalive,
				Colorless:      colorless,
				Auth:           auth,
				CertJarFile:    certJarFile,
				CaStore:        caStore,
				CaStorePath:    caStorePath,
				TemplatePath:   templatePath,
				ServerHeader:   serverHeader,
				HttpRedirect:   httpRedirect,
				StatusCode:     statusCode,
				HttpVersion:    httpVersion,
				HttpHealth:     httpHealth,
				CustomProto:    customProto,
				ListenerCert:   listenerCert,
				ListenerKey:    listenerKey,
				ListenerCA:     listenerCA,
				JsonLog:        jsonLog,
				CallerLog:      callerLog,
				Headless:       headless,
				HttpConsole:    httpConsole,
				Registry:       registry,
				RegistryPath:   registryPath,
				RegistryExpiry: registryExpiry,
			}

			// Call the RunServer function
			RunServer(cfg)
			return nil
		},
	}

	// Define flags
	cmd.Flags().StringVar(&verbose, "verbose", "info", "Adds verbosity [debug|info|warn|error|off]")
	cmd.Flags().StringVar(&address, "address", "0.0.0.0", "Server will bind to this address")
	cmd.Flags().IntVar(&port, "port", 8080, "port where Server will listen")
	cmd.Flags().DurationVar(&keepalive, "keepalive", conf.Keepalive, "Sets keepalive interval vs Clients")
	cmd.Flags().StringVar(&certJarFile, "certs", "", "Path of a valid slider-certs json file")
	cmd.Flags().StringVar(&caStorePath, "ca-store-path", "", "Path for reading and/or storing a Server JSON")
	cmd.Flags().StringVar(&templatePath, "http-template", "", "Path of a default file to serve")
	cmd.Flags().StringVar(&serverHeader, "http-server-header", "", "Sets a server header value")
	cmd.Flags().StringVar(&httpRedirect, "http-redirect", "", "Redirects incoming HTTP to given URL")
	cmd.Flags().IntVar(&statusCode, "http-status-code", 200, "Status code [200|301|302|400|401|403|500|502|503]")
	cmd.Flags().BoolVar(&httpVersion, "http-version", false, "Enables /version HTTP path")
	cmd.Flags().BoolVar(&httpHealth, "http-health", false, "Enables /health HTTP path")
	cmd.Flags().StringVar(&customProto, "proto", conf.Proto, "Set your own proto string")
	cmd.Flags().StringVar(&listenerCert, "listener-cert", "", "Certificate for SSL listener")
	cmd.Flags().StringVar(&listenerKey, "listener-key", "", "Key for SSL listener")
	cmd.Flags().StringVar(&listenerCA, "listener-ca", "", "CA for verifying client certificates")
	cmd.Flags().BoolVar(&httpConsole, "http-console", false, "Enables /console HTTP endpoint")
	cmd.Flags().StringVar(&registryPath, "registry-path", "", "Path for reading and/or storing the host registry")
	cmd.Flags().DurationVar(&registryExpiry, "registry-expiry", registryDefaultExpiry, "Prune hosts not seen within this duration (0 disables)")
	cmd.Flags().BoolVar(&jsonLog, "json-log", false, "Enables JSON formatted logging")
	if conf.Version == "development" {
		cmd.Flags().BoolVar(&callerLog, "caller-log", false, "Display caller information in logs")
	}

	// The preset flags are hidden and forced on for the hub
	if !hub {
		cmd.Flags().BoolVar(&colorless, "colorless", false, "Disables logging colors")
		cmd.Flags().BoolVar(&auth, "auth", false, "Requires authentication throughout the server")
		cmd.Flags().BoolVar(&caStore, "ca-store", false, "Store Server JSON with key and CA for later use")
		cmd.Flags().BoolVar(&headless, "headless", false, "Disables the internal console (CTR^C) and enables the Websocket Console")
		cmd.Flags().BoolVar(&registry, "registry", false, "Tracks connected Clients in a persisted host registry")
	}

	// Mark flag dependencies
	cmd.MarkFlagsRequiredTogether("listener-cert", "listener-key")
	if listenerCA != "" {
		cmd.MarkFlagsRequiredTogether("listener-ca", "listener-cert", "listener-key")
	}

	// A hub must serve TLS
	if hub {
		_ = cmd.MarkFlagRequired("listener-cert")
		_ = cmd.MarkFlagRequired("listener-key")
	}

	return cmd
}

// RunStandalone executes the server command directly (for standalone server binary)
func RunStandalone() {
	cmd := NewCommand()
	cmd.Use = "slider-server"

	// Add version subcommand
	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Shows Binary Build info",
		Run: func(cmd *cobra.Command, args []string) {
			conf.PrintVersion()
		},
	}
	cmd.AddCommand(versionCmd)

	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}
