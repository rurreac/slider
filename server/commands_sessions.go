package server

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"slider/pkg/conf"
	"slider/pkg/interpreter"
	"slider/pkg/session"

	"github.com/spf13/pflag"
)

const (
	// Console Sessions Command
	sessionsCmd   = "sessions"
	sessionsDesc  = "Interacts with Client Sessions"
	sessionsUsage = "Usage: sessions [flags]"
)

// SessionsCommand implements the 'sessions' command
type SessionsCommand struct{}

// UnifiedSession represents a normalized local session
type UnifiedSession struct {
	// Identifiers
	UnifiedID int64 // Unique ID for the session
	ActualID  int64 // Session ID as stored on the system that owns the session
	OwnerID   int64 // Parent unified ID for display (0 for direct local connections)
	Role      string
	// System properties
	BaseInfo   interpreter.BaseInfo
	WorkingDir string // Current SFTP working directory (if active)
}

// ResolveUnifiedSessions aggregates local sessions into a single list with Unified IDs
func (s *server) ResolveUnifiedSessions() map[int64]UnifiedSession {
	unifiedMap := make(map[int64]UnifiedSession)

	// Collect and process local sessions
	localSessions := s.GetAllSessions()
	s.collectLocalSessions(unifiedMap, localSessions)

	return unifiedMap
}

// collectLocalSessions processes local sessions
func (s *server) collectLocalSessions(unifiedMap map[int64]UnifiedSession, sessions []*session.BidirectionalSession) {
	for _, sess := range sessions {
		uSess := s.createUnifiedFromLocal(sess)
		unifiedMap[uSess.UnifiedID] = uSess
	}
}

// createUnifiedFromLocal creates a UnifiedSession from a local BidirectionalSession
func (s *server) createUnifiedFromLocal(sess *session.BidirectionalSession) UnifiedSession {
	uSess := UnifiedSession{
		UnifiedID: sess.GetID(),
		ActualID:  sess.GetID(),
		OwnerID:   sess.GetParentSessionID(), // 0 for direct, parent ID for beacon-tunneled
		BaseInfo:  sess.GetPeerInfo(),
	}

	if sess.GetSSHClient() != nil && !sess.GetIsListener() {
		if addr := sess.GetRemoteAddr(); addr != nil {
			uSess.BaseInfo.Hostname = addr.String()
		}
	}

	uSess.Role = sess.GetPeerRole().String()
	uSess.WorkingDir = sess.GetSftpWorkingDir()

	return uSess
}

func (c *SessionsCommand) Name() string             { return sessionsCmd }
func (c *SessionsCommand) Description() string      { return sessionsDesc }
func (c *SessionsCommand) Usage() string            { return sessionsUsage }
func (c *SessionsCommand) IsRemoteCompletion() bool { return false }
func (c *SessionsCommand) Run(ctx *ExecutionContext, args []string) error {
	svr := ctx.getServer()
	ui := ctx.UI()

	var list bool
	sessionsFlags := pflag.NewFlagSet(sessionsCmd, pflag.ContinueOnError)
	sessionsFlags.SetOutput(ui.Writer())

	sInteract := sessionsFlags.IntP("interactive", "i", 0, "Start Interactive Slider Shell on a Session ID")
	sDisconnect := sessionsFlags.IntP("disconnect", "d", 0, "Disconnect Session ID")
	sKill := sessionsFlags.IntP("kill", "k", 0, "Kill Session ID")

	sessionsFlags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "Usage: %s\n\n", sessionsUsage)
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n\n", sessionsDesc)
		sessionsFlags.PrintDefaults()
	}

	if pErr := sessionsFlags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return pErr
	}

	if len(sessionsFlags.Args()) > 0 {
		return fmt.Errorf("too many arguments")
	}

	// Validate mutual exclusion
	changedCount := 0
	if sessionsFlags.Changed("interactive") {
		changedCount++
	}
	if sessionsFlags.Changed("disconnect") {
		changedCount++
	}
	if sessionsFlags.Changed("kill") {
		changedCount++
	}
	if changedCount > 1 {
		return fmt.Errorf("flags --interactive, --disconnect and --kill cannot be used together")
	}

	if len(args) == 0 {
		list = true
	}

	if list {
		// Use resolveSessions to get all local sessions with unified IDs
		unifiedMap := svr.ResolveUnifiedSessions()

		if len(unifiedMap) > 0 {
			var keys []int
			for k := range unifiedMap {
				keys = append(keys, int(k))
			}
			sort.Ints(keys)

			// Build set of sessions that have children (beacons)
			// A session is a beacon if other sessions have it as their OwnerID
			hasChildren := make(map[int64]bool)
			for _, uSess := range unifiedMap {
				if uSess.OwnerID != 0 {
					hasChildren[uSess.OwnerID] = true
				}
			}

			tw := new(tabwriter.Writer)
			tw.Init(ui.Writer(), 0, 4, 2, ' ', 0)
			// Added Role column
			_, _ = fmt.Fprintf(tw, "\n\tID\tOwner\tSystem\tRole\tUser\tHost\tIO\tConnection\tSSH/SFTP\tShell/TLS\tCertID\t")
			_, _ = fmt.Fprintf(tw, "\n\t--\t-----\t------\t----\t----\t----\t--\t----------\t--------\t---------\t------\t\n")

			for _, i := range keys {
				uSess := unifiedMap[int64(i)]

				sshPort := "--"
				shellPort := "--"
				shellTLS := "--"
				certID := "--"
				inOut := "--"
				connection := "--"

				if sess, ok := svr.sessionTrack.Sessions[uSess.ActualID]; ok {
					if sess.GetSSHInstance().IsEnabled() {
						if port, pErr := sess.GetSSHInstance().GetEndpointPort(); pErr == nil {
							sshPort = fmt.Sprintf("%d", port)
						}
					}
					if sess.GetShellInstance().IsEnabled() {
						if port, pErr := sess.GetShellInstance().GetEndpointPort(); pErr == nil {
							shellPort = fmt.Sprintf("%d", port)
						}
						shellTLS = "off"
						if sess.GetShellInstance().IsTLSOn() {
							shellTLS = "on"
						}
					}
					certIDVal, _ := sess.GetCertInfo()
					if svr.authOn && certIDVal != 0 {
						certID = fmt.Sprintf("%d", certIDVal)
					}
					inOut = "<-"
					if sess.GetRole().IsConnector() {
						inOut = "->"
					}
					if addr := sess.GetRemoteAddr(); addr != nil {
						connection = addr.String()
					}
				}

				ownerStr := "LOCAL"
				if uSess.OwnerID != 0 {
					ownerStr = fmt.Sprintf("%d", uSess.OwnerID)
				}

				// Truncate host if needed
				hostname := uSess.BaseInfo.Hostname
				if len(hostname) > 15 {
					hostname = hostname[:15] + "..."
				}

				// Build role display
				roleDisplay := uSess.Role
				if hasChildren[uSess.UnifiedID] {
					// Beacon
					roleDisplay += "·B"
				}

				_, _ = fmt.Fprintf(tw, "\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n",
					uSess.UnifiedID,
					ownerStr,
					fmt.Sprintf("%s/%s", uSess.BaseInfo.Arch, uSess.BaseInfo.System),
					roleDisplay,
					uSess.BaseInfo.User,
					hostname,
					inOut,
					connection,
					sshPort,
					fmt.Sprintf("%s/%s", shellPort, shellTLS),
					certID,
				)
			}
			_, _ = fmt.Fprintln(tw)
			_ = tw.Flush()
		}
		ui.PrintInfo("Active sessions: %d\n", svr.sessionTrack.SessionActive)
		return nil
	}

	if *sDisconnect != 0 {
		sess, sessErr := svr.GetSession(*sDisconnect)
		if sessErr != nil {
			return fmt.Errorf("unknown session ID %d", *sDisconnect)
		}
		if cErr := sess.GetWebSocketConn().Close(); cErr != nil {
			return fmt.Errorf("failed to close connection to session ID %d: %w", sess.GetID(), cErr)
		}
		ui.PrintSuccess("Closed connection to Session ID %d", sess.GetID())
		return nil
	}

	if *sKill != 0 {
		sess, sessErr := svr.GetSession(*sKill)
		if sessErr != nil {
			return fmt.Errorf("unknown session ID %d", *sKill)
		}
		var err error
		if _, _, err = sess.SendRequest(
			conf.SSHRequestShutdown,
			true,
			nil,
		); err != nil {
			return fmt.Errorf("client did not answer properly to the request: %w", err)
		}
		ui.PrintSuccess("SessionID %d terminated gracefully", *sKill)

		return nil
	}

	if *sInteract != 0 {
		unifiedMap := svr.ResolveUnifiedSessions()
		uSess, ok := unifiedMap[int64(*sInteract)]
		if !ok {
			return fmt.Errorf("session %d not found", *sInteract)
		}

		if strings.HasPrefix(uSess.Role, "operator") {
			return fmt.Errorf("interactive session not allowed against operator roles")
		}

		sess, sessErr := svr.GetSession(int(uSess.ActualID))
		if sessErr != nil {
			return fmt.Errorf("session %d not found", uSess.ActualID)
		}

		sftpCli, sErr := sess.NewSftpClient()
		if sErr != nil {
			return fmt.Errorf("failed to create SFTP client: %w", sErr)
		}
		defer func() { _ = sftpCli.Close() }()

		console, ok := ui.(*Console)
		if !ok {
			return fmt.Errorf("UI is not a Console")
		}

		// Use LatestDir from the unified session for directory persistence
		opt := SftpConsoleOptions{
			Session:    sess,
			SftpClient: sftpCli,
			LatestDir:  uSess.WorkingDir,
			RemoteInfo: sess.GetPeerInfo(),
		}
		svr.newSftpConsoleWithInterpreter(console, opt)
		console.setConsoleAutoComplete(svr.commandRegistry, svr.serverInterpreter)
	}

	return nil
}
