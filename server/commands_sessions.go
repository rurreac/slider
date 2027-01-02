package server

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"text/tabwriter"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/session"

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

// ResolveUnifiedSessions aggregates local sessions into a map keyed by ID.
// Hub sessions are addressed separately via the --hub flag; they
// keep their native IDs and are not folded into this local map.
func (s *server) ResolveUnifiedSessions() map[int64]UnifiedSession {
	unifiedMap := make(map[int64]UnifiedSession)
	s.collectLocalSessions(unifiedMap, s.GetAllSessions())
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
		OwnerID:   sess.GetParentSessionID(), // 0 for direct, parent ID for relay-tunneled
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
	sHub := sessionsFlags.StringP("hub", "H", "", "Target a hub handle")
	sLocalOnly := sessionsFlags.BoolP("local", "l", false, "List only local sessions")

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
	mutuallyExclusiveFlags := []string{"interactive", "disconnect", "kill"}
	changedCount := 0
	for _, flagName := range mutuallyExclusiveFlags {
		if sessionsFlags.Changed(flagName) {
			changedCount++
		}
	}
	if changedCount > 1 {
		return fmt.Errorf("flags --interactive, --disconnect and --kill cannot be used together")
	}
	if sessionsFlags.Changed("hub") && sessionsFlags.Changed("local") {
		return fmt.Errorf("flags --hub and --local cannot be used together")
	}

	// No action flag (-i/-d/-k) means "list".
	if changedCount == 0 {
		list = true
	}

	if list {
		// Build the table into a buffer so the header is only emitted when there
		// is at least one session to show.
		var buf bytes.Buffer
		tw := new(tabwriter.Writer)
		tw.Init(&buf, 0, 4, 2, ' ', 0)
		writeSessionsHeader(tw)

		var warnings []string
		localCount, remoteCount := 0, 0

		if *sHub != "" {
			// A specific hub only.
			n, err := svr.writeHubRows(tw, *sHub)
			if err != nil {
				return err
			}
			remoteCount = n
		} else {
			localCount = svr.writeLocalRows(tw)
			if !*sLocalOnly {
				for _, hub := range svr.listHubs() {
					n, cErr := svr.writeHubRows(tw, hub.handle)
					if cErr != nil {
						warnings = append(warnings, fmt.Sprintf("hub %s: %v", hub.handle, cErr))
						continue
					}
					remoteCount += n
				}
			}
		}
		_, _ = fmt.Fprintln(tw)
		_ = tw.Flush()

		for _, w := range warnings {
			ui.PrintWarn("%s", w)
		}

		if localCount+remoteCount > 0 {
			_, _ = ui.Writer().Write(buf.Bytes())
		}

		ui.PrintInfo("Active sessions: %d (local: %d, remote: %d)", localCount+remoteCount, localCount, remoteCount)

		return nil
	}

	if *sDisconnect != 0 {
		if *sHub != "" {
			return fmt.Errorf("disconnect is not supported for hub sessions")
		}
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
		if *sHub != "" {
			return fmt.Errorf("kill is not supported for hub sessions")
		}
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
		sess, sessErr := svr.resolveSessionByHub(*sHub, int64(*sInteract))
		if sessErr != nil {
			return sessErr
		}
		if sess.GetPeerRole().IsOperator() {
			return fmt.Errorf("interactive session not allowed against operator roles")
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

		opt := SftpConsoleOptions{
			Session:    sess,
			SftpClient: sftpCli,
			LatestDir:  sess.GetSftpWorkingDir(),
			RemoteInfo: sess.GetPeerInfo(),
		}

		if *sHub != "" {
			opt.PromptLabel = fmt.Sprintf("hub:%s:S%d", *sHub, *sInteract)
		}
		svr.newSftpConsoleWithInterpreter(console, opt)
		console.setConsoleAutoComplete(svr.commandRegistry, svr.serverInterpreter)
	}

	return nil
}

// writeSessionsHeader writes the single session table header. Local and
// hub rows share it; the Hub column is "--" for local sessions
// and the hub handle for remote ones.
func writeSessionsHeader(tw *tabwriter.Writer) {
	_, _ = fmt.Fprintf(tw, "\n\tID\tHub\tOwner\tSystem\tRole\tUser\tHost\tIO\tConnection\tSSH/SFTP\tShell/TLS\tCertID\t\n")
	_, _ = fmt.Fprintf(tw, "\t--\t-----------\t-----\t------\t----\t----\t----\t--\t----------\t--------\t---------\t------\t\n")
}

// truncateHost shortens long host strings for table display.
func truncateHost(h string) string {
	if len(h) > 15 {
		return h[:15] + "..."
	}
	return h
}

// writeLocalRows writes the local session rows into a shared table and returns
// the number written. The Hub column is "--" for local sessions.
func (s *server) writeLocalRows(tw *tabwriter.Writer) int {
	unifiedMap := s.ResolveUnifiedSessions()

	keys := make([]int, 0, len(unifiedMap))
	for k := range unifiedMap {
		keys = append(keys, int(k))
	}
	sort.Ints(keys)

	hasChildren := make(map[int64]bool)
	for _, u := range unifiedMap {
		if u.OwnerID != 0 {
			hasChildren[u.OwnerID] = true
		}
	}

	for _, i := range keys {
		uSess := unifiedMap[int64(i)]
		sshPort, shellPort, shellTLS, certID := "--", "--", "--", "--"
		inOut, connection := "--", "--"
		if sess, ok := s.sessionTrack.Sessions[uSess.ActualID]; ok {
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
			if certIDVal, _ := sess.GetCertInfo(); s.authOn && certIDVal != 0 {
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
		role := uSess.Role
		if hasChildren[uSess.UnifiedID] {
			role += "·R"
		}
		_, _ = fmt.Fprintf(tw, "\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n",
			uSess.UnifiedID,
			"--", // Hub: local
			ownerStr,
			fmt.Sprintf("%s/%s", uSess.BaseInfo.Arch, uSess.BaseInfo.System),
			role,
			uSess.BaseInfo.User,
			truncateHost(uSess.BaseInfo.Hostname),
			inOut,
			connection,
			sshPort,
			fmt.Sprintf("%s/%s", shellPort, shellTLS),
			certID,
		)
	}
	return len(unifiedMap)
}
