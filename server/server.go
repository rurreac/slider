package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/instance/socks"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/sconn"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
)

// sessionTrack keeps track of sessions and clients
type sessionTrack struct {
	SessionCount  int64                                   // Number of Sessions created
	SessionActive int64                                   // Number of Active Sessions
	Sessions      map[int64]*session.BidirectionalSession // Map of Sessions
}

type server struct {
	*slog.Logger
	sshConf               *ssh.ServerConfig
	sessionTrack          *sessionTrack
	sessionTrackMutex     sync.Mutex
	console               Console
	serverInterpreter     *interpreter.Interpreter
	certTrack             *scrypt.CertTrack
	certTrackMutex        sync.Mutex
	certJarFile           string
	authOn                bool
	fingerprint           string
	certSaveOn            bool
	caStoreOn             bool
	keepalive             time.Duration
	urlRedirect           *url.URL
	templatePath          string
	serverHeader          string
	statusCode            int
	serverKey             ssh.Signer
	host                  string
	port                  int
	httpVersion           bool
	httpHealth            bool
	CertificateAuthority  *scrypt.CertificateAuthority
	customProto           string
	commandRegistry       *CommandRegistry
	registry              *hostRegistry // Persisted host catalog (hub mode)
	registryOn            bool
	headless              bool                // Hub mode: operator admin endpoint enabled
	operatorConns         map[string]*hubConn // Attached hubs (operator side)
	operatorConnsMutex    sync.Mutex
	inboundOperators      map[ssh.Conn]*inboundOperator // Connected operators (hub side)
	inboundOperatorsMutex sync.Mutex
	announcedSessions     map[int64]bool                              // Agent sessions whose session_added event has fired
	relayPool             map[remoteRef]*session.BidirectionalSession // Materialized relay-backed sessions
	relayPoolMutex        sync.Mutex
	hubSelfSess           *session.BidirectionalSession // Agent-role session serving the hub host to operators
	hubSelfOnce           sync.Once
	operatorFwds          map[string]*operatorFwd // Reverse forwards owned by operators, keyed by origin token
	operatorFwdsMutex     sync.Mutex
	reverseFwdSeq         int64            // Sequence for reverse-forward origin tokens
	localSocks            LocalSocksServer // Local SOCKS server state
}

// operatorFwd records the operator connection that owns a hub-relayed reverse
// forward, so the agent's returning forwarded channel can be routed back to it.
type operatorFwd struct {
	opConn   ssh.Conn
	targetID int64
	port     uint32 // bound port on the agent (resolved), for cancel cleanup
}

// LocalSocksServer tracks a standalone local SOCKS5 server with embedded mutex
type LocalSocksServer struct {
	mu     sync.Mutex
	server *socks.LocalServer
	port   int
}

func (s *server) NewSSHServer(biSession *session.BidirectionalSession) {
	// Determine underlying connection type
	var netConn net.Conn
	var transportType string
	if biSession.GetWebSocketConn() != nil {
		// WebSocket connection - Websocket Tunnel
		netConn = sconn.WsConnToNetConn(biSession.GetWebSocketConn())
		transportType = "Websocket"
	} else {
		// Raw connection - Relay Tunnel
		netConn = biSession.GetRawConn()
		transportType = "Relay Tunnel"
	}

	if netConn == nil {
		s.ErrorWith("Session has no network connection", slog.F("session_id", biSession.GetID()))
		return
	}

	s.DebugWith(
		"Established connection with client",
		slog.F("session_id", biSession.GetID()),
		slog.F("remote_addr", netConn.RemoteAddr().String()),
	)

	var sshServerConn *ssh.ServerConn
	var newChan <-chan ssh.NewChannel
	var reqChan <-chan *ssh.Request
	var err error

	sshConf := biSession.GetSSHConfig()
	// Disable authentication for listener sessions
	if biSession.GetIsListener() {
		sshConf.NoClientAuth = true
	}

	sshServerConn, newChan, reqChan, err = ssh.NewServerConn(netConn, sshConf)
	if err != nil {
		s.DErrorWith("Failed to create SSH server", slog.F("err", err))
		if biSession.GetNotifier() != nil {
			biSession.GetNotifier() <- err
		}
		return
	}
	biSession.SetSSHServerConn(sshServerConn)

	// Update endpoint instances with the SSH connection
	if biSession.GetShellInstance() != nil {
		biSession.GetShellInstance().SetSSHConn(sshServerConn)
	}
	if biSession.GetSocksInstance() != nil {
		biSession.GetSocksInstance().SetSSHConn(sshServerConn)
	}
	if biSession.GetSSHInstance() != nil {
		biSession.GetSSHInstance().SetSSHConn(sshServerConn)
	}

	// If authentication was enabled and not a listener session, save the client certificate info
	if s.authOn && !biSession.GetIsListener() {
		if certID, cErr := strconv.Atoi(sshServerConn.Permissions.Extensions["cert_id"]); cErr == nil {
			biSession.SetCertInfo(
				int64(certID),
				sshServerConn.Permissions.Extensions["fingerprint"],
			)
		}

	}

	s.DebugWith(
		fmt.Sprintf("Upgraded %s transport to SSH Connection", transportType),
		slog.F("session_id", biSession.GetID()),
		slog.F("host", biSession.GetSSHServerConn().RemoteAddr().String()),
		slog.F("client_version", biSession.GetSSHServerConn().ClientVersion()),
	)

	if biSession.GetNotifier() != nil {
		biSession.GetNotifier() <- nil
	}

	// Handle Keep Alive
	go biSession.KeepAlive(s.keepalive)

	// Install server hooks BEFORE starting channel handlers so relay and
	// operator-forwarded channels can be handed back to the server.
	biSession.SetServerHooks(s)

	// Use centralized channel routing
	// Session handles all SSH protocol channels (shell, exec, sftp, relay, etc.)
	go biSession.HandleIncomingChannels(newChan)

	// Use centralized request handling. Intercept client-info so operators are
	// notified right after peer metadata is populated, and wait for the request
	// loop to drain before returning so dropWebSocketSession cannot overtake it.
	sessionReqs := make(chan *ssh.Request)
	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		defer close(sessionReqs)
		for req := range reqChan {
			if req.Type == conf.SSHRequestClientInfo {
				s.handleSessionClientInfo(biSession, req)
				continue
			}
			sessionReqs <- req
		}
	}()
	go biSession.HandleIncomingRequests(sessionReqs)

	// Block until connection closes
	_ = sshServerConn.Wait()
	<-reqDone
}

// handleSessionClientInfo applies peer info from client-info, broadcasts
// session_added once populated, and replies with server identification.
func (s *server) handleSessionClientInfo(biSession *session.BidirectionalSession, req *ssh.Request) {
	ci := &interpreter.Info{}
	if jErr := json.Unmarshal(req.Payload, ci); jErr != nil {
		s.DErrorWith("Failed to parse Client Info",
			slog.F("session_id", biSession.GetID()),
			slog.F("err", jErr))
		_ = biSession.ReplyConnRequest(req, true, nil)
		return
	}

	biSession.SetPeerInfo(ci.BaseInfo)
	s.notifySessionAdded(biSession)

	localInterp := biSession.GetLocalInterpreter()
	if biSession.GetRole().IsOperator() && localInterp != nil {
		replyInfo := &interpreter.Info{
			BaseInfo: localInterp.BaseInfo,
		}
		interpreterPayload, jErr := json.Marshal(replyInfo)
		if jErr != nil {
			s.DErrorWith("Error marshaling Server Info",
				slog.F("session_id", biSession.GetID()),
				slog.F("err", jErr))
			_ = biSession.ReplyConnRequest(req, true, nil)
		} else {
			_ = biSession.ReplyConnRequest(req, true, interpreterPayload)
		}
		return
	}
	_ = biSession.ReplyConnRequest(req, true, nil)
}

func (s *server) clientVerification(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	fp, fErr := scrypt.GenerateFingerprint(key)
	if fErr != nil {
		return nil, fmt.Errorf("failed to generate fingerprint from public key: %s", fErr)
	}

	if id, ok := scrypt.IsAllowedFingerprint(fp, s.certTrack.Certs); ok {
		s.DebugWith("Authenticated Client", slog.F("addr", conn.RemoteAddr()), slog.F("fingerprint", fp), slog.F("cert_id", id))
		return &ssh.Permissions{
			Extensions: map[string]string{
				"fingerprint": fp,
				"cert_id":     fmt.Sprintf("%d", id),
			},
		}, nil
	}
	s.WarnWith("Rejected client", slog.F("addr", conn.RemoteAddr()), slog.F("fingerprint", fp))

	return nil, fmt.Errorf("client key not authorized")
}

// GetLogger returns the server logger
func (s *server) GetLogger() *slog.Logger {
	return s.Logger
}

// GetInterpreter returns the server interpreter
func (s *server) GetInterpreter() *interpreter.Interpreter {
	return s.serverInterpreter
}

// GetSession retrieves a local session by ID. Hub sessions are resolved
// separately via resolveSessionByHub (with a hub handle).
func (s *server) GetSession(id int) (*session.BidirectionalSession, error) {
	s.sessionTrackMutex.Lock()
	defer s.sessionTrackMutex.Unlock()

	sess, ok := s.sessionTrack.Sessions[int64(id)]
	if !ok {
		return nil, fmt.Errorf("session %d not found", id)
	}
	return sess, nil
}

// GetAllSessions returns all local sessions sorted by ID
func (s *server) GetAllSessions() []*session.BidirectionalSession {
	s.sessionTrackMutex.Lock()
	sessions := make([]*session.BidirectionalSession, 0, len(s.sessionTrack.Sessions))
	for _, sess := range s.sessionTrack.Sessions {
		sessions = append(sessions, sess)
	}
	s.sessionTrackMutex.Unlock()

	// Sort sessions by ID to ensure deterministic order
	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].GetID() < sessions[j].GetID()
	})

	return sessions
}

// registerSession adds a session to server tracking.
func (s *server) registerSession(biSession *session.BidirectionalSession) {
	if biSession == nil {
		return
	}
	s.sessionTrackMutex.Lock()
	if s.sessionTrack == nil {
		s.sessionTrack = &sessionTrack{
			Sessions: make(map[int64]*session.BidirectionalSession),
		}
	}
	s.sessionTrack.Sessions[biSession.GetID()] = biSession
	s.sessionTrack.SessionCount = biSession.GetID()
	s.sessionTrack.SessionActive++
	s.sessionTrackMutex.Unlock()
}

func hasPeerInfo(info interpreter.BaseInfo) bool {
	return info.Hostname != "" || info.User != "" || info.System != ""
}

// dropWebSocketSession removes a session from tracking
func (s *server) dropWebSocketSession(sess *session.BidirectionalSession) {
	if sess == nil {
		return
	}

	id := sess.GetID()
	if id == 0 {
		return
	}

	s.sessionTrackMutex.Lock()
	if s.sessionTrack == nil {
		s.sessionTrackMutex.Unlock()
		return
	}
	_, exists := s.sessionTrack.Sessions[id]
	if !exists {
		s.sessionTrackMutex.Unlock()
		return
	}
	delete(s.sessionTrack.Sessions, id)
	s.sessionTrack.SessionActive--
	wasAnnounced := s.announcedSessions[id]
	delete(s.announcedSessions, id)
	count := s.countOperatorSessionsLocked()
	s.sessionTrackMutex.Unlock()

	if !sess.GetPeerRole().IsOperator() && (wasAnnounced || hasPeerInfo(sess.GetPeerInfo())) {
		s.notifySessionRemoved(id, count)
	}
}

// GetKeepalive returns the keepalive duration in seconds
func (s *server) GetKeepalive() int {
	return int(s.keepalive.Seconds())
}

// isSelfConnection checks if the target host:port matches this server's listen address
// This is used to prevent a server from connecting to itself
func (s *server) isSelfConnection(targetHost, targetPort string) bool {
	// Parse target port
	targetPortInt := 0
	if targetPort != "" {
		_, _ = fmt.Sscanf(targetPort, "%d", &targetPortInt)
	}

	// Check if port matches - if not, it's definitely not us
	if targetPortInt != s.port {
		return false
	}

	// Port matches - now check if host is localhost or matches our listen address
	if targetHost == "localhost" || targetHost == "127.0.0.1" || targetHost == "::1" {
		return true
	}

	// Check if target matches our specific listen address
	if s.host == "" || s.host == "0.0.0.0" || s.host == "::" {
		// We're listening on all interfaces - check if targetHost is a local IP
		return s.isLocalIP(targetHost)
	}

	// Check if target matches our specific listen address
	return targetHost == s.host
}

// isLocalIP checks if the given IP address belongs to a local interface
func (s *server) isLocalIP(ip string) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ipnet.IP.String() == ip {
				return true
			}
		}
	}
	return false
}

// Close closes all inbound operator connections and attached hub connections.
func (s *server) Close() {
	s.closeInboundOperators()
	s.operatorConnsMutex.Lock()
	for _, c := range s.operatorConns {
		c.close()
	}
	s.operatorConns = make(map[string]*hubConn)
	s.operatorConnsMutex.Unlock()
}
