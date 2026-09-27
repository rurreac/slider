package session

import (
	"net"
	"slider/pkg/instance"
	"slider/pkg/interpreter"
	"slider/pkg/slog"
	"slider/pkg/types"
	"sync"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

// BidirectionalSession represents a session that can act as client or server.
// This single type replaces both client.Session and server.Session.
type BidirectionalSession struct {
	// Core Identity
	logger    *slog.Logger
	sessionID int64
	role      Role
	peerRole  Role

	// Network Connections / WebSocket Connection are mutually exclusive
	wsConn  *websocket.Conn // WebSocket underlying connection
	rawConn net.Conn        // Raw underlying Relay connection

	// SSH Connections - exactly one will be set based on role:
	// - AgentRole/OperatorRole (Initiator): sshClient is set
	// - OperatorRole/AgentRole (Acceptor): sshServerConn is set
	sshClient     *ssh.Client       // When acting as SSH client
	sshServerConn *ssh.ServerConn   // When acting as SSH server
	sshConfig     *ssh.ServerConfig // Server configuration (Acceptor roles only)

	// relayOpener, when set, overrides the SSH connection for opening channels:
	// the session is relay-backed (control panel) and its channels are forwarded
	// to a hub-owned agent. See channelOpener().
	relayOpener instance.ChannelOpener

	// Session State
	localInterpreter *interpreter.Interpreter // Host system info for local process execution
	peerBaseInfo     interpreter.BaseInfo     // Remote system info received from peer
	peerIdentity     string                   // Peer server identity (fingerprint:port) for loop detection
	initTermSize     types.TermDimensions
	isListener       bool  // Whether this session is to/from a listener client
	useAltShell      bool  // Whether to use the alternate shell for execution
	parentSessionID  int64 // Session ID of the relay that tunneled this connection (0 if direct)

	// Channel tracking
	channels      []ssh.Channel
	channelsMutex sync.RWMutex

	// Lifecycle Management
	KeepAliveChan chan bool
	keepAliveOn   bool
	Disconnect    chan bool // Exported for compatibility
	active        bool
	sessionMutex  sync.Mutex

	// Features State

	// Port Forwarding (used in AgentRole)
	revPortFwdMap map[uint32]*RevPortControl
	fwdMutex      sync.RWMutex

	// Endpoint Instances (OperatorRole, AgentRole)
	socksInstance *instance.Config
	sshInstance   *instance.Config
	shellInstance *instance.Config

	// Application Extensions
	// Router handles application-specific channels (e.g., slider-relay)
	router ApplicationRouter
	// ApplicationServer provides access to server-level operations
	applicationServer ApplicationServer

	// SFTP State
	sftpHistory    *CustomHistory // Save history within the session
	sftpWorkingDir string         // Save Working dir for the next run

	// Server-specific metadata
	hostIP     string
	certInfo   certInfo
	notifier   chan error
	serverAddr string // For client role
}

// GetID returns the session ID
func (s *BidirectionalSession) GetID() int64 {
	return s.sessionID
}

// GetRole returns the session role
func (s *BidirectionalSession) GetRole() Role {
	return s.role
}

// SetRole updates the session role
func (s *BidirectionalSession) SetRole(role Role) {
	s.role = role
}

// GetPeerRole returns the role of the peer
func (s *BidirectionalSession) GetPeerRole() Role {
	return s.peerRole
}

// SetPeerRole updates the peer role
func (s *BidirectionalSession) SetPeerRole(role Role) {
	s.peerRole = role
}

// GetLogger returns the session logger
func (s *BidirectionalSession) GetLogger() *slog.Logger {
	return s.logger
}

// GetHostIP returns the session host IP
func (s *BidirectionalSession) GetHostIP() string {
	return s.hostIP
}

// IsActive returns whether the session is active
func (s *BidirectionalSession) IsActive() bool {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	return s.active
}

// GetIsListener returns whether this is a listener session
func (s *BidirectionalSession) GetIsListener() bool {
	return s.isListener
}

// SetIsListener sets whether this is a listener session
func (s *BidirectionalSession) SetIsListener(isListener bool) {
	s.isListener = isListener
}

// SetRouter sets the channel router for application-specific channels
func (s *BidirectionalSession) SetRouter(router ApplicationRouter) {
	s.sessionMutex.Lock()
	s.router = router
	s.sessionMutex.Unlock()
}

// GetRouter returns the channel router
func (s *BidirectionalSession) GetRouter() ApplicationRouter {
	return s.router
}

// SetApplicationServer sets the application server for channel/request delegation
func (s *BidirectionalSession) SetApplicationServer(server ApplicationServer) {
	s.sessionMutex.Lock()
	s.applicationServer = server
	s.sessionMutex.Unlock()
}

// GetApplicationServer returns the application server
func (s *BidirectionalSession) GetApplicationServer() ApplicationServer {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	return s.applicationServer
}

// GetSSHConn returns the SSH connection (abstracted)
func (s *BidirectionalSession) GetSSHConn() ssh.Conn {
	if s.sshClient != nil {
		return s.sshClient.Conn
	}
	return s.sshServerConn
}

// channelOpener returns the opener used to open channels toward the peer. It is
// the single seam that makes a relay-backed (control-panel) session behave like a
// local one: for such a session it returns the relay, which forwards each channel
// to the hub-owned agent; otherwise it returns the real SSH connection.
// All channel opens in this package must go through this accessor.
func (s *BidirectionalSession) channelOpener() instance.ChannelOpener {
	if s.relayOpener != nil {
		return s.relayOpener
	}
	if s.sshClient != nil {
		return s.sshClient.Conn
	}
	if s.sshServerConn != nil {
		return s.sshServerConn
	}
	return nil
}

// GetSSHClient returns the SSH client (Initiator roles only)
func (s *BidirectionalSession) GetSSHClient() *ssh.Client {
	return s.sshClient
}

// GetWebSocketConn returns the WebSocket connection
func (s *BidirectionalSession) GetWebSocketConn() *websocket.Conn {
	return s.wsConn
}

// GetRawConn returns the raw connection
func (s *BidirectionalSession) GetRawConn() net.Conn {
	return s.rawConn
}

// SetRawConn sets the raw connection
func (s *BidirectionalSession) SetRawConn(conn net.Conn) {
	s.rawConn = conn
}

// GetRemoteAddr returns the network address of the connected peer
// Handles both WebSocket and Raw Relay connections
func (s *BidirectionalSession) GetRemoteAddr() net.Addr {
	if s.wsConn != nil {
		return s.wsConn.RemoteAddr()
	}
	if s.rawConn != nil {
		return s.rawConn.RemoteAddr()
	}
	return nil
}

// GetPeerInfo returns the remote session (peer) interpreter info
func (s *BidirectionalSession) GetPeerInfo() interpreter.BaseInfo {
	return s.peerBaseInfo
}

// SetPeerInfo sets the remote session (peer) interpreter info
func (s *BidirectionalSession) SetPeerInfo(baseInfo interpreter.BaseInfo) {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	s.peerBaseInfo = baseInfo
}

// GetLocalInterpreter returns the host (local) interpreter info
func (s *BidirectionalSession) GetLocalInterpreter() *interpreter.Interpreter {
	return s.localInterpreter
}

// GetPeerIdentity returns the peer server's identity (fingerprint:port)
func (s *BidirectionalSession) GetPeerIdentity() string {
	return s.peerIdentity
}

// SetPeerIdentity sets the peer server's identity (fingerprint:port)
func (s *BidirectionalSession) SetPeerIdentity(identity string) {
	s.peerIdentity = identity
}

// SetInitTermSize sets the initial terminal size
func (s *BidirectionalSession) SetInitTermSize(size types.TermDimensions) {
	s.sessionMutex.Lock()
	s.initTermSize = size
	s.sessionMutex.Unlock()
}

// GetInitTermSize gets the initial terminal size
func (s *BidirectionalSession) GetInitTermSize() types.TermDimensions {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	return s.initTermSize
}

// SetUseAltShell sets whether to use the alternate shell
func (s *BidirectionalSession) SetUseAltShell(useAlt bool) {
	s.sessionMutex.Lock()
	s.useAltShell = useAlt
	s.sessionMutex.Unlock()
}

// GetUseAltShell returns whether to use the alternate shell
func (s *BidirectionalSession) GetUseAltShell() bool {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	return s.useAltShell
}

// IsPtyOn returns whether PTY is enabled on the peer system
func (s *BidirectionalSession) IsPtyOn() bool {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	return s.peerBaseInfo.PtyOn
}

// AddChannel registers a channel with the session
func (s *BidirectionalSession) AddChannel(ch ssh.Channel) {
	s.channelsMutex.Lock()
	defer s.channelsMutex.Unlock()
	s.channels = append(s.channels, ch)
}

// GetChannels returns all registered channels
func (s *BidirectionalSession) GetChannels() []ssh.Channel {
	s.channelsMutex.RLock()
	defer s.channelsMutex.RUnlock()

	result := make([]ssh.Channel, len(s.channels))
	copy(result, s.channels)
	return result
}

// GetCertInfo returns certificate information
func (s *BidirectionalSession) GetCertInfo() (id int64, fingerprint string) {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	return s.certInfo.id, s.certInfo.fingerprint
}

// GetParentSessionID returns the session ID of the relay that tunneled this connection
// Returns 0 for direct connections
func (s *BidirectionalSession) GetParentSessionID() int64 {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	return s.parentSessionID
}

// SetParentSessionID sets the parent session ID for relay-tunneled connections
func (s *BidirectionalSession) SetParentSessionID(parentID int64) {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()
	s.parentSessionID = parentID
}
