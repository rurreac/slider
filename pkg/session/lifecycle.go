package session

import (
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/instance"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"
	"sync/atomic"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

var (
	sessionCounter int64 // Global session counter
	activeCount    int64 // Active session count
)

// NewClientToServerSession creates a new session for a client connecting to a server (AgentRole)
func NewClientToServerSession(
	logger *slog.Logger,
	wsConn *websocket.Conn,
	sshClient *ssh.Client,
	localInterp *interpreter.Interpreter,
	serverAddr string,
) *BidirectionalSession {
	id := atomic.AddInt64(&sessionCounter, 1)
	atomic.AddInt64(&activeCount, 1)

	logger.DebugWith("Creating client session",
		slog.F("session_id", id),
		slog.F("role", "CLIENT"),
		slog.F("server_addr", serverAddr))

	sess := &BidirectionalSession{
		logger:           logger,
		sessionID:        id,
		role:             AgentConnector,
		wsConn:           wsConn,
		sshClient:        sshClient,
		localInterpreter: localInterp,
		peerBaseInfo:     interpreter.BaseInfo{}, // Initialized empty, populated via handshake
		serverAddr:       serverAddr,

		KeepAliveChan: make(chan bool, 1),
		Disconnect:    make(chan bool, 1),
		active:        true,
		// Initialize with default terminal size for potential incoming shell/exec requests
		initTermSize: types.TermDimensions{
			Width:  uint32(conf.DefaultTerminalWidth),
			Height: uint32(conf.DefaultTerminalHeight),
			X:      uint32(conf.DefaultTerminalWidth),
			Y:      uint32(conf.DefaultTerminalHeight),
		},
	}

	return sess
}

// ServerSessionOptions contains optional configuration for server sessions
type ServerSessionOptions struct {
	CertificateAuthority *scrypt.CertificateAuthority
	ServerKey            ssh.Signer
	AuthOn               bool
}

// NewServerFromClientSession creates a new session for a server accepting a connection from a client (OperatorRole)
func NewServerFromClientSession(
	logger *slog.Logger,
	wsConn *websocket.Conn,
	sshServerConn *ssh.ServerConn,
	sshConfig *ssh.ServerConfig,
	localInterp *interpreter.Interpreter,
	hostIP string,
	opts *ServerSessionOptions,
) *BidirectionalSession {
	id := atomic.AddInt64(&sessionCounter, 1)
	atomic.AddInt64(&activeCount, 1)

	logger.InfoWith("Creating server session",
		slog.F("session_id", id),
		slog.F("role", "SERVER"),
		slog.F("host_ip", hostIP))

	sess := &BidirectionalSession{
		logger:           logger,
		sessionID:        id,
		role:             OperatorListener,
		wsConn:           wsConn,
		sshServerConn:    sshServerConn,
		sshConfig:        sshConfig,
		localInterpreter: localInterp,
		peerBaseInfo:     interpreter.BaseInfo{}, // Initialized empty, populated via handshake
		hostIP:           hostIP,

		KeepAliveChan: make(chan bool, 1),
		Disconnect:    make(chan bool, 1),
		active:        true,
	}

	// Initialize endpoint instances
	if opts != nil {
		sess.shellInstance = instance.New(
			&instance.Config{
				Logger:               logger,
				SessionID:            id,
				EndpointType:         instance.ShellEndpoint,
				CertificateAuthority: opts.CertificateAuthority,
			},
		)

		sess.socksInstance = instance.New(
			&instance.Config{
				Logger:       logger,
				SessionID:    id,
				EndpointType: instance.SocksEndpoint,
			},
		)

		sess.sshInstance = instance.New(
			&instance.Config{
				Logger:       logger,
				SessionID:    id,
				EndpointType: instance.SshEndpoint,
				ServerKey:    opts.ServerKey,
				AuthOn:       opts.AuthOn,
			},
		)

		// Set SSH connection on instances only if connection is not nil
		// (it will be set later in NewSSHServer after SSH handshake)
		if sshServerConn != nil {
			sess.socksInstance.SetSSHConn(sshServerConn)
			sess.shellInstance.SetSSHConn(sshServerConn)
			sess.sshInstance.SetSSHConn(sshServerConn)
		}
	}

	return sess
}

// NewServerToListenerSession creates a new session for a server connecting to a listening client (OperatorRole)
func NewServerToListenerSession(
	logger *slog.Logger,
	wsConn *websocket.Conn,
	sshServerConn *ssh.ServerConn,
	sshConfig *ssh.ServerConfig,
	localInterp *interpreter.Interpreter,
	hostIP string,
	opts *ServerSessionOptions,
) *BidirectionalSession {
	id := atomic.AddInt64(&sessionCounter, 1)
	atomic.AddInt64(&activeCount, 1)

	logger.InfoWith("Creating server-to-listener session",
		slog.F("session_id", id),
		slog.F("role", "OPERATOR"),
		slog.F("host_ip", hostIP))

	sess := &BidirectionalSession{
		logger:           logger,
		sessionID:        id,
		role:             OperatorConnector,
		isListener:       true,
		wsConn:           wsConn,
		sshServerConn:    sshServerConn,
		sshConfig:        sshConfig,
		localInterpreter: localInterp,
		peerBaseInfo:     interpreter.BaseInfo{}, // Initialized empty, populated via handshake
		hostIP:           hostIP,

		KeepAliveChan: make(chan bool, 1),
		Disconnect:    make(chan bool, 1),
		active:        true,
	}

	// Initialize endpoint instances
	if opts != nil {
		sess.socksInstance = instance.New(
			&instance.Config{
				Logger:       logger,
				SessionID:    id,
				EndpointType: instance.SocksEndpoint,
			},
		)

		sess.sshInstance = instance.New(
			&instance.Config{
				Logger:       logger,
				SessionID:    id,
				EndpointType: instance.SshEndpoint,
				ServerKey:    opts.ServerKey,
				AuthOn:       opts.AuthOn,
			},
		)

		sess.shellInstance = instance.New(
			&instance.Config{
				Logger:               logger,
				SessionID:            id,
				EndpointType:         instance.ShellEndpoint,
				CertificateAuthority: opts.CertificateAuthority,
			},
		)

		// Set SSH connection on instances only if connection is not nil
		// (it will be set later in NewSSHServer after SSH handshake)
		if sshServerConn != nil {
			sess.socksInstance.SetSSHConn(sshServerConn)
			sess.shellInstance.SetSSHConn(sshServerConn)
			sess.sshInstance.SetSSHConn(sshServerConn)
		}
	}

	return sess
}

// Close terminates the session and cleans up all resources
func (s *BidirectionalSession) Close() error {
	s.sessionMutex.Lock()
	defer s.sessionMutex.Unlock()

	if !s.active {
		return nil // Already closed
	}

	s.logger.InfoWith("Closing session",
		slog.F("session_id", s.sessionID),
		slog.F("role", s.role.String()))
	s.active = false

	// Stop keep-alive
	if s.keepAliveOn {
		select {
		case s.KeepAliveChan <- true:
			// Successfully sent stop signal
		default:
			// Channel might be full or already closed
		}
		s.keepAliveOn = false
	}

	// Close channels
	s.channelsMutex.Lock()
	for _, ch := range s.channels {
		_ = ch.Close()
	}
	s.channelsMutex.Unlock()

	// Close SSH connections
	if s.sshClient != nil {
		_ = s.sshClient.Close()
	}
	if s.sshServerConn != nil {
		_ = s.sshServerConn.Close()
	}

	// Close WebSocket
	if s.wsConn != nil {
		_ = s.wsConn.Close()
	}

	// Stop endpoint instances (if operator/listener/agent)
	if s.role.IsOperator() || s.role.IsAgent() {
		if s.socksInstance != nil && s.socksInstance.IsEnabled() {
			_ = s.socksInstance.Stop()
		}
		if s.sshInstance != nil && s.sshInstance.IsEnabled() {
			_ = s.sshInstance.Stop()
		}
		if s.shellInstance != nil && s.shellInstance.IsEnabled() {
			_ = s.shellInstance.Stop()
		}
	}

	// Cancel port forwards (AgentRole)
	if s.role.IsAgent() {
		s.fwdMutex.Lock()
		for port, pfc := range s.revPortFwdMap {
			if pfc.StopChan != nil {
				close(pfc.StopChan)
				pfc.StopChan = nil
			}
			delete(s.revPortFwdMap, port)
		}
		s.fwdMutex.Unlock()
	}

	atomic.AddInt64(&activeCount, -1)
	s.logger.DebugWith("Session closed",
		slog.F("session_id", s.sessionID),
		slog.F("active_count", atomic.LoadInt64(&activeCount)))

	return nil
}

// GetActiveCount returns the number of active sessions globally
func GetActiveCount() int64 {
	return atomic.LoadInt64(&activeCount)
}

// GetTotalCount returns the total number of sessions created
func GetTotalCount() int64 {
	return atomic.LoadInt64(&sessionCounter)
}

// NewRelaySession creates an operator-side, relay-backed session for a
// hub-owned agent. It performs no SSH handshake: every channel the
// feature code opens (shell, sftp, socks, local forwarding) goes through the
// supplied opener, which forwards it to the agent via the hub. The
// endpoints therefore terminate on the operator; the session behaves like a
// local one to all existing commands.
func NewRelaySession(
	logger *slog.Logger,
	opener instance.ChannelOpener,
	peerInfo interpreter.BaseInfo,
	opts *ServerSessionOptions,
) *BidirectionalSession {
	id := atomic.AddInt64(&sessionCounter, 1)
	atomic.AddInt64(&activeCount, 1)

	sess := &BidirectionalSession{
		logger:        logger,
		sessionID:     id,
		role:          OperatorListener,
		peerRole:      AgentConnector,
		peerBaseInfo:  peerInfo,
		relayOpener:   opener,
		active:        true,
		KeepAliveChan: make(chan bool, 1),
		Disconnect:    make(chan bool, 1),
	}

	if opts != nil {
		sess.shellInstance = instance.New(&instance.Config{
			Logger:               logger,
			SessionID:            id,
			EndpointType:         instance.ShellEndpoint,
			CertificateAuthority: opts.CertificateAuthority,
		})
		sess.socksInstance = instance.New(&instance.Config{
			Logger:       logger,
			SessionID:    id,
			EndpointType: instance.SocksEndpoint,
		})
		sess.sshInstance = instance.New(&instance.Config{
			Logger:       logger,
			SessionID:    id,
			EndpointType: instance.SshEndpoint,
			ServerKey:    opts.ServerKey,
			AuthOn:       opts.AuthOn,
		})
		sess.shellInstance.SetSSHConn(opener)
		sess.socksInstance.SetSSHConn(opener)
		sess.sshInstance.SetSSHConn(opener)
	}

	return sess
}
