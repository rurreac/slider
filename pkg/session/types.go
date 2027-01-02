package session

import (
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// Role defines the security intent of a session
type Role int

const (
	// AgentConnector - Target (offers shell) that initiated the connection
	AgentConnector Role = iota
	// AgentListener - Target (offers shell) that accepted the connection
	AgentListener
	// OperatorConnector - Controller (uses shell) that initiated the connection
	OperatorConnector
	// OperatorListener - Controller (uses shell) that accepted the connection
	OperatorListener
)

// String provides human-readable role names
func (r Role) String() string {
	switch r {
	case AgentConnector:
		return "agent/c"
	case AgentListener:
		return "agent/l"
	case OperatorConnector:
		return "operator/c"
	case OperatorListener:
		return "operator/l"
	default:
		return "unknown"
	}
}

// Role helper methods

func (r Role) IsAgent() bool {
	return r == AgentConnector || r == AgentListener
}

func (r Role) IsOperator() bool {
	return r == OperatorConnector || r == OperatorListener
}

func (r Role) IsConnector() bool {
	return r == AgentConnector || r == OperatorConnector
}

// RevPortControl tracks a reverse port forward
type RevPortControl struct {
	Port        uint32
	BindAddress string
	StopChan    chan bool
}

// certInfo stores certificate authentication information
type certInfo struct {
	fingerprint string
	id          int64
}

// ServerHooks is implemented by the server that owns a server-side session.
//
// It covers the only two operations a session must hand back to its owner:
// both need server-owned state (the session registry and SSH config, or the
// operator forward table) that this package cannot import without a cycle.
// Client-side sessions have no hooks and reject or handle locally instead.
type ServerHooks interface {
	// AcceptRelayChannel accepts a "slider-relay" channel opened by a relay
	// agent and starts a brand-new server session over it. parentSessionID is
	// the session that tunneled the connection (network path tracking).
	AcceptRelayChannel(nc ssh.NewChannel, parentSessionID int64) error

	// RelayForwardedChannel offers an agent-initiated forwarded channel
	// (reverse forward) to the server. A hub claims it and proxies it to the
	// operator that owns the forward, returning true. Returning false leaves
	// the channel to be handled locally by the session.
	RelayForwardedChannel(nc ssh.NewChannel) bool
}

// Session interface for use by remote handlers
// This allows handlers to access session methods without depending on the concrete type
type Session interface {
	GetID() int64
	GetLogger() *slog.Logger
	GetSSHConn() ssh.Conn
	GetSSHClient() *ssh.Client
	AddChannel(ch ssh.Channel)
	GetPeerInfo() interpreter.BaseInfo
	HandleForwardedTCPIPChannel(nc ssh.NewChannel)
	SetInitTermSize(types.TermDimensions)
	GetInitTermSize() types.TermDimensions
	ReplyConnRequest(req *ssh.Request, ok bool, payload []byte) error
	AddReversePortForward(port uint32, bindAddress string, stopChan chan bool) error
	RemoveReversePortForward(port uint32) error
	GetReversePortForwards() map[uint32]*RevPortControl
	RouteChannel(nc ssh.NewChannel, channelType string) error
}
