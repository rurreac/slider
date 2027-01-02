package session

import (
	"errors"
	"testing"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/slog"

	"golang.org/x/crypto/ssh"
)

// Mock ServerHooks for Testing

// MockServerHooks provides a testable implementation of ServerHooks
type MockServerHooks struct {
	// ClaimForwarded controls what RelayForwardedChannel answers
	ClaimForwarded bool
	// RelayErr is returned by AcceptRelayChannel
	RelayErr error

	// Track method calls for assertions
	AcceptRelayCalls    []int64
	RelayForwardedCalls int
}

// AcceptRelayChannel implements ServerHooks
func (m *MockServerHooks) AcceptRelayChannel(nc ssh.NewChannel, parentSessionID int64) error {
	m.AcceptRelayCalls = append(m.AcceptRelayCalls, parentSessionID)
	if m.RelayErr != nil {
		_ = nc.Reject(ssh.ConnectionFailed, m.RelayErr.Error())
		return m.RelayErr
	}
	return nil
}

// RelayForwardedChannel implements ServerHooks
func (m *MockServerHooks) RelayForwardedChannel(nc ssh.NewChannel) bool {
	m.RelayForwardedCalls++
	return m.ClaimForwarded
}

// fakeNewChannel is a minimal ssh.NewChannel that records rejections
type fakeNewChannel struct {
	channelType  string
	extraData    []byte
	rejected     bool
	rejectReason ssh.RejectionReason
}

func (f *fakeNewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	return nil, nil, errors.New("accept not supported in fake channel")
}

func (f *fakeNewChannel) Reject(reason ssh.RejectionReason, _ string) error {
	f.rejected = true
	f.rejectReason = reason
	return nil
}

func (f *fakeNewChannel) ChannelType() string { return f.channelType }
func (f *fakeNewChannel) ExtraData() []byte   { return f.extraData }

// Test Session Builder

// SessionBuilder helps create BidirectionalSession instances for testing
type SessionBuilder struct {
	session *BidirectionalSession
}

// NewTestSession creates a builder for test sessions
func NewTestSession(id int64) *SessionBuilder {
	logger := slog.NewLogger("test")
	return &SessionBuilder{
		session: &BidirectionalSession{
			sessionID:     id,
			role:          OperatorListener,
			peerRole:      OperatorConnector,
			logger:        logger,
			revPortFwdMap: make(map[uint32]*RevPortControl),
			active:        true,
		},
	}
}

// WithRole sets the session role
func (b *SessionBuilder) WithRole(role Role) *SessionBuilder {
	b.session.role = role
	return b
}

// WithPeerRole sets the peer role
func (b *SessionBuilder) WithPeerRole(role Role) *SessionBuilder {
	b.session.peerRole = role
	return b
}

// WithServerHooks installs server hooks on the session
func (b *SessionBuilder) WithServerHooks(hooks ServerHooks) *SessionBuilder {
	b.session.serverHooks = hooks
	return b
}

// WithInterpreter sets the peer interpreter
func (b *SessionBuilder) WithInterpreter(interp *interpreter.Interpreter) *SessionBuilder {
	b.session.peerBaseInfo = interp.BaseInfo
	return b
}

// Build returns the constructed session
func (b *SessionBuilder) Build() *BidirectionalSession {
	return b.session
}

// Tests

func TestSessionBuilder(t *testing.T) {
	hooks := &MockServerHooks{}

	session := NewTestSession(100).
		WithRole(AgentListener).
		WithPeerRole(OperatorConnector).
		WithServerHooks(hooks).
		Build()

	if session.GetID() != 100 {
		t.Errorf("Expected ID 100, got %d", session.GetID())
	}
	if session.GetRole() != AgentListener {
		t.Errorf("Expected role AgentListener, got %s", session.GetRole())
	}
	if session.GetPeerRole() != OperatorConnector {
		t.Errorf("Expected peer role OperatorConnector, got %s", session.GetPeerRole())
	}
}

// TestRouteChannel_RelayDelegatesToHooks verifies a slider-relay channel is
// handed to the owning server with the session ID as parent.
func TestRouteChannel_RelayDelegatesToHooks(t *testing.T) {
	hooks := &MockServerHooks{}
	session := NewTestSession(7).WithServerHooks(hooks).Build()
	nc := &fakeNewChannel{channelType: conf.SSHChannelSliderRelay}

	if err := session.RouteChannel(nc, nc.ChannelType()); err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if len(hooks.AcceptRelayCalls) != 1 || hooks.AcceptRelayCalls[0] != 7 {
		t.Fatalf("Expected one AcceptRelayChannel call with parent 7, got %v", hooks.AcceptRelayCalls)
	}
	if nc.rejected {
		t.Error("Channel should not have been rejected")
	}
}

// TestRouteChannel_RelayWithoutHooksIsRejected verifies a session without server
// hooks (client side) rejects slider-relay channels.
func TestRouteChannel_RelayWithoutHooksIsRejected(t *testing.T) {
	session := NewTestSession(1).Build()
	nc := &fakeNewChannel{channelType: conf.SSHChannelSliderRelay}

	if err := session.RouteChannel(nc, nc.ChannelType()); err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if !nc.rejected {
		t.Fatal("Expected channel to be rejected without server hooks")
	}
}

// TestRouteChannel_RelayHookErrorIsReturned verifies hook errors propagate.
func TestRouteChannel_RelayHookErrorIsReturned(t *testing.T) {
	hooks := &MockServerHooks{RelayErr: errors.New("boom")}
	session := NewTestSession(1).WithServerHooks(hooks).Build()
	nc := &fakeNewChannel{channelType: conf.SSHChannelSliderRelay}

	if err := session.RouteChannel(nc, nc.ChannelType()); err == nil {
		t.Fatal("Expected hook error to be returned")
	}
}

// TestRouteChannel_ForwardedClaimedByHooks verifies that when the owning server
// claims a forwarded channel the session does not handle it locally.
func TestRouteChannel_ForwardedClaimedByHooks(t *testing.T) {
	for _, channelType := range []string{conf.SSHChannelForwardedTCPIP, conf.SSHChannelForwardedUDP} {
		hooks := &MockServerHooks{ClaimForwarded: true}
		session := NewTestSession(1).WithServerHooks(hooks).Build()
		nc := &fakeNewChannel{channelType: channelType}

		if err := session.RouteChannel(nc, nc.ChannelType()); err != nil {
			t.Fatalf("%s: unexpected error: %v", channelType, err)
		}
		if hooks.RelayForwardedCalls != 1 {
			t.Errorf("%s: expected one RelayForwardedChannel call, got %d", channelType, hooks.RelayForwardedCalls)
		}
		if nc.rejected {
			t.Errorf("%s: claimed channel should not be rejected by the session", channelType)
		}
	}
}

// TestRelayForwardedIfOwned_NoHooks verifies the local fallback without hooks.
func TestRelayForwardedIfOwned_NoHooks(t *testing.T) {
	session := NewTestSession(1).Build()
	nc := &fakeNewChannel{channelType: conf.SSHChannelForwardedTCPIP}

	if session.relayForwardedIfOwned(nc) {
		t.Fatal("Expected channel not to be claimed without server hooks")
	}
}
