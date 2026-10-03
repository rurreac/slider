package server

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	"slider/pkg/conf"
	"slider/pkg/sio"
	"slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// handleOperatorForwardedChannel completes a hub-relayed reverse forward on the
// operator side: it reads the original forwarded payload, dials the forward
// target locally, and pipes it to the relayed channel.
func handleOperatorForwardedChannel(nc ssh.NewChannel) {
	var wrap types.OperatorRelayRequest
	if uErr := json.Unmarshal(nc.ExtraData(), &wrap); uErr != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "invalid operator-forwarded payload")
		return
	}
	var msg types.CustomTcpIpChannelMsg
	if uErr := json.Unmarshal(wrap.Payload, &msg); uErr != nil || msg.TcpIpChannelMsg == nil {
		_ = nc.Reject(ssh.ConnectionFailed, "invalid forwarded payload")
		return
	}
	protocol := msg.Protocol
	if protocol == "" {
		protocol = conf.ForwardingProtocolTCP
	}

	ch, reqs, aErr := nc.Accept()
	if aErr != nil {
		return
	}
	defer func() { _ = ch.Close() }()
	go ssh.DiscardRequests(reqs)

	conn, cErr := net.Dial(protocol, net.JoinHostPort(msg.DstHost, strconv.Itoa(int(msg.DstPort))))
	if cErr != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = sio.PipeWithCancel(ch, conn)
}

// relayChannelOpener implements instance.ChannelOpener for a hub-owned
// agent. Every channel the feature code opens is wrapped with the target session
// ID and forwarded to the hub, which opens the real channel on the agent
// and relays it. The feature code is unaware it is talking through a relay.
type relayChannelOpener struct {
	conn     ssh.Conn
	targetID int64
}

// OpenChannel wraps the requested channel and opens it via the hub relay.
func (r *relayChannelOpener) OpenChannel(name string, payload []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	wrapped, mErr := json.Marshal(types.OperatorRelayRequest{
		TargetID:    r.targetID,
		ChannelType: name,
		Payload:     payload,
	})
	if mErr != nil {
		return nil, nil, mErr
	}
	return r.conn.OpenChannel(conf.SSHChannelOperatorRelay, wrapped)
}

// SendRequest relays a connection-level request to the target agent via the hub
// (e.g. reverse-forward setup). The hub forwards it to the agent and returns the
// reply.
func (r *relayChannelOpener) SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error) {
	wrapped, mErr := json.Marshal(types.OperatorRelayRequestMsg{
		TargetID: r.targetID,
		ReqType:  name,
		Payload:  payload,
	})
	if mErr != nil {
		return false, nil, mErr
	}
	return r.conn.SendRequest(conf.SSHRequestOperatorRelayRequest, wantReply, wrapped)
}

// Wait blocks until the underlying hub connection closes.
func (r *relayChannelOpener) Wait() error {
	return r.conn.Wait()
}

// hubLocalChannelOpener implements instance.ChannelOpener for the hub host
// itself (not an agent behind it). An SFTP channel is mapped to the hub's
// local-SFTP channel; other channel types are not yet supported.
type hubLocalChannelOpener struct {
	conn ssh.Conn
}

func (h *hubLocalChannelOpener) OpenChannel(name string, payload []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	switch name {
	case conf.SSHChannelSFTP:
		return h.conn.OpenChannel(conf.SSHChannelOperatorLocalSFTP, payload)
	default:
		return nil, nil, fmt.Errorf("channel %q is not supported on a hub console", name)
	}
}

func (h *hubLocalChannelOpener) SendRequest(string, bool, []byte) (bool, []byte, error) {
	return false, nil, fmt.Errorf("requests are not supported on a hub console")
}

func (h *hubLocalChannelOpener) Wait() error {
	return h.conn.Wait()
}
