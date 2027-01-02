package operator

import (
	"encoding/json"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// RelayOpener implements the channel-opener interface expected by Slider's
// instance services (shell, socks, portforward). Every channel it opens is
// wrapped with a target session ID and forwarded to the hub over an
// operator-relay channel; the hub opens the real channel on the agent and
// relays it. This mirrors Slider's own relayChannelOpener
// (server/operator_relay.go), so the reused services behave as if local.
type RelayOpener struct {
	conn     ssh.Conn
	targetID int64
}

// RelayOpener returns a relay opener bound to a target session on this hub.
func (c *Client) RelayOpener(targetID int64) *RelayOpener {
	return &RelayOpener{conn: c.sshConn, targetID: targetID}
}

// OpenChannel wraps the requested channel and opens it via the hub relay.
func (r *RelayOpener) OpenChannel(name string, payload []byte) (ssh.Channel, <-chan *ssh.Request, error) {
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

// SendRequest relays a connection-level request to the target agent via the hub.
func (r *RelayOpener) SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error) {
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
func (r *RelayOpener) Wait() error { return r.conn.Wait() }

// ChannelOpener is the opener interface used by the reused Slider services.
type ChannelOpener interface {
	OpenChannel(name string, payload []byte) (ssh.Channel, <-chan *ssh.Request, error)
	SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error)
	Wait() error
}

// LocalOpener opens channels directly on the hub connection (no relay wrapping).
// The hub serves agent-role channels (sftp, shell, session, exec) against its
// OWN host, so this targets the hub host itself. Mirrors Slider's
// hubLocalChannelOpener (server/operator_relay.go).
type LocalOpener struct{ conn ssh.Conn }

// LocalOpener returns an opener bound to the hub host itself.
func (c *Client) LocalOpener() *LocalOpener { return &LocalOpener{conn: c.sshConn} }

func (o *LocalOpener) OpenChannel(name string, payload []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	return o.conn.OpenChannel(name, payload)
}
func (o *LocalOpener) SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error) {
	return o.conn.SendRequest(name, wantReply, payload)
}
func (o *LocalOpener) Wait() error { return o.conn.Wait() }

// OpenerFor returns the opener for a target: the hub host itself when id == 0,
// otherwise a relay opener for that agent session.
func (c *Client) OpenerFor(id int64) ChannelOpener {
	if id == 0 {
		return c.LocalOpener()
	}
	return c.RelayOpener(id)
}
