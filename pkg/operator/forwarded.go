package operator

import (
	"encoding/json"
	"net"
	"strconv"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/sio"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// handleForwardedChannel completes a hub-relayed reverse forward on the operator
// side: it reads the original forwarded payload, dials the forward target
// locally, and pipes it to the relayed channel. Mirrors Slider's
// handleOperatorForwardedChannel (server/operator_relay.go).
func handleForwardedChannel(nc ssh.NewChannel) {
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
