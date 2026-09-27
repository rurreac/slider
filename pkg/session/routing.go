package session

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	"slider/pkg/conf"
	"slider/pkg/instance/socks"
	"slider/pkg/sconn"
	"slider/pkg/sio"
	"slider/pkg/slog"
	"slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// HandleIncomingChannels processes new SSH channels
// This works for ANY role - client, server, or listener
func (s *BidirectionalSession) HandleIncomingChannels(newChannels <-chan ssh.NewChannel) {
	for nc := range newChannels {
		go func() { _ = s.RouteChannel(nc, nc.ChannelType()) }()
	}
}

// RouteChannel routes a channel to the appropriate handler using an explicit type
func (s *BidirectionalSession) RouteChannel(nc ssh.NewChannel, channelType string) error {
	s.logger.DebugWith("Routing channel",
		slog.F("session_id", s.sessionID),
		slog.F("type", channelType),
		slog.F("role", s.role.String()))

	var err error

	switch channelType {
	case conf.SSHRequestShell:
		if s.role.IsAgent() {
			err = s.HandleShell(nc)
		} else {
			s.rejectChannel(nc, channelType, "only agents accept shell")
			return nil
		}

	case conf.SSHRequestExec:
		if s.role.IsAgent() {
			err = s.HandleExec(nc)
		} else {
			s.rejectChannel(nc, channelType, "only agents accept exec")
			return nil
		}

	case conf.SSHChannelSFTP:
		if s.role.IsAgent() {
			err = s.HandleSFTP(nc)
		} else {
			s.rejectChannel(nc, channelType, "only agents accept sftp")
			return nil
		}

	case conf.SSHChannelDirectTCPIP:
		if s.role.IsAgent() {
			err = s.HandleDirectTCPIP(nc)
		} else {
			s.rejectChannel(nc, channelType, "direct-tcpip only available for agents")
			return nil
		}

	case conf.SSHChannelDirectUDP:
		if s.role.IsAgent() {
			err = s.HandleDirectUDP(nc)
		} else {
			s.rejectChannel(nc, channelType, "direct-udp only available for agents")
			return nil
		}

	case conf.SSHChannelSocks5:
		if s.role.IsAgent() {
			err = s.HandleSocks(nc)
		} else {
			s.rejectChannel(nc, channelType, "socks5 only available for agents")
			return nil
		}

	case conf.SSHChannelInitSize:
		// All roles can handle init-size (initial terminal dimensions)
		err = s.HandleInitSize(nc)

	case conf.SSHChannelSliderRelay:
		if s.router != nil && s.applicationServer != nil {
			err = s.router.Route(nc, s, s.applicationServer)
		} else {
			s.rejectChannel(nc, channelType, "relay channels only supported with application router/server")
			return nil
		}

	case conf.SSHChannelSession:
		if s.role.IsAgent() {
			err = s.HandleShell(nc)
		} else {
			s.rejectChannel(nc, channelType, "only agents accept session channels")
			return nil
		}

	case conf.SSHChannelForwardedTCPIP:
		// A hub relays operator-owned reverse forwards back to the operator;
		// otherwise all roles handle forwarded-tcpip responses locally.
		if s.relayForwardedIfOwned(nc) {
			return nil
		}
		err = s.HandleForwardedTCPIP(nc)

	case conf.SSHChannelForwardedUDP:
		if s.relayForwardedIfOwned(nc) {
			return nil
		}
		// All roles handle forwarded-udp responses
		err = sio.HandleForwardedUDPChannel(nc, s.logger, s.sessionID, conf.ForwardingProtocolUDP)

	default:
		s.logger.WarnWith("Unknown channel type",
			slog.F("session_id", s.sessionID),
			slog.F("type", channelType))
		_ = nc.Reject(ssh.UnknownChannelType, fmt.Sprintf("unknown channel type: %s", channelType))
		return nil
	}

	if err != nil {
		s.logger.ErrorWith("Channel handler failed",
			slog.F("session_id", s.sessionID),
			slog.F("type", channelType),
			slog.F("err", err))
	}

	return err
}

// Channel Handlers

// HandleDirectTCPIP handles direct-tcpip channels (local port forwarding)
func (s *BidirectionalSession) HandleDirectTCPIP(nc ssh.NewChannel) error {
	tcpIpMsg := &types.TcpIpChannelMsg{}
	if uErr := ssh.Unmarshal(nc.ExtraData(), tcpIpMsg); uErr != nil {
		s.logger.ErrorWith("Failed to unmarshal channel data",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", nc.ChannelType()),
			slog.F("extra_data", nc.ExtraData()),
			slog.F("err", uErr))
		_ = nc.Reject(ssh.UnknownChannelType, "Failed to decode direct-tcpip data")
		return fmt.Errorf("failed to unmarshal direct-tcpip data: %w", uErr)
	}

	s.logger.DebugWith("Direct TCPIP channel request",
		slog.F("session_id", s.sessionID),
		slog.F("dst_host", tcpIpMsg.DstHost),
		slog.F("dst_port", tcpIpMsg.DstPort))

	host := net.JoinHostPort(tcpIpMsg.DstHost, strconv.Itoa(int(tcpIpMsg.DstPort)))
	conn, cErr := net.Dial("tcp", host)
	if cErr != nil {
		s.logger.ErrorWith("Failed to connect to destination",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", nc.ChannelType()),
			slog.F("host", host),
			slog.F("err", cErr))
		_ = nc.Reject(ssh.Prohibited, "Failed to connect to destination")
		return fmt.Errorf("failed to connect to %s: %w", host, cErr)
	}

	dChan, dReq, dErr := nc.Accept()
	if dErr != nil {
		s.logger.ErrorWith("Failed to accept channel",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", nc.ChannelType()),
			slog.F("err", dErr))
		_ = conn.Close()
		return fmt.Errorf("failed to accept channel: %w", dErr)
	}
	go ssh.DiscardRequests(dReq)
	_, _ = sio.PipeWithCancel(dChan, conn)
	return nil
}

// HandleDirectUDP handles direct-udp channels (local port forwarding for UDP)
func (s *BidirectionalSession) HandleDirectUDP(nc ssh.NewChannel) error {
	tcpIpMsg := &types.TcpIpChannelMsg{}
	if uErr := ssh.Unmarshal(nc.ExtraData(), tcpIpMsg); uErr != nil {
		s.logger.ErrorWith("Failed to unmarshal channel data",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", nc.ChannelType()),
			slog.F("extra_data", nc.ExtraData()),
			slog.F("err", uErr))
		_ = nc.Reject(ssh.UnknownChannelType, "Failed to decode direct-udp data")
		return fmt.Errorf("failed to unmarshal direct-udp data: %w", uErr)
	}

	s.logger.DebugWith("Direct UDP channel request",
		slog.F("session_id", s.sessionID),
		slog.F("dst_host", tcpIpMsg.DstHost),
		slog.F("dst_port", tcpIpMsg.DstPort))

	host := net.JoinHostPort(tcpIpMsg.DstHost, strconv.Itoa(int(tcpIpMsg.DstPort)))
	conn, cErr := net.Dial("udp", host)
	if cErr != nil {
		s.logger.ErrorWith("Failed to connect to destination",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", nc.ChannelType()),
			slog.F("host", host),
			slog.F("err", cErr))
		_ = nc.Reject(ssh.Prohibited, "Failed to connect to destination")
		return fmt.Errorf("failed to connect to %s: %w", host, cErr)
	}

	dChan, dReq, dErr := nc.Accept()
	if dErr != nil {
		s.logger.ErrorWith("Failed to accept channel",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", nc.ChannelType()),
			slog.F("err", dErr))
		_ = conn.Close()
		return fmt.Errorf("failed to accept channel: %w", dErr)
	}
	go ssh.DiscardRequests(dReq)
	_, _ = sio.PipeWithCancel(dChan, conn)
	return nil
}

// HandleInitSize handles init-size channels (terminal dimensions)
func (s *BidirectionalSession) HandleInitSize(nc ssh.NewChannel) error {
	// Process payload before accepting the channel
	payload := nc.ExtraData()

	s.logger.DebugWith("SSH Effective \"req-pty\" size as \"init-size\" payload",
		slog.F("session_id", s.sessionID),
		slog.F("payload", payload))

	if len(payload) > 0 {
		var winSize types.TermDimensions
		if jErr := json.Unmarshal(payload, &winSize); jErr != nil {
			s.logger.ErrorWith("Failed to unmarshal terminal size payload",
				slog.F("session_id", s.sessionID),
				slog.F("err", jErr))
			// We can reject here or trigger a generic error, but usually better to reject if protocol is invalid
			_ = nc.Reject(ssh.Prohibited, "invalid payload")
			return fmt.Errorf("failed to unmarshal terminal size: %w", jErr)
		}
		s.SetInitTermSize(winSize)
	}

	channel, requests, err := nc.Accept()
	if err != nil {
		s.logger.ErrorWith("Failed to accept channel",
			slog.F("session_id", s.sessionID),
			slog.F("err", err))
		return fmt.Errorf("failed to accept init-size channel: %w", err)
	}
	defer func() {
		_ = channel.Close()
		s.logger.DebugWith("Closing INIT-SIZE channel",
			slog.F("session_id", s.sessionID))
	}()

	go ssh.DiscardRequests(requests)

	return nil
}

// HandleSocks handles socks5 channels
func (s *BidirectionalSession) HandleSocks(nc ssh.NewChannel) error {
	socksChan, req, aErr := nc.Accept()
	if aErr != nil {
		s.logger.ErrorWith("Failed to accept channel",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", nc.ChannelType()),
			slog.F("err", aErr))
		return fmt.Errorf("failed to accept socks5 channel: %w", aErr)
	}
	defer func() {
		s.logger.DebugWith("Closing Socks Channel",
			slog.F("session", s.sessionID))
		_ = socksChan.Close()
	}()
	go ssh.DiscardRequests(req)

	// Create a net.Conn from the SSH channel
	socksConn := sconn.SSHChannelToNetConn(socksChan)
	defer func() { _ = socksConn.Close() }()

	// Create a new SOCKS5 server
	server, err := socks.NewServer()
	if err != nil {
		s.logger.ErrorWith("Failed to create SOCKS5 server",
			slog.F("session_id", s.sessionID),
			slog.F("err", err))
		return fmt.Errorf("failed to create SOCKS5 server: %w", err)
	}

	// Serve the connection
	s.logger.DebugWith("Starting SOCKS5 server on connection",
		slog.F("session_id", s.sessionID))
	if sErr := server.ServeConn(socksConn); sErr != nil {
		// Logging Errors as Debug as most of them are:
		// - Failed to handle request: EOF
		// - read: connection reset by peer
		s.logger.DebugWith("Error in SOCKS5 server",
			slog.F("session_id", s.sessionID),
			slog.F("err", sErr))
	}

	s.logger.DebugWith("SOCKS5 server connection closed",
		slog.F("session_id", s.sessionID))
	return nil
}

// forwardedRelayer is implemented by an application server (a hub) that wants to
// relay an agent-initiated forwarded channel to the operator that owns it,
// instead of handling it locally. It returns true when it has claimed the
// channel.
type forwardedRelayer interface {
	RelayForwardedChannel(nc ssh.NewChannel) bool
}

// relayForwardedIfOwned offers an agent-initiated forwarded channel to the
// application server for hub relay. It returns true only when the server claims
// it; otherwise the caller handles the channel locally as before.
func (s *BidirectionalSession) relayForwardedIfOwned(nc ssh.NewChannel) bool {
	if r, ok := s.applicationServer.(forwardedRelayer); ok {
		return r.RelayForwardedChannel(nc)
	}
	return false
}

// HandleForwardedTCPIP handles forwarded-tcpip channels (reverse port forwarding)
// This is called when a remote side opens a forwarded-tcpip channel to us
func (s *BidirectionalSession) HandleForwardedTCPIP(nc ssh.NewChannel) error {
	s.HandleForwardedTCPIPChannel(nc)
	return nil
}

// rejectChannel rejects a channel request and logs it
func (s *BidirectionalSession) rejectChannel(nc ssh.NewChannel, channelType, reason string) {
	s.logger.WarnWith("Rejected channel request",
		slog.F("session_id", s.sessionID),
		slog.F("type", channelType),
		slog.F("role", s.role.String()),
		slog.F("reason", reason))
	_ = nc.Reject(ssh.Prohibited, reason)
}
