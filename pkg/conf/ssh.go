package conf

// Standard SSH Channel Types
const (
	SSHChannelSession        = "session"
	SSHChannelDirectTCPIP    = "direct-tcpip"
	SSHChannelForwardedTCPIP = "forwarded-tcpip"
)

// Standard SSH Request Types
const (
	SSHRequestExec               = "exec"
	SSHRequestShell              = "shell"
	SSHRequestSubsystem          = "subsystem"
	SSHRequestPTY                = "pty-req"
	SSHRequestWindowChange       = "window-change"
	SSHRequestEnv                = "env"
	SSHRequestExitStatus         = "exit-status"
	SSHRequestExitSignal         = "exit-signal"
	SSHRequestKeepAlive          = "keepalive@openssh.com"
	SSHRequestTcpIpForward       = "tcpip-forward"
	SSHRequestCancelTcpIpForward = "cancel-tcpip-forward"
)

// Slider Specific Channel Types
const (
	SSHChannelSFTP         = "sftp"
	SSHChannelSocks5       = "socks5"
	SSHChannelInitSize     = "init-size" // payload: json.Marshal(types.TermDimensions)
	SSHChannelSliderRelay  = "slider-relay"
	SSHChannelDirectUDP    = "direct-udp"
	SSHChannelForwardedUDP = "forwarded-udp"
	// SSHChannelOperatorRelay wraps an operator channel bound for a target agent.
	// The hub unwraps it, opens the real channel on that agent, and
	// forwards data and channel requests both ways. ExtraData:
	// json(types.OperatorRelayRequest)
	SSHChannelOperatorRelay = "operator-relay"
	// SSHChannelOperatorForwarded carries an agent-initiated forwarded channel
	// (reverse forward) from the hub back to the owning operator. ExtraData:
	// json(types.OperatorRelayRequest) with the original forwarded payload.
	SSHChannelOperatorForwarded = "operator-forwarded"
)

// Slider Specific Request Types
const (
	SSHRequestClientInfo         = "client-info"          // payload: json.Marshal(interpreter.Info)
	SSHRequestWindowSize         = "window-size"          // payload: json.Marshal(types.TermDimensions)
	SSHRequestSliderTCPIPForward = "slider-tcpip-forward" // payload: json.Marshal(types.CustomTcpIpFwdRequest)
	SSHRequestShutdown           = "shutdown"
	SSHRequestSliderUDPForward   = "slider-udp-forward"
	// Operator control-plane global requests (operator -> hub).
	// Reply payloads: json(types.OperatorSessionList) and json(types.OperatorSessionCount)
	SSHRequestOperatorSessionList  = "operator-session-list"
	SSHRequestOperatorSessionCount = "operator-session-count"
	// SSHRequestOperatorRelayRequest wraps a connection-level request bound for a
	// target agent (e.g. reverse-forward setup). Payload: json(types.OperatorRelayRequestMsg)
	SSHRequestOperatorRelayRequest = "operator-relay-request"
)

// Forwarding Protocols
const (
	ForwardingProtocolTCP = "tcp"
	ForwardingProtocolUDP = "udp"
)
