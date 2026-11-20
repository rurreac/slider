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
	SSHChannelOperatorRelay = "operator-relay" // ExtraData: json(types.OperatorRelayRequest)
	// SSHChannelOperatorForwarded carries an agent-initiated forwarded channel
	SSHChannelOperatorForwarded = "operator-forwarded" // ExtraData: json(types.OperatorRelayRequest)
)

// Slider Specific Request Types
const (
	SSHRequestClientInfo         = "client-info"          // payload: json.Marshal(interpreter.Info)
	SSHRequestWindowSize         = "window-size"          // payload: json.Marshal(types.TermDimensions)
	SSHRequestSliderTCPIPForward = "slider-tcpip-forward" // payload: json.Marshal(types.CustomTcpIpFwdRequest)
	SSHRequestShutdown           = "shutdown"
	SSHRequestSliderUDPForward   = "slider-udp-forward"
	// Operator control-plane global requests (operator -> hub)
	SSHRequestOperatorSessionList  = "operator-session-list"  // payloads: json(types.OperatorSessionList)
	SSHRequestOperatorSessionCount = "operator-session-count" // payload: json(types.OperatorSessionCount)
	// Operator control-plane global push events (hub -> operator)
	SSHRequestOperatorEvent = "operator-event" // payload: json(types.OperatorEvent)
	// SSHRequestOperatorRelayRequest wraps a connection-level request bound for a target agent (e.g. reverse-forward setup).
	SSHRequestOperatorRelayRequest = "operator-relay-request" // Payload: json(types.OperatorRelayRequestMsg)
	// Operator certificate-jar management global requests (operator -> hub).
	// Request/reply payloads are JSON (see pkg/types/operator.go):
	//   list   reply -> types.OperatorCertList
	//   new    reply -> types.OperatorCertItem
	//   remove payload types.OperatorCertRemoveReq, reply is an empty ack
	//   ca     reply -> types.OperatorCAResp
	SSHRequestOperatorCertList   = "operator-cert-list"
	SSHRequestOperatorCertNew    = "operator-cert-new"
	SSHRequestOperatorCertRemove = "operator-cert-remove"
	SSHRequestOperatorCADump     = "operator-ca-dump"
	// Operator host-registry read request (operator -> hub).
	//   list reply -> types.OperatorRegistryList
	SSHRequestOperatorRegistryList = "operator-registry-list"
	// SSHRequestOperatorHostInfo asks the hub for its own host identity
	// (reply -> types.OperatorHubInfo), used to drive a hub SFTP console.
	SSHRequestOperatorHostInfo = "operator-host-info"
	// SSHRequestOperatorConnect instructs the hub to dial a listening client and
	// adopt it as an agent session, so an operator can target a specific hub with
	// "connect --hub <handle>".
	//   payload types.OperatorConnectRequest, reply -> types.OperatorConnectResponse
	SSHRequestOperatorConnect = "operator-connect"
)

// Forwarding Protocols
const (
	ForwardingProtocolTCP = "tcp"
	ForwardingProtocolUDP = "udp"
)
