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
	SSHChannelSliderBeacon = "slider-beacon"
	SSHChannelDirectUDP    = "direct-udp"
	SSHChannelForwardedUDP = "forwarded-udp"
)

// Slider Specific Request Types
const (
	SSHRequestClientInfo         = "client-info"          // payload: json.Marshal(interpreter.Info)
	SSHRequestWindowSize         = "window-size"          // payload: json.Marshal(types.TermDimensions)
	SSHRequestSliderTCPIPForward = "slider-tcpip-forward" // payload: json.Marshal(types.CustomTcpIpFwdRequest)
	SSHRequestShutdown           = "shutdown"
	SSHRequestSliderUDPForward   = "slider-udp-forward"
)

// Forwarding Protocols
const (
	ForwardingProtocolTCP = "tcp"
	ForwardingProtocolUDP = "udp"
)
