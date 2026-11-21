package types

// OperatorSessionInfo is a hub session summary sent to an operator in
// reply to a session-list request. It is a read-only projection; it carries no
// control handles.
type OperatorSessionInfo struct {
	ID         int64    `json:"id"`
	Role       string   `json:"role"`
	HostID     string   `json:"host_id,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	User       string   `json:"user,omitempty"`
	System     string   `json:"system,omitempty"`
	Arch       string   `json:"arch,omitempty"`
	Distro     string   `json:"distro,omitempty"`
	Shell      string   `json:"shell,omitempty"`
	AdvShell   string   `json:"adv_shell,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	RemoteAddr string   `json:"remote_addr,omitempty"`
	Active     bool     `json:"active"`
	PtyOn      bool     `json:"pty_on"`
	// CertID is the client-certificate jar entry the agent authenticated with,
	// or 0 when the hub runs without client auth.
	CertID int64 `json:"cert_id,omitempty"`
	// ParentSessionID is the hub-side session ID of the relay that tunneled this
	// connection, or 0 when the agent connected directly. A relayed agent
	// reaches the hub over an SSH channel with no peer address, so its
	// RemoteAddr is a stub; this names the proxy that forwarded it.
	ParentSessionID int64 `json:"parent_session_id,omitempty"`
}

// OperatorSessionList is the reply payload to a session-list request.
type OperatorSessionList struct {
	Sessions []OperatorSessionInfo `json:"sessions"`
}

// OperatorSessionCount is the reply payload to a session-count request (issued on
// attach, so the operator learns how many sessions a hub holds without
// pulling the full list).
type OperatorSessionCount struct {
	Count int `json:"count"`
}

const (
	OperatorEventSessionAdded   = "session_added"
	OperatorEventSessionRemoved = "session_removed"
)

// OperatorEvent is a hub-to-operator push notification emitted when the hub's
// agent session list changes.
type OperatorEvent struct {
	Kind      string               `json:"kind"`
	Session   *OperatorSessionInfo `json:"session,omitempty"`
	SessionID int64                `json:"session_id,omitempty"`
	Count     int                  `json:"count"`
}

// OperatorRelayRequest is the ExtraData payload of an operator-relay channel: it
// names the target session and the real channel to open on that agent, so the
// hub can forward the channel verbatim.
type OperatorRelayRequest struct {
	TargetID    int64  `json:"target_id"`
	ChannelType string `json:"channel_type"`
	Payload     []byte `json:"payload,omitempty"`
}

// OperatorRelayRequestMsg wraps a connection-level (global) request bound for a
// target agent, so the hub can forward it and return the reply.
type OperatorRelayRequestMsg struct {
	TargetID int64  `json:"target_id"`
	ReqType  string `json:"req_type"`
	Payload  []byte `json:"payload,omitempty"`
}

// OperatorCertItem is a single client-certificate jar entry projected to an
// operator. Key material is included so the operator can save it locally; the
// hub does not write it to its own disk on an operator's behalf.
type OperatorCertItem struct {
	ID          int64  `json:"id"`
	FingerPrint string `json:"fingerprint"`
	PrivateKey  string `json:"private_key,omitempty"`
}

// OperatorCertList is the reply payload to an operator-cert-list request.
type OperatorCertList struct {
	Certs []OperatorCertItem `json:"certs"`
}

// OperatorCertRemoveReq is the request payload to an operator-cert-remove
// request, naming the jar entry to drop.
type OperatorCertRemoveReq struct {
	ID int64 `json:"id"`
}

// OperatorCAResp is the reply payload to an operator-ca-dump request. It carries
// the hub CA material in PEM so the operator can trust or save it locally.
type OperatorCAResp struct {
	CertPEM []byte `json:"cert_pem,omitempty"`
	KeyPEM  []byte `json:"key_pem,omitempty"`
}

// OperatorHostInfo is a host-registry entry projected to an operator. It is a
// read-only view of a host the hub has tracked.
type OperatorHostInfo struct {
	HostID    string   `json:"host_id"`
	Online    bool     `json:"online"`
	System    string   `json:"system,omitempty"`
	Arch      string   `json:"arch,omitempty"`
	User      string   `json:"user,omitempty"`
	Hostname  string   `json:"hostname,omitempty"`
	Distro    string   `json:"distro,omitempty"`
	Shell     string   `json:"shell,omitempty"`
	AdvShell  string   `json:"adv_shell,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	CertID    int64    `json:"cert_id,omitempty"`
	SessionID int64    `json:"session_id,omitempty"`
	LastSeen  string   `json:"last_seen,omitempty"` // RFC3339
}

// OperatorRegistryList is the reply payload to an operator-registry-list request.
// Enabled reports whether the hub has a host registry at all, so the operator can
// distinguish an empty catalog from a disabled one.
type OperatorRegistryList struct {
	Enabled bool               `json:"enabled"`
	Hosts   []OperatorHostInfo `json:"hosts"`
}

// OperatorConnectRequest is the payload of an operator-connect request. It tells
// the hub to dial a listening client at URL (and optionally authenticate with a
// jar certificate / custom transport), mirroring the hub console's "connect".
type OperatorConnectRequest struct {
	URL     string `json:"url"`
	CertID  int64  `json:"cert_id,omitempty"`
	DNS     string `json:"dns,omitempty"`
	Proto   string `json:"proto,omitempty"`
	TLSCert string `json:"tls_cert,omitempty"`
	TLSKey  string `json:"tls_key,omitempty"`
}

// OperatorConnectResponse is the reply payload to an operator-connect request.
// OK reports whether the hub established the session; Error carries the failure
// reason (timeout, refused, self-connection, …) when it did not.
type OperatorConnectResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}
