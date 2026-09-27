package types

// OperatorSessionInfo is a hub session summary sent to an operator in
// reply to a session-list request. It is a read-only projection; it carries no
// control handles.
type OperatorSessionInfo struct {
	ID         int64  `json:"id"`
	Role       string `json:"role"`
	Hostname   string `json:"hostname,omitempty"`
	User       string `json:"user,omitempty"`
	System     string `json:"system,omitempty"`
	Arch       string `json:"arch,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	Active     bool   `json:"active"`
	PtyOn      bool   `json:"pty_on"`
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
