package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/listener"
	"github.com/rurreac/slider/pkg/sconn"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// handleOperatorWebSocket serves an operator (administration) connection to the
// hub. Registered only in headless (hub) mode.
func (s *server) handleOperatorWebSocket(w http.ResponseWriter, r *http.Request) {
	upgrader := listener.DefaultWebSocketUpgrader
	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.ErrorWith("Failed to upgrade operator connection",
			slog.F("host", r.Host), slog.F("err", err))
		return
	}
	defer func() { _ = wsConn.Close() }()

	remoteAddr := wsConn.RemoteAddr().String()
	s.DebugWith("Operator connection established", slog.F("remote_addr", remoteAddr))

	netConn := sconn.WsConnToNetConn(wsConn)

	// The hub authenticates the operator by key
	opConf := *s.sshConf
	opConf.NoClientAuth = false
	opConf.PublicKeyCallback = s.operatorKeyVerification

	sshServerConn, newChan, reqChan, nErr := ssh.NewServerConn(netConn, &opConf)
	if nErr != nil {
		s.DErrorWith("Operator SSH handshake failed",
			slog.F("remote_addr", remoteAddr), slog.F("err", nErr))
		return
	}
	defer func() { _ = sshServerConn.Close() }()

	s.registerInboundOperator(sshServerConn, func() {
		_ = wsConn.Close()
	})
	defer s.unregisterInboundOperator(sshServerConn)

	s.InfoWith("Operator connected", slog.F("remote_addr", remoteAddr))

	go s.handleOperatorChannels(newChan, remoteAddr)
	s.operatorRequestLoop(reqChan, sshServerConn, remoteAddr)

	s.DebugWith("Operator disconnected", slog.F("remote_addr", remoteAddr))
}

// operatorKeyVerification authorizes an operator whose offered public key
// matches the hub's own key. Possession of the hub key is, equivalent
// to operator (super-admin) access.
func (s *server) operatorKeyVerification(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	if s.serverKey != nil && bytes.Equal(key.Marshal(), s.serverKey.PublicKey().Marshal()) {
		return &ssh.Permissions{}, nil
	}
	return nil, fmt.Errorf("operator key not authorized")
}

// operatorRequestLoop answers operator global requests until the connection
// closes.
func (s *server) operatorRequestLoop(reqs <-chan *ssh.Request, opConn ssh.Conn, remoteAddr string) {
	for req := range reqs {
		switch req.Type {
		case conf.SSHRequestOperatorSessionCount:
			s.replyJSON(req, types.OperatorSessionCount{Count: len(s.buildOperatorSessionList())}, remoteAddr)
		case conf.SSHRequestOperatorSessionList:
			s.replyJSON(req, types.OperatorSessionList{Sessions: s.buildOperatorSessionList()}, remoteAddr)
		case conf.SSHRequestOperatorHostInfo:
			s.replyJSON(req, interpreter.Info{BaseInfo: s.hubBaseInfo()}, remoteAddr)
		case conf.SSHRequestOperatorRelayRequest:
			s.handleOperatorRelayRequest(req, opConn, remoteAddr)
		case conf.SSHRequestOperatorCertList:
			s.replyJSON(req, s.buildOperatorCertList(), remoteAddr)
		case conf.SSHRequestOperatorCertNew:
			s.handleOperatorCertNew(req, remoteAddr)
		case conf.SSHRequestOperatorCertRemove:
			s.handleOperatorCertRemove(req, remoteAddr)
		case conf.SSHRequestOperatorCADump:
			s.replyJSON(req, s.buildOperatorCAResp(), remoteAddr)
		case conf.SSHRequestOperatorRegistryList:
			s.replyJSON(req, s.buildOperatorRegistryList(), remoteAddr)
		case conf.SSHRequestOperatorConnect:
			// Dialling a listener can take until the connect timeout, so handle it
			// off the request loop and reply once the outcome is known.
			go s.handleOperatorConnect(req, remoteAddr)
		case conf.SSHRequestKeepAlive:
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		default:
			s.DebugWith("Ignoring unsupported operator request",
				slog.F("type", req.Type), slog.F("remote_addr", remoteAddr))
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// handleOperatorConnect dials a listening client on this hub's behalf (the
// operator-side counterpart of the console "connect" command) and reports the
// outcome back to the operator. It runs off the request loop (see caller).
func (s *server) handleOperatorConnect(req *ssh.Request, remoteAddr string) {
	reply := func(ok bool, msg string) {
		s.replyJSON(req, types.OperatorConnectResponse{OK: ok, Error: msg}, remoteAddr)
	}

	var r types.OperatorConnectRequest
	if uErr := json.Unmarshal(req.Payload, &r); uErr != nil {
		s.ErrorWith("Operator connect: bad payload",
			slog.F("remote_addr", remoteAddr), slog.F("err", uErr))
		reply(false, "invalid connect request")
		return
	}

	cu, uErr := listener.ResolveURL(r.URL)
	if uErr != nil {
		reply(false, fmt.Sprintf("failed to resolve URL: %v", uErr))
		return
	}
	proto := r.Proto
	if proto == "" {
		proto = conf.Proto
	}

	s.InfoWith("Operator requested connect to listener",
		slog.F("remote_addr", remoteAddr), slog.F("target", cu.String()))

	// Servers always connect to a listening client as operator.
	notifier := make(chan error, 1)
	go s.newConnector(cu, notifier, r.CertID, r.DNS, proto, r.TLSCert, r.TLSKey, conf.OperationGateway)

	select {
	case err := <-notifier:
		if err != nil {
			reply(false, err.Error())
			return
		}
		reply(true, "")
	case <-time.After(conf.Timeout):
		reply(false, "connection timeout")
	}
}

// replyJSON marshals v and replies to the request.
func (s *server) replyJSON(req *ssh.Request, v any, remoteAddr string) {
	payload, mErr := json.Marshal(v)
	if mErr != nil {
		s.ErrorWith("Failed to marshal operator reply",
			slog.F("remote_addr", remoteAddr), slog.F("type", req.Type), slog.F("err", mErr))
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	if req.WantReply {
		_ = req.Reply(true, payload)
	}
}

// projectOperatorSessionInfo builds a read-only OperatorSessionInfo summary
// for an agent session. It returns false if the session is nil or an operator link.
func (s *server) projectOperatorSessionInfo(sess *session.BidirectionalSession) (types.OperatorSessionInfo, bool) {
	if sess == nil || sess.GetPeerRole().IsOperator() {
		return types.OperatorSessionInfo{}, false
	}
	info := sess.GetPeerInfo()
	certID, fp := sess.GetCertInfo()
	item := types.OperatorSessionInfo{
		ID:       sess.GetID(),
		Role:     sess.GetPeerRole().String(),
		HostID:   hostID(fp, info),
		Hostname: info.Hostname,
		User:     info.User,
		System:   info.System,
		Arch:     info.Arch,
		Distro:   info.Distro,
		Shell:    info.Shell,
		AdvShell: info.AdvShell,
		Tags:     slices.Clone(info.Tags),
		Active:   sess.IsActive(),
		PtyOn:    sess.IsPtyOn(),
	}
	if addr := sess.GetRemoteAddr(); addr != nil {
		item.RemoteAddr = addr.String()
	}
	if s.authOn && certID != 0 {
		item.CertID = certID
	}
	if pid := sess.GetParentSessionID(); pid != 0 {
		item.ParentSessionID = pid
	}
	return item, true
}

// buildOperatorSessionList returns a read-only snapshot of the hub's
// agent sessions, sorted by ID.
func (s *server) buildOperatorSessionList() []types.OperatorSessionInfo {
	sessions := s.GetAllSessions()
	list := make([]types.OperatorSessionInfo, 0, len(sessions))
	for _, sess := range sessions {
		if item, ok := s.projectOperatorSessionInfo(sess); ok {
			list = append(list, item)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list
}

// buildOperatorRegistryList returns a read-only snapshot of the hub's host
// registry, refreshed from live sessions first. Enabled is false when the hub
// has no registry, so the operator can report that accurately.
func (s *server) buildOperatorRegistryList() types.OperatorRegistryList {
	out := types.OperatorRegistryList{Hosts: []types.OperatorHostInfo{}}
	if s.registry == nil {
		return out
	}
	out.Enabled = true
	// Refresh connectivity so the snapshot reflects current online/offline state.
	s.reconcileRegistry(false)
	for _, e := range s.registry.list() {
		out.Hosts = append(out.Hosts, types.OperatorHostInfo{
			HostID:    e.HostID,
			Online:    e.Online,
			System:    e.Info.System,
			Arch:      e.Info.Arch,
			User:      e.Info.User,
			Hostname:  e.Info.Hostname,
			Distro:    e.Info.Distro,
			Shell:     e.Info.Shell,
			AdvShell:  e.Info.AdvShell,
			Tags:      slices.Clone(e.Info.Tags),
			CertID:    e.CertID,
			SessionID: e.SessionID,
			LastSeen:  e.LastSeen.Format(time.RFC3339),
		})
	}
	return out
}

// buildOperatorCertList returns a snapshot of the hub's client-certificate
// jar, sorted by ID, including private-key material so the operator can save
// it locally.
func (s *server) buildOperatorCertList() types.OperatorCertList {
	out := types.OperatorCertList{Certs: []types.OperatorCertItem{}}
	if s.certTrack == nil {
		return out
	}
	s.certTrackMutex.Lock()
	defer s.certTrackMutex.Unlock()
	ids := make([]int64, 0, len(s.certTrack.Certs))
	for id := range s.certTrack.Certs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		kp := s.certTrack.Certs[id]
		out.Certs = append(out.Certs, types.OperatorCertItem{
			ID:          id,
			FingerPrint: kp.FingerPrint,
			PrivateKey:  kp.PrivateKey,
		})
	}
	return out
}

// handleOperatorCertNew mints a new jar entry on the hub and returns its ID,
// fingerprint and private key to the operator.
func (s *server) handleOperatorCertNew(req *ssh.Request, remoteAddr string) {
	kp, err := s.newCertItem()
	if err != nil {
		s.ErrorWith("Operator cert-new failed",
			slog.F("remote_addr", remoteAddr), slog.F("err", err))
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	// Resolve the new entry's ID by fingerprint so a concurrent add cannot
	// misattribute it.
	var id int64
	s.certTrackMutex.Lock()
	for cid, c := range s.certTrack.Certs {
		if c.FingerPrint == kp.FingerPrint {
			id = cid
			break
		}
	}
	s.certTrackMutex.Unlock()
	s.replyJSON(req, types.OperatorCertItem{
		ID:          id,
		FingerPrint: kp.FingerPrint,
		PrivateKey:  kp.PrivateKey,
	}, remoteAddr)
}

// handleOperatorCertRemove drops a jar entry named by the operator and
// acknowledges with an empty reply.
func (s *server) handleOperatorCertRemove(req *ssh.Request, remoteAddr string) {
	var rm types.OperatorCertRemoveReq
	if uErr := json.Unmarshal(req.Payload, &rm); uErr != nil || rm.ID <= 0 {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	if err := s.dropCertItem(rm.ID); err != nil {
		s.ErrorWith("Operator cert-remove failed",
			slog.F("remote_addr", remoteAddr), slog.F("cert_id", rm.ID), slog.F("err", err))
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	if req.WantReply {
		_ = req.Reply(true, nil)
	}
}

// buildOperatorCAResp returns the hub CA material in PEM, or an empty response
// when the hub has no CA.
func (s *server) buildOperatorCAResp() types.OperatorCAResp {
	if s.CertificateAuthority == nil {
		return types.OperatorCAResp{}
	}
	return types.OperatorCAResp{
		CertPEM: s.CertificateAuthority.CertPEM,
		KeyPEM:  s.CertificateAuthority.KeyPEM,
	}
}

// handleOperatorRelayRequest forwards a connection-level request to a target
// agent and returns the reply. For reverse-forward setup it stamps an origin
// token so the returning forwarded channel can be routed back to this operator.
func (s *server) handleOperatorRelayRequest(req *ssh.Request, opConn ssh.Conn, remoteAddr string) {
	var msg types.OperatorRelayRequestMsg
	if uErr := json.Unmarshal(req.Payload, &msg); uErr != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}

	sess, err := s.GetSession(int(msg.TargetID))
	if err != nil {
		s.DebugWith("Operator relay request for unknown session",
			slog.F("target", msg.TargetID), slog.F("remote_addr", remoteAddr))
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	agentConn := sess.GetSSHConn()
	if agentConn == nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}

	payload := msg.Payload
	var fwdToken string
	if msg.ReqType == conf.SSHRequestTcpIpForward || msg.ReqType == conf.SSHRequestSliderUDPForward {
		if np, token, ok := s.registerReverseForward(opConn, msg.TargetID, msg.Payload); ok {
			payload = np
			fwdToken = token
		}
	}

	ok, reply, sErr := agentConn.SendRequest(msg.ReqType, req.WantReply, payload)
	if sErr != nil {
		if fwdToken != "" {
			s.dropReverseForwardToken(fwdToken)
		}
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}

	switch {
	case fwdToken != "" && !ok:
		// Agent rejected the forward; forget the token.
		s.dropReverseForwardToken(fwdToken)
	case fwdToken != "":
		// Record the resolved bound port (in case the operator asked for port 0).
		s.recordReverseForwardPort(fwdToken, reply)
	case msg.ReqType == conf.SSHRequestCancelTcpIpForward && ok:
		s.dropReverseForwardByPort(opConn, msg.TargetID, msg.Payload)
	}

	if req.WantReply {
		_ = req.Reply(ok, reply)
	}
}

// registerReverseForward injects an origin token into a reverse-forward request
// payload and records the owning operator connection, so the agent's forwarded
// channel can be routed back to it. Returns the rewritten payload and the token.
func (s *server) registerReverseForward(opConn ssh.Conn, targetID int64, payload []byte) ([]byte, string, bool) {
	var fwd types.CustomTcpIpFwdRequest
	if uErr := json.Unmarshal(payload, &fwd); uErr != nil {
		return nil, "", false
	}
	token := fmt.Sprintf("rf-%d", atomic.AddInt64(&s.reverseFwdSeq, 1))
	fwd.Origin = token
	np, mErr := json.Marshal(fwd)
	if mErr != nil {
		return nil, "", false
	}
	var port uint32
	if fwd.TcpIpFwdRequest != nil {
		port = fwd.BindPort
	}
	s.operatorFwdsMutex.Lock()
	if s.operatorFwds == nil {
		s.operatorFwds = make(map[string]*operatorFwd)
	}
	s.operatorFwds[token] = &operatorFwd{opConn: opConn, targetID: targetID, port: port}
	s.operatorFwdsMutex.Unlock()
	return np, token, true
}

// recordReverseForwardPort updates a reverse-forward token with the resolved
// bound port from the agent's reply (when the operator requested port 0).
func (s *server) recordReverseForwardPort(token string, reply []byte) {
	if len(reply) == 0 {
		return
	}
	var resp types.TcpIpReqSuccess
	if uErr := ssh.Unmarshal(reply, &resp); uErr != nil || resp.BoundPort == 0 {
		return
	}
	s.operatorFwdsMutex.Lock()
	if fwd, ok := s.operatorFwds[token]; ok {
		fwd.port = resp.BoundPort
	}
	s.operatorFwdsMutex.Unlock()
}

// dropReverseForwardToken removes a single reverse-forward token.
func (s *server) dropReverseForwardToken(token string) {
	s.operatorFwdsMutex.Lock()
	delete(s.operatorFwds, token)
	s.operatorFwdsMutex.Unlock()
}

// dropReverseForwardByPort removes the reverse-forward owned by (opConn, target)
// on the bound port carried in a cancel-tcpip-forward payload.
func (s *server) dropReverseForwardByPort(opConn ssh.Conn, targetID int64, payload []byte) {
	var req types.TcpIpFwdRequest
	if uErr := ssh.Unmarshal(payload, &req); uErr != nil {
		return
	}
	s.operatorFwdsMutex.Lock()
	for token, fwd := range s.operatorFwds {
		if fwd.opConn == opConn && fwd.targetID == targetID && fwd.port == req.BindPort {
			delete(s.operatorFwds, token)
		}
	}
	s.operatorFwdsMutex.Unlock()
}

// dropReverseForwardsForConn removes every reverse-forward owned by an operator
// connection (used when that operator disconnects).
func (s *server) dropReverseForwardsForConn(opConn ssh.Conn) {
	s.operatorFwdsMutex.Lock()
	for token, fwd := range s.operatorFwds {
		if fwd.opConn == opConn {
			delete(s.operatorFwds, token)
		}
	}
	s.operatorFwdsMutex.Unlock()
}

// RelayForwardedChannel relays an agent-initiated forwarded channel (reverse
// forward) back to the operator that owns it, identified by the Origin token the
// agent echoed. It returns true when it claims the channel; false leaves it for
// local handling (e.g. a direct, non-operator forward). Implements
// session.ServerHooks.
func (s *server) RelayForwardedChannel(nc ssh.NewChannel) bool {
	var msg types.CustomTcpIpChannelMsg
	if uErr := json.Unmarshal(nc.ExtraData(), &msg); uErr != nil || msg.Origin == "" {
		return false
	}

	s.operatorFwdsMutex.Lock()
	owner, ok := s.operatorFwds[msg.Origin]
	s.operatorFwdsMutex.Unlock()
	if !ok {
		return false
	}

	wrapped, mErr := json.Marshal(types.OperatorRelayRequest{
		TargetID:    owner.targetID,
		ChannelType: nc.ChannelType(),
		Payload:     nc.ExtraData(),
	})
	if mErr != nil {
		return false
	}
	opChan, opReqs, oErr := owner.opConn.OpenChannel(conf.SSHChannelOperatorForwarded, wrapped)
	if oErr != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "operator relay unavailable")
		return true
	}
	agentChan, agentReqs, aErr := nc.Accept()
	if aErr != nil {
		_ = opChan.Close()
		return true
	}
	go proxyChannel(opChan, opReqs, agentChan, agentReqs)
	return true
}

// handleOperatorChannels dispatches operator-opened channels until the channel
// stream closes.
func (s *server) handleOperatorChannels(newChan <-chan ssh.NewChannel, remoteAddr string) {
	for nc := range newChan {
		switch nc.ChannelType() {
		case conf.SSHChannelOperatorRelay:
			go s.handleOperatorRelayChannel(nc, remoteAddr)
		case conf.SSHChannelSFTP, conf.SSHRequestShell, conf.SSHChannelSession,
			conf.SSHRequestExec, conf.SSHChannelInitSize:
			// Agent-served channels opened by an operator target the hub host
			// itself. Serve them via a hub-self session.
			sess := s.hubSelfSession()
			ncopy := nc
			go func() { _ = sess.RouteChannel(ncopy, ncopy.ChannelType()) }()
		default:
			s.DebugWith("Rejecting unsupported operator channel",
				slog.F("type", nc.ChannelType()), slog.F("remote_addr", remoteAddr))
			_ = nc.Reject(ssh.UnknownChannelType, "unsupported operator channel")
		}
	}
}

// handleOperatorRelayChannel forwards one operator channel to a target agent.
//
// It reads the wrapped {target, channel type, payload}, opens that exact channel
// on the agent's connection, and relays data and channel requests both ways.
// Generic: shell, sftp, socks and local forwarding all ride this one handler.
func (s *server) handleOperatorRelayChannel(nc ssh.NewChannel, remoteAddr string) {
	var req types.OperatorRelayRequest
	if uErr := json.Unmarshal(nc.ExtraData(), &req); uErr != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "invalid operator-relay payload")
		return
	}

	sess, err := s.GetSession(int(req.TargetID))
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, fmt.Sprintf("session %d not found", req.TargetID))
		return
	}
	if sess.GetPeerRole().IsOperator() {
		_ = nc.Reject(ssh.Prohibited, "relay not allowed against operator sessions")
		return
	}
	agentConn := sess.GetSSHConn()
	if agentConn == nil {
		_ = nc.Reject(ssh.ConnectionFailed, "target has no active connection")
		return
	}

	// Open the real channel on the agent first, so a rejection can be reported.
	agentChan, agentReqs, aErr := agentConn.OpenChannel(req.ChannelType, req.Payload)
	if aErr != nil {
		_ = nc.Reject(ssh.ConnectionFailed, fmt.Sprintf("agent rejected channel %q: %v", req.ChannelType, aErr))
		return
	}
	opChan, opReqs, acErr := nc.Accept()
	if acErr != nil {
		_ = agentChan.Close()
		s.ErrorWith("Failed to accept operator relay channel",
			slog.F("remote_addr", remoteAddr), slog.F("err", acErr))
		return
	}

	s.DebugWith("Relaying operator channel",
		slog.F("remote_addr", remoteAddr),
		slog.F("target", req.TargetID),
		slog.F("type", req.ChannelType))

	proxyChannel(opChan, opReqs, agentChan, agentReqs)
}

// relayStream copies both stdout and stderr from src to dst, closing dst's
// write side only after both streams finish so CloseWrite cannot race with or
// preempt in-flight extended data writes.
func relayStream(dst, src ssh.Channel) <-chan struct{} {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dst.Stderr(), src.Stderr())
	}()
	go func() {
		wg.Wait()
		_ = dst.CloseWrite()
		close(done)
	}()
	return done
}

// proxyChannel relays data and channel requests between the operator's channel
// a and the agent's channel b until one side closes, or data has ended both
// ways. A side's close ends its request stream, so a close is relayed only
// once what that side sent last has been forwarded: a shell's exit-status
// follows its EOF and precedes its close, and must reach the operator before
// the operator's channel is closed. The agent side goes first, as that is the
// direction such trailing requests travel; each drain is bounded so a peer
// that never completes its close does not pin the relay.
func proxyChannel(a ssh.Channel, aReqs <-chan *ssh.Request, b ssh.Channel, bReqs <-chan *ssh.Request) {
	bToA := relayStream(a, b)
	aToB := relayStream(b, a)
	data := make(chan struct{}, 2)
	go func() { <-bToA; data <- struct{}{} }()
	go func() { <-aToB; data <- struct{}{} }()
	aDone := make(chan struct{})
	bDone := make(chan struct{})
	go func() { forwardChannelRequests(aReqs, b); close(aDone) }()
	go func() { forwardChannelRequests(bReqs, a); close(bDone) }()
	select {
	case <-aDone:
	case <-bDone:
	case <-data:
		select {
		case <-aDone:
		case <-bDone:
		case <-data:
		}
	}
	_ = b.Close()
	drainRequests(bDone)
	drainRequests(bToA)
	_ = a.Close()
	drainRequests(aDone)
}

// drainRequests waits for a request forwarder to end, bounded.
func drainRequests(done <-chan struct{}) {
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

// forwardChannelRequests forwards channel requests one way, preserving replies.
func forwardChannelRequests(in <-chan *ssh.Request, out ssh.Channel) {
	for r := range in {
		ok, err := out.SendRequest(r.Type, r.WantReply, r.Payload)
		if r.WantReply {
			_ = r.Reply(ok && err == nil, nil)
		}
	}
}

const operatorEventQueueSize = 256

type inboundOperator struct {
	closeFn   func()
	events    chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func newInboundOperator(closeFn func()) *inboundOperator {
	return &inboundOperator{
		closeFn: closeFn,
		events:  make(chan []byte, operatorEventQueueSize),
		done:    make(chan struct{}),
	}
}

func (op *inboundOperator) stop() {
	op.closeOnce.Do(func() {
		close(op.done)
	})
}

func (s *server) registerInboundOperator(conn ssh.Conn, closeFn func()) {
	if conn == nil {
		return
	}
	op := newInboundOperator(closeFn)

	s.inboundOperatorsMutex.Lock()
	if s.inboundOperators == nil {
		s.inboundOperators = make(map[ssh.Conn]*inboundOperator)
	}
	if prev, ok := s.inboundOperators[conn]; ok && prev != nil {
		prev.stop()
	}
	s.inboundOperators[conn] = op
	s.inboundOperatorsMutex.Unlock()

	go s.runOperatorEventPump(conn, op)
}

func (s *server) unregisterInboundOperator(conn ssh.Conn) {
	s.inboundOperatorsMutex.Lock()
	op := s.inboundOperators[conn]
	delete(s.inboundOperators, conn)
	s.inboundOperatorsMutex.Unlock()

	if op != nil {
		op.stop()
	}

	// Drop any reverse forwards this operator owned.
	s.dropReverseForwardsForConn(conn)
}

func (s *server) closeInboundOperators() {
	s.inboundOperatorsMutex.Lock()
	ops := make(map[ssh.Conn]*inboundOperator, len(s.inboundOperators))
	for conn, op := range s.inboundOperators {
		ops[conn] = op
	}
	s.inboundOperators = make(map[ssh.Conn]*inboundOperator)
	s.inboundOperatorsMutex.Unlock()

	for conn, op := range ops {
		if op != nil {
			op.stop()
			if op.closeFn != nil {
				op.closeFn()
			}
		}
		if conn != nil {
			_ = conn.Close()
		}
	}
}

func (s *server) runOperatorEventPump(conn ssh.Conn, op *inboundOperator) {
	for {
		select {
		case <-op.done:
			return
		case payload := <-op.events:
			if _, _, err := conn.SendRequest(conf.SSHRequestOperatorEvent, false, payload); err != nil {
				if s.Logger != nil {
					s.DebugWith("Operator event send failed", slog.F("err", err))
				}
				return
			}
		}
	}
}

// broadcastOperatorEvent snapshots registered inbound operators under lock and
// dispatches the event over each connection without holding locks across I/O.
func (s *server) broadcastOperatorEvent(ev types.OperatorEvent) {
	s.inboundOperatorsMutex.Lock()
	if len(s.inboundOperators) == 0 {
		s.inboundOperatorsMutex.Unlock()
		return
	}
	ops := make([]*inboundOperator, 0, len(s.inboundOperators))
	for _, op := range s.inboundOperators {
		if op != nil {
			ops = append(ops, op)
		}
	}
	s.inboundOperatorsMutex.Unlock()

	if len(ops) == 0 {
		return
	}

	payload, err := json.Marshal(ev)
	if err != nil {
		if s.Logger != nil {
			s.ErrorWith("Failed to marshal operator event",
				slog.F("kind", ev.Kind), slog.F("err", err))
		}
		return
	}

	for _, op := range ops {
		select {
		case <-op.done:
		case op.events <- payload:
		default:
			if s.Logger != nil {
				s.DebugWith("Dropping operator event for slow operator",
					slog.F("kind", ev.Kind))
			}
		}
	}
}

// countOperatorSessionsLocked counts active non-operator sessions while
// s.sessionTrackMutex is held.
func (s *server) countOperatorSessionsLocked() int {
	if s.sessionTrack == nil {
		return 0
	}
	count := 0
	for _, sess := range s.sessionTrack.Sessions {
		if sess != nil && !sess.GetPeerRole().IsOperator() {
			count++
		}
	}
	return count
}

// notifySessionAdded emits a session_added operator event once peer info is
// populated for a tracked agent session.
func (s *server) notifySessionAdded(biSession *session.BidirectionalSession) {
	item, ok := s.projectOperatorSessionInfo(biSession)
	if !ok {
		return
	}

	s.sessionTrackMutex.Lock()
	if s.sessionTrack == nil {
		s.sessionTrackMutex.Unlock()
		return
	}
	id := biSession.GetID()
	if _, tracked := s.sessionTrack.Sessions[id]; !tracked {
		s.sessionTrackMutex.Unlock()
		return
	}
	if s.announcedSessions == nil {
		s.announcedSessions = make(map[int64]bool)
	}
	if s.announcedSessions[id] {
		s.sessionTrackMutex.Unlock()
		return
	}
	s.announcedSessions[id] = true
	count := s.countOperatorSessionsLocked()
	s.sessionTrackMutex.Unlock()

	s.broadcastOperatorEvent(types.OperatorEvent{
		Kind:    types.OperatorEventSessionAdded,
		Session: &item,
		Count:   count,
	})
}

// notifySessionRemoved emits a session_removed operator event after an agent
// session is removed from tracking.
func (s *server) notifySessionRemoved(id int64, count int) {
	s.broadcastOperatorEvent(types.OperatorEvent{
		Kind:      types.OperatorEventSessionRemoved,
		SessionID: id,
		Count:     count,
	})
}

// hubBaseInfo returns the hub's own host identity for an operator host-info
// request, used to drive a hub SFTP console.
func (s *server) hubBaseInfo() interpreter.BaseInfo {
	if s.serverInterpreter != nil {
		return s.serverInterpreter.BaseInfo
	}
	return interpreter.BaseInfo{}
}

// hubSelfSession returns an agent-role session that serves the hub host itself
// (its filesystem, shell, and exec) to operators. It is created once and reused,
// so operator-opened agent channels route through the standard serving handlers.
func (s *server) hubSelfSession() *session.BidirectionalSession {
	s.hubSelfOnce.Do(func() {
		sess := session.NewClientToServerSession(s.Logger, nil, nil, s.serverInterpreter, "operator")
		// The peer is the controlling operator; mirror the hub's own PTY support
		// so interactive shells allocate a PTY exactly when the host can.
		if s.serverInterpreter != nil {
			sess.SetPeerInfo(s.serverInterpreter.BaseInfo)
		}
		s.hubSelfSess = sess
	})
	return s.hubSelfSess
}
