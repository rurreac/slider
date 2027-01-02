package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/listener"
	"github.com/rurreac/slider/pkg/sconn"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// newHeadlessHub builds a minimal headless hub with its SSH host
// key and fingerprint set, suitable for driving buildRouter in tests.
func newHeadlessHub(t *testing.T) *server {
	t.Helper()
	kp, err := scrypt.NewServerKeyPair()
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	signer, err := scrypt.SignerFromKey(kp.PrivateKey)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	fp, err := scrypt.GenerateFingerprint(signer.PublicKey())
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	sshConf := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-slider-server"}
	sshConf.AddHostKey(signer)

	return &server{
		Logger:               slog.NewLogger("hub-test"),
		sshConf:              sshConf,
		serverKey:            signer,
		fingerprint:          fp,
		CertificateAuthority: kp.CertificateAuthority,
		sessionTrack:         &sessionTrack{Sessions: make(map[int64]*session.BidirectionalSession)},
		keepalive:            conf.MinKeepAlive,
		headless:             true,
		customProto:          "test-proto",
		statusCode:           http.StatusOK,
		urlRedirect:          &url.URL{},
	}
}

func injectAgent(s *server, user, host string) *session.BidirectionalSession {
	interp := &interpreter.Interpreter{BaseInfo: interpreter.BaseInfo{
		User: user, Hostname: host, System: "linux", Arch: "amd64",
	}}
	sess := session.NewServerFromClientSession(s.Logger, nil, nil, nil, interp, "10.0.0.5", nil)
	sess.SetPeerInfo(interp.BaseInfo)
	sess.SetPeerRole(session.AgentConnector)
	s.sessionTrack.Sessions[sess.GetID()] = sess
	return sess
}

// dialOperator connects to a hub's operator endpoint and completes the
// SSH handshake, verifying the hub fingerprint.
func dialOperator(t *testing.T, s *server, ts *httptest.Server) ssh.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + listener.OperatorWsPath
	wsConn, _, dErr := listener.DefaultWebSocketDialer.Dial(wsURL, nil)
	if dErr != nil {
		t.Fatalf("operator dial: %v", dErr)
	}
	netConn := sconn.WsConnToNetConn(wsConn)
	clientConf := &ssh.ClientConfig{
		User: "operator",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(s.serverKey)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got, gErr := scrypt.GenerateFingerprint(key)
			if gErr != nil {
				return gErr
			}
			if got != s.fingerprint {
				return fmt.Errorf("hub fingerprint mismatch")
			}
			return nil
		},
		Timeout: 5 * time.Second,
	}
	sshConn, chans, reqs, cErr := ssh.NewClientConn(netConn, wsURL, clientConf)
	if cErr != nil {
		_ = wsConn.Close()
		t.Fatalf("operator SSH handshake: %v", cErr)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "operator opens no channels here")
		}
	}()
	return sshConn
}

// TestInt_HubInventory verifies session-count and session-list over the
// operator connection, with fingerprint verification.
func TestInt_HubInventory(t *testing.T) {
	s := newHeadlessHub(t)
	injectAgent(s, "alice", "box1")
	// The projection reports the cert-jar entry an agent authenticated with
	// (only meaningful with client auth on).
	s.authOn = true
	for _, sess := range s.sessionTrack.Sessions {
		sess.SetCertInfo(7, "fp")
	}

	ts := httptest.NewServer(s.buildRouter())
	defer ts.Close()

	sshConn := dialOperator(t, s, ts)
	defer func() { _ = sshConn.Close() }()

	ok, reply, err := sshConn.SendRequest(conf.SSHRequestOperatorSessionCount, true, nil)
	if err != nil || !ok {
		t.Fatalf("session-count failed: ok=%v err=%v", ok, err)
	}
	var count types.OperatorSessionCount
	if uErr := json.Unmarshal(reply, &count); uErr != nil {
		t.Fatalf("decode count: %v", uErr)
	}
	if count.Count != 1 {
		t.Fatalf("expected count 1, got %d", count.Count)
	}

	ok, reply, err = sshConn.SendRequest(conf.SSHRequestOperatorSessionList, true, nil)
	if err != nil || !ok {
		t.Fatalf("session-list failed: ok=%v err=%v", ok, err)
	}
	var list types.OperatorSessionList
	if uErr := json.Unmarshal(reply, &list); uErr != nil {
		t.Fatalf("decode list: %v", uErr)
	}
	if len(list.Sessions) != 1 || list.Sessions[0].Hostname != "box1" || list.Sessions[0].User != "alice" || list.Sessions[0].HostID == "" {
		t.Fatalf("unexpected session list: %+v", list.Sessions)
	}
	if list.Sessions[0].CertID != 7 {
		t.Fatalf("expected cert_id 7, got %d", list.Sessions[0].CertID)
	}
}

// TestInt_OperatorEndpointHeadlessOnly verifies the operator endpoint is not
// registered when the server is not headless.
func TestInt_OperatorEndpointHeadlessOnly(t *testing.T) {
	s := newHeadlessHub(t)
	s.headless = false

	ts := httptest.NewServer(s.buildRouter())
	defer ts.Close()

	resp, err := http.Get(ts.URL + listener.OperatorWsPath)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for operator path when not headless, got %d", resp.StatusCode)
	}
}

// fakeNewChannel is a minimal ssh.NewChannel for testing RelayForwardedChannel's
// non-claiming paths (empty/unknown origin), which must not accept or reject.
type fakeNewChannel struct{ extra []byte }

func (f *fakeNewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	return nil, nil, fmt.Errorf("accept not expected")
}
func (f *fakeNewChannel) Reject(ssh.RejectionReason, string) error { return nil }
func (f *fakeNewChannel) ChannelType() string                      { return conf.SSHChannelForwardedTCPIP }
func (f *fakeNewChannel) ExtraData() []byte                        { return f.extra }

// TestRelayForwardedChannel_FallsThrough verifies the hub does not claim a
// forwarded channel that has no origin or an unknown origin, so plain local
// reverse forwarding is unaffected.
func TestRelayForwardedChannel_FallsThrough(t *testing.T) {
	s := &server{Logger: slog.NewLogger("relay-fwd-test")}

	// No origin: must not claim.
	noOrigin, _ := json.Marshal(types.CustomTcpIpChannelMsg{
		TcpIpChannelMsg: &types.TcpIpChannelMsg{DstHost: "127.0.0.1", DstPort: 3000},
	})
	if s.RelayForwardedChannel(&fakeNewChannel{extra: noOrigin}) {
		t.Error("expected false for a forwarded channel with no origin")
	}

	// Unknown origin: must not claim.
	unknown, _ := json.Marshal(types.CustomTcpIpChannelMsg{
		TcpIpChannelMsg: &types.TcpIpChannelMsg{DstHost: "127.0.0.1", DstPort: 3000},
		Origin:          "rf-does-not-exist",
	})
	if s.RelayForwardedChannel(&fakeNewChannel{extra: unknown}) {
		t.Error("expected false for a forwarded channel with an unknown origin")
	}
}

// TestReverseForwardCleanup verifies reverse-forward tokens are removed on cancel
// (by bound port) and on operator disconnect (by connection).
func TestReverseForwardCleanup(t *testing.T) {
	s := &server{Logger: slog.NewLogger("rf-clean")}
	payload, _ := json.Marshal(types.CustomTcpIpFwdRequest{
		TcpIpFwdRequest: &types.TcpIpFwdRequest{BindPort: 8080},
	})

	_, token, ok := s.registerReverseForward(nil, 7, payload)
	if !ok || token == "" {
		t.Fatal("registerReverseForward failed")
	}
	if len(s.operatorFwds) != 1 {
		t.Fatalf("expected 1 tracked forward, got %d", len(s.operatorFwds))
	}

	// Cancel by bound port removes it.
	s.dropReverseForwardByPort(nil, 7, ssh.Marshal(&types.TcpIpFwdRequest{BindPort: 8080}))
	if len(s.operatorFwds) != 0 {
		t.Fatalf("expected 0 after cancel, got %d", len(s.operatorFwds))
	}

	// Disconnect removes all forwards owned by the connection.
	if _, _, ok := s.registerReverseForward(nil, 7, payload); !ok {
		t.Fatal("re-register failed")
	}
	s.dropReverseForwardsForConn(nil)
	if len(s.operatorFwds) != 0 {
		t.Fatalf("expected 0 after disconnect purge, got %d", len(s.operatorFwds))
	}
}

// TestInt_RelayedSessionReportsParent verifies that a relay-tunneled session
// carries the proxy's session ID as parent_session_id in the operator list,
// while a directly-connected agent reports none. This is what lets an operator
// tell which proxy forwarded an otherwise address-less (127.0.0.1:0) session.
func TestInt_RelayedSessionReportsParent(t *testing.T) {
	s := newHeadlessHub(t)

	// The proxy agent (a relay) connects directly.
	proxyInterp := &interpreter.Interpreter{BaseInfo: interpreter.BaseInfo{
		User: "root", Hostname: "app-python", System: "linux", Arch: "arm64",
	}}
	proxy := session.NewServerFromClientSession(s.Logger, nil, nil, nil, proxyInterp, "10.0.0.5", nil)
	proxy.SetPeerInfo(proxyInterp.BaseInfo)
	proxy.SetPeerRole(session.AgentConnector)
	s.sessionTrack.Sessions[proxy.GetID()] = proxy

	// A downstream agent tunneled through the proxy: it reaches the hub over an
	// SSH channel (stub remote addr) with the proxy recorded as its parent.
	dbInterp := &interpreter.Interpreter{BaseInfo: interpreter.BaseInfo{
		User: "root", Hostname: "db-postgres", System: "linux", Arch: "arm64",
	}}
	db := session.NewServerFromClientSession(s.Logger, nil, nil, nil, dbInterp, "127.0.0.1:0", nil)
	db.SetPeerInfo(dbInterp.BaseInfo)
	db.SetPeerRole(session.AgentConnector)
	db.SetParentSessionID(proxy.GetID())
	s.sessionTrack.Sessions[db.GetID()] = db

	ts := httptest.NewServer(s.buildRouter())
	defer ts.Close()
	sshConn := dialOperator(t, s, ts)
	defer func() { _ = sshConn.Close() }()

	ok, reply, err := sshConn.SendRequest(conf.SSHRequestOperatorSessionList, true, nil)
	if err != nil || !ok {
		t.Fatalf("session-list failed: ok=%v err=%v", ok, err)
	}
	var list types.OperatorSessionList
	if uErr := json.Unmarshal(reply, &list); uErr != nil {
		t.Fatalf("decode list: %v", uErr)
	}

	var dbInfo *types.OperatorSessionInfo
	for i := range list.Sessions {
		switch list.Sessions[i].Hostname {
		case "db-postgres":
			dbInfo = &list.Sessions[i]
		case "app-python":
			if list.Sessions[i].ParentSessionID != 0 {
				t.Fatalf("direct agent should have no parent, got %d", list.Sessions[i].ParentSessionID)
			}
		}
	}
	if dbInfo == nil {
		t.Fatalf("db-postgres session not in list: %+v", list.Sessions)
	}
	if dbInfo.ParentSessionID != proxy.GetID() {
		t.Fatalf("expected parent_session_id %d, got %d", proxy.GetID(), dbInfo.ParentSessionID)
	}
}

// TestInt_OperatorConnectRoundTrip drives "connect --hub <handle>" end to end:
// the operator asks an attached hub to dial a listener, the hub runs its own
// connector, and the outcome travels back over the operator-connect request.
// Pointed at an unreachable address, the hub reports the failure (proving the
// request reached the hub, ran newConnector there, and the reply round-tripped).
func TestInt_OperatorConnectRoundTrip(t *testing.T) {
	hub := newHeadlessHub(t)
	ts := httptest.NewServer(hub.buildRouter())
	defer ts.Close()

	op := newOperatorServer()
	c, err := dialHub(ts.URL, hub.serverKey, "", nil)
	if err != nil {
		t.Fatalf("dialHub: %v", err)
	}
	defer c.close()
	op.addHub(c)

	// Grab a port that is bound but refusing the slider handshake is overkill;
	// a closed port gives a prompt, deterministic connection error.
	l, lErr := net.Listen("tcp", "127.0.0.1:0")
	if lErr != nil {
		t.Fatalf("listen: %v", lErr)
	}
	addr := l.Addr().String()
	_ = l.Close() // now nothing is listening there

	err = c.connectListener(types.OperatorConnectRequest{URL: addr})
	if err == nil {
		t.Fatal("expected connect to an unreachable listener to fail")
	}

	// Unknown handle is rejected locally, before any request is sent.
	if _, ok := op.getHub("nope"); ok {
		t.Fatal("getHub should not find an unattached handle")
	}
}

type bufferedNetConn struct {
	net.Conn
	writeCh chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newBufferedPipe() (net.Conn, net.Conn) {
	a, b := net.Pipe()
	return wrapBufferedConn(a), wrapBufferedConn(b)
}

func wrapBufferedConn(inner net.Conn) net.Conn {
	c := &bufferedNetConn{
		Conn:    inner,
		writeCh: make(chan []byte, 256),
		closed:  make(chan struct{}),
	}
	go func() {
		for {
			select {
			case <-c.closed:
				return
			case data := <-c.writeCh:
				if _, err := c.Conn.Write(data); err != nil {
					return
				}
			}
		}
	}()
	return c
}

func (c *bufferedNetConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case c.writeCh <- cp:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *bufferedNetConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

type pipeListener struct {
	acceptCh chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		acceptCh: make(chan net.Conn),
		closed:   make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	serverConn, clientConn := newBufferedPipe()
	select {
	case l.acceptCh <- serverConn:
		return clientConn, nil
	case <-l.closed:
		_ = serverConn.Close()
		_ = clientConn.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = serverConn.Close()
		_ = clientConn.Close()
		return nil, ctx.Err()
	}
}

func serveHubOverPipe(t *testing.T, hub *server) *pipeListener {
	t.Helper()
	pl := newPipeListener()
	httpSrv := &http.Server{Handler: hub.buildRouter()}
	go func() { _ = httpSrv.Serve(pl) }()
	t.Cleanup(func() {
		hub.Close()
		_ = httpSrv.Close()
		_ = pl.Close()
	})
	return pl
}

func dialOperatorOverPipe(t *testing.T, hub *server, pl *pipeListener) (ssh.Conn, <-chan *ssh.Request) {
	t.Helper()
	dialer := *listener.DefaultWebSocketDialer
	dialer.NetDialContext = pl.dialContext
	wsURL := "ws://hub.local" + listener.OperatorWsPath
	wsConn, _, dErr := dialer.Dial(wsURL, nil)
	if dErr != nil {
		t.Fatalf("operator pipe dial: %v", dErr)
	}
	netConn := sconn.WsConnToNetConn(wsConn)
	clientConf := &ssh.ClientConfig{
		User: "operator",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(hub.serverKey)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got, gErr := scrypt.GenerateFingerprint(key)
			if gErr != nil {
				return gErr
			}
			if got != hub.fingerprint {
				return fmt.Errorf("hub fingerprint mismatch")
			}
			return nil
		},
		Timeout: 5 * time.Second,
	}
	sshConn, chans, reqs, cErr := ssh.NewClientConn(netConn, wsURL, clientConf)
	if cErr != nil {
		_ = wsConn.Close()
		t.Fatalf("operator SSH handshake: %v", cErr)
	}
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "operator opens no channels here")
		}
	}()
	return sshConn, reqs
}

func dialAgentOverPipe(t *testing.T, hub *server, pl *pipeListener, signer ssh.Signer) (ssh.Conn, error) {
	t.Helper()
	dialer := *listener.DefaultWebSocketDialer
	dialer.NetDialContext = pl.dialContext
	wsURL := "ws://hub.local/"
	headers := http.Header{
		"Sec-WebSocket-Protocol":  {hub.customProto},
		"Sec-WebSocket-Operation": {conf.OperationAgent},
	}
	wsConn, _, dErr := dialer.Dial(wsURL, headers)
	if dErr != nil {
		return nil, dErr
	}
	netConn := sconn.WsConnToNetConn(wsConn)
	var auth []ssh.AuthMethod
	if signer != nil {
		auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	}
	clientConf := &ssh.ClientConfig{
		User:            "agent",
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	sshConn, chans, reqs, cErr := ssh.NewClientConn(netConn, wsURL, clientConf)
	if cErr != nil {
		_ = wsConn.Close()
		return nil, cErr
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "no channels")
		}
	}()
	return sshConn, nil
}

func sendAgentClientInfo(t *testing.T, agentConn ssh.Conn, info interpreter.BaseInfo) {
	t.Helper()
	payload, err := json.Marshal(&interpreter.Info{BaseInfo: info})
	if err != nil {
		t.Fatalf("marshal client-info: %v", err)
	}
	ok, _, err := agentConn.SendRequest(conf.SSHRequestClientInfo, true, payload)
	if err != nil || !ok {
		t.Fatalf("client-info request failed: ok=%v err=%v", ok, err)
	}
}

func readNextOperatorEvent(t *testing.T, reqs <-chan *ssh.Request) types.OperatorEvent {
	t.Helper()
	select {
	case req, ok := <-reqs:
		if !ok {
			t.Fatal("operator reqChan closed unexpectedly")
		}
		if req.Type != conf.SSHRequestOperatorEvent {
			t.Fatalf("expected request type %q, got %q", conf.SSHRequestOperatorEvent, req.Type)
		}
		if req.WantReply {
			t.Fatal("operator-event should not want reply")
		}
		var ev types.OperatorEvent
		if err := json.Unmarshal(req.Payload, &ev); err != nil {
			t.Fatalf("unmarshal OperatorEvent: %v", err)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(req.Payload, &raw); err != nil {
			t.Fatalf("unmarshal raw OperatorEvent: %v", err)
		}
		if _, hasCount := raw["count"]; !hasCount {
			t.Fatalf("expected count field in JSON payload: %s", string(req.Payload))
		}
		switch ev.Kind {
		case types.OperatorEventSessionAdded:
			if _, hasSessID := raw["session_id"]; hasSessID {
				t.Fatalf("did not expect session_id on session_added payload: %s", string(req.Payload))
			}
		case types.OperatorEventSessionRemoved:
			if _, hasSess := raw["session"]; hasSess {
				t.Fatalf("did not expect session on session_removed payload: %s", string(req.Payload))
			}
		}
		return ev
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for operator-event")
		return types.OperatorEvent{}
	}
}

func assertNoOperatorEvent(t *testing.T, reqs <-chan *ssh.Request, wait time.Duration) {
	t.Helper()
	select {
	case req, ok := <-reqs:
		if ok {
			t.Fatalf("expected no operator event, got %q (%s)", req.Type, string(req.Payload))
		}
	case <-time.After(wait):
	}
}

// TestOperatorPushEvents_SessionAddedAndRemoved verifies an attached operator
// receives session_added (with complete OperatorSessionInfo) and session_removed
// over its incoming reqChan when an agent connects and disconnects.
func TestOperatorPushEvents_SessionAddedAndRemoved(t *testing.T) {
	hub := newHeadlessHub(t)
	pl := serveHubOverPipe(t, hub)

	opConn, opReqs := dialOperatorOverPipe(t, hub, pl)
	defer func() { _ = opConn.Close() }()

	agentConn, err := dialAgentOverPipe(t, hub, pl, nil)
	if err != nil {
		t.Fatalf("agent dial: %v", err)
	}

	wantInfo := interpreter.BaseInfo{
		Hostname: "edge-box",
		User:     "alice",
		System:   "linux",
		Arch:     "amd64",
		Distro:   "ubuntu",
		Shell:    "zsh",
		Tags:     []string{"prod", "edge"},
		PtyOn:    true,
	}
	sendAgentClientInfo(t, agentConn, wantInfo)

	added := readNextOperatorEvent(t, opReqs)
	if added.Kind != types.OperatorEventSessionAdded {
		t.Fatalf("expected %q event, got %q", types.OperatorEventSessionAdded, added.Kind)
	}
	if added.Count != 1 {
		t.Fatalf("expected count 1 on session_added, got %d", added.Count)
	}
	if added.Session == nil {
		t.Fatal("expected non-nil Session on session_added")
	}
	if added.Session.HostID != hostID("", wantInfo) ||
		added.Session.Hostname != wantInfo.Hostname ||
		added.Session.User != wantInfo.User ||
		added.Session.System != wantInfo.System ||
		added.Session.Arch != wantInfo.Arch ||
		added.Session.Distro != wantInfo.Distro ||
		added.Session.Shell != wantInfo.Shell ||
		!slices.Equal(added.Session.Tags, wantInfo.Tags) ||
		added.Session.PtyOn != wantInfo.PtyOn ||
		added.Session.Role != session.AgentConnector.String() ||
		!added.Session.Active ||
		added.Session.RemoteAddr == "" {
		t.Fatalf("incomplete OperatorSessionInfo in session_added: %+v", *added.Session)
	}

	// Verify session-list agrees with the pushed projection.
	ok, reply, err := opConn.SendRequest(conf.SSHRequestOperatorSessionList, true, nil)
	if err != nil || !ok {
		t.Fatalf("session-list failed: ok=%v err=%v", ok, err)
	}
	var list types.OperatorSessionList
	if err := json.Unmarshal(reply, &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Sessions) != 1 || !reflect.DeepEqual(list.Sessions[0], *added.Session) {
		t.Fatalf("session-list mismatch: list=%+v pushed=%+v", list.Sessions, *added.Session)
	}

	// Disconnect agent and verify session_removed arrives with Count=0.
	_ = agentConn.Close()

	removed := readNextOperatorEvent(t, opReqs)
	if removed.Kind != types.OperatorEventSessionRemoved {
		t.Fatalf("expected %q event, got %q", types.OperatorEventSessionRemoved, removed.Kind)
	}
	if removed.Session != nil {
		t.Fatalf("expected nil Session on session_removed, got %+v", removed.Session)
	}
	if removed.SessionID != added.Session.ID {
		t.Fatalf("expected SessionID %d, got %d", added.Session.ID, removed.SessionID)
	}
	if removed.Count != 0 {
		t.Fatalf("expected count 0 on session_removed, got %d", removed.Count)
	}
}

// TestOperatorPushEvents_AuthAndIncompleteHandshake verifies rejected auth and
// pre-client-info disconnects do not emit spurious events, while an authorized
// agent emits complete session_added and session_removed events.
func TestOperatorPushEvents_AuthAndIncompleteHandshake(t *testing.T) {
	hub := newHeadlessHub(t)
	allowedKp, err := scrypt.NewEd25519KeyPair()
	if err != nil {
		t.Fatalf("new cert: %v", err)
	}
	allowedSigner, err := scrypt.SignerFromKey(allowedKp.PrivateKey)
	if err != nil {
		t.Fatalf("allowed signer: %v", err)
	}
	hub.certTrack = &scrypt.CertTrack{
		Certs: map[int64]*scrypt.KeyPair{1: allowedKp},
	}
	hub.authOn = true
	hub.sshConf.NoClientAuth = false
	hub.sshConf.PublicKeyCallback = hub.clientVerification

	badKp, err := scrypt.NewEd25519KeyPair()
	if err != nil {
		t.Fatalf("bad cert: %v", err)
	}
	badSigner, err := scrypt.SignerFromKey(badKp.PrivateKey)
	if err != nil {
		t.Fatalf("bad signer: %v", err)
	}

	pl := serveHubOverPipe(t, hub)
	opConn, opReqs := dialOperatorOverPipe(t, hub, pl)
	defer func() { _ = opConn.Close() }()

	// 1. Unauthorized agent rejected at SSH handshake.
	if _, err := dialAgentOverPipe(t, hub, pl, badSigner); err == nil {
		t.Fatal("expected unauthorized agent SSH handshake to fail")
	}
	assertNoOperatorEvent(t, opReqs, 80*time.Millisecond)

	// 2. Authorized agent disconnects before sending client-info.
	incompleteConn, err := dialAgentOverPipe(t, hub, pl, allowedSigner)
	if err != nil {
		t.Fatalf("authorized agent dial: %v", err)
	}
	_ = incompleteConn.Close()
	assertNoOperatorEvent(t, opReqs, 80*time.Millisecond)

	// 3. Authorized agent sends client-info then disconnects.
	goodConn, err := dialAgentOverPipe(t, hub, pl, allowedSigner)
	if err != nil {
		t.Fatalf("authorized agent dial: %v", err)
	}
	sendAgentClientInfo(t, goodConn, interpreter.BaseInfo{
		Hostname: "authed-box",
		User:     "bob",
		System:   "darwin",
		Arch:     "arm64",
	})
	added := readNextOperatorEvent(t, opReqs)
	if added.Kind != types.OperatorEventSessionAdded || added.Session == nil || added.Session.Hostname != "authed-box" || added.Session.CertID != 1 || added.Count != 1 {
		t.Fatalf("unexpected added event: %+v", added)
	}

	_ = goodConn.Close()
	removed := readNextOperatorEvent(t, opReqs)
	if removed.Kind != types.OperatorEventSessionRemoved || removed.SessionID != added.Session.ID || removed.Count != 0 {
		t.Fatalf("unexpected removed event: %+v", removed)
	}
}

// TestOperatorPushEvents_RelaySession verifies relayed sessions connected via
// HandleRelayConnect emit session_added after peer info and session_removed on drop.
func TestOperatorPushEvents_RelaySession(t *testing.T) {
	hub := newHeadlessHub(t)
	pl := serveHubOverPipe(t, hub)

	opConn, opReqs := dialOperatorOverPipe(t, hub, pl)
	defer func() { _ = opConn.Close() }()

	relayServerConn, relayClientConn := newBufferedPipe()
	go hub.HandleRelayConnect(relayServerConn, 99)

	clientConf := &ssh.ClientConfig{
		User:            "relay-agent",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	agentConn, chans, reqs, err := ssh.NewClientConn(relayClientConn, "relay-pipe", clientConf)
	if err != nil {
		t.Fatalf("relay agent SSH handshake: %v", err)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "no channels")
		}
	}()

	sendAgentClientInfo(t, agentConn, interpreter.BaseInfo{
		Hostname: "pivot-node",
		User:     "carol",
		System:   "linux",
		Arch:     "amd64",
	})

	added := readNextOperatorEvent(t, opReqs)
	if added.Kind != types.OperatorEventSessionAdded || added.Session == nil || added.Session.Hostname != "pivot-node" || added.Session.ParentSessionID != 99 || added.Count != 1 {
		t.Fatalf("unexpected relay added event: %+v", added)
	}

	_ = agentConn.Close()
	removed := readNextOperatorEvent(t, opReqs)
	if removed.Kind != types.OperatorEventSessionRemoved || removed.SessionID != added.Session.ID || removed.Count != 0 {
		t.Fatalf("unexpected relay removed event: %+v", removed)
	}
}

// TestOperatorPushEvents_ClosedOperatorGraceful verifies a closed or unreading
// operator connection does not block or disrupt delivery to healthy operators.
func TestOperatorPushEvents_ClosedOperatorGraceful(t *testing.T) {
	hub := newHeadlessHub(t)
	pl := serveHubOverPipe(t, hub)

	staleConn, _ := dialOperatorOverPipe(t, hub, pl)
	healthyConn, healthyReqs := dialOperatorOverPipe(t, hub, pl)
	defer func() { _ = healthyConn.Close() }()

	// Close the first operator abruptly; broadcast must remain non-blocking.
	_ = staleConn.Close()

	agentConn, err := dialAgentOverPipe(t, hub, pl, nil)
	if err != nil {
		t.Fatalf("agent dial: %v", err)
	}
	sendAgentClientInfo(t, agentConn, interpreter.BaseInfo{
		Hostname: "steady-box",
		User:     "dave",
		System:   "linux",
		Arch:     "amd64",
	})

	added := readNextOperatorEvent(t, healthyReqs)
	if added.Kind != types.OperatorEventSessionAdded || added.Session == nil || added.Session.Hostname != "steady-box" {
		t.Fatalf("unexpected event for healthy operator: %+v", added)
	}

	_ = agentConn.Close()
	removed := readNextOperatorEvent(t, healthyReqs)
	if removed.Kind != types.OperatorEventSessionRemoved || removed.SessionID != added.Session.ID || removed.Count != 0 {
		t.Fatalf("unexpected removed event for healthy operator: %+v", removed)
	}
}

// TestOperatorPushEvents_StalledOperatorNonBlocking verifies that a connected
// operator that stops draining events never blocks broadcastOperatorEvent even
// when more than operatorEventQueueSize events are broadcast.
func TestOperatorPushEvents_StalledOperatorNonBlocking(t *testing.T) {
	hub := newHeadlessHub(t)
	pl := serveHubOverPipe(t, hub)

	// Connected operator that never reads from its reqChan.
	stalledConn, _ := dialOperatorOverPipe(t, hub, pl)
	defer func() { _ = stalledConn.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range operatorEventQueueSize + 32 {
			hub.broadcastOperatorEvent(types.OperatorEvent{
				Kind:      types.OperatorEventSessionRemoved,
				SessionID: int64(i + 1),
				Count:     0,
			})
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("broadcastOperatorEvent blocked on stalled operator")
	}
}

// TestOperatorPushEvents_ListenerSessionWithAuthOn verifies a listener-role
// agent session (ServerToListenerSession) with hub authOn=true completes
// handshake and emits session_added (agent/l) and session_removed.
func TestOperatorPushEvents_ListenerSessionWithAuthOn(t *testing.T) {
	hub := newHeadlessHub(t)
	hub.authOn = true
	hub.sshConf.NoClientAuth = false
	hub.sshConf.PublicKeyCallback = hub.clientVerification

	pl := serveHubOverPipe(t, hub)
	opConn, opReqs := dialOperatorOverPipe(t, hub, pl)
	defer func() { _ = opConn.Close() }()

	serverConn, clientConn := newBufferedPipe()
	sshConf := *hub.sshConf
	biSession := session.NewServerToListenerSession(
		hub.Logger,
		nil,
		nil,
		&sshConf,
		hub.serverInterpreter,
		"pipe",
		nil,
	)
	biSession.SetRawConn(serverConn)
	biSession.SetRole(session.OperatorConnector)
	biSession.SetPeerRole(session.AgentListener)
	biSession.SetSSHConfig(&sshConf)

	notifier := make(chan error, 1)
	biSession.AddNotifier(notifier)
	hub.registerSession(biSession)
	go func() {
		defer hub.dropWebSocketSession(biSession)
		hub.NewSSHServer(biSession)
	}()

	agentSSH, chans, reqs, err := ssh.NewClientConn(clientConn, "listener-pipe", &ssh.ClientConfig{
		User:            "listener-agent",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("listener SSH handshake: %v", err)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "no channels")
		}
	}()

	if nErr := <-notifier; nErr != nil {
		t.Fatalf("listener notifier error: %v", nErr)
	}

	sendAgentClientInfo(t, agentSSH, interpreter.BaseInfo{
		Hostname: "listener-box",
		User:     "eve",
		System:   "linux",
		Arch:     "arm64",
	})

	added := readNextOperatorEvent(t, opReqs)
	if added.Kind != types.OperatorEventSessionAdded || added.Session == nil ||
		added.Session.Role != session.AgentListener.String() ||
		added.Session.Hostname != "listener-box" ||
		added.Count != 1 {
		t.Fatalf("unexpected listener added event: %+v", added)
	}

	_ = agentSSH.Close()
	removed := readNextOperatorEvent(t, opReqs)
	if removed.Kind != types.OperatorEventSessionRemoved || removed.SessionID != added.Session.ID || removed.Count != 0 {
		t.Fatalf("unexpected listener removed event: %+v", removed)
	}
}

// TestBuildOperatorSessionList_HostID verifies OperatorSessionInfo.HostID is
// populated from cert fingerprint + peer info even when s.registry is nil, and
// matches OperatorHostInfo.HostID from buildOperatorRegistryList.
func TestBuildOperatorSessionList_HostID(t *testing.T) {
	s := newHeadlessHub(t)
	if s.registry != nil {
		t.Fatal("expected newHeadlessHub to start with nil registry")
	}

	s1 := injectAgent(s, "alice", "box1")
	s1.SetCertInfo(7, "fp-alice-1")

	s2 := injectAgent(s, "alice", "box1")
	s2.SetCertInfo(8, "fp-alice-2")

	s3 := injectAgent(s, "bob", "box2") // no cert info (fp == "")

	sessions := s.buildOperatorSessionList()
	if len(sessions) != 3 {
		t.Fatalf("expected 3 sessions, got %d", len(sessions))
	}
	for _, sess := range sessions {
		if sess.HostID == "" {
			t.Fatalf("expected HostID to be populated on session %+v", sess)
		}
	}
	if sessions[0].HostID == sessions[1].HostID {
		t.Fatalf("expected distinct cert fingerprints to yield distinct HostIDs, both got %q", sessions[0].HostID)
	}
	if want := hostID("fp-alice-1", s1.GetPeerInfo()); sessions[0].HostID != want {
		t.Fatalf("session 0 HostID = %q, want %q", sessions[0].HostID, want)
	}
	if want := hostID("", s3.GetPeerInfo()); sessions[2].HostID != want {
		t.Fatalf("session 2 HostID = %q, want %q", sessions[2].HostID, want)
	}

	// Verify JSON tag ("host_id,omitempty").
	rawWith, err := json.Marshal(sessions[0])
	if err != nil {
		t.Fatalf("marshal session with HostID: %v", err)
	}
	if !strings.Contains(string(rawWith), fmt.Sprintf(`"host_id":%q`, sessions[0].HostID)) {
		t.Fatalf("expected host_id in JSON %s", rawWith)
	}
	rawWithout, err := json.Marshal(types.OperatorSessionInfo{ID: 99, Role: "agent"})
	if err != nil {
		t.Fatalf("marshal session without HostID: %v", err)
	}
	if strings.Contains(string(rawWithout), "host_id") {
		t.Fatalf("expected empty HostID to be omitted in JSON %s", rawWithout)
	}

	// Enable registry and confirm OperatorSessionInfo.HostID matches OperatorHostInfo.HostID.
	s.registry = newHostRegistry(filepath.Join(t.TempDir(), hostRegistryFile), 0, s.Logger)
	regList := s.buildOperatorRegistryList()
	if !regList.Enabled {
		t.Fatal("expected registry list to report Enabled=true")
	}
	if len(regList.Hosts) != 3 {
		t.Fatalf("expected 3 registry hosts, got %d", len(regList.Hosts))
	}

	hostBySession := make(map[int64]string, len(regList.Hosts))
	for _, h := range regList.Hosts {
		hostBySession[h.SessionID] = h.HostID
	}
	for _, sess := range sessions {
		got, ok := hostBySession[sess.ID]
		if !ok {
			t.Fatalf("session %d missing from registry list", sess.ID)
		}
		if sess.HostID != got {
			t.Errorf("session %d HostID mismatch: OperatorSessionInfo=%q, OperatorHostInfo=%q", sess.ID, sess.HostID, got)
		}
	}
}

func injectAgentWithInfo(s *server, info interpreter.BaseInfo) *session.BidirectionalSession {
	interp := &interpreter.Interpreter{BaseInfo: info}
	sess := session.NewServerFromClientSession(s.Logger, nil, nil, nil, interp, "10.0.0.5", nil)
	sess.SetPeerInfo(info)
	sess.SetPeerRole(session.AgentConnector)
	s.sessionTrack.Sessions[sess.GetID()] = sess
	return sess
}

// TestOperatorMetadataProjection verifies Distro, Shell, and Tags are projected
// onto both OperatorSessionInfo and OperatorHostInfo (and omitted in JSON when empty).
func TestOperatorMetadataProjection(t *testing.T) {
	s := newHeadlessHub(t)
	s.registry = newHostRegistry(filepath.Join(t.TempDir(), hostRegistryFile), 0, s.Logger)

	richSess := injectAgentWithInfo(s, interpreter.BaseInfo{
		User:     "alice",
		Hostname: "app1",
		System:   "linux",
		Arch:     "amd64",
		Distro:   "ubuntu",
		Shell:    "bash",
		AdvShell: "zsh",
		Tags:     []string{"prod", "web"},
		PtyOn:    true,
	})
	bareSess := injectAgentWithInfo(s, interpreter.BaseInfo{
		User:     "bob",
		Hostname: "box2",
		System:   "darwin",
		Arch:     "arm64",
	})

	sessions := s.buildOperatorSessionList()
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(sessions))
	}

	var richItem, bareItem types.OperatorSessionInfo
	for _, item := range sessions {
		switch item.ID {
		case richSess.GetID():
			richItem = item
		case bareSess.GetID():
			bareItem = item
		}
	}
	if richItem.Distro != "ubuntu" || richItem.Shell != "bash" || richItem.AdvShell != "zsh" || !slices.Equal(richItem.Tags, []string{"prod", "web"}) {
		t.Fatalf("unexpected rich session metadata: %+v", richItem)
	}
	if bareItem.Distro != "" || bareItem.Shell != "" || bareItem.AdvShell != "" || bareItem.Tags != nil {
		t.Fatalf("unexpected bare session metadata: %+v", bareItem)
	}

	// Empty metadata fields must be omitted from JSON.
	bareJSON, err := json.Marshal(bareItem)
	if err != nil {
		t.Fatalf("marshal bare session: %v", err)
	}
	for _, omitted := range []string{`"distro"`, `"shell"`, `"adv_shell"`, `"tags"`} {
		if strings.Contains(string(bareJSON), omitted) {
			t.Errorf("expected %s to be omitted from session JSON: %s", omitted, bareJSON)
		}
	}

	// Mutating projected slice must not mutate session state.
	richItem.Tags[0] = "mutated"
	if got := richSess.GetPeerInfo().Tags[0]; got != "prod" {
		t.Fatalf("session Tags mutated via projection: got %q, want %q", got, "prod")
	}

	// Verify projection onto OperatorHostInfo in registry list.
	regList := s.buildOperatorRegistryList()
	if !regList.Enabled || len(regList.Hosts) != 2 {
		t.Fatalf("unexpected registry list: %+v", regList)
	}
	var richHost, bareHost types.OperatorHostInfo
	for _, h := range regList.Hosts {
		switch h.Hostname {
		case "app1":
			richHost = h
		case "box2":
			bareHost = h
		}
	}
	if richHost.Distro != "ubuntu" || richHost.Shell != "bash" || richHost.AdvShell != "zsh" || !slices.Equal(richHost.Tags, []string{"prod", "web"}) {
		t.Fatalf("unexpected rich host metadata: %+v", richHost)
	}
	bareHostJSON, err := json.Marshal(bareHost)
	if err != nil {
		t.Fatalf("marshal bare host: %v", err)
	}
	for _, omitted := range []string{`"distro"`, `"shell"`, `"tags"`} {
		if strings.Contains(string(bareHostJSON), omitted) {
			t.Errorf("expected %s to be omitted from host JSON: %s", omitted, bareHostJSON)
		}
	}
}

// TestInt_OperatorMetadataProjection verifies Distro, Shell, and Tags round-trip
// over the operator SSH requests for both session-list and registry-list.
func TestInt_OperatorMetadataProjection(t *testing.T) {
	s := newHeadlessHub(t)
	s.registry = newHostRegistry(filepath.Join(t.TempDir(), hostRegistryFile), 0, s.Logger)

	injectAgentWithInfo(s, interpreter.BaseInfo{
		User:     "alice",
		Hostname: "app1",
		System:   "linux",
		Arch:     "amd64",
		Distro:   "alpine",
		Shell:    "ash",
		Tags:     []string{"edge", "k8s"},
	})

	ts := httptest.NewServer(s.buildRouter())
	defer ts.Close()

	sshConn := dialOperator(t, s, ts)
	defer func() { _ = sshConn.Close() }()

	ok, reply, err := sshConn.SendRequest(conf.SSHRequestOperatorSessionList, true, nil)
	if err != nil || !ok {
		t.Fatalf("session-list failed: ok=%v err=%v", ok, err)
	}
	var sessList types.OperatorSessionList
	if uErr := json.Unmarshal(reply, &sessList); uErr != nil {
		t.Fatalf("decode session list: %v", uErr)
	}
	if len(sessList.Sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sessList.Sessions))
	}
	gotSess := sessList.Sessions[0]
	if gotSess.Distro != "alpine" || gotSess.Shell != "ash" || !slices.Equal(gotSess.Tags, []string{"edge", "k8s"}) {
		t.Fatalf("unexpected session projection: %+v", gotSess)
	}

	ok, reply, err = sshConn.SendRequest(conf.SSHRequestOperatorRegistryList, true, nil)
	if err != nil || !ok {
		t.Fatalf("registry-list failed: ok=%v err=%v", ok, err)
	}
	var regList types.OperatorRegistryList
	if uErr := json.Unmarshal(reply, &regList); uErr != nil {
		t.Fatalf("decode registry list: %v", uErr)
	}
	if !regList.Enabled || len(regList.Hosts) != 1 {
		t.Fatalf("unexpected registry list: %+v", regList)
	}
	gotHost := regList.Hosts[0]
	if gotHost.Distro != "alpine" || gotHost.Shell != "ash" || !slices.Equal(gotHost.Tags, []string{"edge", "k8s"}) {
		t.Fatalf("unexpected host projection: %+v", gotHost)
	}
}

type opMemStream struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newOpMemStream() *opMemStream {
	m := &opMemStream{}
	m.cond = sync.NewCond(&m.mu)
	return m
}

func (m *opMemStream) Read(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for m.buf.Len() == 0 && !m.closed {
		m.cond.Wait()
	}
	if m.buf.Len() == 0 && m.closed {
		return 0, io.EOF
	}
	return m.buf.Read(p)
}

func (m *opMemStream) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := m.buf.Write(p)
	m.cond.Broadcast()
	return n, err
}

func (m *opMemStream) Close() error {
	m.mu.Lock()
	m.closed = true
	m.cond.Broadcast()
	m.mu.Unlock()
	return nil
}

type opMemConn struct {
	r *opMemStream
	w *opMemStream
}

func newOpBufferedConnPair() (net.Conn, net.Conn) {
	aToB := newOpMemStream()
	bToA := newOpMemStream()
	return &opMemConn{r: bToA, w: aToB}, &opMemConn{r: aToB, w: bToA}
}

func (c *opMemConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *opMemConn) Write(p []byte) (int, error)        { return c.w.Write(p) }
func (c *opMemConn) Close() error                       { _ = c.r.Close(); return c.w.Close() }
func (c *opMemConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *opMemConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2} }
func (c *opMemConn) SetDeadline(_ time.Time) error      { return nil }
func (c *opMemConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *opMemConn) SetWriteDeadline(_ time.Time) error { return nil }

func newOperatorTestSSHPair(t *testing.T, signer ssh.Signer) (ssh.Conn, ssh.Conn, <-chan ssh.NewChannel) {
	t.Helper()
	serverConf := &ssh.ServerConfig{NoClientAuth: true}
	serverConf.AddHostKey(signer)

	serverRaw, clientRaw := newOpBufferedConnPair()
	type srvRes struct {
		conn  ssh.Conn
		chans <-chan ssh.NewChannel
		err   error
	}
	ready := make(chan srvRes, 1)
	go func() {
		sConn, sChans, sReqs, sErr := ssh.NewServerConn(serverRaw, serverConf)
		if sErr != nil {
			_ = serverRaw.Close()
			ready <- srvRes{err: sErr}
			return
		}
		go ssh.DiscardRequests(sReqs)
		ready <- srvRes{conn: sConn, chans: sChans}
	}()

	clientConf := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	cConn, cChans, cReqs, err := ssh.NewClientConn(clientRaw, "pipe", clientConf)
	if err != nil {
		_ = clientRaw.Close()
		t.Fatalf("NewClientConn: %v", err)
	}
	go ssh.DiscardRequests(cReqs)
	go func() {
		for nc := range cChans {
			_ = nc.Reject(ssh.Prohibited, "unexpected")
		}
	}()

	srv := <-ready
	if srv.err != nil {
		_ = cConn.Close()
		t.Fatalf("NewServerConn: %v", srv.err)
	}
	t.Cleanup(func() {
		_ = cConn.Close()
		_ = srv.conn.Close()
	})
	return cConn, srv.conn, srv.chans
}

func openOperatorAcceptedChannel(t *testing.T, clientConn ssh.Conn, serverChans <-chan ssh.NewChannel, chanType string) (ssh.Channel, <-chan *ssh.Request, ssh.Channel, <-chan *ssh.Request) {
	t.Helper()
	type srvAccepted struct {
		ch   ssh.Channel
		reqs <-chan *ssh.Request
		err  error
	}
	accepted := make(chan srvAccepted, 1)
	go func() {
		nc := <-serverChans
		ch, reqs, err := nc.Accept()
		accepted <- srvAccepted{ch: ch, reqs: reqs, err: err}
	}()
	cCh, cReqs, err := clientConn.OpenChannel(chanType, nil)
	if err != nil {
		t.Fatalf("OpenChannel(%s): %v", chanType, err)
	}
	srv := <-accepted
	if srv.err != nil {
		_ = cCh.Close()
		t.Fatalf("Accept(%s): %v", chanType, srv.err)
	}
	return cCh, cReqs, srv.ch, srv.reqs
}

// TestProxyChannel_ForwardsStderrAndExitStatus verifies the hub relay copies
// stdout and stderr separately in both directions without mixing or window stall,
// and delivers trailing exit-status after draining stderr.
func TestProxyChannel_ForwardsStderrAndExitStatus(t *testing.T) {
	kp, err := scrypt.NewServerKeyPair()
	if err != nil {
		t.Fatalf("NewServerKeyPair: %v", err)
	}
	signer, err := scrypt.SignerFromKey(kp.PrivateKey)
	if err != nil {
		t.Fatalf("SignerFromKey: %v", err)
	}

	// Operator <-> Hub (a) and Hub (b) <-> Agent.
	opClient, _, hubOpChans := newOperatorTestSSHPair(t, signer)
	hubAgentClient, _, agentChans := newOperatorTestSSHPair(t, signer)

	opChan, opReqs, hubOpChan, hubOpReqs := openOperatorAcceptedChannel(t, opClient, hubOpChans, "exec")
	defer func() { _ = opChan.Close() }()

	hubAgentChan, hubAgentReqs, agentChan, agentReqs := openOperatorAcceptedChannel(t, hubAgentClient, agentChans, "exec")
	go ssh.DiscardRequests(agentReqs)

	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		proxyChannel(hubOpChan, hubOpReqs, hubAgentChan, hubAgentReqs)
	}()

	// Verify operator -> agent stderr direction works across the relay too.
	const wantOpStderr = "op-stderr\n"
	opErrRecv := make(chan error, 1)
	go func() {
		buf := make([]byte, len(wantOpStderr))
		_, rErr := io.ReadFull(agentChan.Stderr(), buf)
		if rErr != nil {
			opErrRecv <- rErr
			return
		}
		if string(buf) != wantOpStderr {
			opErrRecv <- fmt.Errorf("agent got op stderr %q, want %q", string(buf), wantOpStderr)
			return
		}
		opErrRecv <- nil
	}()
	if _, wErr := io.WriteString(opChan.Stderr(), wantOpStderr); wErr != nil {
		t.Fatalf("write op stderr: %v", wErr)
	}
	if rErr := <-opErrRecv; rErr != nil {
		t.Fatalf("operator->agent stderr failed: %v", rErr)
	}

	const wantStdout = "relay-stdout\n"
	wantStderr := strings.Repeat("R", 2*1024*1024+256) + "\nrelay-stderr\n"

	var gotOut, gotErr bytes.Buffer
	var gotExit uint32
	var gotExitReq bool
	var opWG sync.WaitGroup
	opWG.Add(3)
	go func() {
		defer opWG.Done()
		_, _ = io.Copy(&gotOut, opChan)
	}()
	go func() {
		defer opWG.Done()
		_, _ = io.Copy(&gotErr, opChan.Stderr())
	}()
	go func() {
		defer opWG.Done()
		for r := range opReqs {
			if r.Type == conf.SSHRequestExitStatus && len(r.Payload) >= 4 {
				gotExit = binary.BigEndian.Uint32(r.Payload[:4])
				gotExitReq = true
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		}
	}()

	var agentWG sync.WaitGroup
	agentWG.Add(2)
	go func() {
		defer agentWG.Done()
		_, _ = io.WriteString(agentChan, wantStdout)
	}()
	go func() {
		defer agentWG.Done()
		_, _ = io.WriteString(agentChan.Stderr(), wantStderr)
	}()
	agentWG.Wait()
	_ = agentChan.CloseWrite()
	exitPayload := make([]byte, 4)
	binary.BigEndian.PutUint32(exitPayload, 5)
	_, _ = agentChan.SendRequest(conf.SSHRequestExitStatus, false, exitPayload)
	_ = agentChan.Close()

	select {
	case <-proxyDone:
	case <-time.After(5 * time.Second):
		t.Fatal("proxyChannel timed out")
	}
	opWG.Wait()

	if !gotExitReq || gotExit != 5 {
		t.Fatalf("exit status = (%v, %d), want (true, 5)", gotExitReq, gotExit)
	}
	if gotOut.String() != wantStdout {
		t.Fatalf("stdout = %q, want %q", gotOut.String(), wantStdout)
	}
	if gotErr.String() != wantStderr {
		t.Fatalf("stderr length = %d, want %d", gotErr.Len(), len(wantStderr))
	}
}
