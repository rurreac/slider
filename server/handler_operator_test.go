package server

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"slider/pkg/conf"
	"slider/pkg/interpreter"
	"slider/pkg/listener"
	"slider/pkg/sconn"
	"slider/pkg/scrypt"
	"slider/pkg/session"
	"slider/pkg/slog"
	"slider/pkg/types"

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
		headless:             true,
		customProto:          "test-proto",
		statusCode:           http.StatusOK,
		urlRedirect:          &url.URL{},
	}
}

func injectAgent(s *server, user, host string) {
	interp := &interpreter.Interpreter{BaseInfo: interpreter.BaseInfo{
		User: user, Hostname: host, System: "linux", Arch: "amd64",
	}}
	sess := session.NewServerFromClientSession(s.Logger, nil, nil, nil, interp, "10.0.0.5", nil)
	sess.SetPeerInfo(interp.BaseInfo)
	sess.SetPeerRole(session.AgentConnector)
	s.sessionTrack.Sessions[sess.GetID()] = sess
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
	if len(list.Sessions) != 1 || list.Sessions[0].Hostname != "box1" || list.Sessions[0].User != "alice" {
		t.Fatalf("unexpected session list: %+v", list.Sessions)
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
