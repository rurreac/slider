package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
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
