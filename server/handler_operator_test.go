package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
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
		Shell:    "zsh",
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
	if richItem.Distro != "ubuntu" || richItem.Shell != "zsh" || !slices.Equal(richItem.Tags, []string{"prod", "web"}) {
		t.Fatalf("unexpected rich session metadata: %+v", richItem)
	}
	if bareItem.Distro != "" || bareItem.Shell != "" || bareItem.Tags != nil {
		t.Fatalf("unexpected bare session metadata: %+v", bareItem)
	}

	// Empty metadata fields must be omitted from JSON.
	bareJSON, err := json.Marshal(bareItem)
	if err != nil {
		t.Fatalf("marshal bare session: %v", err)
	}
	for _, omitted := range []string{`"distro"`, `"shell"`, `"tags"`} {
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
	if richHost.Distro != "ubuntu" || richHost.Shell != "zsh" || !slices.Equal(richHost.Tags, []string{"prod", "web"}) {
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
