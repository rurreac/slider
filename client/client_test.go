package client

import (
	"net"
	"os"
	"slices"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestClientAuthenticationWithKey(t *testing.T) {
	// Create a test client
	log := slog.NewLogger("TestClient")
	c := client{
		Logger: log,
		sshConfig: &ssh.ClientConfig{
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			ClientVersion:   "SSH-slider-test-client",
			Timeout:         time.Second * 5,
		},
	}

	// Test valid key
	t.Run("Valid key authentication", func(t *testing.T) {
		testKey := `MC4CAQAwBQYDK2VwBCIEILTiS2hH1XPy+MYZn8tJXG8HJzQSJH0V/vU45QV5krBP`

		err := c.enableKeyAuth(testKey)
		if err != nil {
			t.Errorf("Failed to enable key authentication: %v", err)
		}

		if len(c.sshConfig.Auth) == 0 {
			t.Error("No authentication methods set")
		}
	})

	// Test invalid key
	t.Run("Invalid key authentication", func(t *testing.T) {
		invalidKey := "invalid-key-data"

		err := c.enableKeyAuth(invalidKey)
		if err == nil {
			t.Error("Expected error with invalid key, got nil")
		}
	})
}

func TestClientFingerprintLoading(t *testing.T) {
	log := slog.NewLogger("TestClient")
	c := client{
		Logger: log,
	}

	// Test direct fingerprint
	t.Run("Direct fingerprint", func(t *testing.T) {
		fp := "11:22:33:44:55:66:77:88:99:00:aa:bb:cc:dd:ee:ff"
		err := c.loadFingerPrint(fp)

		if err != nil {
			t.Errorf("Failed to load fingerprint: %v", err)
		}

		if len(c.serverFingerprint) != 1 || c.serverFingerprint[0] != fp {
			t.Errorf("Fingerprint not properly saved, got: %v", c.serverFingerprint)
		}
	})

	// Test fingerprint from file
	t.Run("Fingerprint from file", func(t *testing.T) {
		// Create temporary file with fingerprints
		tmpFile, err := os.CreateTemp("", "fingerprints")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Remove(tmpFile.Name()) }()

		fingerprints := []string{
			"11:22:33:44:55:66:77:88:99:00:aa:bb:cc:dd:ee:ff",
			"aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:77:88:99:00",
		}

		for _, fp := range fingerprints {
			if _, err := tmpFile.WriteString(fp + "\n"); err != nil {
				t.Fatal(err)
			}
		}
		_ = tmpFile.Close()

		// Reset client fingerprints
		c.serverFingerprint = nil

		// Load from file
		err = c.loadFingerPrint(tmpFile.Name())
		if err != nil {
			t.Errorf("Failed to load fingerprints from file: %v", err)
		}

		if len(c.serverFingerprint) != len(fingerprints) {
			t.Errorf("Expected %d fingerprints, got %d", len(fingerprints), len(c.serverFingerprint))
		}

		for i, fp := range fingerprints {
			if c.serverFingerprint[i] != fp {
				t.Errorf("Fingerprint mismatch at position %d. Expected %s, got %s", i, fp, c.serverFingerprint[i])
			}
		}
	})
}

func TestNormalizeTags(t *testing.T) {
	tests := []struct {
		name string
		raw  []string
		want []string
	}{
		{name: "nil", raw: nil, want: nil},
		{name: "empty and whitespace only", raw: []string{"", " , , "}, want: nil},
		{name: "comma separated", raw: []string{"prod,web,db"}, want: []string{"prod", "web", "db"}},
		{
			name: "repeated and mixed whitespace deduplicated preserving order",
			raw:  []string{" prod , web ", "db,prod", "web", " staging "},
			want: []string{"prod", "web", "db", "staging"},
		},
		{name: "preserves case", raw: []string{"Env:Prod,env:prod"}, want: []string{"Env:Prod", "env:prod"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeTags(tc.raw)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("normalizeTags(%v) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestClientCommand_TagFlag(t *testing.T) {
	t.Run("comma-separated and repeated flags", func(t *testing.T) {
		var got *Config
		cmd := newCommandWithRunner(func(cfg *Config) {
			got = cfg
		})
		cmd.SetArgs([]string{"--tag", "prod,web", "--tag", " db , prod ", "ws://127.0.0.1:8080"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("cmd.Execute() error: %v", err)
		}
		if got == nil {
			t.Fatal("expected runner to receive Config")
		}
		want := []string{"prod", "web", "db"}
		if !slices.Equal(got.Tags, want) {
			t.Fatalf("cfg.Tags = %v, want %v", got.Tags, want)
		}
	})

	t.Run("listener mode with tags", func(t *testing.T) {
		var got *Config
		cmd := newCommandWithRunner(func(cfg *Config) {
			got = cfg
		})
		cmd.SetArgs([]string{"--listener", "--tag", "dmz,edge"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("cmd.Execute() error: %v", err)
		}
		want := []string{"dmz", "edge"}
		if !slices.Equal(got.Tags, want) {
			t.Fatalf("cfg.Tags = %v, want %v", got.Tags, want)
		}
	})

	t.Run("no tag flag leaves nil", func(t *testing.T) {
		var got *Config
		cmd := newCommandWithRunner(func(cfg *Config) {
			got = cfg
		})
		cmd.SetArgs([]string{"ws://127.0.0.1:8080"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("cmd.Execute() error: %v", err)
		}
		if got.Tags != nil {
			t.Fatalf("cfg.Tags = %v, want nil", got.Tags)
		}
	})
}

func TestClientInfoHandshake_MetadataFlowsToServer(t *testing.T) {
	kp, err := scrypt.NewServerKeyPair()
	if err != nil {
		t.Fatalf("NewServerKeyPair: %v", err)
	}
	signer, err := scrypt.SignerFromKey(kp.PrivateKey)
	if err != nil {
		t.Fatalf("SignerFromKey: %v", err)
	}

	srvSSHConf := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-slider-server"}
	srvSSHConf.AddHostKey(signer)

	interp, err := newInterpreterForConfig(&Config{
		Tags: []string{"prod, web", "web", "eu-west"},
	})
	if err != nil {
		t.Fatalf("newInterpreterForConfig: %v", err)
	}
	if interp.Distro == "" {
		interp.Distro = "debian"
	}

	clientPipe, serverPipe := newDuplexPipe(t)
	defer func() { _ = clientPipe.Close() }()
	defer func() { _ = serverPipe.Close() }()

	log := slog.NewLogger("handshake-test")

	serverErrCh := make(chan error, 1)
	var serverSess *session.BidirectionalSession
	go func() {
		srvConn, srvNewChan, srvReqChan, sErr := ssh.NewServerConn(serverPipe, srvSSHConf)
		if sErr != nil {
			serverErrCh <- sErr
			return
		}
		go func() {
			for nc := range srvNewChan {
				_ = nc.Reject(ssh.Prohibited, "unexpected channel")
			}
		}()
		serverSess = session.NewServerFromClientSession(log, nil, srvConn, srvSSHConf, interp, "127.0.0.1", nil)
		serverSess.SetRole(session.OperatorListener)
		serverSess.SetPeerRole(session.AgentConnector)
		serverErrCh <- nil
		serverSess.HandleIncomingRequests(srvReqChan)
	}()

	cliConn, cliNewChan, cliReqChan, err := ssh.NewClientConn(clientPipe, "pipe", &ssh.ClientConfig{
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		ClientVersion:   "SSH-slider-client",
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.NewClientConn: %v", err)
	}
	sshClient := ssh.NewClient(cliConn, nil, nil)
	go ssh.DiscardRequests(cliReqChan)
	go func() {
		for nc := range cliNewChan {
			_ = nc.Reject(ssh.Prohibited, "unexpected channel")
		}
	}()

	if sErr := <-serverErrCh; sErr != nil {
		t.Fatalf("ssh.NewServerConn: %v", sErr)
	}
	defer func() {
		_ = sshClient.Close()
		_ = serverSess.Close()
	}()

	clientSess := session.NewClientToServerSession(log, nil, sshClient, interp, "pipe")
	defer func() { _ = clientSess.Close() }()

	c := &client{
		Logger:      log,
		interpreter: interp,
	}
	c.sendClientInfo(clientSess, &interpreter.Info{BaseInfo: c.interpreter.BaseInfo})

	got := serverSess.GetPeerInfo()
	if got.Distro != interp.Distro {
		t.Errorf("server peer Distro = %q, want %q", got.Distro, interp.Distro)
	}
	if got.Shell == "" || got.Shell != interp.BaseInfo.Shell {
		t.Errorf("server peer Shell = %q, want non-empty %q", got.Shell, interp.BaseInfo.Shell)
	}
	wantTags := []string{"prod", "web", "eu-west"}
	if !slices.Equal(got.Tags, wantTags) {
		t.Errorf("server peer Tags = %v, want %v", got.Tags, wantTags)
	}
	if !got.PtyOn && interp.PtyOn {
		t.Errorf("expected PtyOn=%v to propagate", interp.PtyOn)
	}
	_ = conf.SSHRequestClientInfo
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

type duplexPipeConn struct {
	r *os.File
	w *os.File
}

func (c *duplexPipeConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *duplexPipeConn) Write(p []byte) (int, error)        { return c.w.Write(p) }
func (c *duplexPipeConn) Close() error                       { _ = c.w.Close(); return c.r.Close() }
func (c *duplexPipeConn) LocalAddr() net.Addr                { return pipeAddr{} }
func (c *duplexPipeConn) RemoteAddr() net.Addr               { return pipeAddr{} }
func (c *duplexPipeConn) SetDeadline(_ time.Time) error      { return nil }
func (c *duplexPipeConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *duplexPipeConn) SetWriteDeadline(_ time.Time) error { return nil }

func newDuplexPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	r1, w1, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe 1: %v", err)
	}
	r2, w2, err := os.Pipe()
	if err != nil {
		_ = r1.Close()
		_ = w1.Close()
		t.Fatalf("os.Pipe 2: %v", err)
	}
	return &duplexPipeConn{r: r1, w: w2}, &duplexPipeConn{r: r2, w: w1}
}
