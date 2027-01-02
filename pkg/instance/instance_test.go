package instance

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestInstance(t *testing.T) {
	logger := slog.NewLogger("TestSSocks")

	t.Run("New instance creation", func(t *testing.T) {
		config := &Config{
			Logger: logger,
			port:   12345,
		}

		instance := New(config)

		if instance == nil {
			t.Fatal("Failed to create sftp instance")
		}

		if instance.port != 12345 {
			t.Errorf("Expected port 12345, got %d", instance.port)
		}

		if instance.IsEnabled() {
			t.Error("New instance should not be enabled")
		}
	})

	t.Run("Get endpoint port", func(t *testing.T) {
		config := &Config{
			Logger: logger,
			port:   12345,
		}

		instance := New(config)
		instance.enabled = true

		port, err := instance.GetEndpointPort()
		if err != nil {
			t.Errorf("Unexpected error: %v", err)
		}

		if port != 12345 {
			t.Errorf("Expected port 12345, got %d", port)
		}

		// Test non-enabled instance
		instance = New(config)
		instance.enabled = false

		_, err = instance.GetEndpointPort()
		if err == nil {
			t.Error("Expected error for non-endpoint instance, got nil")
		}
	})

	t.Run("Stop without running", func(t *testing.T) {
		config := &Config{
			Logger: logger,
		}

		instance := New(config)

		err := instance.Stop()
		if err == nil {
			t.Error("Expected error when stopping non-running instance, got nil")
		}
	})
}

func TestEndpointIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	// Create a logger
	logger := slog.NewLogger("TestSSocksIntegration")

	// Setup mock SSH connection
	clientConn, serverConn := net.Pipe()

	// Create mock SSH connections
	mockSSHConn := &mockSSHConn{
		netConn: clientConn,
	}

	// Create a sftp instance
	config := &Config{
		Logger:         logger,
		sshSessionConn: mockSSHConn,
	}

	instance := New(config)

	// Start the endpoint in a goroutine
	errChan := make(chan error, 1)
	go func() {
		err := instance.StartEndpoint(0)
		errChan <- err
	}()

	// Wait for the endpoint to start
	time.Sleep(250 * time.Millisecond)

	// Check if port was assigned
	port, err := instance.GetEndpointPort()
	if err != nil {
		t.Fatalf("Failed to get endpoint port: %v", err)
	}

	if port == 0 {
		t.Fatal("port should be assigned by system")
	}

	// Verify instance is enabled
	if !instance.IsEnabled() {
		t.Error("Config should be enabled after starting")
	}

	// Stop the endpoint
	err = instance.Stop()
	if err != nil {
		t.Fatalf("Failed to stop sftp instance: %v", err)
	}

	// Wait for endpoint to fully stop
	select {
	case err := <-errChan:
		if err != nil {
			t.Fatalf("Endpoint exited with error: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Timed out waiting for endpoint to stop")
	}

	// Verify instance is disabled
	if instance.IsEnabled() {
		t.Error("Config should be disabled after stopping")
	}

	// Cleanup
	_ = clientConn.Close()
	_ = serverConn.Close()
}

// Mock SSH connection for testing
type mockSSHConn struct {
	netConn net.Conn
}

func (m *mockSSHConn) SendRequest(_ string, _ bool, _ []byte) (bool, []byte, error) {
	return true, nil, nil
}

func (m *mockSSHConn) OpenChannel(_ string, _ []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	// Create a mock channel using the net.Pipe connection
	channel := &mockChannel{
		netConn: m.netConn,
	}
	requests := make(chan *ssh.Request)
	close(requests) // No requests will be sent

	return channel, requests, nil
}

func (m *mockSSHConn) Close() error {
	return m.netConn.Close()
}

func (m *mockSSHConn) Wait() error {
	return nil
}

func (m *mockSSHConn) User() string {
	return "test-user"
}

func (m *mockSSHConn) SessionID() []byte {
	return []byte("test-session-id")
}

func (m *mockSSHConn) ClientVersion() []byte {
	return []byte("SSH-2.0-test-client")
}

func (m *mockSSHConn) ServerVersion() []byte {
	return []byte("SSH-2.0-test-server")
}

func (m *mockSSHConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 22}
}

func (m *mockSSHConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222}
}

// Mock SSH channel for testing
type mockChannel struct {
	netConn net.Conn
}

func (m *mockChannel) Read(data []byte) (int, error) {
	return m.netConn.Read(data)
}

func (m *mockChannel) Write(data []byte) (int, error) {
	return m.netConn.Write(data)
}

func (m *mockChannel) Close() error {
	return m.netConn.Close()
}

func (m *mockChannel) CloseWrite() error {
	return nil
}

func (m *mockChannel) SendRequest(_ string, _ bool, _ []byte) (bool, error) {
	return true, nil
}

func (m *mockChannel) Stderr() io.ReadWriter {
	return &discardReadWriter{}
}

// discardReadWriter implements io.ReadWriter with discarding behavior
type discardReadWriter struct{}

func (d *discardReadWriter) Write(p []byte) (n int, err error) {
	return len(p), nil
}

func (d *discardReadWriter) Read(_ []byte) (n int, err error) {
	return 0, io.EOF
}

type memStream struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newMemStream() *memStream {
	m := &memStream{}
	m.cond = sync.NewCond(&m.mu)
	return m
}

func (m *memStream) Read(p []byte) (int, error) {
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

func (m *memStream) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := m.buf.Write(p)
	m.cond.Broadcast()
	return n, err
}

func (m *memStream) Close() error {
	m.mu.Lock()
	m.closed = true
	m.cond.Broadcast()
	m.mu.Unlock()
	return nil
}

type memConn struct {
	r *memStream
	w *memStream
}

func newBufferedConnPair() (net.Conn, net.Conn) {
	aToB := newMemStream()
	bToA := newMemStream()
	return &memConn{r: bToA, w: aToB}, &memConn{r: aToB, w: bToA}
}

func (c *memConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *memConn) Write(p []byte) (int, error)        { return c.w.Write(p) }
func (c *memConn) Close() error                       { _ = c.r.Close(); return c.w.Close() }
func (c *memConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *memConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2} }
func (c *memConn) SetDeadline(_ time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(_ time.Time) error { return nil }

func newTestSSHConnPair(t *testing.T) (ssh.Conn, <-chan ssh.NewChannel, ssh.Conn, <-chan ssh.NewChannel) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}

	serverConf := &ssh.ServerConfig{NoClientAuth: true}
	serverConf.AddHostKey(signer)

	serverRaw, clientRaw := newBufferedConnPair()
	type serverRes struct {
		conn  ssh.Conn
		chans <-chan ssh.NewChannel
		err   error
	}
	srvReady := make(chan serverRes, 1)
	go func() {
		sConn, sChans, sReqs, sErr := ssh.NewServerConn(serverRaw, serverConf)
		if sErr != nil {
			_ = serverRaw.Close()
			srvReady <- serverRes{err: sErr}
			return
		}
		go ssh.DiscardRequests(sReqs)
		srvReady <- serverRes{conn: sConn, chans: sChans}
	}()

	clientConf := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	cConn, cChans, cReqs, cErr := ssh.NewClientConn(clientRaw, "pipe", clientConf)
	if cErr != nil {
		_ = clientRaw.Close()
		t.Fatalf("NewClientConn: %v", cErr)
	}
	go ssh.DiscardRequests(cReqs)

	srv := <-srvReady
	if srv.err != nil {
		_ = cConn.Close()
		t.Fatalf("NewServerConn: %v", srv.err)
	}

	t.Cleanup(func() {
		_ = cConn.Close()
		_ = srv.conn.Close()
	})
	return cConn, cChans, srv.conn, srv.chans
}

type rwBuffer struct {
	r io.Reader
	w io.Writer
}

func (rw *rwBuffer) Read(p []byte) (int, error)  { return rw.r.Read(p) }
func (rw *rwBuffer) Write(p []byte) (int, error) { return rw.w.Write(p) }

func openAcceptedChannel(t *testing.T, clientConn ssh.Conn, serverChans <-chan ssh.NewChannel, chanType string, extra []byte) (ssh.Channel, <-chan *ssh.Request, ssh.Channel, <-chan *ssh.Request) {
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
	cCh, cReqs, err := clientConn.OpenChannel(chanType, extra)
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

func TestChannelPipeWithStatus_ForwardsStderrAndExitStatus(t *testing.T) {
	// Pair 1: external client <-> SSH endpoint (sessionClientChannel)
	extClient, _, endpointSrv, endpointChans := newTestSSHConnPair(t)
	// Pair 2: SSH endpoint (sliderClientChannel) <-> agent
	sliderConn, _, _, agentChans := newTestSSHConnPair(t)

	extChan, extReqs, sessionClientChannel, sessionReqs := openAcceptedChannel(t, extClient, endpointChans, conf.SSHChannelSession, nil)
	defer func() { _ = extChan.Close() }()
	go ssh.DiscardRequests(sessionReqs)

	sliderClientChannel, sliderReqs, agentChan, agentReqs := openAcceptedChannel(t, sliderConn, agentChans, conf.SSHRequestExec, []byte{0, 0, 0, 3, 'c', 'm', 'd'})
	go ssh.DiscardRequests(agentReqs)

	si := New(&Config{Logger: slog.NewLogger("test-pipe"), SessionID: 1})
	pipeDone := make(chan struct{})
	var byteRcv int64
	go func() {
		defer close(pipeDone)
		_, byteRcv = si.channelPipeWithStatus(sessionClientChannel, sliderClientChannel, sliderReqs)
	}()

	const wantStdout = "endpoint-stdout\n"
	wantStderr := strings.Repeat("E", 2*1024*1024+128) + "\nendpoint-stderr\n"

	// Read stdout, stderr, and exit-status concurrently on external client.
	var gotOut, gotErr bytes.Buffer
	var gotExit uint32
	var gotExitReq bool
	var clientWG sync.WaitGroup
	clientWG.Add(3)
	go func() {
		defer clientWG.Done()
		_, _ = io.Copy(&gotOut, extChan)
	}()
	go func() {
		defer clientWG.Done()
		_, _ = io.Copy(&gotErr, extChan.Stderr())
	}()
	go func() {
		defer clientWG.Done()
		for r := range extReqs {
			if r.Type == conf.SSHRequestExitStatus && len(r.Payload) >= 4 {
				gotExit = binary.BigEndian.Uint32(r.Payload[:4])
				gotExitReq = true
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		}
	}()

	// Write stdout & >2MiB stderr concurrently on agent side, then CloseWrite + exit-status + Close.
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
	binary.BigEndian.PutUint32(exitPayload, 9)
	_, _ = agentChan.SendRequest(conf.SSHRequestExitStatus, false, exitPayload)
	_ = agentChan.Close()

	select {
	case <-pipeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("channelPipeWithStatus timed out")
	}

	_ = endpointSrv.Close()
	clientWG.Wait()

	if !gotExitReq || gotExit != 9 {
		t.Fatalf("exit status = (%v, %d), want (true, 9)", gotExitReq, gotExit)
	}
	if gotOut.String() != wantStdout {
		t.Fatalf("stdout = %q, want %q", gotOut.String(), wantStdout)
	}
	if gotErr.String() != wantStderr {
		t.Fatalf("stderr length = %d, want %d", gotErr.Len(), len(wantStderr))
	}
	wantTotal := int64(len(wantStdout) + len(wantStderr))
	if byteRcv != wantTotal {
		t.Fatalf("byteRcv = %d, want %d", byteRcv, wantTotal)
	}
}

func TestExecuteCommand_MergesStdoutAndStderr(t *testing.T) {
	cConn, _, _, srvChans := newTestSSHConnPair(t)

	si := New(&Config{Logger: slog.NewLogger("test-exec"), SessionID: 2})
	si.SetSSHConn(cConn)

	// Drain incoming exec channel on server side, sending both stdout and stderr.
	go func() {
		nc := <-srvChans
		ch, reqs, aErr := nc.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = ch.Close() }()

		for r := range reqs {
			var isCloser bool
			if r.Type == conf.SSHRequestEnv {
				var kv struct{ Key, Value string }
				_ = ssh.Unmarshal(r.Payload, &kv)
				isCloser = kv.Key == conf.SliderCloserEnvVar && kv.Value == "true"
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
			if isCloser {
				break
			}
		}
		go ssh.DiscardRequests(reqs)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.WriteString(ch, "exec-stdout-line\n")
		}()
		go func() {
			defer wg.Done()
			_, _ = io.WriteString(ch.Stderr(), "exec-stderr-line\n")
		}()
		wg.Wait()
		_ = ch.CloseWrite()
	}()

	var out bytes.Buffer
	rw := &rwBuffer{r: strings.NewReader(""), w: &out}
	if err := si.ExecuteCommand([]byte("test"), rw); err != nil {
		t.Fatalf("ExecuteCommand: %v", err)
	}

	got := out.String()
	if !strings.Contains(got, "exec-stdout-line\n") {
		t.Fatalf("output missing stdout: %q", got)
	}
	if !strings.Contains(got, "exec-stderr-line\n") {
		t.Fatalf("output missing stderr: %q", got)
	}
}
