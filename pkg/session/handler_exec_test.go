package session

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

func newTestExecSession(t *testing.T) *BidirectionalSession {
	t.Helper()
	var interp *interpreter.Interpreter
	if runtime.GOOS == "windows" {
		var err error
		interp, err = interpreter.NewInterpreter()
		if err != nil {
			t.Fatalf("NewInterpreter: %v", err)
		}
		interp.PtyOn = false
	} else {
		interp = &interpreter.Interpreter{
			BaseInfo: interpreter.BaseInfo{
				System: runtime.GOOS,
				Arch:   runtime.GOARCH,
				PtyOn:  false,
			},
			Shell:            "/bin/sh",
			ShellSeparator:   ";",
			ShellArgs:        []string{},
			ShellExecArgs:    []string{"-c"},
			AltShell:         "/bin/sh",
			AltShellArgs:     []string{},
			AltShellExecArgs: []string{"-c"},
		}
	}

	sess := NewTestSession(1).
		WithRole(AgentListener).
		WithPeerRole(OperatorConnector).
		Build()
	sess.localInterpreter = interp
	return sess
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

func newSSHPipeClient(t *testing.T, sess *BidirectionalSession) ssh.Conn {
	t.Helper()

	kp, err := scrypt.NewServerKeyPair()
	if err != nil {
		t.Fatalf("NewServerKeyPair: %v", err)
	}
	signer, err := scrypt.SignerFromKey(kp.PrivateKey)
	if err != nil {
		t.Fatalf("SignerFromKey: %v", err)
	}

	serverConf := &ssh.ServerConfig{NoClientAuth: true}
	serverConf.AddHostKey(signer)

	serverRaw, clientRaw := newBufferedConnPair()

	serverErr := make(chan error, 1)
	go func() {
		sConn, chans, reqs, sErr := ssh.NewServerConn(serverRaw, serverConf)
		if sErr != nil {
			serverErr <- sErr
			_ = serverRaw.Close()
			return
		}
		serverErr <- nil
		go ssh.DiscardRequests(reqs)
		go sess.HandleIncomingChannels(chans)
		t.Cleanup(func() { _ = sConn.Close() })
	}()

	clientConf := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	cConn, chans, reqs, err := ssh.NewClientConn(clientRaw, "pipe", clientConf)
	if err != nil {
		_ = clientRaw.Close()
		t.Fatalf("NewClientConn: %v", err)
	}
	if sErr := <-serverErr; sErr != nil {
		_ = cConn.Close()
		t.Fatalf("NewServerConn: %v", sErr)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "unexpected channel")
		}
	}()
	t.Cleanup(func() { _ = cConn.Close() })

	return cConn
}

type execResult struct {
	stdout     string
	stderr     string
	exitCode   uint32
	gotExitReq bool
}

func runExecOverSSH(t *testing.T, client ssh.Conn, payload []byte, envVars []struct{ Key, Value string }) execResult {
	t.Helper()

	ch, reqs, err := client.OpenChannel(conf.SSHRequestExec, ssh.Marshal(struct{ Cmd string }{string(payload)}))
	if err != nil {
		t.Fatalf("OpenChannel(exec): %v", err)
	}
	defer func() { _ = ch.Close() }()

	for _, ev := range envVars {
		if _, rErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(ev)); rErr != nil {
			t.Fatalf("SendRequest(env %s): %v", ev.Key, rErr)
		}
	}
	closer := struct{ Key, Value string }{conf.SliderCloserEnvVar, "true"}
	if _, rErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(closer)); rErr != nil {
		t.Fatalf("SendRequest(env closer): %v", rErr)
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(&stdoutBuf, ch)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&stderrBuf, ch.Stderr())
	}()

	var exitCode uint32
	var gotExitReq bool
	go func() {
		defer wg.Done()
		for req := range reqs {
			if req.Type == conf.SSHRequestExitStatus && len(req.Payload) >= 4 {
				exitCode = binary.BigEndian.Uint32(req.Payload[:4])
				gotExitReq = true
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for exec completion")
	}

	return execResult{
		stdout:     stdoutBuf.String(),
		stderr:     stderrBuf.String(),
		exitCode:   exitCode,
		gotExitReq: gotExitReq,
	}
}

func TestHandleExec_NonPtySplitsStdoutStderrAndPreservesExitCode(t *testing.T) {
	sess := newTestExecSession(t)
	client := newSSHPipeClient(t, sess)

	var cmd string
	if runtime.GOOS == "windows" {
		cmd = "echo out-marker & echo err-marker 1>&2 & exit /b 7"
	} else {
		cmd = "printf 'out-marker\\n'; printf 'err-marker\\n' >&2; exit 7"
	}

	res := runExecOverSSH(t, client, []byte(cmd), nil)

	if !res.gotExitReq {
		t.Fatal("expected SSHRequestExitStatus request")
	}
	if res.exitCode != 7 {
		t.Fatalf("exitCode = %d, want 7", res.exitCode)
	}
	if strings.TrimSpace(res.stdout) != "out-marker" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "out-marker")
	}
	if strings.TrimSpace(res.stderr) != "err-marker" {
		t.Fatalf("stderr = %q, want %q", res.stderr, "err-marker")
	}
}

func TestHandleExec_CustomCmdPtyFallbackSplitsStdoutStderr(t *testing.T) {
	sess := newTestExecSession(t)
	client := newSSHPipeClient(t, sess)

	var rawCmd string
	if runtime.GOOS == "windows" {
		rawCmd = "echo custom-out & echo custom-err 1>&2 & exit /b 4"
	} else {
		rawCmd = "printf 'custom-out\\n'; printf 'custom-err\\n' >&2; exit 4"
	}

	payload, err := json.Marshal(types.CustomCmd{
		Path:    t.TempDir(),
		Command: rawCmd,
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	env := []struct{ Key, Value string }{
		{Key: conf.SliderExecPtyEnvVar, Value: "true"},
	}
	res := runExecOverSSH(t, client, payload, env)

	if !res.gotExitReq || res.exitCode != 4 {
		t.Fatalf("exit status = (%v, %d), want (true, 4)", res.gotExitReq, res.exitCode)
	}
	if strings.TrimSpace(res.stdout) != "custom-out" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "custom-out")
	}
	if strings.TrimSpace(res.stderr) != "custom-err" {
		t.Fatalf("stderr = %q, want %q", res.stderr, "custom-err")
	}
}

func TestHandleExec_NonPtyLargeStderrExceedingWindowDoesNotDeadlock(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell loop used for deterministic >2MiB stderr")
	}

	sess := newTestExecSession(t)
	client := newSSHPipeClient(t, sess)

	// Generate ~2.5 MiB on stderr (> 2 MiB default SSH channel window) and small stdout.
	const lineCount = 26000
	cmd := fmt.Sprintf(
		"printf 'done-stdout\\n'; awk 'BEGIN{for(i=0;i<%d;i++) printf \"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\\n\"}' >&2; exit 3",
		lineCount,
	)

	res := runExecOverSSH(t, client, []byte(cmd), nil)

	if !res.gotExitReq || res.exitCode != 3 {
		t.Fatalf("exit status = (%v, %d), want (true, 3)", res.gotExitReq, res.exitCode)
	}
	if res.stdout != "done-stdout\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "done-stdout\\n")
	}
	wantStderrLen := lineCount * 101
	if len(res.stderr) != wantStderrLen {
		t.Fatalf("stderr length = %d, want %d", len(res.stderr), wantStderrLen)
	}
}
