package session

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/instance/shell"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

func TestValidateShellCwd(t *testing.T) {
	sess := NewTestSession(1).Build()

	if got := sess.validateShellCwd(""); got != "" {
		t.Fatalf("validateShellCwd(\"\") = %q, want \"\"", got)
	}

	validDir := t.TempDir()
	if got := sess.validateShellCwd(validDir); got != validDir {
		t.Fatalf("validateShellCwd(%q) = %q, want %q", validDir, got, validDir)
	}

	missingDir := filepath.Join(validDir, "missing")
	if got := sess.validateShellCwd(missingDir); got != "" {
		t.Fatalf("validateShellCwd(%q) = %q, want \"\"", missingDir, got)
	}

	filePath := filepath.Join(validDir, "regular-file")
	if err := os.WriteFile(filePath, []byte("x"), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if got := sess.validateShellCwd(filePath); got != "" {
		t.Fatalf("validateShellCwd(%q) = %q, want \"\"", filePath, got)
	}
}

func TestPrepareShellCommand(t *testing.T) {
	sess := NewTestSession(2).Build()
	if _, _, err := sess.prepareShellCommand(false, false, nil, ""); err == nil {
		t.Fatal("expected error when localInterpreter is nil")
	}

	sess.localInterpreter = &interpreter.Interpreter{
		Shell:        "/bin/sh",
		ShellArgs:    []string{"-i"},
		AltShell:     "/bin/dash",
		AltShellArgs: []string{"-s"},
		AdvShell:     "/bin/zsh",
		AdvShellArgs: []string{"-i"},
	}

	dir := t.TempDir()
	cmd, sh, err := sess.prepareShellCommand(false, false, []string{"FOO=bar"}, dir)
	if err != nil {
		t.Fatalf("prepareShellCommand failed: %v", err)
	}
	if sh != "/bin/sh" {
		t.Fatalf("shell = %q, want /bin/sh", sh)
	}
	if cmd.Dir != dir {
		t.Fatalf("cmd.Dir = %q, want %q", cmd.Dir, dir)
	}
	if !containsEnv(cmd.Env, "FOO=bar") {
		t.Fatalf("expected FOO=bar in cmd.Env")
	}
	if hasEnvKey(cmd.Env, conf.SliderCwdEnvVar) {
		t.Fatalf("did not expect %s in cmd.Env", conf.SliderCwdEnvVar)
	}

	advCmd, advSh, err := sess.prepareShellCommand(false, true, nil, dir)
	if err != nil {
		t.Fatalf("prepareShellCommand(adv) failed: %v", err)
	}
	if advSh != "/bin/zsh" {
		t.Fatalf("adv shell = %q, want /bin/zsh", advSh)
	}
	if advCmd.Dir != dir {
		t.Fatalf("advCmd.Dir = %q, want %q", advCmd.Dir, dir)
	}

	altCmd, altSh, err := sess.prepareShellCommand(true, true, nil, "")
	if err != nil {
		t.Fatalf("prepareShellCommand(alt) failed: %v", err)
	}
	if altSh != "/bin/dash" {
		t.Fatalf("alt shell = %q, want /bin/dash", altSh)
	}
	if altCmd.Dir != "" {
		t.Fatalf("altCmd.Dir = %q, want \"\"", altCmd.Dir)
	}
}

func containsEnv(env []string, entry string) bool {
	for _, e := range env {
		if e == entry {
			return true
		}
	}
	return false
}

func hasEnvKey(env []string, key string) bool {
	prefix := key + "="
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

type pipeConn struct {
	r *os.File
	w *os.File
}

func (p *pipeConn) Read(b []byte) (int, error)       { return p.r.Read(b) }
func (p *pipeConn) Write(b []byte) (int, error)      { return p.w.Write(b) }
func (p *pipeConn) Close() error                     { return errors.Join(p.r.Close(), p.w.Close()) }
func (p *pipeConn) LocalAddr() net.Addr              { return pipeAddr{} }
func (p *pipeConn) RemoteAddr() net.Addr             { return pipeAddr{} }
func (p *pipeConn) SetDeadline(time.Time) error      { return nil }
func (p *pipeConn) SetReadDeadline(time.Time) error  { return nil }
func (p *pipeConn) SetWriteDeadline(time.Time) error { return nil }

func newBufferedPipePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	r1, w1, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	r2, w2, err := os.Pipe()
	if err != nil {
		_ = r1.Close()
		_ = w1.Close()
		t.Fatalf("os.Pipe: %v", err)
	}
	return &pipeConn{r: r1, w: w2}, &pipeConn{r: r2, w: w1}
}

// newInMemorySSHPair creates an in-memory SSH client/server pair over os.Pipe,
// wiring incoming channels to agentSess.HandleIncomingChannels.
func newInMemorySSHPair(t *testing.T, agentSess *BidirectionalSession) ssh.Conn {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("create ssh signer: %v", err)
	}

	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(signer)

	cliCfg := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	cConn, sConn := newBufferedPipePair(t)
	t.Cleanup(func() {
		_ = cConn.Close()
		_ = sConn.Close()
	})

	type srvRes struct {
		conn  *ssh.ServerConn
		chans <-chan ssh.NewChannel
		reqs  <-chan *ssh.Request
		err   error
	}
	srvDone := make(chan srvRes, 1)
	go func() {
		conn, chans, reqs, sErr := ssh.NewServerConn(sConn, srvCfg)
		srvDone <- srvRes{conn: conn, chans: chans, reqs: reqs, err: sErr}
	}()

	cliConn, cliChans, cliReqs, err := ssh.NewClientConn(cConn, "pipe", cliCfg)
	if err != nil {
		t.Fatalf("NewClientConn failed: %v", err)
	}
	t.Cleanup(func() { _ = cliConn.Close() })
	go ssh.DiscardRequests(cliReqs)
	go func() {
		for nc := range cliChans {
			_ = nc.Reject(ssh.Prohibited, "unexpected channel")
		}
	}()

	sr := <-srvDone
	if sr.err != nil {
		t.Fatalf("NewServerConn failed: %v", sr.err)
	}
	t.Cleanup(func() { _ = sr.conn.Close() })
	agentSess.SetSSHServerConn(sr.conn)
	go ssh.DiscardRequests(sr.reqs)
	go agentSess.HandleIncomingChannels(sr.chans)

	return cliConn
}

func runShellChannel(t *testing.T, ptyOn bool, initCwd string, sendCwd bool, extraEnv []struct{ Key, Value string }) (string, uint32) {
	t.Helper()

	shPath := "/bin/sh"
	if _, err := os.Stat(shPath); err != nil {
		t.Skipf("%s not available: %v", shPath, err)
	}

	agentSess := NewTestSession(42).
		WithRole(AgentListener).
		WithPeerRole(OperatorListener).
		Build()
	agentSess.localInterpreter = &interpreter.Interpreter{
		BaseInfo: interpreter.BaseInfo{
			PtyOn: ptyOn,
		},
		Shell:     shPath,
		ShellArgs: nil,
	}
	agentSess.peerBaseInfo = interpreter.BaseInfo{
		PtyOn: ptyOn,
	}

	cliConn := newInMemorySSHPair(t, agentSess)

	ch, reqs, err := cliConn.OpenChannel(conf.SSHRequestShell, nil)
	if err != nil {
		t.Fatalf("OpenChannel(shell) failed: %v", err)
	}
	defer func() { _ = ch.Close() }()

	exitCodeCh := make(chan uint32, 1)
	go func() {
		for req := range reqs {
			if req.Type == conf.SSHRequestExitStatus && len(req.Payload) >= 4 {
				exitCodeCh <- binary.BigEndian.Uint32(req.Payload[:4])
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
		close(exitCodeCh)
	}()

	var envVars []struct{ Key, Value string }
	envVars = append(envVars, extraEnv...)
	if sendCwd {
		envVars = append(envVars, struct{ Key, Value string }{
			Key:   conf.SliderCwdEnvVar,
			Value: initCwd,
		})
	}
	envVars = append(envVars, struct{ Key, Value string }{
		Key:   conf.SliderCloserEnvVar,
		Value: "true",
	})
	for _, ev := range envVars {
		if _, sErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(ev)); sErr != nil {
			t.Fatalf("SendRequest(env %s) failed: %v", ev.Key, sErr)
		}
	}

	script := "printf '%s=%s\\n' PWD_MARKER \"$(pwd)\" S_CWD_SET \"${S_CWD+__SET__}\" EXTRA_VAL \"$EXTRA_TEST_VAR\"; exit 0\n"
	if _, err := io.WriteString(ch, script); err != nil {
		t.Fatalf("write script to shell: %v", err)
	}
	if err := ch.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}

	var outBuf bytes.Buffer
	readDone := make(chan error, 1)
	go func() {
		_, rErr := io.Copy(&outBuf, ch)
		readDone <- rErr
	}()

	select {
	case err := <-readDone:
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("read shell output failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for shell output; output so far:\n%s", outBuf.String())
	}

	var code uint32
	select {
	case c, ok := <-exitCodeCh:
		if !ok {
			t.Fatal("channel closed without exit-status")
		}
		code = c
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for exit-status")
	}

	return strings.ReplaceAll(outBuf.String(), "\r\n", "\n"), code
}

func extractMarkedLine(output, prefix string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix), true
		}
	}
	return "", false
}

func TestHandleShell_CwdEnvVar(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh integration test")
	}

	defaultWd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	defaultWdResolved, err := filepath.EvalSymlinks(defaultWd)
	if err != nil {
		t.Fatalf("EvalSymlinks(defaultWd): %v", err)
	}

	validDir := t.TempDir()
	validDirResolved, err := filepath.EvalSymlinks(validDir)
	if err != nil {
		t.Fatalf("EvalSymlinks(validDir): %v", err)
	}

	fileAsCwd := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(fileAsCwd, []byte("file"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	nonExistentDir := filepath.Join(t.TempDir(), "does-not-exist")

	cases := []struct {
		name    string
		ptyOn   bool
		initCwd string
		sendCwd bool
		wantDir string
	}{
		{
			name:    "non_pty_valid_cwd",
			ptyOn:   false,
			initCwd: validDir,
			sendCwd: true,
			wantDir: validDirResolved,
		},
		{
			name:    "pty_valid_cwd",
			ptyOn:   true,
			initCwd: validDir,
			sendCwd: true,
			wantDir: validDirResolved,
		},
		{
			name:    "non_pty_missing_cwd_fallback",
			ptyOn:   false,
			initCwd: nonExistentDir,
			sendCwd: true,
			wantDir: defaultWdResolved,
		},
		{
			name:    "non_pty_file_cwd_fallback",
			ptyOn:   false,
			initCwd: fileAsCwd,
			sendCwd: true,
			wantDir: defaultWdResolved,
		},
		{
			name:    "pty_missing_cwd_fallback",
			ptyOn:   true,
			initCwd: nonExistentDir,
			sendCwd: true,
			wantDir: defaultWdResolved,
		},
		{
			name:    "non_pty_empty_cwd_fallback",
			ptyOn:   false,
			initCwd: "",
			sendCwd: true,
			wantDir: defaultWdResolved,
		},
		{
			name:    "non_pty_no_cwd_sent",
			ptyOn:   false,
			initCwd: "",
			sendCwd: false,
			wantDir: defaultWdResolved,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extra := []struct{ Key, Value string }{
				{Key: "EXTRA_TEST_VAR", Value: "hello_cwd"},
			}
			out, code := runShellChannel(t, tc.ptyOn, tc.initCwd, tc.sendCwd, extra)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0; output:\n%s", code, out)
			}

			gotPwd, ok := extractMarkedLine(out, "PWD_MARKER=")
			if !ok {
				t.Fatalf("missing PWD_MARKER in output:\n%s", out)
			}
			gotPwdResolved, err := filepath.EvalSymlinks(gotPwd)
			if err != nil {
				t.Fatalf("EvalSymlinks(%q): %v", gotPwd, err)
			}
			if gotPwdResolved != tc.wantDir {
				t.Fatalf("shell pwd = %q (resolved %q), want %q\nfull output:\n%s",
					gotPwd, gotPwdResolved, tc.wantDir, out)
			}

			scwdSet, ok := extractMarkedLine(out, "S_CWD_SET=")
			if !ok || scwdSet != "" {
				t.Fatalf("expected S_CWD to be unset in child environment (got %q, found=%v); output:\n%s", scwdSet, ok, out)
			}
			extraVal, ok := extractMarkedLine(out, "EXTRA_VAL=")
			if !ok || extraVal != "hello_cwd" {
				t.Fatalf("expected EXTRA_TEST_VAR=hello_cwd to propagate (got %q, found=%v); output:\n%s", extraVal, ok, out)
			}
		})
	}
}

type recordingShellChannel struct {
	mu       sync.Mutex
	envPairs []struct{ Key, Value string }
	closer   chan struct{}
	closed   bool
}

func (c *recordingShellChannel) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *recordingShellChannel) Write(p []byte) (int, error) { return len(p), nil }
func (c *recordingShellChannel) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}
func (c *recordingShellChannel) CloseWrite() error     { return nil }
func (c *recordingShellChannel) Stderr() io.ReadWriter { return c }
func (c *recordingShellChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	if name == conf.SSHRequestEnv {
		var kv struct{ Key, Value string }
		if err := ssh.Unmarshal(payload, &kv); err == nil {
			c.mu.Lock()
			c.envPairs = append(c.envPairs, kv)
			isCloser := kv.Key == conf.SliderCloserEnvVar && kv.Value == "true"
			c.mu.Unlock()
			if isCloser {
				select {
				case <-c.closer:
				default:
					close(c.closer)
				}
			}
		}
	}
	return true, nil
}

func TestShellService_SetInitCwd(t *testing.T) {
	ch1 := &recordingShellChannel{closer: make(chan struct{})}
	opener := &multiRecordingOpener{channels: []*recordingShellChannel{ch1}}
	svc := shell.NewService(slog.NewLogger("test-svc"), 1, opener)
	svc.SetInitTermSize(types.TermDimensions{Width: 80, Height: 24})
	svc.SetEnvVarList([]struct{ Key, Value string }{{Key: "FOO", Value: "bar"}})
	svc.SetInitCwd("/tmp/project")

	pairs1 := runServiceStart(t, svc, ch1)
	want1 := []struct{ Key, Value string }{
		{Key: "FOO", Value: "bar"},
		{Key: conf.SliderCwdEnvVar, Value: "/tmp/project"},
		{Key: conf.SliderCloserEnvVar, Value: "true"},
	}
	assertEnvPairsEqual(t, pairs1, want1)

	// Calling Start a second time after updating initCwd must not duplicate prior vars.
	ch2 := &recordingShellChannel{closer: make(chan struct{})}
	opener.enqueue(ch2)
	svc.SetInitCwd("")
	svc.SetUseAltShell(true)
	pairs2 := runServiceStart(t, svc, ch2)
	want2 := []struct{ Key, Value string }{
		{Key: "FOO", Value: "bar"},
		{Key: conf.SliderAltShellEnvVar, Value: "true"},
		{Key: conf.SliderCloserEnvVar, Value: "true"},
	}
	assertEnvPairsEqual(t, pairs2, want2)
}

type multiRecordingOpener struct {
	mu       sync.Mutex
	channels []*recordingShellChannel
}

func (o *multiRecordingOpener) enqueue(ch *recordingShellChannel) {
	o.mu.Lock()
	o.channels = append(o.channels, ch)
	o.mu.Unlock()
}

func (o *multiRecordingOpener) OpenChannel(name string, _ []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	reqs := make(chan *ssh.Request)
	close(reqs)
	if name == conf.SSHRequestShell {
		o.mu.Lock()
		ch := o.channels[0]
		o.channels = o.channels[1:]
		o.mu.Unlock()
		return ch, reqs, nil
	}
	return &recordingShellChannel{closer: make(chan struct{})}, reqs, nil
}

func (o *multiRecordingOpener) SendRequest(string, bool, []byte) (bool, []byte, error) {
	return true, nil, nil
}

func runServiceStart(t *testing.T, svc *shell.Service, ch *recordingShellChannel) []struct{ Key, Value string } {
	t.Helper()
	svcConn, _ := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- svc.Start(svcConn) }()

	select {
	case <-ch.closer:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for env closer")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("svc.Start failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for svc.Start")
	}

	ch.mu.Lock()
	defer ch.mu.Unlock()
	return append([]struct{ Key, Value string }{}, ch.envPairs...)
}

func assertEnvPairsEqual(t *testing.T, got, want []struct{ Key, Value string }) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("env pairs = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("env[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestShellService_SetShellIntegration(t *testing.T) {
	ch := &recordingShellChannel{closer: make(chan struct{})}
	opener := &multiRecordingOpener{channels: []*recordingShellChannel{ch}}
	svc := shell.NewService(slog.NewLogger("test-si"), 1, opener)
	svc.SetInitTermSize(types.TermDimensions{Width: 80, Height: 24})
	svc.SetShellIntegration(true)

	pairs := runServiceStart(t, svc, ch)
	want := []struct{ Key, Value string }{
		{Key: conf.SliderShellIntegrationEnvVar, Value: "true"},
		{Key: conf.SliderCloserEnvVar, Value: "true"},
	}
	assertEnvPairsEqual(t, pairs, want)
}

func TestHandleShell_ShellIntegrationPTY(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PTY shell integration test")
	}

	var shells []string
	for _, candidate := range []string{"/bin/zsh", "/bin/bash"} {
		if _, err := os.Stat(candidate); err == nil {
			shells = append(shells, candidate)
		}
	}
	if len(shells) == 0 {
		t.Skip("neither /bin/zsh nor /bin/bash available")
	}

	for _, shellPath := range shells {
		shellPath := shellPath
		t.Run(filepath.Base(shellPath), func(t *testing.T) {
			// Isolate HOME and ZDOTDIR so the developer's personal dotfiles
			// (e.g. oh-my-zsh / p10k) can never be sourced during the test.
			fakeHome := t.TempDir()
			t.Setenv("HOME", fakeHome)
			t.Setenv("ZDOTDIR", fakeHome)

			agentSess := NewTestSession(99).
				WithRole(AgentListener).
				WithPeerRole(OperatorListener).
				Build()
			agentSess.localInterpreter = &interpreter.Interpreter{
				BaseInfo: interpreter.BaseInfo{
					PtyOn: true,
				},
				Shell:     shellPath,
				ShellArgs: []string{"-i"},
			}
			agentSess.peerBaseInfo = interpreter.BaseInfo{
				PtyOn: true,
			}

			cliConn := newInMemorySSHPair(t, agentSess)
			ch, reqs, err := cliConn.OpenChannel(conf.SSHRequestShell, nil)
			if err != nil {
				t.Fatalf("OpenChannel(shell): %v", err)
			}
			defer func() { _ = ch.Close() }()

			exitCodeCh := make(chan uint32, 1)
			go func() {
				for req := range reqs {
					if req.Type == conf.SSHRequestExitStatus && len(req.Payload) >= 4 {
						exitCodeCh <- binary.BigEndian.Uint32(req.Payload[:4])
					}
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
				close(exitCodeCh)
			}()

			envVars := []struct{ Key, Value string }{
				{Key: "HOME", Value: fakeHome},
				{Key: "ZDOTDIR", Value: fakeHome},
				{Key: conf.SliderShellIntegrationEnvVar, Value: "1"},
				{Key: conf.SliderCloserEnvVar, Value: "true"},
			}
			for _, ev := range envVars {
				if _, sErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(ev)); sErr != nil {
					t.Fatalf("SendRequest(env %s): %v", ev.Key, sErr)
				}
			}

			var outBuf bytes.Buffer
			readDone := make(chan error, 1)
			go func() {
				_, rErr := io.Copy(&outBuf, ch)
				readDone <- rErr
			}()

			script := "printf 'SI_ENV=%s\\n' \"${S_SHELL_INTEGRATION+__SET__}\"; false\nexit 0\n"
			if _, err := io.WriteString(ch, script); err != nil {
				t.Fatalf("write script: %v", err)
			}

			select {
			case err := <-readDone:
				if err != nil && !errors.Is(err, io.EOF) {
					t.Fatalf("read output: %v", err)
				}
			case <-time.After(5 * time.Second):
				_ = ch.Close()
				<-readDone
				t.Fatalf("timed out waiting for shell output; got:\n%q", outBuf.String())
			}

			select {
			case code := <-exitCodeCh:
				if code != 0 {
					t.Fatalf("exit code = %d, want 0", code)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for exit-status")
			}

			out := outBuf.String()
			if !strings.Contains(out, "\x1b]133;A\x07") {
				t.Errorf("expected OSC 133;A prompt marker in output:\n%q", out)
			}
			if !strings.Contains(out, "\x1b]133;C\x07") {
				t.Errorf("expected OSC 133;C command-start marker in output:\n%q", out)
			}
			if !strings.Contains(out, "\x1b]133;D;1\x07") {
				t.Errorf("expected OSC 133;D;1 command-done marker in output:\n%q", out)
			}
			if !strings.Contains(out, "\x1b]7;file://") {
				t.Errorf("expected OSC 7 CWD marker in output:\n%q", out)
			}
			if strings.Contains(out, "SI_ENV=__SET__") {
				t.Errorf("expected S_SHELL_INTEGRATION to be stripped from child env:\n%q", out)
			}
		})
	}
}

// TestHandleShell_BashSelfMutatingPromptCommand verifies shell integration
// survives distros like Kali Linux whose .bashrc sets
// PROMPT_COMMAND="PROMPT_COMMAND=echo" (which otherwise overwrites PROMPT_COMMAND
// on the first prompt).
func TestHandleShell_BashSelfMutatingPromptCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX bash PTY test")
	}
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("/bin/bash not available")
	}

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	if err := os.WriteFile(filepath.Join(fakeHome, ".bashrc"), []byte("PROMPT_COMMAND='PROMPT_COMMAND=echo'\n"), 0600); err != nil {
		t.Fatalf("write .bashrc: %v", err)
	}

	agentSess := NewTestSession(101).
		WithRole(AgentListener).
		WithPeerRole(OperatorListener).
		Build()
	agentSess.localInterpreter = &interpreter.Interpreter{
		BaseInfo:  interpreter.BaseInfo{PtyOn: true},
		Shell:     "/bin/bash",
		ShellArgs: []string{"-i"},
	}
	agentSess.peerBaseInfo = interpreter.BaseInfo{PtyOn: true}

	cliConn := newInMemorySSHPair(t, agentSess)
	ch, reqs, err := cliConn.OpenChannel(conf.SSHRequestShell, nil)
	if err != nil {
		t.Fatalf("OpenChannel(shell): %v", err)
	}
	defer func() { _ = ch.Close() }()
	go ssh.DiscardRequests(reqs)

	for _, ev := range []struct{ Key, Value string }{
		{Key: "HOME", Value: fakeHome},
		{Key: conf.SliderShellIntegrationEnvVar, Value: "1"},
		{Key: conf.SliderCloserEnvVar, Value: "true"},
	} {
		if _, sErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(ev)); sErr != nil {
			t.Fatalf("SendRequest(env %s): %v", ev.Key, sErr)
		}
	}

	var outBuf bytes.Buffer
	done := make(chan error, 1)
	go func() { _, rErr := io.Copy(&outBuf, ch); done <- rErr }()

	// Run two commands so PROMPT_COMMAND fires across multiple prompts after
	// the initial self-mutating PROMPT_COMMAND=echo runs.
	if _, err := io.WriteString(ch, "true\nfalse\nexit 0\n"); err != nil {
		t.Fatalf("write script: %v", err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = ch.Close()
		<-done
		t.Fatalf("timed out; output:\n%q", outBuf.String())
	}

	out := outBuf.String()
	if !strings.Contains(out, "\x1b]133;D;0\x07") {
		t.Errorf("expected OSC 133;D;0 after first command:\n%q", out)
	}
	if !strings.Contains(out, "\x1b]133;D;1\x07") {
		t.Errorf("expected OSC 133;D;1 after second command (must survive Kali PROMPT_COMMAND=echo):\n%q", out)
	}
	if strings.Count(out, "\x1b]7;file://") < 2 {
		t.Errorf("expected OSC 7 on multiple prompts:\n%q", out)
	}
}
