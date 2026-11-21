package session

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"slider/pkg/conf"
	"slider/pkg/instance/shell"
	"slider/pkg/interpreter"
	"slider/pkg/slog"
	"slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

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
			// Use an empty HOME so the user's personal dotfiles cannot interfere with the test.
			fakeHome := t.TempDir()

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
				{Key: conf.SliderShellIntegrationEnvVar, Value: "1"},
				{Key: conf.SliderCloserEnvVar, Value: "true"},
			}
			for _, ev := range envVars {
				if _, sErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(ev)); sErr != nil {
					t.Fatalf("SendRequest(env %s): %v", ev.Key, sErr)
				}
			}

			script := "printf 'SI_ENV=%s\\n' \"${S_SHELL_INTEGRATION+__SET__}\"; false\nexit 0\n"
			if _, err := io.WriteString(ch, script); err != nil {
				t.Fatalf("write script: %v", err)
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
					t.Fatalf("read output: %v", err)
				}
			case <-time.After(5 * time.Second):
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

	// Run two commands so PROMPT_COMMAND fires across multiple prompts after
	// the initial self-mutating PROMPT_COMMAND=echo runs.
	if _, err := io.WriteString(ch, "true\nfalse\nexit 0\n"); err != nil {
		t.Fatalf("write script: %v", err)
	}

	var outBuf bytes.Buffer
	done := make(chan error, 1)
	go func() { _, rErr := io.Copy(&outBuf, ch); done <- rErr }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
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
