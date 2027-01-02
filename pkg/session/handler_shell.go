package session

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/instance"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/slog"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// HandleShell processes a shell channel for ANY role
func (s *BidirectionalSession) HandleShell(nc ssh.NewChannel) error {
	s.logger.DebugWith("Handling shell channel",
		slog.F("session_id", s.sessionID),
		slog.F("role", s.role.String()))

	// Accept channel
	sshChan, requests, err := nc.Accept()
	if err != nil {
		s.logger.ErrorWith("Failed to accept shell channel",
			slog.F("session_id", s.sessionID),
			slog.F("err", err))
		return fmt.Errorf("accept channel: %w", err)
	}
	defer func() {
		s.logger.DebugWith("Closing shell channel",
			slog.F("session_id", s.sessionID))
		_ = sshChan.Close()
	}()

	// Register channel
	s.AddChannel(sshChan)

	// Create channels for requests
	winChange := make(chan []byte, 10)
	envChange := make(chan []byte, 10)

	// Handle SSH requests (PTY, window-change, env)
	go s.handleSSHRequests(requests, winChange, envChange)

	// Collect environment variables
	var envVars []string
	var useAltShell bool
	var useAdvShell bool
	var shellIntegration bool
	var cwd string
	for envBytes := range envChange {
		var kv struct{ Key, Value string }
		if err := ssh.Unmarshal(envBytes, &kv); err != nil {
			s.logger.DebugWith("Failed to unmarshal environment variable",
				slog.F("session_id", s.sessionID),
				slog.F("err", err))
			continue
		}
		// Break the loop when the closer environment variable is set
		if kv.Key == conf.SliderCloserEnvVar && kv.Value == "true" {
			break
		}
		if kv.Key == conf.SliderCwdEnvVar {
			cwd = kv.Value
			s.logger.DebugWith("Received initial working directory",
				slog.F("session_id", s.sessionID),
				slog.F("cwd", cwd))
			continue
		}
		if kv.Key == conf.SliderAdvShellEnvVar {
			if kv.Value == "true" {
				useAdvShell = true
			}
			continue
		}
		if kv.Key == conf.SliderShellIntegrationEnvVar {
			if kv.Value == "true" || kv.Value == "1" {
				shellIntegration = true
			}
			continue
		}
		envVars = append(envVars, fmt.Sprintf("%s=%s", kv.Key, kv.Value))
		if kv.Key == conf.SliderAltShellEnvVar && kv.Value == "true" {
			useAltShell = true
		}
		s.logger.DebugWith("Received environment variable",
			slog.F("session_id", s.sessionID),
			slog.F("key", kv.Key),
			slog.F("value", kv.Value))
	}
	// Drain environment variable channel in background
	go func() {
		for range envChange {
		}
	}()

	cwd = s.validateShellCwd(cwd)

	// Execute shell based on PTY availability of the peer
	var exitCode int
	var eErr error
	if s.peerBaseInfo.PtyOn {
		exitCode, eErr = s.executeShellWithPty(sshChan, winChange, envVars, useAltShell, useAdvShell, shellIntegration, cwd)
	} else {
		// Drain window change channel if not using PTY
		go func() {
			for range winChange {
			}
		}()

		exitCode, eErr = s.executeShellWithoutPty(sshChan, envVars, useAltShell, useAdvShell, cwd)
	}

	// Send exit status
	exitPayload := make([]byte, 4)
	binary.BigEndian.PutUint32(exitPayload, uint32(exitCode))
	_, _ = sshChan.SendRequest(conf.SSHRequestExitStatus, false, exitPayload)

	return eErr

}

// validateShellCwd checks that cwd exists and is a directory; otherwise it logs
// a warning and returns an empty string so the shell falls back to the default cwd.
func (s *BidirectionalSession) validateShellCwd(cwd string) string {
	if cwd == "" {
		return ""
	}
	info, err := os.Stat(cwd)
	if err != nil {
		s.logger.WarnWith("Invalid initial working directory, falling back to default",
			slog.F("session_id", s.sessionID),
			slog.F("cwd", cwd),
			slog.F("err", err))
		return ""
	}
	if !info.IsDir() {
		s.logger.WarnWith("Initial working directory is not a directory, falling back to default",
			slog.F("session_id", s.sessionID),
			slog.F("cwd", cwd))
		return ""
	}
	return cwd
}

// prepareShellCommand resolves the local shell binary/args and configures Env and Dir.
func (s *BidirectionalSession) prepareShellCommand(
	useAltShell bool,
	useAdvShell bool,
	envVars []string,
	cwd string,
) (*exec.Cmd, string, error) {
	if s.localInterpreter == nil || s.localInterpreter.Shell == "" {
		return nil, "", fmt.Errorf("local interpreter not found")
	}
	shell := s.localInterpreter.Shell
	args := s.localInterpreter.ShellArgs
	if useAltShell && s.localInterpreter.AltShell != "" {
		shell = s.localInterpreter.AltShell
		args = s.localInterpreter.AltShellArgs
	} else if useAdvShell && s.localInterpreter.AdvShell != "" {
		shell = s.localInterpreter.AdvShell
		args = s.localInterpreter.AdvShellArgs
	}
	cmd := exec.Command(shell, args...)
	cmd.Env = mergeEnv(os.Environ(), envVars)
	if cwd != "" {
		cmd.Dir = cwd
	}
	return cmd, shell, nil
}

// mergeEnv overlays overrides onto base, replacing existing entries with the
// same key so BSD/macOS getenv() sees the overridden value rather than the
// first inherited entry.
func mergeEnv(base, overrides []string) []string {
	if len(overrides) == 0 {
		return base
	}
	overrideKeys := make(map[string]struct{}, len(overrides))
	for _, kv := range overrides {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			overrideKeys[kv[:eq]] = struct{}{}
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			if _, replaced := overrideKeys[kv[:eq]]; replaced {
				continue
			}
		}
		out = append(out, kv)
	}
	return append(out, overrides...)
}

// executeShellWithPty runs an interactive shell with PTY
func (s *BidirectionalSession) executeShellWithPty(
	channel ssh.Channel,
	winChange <-chan []byte,
	envVars []string,
	useAltShell bool,
	useAdvShell bool,
	shellIntegration bool,
	cwd string,
) (int, error) {
	cmd, shell, err := s.prepareShellCommand(useAltShell, useAdvShell, envVars, cwd)
	if err != nil {
		return 255, err
	}

	if shellIntegration {
		cleanup, applied, siErr := interpreter.ApplyShellIntegration(cmd, shell)
		if siErr != nil {
			s.logger.DebugWith("Shell integration setup failed, falling back to plain shell",
				slog.F("session_id", s.sessionID),
				slog.F("shell", shell),
				slog.F("err", siErr))
		} else if cleanup != nil {
			defer cleanup()
		}
		if applied {
			s.logger.DebugWith("Enabled opt-in shell integration",
				slog.F("session_id", s.sessionID),
				slog.F("shell", shell))
		}
	}

	s.logger.DebugWith("Running SHELL on PTY",
		slog.F("session_id", s.sessionID),
		slog.F("shell", shell),
		slog.F("use_alt", useAltShell),
		slog.F("cwd", cwd))

	// Get terminal size
	cols := s.initTermSize.Width
	rows := s.initTermSize.Height
	if cols == 0 {
		cols = conf.DefaultTerminalWidth
	}
	if rows == 0 {
		rows = conf.DefaultTerminalHeight
	}

	// Start with PTY
	ptyF, err := interpreter.StartPty(cmd, cols, rows)
	if err != nil {
		s.logger.ErrorWith("Failed to start PTY",
			slog.F("session_id", s.sessionID),
			slog.F("err", err))
		return 1, fmt.Errorf("start pty: %w", err)
	}

	// Handle window resize
	go func() {
		for sizeBytes := range winChange {
			cols, rows := instance.ParseSizePayload(sizeBytes)
			if sErr := ptyF.Resize(cols, rows); sErr != nil {
				s.logger.ErrorWith("Failed to set window size",
					slog.F("session_id", s.sessionID),
					slog.F("err", sErr))
			}
		}
	}()

	// Use a channel to signal when PTY process exits
	ptyDone := make(chan struct{})

	// Wait for process in background and close PTY to break the data pipe
	go func() {
		waitErr := ptyF.Wait()
		if waitErr != nil {
			s.logger.DebugWith("Shell process exited with error",
				slog.F("session_id", s.sessionID),
				slog.F("err", waitErr))
		} else {
			s.logger.DebugWith("Shell process exited normally",
				slog.F("session_id", s.sessionID))
		}
		_ = ptyF.Close()
		close(ptyDone)
	}()

	var wg sync.WaitGroup
	wg.Add(1) // Only wait for Output copy

	// Copy from PTY to SSH channel
	go func() {
		defer wg.Done()
		_, copyErr := io.Copy(channel, ptyF)
		if copyErr != nil && copyErr != io.EOF {
			s.logger.DebugWith("Error copying from PTY to SSH",
				slog.F("session_id", s.sessionID),
				slog.F("err", copyErr))
		}
		// When PTY output is done, send EOF to SSH channel
		_ = channel.CloseWrite()
	}()

	// Copy from SSH channel to PTY (don't wait for this)
	go func() {
		_, copyErr := io.Copy(ptyF, channel)
		if copyErr != nil && copyErr != io.EOF {
			s.logger.DebugWith("Error copying from SSH to PTY",
				slog.F("session_id", s.sessionID),
				slog.F("err", copyErr))
		}
	}()

	wg.Wait()
	<-ptyDone // Ensure PTY cleanup is complete
	s.logger.DebugWith("Shell I/O piping completed",
		slog.F("session_id", s.sessionID))

	exitCode := 0
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}

	return exitCode, nil
}

// executeShellWithoutPty runs a non-interactive shell
func (s *BidirectionalSession) executeShellWithoutPty(
	channel ssh.Channel,
	envVars []string,
	useAltShell bool,
	useAdvShell bool,
	cwd string,
) (int, error) {
	cmd, shell, err := s.prepareShellCommand(useAltShell, useAdvShell, envVars, cwd)
	if err != nil {
		return 255, err
	}

	s.logger.DebugWith("Running SHELL on NON PTY",
		slog.F("session_id", s.sessionID),
		slog.F("shell", shell),
		slog.F("use_alt", useAltShell),
		slog.F("cwd", cwd))

	outRC, oErr := cmd.StdoutPipe()
	if oErr != nil {
		s.logger.ErrorWith("Failed to get stdout pipe",
			slog.F("session_id", s.sessionID),
			slog.F("err", oErr))
		return 1, oErr
	}

	errRC, eErr := cmd.StderrPipe()
	if eErr != nil {
		s.logger.ErrorWith("Failed to get stderr pipe",
			slog.F("session_id", s.sessionID),
			slog.F("err", eErr))
		return 1, eErr
	}

	cmd.Stdin = channel
	if runErr := cmd.Start(); runErr != nil {
		s.logger.ErrorWith("Failed to execute command",
			slog.F("session_id", s.sessionID),
			slog.F("err", runErr))
		return 1, runErr
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(channel, outRC)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(channel, errRC)
	}()

	wErr := cmd.Wait()
	wg.Wait()
	if wErr != nil {
		s.logger.ErrorWith("Failed to wait for command",
			slog.F("session_id", s.sessionID),
			slog.F("err", wErr))
		exitCode := 1
		if cmd.ProcessState != nil {
			exitCode = cmd.ProcessState.ExitCode()
		}
		return exitCode, wErr
	}

	s.logger.DebugWith("Non-PTY shell completed",
		slog.F("session_id", s.sessionID))
	return 0, nil
}
