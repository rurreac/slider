// Package supervisor launches and stops a local Slider process on behalf of the
// GUI. It treats Slider strictly as an external binary: the GUI never imports
// Slider's command code, it only runs it and captures its output. The child is
// started in its own process group so the whole tree can be stopped cleanly when
// the GUI quits.
package supervisor

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"
)

// LogLine is a single line of captured child output.
type LogLine struct {
	Time   time.Time `json:"time"`
	Stream string    `json:"stream"` // "stdout" | "stderr"
	Text   string    `json:"text"`
}

// State is a snapshot of the supervised process.
type State struct {
	Running bool     `json:"running"`
	PID     int      `json:"pid"`
	Bin     string   `json:"bin"`
	Args    []string `json:"args"`
	Since   string   `json:"since,omitempty"` // RFC3339
	Err     string   `json:"err,omitempty"`
}

// Supervisor manages a single child Slider process.
type Supervisor struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	bin     string
	args    []string
	started time.Time
	lastErr string

	onLog  func(LogLine)
	onExit func(err error)
}

// New creates a Supervisor. onLog receives each captured output line (may be
// nil). onExit is called when the child exits on its own (may be nil).
func New(onLog func(LogLine), onExit func(err error)) *Supervisor {
	return &Supervisor{onLog: onLog, onExit: onExit}
}

// Start launches the Slider binary with args, inheriting the GUI's environment.
func (s *Supervisor) Start(bin string, args ...string) error {
	return s.StartEnv(bin, nil, args...)
}

// StartEnv launches the Slider binary with args and extra environment variables
// (each "KEY=VALUE") layered on top of the GUI's environment. It returns an
// error if a process is already running or the binary cannot be started.
func (s *Supervisor) StartEnv(bin string, extraEnv []string, args ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd != nil && s.cmd.Process != nil {
		return fmt.Errorf("a slider process is already running (pid %d)", s.cmd.Process.Pid)
	}
	if bin == "" {
		return fmt.Errorf("slider binary path is required")
	}

	cmd := exec.Command(bin, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	// Own process group so Stop can signal the whole tree.
	cmd.SysProcAttr = procAttr()

	stdout, oErr := cmd.StdoutPipe()
	if oErr != nil {
		return fmt.Errorf("stdout pipe: %w", oErr)
	}
	stderr, eErr := cmd.StderrPipe()
	if eErr != nil {
		return fmt.Errorf("stderr pipe: %w", eErr)
	}

	if sErr := cmd.Start(); sErr != nil {
		s.lastErr = sErr.Error()
		return fmt.Errorf("failed to start slider: %w", sErr)
	}

	s.cmd = cmd
	s.bin = bin
	s.args = args
	s.started = time.Now()
	s.lastErr = ""

	go s.pump(stdout, "stdout")
	go s.pump(stderr, "stderr")
	go s.reap(cmd)

	return nil
}

func (s *Supervisor) pump(r interface{ Read([]byte) (int, error) }, stream string) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if s.onLog != nil {
			s.onLog(LogLine{Time: time.Now(), Stream: stream, Text: sc.Text()})
		}
	}
}

func (s *Supervisor) reap(cmd *exec.Cmd) {
	err := cmd.Wait()
	s.mu.Lock()
	// Only clear if this is still the current process.
	if s.cmd == cmd {
		s.cmd = nil
		if err != nil {
			s.lastErr = err.Error()
		}
	}
	s.mu.Unlock()
	if s.onExit != nil {
		s.onExit(err)
	}
}

// Stop signals the process group and waits up to the grace period before
// sending SIGKILL. It is safe to call when nothing is running.
func (s *Supervisor) Stop(grace time.Duration) error {
	s.mu.Lock()
	cmd := s.cmd
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}

	terminate(cmd)

	done := make(chan struct{})
	go func() {
		_, _ = cmd.Process.Wait()
		close(done)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	select {
	case <-done:
	case <-ctx.Done():
		kill(cmd)
	}

	s.mu.Lock()
	s.cmd = nil
	s.mu.Unlock()
	return nil
}

// State returns a snapshot of the current supervised process.
func (s *Supervisor) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{Bin: s.bin, Args: s.args, Err: s.lastErr}
	if s.cmd != nil && s.cmd.Process != nil {
		st.Running = true
		st.PID = s.cmd.Process.Pid
		st.Since = s.started.Format(time.RFC3339)
	}
	return st
}
