package daemon

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/rurreac/slider/pkg/operator"

	"github.com/rurreac/slider/pkg/instance/shell"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"
)

// shellSession is one interactive shell bridged to the browser: its output is
// streamed to an xterm.js terminal over SSE and keystrokes are written back.
// Agent shells come from Slider's own shell.Service (reused verbatim for
// protocol fidelity), which pipes its channel to one end of a net.Pipe; local
// shells are a process on a pseudo-terminal (see localshell_unix.go). Both are
// just an io.ReadWriteCloser plus a resize hook here.
// shellBufCap bounds the replayed scrollback so a detached or re-attached
// window can show recent output. 4 MB is in the order of the pane's own
// buffer (50,000 lines by default), so a reattach refills most of it. The
// buffer is trimmed only once it holds twice the cap, so a full pane costs
// one copy per cap of new output rather than one per chunk.
const shellBufCap = 4 * 1024 * 1024

type rawShellEvent struct {
	Data   []byte
	Exit   bool
	Reason string
}

type shellSession struct {
	io     io.ReadWriteCloser
	resize func(cols, rows uint32)
	bus    *streamBus
	once   sync.Once

	// What the shell is on, for the activity feed when it ends.
	hub     string
	session int64
	local   bool

	mu      sync.Mutex
	buf     []byte // recent output, raw bytes, for replay on (re)attach
	cols    uint32 // current terminal size, so a replay renders at the source size
	rows    uint32
	rawSubs map[chan rawShellEvent]struct{}
	closed  bool
}

func (ss *shellSession) publishRawLocked(ev rawShellEvent) {
	for ch := range ss.rawSubs {
		select {
		case ch <- ev:
		default:
			// Slow consumer: drop rather than stall the PTY reader.
		}
	}
}

func (ss *shellSession) closeRaw(reason string) {
	ss.mu.Lock()
	if !ss.closed {
		ss.closed = true
		ev := rawShellEvent{Exit: true, Reason: reason}
		for ch := range ss.rawSubs {
			select {
			case ch <- ev:
			default:
			}
			close(ch)
			delete(ss.rawSubs, ch)
		}
	}
	ss.mu.Unlock()
}

// localShell is a shell on this machine behind a pseudo-terminal, presented
// like an agent shell.
type localShell struct {
	io     io.ReadWriteCloser
	resize func(cols, rows uint32) error
	wait   func() error // blocks until the shell process exits
}

// Shells manages interactive shell sessions by id.
type Shells struct {
	mu      sync.Mutex
	items   map[string]*shellSession
	resolve func(handle string) (*operator.Client, error)
	ssh     *SSHManager
	onClose func(sid string, ss *shellSession, exited bool) // called when a shell session ends (exited: on its own, not closed by the user)
	logger  *slog.Logger
}

// SetSSH attaches the Direct SSH manager so OpenWithOpts can open shells on
// saved Direct SSH targets (hub == "ssh").
func (s *Shells) SetSSH(m *SSHManager) { s.ssh = m }

// NewShells builds a shell manager. resolve maps a hub handle to its client;
// onClose is called when a shell session ends (e.g. to close a detached window).
func NewShells(resolve func(handle string) (*operator.Client, error), onClose func(sid string, ss *shellSession, exited bool)) *Shells {
	return &Shells{
		items:   make(map[string]*shellSession),
		resolve: resolve,
		onClose: onClose,
		logger:  slog.NewLogger("shell"),
	}
}

func termSize(cols, rows uint32) (uint32, uint32) {
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	return cols, rows
}

// ShellOpts configures optional remote shell channel preferences.
type ShellOpts struct {
	Cwd              string
	AltShell         bool
	AdvShell         bool
	ShellIntegration bool
}

// Open starts a shell to a session on a hub and returns its stream id.
func (s *Shells) Open(hub string, sessionID int64, cols, rows uint32) (string, error) {
	return s.OpenWithOpts(hub, sessionID, cols, rows, ShellOpts{})
}

// OpenWithOpts starts a shell to a session on a hub with optional initial
// working directory (S_CWD), alternate shell (S_ALT_SHELL), advanced
// interactive shell preference (S_ADV_SHELL), or OSC 133/7 shell integration
// (S_SHELL_INTEGRATION).
func (s *Shells) OpenWithOpts(hub string, sessionID int64, cols, rows uint32, opts ShellOpts) (string, error) {
	if hub == sshHubHandle && s.ssh != nil {
		return s.openDirectSSH(sessionID, cols, rows, opts.Cwd)
	}
	client, err := s.resolve(hub)
	if err != nil {
		return "", err
	}
	cols, rows = termSize(cols, rows)

	svc := shell.NewService(s.logger, sessionID, client.OpenerFor(sessionID))
	svc.SetInitTermSize(types.TermDimensions{Width: cols, Height: rows})
	svc.SetInteractiveOn(true)
	if opts.Cwd != "" {
		svc.SetInitCwd(opts.Cwd)
	}
	if opts.AltShell {
		svc.SetUseAltShell(true)
	}
	if opts.AdvShell {
		svc.SetUseAdvShell(true)
	}
	if opts.ShellIntegration {
		svc.SetShellIntegration(true)
	}

	svcConn, ioConn := net.Pipe()
	ss := &shellSession{io: ioConn, resize: svc.Resize, bus: newStreamBus(), cols: cols, rows: rows, hub: hub, session: sessionID}
	sid := s.add(ss)

	// Run the shell: Start blocks piping until the channel or pipe closes.
	// The exit says why, so the page can close the pane of a shell that
	// simply ended and keep the pane of a host that is gone: a shell that
	// ends on its own reports an exit status on its channel; one whose
	// session or hub went away does not.
	go func() {
		_ = svc.Start(svcConn)
		reason := "session"
		if _, ok := svc.ExitStatus(); ok {
			reason = "exited"
		} else if _, err := s.resolve(hub); err != nil {
			reason = "hub"
		}
		ss.bus.publish("exit", map[string]any{"reason": reason})
		s.close(sid, true)
	}()
	go ss.pump()
	return sid, nil
}

// openDirectSSH opens an interactive PTY shell over a pooled Direct SSH client.
func (s *Shells) openDirectSSH(hostID int64, cols, rows uint32, cwd string) (string, error) {
	cols, rows = termSize(cols, rows)
	cli, _, err := s.ssh.Client(hostID)
	if err != nil {
		return "", err
	}
	ls, err := startDirectSSHShell(cli, cols, rows, cwd)
	if err != nil {
		s.ssh.DropClient(hostID)
		return "", err
	}
	ss := &shellSession{
		io:      ls.io,
		resize:  func(c, r uint32) { _ = ls.resize(c, r) },
		bus:     newStreamBus(),
		cols:    cols,
		rows:    rows,
		hub:     sshHubHandle,
		session: hostID,
	}
	sid := s.add(ss)
	pumped := make(chan struct{})
	go func() { ss.pump(); close(pumped) }()
	go func() {
		wErr := ls.wait()
		select {
		case <-pumped:
		case <-time.After(300 * time.Millisecond):
		}
		reason := "exited"
		if wErr != nil {
			reason = "session"
		}
		ss.bus.publish("exit", map[string]any{"reason": reason})
		s.close(sid, true)
	}()
	return sid, nil
}

// OpenLocal starts the user's shell on this machine and returns its stream id.
func (s *Shells) OpenLocal(cols, rows uint32, cwd string, extraEnv ...string) (string, error) {
	cols, rows = termSize(cols, rows)
	ls, err := startLocalShell(cols, rows, cwd, extraEnv)
	if err != nil {
		return "", err
	}
	ss := &shellSession{io: ls.io, resize: func(c, r uint32) { _ = ls.resize(c, r) }, bus: newStreamBus(), cols: cols, rows: rows, local: true}
	sid := s.add(ss)

	pumped := make(chan struct{})
	go func() { ss.pump(); close(pumped) }()
	// When the process exits, let the pump drain what the terminal still holds
	// (a bounded wait: a background job keeping the tty open must not keep a
	// dead shell's pane alive), then report the exit.
	go func() {
		_ = ls.wait()
		select {
		case <-pumped:
		case <-time.After(300 * time.Millisecond):
		}
		ss.bus.publish("exit", map[string]any{"reason": "exited"})
		s.close(sid, true)
	}()
	return sid, nil
}

// LocalShellInfo describes the local machine the way a session describes an
// agent host: for the pane footer and badge.
type LocalShellInfo struct {
	Host   string `json:"host"`
	User   string `json:"user"`
	System string `json:"system"`
}

func localShellInfo() LocalShellInfo {
	info := LocalShellInfo{System: runtime.GOOS}
	if h, err := os.Hostname(); err == nil {
		info.Host = strings.TrimSuffix(h, ".local")
	}
	if u, err := user.Current(); err == nil {
		info.User = u.Username
	}
	return info
}

func (s *Shells) add(ss *shellSession) string {
	sid := newForwardID()
	s.mu.Lock()
	s.items[sid] = ss
	s.mu.Unlock()
	return sid
}

// pump copies shell output to the SSE stream as base64 (output is arbitrary
// bytes) until the shell's reader fails. Buffering and publishing happen under
// one lock so a late subscriber (a detached window) gets the snapshot plus
// every subsequent chunk exactly once, with no gap or duplicate.
func (ss *shellSession) pump() {
	b := make([]byte, 32*1024)
	for {
		n, rErr := ss.io.Read(b)
		if n > 0 {
			chunk := append([]byte(nil), b[:n]...)
			ss.mu.Lock()
			ss.buf = append(ss.buf, chunk...)
			if len(ss.buf) > 2*shellBufCap {
				ss.buf = append(ss.buf[:0], ss.buf[len(ss.buf)-shellBufCap:]...)
			}
			ss.bus.publish("data", base64.StdEncoding.EncodeToString(chunk))
			ss.publishRawLocked(rawShellEvent{Data: chunk})
			ss.mu.Unlock()
		}
		if rErr != nil {
			return
		}
	}
}

// Stream returns the output snapshot (base64) and the shell's current terminal
// size, plus a live subscription, taken atomically so a detached window can
// render the scrollback at the SOURCE size (avoiding width-dependent garble)
// then follow live.
func (s *Shells) Stream(sid string) (snapshot string, cols, rows uint32, ch chan event, unsub func(), ok bool) {
	ss, found := s.get(sid)
	if !found {
		return "", 0, 0, nil, nil, false
	}
	ss.mu.Lock()
	tail := ss.buf
	if len(tail) > shellBufCap {
		tail = tail[len(tail)-shellBufCap:]
	}
	snapshot = base64.StdEncoding.EncodeToString(tail)
	cols, rows = ss.cols, ss.rows
	ch, unsub = ss.bus.subscribe()
	ss.mu.Unlock()
	return snapshot, cols, rows, ch, unsub, true
}

// StreamRaw returns a raw byte copy of the scrollback snapshot, the current
// terminal size, and a live raw-chunk channel for zero-base64 binary WebSocket
// streaming.
func (s *Shells) StreamRaw(sid string) (snapshot []byte, cols, rows uint32, ch chan rawShellEvent, unsub func(), ok bool) {
	ss, found := s.get(sid)
	if !found {
		return nil, 0, 0, nil, nil, false
	}
	ss.mu.Lock()
	if ss.closed {
		ss.mu.Unlock()
		return nil, 0, 0, nil, nil, false
	}
	tail := ss.buf
	if len(tail) > shellBufCap {
		tail = tail[len(tail)-shellBufCap:]
	}
	if len(tail) > 0 {
		snapshot = append([]byte(nil), tail...)
	}
	cols, rows = ss.cols, ss.rows
	ch = make(chan rawShellEvent, 128)
	if ss.rawSubs == nil {
		ss.rawSubs = make(map[chan rawShellEvent]struct{})
	}
	ss.rawSubs[ch] = struct{}{}
	ss.mu.Unlock()

	unsub = func() {
		ss.mu.Lock()
		if _, exists := ss.rawSubs[ch]; exists {
			delete(ss.rawSubs, ch)
			close(ch)
		}
		ss.mu.Unlock()
	}
	return snapshot, cols, rows, ch, unsub, true
}

// Exists reports whether a shell session is live.
func (s *Shells) Exists(sid string) bool {
	_, ok := s.get(sid)
	return ok
}

// Input writes keystroke bytes to a shell.
func (s *Shells) Input(sid string, data []byte) error {
	ss, ok := s.get(sid)
	if !ok {
		return fmt.Errorf("no shell with id %q", sid)
	}
	_, err := ss.io.Write(data)
	return err
}

// Resize propagates a terminal resize to a shell and records the new size.
func (s *Shells) Resize(sid string, cols, rows uint32) error {
	ss, ok := s.get(sid)
	if !ok {
		return fmt.Errorf("no shell with id %q", sid)
	}
	ss.mu.Lock()
	ss.cols, ss.rows = cols, rows
	ss.mu.Unlock()
	ss.resize(cols, rows)
	return nil
}

// Close tears down a shell and notifies onClose (once per session).
// Close ends a shell at the user's request.
func (s *Shells) Close(sid string) error { return s.close(sid, false) }

func (s *Shells) close(sid string, exited bool) error {
	s.mu.Lock()
	ss, ok := s.items[sid]
	if ok {
		delete(s.items, sid)
	}
	s.mu.Unlock()
	if !ok {
		return nil
	}
	reason := "closed"
	if exited {
		reason = "exited"
	}
	ss.closeRaw(reason)
	ss.once.Do(func() { _ = ss.io.Close() })
	if s.onClose != nil {
		s.onClose(sid, ss, exited)
	}
	return nil
}

// CloseAll tears down every shell (called on quit).
func (s *Shells) CloseAll() {
	s.mu.Lock()
	items := s.items
	s.items = make(map[string]*shellSession)
	s.mu.Unlock()
	for _, ss := range items {
		ss.closeRaw("closed")
		ss.once.Do(func() { _ = ss.io.Close() })
	}
}

func (s *Shells) get(sid string) (*shellSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.items[sid]
	return ss, ok
}
