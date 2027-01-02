package shell

import (
	"encoding/binary"
	"io"
	"net"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseExitStatus(t *testing.T) {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, 130)
	if code, ok := parseExitStatus(payload); !ok || code != 130 {
		t.Fatalf("parseExitStatus(130) = %d, %v", code, ok)
	}
	if _, ok := parseExitStatus([]byte{0, 1}); ok {
		t.Fatalf("short payload accepted")
	}
	if _, ok := parseExitStatus(nil); ok {
		t.Fatalf("nil payload accepted")
	}
}

func TestExitStatusUnsetUntilReported(t *testing.T) {
	s := NewService(nil, 1, nil)
	if _, ok := s.ExitStatus(); ok {
		t.Fatalf("exit status reported before any shell ran")
	}
	code := uint32(0)
	s.exitStatus = &code
	if got, ok := s.ExitStatus(); !ok || got != 0 {
		t.Fatalf("ExitStatus() = %d, %v", got, ok)
	}
}

// fakePeer stands in for the hub: channels whose peer has nothing to say,
// with the shell channel's request stream driven by the test.
type fakePeer struct {
	shellReqs chan *ssh.Request
	opened    chan struct{}
	shell     *fakeChan
}

func (p *fakePeer) OpenChannel(name string, _ []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	if name == conf.SSHRequestShell {
		p.shell = &fakeChan{}
		close(p.opened)
		return p.shell, p.shellReqs, nil
	}
	reqs := make(chan *ssh.Request)
	close(reqs)
	return &fakeChan{}, reqs, nil
}
func (p *fakePeer) SendRequest(string, bool, []byte) (bool, []byte, error) { return true, nil, nil }

// fakeChan is a channel whose peer sent EOF straight away and accepts
// anything; it remembers whether our side closed it.
type fakeChan struct{ closed atomic.Bool }

func (*fakeChan) Read([]byte) (int, error)                       { return 0, io.EOF }
func (*fakeChan) Write(p []byte) (int, error)                    { return len(p), nil }
func (c *fakeChan) Close() error                                 { c.closed.Store(true); return nil }
func (*fakeChan) CloseWrite() error                              { return nil }
func (*fakeChan) SendRequest(string, bool, []byte) (bool, error) { return true, nil }
func (c *fakeChan) Stderr() io.ReadWriter                        { return c }

func startWithPeer(t *testing.T, peer *fakePeer) (*Service, chan error) {
	t.Helper()
	s := NewService(slog.NewLogger("test"), 1, peer)
	s.SetInitTermSize(types.TermDimensions{Width: 80, Height: 24})
	s.SetInteractiveOn(true)
	svcConn, _ := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- s.Start(svcConn) }()
	select {
	case <-peer.opened:
	case <-time.After(2 * time.Second):
		t.Fatal("shell channel never opened")
	}
	return s, done
}

// The shell's EOF arrives before its exit-status, as on the wire: the
// status must still be recorded, and Start must return once the peer closes.
func TestExitStatusAfterEOFIsKept(t *testing.T) {
	peer := &fakePeer{shellReqs: make(chan *ssh.Request), opened: make(chan struct{})}
	s, done := startWithPeer(t, peer)
	time.Sleep(50 * time.Millisecond) // the EOF has been read by now
	// A close of our side that got ahead of the status would have cut it
	// off at the hub: the channel must still be open.
	if peer.shell.closed.Load() {
		t.Fatal("channel closed on EOF, before the exit-status could land")
	}
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, 3)
	peer.shellReqs <- &ssh.Request{Type: conf.SSHRequestExitStatus, Payload: payload}
	close(peer.shellReqs) // the peer's close
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return after the peer closed")
	}
	if code, ok := s.ExitStatus(); !ok || code != 3 {
		t.Fatalf("ExitStatus() = %d, %v; want 3, true", code, ok)
	}
}

// A peer that goes away without an exit-status: none is reported, and a
// peer that never completes its close does not hold Start for long.
func TestNoExitStatusWhenPeerVanishes(t *testing.T) {
	peer := &fakePeer{shellReqs: make(chan *ssh.Request), opened: make(chan struct{})}
	s, done := startWithPeer(t, peer)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not return within the bound")
	}
	if _, ok := s.ExitStatus(); ok {
		t.Fatal("exit status reported though none was sent")
	}
}
