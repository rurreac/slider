package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/types"
)

// rwBuf is a minimal io.ReadWriter: reads drain a fixed reader (stdin), writes
// are captured (stdout), for driving ExecuteCommand without a terminal.
type rwBuf struct {
	r io.Reader
	w *bytes.Buffer
}

func (b *rwBuf) Read(p []byte) (int, error)  { return b.r.Read(p) }
func (b *rwBuf) Write(p []byte) (int, error) { return b.w.Write(p) }

// TestInt_HubConsoleSFTP exercises the hub SFTP console backend end to end:
// the host-info request, the local-SFTP channel served by the hub, the
// hub-local channel opener, session pooling, and real SFTP operations against
// the hub's own filesystem.
func TestInt_HubConsoleSFTP(t *testing.T) {
	hub := newHeadlessHub(t)
	hub.serverInterpreter = &interpreter.Interpreter{BaseInfo: interpreter.BaseInfo{
		User: "hubuser", Hostname: "hubhost", System: "linux", Arch: "amd64",
	}}
	ts := httptest.NewServer(hub.buildRouter())
	defer ts.Close()

	op := newOperatorServer()
	c, err := dialHub(ts.URL, hub.serverKey, "", nil)
	if err != nil {
		t.Fatalf("dialHub: %v", err)
	}
	defer c.close()
	op.addHub(c)

	// dialHub captured the hub's own identity up front.
	if c.hostInfo.User != "hubuser" || c.hostInfo.Hostname != "hubhost" {
		t.Fatalf("unexpected host info: %+v", c.hostInfo)
	}

	// A hub console session carries that identity.
	sess, sErr := op.hubConsoleSessionFor(c.handle)
	if sErr != nil {
		t.Fatalf("hubConsoleSessionFor: %v", sErr)
	}
	if got := sess.GetPeerInfo().Hostname; got != "hubhost" {
		t.Fatalf("session peer hostname = %q, want hubhost", got)
	}

	// It is pooled: a second open returns the same session.
	sess2, _ := op.hubConsoleSessionFor(c.handle)
	if sess != sess2 {
		t.Fatal("hub console session should be pooled")
	}

	// An SFTP client reaches the hub's own filesystem.
	cli, cErr := sess.NewSftpClient()
	if cErr != nil {
		t.Fatalf("NewSftpClient: %v", cErr)
	}
	defer func() { _ = cli.Close() }()

	dir := t.TempDir()
	fpath := filepath.Join(dir, "marker.txt")
	if wErr := os.WriteFile(fpath, []byte("hello"), 0o600); wErr != nil {
		t.Fatalf("write temp: %v", wErr)
	}
	st, stErr := cli.Stat(fpath)
	if stErr != nil {
		t.Fatalf("sftp stat on hub fs: %v", stErr)
	}
	if st.Size() != 5 {
		t.Fatalf("unexpected size %d, want 5", st.Size())
	}

	// Detaching the hub drops the pooled console session.
	_ = cli.Close()
	if !op.removeHub(c.handle) {
		t.Fatal("removeHub should succeed")
	}
	op.relayPoolMutex.Lock()
	n := len(op.relayPool)
	op.relayPoolMutex.Unlock()
	if n != 0 {
		t.Fatalf("relay pool not cleared on detach: %d entries", n)
	}
}

// TestInt_HubConsoleUnknownHandle verifies opening a console to an unattached
// hub fails cleanly.
func TestInt_HubConsoleUnknownHandle(t *testing.T) {
	op := newOperatorServer()
	if _, err := op.hubConsoleSessionFor("deadbeefcafe"); err == nil {
		t.Fatal("expected error for unknown hub handle")
	}
}

// TestInt_HubHostInfoFetchedOnDial verifies host info is captured once during
// dialHub and is available on the connection without any further request.
func TestInt_HubHostInfoFetchedOnDial(t *testing.T) {
	hub := newHeadlessHub(t)
	hub.serverInterpreter = &interpreter.Interpreter{BaseInfo: interpreter.BaseInfo{
		User: "hubuser", Hostname: "hubhost", System: "linux", Arch: "amd64",
	}}
	ts := httptest.NewServer(hub.buildRouter())
	defer ts.Close()

	c, err := dialHub(ts.URL, hub.serverKey, "", nil)
	if err != nil {
		t.Fatalf("dialHub: %v", err)
	}
	defer c.close()

	if c.hostInfo.User != "hubuser" || c.hostInfo.Hostname != "hubhost" {
		t.Fatalf("host info not captured on dial: %+v", c.hostInfo)
	}

	// The value survives closing the connection (it is cached, not re-queried).
	c.close()
	if c.hostInfo.System != "linux" {
		t.Fatalf("cached host info lost after close: %+v", c.hostInfo)
	}
}

// TestInt_HubConsoleExec runs a command on the hub host through the exec channel,
// exercising the full path: exec instance -> hub-local opener -> hub routing ->
// hub-self session HandleExec -> command on the hub host -> output back.
func TestInt_HubConsoleExec(t *testing.T) {
	interp, iErr := interpreter.NewInterpreter()
	if iErr != nil {
		t.Fatalf("interpreter: %v", iErr)
	}
	interp.PtyOn = false // deterministic, no PTY in the test

	hub := newHeadlessHub(t)
	hub.serverInterpreter = interp
	ts := httptest.NewServer(hub.buildRouter())
	defer ts.Close()

	op := newOperatorServer()
	c, err := dialHub(ts.URL, hub.serverKey, "", nil)
	if err != nil {
		t.Fatalf("dialHub: %v", err)
	}
	defer c.close()
	op.addHub(c)

	sess, sErr := op.hubConsoleSessionFor(c.handle)
	if sErr != nil {
		t.Fatalf("hubConsoleSessionFor: %v", sErr)
	}

	cmd, mErr := json.Marshal(types.CustomCmd{Path: ".", Command: "echo hubexec"})
	if mErr != nil {
		t.Fatalf("marshal cmd: %v", mErr)
	}
	out := &bytes.Buffer{}
	rw := &rwBuf{r: strings.NewReader(""), w: out}

	inst := sess.NewExecInstance(nil)
	if eErr := inst.ExecuteCommand(cmd, rw); eErr != nil {
		t.Fatalf("ExecuteCommand: %v", eErr)
	}
	if !strings.Contains(out.String(), "hubexec") {
		t.Fatalf("exec output missing marker, got: %q", out.String())
	}

	// Verify stderr is also captured through ExecuteCommand on a non-PTY target.
	errCmd, mErr := json.Marshal(types.CustomCmd{Path: ".", Command: "echo hubout; echo huberr >&2"})
	if mErr != nil {
		t.Fatalf("marshal stderr cmd: %v", mErr)
	}
	errOut := &bytes.Buffer{}
	errRW := &rwBuf{r: strings.NewReader(""), w: errOut}
	inst2 := sess.NewExecInstance(nil)
	if eErr := inst2.ExecuteCommand(errCmd, errRW); eErr != nil {
		t.Fatalf("ExecuteCommand(stderr): %v", eErr)
	}
	if !strings.Contains(errOut.String(), "hubout") || !strings.Contains(errOut.String(), "huberr") {
		t.Fatalf("exec output missing stdout or stderr marker, got: %q", errOut.String())
	}
}
