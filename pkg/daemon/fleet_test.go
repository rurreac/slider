package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/types"
)

func sampleFleetSessions() []SessionRow {
	return []SessionRow{
		{
			Hub: "hub-eu",
			OperatorSessionInfo: types.OperatorSessionInfo{
				ID:       1,
				HostID:   "agent-1",
				Role:     "agent",
				Hostname: "web-01.prod",
				User:     "ops",
				System:   "linux/amd64",
				Tags:     []string{"prod", "web"},
			},
		},
		{
			Hub: "hub-eu",
			OperatorSessionInfo: types.OperatorSessionInfo{
				ID:       2,
				HostID:   "agent-2",
				Role:     "agent",
				Hostname: "web-02.prod",
				User:     "ops",
				System:   "linux/amd64",
				Tags:     []string{"prod", "web"},
			},
		},
		{
			Hub: "hub-us",
			OperatorSessionInfo: types.OperatorSessionInfo{
				ID:       3,
				HostID:   "agent-3",
				Role:     "agent",
				Hostname: "db-01.staging",
				User:     "pg",
				System:   "darwin/arm64",
				Tags:     []string{"staging", "db"},
			},
		},
		{
			Hub: sshHubHandle,
			OperatorSessionInfo: types.OperatorSessionInfo{
				ID:       10,
				HostID:   "ssh:edge-01",
				Role:     "ssh",
				Hostname: "edge-01.prod",
				User:     "root",
				System:   "linux",
				Tags:     []string{"prod", "edge"},
			},
		},
	}
}

func TestResolveFleetTargets(t *testing.T) {
	sessions := sampleFleetSessions()

	t.Run("tag query across slider and ssh", func(t *testing.T) {
		got, err := resolveFleetTargets(FleetExecRequest{Query: "@prod"}, sessions)
		if err != nil {
			t.Fatalf("resolveFleetTargets(@prod): %v", err)
		}
		if len(got) != 3 {
			t.Fatalf("got %d targets, want 3: %+v", len(got), got)
		}
	})

	t.Run("compound AND query", func(t *testing.T) {
		got, err := resolveFleetTargets(FleetExecRequest{Query: "@prod hub:ssh os:linux"}, sessions)
		if err != nil {
			t.Fatalf("resolveFleetTargets(compound): %v", err)
		}
		if len(got) != 1 || got[0].Hub != sshHubHandle || got[0].ID != 10 {
			t.Fatalf("unexpected targets: %+v", got)
		}
	})

	t.Run("deduplicates explicit targets and query", func(t *testing.T) {
		got, err := resolveFleetTargets(FleetExecRequest{
			Query: "@web",
			Targets: []FleetTarget{
				{Hub: "hub-eu", ID: 1},
				{Hub: "hub-us", ID: 3},
			},
		}, sessions)
		if err != nil {
			t.Fatalf("resolveFleetTargets(dedup): %v", err)
		}
		if len(got) != 3 {
			t.Fatalf("got %d targets, want 3", len(got))
		}
	})

	t.Run("preserves explicit unknown target for per-host error", func(t *testing.T) {
		got, err := resolveFleetTargets(FleetExecRequest{
			Targets: []FleetTarget{{Hub: "hub-missing", ID: 99}},
		}, sessions)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if len(got) != 1 || got[0].Hub != "hub-missing" || got[0].ID != 99 {
			t.Fatalf("unexpected target: %+v", got)
		}
	})

	t.Run("errors on empty selection or no matches", func(t *testing.T) {
		if _, err := resolveFleetTargets(FleetExecRequest{}, sessions); err == nil {
			t.Fatal("expected error when both targets and query are empty")
		}
		if _, err := resolveFleetTargets(FleetExecRequest{Query: "@nonexistent"}, sessions); err == nil {
			t.Fatal("expected error when query matches nothing")
		}
	})
}

func TestRunFleetExec_GroupingAndAnomalies(t *testing.T) {
	sessions := sampleFleetSessions()

	execFn := func(_ context.Context, row SessionRow, _ FleetExecRequest, _ int) FleetHostResult {
		r := baseFleetResult(row)
		switch row.Hostname {
		case "web-01.prod", "web-02.prod", "edge-01.prod":
			r.ExitCode = 0
			r.Stdout = "nginx 1.27.2\n"
		case "db-01.staging":
			r.ExitCode = 1
			r.Stderr = "nginx: not found\n"
		}
		return r
	}

	resp, err := runFleetExec(context.Background(), FleetExecRequest{
		Command: "nginx -v",
		Query:   "*",
	}, sessions, execFn)
	if err != nil {
		t.Fatalf("runFleetExec: %v", err)
	}
	if resp.Total != 4 || resp.Succeeded != 3 || resp.Failed != 1 {
		t.Fatalf("unexpected totals: total=%d ok=%d fail=%d", resp.Total, resp.Succeeded, resp.Failed)
	}
	if len(resp.Groups) != 2 {
		t.Fatalf("got %d groups, want 2", len(resp.Groups))
	}
	if !resp.Groups[0].IsConsensus || resp.Groups[0].IsAnomaly || resp.Groups[0].Count != 3 {
		t.Fatalf("group[0] should be consensus of 3: %+v", resp.Groups[0])
	}
	if resp.Groups[1].IsConsensus || !resp.Groups[1].IsAnomaly || resp.Groups[1].Count != 1 {
		t.Fatalf("group[1] should be anomaly of 1: %+v", resp.Groups[1])
	}
}

func TestRunFleetExec_TiedDivergenceHasNoConsensus(t *testing.T) {
	sessions := sampleFleetSessions()[:2] // 2 hosts
	execFn := func(_ context.Context, row SessionRow, _ FleetExecRequest, _ int) FleetHostResult {
		r := baseFleetResult(row)
		r.Stdout = row.Hostname + "\n"
		return r
	}
	resp, err := runFleetExec(context.Background(), FleetExecRequest{
		Command: "hostname",
		Query:   "all",
	}, sessions, execFn)
	if err != nil {
		t.Fatalf("runFleetExec: %v", err)
	}
	if len(resp.Groups) != 2 {
		t.Fatalf("got %d groups, want 2", len(resp.Groups))
	}
	for i, g := range resp.Groups {
		if g.IsConsensus || !g.IsAnomaly {
			t.Fatalf("tied group[%d] should have IsConsensus=false, IsAnomaly=true: %+v", i, g)
		}
	}
}

func TestRunFleetExec_BoundedConcurrency(t *testing.T) {
	var sessions []SessionRow
	for i := int64(1); i <= 12; i++ {
		sessions = append(sessions, SessionRow{
			Hub: "hub-a",
			OperatorSessionInfo: types.OperatorSessionInfo{
				ID:       i,
				Hostname: "node",
				Tags:     []string{"all"},
			},
		})
	}

	var inFlight atomic.Int32
	var maxSeen atomic.Int32
	execFn := func(_ context.Context, row SessionRow, _ FleetExecRequest, _ int) FleetHostResult {
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		inFlight.Add(-1)
		r := baseFleetResult(row)
		r.Stdout = "ok\n"
		return r
	}

	resp, err := runFleetExec(context.Background(), FleetExecRequest{
		Command:        "echo ok",
		Query:          "*",
		MaxConcurrency: 3,
	}, sessions, execFn)
	if err != nil {
		t.Fatalf("runFleetExec: %v", err)
	}
	if resp.Total != 12 || resp.Succeeded != 12 {
		t.Fatalf("unexpected totals: %+v", resp)
	}
	if got := maxSeen.Load(); got > 3 {
		t.Fatalf("max in-flight concurrency = %d, want <= 3", got)
	}
}

func TestLimitedBuffer_CapsAndDrains(t *testing.T) {
	b := newLimitedBuffer(16)
	payload := strings.Repeat("A", 100)
	n, err := b.Write([]byte(payload))
	if err != nil {
		t.Fatalf("Write err: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("Write returned %d, want %d (must drain)", n, len(payload))
	}
	if !b.Truncated() {
		t.Fatal("expected Truncated() == true")
	}
	if got := b.String(); len(got) != 16 || got != strings.Repeat("A", 16) {
		t.Fatalf("unexpected captured content: %q", got)
	}
}

// fakeSSHChannel implements ssh.Channel for testing execSliderChannel without
// a live network socket.
type fakeSSHChannel struct {
	stdout   io.Reader
	stderr   io.Reader
	sentReqs []fakeSentReq
	closed   atomic.Bool
}

type fakeSentReq struct {
	name    string
	payload []byte
}

func (f *fakeSSHChannel) Read(p []byte) (int, error)  { return f.stdout.Read(p) }
func (f *fakeSSHChannel) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeSSHChannel) Close() error                { f.closed.Store(true); return nil }
func (f *fakeSSHChannel) CloseWrite() error           { return nil }
func (f *fakeSSHChannel) SendRequest(name string, _ bool, payload []byte) (bool, error) {
	f.sentReqs = append(f.sentReqs, fakeSentReq{name: name, payload: append([]byte(nil), payload...)})
	return true, nil
}
func (f *fakeSSHChannel) Stderr() io.ReadWriter {
	return struct {
		io.Reader
		io.Writer
	}{Reader: f.stderr, Writer: io.Discard}
}

type fakeOpener struct {
	gotType  string
	gotExtra []byte
	ch       *fakeSSHChannel
	reqs     chan *ssh.Request
}

func (o *fakeOpener) OpenChannel(channelType string, extraData []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	o.gotType = channelType
	o.gotExtra = append([]byte(nil), extraData...)
	return o.ch, o.reqs, nil
}

func TestExecSliderChannel_ProtocolAndEnvFiltering(t *testing.T) {
	reqs := make(chan *ssh.Request, 1)
	exitPayload := make([]byte, 4)
	binary.BigEndian.PutUint32(exitPayload, 42)
	reqs <- &ssh.Request{Type: conf.SSHRequestExitStatus, Payload: exitPayload}
	close(reqs)

	ch := &fakeSSHChannel{
		stdout: bytes.NewBufferString("hello stdout\n"),
		stderr: bytes.NewBufferString("hello stderr\n"),
	}
	opener := &fakeOpener{ch: ch, reqs: reqs}

	res := execSliderChannel(context.Background(), opener, FleetHostResult{
		Hub:      "hub-1",
		ID:       7,
		Hostname: "box-1",
	}, FleetExecRequest{
		Command: "uname -a",
		Env: map[string]string{
			"APP_ENV":               "prod",
			conf.SliderCloserEnvVar: "false", // must be filtered out
		},
		AltShell: true,
	}, 1024)

	if opener.gotType != conf.SSHRequestExec {
		t.Fatalf("channel type = %q, want %q", opener.gotType, conf.SSHRequestExec)
	}
	var cmdWire struct{ Cmd string }
	if err := ssh.Unmarshal(opener.gotExtra, &cmdWire); err != nil || cmdWire.Cmd != "uname -a" {
		t.Fatalf("unexpected exec payload: %q (err=%v)", cmdWire.Cmd, err)
	}

	// Expect: APP_ENV=prod, S_ALT_SHELL=true, S_ENV_CLOSER=true (in that order).
	if len(ch.sentReqs) != 3 {
		t.Fatalf("sent %d env requests, want 3: %+v", len(ch.sentReqs), ch.sentReqs)
	}
	wantEnv := [][2]string{
		{"APP_ENV", "prod"},
		{conf.SliderAltShellEnvVar, "true"},
		{conf.SliderCloserEnvVar, "true"},
	}
	for i, want := range wantEnv {
		var kv struct{ Key, Value string }
		if err := ssh.Unmarshal(ch.sentReqs[i].payload, &kv); err != nil {
			t.Fatalf("unmarshal env[%d]: %v", i, err)
		}
		if kv.Key != want[0] || kv.Value != want[1] {
			t.Fatalf("env[%d] = (%q, %q), want (%q, %q)", i, kv.Key, kv.Value, want[0], want[1])
		}
	}

	if res.ExitCode != 42 || res.Error != "" {
		t.Fatalf("unexpected exit/error: exit=%d err=%q", res.ExitCode, res.Error)
	}
	if res.Stdout != "hello stdout\n" || res.Stderr != "hello stderr\n" {
		t.Fatalf("unexpected streams: out=%q err=%q", res.Stdout, res.Stderr)
	}
}

func TestFleetExecHTTP_Validation(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctrl := NewController()
	defer ctrl.Shutdown()

	handler := NewAPIHandler(ctrl, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/fleet/exec", strings.NewReader(`{"command":""}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload["error"] == "" {
		t.Fatalf("expected JSON error payload, got %s", rec.Body.String())
	}
}
