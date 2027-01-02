package server

import (
	"bytes"
	"net/http/httptest"
	"testing"
	"text/tabwriter"
	"time"

	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
)

// newOperatorServer builds a minimal server to act as the operator console side.
func newOperatorServer() *server {
	return &server{
		Logger:       slog.NewLogger("operator-test"),
		sessionTrack: &sessionTrack{Sessions: make(map[int64]*session.BidirectionalSession)},
	}
}

// TestInt_OperatorClientAttachAndList exercises the operator client end to end
// against a real hub: attach, count, list, and the attach registry.
func TestInt_OperatorClientAttachAndList(t *testing.T) {
	hub := newHeadlessHub(t)
	injectAgent(hub, "alice", "box1")
	ts := httptest.NewServer(hub.buildRouter())
	defer ts.Close()

	op := newOperatorServer()

	c, err := dialHub(ts.URL, hub.serverKey, "", nil)
	if err != nil {
		t.Fatalf("dialHub: %v", err)
	}
	defer c.close()
	op.addHub(c)

	n, cErr := c.sessionCount()
	if cErr != nil {
		t.Fatalf("sessionCount: %v", cErr)
	}
	if n != 1 {
		t.Fatalf("expected count 1, got %d", n)
	}

	list, lErr := c.listSessions()
	if lErr != nil {
		t.Fatalf("listSessions: %v", lErr)
	}
	if len(list) != 1 || list[0].Hostname != "box1" || list[0].User != "alice" {
		t.Fatalf("unexpected list: %+v", list)
	}

	if _, ok := op.getHub(c.handle); !ok {
		t.Fatalf("hub not found by handle %q", c.handle)
	}
	if got := op.listHubs(); len(got) != 1 {
		t.Fatalf("expected 1 attached hub, got %d", len(got))
	}
	if !op.removeHub(c.handle) {
		t.Fatalf("removeHub should succeed")
	}
	if got := op.listHubs(); len(got) != 0 {
		t.Fatalf("expected 0 hubs after detach, got %d", len(got))
	}
}

// TestInt_OperatorClientUnauthorizedKey verifies the hub rejects an operator
// whose key does not match the hub's own key.
func TestInt_OperatorClientUnauthorizedKey(t *testing.T) {
	hub := newHeadlessHub(t)
	ts := httptest.NewServer(hub.buildRouter())
	defer ts.Close()

	otherKp, err := scrypt.NewServerKeyPair()
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	otherSigner, sErr := scrypt.SignerFromKey(otherKp.PrivateKey)
	if sErr != nil {
		t.Fatalf("signer: %v", sErr)
	}
	if _, err := dialHub(ts.URL, otherSigner, "", nil); err == nil {
		t.Fatal("expected an unauthorized key error")
	}
}

// TestOperator_CommandsRegistered verifies the console commands are wired.
func TestOperator_CommandsRegistered(t *testing.T) {
	s := &server{Logger: slog.NewLogger("reg-test")}
	s.initRegistry()
	for _, name := range []string{"attach", "detach", "hubs"} {
		if _, ok := s.commandRegistry.Get(name); !ok {
			t.Errorf("expected command %q to be registered", name)
		}
	}
}

// TestInt_HubResolve verifies the flag-model resolver: a hub
// session (addressed by handle + native ID) resolves to a pooled relay-backed
// session, and error cases are handled.
func TestInt_HubResolve(t *testing.T) {
	hub := newHeadlessHub(t)
	injectAgent(hub, "alice", "box1")
	ts := httptest.NewServer(hub.buildRouter())
	defer ts.Close()

	op := newOperatorServer()
	c, err := dialHub(ts.URL, hub.serverKey, "", nil)
	if err != nil {
		t.Fatalf("dialHub: %v", err)
	}
	defer c.close()
	op.addHub(c)

	list, lErr := c.listSessions()
	if lErr != nil || len(list) != 1 {
		t.Fatalf("listSessions: err=%v n=%d", lErr, len(list))
	}
	hubID := list[0].ID

	// Unknown hub handle.
	if _, e := op.resolveSessionByHub("nope", hubID); e == nil {
		t.Error("expected error for unknown hub handle")
	}
	// Local (empty handle) with an unknown id.
	if _, e := op.resolveSessionByHub("", 999999); e == nil {
		t.Error("expected local not-found error")
	}
	// Remote resolve, pooled.
	sess, e := op.resolveSessionByHub(c.handle, hubID)
	if e != nil || sess == nil {
		t.Fatalf("resolve remote: %v", e)
	}
	sess2, _ := op.resolveSessionByHub(c.handle, hubID)
	if sess != sess2 {
		t.Fatal("relay-backed session should be pooled")
	}
	// Unknown remote id.
	if _, e := op.resolveSessionByHub(c.handle, 999999); e == nil {
		t.Error("expected remote not-found error")
	}
}

// TestInt_OperatorClientAutoDetachOnHubShutdown verifies that when an attached hub
// shuts down, the operator automatically detaches and removes it.
func TestInt_OperatorClientAutoDetachOnHubShutdown(t *testing.T) {
	hub := newHeadlessHub(t)
	injectAgent(hub, "alice", "box1")
	ts := httptest.NewServer(hub.buildRouter())

	op := newOperatorServer()
	c, err := dialHub(ts.URL, hub.serverKey, "", nil)
	if err != nil {
		ts.Close()
		t.Fatalf("dialHub: %v", err)
	}
	defer c.close()
	op.addHub(c)

	if got := op.listHubs(); len(got) != 1 {
		t.Fatalf("expected 1 attached hub, got %d", len(got))
	}

	// Shut down the hub server.
	hub.Close()
	ts.Close()

	// The background watcher should automatically remove the hub once the connection is lost.
	deadline := time.Now().Add(2 * time.Second)
	detached := false
	for time.Now().Before(deadline) {
		if len(op.listHubs()) == 0 {
			detached = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if !detached {
		t.Fatalf("expected hub to be automatically detached after hub shutdown, got %d attached hubs", len(op.listHubs()))
	}
	if _, ok := op.getHub(c.handle); ok {
		t.Fatalf("expected getHub(%q) to return false after shutdown", c.handle)
	}
}

// TestInt_OperatorClientAutoDetachOnFailedQuery verifies that if querying a hub fails,
// the hub is immediately removed.
func TestInt_OperatorClientAutoDetachOnFailedQuery(t *testing.T) {
	hub := newHeadlessHub(t)
	injectAgent(hub, "alice", "box1")
	ts := httptest.NewServer(hub.buildRouter())

	op := newOperatorServer()
	c, err := dialHub(ts.URL, hub.serverKey, "", nil)
	if err != nil {
		ts.Close()
		t.Fatalf("dialHub: %v", err)
	}
	defer c.close()
	op.addHub(c)

	if got := op.listHubs(); len(got) != 1 {
		t.Fatalf("expected 1 attached hub, got %d", len(got))
	}

	// Close the hub.
	hub.Close()
	ts.Close()

	// Querying hub sessions via writeHubRows should return an error and detach the hub.
	var buf bytes.Buffer
	tw := new(tabwriter.Writer)
	tw.Init(&buf, 0, 4, 2, ' ', 0)
	_, qErr := op.writeHubRows(tw, c.handle)
	if qErr == nil {
		t.Fatal("expected error querying shutdown hub, got nil")
	}

	if _, ok := op.getHub(c.handle); ok {
		t.Fatalf("expected getHub(%q) to return false after failed query", c.handle)
	}
	if got := op.listHubs(); len(got) != 0 {
		t.Fatalf("expected 0 attached hubs, got %d", len(got))
	}
}
