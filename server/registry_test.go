package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
)

// newAgentSession builds a session that looks like a connected agent, with its
// peer (client) info populated as it would be after the client-info handshake.
func newAgentSession(t *testing.T, info interpreter.BaseInfo) *session.BidirectionalSession {
	t.Helper()
	sess := session.NewServerFromClientSession(
		slog.NewLogger("test-agent"),
		nil, nil, nil,
		&interpreter.Interpreter{BaseInfo: info},
		"127.0.0.1",
		nil,
	)
	sess.SetPeerInfo(info)
	sess.SetPeerRole(session.AgentConnector)
	return sess
}

func TestHostRegistry_HostIDStable(t *testing.T) {
	a := interpreter.BaseInfo{Hostname: "box1", User: "ric", System: "linux", Arch: "amd64"}
	b := interpreter.BaseInfo{Hostname: "box2", User: "ric", System: "linux", Arch: "amd64"}

	if hostID("fp", a) != hostID("fp", a) {
		t.Error("expected identical inputs to yield identical host IDs")
	}
	if hostID("fp", a) == hostID("fp", b) {
		t.Error("expected different hostnames to yield different host IDs")
	}
}

func TestHostRegistry_ReconcileOnlineOffline(t *testing.T) {
	reg := newHostRegistry(filepath.Join(t.TempDir(), hostRegistryFile), 0, slog.NewLogger("test"))

	sess := newAgentSession(t, interpreter.BaseInfo{
		Hostname: "devbox", User: "ric", System: "linux", Arch: "amd64",
	})

	// First reconcile with the agent connected: new host, so changed.
	if changed := reg.reconcile([]*session.BidirectionalSession{sess}); !changed {
		t.Fatal("expected reconcile to report a change when a new host appears")
	}
	hosts := reg.list()
	if len(hosts) != 1 || !hosts[0].Online {
		t.Fatalf("expected 1 online host, got %+v", hosts)
	}
	if hosts[0].SessionID != sess.GetID() {
		t.Errorf("expected live session ID %d, got %d", sess.GetID(), hosts[0].SessionID)
	}

	// Reconcile again with the same set: no online/offline transition.
	if changed := reg.reconcile([]*session.BidirectionalSession{sess}); changed {
		t.Error("expected no change when connectivity is unchanged")
	}

	// Agent disconnects: host stays in the catalog but goes offline.
	if changed := reg.reconcile(nil); !changed {
		t.Fatal("expected reconcile to report a change when a host goes offline")
	}
	hosts = reg.list()
	if len(hosts) != 1 {
		t.Fatalf("expected offline host to remain in the catalog, got %d", len(hosts))
	}
	if hosts[0].Online || hosts[0].SessionID != 0 {
		t.Errorf("expected host to be offline with no session, got %+v", hosts[0])
	}
}

func TestHostRegistry_SkipsOperatorAndInfoless(t *testing.T) {
	reg := newHostRegistry(filepath.Join(t.TempDir(), hostRegistryFile), 0, slog.NewLogger("test"))

	// An operator session must not be catalogued as a host.
	op := newAgentSession(t, interpreter.BaseInfo{Hostname: "op", System: "linux", Arch: "amd64"})
	op.SetPeerRole(session.OperatorListener)

	// A session that has not sent its client-info yet (empty System) is skipped.
	pending := newAgentSession(t, interpreter.BaseInfo{})

	reg.reconcile([]*session.BidirectionalSession{op, pending})
	if got := reg.count(); got != 0 {
		t.Fatalf("expected operator and info-less sessions to be skipped, got %d hosts", got)
	}
}

// TestHostRegistry_SurvivesRestart is the headline promise: a catalogued host is
// written to disk and comes back (offline) after a fresh load.
func TestHostRegistry_SurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), hostRegistryFile)

	first := newHostRegistry(path, 0, slog.NewLogger("test"))
	sess := newAgentSession(t, interpreter.BaseInfo{
		Hostname: "homelab", User: "ric", System: "linux", Arch: "arm64",
	})
	first.reconcile([]*session.BidirectionalSession{sess})
	if err := first.save(); err != nil {
		t.Fatalf("save failed: %v", err)
	}
	wantID := first.list()[0].HostID
	wantFirstSeen := first.list()[0].FirstSeen

	// Simulate a hub restart: a brand-new registry loading the same file.
	second := newHostRegistry(path, 0, slog.NewLogger("test"))
	if err := second.load(); err != nil {
		t.Fatalf("load failed: %v", err)
	}
	hosts := second.list()
	if len(hosts) != 1 {
		t.Fatalf("expected 1 host after restart, got %d", len(hosts))
	}
	if hosts[0].HostID != wantID {
		t.Errorf("expected host ID %s to persist, got %s", wantID, hosts[0].HostID)
	}
	if !hosts[0].FirstSeen.Equal(wantFirstSeen) {
		t.Errorf("expected FirstSeen to persist: want %v, got %v", wantFirstSeen, hosts[0].FirstSeen)
	}
	if hosts[0].Online {
		t.Error("expected a freshly loaded host to be offline until it advertises again")
	}
	if hosts[0].Info.Hostname != "homelab" {
		t.Errorf("expected persisted hostname 'homelab', got %q", hosts[0].Info.Hostname)
	}
}

// TestHostRegistry_Expiry verifies offline hosts older than the expiry window are
// pruned on reconcile, while recent ones are kept.
func TestHostRegistry_Expiry(t *testing.T) {
	reg := newHostRegistry(filepath.Join(t.TempDir(), hostRegistryFile), time.Minute, slog.NewLogger("test"))

	reg.hosts["stale"] = &HostEntry{
		HostID: "stale", Info: interpreter.BaseInfo{System: "linux"},
		LastSeen: time.Now().Add(-2 * time.Minute), Online: false,
	}
	reg.hosts["fresh"] = &HostEntry{
		HostID: "fresh", Info: interpreter.BaseInfo{System: "linux"},
		LastSeen: time.Now(), Online: false,
	}

	changed := reg.reconcile(nil)
	if !changed {
		t.Error("expected reconcile to report a change from pruning")
	}
	if reg.count() != 1 {
		t.Fatalf("expected only the fresh host kept, got %d", reg.count())
	}
	if _, ok := reg.hosts["fresh"]; !ok {
		t.Error("fresh host should have been kept")
	}
}

// TestHostRegistry_ExpiryDisabled verifies a zero expiry never prunes.
func TestHostRegistry_ExpiryDisabled(t *testing.T) {
	reg := newHostRegistry(filepath.Join(t.TempDir(), hostRegistryFile), 0, slog.NewLogger("test"))
	reg.hosts["old"] = &HostEntry{
		HostID: "old", Info: interpreter.BaseInfo{System: "linux"},
		LastSeen: time.Now().Add(-1000 * time.Hour), Online: false,
	}
	reg.reconcile(nil)
	if reg.count() != 1 {
		t.Fatalf("expected host kept with expiry disabled, got %d", reg.count())
	}
}
