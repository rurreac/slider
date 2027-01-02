package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
)

const (
	hostRegistryFile = "host-registry.json"
	// registryReconcileInterval is how often the hub refreshes the
	// registry from live sessions and persists any changes.
	registryReconcileInterval = 10 * time.Second
	// registryDefaultExpiry is how long an offline host is kept before being
	// pruned from the registry. Zero disables expiry.
	registryDefaultExpiry = 168 * time.Hour
)

// HostEntry is a single host tracked by the hub registry. It is the
// persisted view of an advertised agent, kept across restarts.
type HostEntry struct {
	HostID      string               `json:"host_id"`
	Fingerprint string               `json:"fingerprint,omitempty"`
	CertID      int64                `json:"cert_id,omitempty"`
	Info        interpreter.BaseInfo `json:"info"`
	RemoteAddr  string               `json:"remote_addr,omitempty"`
	FirstSeen   time.Time            `json:"first_seen"`
	LastSeen    time.Time            `json:"last_seen"`
	Online      bool                 `json:"online"`
	SessionID   int64                `json:"-"` // live session ID, not persisted
}

// hostRegistry is the persisted catalog of hosts that have advertised to the
// hub. It is keyed by a stable host ID derived from identity and system
// properties, so a host keeps its entry across reconnects.
type hostRegistry struct {
	mu       sync.Mutex
	hosts    map[string]*HostEntry
	filePath string
	expiry   time.Duration // offline hosts older than this are pruned (0 disables)
	logger   *slog.Logger
}

// newHostRegistry creates an empty registry backed by filePath. Offline hosts not
// seen within expiry are pruned on reconcile; a zero expiry disables pruning.
func newHostRegistry(filePath string, expiry time.Duration, logger *slog.Logger) *hostRegistry {
	return &hostRegistry{
		hosts:    make(map[string]*HostEntry),
		filePath: filePath,
		expiry:   expiry,
		logger:   logger,
	}
}

// hostID derives a stable identifier for a host from its identity (certificate
// fingerprint) and system properties. Hosts that share a certificate are still
// told apart by their hostname/user/system.
func hostID(fingerprint string, info interpreter.BaseInfo) string {
	seed := fmt.Sprintf("%s|%s|%s|%s|%s", fingerprint, info.Hostname, info.User, info.System, info.Arch)
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])[:12]
}

// load reads the registry from disk. A missing file is not an error: it just
// means an empty catalog. Persisted hosts are loaded as offline until they
// advertise again.
func (r *hostRegistry) load() error {
	file, err := os.ReadFile(r.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to read registry %s: %w", r.filePath, err)
	}

	var entries map[string]*HostEntry
	if err = json.Unmarshal(file, &entries); err != nil {
		return fmt.Errorf("failed to parse registry %s: %w", r.filePath, err)
	}

	r.mu.Lock()
	for _, e := range entries {
		e.Online = false
		e.SessionID = 0
	}
	r.hosts = entries
	r.mu.Unlock()

	return nil
}

// save writes the registry to disk with restrictive permissions.
func (r *hostRegistry) save() error {
	r.mu.Lock()
	data, err := json.MarshalIndent(r.hosts, "", "  ")
	r.mu.Unlock()
	if err != nil {
		return fmt.Errorf("failed to marshal registry: %w", err)
	}
	if wErr := os.WriteFile(r.filePath, data, 0600); wErr != nil {
		return fmt.Errorf("failed to write registry %s: %w", r.filePath, wErr)
	}
	return nil
}

// reconcile refreshes the registry from the currently connected sessions. Every
// live agent session is upserted as online; hosts with no live session are
// marked offline but kept in the catalog. It returns true when the set of hosts
// or their online status changed (LastSeen-only updates do not count), so the
// caller can avoid needless disk writes.
func (r *hostRegistry) reconcile(sessions []*session.BidirectionalSession) bool {
	now := time.Now()
	changed := false

	r.mu.Lock()
	defer r.mu.Unlock()

	seen := make(map[string]bool)
	for _, sess := range sessions {
		// Only track agent/client hosts, not operator or console sessions.
		if sess.GetPeerRole().IsOperator() {
			continue
		}
		info := sess.GetPeerInfo()
		// Skip sessions that have not sent their client-info yet.
		if info.System == "" {
			continue
		}

		certID, fingerprint := sess.GetCertInfo()
		id := hostID(fingerprint, info)
		seen[id] = true

		addr := ""
		if ra := sess.GetRemoteAddr(); ra != nil {
			addr = ra.String()
		}

		entry, ok := r.hosts[id]
		if !ok {
			entry = &HostEntry{HostID: id, FirstSeen: now}
			r.hosts[id] = entry
			changed = true
		}
		if !entry.Online {
			changed = true
		}
		entry.Fingerprint = fingerprint
		entry.CertID = certID
		entry.Info = info
		entry.RemoteAddr = addr
		entry.LastSeen = now
		entry.Online = true
		entry.SessionID = sess.GetID()
	}

	// Mark hosts that are no longer connected as offline, and prune those that
	// have been offline longer than the expiry window.
	for id, entry := range r.hosts {
		if seen[id] {
			continue
		}
		if entry.Online {
			changed = true
		}
		entry.Online = false
		entry.SessionID = 0

		if r.expiry > 0 && now.Sub(entry.LastSeen) > r.expiry {
			delete(r.hosts, id)
			changed = true
			r.logger.DebugWith("Pruned expired host from registry",
				slog.F("host_id", id),
				slog.F("last_seen", entry.LastSeen))
		}
	}

	return changed
}

// list returns a snapshot of the registry entries sorted by host ID.
func (r *hostRegistry) list() []HostEntry {
	r.mu.Lock()
	defer r.mu.Unlock()

	entries := make([]HostEntry, 0, len(r.hosts))
	for _, e := range r.hosts {
		entries = append(entries, *e)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].HostID < entries[j].HostID
	})
	return entries
}

// count returns the number of known hosts.
func (r *hostRegistry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.hosts)
}

// registryReconcileLoop periodically syncs the registry with live sessions and
// persists any changes. It runs for the lifetime of the hub.
func (s *server) registryReconcileLoop() {
	// Persist the load-normalized state promptly so a restart is consistent.
	s.reconcileRegistry(true)

	ticker := time.NewTicker(registryReconcileInterval)
	defer ticker.Stop()
	for range ticker.C {
		s.reconcileRegistry(false)
	}
}

// reconcileRegistry refreshes the registry from live sessions. It saves when the
// catalog changed, or unconditionally when force is set (used on shutdown to
// flush the latest LastSeen values).
func (s *server) reconcileRegistry(force bool) {
	if s.registry == nil {
		return
	}
	changed := s.registry.reconcile(s.GetAllSessions())
	if changed || force {
		if err := s.registry.save(); err != nil {
			s.WarnWith("Failed to persist host registry", slog.F("err", err))
		}
	}
}
