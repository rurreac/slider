package server

import (
	"fmt"

	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/types"
)

// remoteRef points at a session on a specific hub.
type remoteRef struct {
	handle string
	hubID  int64
}

// resolveSessionByHub returns the session addressed by (hub
// handle, id). An empty handle means a local session; otherwise it resolves to a
// pooled, relay-backed session on the named hub, so the existing command
// code drives it as-if-local.
func (s *server) resolveSessionByHub(handle string, id int64) (*session.BidirectionalSession, error) {
	if handle == "" {
		return s.GetSession(int(id))
	}

	hub, ok := s.getHub(handle)
	if !ok {
		return nil, fmt.Errorf("no attached hub with handle %q", handle)
	}
	sessions, err := hub.listSessions()
	if err != nil {
		s.removeHubConn(hub)
		return nil, fmt.Errorf("failed to query hub %s: %w", handle, err)
	}
	for _, se := range sessions {
		if se.ID == id {
			return s.relaySessionFor(remoteRef{handle: handle, hubID: id}, se)
		}
	}
	return nil, fmt.Errorf("session %d not found on hub %s", id, handle)
}

// hubConsoleSessionID is the sentinel native ID used to pool the session that
// represents a hub host itself (as opposed to an agent behind it). Agent IDs are
// always positive, so a negative sentinel cannot collide.
const hubConsoleSessionID int64 = -1

// hubConsoleSessionFor returns a session that drives an SFTP console against the
// hub host itself. It is materialized and pooled on first use (keyed like relay
// sessions, so a detach cleans it up), and reused on subsequent opens so the
// working directory and history persist.
func (s *server) hubConsoleSessionFor(handle string) (*session.BidirectionalSession, error) {
	hub, ok := s.getHub(handle)
	if !ok {
		return nil, fmt.Errorf("no attached hub with handle %q", handle)
	}

	ref := remoteRef{handle: handle, hubID: hubConsoleSessionID}
	s.relayPoolMutex.Lock()
	defer s.relayPoolMutex.Unlock()
	if s.relayPool == nil {
		s.relayPool = make(map[remoteRef]*session.BidirectionalSession)
	}
	if sess, ok := s.relayPool[ref]; ok {
		return sess, nil
	}

	opener := &hubLocalChannelOpener{conn: hub.sshConn}
	opts := &session.ServerSessionOptions{
		CertificateAuthority: s.CertificateAuthority,
		ServerKey:            s.serverKey,
		AuthOn:               s.authOn,
	}
	sess := session.NewRelaySession(s.Logger, opener, hub.hostInfo, opts)
	s.relayPool[ref] = sess
	return sess, nil
}

// relaySessionFor returns a relay-backed session for a hub session,
// materializing and pooling it on first use so background endpoints survive
// between commands.
func (s *server) relaySessionFor(ref remoteRef, info types.OperatorSessionInfo) (*session.BidirectionalSession, error) {
	s.relayPoolMutex.Lock()
	defer s.relayPoolMutex.Unlock()
	if s.relayPool == nil {
		s.relayPool = make(map[remoteRef]*session.BidirectionalSession)
	}
	if sess, ok := s.relayPool[ref]; ok {
		return sess, nil
	}

	hub, ok := s.getHub(ref.handle)
	if !ok {
		return nil, fmt.Errorf("hub %s is no longer attached", ref.handle)
	}
	opener := &relayChannelOpener{conn: hub.sshConn, targetID: ref.hubID}
	opts := &session.ServerSessionOptions{
		CertificateAuthority: s.CertificateAuthority,
		ServerKey:            s.serverKey,
		AuthOn:               s.authOn,
	}
	sess := session.NewRelaySession(s.Logger, opener, interpreter.BaseInfo{
		User:     info.User,
		Hostname: info.Hostname,
		System:   info.System,
		Arch:     info.Arch,
		PtyOn:    info.PtyOn,
	}, opts)
	s.relayPool[ref] = sess
	return sess, nil
}

// dropHubRelaySessions closes and removes pooled relay sessions for a
// hub (used on detach).
func (s *server) dropHubRelaySessions(handle string) {
	s.relayPoolMutex.Lock()
	defer s.relayPoolMutex.Unlock()
	for ref, sess := range s.relayPool {
		if ref.handle == handle {
			_ = sess.Close()
			delete(s.relayPool, ref)
		}
	}
}
