package server

import (
	"fmt"

	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
)

// Test Infrastructure

// testServer provides a minimal server for testing
type testServer struct {
	*slog.Logger
	sessions    map[int64]*session.BidirectionalSession
	fingerprint string
}

// newTestServer creates a test server with sensible defaults
func newTestServer() *testServer {
	return &testServer{
		Logger:      slog.NewLogger("test"),
		sessions:    make(map[int64]*session.BidirectionalSession),
		fingerprint: "test-fingerprint",
	}
}

// GetSession retrieves a tracked session by ID
func (s *testServer) GetSession(id int) (*session.BidirectionalSession, error) {
	sess, ok := s.sessions[int64(id)]
	if !ok {
		return nil, fmt.Errorf("session %d not found", id)
	}
	return sess, nil
}

// GetAllSessions returns all tracked sessions
func (s *testServer) GetAllSessions() []*session.BidirectionalSession {
	result := make([]*session.BidirectionalSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		result = append(result, sess)
	}
	return result
}

// addSession adds a session to the test server
func (s *testServer) addSession(sess *session.BidirectionalSession) {
	s.sessions[sess.GetID()] = sess
}
