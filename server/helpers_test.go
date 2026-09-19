package server

import (
	"fmt"

	"slider/pkg/interpreter"
	"slider/pkg/session"
	"slider/pkg/slog"
)

// Test Infrastructure

// testServer provides a minimal server for testing
type testServer struct {
	*slog.Logger
	sessions    map[int64]*session.BidirectionalSession
	fingerprint string
	port        int
	interpreter *interpreter.Interpreter
}

// newTestServer creates a test server with sensible defaults
func newTestServer() *testServer {
	return &testServer{
		Logger:      slog.NewLogger("test"),
		sessions:    make(map[int64]*session.BidirectionalSession),
		fingerprint: "test-fingerprint",
		port:        8080,
	}
}

// GetSession implements session.Registry
func (s *testServer) GetSession(id int) (*session.BidirectionalSession, error) {
	sess, ok := s.sessions[int64(id)]
	if !ok {
		return nil, fmt.Errorf("session %d not found", id)
	}
	return sess, nil
}

// GetAllSessions implements session.Registry
func (s *testServer) GetAllSessions() []*session.BidirectionalSession {
	result := make([]*session.BidirectionalSession, 0, len(s.sessions))
	for _, sess := range s.sessions {
		result = append(result, sess)
	}
	return result
}

// GetServerInterpreter implements session.ServerInfo
func (s *testServer) GetServerInterpreter() *interpreter.Interpreter {
	return s.interpreter
}

// GetServerIdentity implements session.ServerInfo
func (s *testServer) GetServerIdentity() string {
	return s.fingerprint + ":8080"
}

// GetFingerprint implements session.ServerInfo
func (s *testServer) GetFingerprint() string {
	return s.fingerprint
}

// addSession adds a session to the test server
func (s *testServer) addSession(sess *session.BidirectionalSession) {
	s.sessions[sess.GetID()] = sess
}
