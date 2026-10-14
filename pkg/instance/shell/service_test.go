package shell

import (
	"encoding/binary"
	"testing"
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
