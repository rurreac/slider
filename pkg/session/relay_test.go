package session

import (
	"fmt"
	"testing"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/slog"

	"golang.org/x/crypto/ssh"
)

// fakeOpener records channel opens so tests can assert routing through the seam.
type fakeOpener struct {
	calls           int
	lastChannelType string
}

func (f *fakeOpener) OpenChannel(name string, _ []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	f.calls++
	f.lastChannelType = name
	return nil, nil, fmt.Errorf("fake opener: no real channel")
}
func (f *fakeOpener) SendRequest(string, bool, []byte) (bool, []byte, error) {
	return false, nil, nil
}
func (f *fakeOpener) Wait() error { return nil }

// TestRelaySession_SftpUsesRelayOpener proves a session-level channel open (SFTP)
// on a relay-backed session goes through the relay opener, i.e. the seam routes
// it, not the (absent) SSH connection. This is the core of step 1.
func TestRelaySession_SftpUsesRelayOpener(t *testing.T) {
	f := &fakeOpener{}
	sess := NewRelaySession(slog.NewLogger("relay-test"), f, interpreter.BaseInfo{}, &ServerSessionOptions{})

	if _, err := sess.NewSftpClient(); err == nil {
		t.Fatal("expected an error from the fake opener")
	}
	if f.calls != 1 {
		t.Fatalf("expected exactly 1 channel open through the relay opener, got %d", f.calls)
	}
	if f.lastChannelType != conf.SSHChannelSFTP {
		t.Fatalf("expected SFTP channel open, got %q", f.lastChannelType)
	}
}
