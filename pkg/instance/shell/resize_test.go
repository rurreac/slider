package shell_test

import (
	"net"
	"github.com/rurreac/slider/pkg/instance"
	"github.com/rurreac/slider/pkg/instance/shell"
	"github.com/rurreac/slider/pkg/slog"
	"testing"
)

// The window-change Resize sends must decode with the receiver's ParseSizePayload.
func TestResizePayloadRoundTrip(t *testing.T) {
	s := shell.NewService(slog.NewLogger("test"), 1, nil)
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	ch := make(chan []byte, 1)
	s.AddWinChannel(a, ch)

	s.Resize(100, 30)
	payload := <-ch
	if len(payload) != 16 {
		t.Fatalf("payload length = %d, want 16", len(payload))
	}
	if cols, rows := instance.ParseSizePayload(payload); cols != 100 || rows != 30 {
		t.Fatalf("ParseSizePayload = %d cols, %d rows; want 100, 30", cols, rows)
	}
}
