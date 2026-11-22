package daemon

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestShellWSBinaryIOAndCSWSH(t *testing.T) {
	ctrl := NewController()
	defer ctrl.Shutdown()

	// Create an in-memory piped shell session (no OS PTY or network needed).
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	var (
		mu       sync.Mutex
		gotCols  uint32
		gotRows  uint32
	)
	ss := &shellSession{
		io: c1,
		resize: func(cols, rows uint32) {
			mu.Lock()
			gotCols, gotRows = cols, rows
			mu.Unlock()
		},
		bus:  newStreamBus(),
		cols: 80,
		rows: 24,
	}
	sid := ctrl.Shells().add(ss)
	go ss.pump()

	// Pre-populate scrollback snapshot before WS connects.
	_, _ = c2.Write([]byte("hello-snapshot"))
	time.Sleep(20 * time.Millisecond)

	h := NewAPIHandler(ctrl, http.NotFoundHandler())
	ts := httptest.NewServer(h)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/shell/ws?sid=" + sid

	// 1. Cross-Origin (CSWSH) upgrade must be rejected with 403.
	hdr := http.Header{"Origin": []string{"https://evil.example"}}
	if _, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr); err == nil {
		t.Fatal("expected CSWSH upgrade with Origin header to fail")
	} else if resp != nil && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CSWSH status = %d, want 403", resp.StatusCode)
	}

	// 2. Native client (no Origin) connects cleanly.
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skip("sandbox blocked loopback dial")
		}
		t.Fatalf("dial ws: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Expect: size JSON -> binary snapshot -> ready JSON.
	mt, msg, err := conn.ReadMessage()
	if err != nil || mt != websocket.TextMessage {
		t.Fatalf("read size: mt=%d err=%v", mt, err)
	}
	var sz struct {
		Type string `json:"type"`
		Cols uint32 `json:"cols"`
		Rows uint32 `json:"rows"`
	}
	if err := json.Unmarshal(msg, &sz); err != nil || sz.Type != "size" || sz.Cols != 80 || sz.Rows != 24 {
		t.Fatalf("unexpected size frame: %s", msg)
	}

	mt, snap, err := conn.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(snap) != "hello-snapshot" {
		t.Fatalf("snapshot: mt=%d data=%q err=%v", mt, snap, err)
	}

	mt, rdy, err := conn.ReadMessage()
	if err != nil || mt != websocket.TextMessage || !strings.Contains(string(rdy), `"ready"`) {
		t.Fatalf("ready: mt=%d data=%q err=%v", mt, rdy, err)
	}

	// 3. Binary client -> server input reaches c2 verbatim.
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("ping\n")); err != nil {
		t.Fatalf("write input: %v", err)
	}
	buf := make([]byte, 16)
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	n, err := c2.Read(buf)
	if err != nil || string(buf[:n]) != "ping\n" {
		t.Fatalf("c2 read = %q err=%v", buf[:n], err)
	}

	// 4. Resize JSON text frame updates cols/rows.
	if err := conn.WriteJSON(map[string]any{"type": "resize", "cols": 132, "rows": 42}); err != nil {
		t.Fatalf("write resize: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	mu.Lock()
	c, r := gotCols, gotRows
	mu.Unlock()
	if c != 132 || r != 42 {
		t.Fatalf("resize got (%d,%d), want (132,42)", c, r)
	}

	// 5. Live raw server -> client output arrives as BinaryMessage.
	_, _ = c2.Write([]byte("live-bytes"))
	mt, live, err := conn.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || string(live) != "live-bytes" {
		t.Fatalf("live: mt=%d data=%q err=%v", mt, live, err)
	}

	// 6. Closing shell delivers exit JSON frame.
	_ = ctrl.Shells().Close(sid)
	mt, ex, err := conn.ReadMessage()
	if err != nil || mt != websocket.TextMessage || !strings.Contains(string(ex), `"exit"`) {
		t.Fatalf("exit: mt=%d data=%q err=%v", mt, ex, err)
	}
}
