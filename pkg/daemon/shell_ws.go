package daemon

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/gorilla/websocket"
)

var shellWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  32 * 1024,
	WriteBufferSize: 32 * 1024,
	// CSWSH protection: native clients (Swift URLSessionWebSocketTask / Go) do
	// not send a browser Origin header. Rejecting any request carrying Origin
	// prevents malicious web pages from upgrading to a local shell WebSocket.
	CheckOrigin: func(r *http.Request) bool {
		return r.Header.Get("Origin") == ""
	},
}

// serveShellWS upgrades the request to a full-duplex binary WebSocket for one
// live shell session:
//   - BinaryMessage (both directions): raw PTY stdout / stdin bytes (zero base64/JSON).
//   - TextMessage (server -> client): JSON {"type":"size"|"ready"|"exit", ...}.
//   - TextMessage (client -> server): JSON {"type":"resize","cols":N,"rows":M}.
func serveShellWS(ctrl *Controller, w http.ResponseWriter, r *http.Request) {
	sid := r.URL.Query().Get("sid")
	snapshot, cols, rows, ch, unsub, ok := ctrl.Shells().StreamRaw(sid)
	if !ok {
		http.Error(w, "no such shell", http.StatusNotFound)
		return
	}
	defer unsub()

	conn, err := shellWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()

	if err := conn.WriteJSON(map[string]any{"type": "size", "cols": cols, "rows": rows}); err != nil {
		return
	}
	if len(snapshot) > 0 {
		if err := conn.WriteMessage(websocket.BinaryMessage, snapshot); err != nil {
			return
		}
	}
	if err := conn.WriteJSON(map[string]any{"type": "ready"}); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn.SetReadLimit(1 << 20) // 1 MiB max frame
		for {
			mt, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			switch mt {
			case websocket.BinaryMessage:
				if len(msg) > 0 {
					_ = ctrl.Shells().Input(sid, msg)
				}
			case websocket.TextMessage:
				var ctrlMsg struct {
					Type string `json:"type"`
					Cols uint32 `json:"cols"`
					Rows uint32 `json:"rows"`
				}
				if json.Unmarshal(msg, &ctrlMsg) == nil && ctrlMsg.Type == "resize" && ctrlMsg.Cols > 0 && ctrlMsg.Rows > 0 {
					_ = ctrl.Shells().Resize(sid, ctrlMsg.Cols, ctrlMsg.Rows)
				}
			}
		}
	}()

	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-done:
			return
		case <-ping.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				return
			}
		case ev, open := <-ch:
			if !open || ev.Exit {
				reason := ev.Reason
				if reason == "" {
					reason = "closed"
				}
				_ = conn.WriteJSON(map[string]any{"type": "exit", "reason": reason})
				return
			}
			if len(ev.Data) > 0 {
				if err := conn.WriteMessage(websocket.BinaryMessage, ev.Data); err != nil {
					return
				}
			}
		}
	}
}
