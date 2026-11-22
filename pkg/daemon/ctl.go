package daemon

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ctlMeta is written to <configDir>/ctl.json so slider-ctl works both inside
// Slider Desktop local shells (which also receive SLIDER_CTL_* env vars) and
// from external terminals or AI agents on the same machine.
type ctlMeta struct {
	Socket string `json:"socket,omitempty"`
	URL    string `json:"url,omitempty"`
	Token  string `json:"token,omitempty"`
	PID    int    `json:"pid"`
}

type ctlUIRequest struct {
	ReqID  string         `json:"req_id"`
	Action string         `json:"action"`
	Params map[string]any `json:"params,omitempty"`
}

type ctlReply struct {
	ReqID string `json:"req_id"`
	OK    bool   `json:"ok"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

// ctlServer exposes the local slider-ctl HTTP API over a Unix domain socket on
// macOS/Linux (0600) or an authenticated 127.0.0.1 loopback listener on Windows.
type ctlServer struct {
	ctrl     *Controller
	ln       net.Listener
	srv      *http.Server
	sockPath string
	metaPath string
	url      string
	token    string

	seq       atomic.Uint64
	pendingMu sync.Mutex
	pending   map[string]chan ctlReply
}

// StartCtlServer starts the local slider-ctl control server in the default config dir.
func StartCtlServer(ctrl *Controller) (*ctlServer, error) {
	return startCtlServer(ctrl)
}

func startCtlServer(ctrl *Controller) (*ctlServer, error) {
	dir := filepath.Dir(settingsFile())
	return startCtlServerAt(ctrl, dir, runtime.GOOS == "windows")
}

func startCtlServerAt(ctrl *Controller, dir string, useTCP bool) (*ctlServer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	s := &ctlServer{
		ctrl:     ctrl,
		metaPath: filepath.Join(dir, "ctl.json"),
		pending:  make(map[string]chan ctlReply),
	}

	var ln net.Listener
	var err error
	if useTCP {
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		s.token = hex.EncodeToString(raw)
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		s.url = "http://" + ln.Addr().String()
	} else {
		s.sockPath = filepath.Join(dir, "ctl.sock")
		// macOS sun_path is 104 bytes; fall back to /tmp if the config path is long.
		if len(s.sockPath) >= 96 {
			s.sockPath = filepath.Join(os.TempDir(), fmt.Sprintf("slider-ctl-%d.sock", os.Getuid()))
		}
		// Remove stale socket left behind after a crash.
		if _, statErr := os.Stat(s.sockPath); statErr == nil {
			_ = os.Remove(s.sockPath)
		}
		ln, err = net.Listen("unix", s.sockPath)
		if err != nil {
			return nil, err
		}
		_ = os.Chmod(s.sockPath, 0o600)
	}

	s.ln = ln
	s.srv = &http.Server{Handler: s.handler()}

	meta := ctlMeta{
		Socket: s.sockPath,
		URL:    s.url,
		Token:  s.token,
		PID:    os.Getpid(),
	}
	if b, mErr := json.MarshalIndent(meta, "", "  "); mErr == nil {
		_ = os.WriteFile(s.metaPath, b, 0o600)
	}

	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// Env returns the SLIDER_CTL_* environment variables to inject into local shells.
func (s *ctlServer) Env() []string {
	if s == nil {
		return nil
	}
	if s.sockPath != "" {
		return []string{"SLIDER_CTL_SOCK=" + s.sockPath}
	}
	if s.url != "" {
		return []string{"SLIDER_CTL_URL=" + s.url, "SLIDER_CTL_TOKEN=" + s.token}
	}
	return nil
}

// prependCtlBinDir prepends the directory containing slider-desktop to PATH
// when a companion slider-ctl binary sits alongside it, so local terminal panes
// can invoke `slider-ctl` directly with zero PATH setup.
func prependCtlBinDir(env []string) []string {
	exe, err := os.Executable()
	if err != nil {
		return env
	}
	dir := filepath.Dir(exe)
	ctlName := "slider-ctl"
	if runtime.GOOS == "windows" {
		ctlName = "slider-ctl.exe"
	}
	if _, err := os.Stat(filepath.Join(dir, ctlName)); err != nil {
		return env
	}
	sep := string(os.PathListSeparator)
	for idx, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq < 0 {
			continue
		}
		key := entry[:eq]
		if key == "PATH" || (runtime.GOOS == "windows" && strings.EqualFold(key, "PATH")) {
			val := entry[eq+1:]
			for _, part := range filepath.SplitList(val) {
				if part == dir {
					return env
				}
			}
			out := append([]string(nil), env...)
			out[idx] = key + "=" + dir + sep + val
			return out
		}
	}
	return append(env, "PATH="+dir)
}

// Close shuts down the control listener and removes ctl.sock / ctl.json.
func (s *ctlServer) Close() {
	if s == nil {
		return
	}
	if s.srv != nil {
		_ = s.srv.Close()
	}
	if s.sockPath != "" {
		_ = os.Remove(s.sockPath)
	}
	if s.metaPath != "" {
		_ = os.Remove(s.metaPath)
	}
}

// DeliverReply routes a frontend reply from POST /api/ctl/reply to the waiting
// slider-ctl HTTP caller.
func (s *ctlServer) DeliverReply(r ctlReply) bool {
	if s == nil || r.ReqID == "" {
		return false
	}
	s.pendingMu.Lock()
	ch, ok := s.pending[r.ReqID]
	if ok {
		delete(s.pending, r.ReqID)
	}
	s.pendingMu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- r:
	default:
	}
	return true
}

func (s *ctlServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ctl/v1/status", s.handleStatus)
	mux.HandleFunc("GET /ctl/v1/hosts", s.handleHosts)
	mux.HandleFunc("POST /ctl/v1/ui", s.handleUI)

	if s.token == "" {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(auth), []byte(s.token)) != 1 {
			writeErr(w, http.StatusUnauthorized, errors.New("unauthorized"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *ctlServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	hubs := s.ctrl.Hubs()
	sessions, _ := s.ctrl.Sessions()
	openShells, openTransfers := s.ctrl.OpenTabs()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"pid":       os.Getpid(),
		"hubs":      len(hubs),
		"sessions":  len(sessions),
		"shells":    openShells,
		"transfers": openTransfers,
	})
}

func (s *ctlServer) handleHosts(w http.ResponseWriter, r *http.Request) {
	sessions, _ := s.ctrl.Sessions()
	wantTag := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(r.URL.Query().Get("tag")), "@"))
	wantHub := strings.TrimSpace(r.URL.Query().Get("hub"))

	out := make([]SessionRow, 0, len(sessions))
	for _, sess := range sessions {
		if wantHub != "" && sess.Hub != wantHub {
			continue
		}
		if wantTag != "" {
			matched := false
			for _, t := range sess.Tags {
				if strings.ToLower(t) == wantTag {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, sess)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *ctlServer) handleUI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string         `json:"action"`
		Params map[string]any `json:"params"`
	}
	if !decode(w, r, &body) {
		return
	}
	if body.Action == "" {
		writeErr(w, http.StatusBadRequest, errors.New("action is required"))
		return
	}

	reqID := fmt.Sprintf("ctl-%d-%d", os.Getpid(), s.seq.Add(1))
	ch := make(chan ctlReply, 1)
	s.pendingMu.Lock()
	s.pending[reqID] = ch
	s.pendingMu.Unlock()
	defer func() {
		s.pendingMu.Lock()
		delete(s.pending, reqID)
		s.pendingMu.Unlock()
	}()

	s.ctrl.Bus().publish("ctl", ctlUIRequest{
		ReqID:  reqID,
		Action: body.Action,
		Params: body.Params,
	})

	timeout := 10 * time.Second
	if body.Action == "pick" || body.Action == "input" {
		timeout = 5 * time.Minute
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case reply := <-ch:
		if !reply.OK {
			msg := reply.Error
			if msg == "" {
				msg = "action failed"
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": msg})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": reply.Data})
	case <-timer.C:
		writeErr(w, http.StatusGatewayTimeout, errors.New("timed out waiting for Slider Desktop UI (is a workspace window open?)"))
	case <-r.Context().Done():
		return
	}
}
