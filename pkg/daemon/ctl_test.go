package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCtlServer_UnixSocketAndUIRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket test")
	}

	ctrl := NewController()
	defer ctrl.Shutdown()

	// Use a short /tmp dir so the Unix socket stays well under macOS's 104-byte sun_path limit.
	dir, err := os.MkdirTemp("/tmp", "sctl-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	srv, err := startCtlServerAt(ctrl, dir, false)
	if err != nil {
		t.Fatalf("startCtlServerAt(unix): %v", err)
	}
	defer srv.Close()

	if env := srv.Env(); len(env) != 1 || env[0] != "SLIDER_CTL_SOCK="+filepath.Join(dir, "ctl.sock") {
		t.Fatalf("unexpected Env(): %v", env)
	}
	if _, err := os.Stat(filepath.Join(dir, "ctl.json")); err != nil {
		t.Fatalf("expected ctl.json: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", srv.sockPath)
			},
		},
	}

	// 1. GET /ctl/v1/status
	resp, err := client.Get("http://slider-ctl/ctl/v1/status")
	if err != nil {
		t.Skipf("unix socket dial unavailable in this environment: %v", err)
	}
	var st map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	_ = resp.Body.Close()
	if st["ok"] != true {
		t.Fatalf("status ok = %v, want true", st["ok"])
	}

	// 2. POST /ctl/v1/ui round-trip through eventBus + DeliverReply
	evCh, unsub := ctrl.Bus().subscribe()
	defer unsub()

	go func() {
		for ev := range evCh {
			if ev.Type != "ctl" {
				continue
			}
			raw, _ := json.Marshal(ev.Data)
			var req ctlUIRequest
			if json.Unmarshal(raw, &req) == nil && req.Action == "list_panes" {
				srv.DeliverReply(ctlReply{
					ReqID: req.ReqID,
					OK:    true,
					Data:  []map[string]any{{"key": "sh1", "host": "web-01"}},
				})
				return
			}
		}
	}()

	body := bytes.NewBufferString(`{"action":"list_panes"}`)
	uiResp, err := client.Post("http://slider-ctl/ctl/v1/ui", "application/json", body)
	if err != nil {
		t.Fatalf("POST ui: %v", err)
	}
	defer func() { _ = uiResp.Body.Close() }()
	var uiRes struct {
		OK   bool             `json:"ok"`
		Data []map[string]any `json:"data"`
	}
	if err := json.NewDecoder(uiResp.Body).Decode(&uiRes); err != nil {
		t.Fatalf("decode ui reply: %v", err)
	}
	if !uiRes.OK || len(uiRes.Data) != 1 || uiRes.Data[0]["key"] != "sh1" {
		t.Fatalf("unexpected ui response: %+v", uiRes)
	}
}

func TestCtlServer_UIRoundTripHandler(t *testing.T) {
	ctrl := NewController()
	defer ctrl.Shutdown()

	s := &ctlServer{
		ctrl:    ctrl,
		pending: make(map[string]chan ctlReply),
	}
	h := s.handler()

	evCh, unsub := ctrl.Bus().subscribe()
	defer unsub()

	go func() {
		for ev := range evCh {
			if ev.Type != "ctl" {
				continue
			}
			raw, _ := json.Marshal(ev.Data)
			var req ctlUIRequest
			if json.Unmarshal(raw, &req) == nil && req.Action == "list_panes" {
				s.DeliverReply(ctlReply{
					ReqID: req.ReqID,
					OK:    true,
					Data:  []map[string]any{{"key": "sh1", "host": "web-01"}},
				})
				return
			}
		}
	}()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/ctl/v1/ui", bytes.NewBufferString(`{"action":"list_panes"}`))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var uiRes struct {
		OK   bool             `json:"ok"`
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &uiRes); err != nil {
		t.Fatalf("decode ui reply: %v", err)
	}
	if !uiRes.OK || len(uiRes.Data) != 1 || uiRes.Data[0]["key"] != "sh1" {
		t.Fatalf("unexpected ui response: %+v", uiRes)
	}
}

func TestCtlServer_TokenAuthHandler(t *testing.T) {
	ctrl := NewController()
	defer ctrl.Shutdown()

	s := &ctlServer{
		ctrl:    ctrl,
		token:   "secret-test-token",
		pending: make(map[string]chan ctlReply),
	}
	h := s.handler()

	// Missing bearer token -> 401
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/ctl/v1/status", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("without token status = %d, want 401", rec.Code)
	}

	// Wrong bearer token -> 401
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/ctl/v1/status", nil)
	req2.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec2.Code)
	}

	// Valid bearer token -> 200
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/ctl/v1/status", nil)
	req3.Header.Set("Authorization", "Bearer secret-test-token")
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", rec3.Code)
	}
}

func TestCtlServer_TCPTokenAuth(t *testing.T) {
	ctrl := NewController()
	defer ctrl.Shutdown()

	dir := t.TempDir()
	srv, err := startCtlServerAt(ctrl, dir, true)
	if err != nil {
		t.Skipf("loopback TCP listen unavailable in this environment: %v", err)
	}
	defer srv.Close()

	if env := srv.Env(); len(env) != 2 {
		t.Fatalf("expected SLIDER_CTL_URL and SLIDER_CTL_TOKEN, got %v", env)
	}

	httpClient := &http.Client{Timeout: 3 * time.Second}
	// Missing token -> 401
	resp, err := httpClient.Get(srv.url + "/ctl/v1/status")
	if err != nil {
		t.Skipf("loopback TCP dial unavailable in this environment: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("without token status = %d, want 401", resp.StatusCode)
	}

	// Valid bearer token -> 200
	req, _ := http.NewRequest(http.MethodGet, srv.url+"/ctl/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+srv.token)
	resp2, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("with token GET status: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("with token status = %d, want 200", resp2.StatusCode)
	}
}
