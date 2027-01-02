package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rurreac/slider/pkg/operator"
)

func useTempSettings(t *testing.T) {
	t.Helper()
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })
}

func do(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

// TestSavedHubsLifecycle covers save → list → failed attach (error recorded and
// exposed) → forget, including persistence across controller restarts.
func TestSavedHubsLifecycle(t *testing.T) {
	useTempSettings(t)
	ctrl := NewController()
	h := NewAPIHandler(ctrl, assetHandler(t))

	// Nothing saved initially.
	rec := do(t, h, http.MethodGet, "/api/hubs/saved", "")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("initial saved list = %d %q", rec.Code, rec.Body.String())
	}

	cfg := operator.DialConfig{URL: "https://127.0.0.1:1/", Key: "notakey", CAPath: "/tmp/ca.pem", Insecure: false}
	if err := ctrl.SaveHub(cfg, false); err != nil {
		t.Fatalf("SaveHub: %v", err)
	}
	// Saving the same hub again (different casing / no trailing slash) replaces it.
	cfg2 := cfg
	cfg2.URL = "HTTPS://127.0.0.1:1"
	cfg2.Insecure = true
	if err := ctrl.SaveHub(cfg2, true); err != nil {
		t.Fatalf("SaveHub again: %v", err)
	}

	var saved []SavedHubSummary
	rec = do(t, h, http.MethodGet, "/api/hubs/saved", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatalf("saved list not JSON: %v", err)
	}
	if len(saved) != 1 || !saved[0].Insecure || !saved[0].AutoAttach || saved[0].Connected || saved[0].LastError != "" {
		t.Fatalf("unexpected saved list: %+v", saved)
	}
	if strings.Contains(rec.Body.String(), "notakey") {
		t.Fatalf("saved list leaks the hub key: %s", rec.Body.String())
	}

	// Attaching the saved (unreachable) hub fails and the error is recorded.
	rec = do(t, h, http.MethodPost, "/api/hubs/attach", `{"url":"https://127.0.0.1:1"}`)
	if rec.Code == http.StatusOK {
		t.Fatalf("attach to an unreachable hub unexpectedly succeeded")
	}
	rec = do(t, h, http.MethodGet, "/api/hubs/saved", "")
	saved = nil
	_ = json.Unmarshal(rec.Body.Bytes(), &saved)
	if len(saved) != 1 || saved[0].LastError == "" || saved[0].LastErrorAt == "" {
		t.Fatalf("attach failure not recorded: %+v", saved)
	}

	// Attaching an unknown URL is an error.
	rec = do(t, h, http.MethodPost, "/api/hubs/attach", `{"url":"https://nowhere:1"}`)
	if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "no saved hub") {
		t.Fatalf("attach unknown = %d %s", rec.Code, rec.Body.String())
	}

	// Persisted: a fresh controller sees the same entry.
	ctrl2 := NewController()
	if got := ctrl2.SavedHubs(); len(got) != 1 || got[0].URL != cfg2.URL {
		t.Fatalf("saved hubs not persisted: %+v", got)
	}

	// Forget removes it; a second forget is a 404.
	rec = do(t, h, http.MethodPost, "/api/hubs/forget", `{"url":"https://127.0.0.1:1/"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("forget = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/hubs/forget", `{"url":"https://127.0.0.1:1/"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second forget = %d, want 404", rec.Code)
	}
	if got := NewController().SavedHubs(); len(got) != 0 {
		t.Fatalf("forget not persisted: %+v", got)
	}
}

// TestConnectDoesNotSaveOnFailure verifies the "save this connection" flag only
// remembers a hub once the attach succeeded.
func TestConnectDoesNotSaveOnFailure(t *testing.T) {
	useTempSettings(t)
	ctrl := NewController()
	h := NewAPIHandler(ctrl, assetHandler(t))

	rec := do(t, h, http.MethodPost, "/api/connect", `{"url":"https://127.0.0.1:1","key":"","save":true}`)
	if rec.Code == http.StatusOK {
		t.Fatalf("connect unexpectedly succeeded")
	}
	if got := ctrl.SavedHubs(); len(got) != 0 {
		t.Fatalf("failed connect was saved: %+v", got)
	}
}

func TestHubKey(t *testing.T) {
	cases := map[string]string{
		"https://Hub.LAN:8080/":  "https://hub.lan:8080",
		"HTTPS://hub.lan:8080":   "https://hub.lan:8080",
		" https://hub.lan:8080 ": "https://hub.lan:8080",
	}
	for in, want := range cases {
		if got := hubKey(in); got != want {
			t.Errorf("hubKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestUpdateHub covers editing a saved hub: URL rename, option change, blank
// key keeping the stored one, and collision with another saved URL.
func TestUpdateHub(t *testing.T) {
	useTempSettings(t)
	ctrl := NewController()
	h := NewAPIHandler(ctrl, assetHandler(t))

	if err := ctrl.SaveHub(operator.DialConfig{URL: "https://a:1", Key: "ka", Insecure: true}, false); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.SaveHub(operator.DialConfig{URL: "https://b:1", Key: "kb", Insecure: true}, false); err != nil {
		t.Fatal(err)
	}

	// Rename a → c, turn on verification with a CA, keep the key, enable auto-attach.
	rec := do(t, h, http.MethodPost, "/api/hubs/update",
		`{"current":"https://a:1","url":"https://c:1","key":"","insecure":false,"ca_path":"/x/ca.pem","auto_attach":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body.String())
	}
	var got *SavedHub
	for _, s := range NewController().Settings().Hubs {
		if s.URL == "https://c:1" {
			s := s
			got = &s
		}
		if s.URL == "https://a:1" {
			t.Fatalf("old URL still saved")
		}
	}
	if got == nil || got.Key != "ka" || got.Insecure || got.CAPath != "/x/ca.pem" || !got.AutoAttach {
		t.Fatalf("updated entry wrong: %+v", got)
	}

	// Renaming onto another saved hub is refused; unknown current is refused.
	rec = do(t, h, http.MethodPost, "/api/hubs/update", `{"current":"https://c:1","url":"https://b:1","key":"k"}`)
	if rec.Code == http.StatusOK || !strings.Contains(rec.Body.String(), "already saved") {
		t.Fatalf("collision = %d %s", rec.Code, rec.Body.String())
	}
	rec = do(t, h, http.MethodPost, "/api/hubs/update", `{"current":"https://zzz:1","url":"https://zzz:2","key":"k"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown current = %d", rec.Code)
	}
}
