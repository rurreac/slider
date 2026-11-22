package daemon

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func assetHandler(t *testing.T) http.Handler {
	t.Helper()
	return http.NotFoundHandler()
}

func TestDaemonSecurityGate(t *testing.T) {
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := daemonSecurityGate(tok, "45678", okHandler)

	// 1. Missing Authorization -> 401
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:45678/api/status", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth: got %d, want 401", rec.Code)
	}

	// 2. Wrong Bearer token -> 401
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:45678/api/status", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong auth: got %d, want 401", rec.Code)
	}

	// 3. Cross-Origin (CSWSH) rejected even with valid token -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:45678/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Origin", "https://evil.example")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("origin header: got %d, want 403", rec.Code)
	}

	// 4. DNS rebinding Host rejected -> 403
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://evil.example:45678/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("dns rebind host: got %d, want 403", rec.Code)
	}

	// 5. Valid Host + Bearer token + no Origin -> 200
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:45678/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid request: got %d, want 200", rec.Code)
	}
}

func TestAcquireLockAndAtomic0600(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "sliderd.lock")
	unlock1, err := acquireLock(lockPath)
	if err != nil {
		t.Fatalf("first acquireLock: %v", err)
	}
	defer unlock1()

	if runtime.GOOS != "windows" {
		if unlock2, err := acquireLock(lockPath); err == nil {
			unlock2()
			t.Fatal("expected second acquireLock to fail while first holds flock")
		}
	}

	infoPath := filepath.Join(dir, "daemon.json")
	if err := writeAtomic0600(infoPath, DaemonInfo{Transport: "unix", Socket: "/tmp/a.sock", PID: 1}); err != nil {
		t.Fatalf("writeAtomic0600: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(infoPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("daemon.json perm = %o, want 0600", fi.Mode().Perm())
		}
	}
}
