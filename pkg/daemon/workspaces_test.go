package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWorkspaceStorePersistenceAndValidation(t *testing.T) {
	prev := workspacesPathOverride
	path := filepath.Join(t.TempDir(), "workspaces.json")
	workspacesPathOverride = path
	t.Cleanup(func() { workspacesPathOverride = prev })

	ws := newWorkspaceStore()
	sess, err := ws.UpsertSession(WorkspaceSession{
		Name: "prod-incident",
		Windows: []WorkspaceWindow{{
			Title: "api-debug",
			Root: &BlockNode{
				Type: "split", Dir: "row", Ratio: 0.6,
				A: &BlockNode{Type: "leaf", ID: "p1", Kind: "term", Label: "claude", Target: &BlockTarget{Transport: "local"}},
				B: &BlockNode{Type: "leaf", ID: "p2", Kind: "sftp", Label: "files", Target: &BlockTarget{Transport: "slider", Hub: "eu", SessionID: 4, Cwd: "/srv/api"}},
			},
		}},
	})
	if err != nil {
		t.Fatalf("UpsertSession: %v", err)
	}
	if sess.ID == "" {
		t.Fatal("expected generated session ID")
	}

	bp, err := ws.UpsertBlueprint(LayoutBlueprint{
		Name: "Debug + SFTP",
		Root: &BlockNode{
			Type: "split", Dir: "row",
			A: &BlockNode{Type: "leaf", Kind: "term"},
			B: &BlockNode{Type: "leaf", Kind: "sftp"},
		},
	})
	if err != nil {
		t.Fatalf("UpsertBlueprint: %v", err)
	}
	if bp.Root.Ratio != 0.5 {
		t.Fatalf("default ratio = %v, want 0.5", bp.Root.Ratio)
	}

	// Verify 0600 permissions on Unix and reload from disk.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("workspaces.json perm = %o, want 0600", fi.Mode().Perm())
		}
	}

	ws2 := newWorkspaceStore()
	st := ws2.State()
	if st.ActiveSession != sess.ID || len(st.Sessions) != 1 || len(st.Blueprints) != 1 {
		t.Fatalf("reloaded state mismatch: %+v", st)
	}

	// Reject invalid block kind and excessive tree depth.
	if _, err := ws2.UpsertBlueprint(LayoutBlueprint{Name: "bad", Root: &BlockNode{Type: "leaf", Kind: "bogus"}}); err == nil {
		t.Fatal("expected error for unknown block kind")
	}
	deep := &BlockNode{Type: "leaf", Kind: "term"}
	for i := 0; i <= maxBlockTreeDepth+1; i++ {
		deep = &BlockNode{Type: "split", Dir: "row", A: deep, B: &BlockNode{Type: "leaf", Kind: "term"}}
	}
	if _, err := ws2.UpsertBlueprint(LayoutBlueprint{Name: "too-deep", Root: deep}); err == nil {
		t.Fatal("expected error for tree exceeding maxBlockTreeDepth")
	}
}

func TestWorkspaceAPI(t *testing.T) {
	prev := workspacesPathOverride
	workspacesPathOverride = filepath.Join(t.TempDir(), "workspaces.json")
	t.Cleanup(func() { workspacesPathOverride = prev })

	ctrl := NewController()
	defer ctrl.Shutdown()
	h := NewAPIHandler(ctrl, http.NotFoundHandler())

	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}

	// Create session via POST
	rec := do(http.MethodPost, "/api/workspaces/sessions", `{"name":"homelab","windows":[{"title":"main","root":{"type":"leaf","kind":"term","target":{"transport":"ssh","hub":"ssh","session_id":1}}}]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST session = %d %s", rec.Code, rec.Body)
	}
	var created WorkspaceSession
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// Create blueprint via POST
	rec = do(http.MethodPost, "/api/workspaces/blueprints", `{"name":"Tunnels","root":{"type":"leaf","kind":"tunnels"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST blueprint = %d %s", rec.Code, rec.Body)
	}
	var bp LayoutBlueprint
	_ = json.Unmarshal(rec.Body.Bytes(), &bp)

	// GET full workspace state
	rec = do(http.MethodGet, "/api/workspaces", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET workspaces = %d", rec.Code)
	}
	var st WorkspaceState
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || len(st.Sessions) != 1 || len(st.Blueprints) != 1 {
		t.Fatalf("GET workspaces unexpected: %v %+v", err, st)
	}

	// DELETE session & blueprint
	if rec := do(http.MethodDelete, "/api/workspaces/sessions?id="+created.ID, ""); rec.Code != http.StatusOK {
		t.Fatalf("DELETE session = %d %s", rec.Code, rec.Body)
	}
	if rec := do(http.MethodDelete, "/api/workspaces/blueprints?id="+bp.ID, ""); rec.Code != http.StatusOK {
		t.Fatalf("DELETE blueprint = %d %s", rec.Code, rec.Body)
	}
}
