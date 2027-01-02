package daemon

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rurreac/slider/pkg/types"
)

func sess(id int64, host, user string) types.OperatorSessionInfo {
	return types.OperatorSessionInfo{ID: id, Hostname: host, User: user, System: "linux", Arch: "amd64"}
}

func TestDiffSessions(t *testing.T) {
	prev := map[int64]types.OperatorSessionInfo{1: sess(1, "a", "u"), 2: sess(2, "b", "u")}
	cur := map[int64]types.OperatorSessionInfo{2: sess(2, "b", "u"), 3: sess(3, "c", "u"), 4: sess(4, "d", "u")}
	got := diffSessions("h", prev, cur)
	if len(got) != 3 || !got[0].added || got[0].session.ID != 3 || !got[1].added || got[1].session.ID != 4 || got[2].added || got[2].session.ID != 1 {
		t.Fatalf("diffSessions = %+v", got)
	}
}

func TestSessionNotificationText(t *testing.T) {
	n := sessionNotification(sessionChange{hub: "h1", added: true, session: sess(14, "web-01", "root")}, "hub2")
	if n.Kind != "session_added" || n.Delta != 1 || n.Title != "web-01 connected" || n.Body != "root · linux/amd64 · hub2 · session 14" || n.SessionID != 14 {
		t.Fatalf("added: %+v", n)
	}
	n = sessionNotification(sessionChange{hub: "h1", added: false, session: types.OperatorSessionInfo{ID: 7}}, "hub2")
	if n.Kind != "session_removed" || n.Delta != -1 || n.Title != "session 7 disconnected" || n.Body != "hub2 · session 7" {
		t.Fatalf("removed: %+v", n)
	}
	d := detachNotification("h1", "hub2", "https://x:1", true, 3)
	if d.Kind != "hub_detached" || !d.Saved || d.HubSessions != 3 || !strings.Contains(d.Body, "3 sessions were on it") {
		t.Fatalf("detached: %+v", d)
	}
}

func TestNoteSessionsEmitsOnChangeOnly(t *testing.T) {
	// Isolated settings: the user's own file may have notifications off.
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })
	ctrl := NewController()
	ch, unsub := ctrl.Bus().subscribe()
	defer unsub()
	drain := func() (out []Notification) {
		for {
			select {
			case ev := <-ch:
				if ev.Type == "notify" {
					var n Notification
					_ = json.Unmarshal(ev.Data, &n)
					out = append(out, n)
				}
			default:
				return
			}
		}
	}
	snap := func(ids ...int64) sessionSnapshot {
		m := make(map[int64]types.OperatorSessionInfo, len(ids))
		for _, id := range ids {
			m[id] = sess(id, "host"+itoa(int(id)), "u")
		}
		return sessionSnapshot{"h": m}
	}
	ctrl.noteSessions(snap(1, 2), map[string]int{"h": 2}) // baseline: silent
	if got := drain(); len(got) != 0 {
		t.Fatalf("baseline emitted %+v", got)
	}
	ctrl.noteSessions(snap(1, 2), map[string]int{"h": 2}) // unchanged
	if got := drain(); len(got) != 0 {
		t.Fatalf("unchanged emitted %+v", got)
	}
	ctrl.noteSessions(snap(1, 2, 3), map[string]int{"h": 3})
	got := drain()
	if len(got) != 1 || got[0].Kind != "session_added" || got[0].SessionID != 3 || got[0].HubSessions != 3 || got[0].Hubs != 1 || got[0].Sessions != 3 {
		t.Fatalf("add emitted %+v", got)
	}
	// A hub missing from the snapshot (its list failed) is left alone.
	ctrl.noteSessions(sessionSnapshot{}, map[string]int{})
	if got := drain(); len(got) != 0 {
		t.Fatalf("failed poll emitted %+v", got)
	}
	ctrl.noteSessions(snap(1), map[string]int{"h": 1})
	got = drain()
	if len(got) != 2 || got[0].Kind != "session_removed" || got[0].SessionID != 2 || got[1].SessionID != 3 {
		t.Fatalf("remove emitted %+v", got)
	}
	if had := ctrl.forgetSessions("h"); had != 1 {
		t.Fatalf("forgetSessions = %d, want 1", had)
	}
	ctrl.noteSessions(snap(9), map[string]int{"h": 1}) // fresh baseline after a detach
	if got := drain(); len(got) != 0 {
		t.Fatalf("re-baseline emitted %+v", got)
	}
}

func TestTrayStyleAPI(t *testing.T) {
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })

	type testShortcut struct {
		Cmd   string `json:"cmd"`
		Accel string `json:"accel"`
	}
	wantShortcuts := []testShortcut{{Cmd: "new", Accel: "CmdOrCtrl+T"}}
	ctrl := NewController()
	h := NewAPIHandler(ctrl, assetHandler(t), APIOptions{Shortcuts: wantShortcuts})
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}

	var st struct {
		Platform  string `json:"platform"`
		TrayStyle string `json:"tray_style"`
	}
	_ = json.Unmarshal(do(http.MethodGet, "/api/settings", "").Body.Bytes(), &st)
	if st.TrayStyle != TrayStyleMenu || st.Platform == "" {
		t.Fatalf("defaults: %+v", st)
	}
	if rec := do(http.MethodPost, "/api/settings/tray", `{"style":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bogus style: %d %s", rec.Code, rec.Body)
	}
	if rec := do(http.MethodPost, "/api/settings/tray", `{"style":"notch"}`); rec.Code != http.StatusOK {
		t.Fatalf("set notch: %d %s", rec.Code, rec.Body)
	}
	if loadSettings().TrayStyle != TrayStyleNotch || ctrl.TrayStyle() != TrayStyleNotch {
		t.Fatalf("notch not persisted")
	}
	// The notch endpoints are no-ops until main wires the hooks.
	if rec := do(http.MethodGet, "/api/notch/layout", ""); rec.Code != http.StatusOK {
		t.Fatalf("layout: %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/notch/hide", ""); rec.Code != http.StatusOK {
		t.Fatalf("hide: %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/toast/hold", `{"hold":true}`); rec.Code != http.StatusOK {
		t.Fatalf("toast hold: %d", rec.Code)
	}
	ctrl.SetCurrentToast(Notification{Kind: "session_added", Title: "x connected"})
	var cur struct {
		Toast      *Notification `json:"toast"`
		DurationMS int           `json:"duration_ms"`
	}
	_ = json.Unmarshal(do(http.MethodGet, "/api/toast/current", "").Body.Bytes(), &cur)
	if cur.Toast == nil || cur.Toast.Title != "x connected" || cur.DurationMS <= 0 {
		t.Fatalf("toast current: %+v", cur)
	}
}

func TestLayoutAPI(t *testing.T) {
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })

	type testShortcut struct {
		Cmd   string `json:"cmd"`
		Accel string `json:"accel"`
	}
	wantShortcuts := []testShortcut{{Cmd: "new", Accel: "CmdOrCtrl+T"}}
	ctrl := NewController()
	h := NewAPIHandler(ctrl, assetHandler(t), APIOptions{Shortcuts: wantShortcuts})
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}

	var st struct {
		Layout string `json:"layout"`
	}
	_ = json.Unmarshal(do(http.MethodGet, "/api/settings", "").Body.Bytes(), &st)
	if st.Layout != LayoutCompact {
		t.Fatalf("default layout: %+v", st)
	}
	if rec := do(http.MethodPost, "/api/settings/layout", `{"layout":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bogus layout: %d %s", rec.Code, rec.Body)
	}
	if rec := do(http.MethodPost, "/api/settings/layout", `{"layout":"workspace"}`); rec.Code != http.StatusOK {
		t.Fatalf("set workspace: %d %s", rec.Code, rec.Body)
	}
	if loadSettings().Layout != LayoutWorkspace || ctrl.Layout() != LayoutWorkspace {
		t.Fatalf("workspace not persisted")
	}
	_ = json.Unmarshal(do(http.MethodGet, "/api/settings", "").Body.Bytes(), &st)
	if st.Layout != LayoutWorkspace {
		t.Fatalf("settings after set: %+v", st)
	}
}

func TestWorkspaceAPIs(t *testing.T) {
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })

	type testShortcut struct {
		Cmd   string `json:"cmd"`
		Accel string `json:"accel"`
	}
	wantShortcuts := []testShortcut{{Cmd: "new", Accel: "CmdOrCtrl+T"}}
	ctrl := NewController()
	h := NewAPIHandler(ctrl, assetHandler(t), APIOptions{Shortcuts: wantShortcuts})
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}

	// Tab placement: defaults to the title bar, rejects junk, persists.
	var st struct {
		TabsInTitle string `json:"tabs_in_title"`
	}
	_ = json.Unmarshal(do(http.MethodGet, "/api/settings", "").Body.Bytes(), &st)
	if st.TabsInTitle != TabsAlways {
		t.Fatalf("default tabs: %+v", st)
	}
	if rec := do(http.MethodPost, "/api/settings/tabs", `{"mode":"sometimes"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bogus mode: %d %s", rec.Code, rec.Body)
	}
	if rec := do(http.MethodPost, "/api/settings/tabs", `{"mode":"fullscreen"}`); rec.Code != http.StatusOK {
		t.Fatalf("set fullscreen: %d %s", rec.Code, rec.Body)
	}
	if loadSettings().TabsInTitle != TabsFullscreen || ctrl.TabsInTitle() != TabsFullscreen {
		t.Fatalf("tabs mode not persisted")
	}

	// A layout change reaches the UI hook (the menu bar follows it).
	got := ""
	ctrl.SetUIHooks(UIHooks{LayoutChanged: func(l string) { got = l }})
	if rec := do(http.MethodPost, "/api/settings/layout", `{"layout":"workspace"}`); rec.Code != http.StatusOK {
		t.Fatalf("set workspace: %d %s", rec.Code, rec.Body)
	}
	if got != LayoutWorkspace {
		t.Fatalf("layout hook got %q", got)
	}

	// Shortcuts come straight from APIOptions.
	var sc []testShortcut
	if err := json.Unmarshal(do(http.MethodGet, "/api/shortcuts", "").Body.Bytes(), &sc); err != nil || len(sc) != len(wantShortcuts) {
		t.Fatalf("shortcuts: %v %d", err, len(sc))
	}
	if sc[0].Cmd != "new" || sc[0].Accel != "CmdOrCtrl+T" {
		t.Fatalf("first shortcut: %+v", sc[0])
	}

	// Window state: without the hook (no window) it is the plain default.
	var wi struct {
		Fullscreen bool    `json:"fullscreen"`
		Lights     float64 `json:"lights"`
		LightsY    float64 `json:"lights_y"`
	}
	if err := json.Unmarshal(do(http.MethodGet, "/api/window", "").Body.Bytes(), &wi); err != nil || wi.Fullscreen || wi.Lights != 0 {
		t.Fatalf("window: %v %+v", err, wi)
	}
	ctrl.SetUIHooks(UIHooks{WindowInfo: func() (bool, float64, float64) { return true, 72.5, 22.75 }})
	_ = json.Unmarshal(do(http.MethodGet, "/api/window", "").Body.Bytes(), &wi)
	if !wi.Fullscreen || wi.Lights != 72.5 || wi.LightsY != 22.75 {
		t.Fatalf("window via hook: %+v", wi)
	}

	// Broadcast: bad base64 is a 400; unknown shells are reported, not fatal.
	if rec := do(http.MethodPost, "/api/shell/broadcast", `{"sids":["x"],"data":"***"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad base64: %d %s", rec.Code, rec.Body)
	}
	rec := do(http.MethodPost, "/api/shell/broadcast", `{"sids":["nope","nada"],"data":"bHMK"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("broadcast: %d %s", rec.Code, rec.Body)
	}
	var br struct {
		Failed []string `json:"failed"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &br)
	if len(br.Failed) != 2 {
		t.Fatalf("failed sids: %+v", br)
	}
}

// TestLocalShell opens a shell on this machine through the API, sees its
// output, resizes it, and closes it.
func TestLocalShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no local terminal on Windows yet")
	}
	t.Setenv("SHELL", "/bin/sh")
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })
	ctrl := NewController()
	h := NewAPIHandler(ctrl, http.NotFoundHandler())
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	rec := do(http.MethodPost, "/api/shell/open", `{"local":true,"cols":100,"rows":30}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	var opened struct {
		Sid  string `json:"sid"`
		Host string `json:"host"`
		User string `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &opened)
	if opened.Sid == "" || opened.User == "" {
		t.Fatalf("open reply: %s", rec.Body)
	}
	defer do(http.MethodPost, "/api/shell/close?sid="+opened.Sid, "")

	if rec := do(http.MethodPost, "/api/shell/input?sid="+opened.Sid, "echo __slider_ok__\n"); rec.Code != http.StatusNoContent {
		t.Fatalf("input: %d %s", rec.Code, rec.Body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		snapshot, cols, _, _, unsub, ok := ctrl.Shells().Stream(opened.Sid)
		if !ok {
			t.Fatalf("shell gone")
		}
		unsub()
		raw, _ := base64.StdEncoding.DecodeString(snapshot)
		if strings.Contains(string(raw), "__slider_ok__") {
			if cols != 100 {
				t.Fatalf("cols %d", cols)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no echo in output: %q", raw)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if rec := do(http.MethodPost, "/api/shell/resize?sid="+opened.Sid, `{"cols":120,"rows":40}`); rec.Code != http.StatusNoContent {
		t.Fatalf("resize: %d %s", rec.Code, rec.Body)
	}
	if _, cols, rows, _, unsub, _ := ctrl.Shells().Stream(opened.Sid); cols != 120 || rows != 40 {
		unsub()
		t.Fatalf("size after resize: %dx%d", cols, rows)
	} else {
		unsub()
	}
	do(http.MethodPost, "/api/shell/close?sid="+opened.Sid, "")
	if ctrl.Shells().Exists(opened.Sid) {
		t.Fatalf("still open after close")
	}
}

func TestNotificationsSettingAPI(t *testing.T) {
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })

	type testShortcut struct {
		Cmd   string `json:"cmd"`
		Accel string `json:"accel"`
	}
	wantShortcuts := []testShortcut{{Cmd: "new", Accel: "CmdOrCtrl+T"}}
	ctrl := NewController()
	h := NewAPIHandler(ctrl, assetHandler(t), APIOptions{Shortcuts: wantShortcuts})
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	var st struct {
		Notifications bool `json:"notifications"`
	}
	_ = json.Unmarshal(do(http.MethodGet, "/api/settings", "").Body.Bytes(), &st)
	if !st.Notifications || !ctrl.NotificationsOn() {
		t.Fatalf("notifications should default to on")
	}
	if rec := do(http.MethodPost, "/api/settings/notifications", `{"enabled":false}`); rec.Code != http.StatusOK {
		t.Fatalf("switch off: %d %s", rec.Code, rec.Body)
	}
	_ = json.Unmarshal(do(http.MethodGet, "/api/settings", "").Body.Bytes(), &st)
	if st.Notifications || ctrl.NotificationsOn() || !loadSettings().NotificationsOff {
		t.Fatalf("notifications should be off and persisted")
	}
	// Silenced: a change publishes nothing on the bus.
	ch, unsub := ctrl.bus.subscribe()
	defer unsub()
	ctrl.notify(Notification{Kind: "session_added", Title: "x"})
	select {
	case ev := <-ch:
		if ev.Type == "notify" {
			t.Fatalf("notification published while switched off")
		}
	default:
	}
}

func TestHandleOperatorEvent(t *testing.T) {
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })

	ctrl := NewController()
	ch, unsub := ctrl.bus.subscribe()
	defer unsub()

	sess := types.OperatorSessionInfo{
		ID:       4,
		HostID:   "abc123def456",
		Hostname: "web-01",
		User:     "ubuntu",
		System:   "linux",
		Distro:   "ubuntu",
		Shell:    "bash",
		Tags:     []string{"prod", "web"},
	}

	// Push session_added: should publish hubcounts, sessions, and notify immediately.
	ctrl.handleOperatorEvent("hub-a", types.OperatorEvent{
		Kind:    types.OperatorEventSessionAdded,
		Session: &sess,
		Count:   1,
	})

	drainTypes := func() (seen map[string]int) {
		seen = make(map[string]int)
		for {
			select {
			case ev := <-ch:
				seen[ev.Type]++
			default:
				return seen
			}
		}
	}
	got := drainTypes()
	if got["hubcounts"] != 1 || got["sessions"] != 1 || got["notify"] != 1 {
		t.Fatalf("unexpected events after session_added push: %+v", got)
	}

	// Subsequent safety-net poll with the same snapshot must NOT duplicate notify.
	ctrl.noteSessions(sessionSnapshot{"hub-a": {4: sess}}, map[string]int{"hub-a": 1})
	if afterPoll := drainTypes(); afterPoll["notify"] != 0 {
		t.Fatalf("poll duplicated notification after push event: %+v", afterPoll)
	}

	// Push session_removed: should notify once and update counts to 0.
	ctrl.handleOperatorEvent("hub-a", types.OperatorEvent{
		Kind:      types.OperatorEventSessionRemoved,
		SessionID: 4,
		Count:     0,
	})
	gotRem := drainTypes()
	if gotRem["hubcounts"] != 1 || gotRem["sessions"] != 1 || gotRem["notify"] != 1 {
		t.Fatalf("unexpected events after session_removed push: %+v", gotRem)
	}
}
