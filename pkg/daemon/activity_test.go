package daemon

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestActivityLogRing(t *testing.T) {
	var l activityLog
	for i := 0; i < activityCap+5; i++ {
		l.add(Activity{Kind: "shell_exited", Text: "x"})
	}
	got := l.list()
	if len(got) != activityCap || got[0].ID != int64(activityCap+5) || got[len(got)-1].ID != 6 {
		t.Fatalf("ring: len=%d first=%d last=%d", len(got), got[0].ID, got[len(got)-1].ID)
	}
	if got[0].At == "" {
		t.Fatal("At not stamped")
	}
	l.clear()
	if n := len(l.list()); n != 0 {
		t.Fatalf("clear left %d", n)
	}
}

func TestActivityAPI(t *testing.T) {
	ctrl := NewController()
	h := NewAPIHandler(ctrl, http.NotFoundHandler())
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	ch, unsub := ctrl.Bus().subscribe()
	defer unsub()

	ctrl.noteForward(true, &Forward{ID: "f1", Kind: "socks", Hub: "h1", SessionID: 3, LocalAddr: "127.0.0.1:1080"})
	ctrl.noteForward(false, &Forward{ID: "f1", Kind: "socks", Hub: "h1", SessionID: 3, LocalAddr: "127.0.0.1:1080"})
	var list []Activity
	if err := json.Unmarshal(do(http.MethodGet, "/api/activity", "").Body.Bytes(), &list); err != nil || len(list) != 2 {
		t.Fatalf("list: %v %+v", err, list)
	}
	if list[0].Kind != "forward_stopped" || list[1].Kind != "forward_started" || list[1].Text != "SOCKS proxy on 127.0.0.1:1080 → session 3" || list[1].SessionID != 3 {
		t.Fatalf("lines: %+v", list)
	}
	// Both were pushed on the stream as they happened.
	kinds := []string{}
	for len(kinds) < 2 {
		ev := <-ch
		if ev.Type == "activity" {
			var a Activity
			_ = json.Unmarshal(ev.Data, &a)
			kinds = append(kinds, a.Kind)
		}
	}
	if kinds[0] != "forward_started" || kinds[1] != "forward_stopped" {
		t.Fatalf("events: %v", kinds)
	}
	if rec := do(http.MethodPost, "/api/activity/clear", ""); rec.Code != http.StatusOK {
		t.Fatalf("clear: %d", rec.Code)
	}
	if body := do(http.MethodGet, "/api/activity", "").Body.String(); strings.TrimSpace(body) != "[]" {
		t.Fatalf("after clear: %s", body)
	}
}

func TestShellExitNotesActivity(t *testing.T) {
	ctrl := NewController()
	ctrl.onShellClosed("s1", &shellSession{hub: "h1", session: 4}, true)
	ctrl.onShellClosed("s2", &shellSession{local: true}, false) // closed by the user: no line
	got := ctrl.Activity()
	if len(got) != 1 || got[0].Kind != "shell_exited" || got[0].Text != "shell on session 4 #4 exited" {
		t.Fatalf("activity: %+v", got)
	}
}
