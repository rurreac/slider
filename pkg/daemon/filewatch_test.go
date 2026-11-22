package daemon

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestFileWatcherDebounce checks that a change is reported only once the file
// has stopped changing, that dismiss re-arms it, and that sync clears it.
func TestFileWatcherDebounce(t *testing.T) {
	w := &FileWatcher{files: make(map[string]*WatchedFile), stop: make(chan struct{})}
	local := filepath.Join(t.TempDir(), "notes.md")
	if err := os.WriteFile(local, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := w.Add("hub", 1, "/srv/notes.md", local, time.Time{})

	if got := w.tick(); len(got) != 0 {
		t.Fatalf("unchanged file reported: %+v", got)
	}

	// A save: size changes and mtime moves.
	if err := os.WriteFile(local, []byte("one two"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(local, future, future)

	if got := w.tick(); len(got) != 0 {
		t.Fatalf("reported on the first tick, before the file settled: %+v", got)
	}
	got := w.tick()
	if len(got) != 1 || got[0].ID != f.ID || !got[0].Pending {
		t.Fatalf("expected one pending change on the second tick, got %+v", got)
	}
	if got := w.tick(); len(got) != 0 {
		t.Fatalf("pending change reported twice: %+v", got)
	}

	// Dismiss: baseline moves to the current state, nothing pending.
	w.Dismiss(f.ID)
	if cur, _ := w.Get(f.ID); cur.Pending {
		t.Fatal("still pending after dismiss")
	}
	if got := w.tick(); len(got) != 0 {
		t.Fatalf("dismissed change re-reported: %+v", got)
	}

	// Another save, then sync clears it.
	later := future.Add(2 * time.Second)
	_ = os.Chtimes(local, later, later)
	w.tick()
	if got := w.tick(); len(got) != 1 {
		t.Fatalf("second edit not reported: %+v", got)
	}
	w.Synced(f.ID, time.Now())
	if cur, _ := w.Get(f.ID); cur.Pending {
		t.Fatal("still pending after sync")
	}
	if list := w.List("hub", 1); len(list) != 1 {
		t.Fatalf("List = %d entries, want 1", len(list))
	}
	w.Forget(f.ID)
	if list := w.List("hub", 1); len(list) != 0 {
		t.Fatalf("List after Forget = %d entries, want 0", len(list))
	}
}
