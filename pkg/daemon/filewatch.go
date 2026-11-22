package daemon

import (
	"fmt"
	"os"
	"path"
	"sort"
	"sync"
	"time"
)

// WatchedFile is a remote file that was opened with a local application. The
// local copy is polled for changes so the UI can offer to upload it back.
type WatchedFile struct {
	ID        string `json:"id"`
	Hub       string `json:"hub"`
	SessionID int64  `json:"session_id"`
	Remote    string `json:"remote"`
	Local     string `json:"local"`
	Name      string `json:"name"`
	// Pending is true when the local copy changed and has not been uploaded
	// or dismissed yet.
	Pending   bool   `json:"pending"`
	ChangedAt string `json:"changed_at,omitempty"`

	// Baselines (not exported): what the local copy looked like when it was
	// last in sync, the last stat seen, and how many ticks it has been stable.
	size, seenSize   int64
	mtime, seenMtime time.Time
	stable           int
	// remoteMtime is the remote file's mtime at download / last upload, used
	// to warn when the server copy moved under us.
	remoteMtime time.Time
}

// FileWatcher polls the local copies of opened remote files. Polling with
// os.Stat is portable and cheap for the handful of files involved. A change is
// reported once the file has looked the same for two consecutive ticks, so an
// editor's half-written save is not uploaded.
type FileWatcher struct {
	mu       sync.Mutex
	files    map[string]*WatchedFile
	onChange func(WatchedFile)
	stop     chan struct{}
	seq      int
}

// NewFileWatcher starts polling at the given interval.
func NewFileWatcher(interval time.Duration, onChange func(WatchedFile)) *FileWatcher {
	w := &FileWatcher{files: make(map[string]*WatchedFile), onChange: onChange, stop: make(chan struct{})}
	go w.loop(interval)
	return w
}

// Add starts watching a local copy of remote. remoteMtime may be zero.
func (w *FileWatcher) Add(hub string, id int64, remote, local string, remoteMtime time.Time) WatchedFile {
	fi, _ := os.Stat(local)
	w.mu.Lock()
	defer w.mu.Unlock()
	// Re-opening the same remote file reuses its entry.
	for _, f := range w.files {
		if f.Hub == hub && f.SessionID == id && f.Remote == remote {
			f.Local = local
			f.Pending = false
			f.remoteMtime = remoteMtime
			if fi != nil {
				f.size, f.mtime, f.seenSize, f.seenMtime = fi.Size(), fi.ModTime(), fi.Size(), fi.ModTime()
			}
			return *f
		}
	}
	w.seq++
	f := &WatchedFile{ID: fmt.Sprintf("w%d", w.seq), Hub: hub, SessionID: id, Remote: remote, Local: local, Name: path.Base(remote), remoteMtime: remoteMtime}
	if fi != nil {
		f.size, f.mtime, f.seenSize, f.seenMtime = fi.Size(), fi.ModTime(), fi.Size(), fi.ModTime()
	}
	w.files[f.ID] = f
	return *f
}

// Get returns a watched file by id.
func (w *FileWatcher) Get(id string) (WatchedFile, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, ok := w.files[id]
	if !ok {
		return WatchedFile{}, false
	}
	return *f, true
}

// RemoteMtime returns the remote baseline recorded for a watched file.
func (w *FileWatcher) RemoteMtime(id string) time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	if f, ok := w.files[id]; ok {
		return f.remoteMtime
	}
	return time.Time{}
}

// List returns the watched files for one session, pending first.
func (w *FileWatcher) List(hub string, id int64) []WatchedFile {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]WatchedFile, 0)
	for _, f := range w.files {
		if f.Hub == hub && f.SessionID == id {
			out = append(out, *f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pending != out[j].Pending {
			return out[i].Pending
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Synced marks the local copy as uploaded: the current stat becomes the new
// baseline and the pending flag clears.
func (w *FileWatcher) Synced(id string, remoteMtime time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, ok := w.files[id]
	if !ok {
		return
	}
	if fi, err := os.Stat(f.Local); err == nil {
		f.size, f.mtime, f.seenSize, f.seenMtime = fi.Size(), fi.ModTime(), fi.Size(), fi.ModTime()
	}
	f.Pending = false
	f.ChangedAt = ""
	if !remoteMtime.IsZero() {
		f.remoteMtime = remoteMtime
	}
}

// Dismiss ignores the current change but keeps watching for the next one.
func (w *FileWatcher) Dismiss(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if f, ok := w.files[id]; ok {
		f.size, f.mtime = f.seenSize, f.seenMtime
		f.Pending = false
		f.ChangedAt = ""
	}
}

// Forget stops watching a file.
func (w *FileWatcher) Forget(id string) {
	w.mu.Lock()
	delete(w.files, id)
	w.mu.Unlock()
}

// Stop ends polling.
func (w *FileWatcher) Stop() {
	select {
	case <-w.stop:
	default:
		close(w.stop)
	}
}

func (w *FileWatcher) loop(interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-t.C:
			for _, f := range w.tick() {
				if w.onChange != nil {
					w.onChange(f)
				}
			}
		}
	}
}

// tick stats every watched file and returns those that just became pending.
func (w *FileWatcher) tick() []WatchedFile {
	w.mu.Lock()
	defer w.mu.Unlock()
	var changed []WatchedFile
	for _, f := range w.files {
		fi, err := os.Stat(f.Local)
		if err != nil {
			continue // deleted or being replaced; wait for it to come back
		}
		if fi.Size() != f.seenSize || !fi.ModTime().Equal(f.seenMtime) {
			f.seenSize, f.seenMtime, f.stable = fi.Size(), fi.ModTime(), 0
			continue
		}
		differs := f.seenSize != f.size || !f.seenMtime.Equal(f.mtime)
		if !differs || f.Pending {
			continue
		}
		if f.stable++; f.stable >= 1 {
			f.Pending = true
			f.ChangedAt = time.Now().Format(time.RFC3339)
			changed = append(changed, *f)
		}
	}
	return changed
}
