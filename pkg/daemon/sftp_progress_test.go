package daemon

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A tracker reports at begin, at most once per interval while bytes flow,
// and at every file boundary.
func TestProgressTrackerThrottles(t *testing.T) {
	var got []TransferProgress
	tr := newProgressTracker("x1", func(p TransferProgress) { got = append(got, p) })
	now := time.Unix(0, 0)
	tr.now = func() time.Time { return now }

	tr.begin(1000, 2)
	if len(got) != 1 || got[0].Total != 1000 || got[0].FilesTotal != 2 || got[0].Xfer != "x1" {
		t.Fatalf("begin: got %+v", got)
	}
	tr.file("a")
	tr.add(100) // within the interval: counted, not reported
	tr.add(100)
	if len(got) != 1 {
		t.Fatalf("reported inside the interval: %+v", got)
	}
	now = now.Add(progressInterval)
	tr.add(100)
	if len(got) != 2 || got[1].Done != 300 || got[1].File != "a" {
		t.Fatalf("after interval: got %+v", got)
	}
	tr.fileDone() // always reports
	if len(got) != 3 || got[2].FilesDone != 1 {
		t.Fatalf("fileDone: got %+v", got)
	}
	tr.add(0)
	tr.add(-1)
	if got[len(got)-1].Done != 300 || len(got) != 3 {
		t.Fatalf("zero/negative add changed state: %+v", got)
	}
}

// A nil tracker (no xfer id or no sink) is a no-op, so the copy paths can
// call it unconditionally.
func TestProgressTrackerNil(t *testing.T) {
	if newProgressTracker("", func(TransferProgress) {}) != nil {
		t.Fatal("empty xfer id produced a tracker")
	}
	if newProgressTracker("x", nil) != nil {
		t.Fatal("nil sink produced a tracker")
	}
	var tr *progressTracker
	tr.begin(1, 1)
	tr.file("a")
	tr.add(5)
	tr.fileDone()
}

// The wrappers count exactly the bytes that pass through, on both sides.
func TestProgressWrappersCount(t *testing.T) {
	var last TransferProgress
	tr := newProgressTracker("x", func(p TransferProgress) { last = p })
	tr.now = func() time.Time { return time.Time{} } // never past the interval: only begin/fileDone report
	src := strings.Repeat("z", 4096+17)

	var dst bytes.Buffer
	n, err := io.Copy(&progressWriter{w: &dst, t: tr}, strings.NewReader(src))
	if err != nil || n != int64(len(src)) {
		t.Fatalf("writer copy: n=%d err=%v", n, err)
	}
	dst.Reset()
	n, err = io.Copy(&dst, &progressReader{r: strings.NewReader(src), t: tr})
	if err != nil || n != int64(len(src)) || dst.Len() != len(src) {
		t.Fatalf("reader copy: n=%d err=%v", n, err)
	}
	tr.fileDone()
	if last.Done != 2*int64(len(src)) {
		t.Fatalf("counted %d bytes, want %d", last.Done, 2*len(src))
	}
}

// localTreeSize sums every file under a directory and counts files only.
func TestLocalTreeSize(t *testing.T) {
	dir := t.TempDir()
	write := func(rel string, n int) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, bytes.Repeat([]byte("a"), n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.txt", 10)
	write("sub/b.txt", 20)
	write("sub/deep/c.txt", 30)
	if err := os.MkdirAll(filepath.Join(dir, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}

	b, f, err := localTreeSize(dir)
	if err != nil || b != 60 || f != 3 {
		t.Fatalf("tree: bytes=%d files=%d err=%v", b, f, err)
	}
	b, f, err = localTreeSize(filepath.Join(dir, "sub", "b.txt"))
	if err != nil || b != 20 || f != 1 {
		t.Fatalf("single file: bytes=%d files=%d err=%v", b, f, err)
	}
	if _, _, err := localTreeSize(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing path did not error")
	}
}

// walkLocal flattens depth first with slash-relative paths and absolute
// Full paths, and honours the cap.
func TestWalkLocalAndTree(t *testing.T) {
	dir := t.TempDir()
	for _, rel := range []string{"a.txt", "sub/b.txt", "sub/deep/c.txt"} {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var all []TreeEntry
	if trunc, err := walkLocal(dir, "", 0, &all); err != nil || trunc {
		t.Fatalf("walk: trunc=%v err=%v", trunc, err)
	}
	var paths []string
	for _, e := range all {
		paths = append(paths, e.Path)
		if e.Full != filepath.Join(dir, filepath.FromSlash(e.Path)) {
			t.Fatalf("full path for %s = %s", e.Path, e.Full)
		}
	}
	if strings.Join(paths, " ") != "a.txt sub sub/b.txt sub/deep sub/deep/c.txt" {
		t.Fatalf("order/paths: %v", paths)
	}
	var capped []TreeEntry
	if trunc, err := walkLocal(dir, "", 2, &capped); err != nil || !trunc || len(capped) != 2 {
		t.Fatalf("cap: n=%d trunc=%v err=%v", len(capped), trunc, err)
	}
	if _, err := localTree(filepath.Join(dir, "a.txt")); err == nil {
		t.Fatal("tree of a file did not error")
	}
	tl, err := localTree(dir)
	if err != nil || tl.Truncated || len(tl.Entries) != 5 {
		t.Fatalf("localTree: n=%d trunc=%v err=%v", len(tl.Entries), tl.Truncated, err)
	}
}

// overlap keeps only files present on both sides, in source order, and
// never reports directories.
func TestOverlap(t *testing.T) {
	src := []TreeEntry{{Path: "sub", IsDir: true}, {Path: "sub/b.txt"}, {Path: "a.txt"}, {Path: "only-src.txt"}}
	dst := []TreeEntry{{Path: "a.txt"}, {Path: "sub", IsDir: true}, {Path: "sub/b.txt"}, {Path: "only-dst.txt"}}
	got := overlap(src, dst, func(rel string) string { return "/dst/" + rel })
	if strings.Join(got, " ") != "/dst/sub/b.txt /dst/a.txt" {
		t.Fatalf("overlap = %v", got)
	}
	if got := overlap(nil, dst, func(rel string) string { return rel }); got == nil || len(got) != 0 {
		t.Fatalf("empty overlap should be an empty, non-nil slice: %#v", got)
	}
}

func TestCancelStopsWrappers(t *testing.T) {
	s := &Sftp{}
	tr := newProgressTracker("x1", func(TransferProgress) {})
	release := s.track(tr)
	defer release()
	w := &progressWriter{w: io.Discard, t: tr}
	if _, err := w.Write([]byte("abc")); err != nil {
		t.Fatalf("write before cancel: %v", err)
	}
	if s.Cancel("nope") {
		t.Fatal("unknown id reported as cancelled")
	}
	if !s.Cancel("x1") {
		t.Fatal("running transfer not found")
	}
	if _, err := w.Write([]byte("abc")); !errors.Is(err, errCancelled) {
		t.Fatalf("write after cancel: %v", err)
	}
	r := &progressReader{r: strings.NewReader("abc"), t: tr}
	if _, err := r.Read(make([]byte, 2)); !errors.Is(err, errCancelled) {
		t.Fatalf("read after cancel: %v", err)
	}
	if err := tr.err(); !errors.Is(err, errCancelled) {
		t.Fatalf("tracker err: %v", err)
	}
	release()
	if s.Cancel("x1") {
		t.Fatal("released transfer still registered")
	}
}

func TestNilTrackerNeverCancels(t *testing.T) {
	var tr *progressTracker
	if err := tr.err(); err != nil {
		t.Fatalf("nil tracker err: %v", err)
	}
	s := &Sftp{}
	s.track(tr)() // no-op, must not panic
}
