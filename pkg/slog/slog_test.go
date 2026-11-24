package slog

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestLogBuffBasicAndDrain(t *testing.T) {
	lb := NewLogBuff(64)
	if lb.Len() != 0 {
		t.Fatalf("expected empty buffer, got len %d", lb.Len())
	}
	if got := lb.Drain(); got != nil {
		t.Fatalf("expected nil from empty Drain, got %q", got)
	}

	n, err := lb.Write([]byte("hello "))
	if err != nil || n != 6 {
		t.Fatalf("Write 1 = (%d, %v), want (6, nil)", n, err)
	}
	n, err = lb.Write([]byte("world"))
	if err != nil || n != 5 {
		t.Fatalf("Write 2 = (%d, %v), want (5, nil)", n, err)
	}
	if lb.Len() != 11 {
		t.Fatalf("Len() = %d, want 11", lb.Len())
	}
	if lb.Dropped() != 0 {
		t.Fatalf("Dropped() = %d, want 0", lb.Dropped())
	}

	got := lb.Drain()
	if string(got) != "hello world" {
		t.Fatalf("Drain() = %q, want %q", got, "hello world")
	}
	if lb.Len() != 0 || lb.Drain() != nil {
		t.Fatalf("expected buffer to be empty after Drain")
	}
}

func TestLogBuffBoundedRingOverflow(t *testing.T) {
	lb := NewLogBuff(10)

	// Write 6 bytes: "012345"
	_, _ = lb.Write([]byte("012345"))
	// Write 6 more bytes: "6789ab" -> total 12, cap 10 -> drops "01", keeps "23456789ab"
	_, _ = lb.Write([]byte("6789ab"))

	if lb.Len() != 10 {
		t.Fatalf("Len() = %d, want 10", lb.Len())
	}
	if lb.Dropped() != 2 {
		t.Fatalf("Dropped() = %d, want 2", lb.Dropped())
	}

	// Write 4 more bytes: "cdef" -> wraps again, drops "2345", keeps "6789abcdef"
	_, _ = lb.Write([]byte("cdef"))
	if lb.Len() != 10 {
		t.Fatalf("Len() = %d, want 10", lb.Len())
	}
	if lb.Dropped() != 6 {
		t.Fatalf("Dropped() = %d, want 6", lb.Dropped())
	}

	got := string(lb.Drain())
	if got != "6789abcdef" {
		t.Fatalf("Drain() = %q, want %q", got, "6789abcdef")
	}
	if lb.Dropped() != 0 {
		t.Fatalf("Dropped() after Drain = %d, want 0", lb.Dropped())
	}
}

func TestLogBuffOversizedSingleWrite(t *testing.T) {
	lb := NewLogBuff(8)
	_, _ = lb.Write([]byte("old"))
	n, err := lb.Write([]byte("0123456789abcdef"))
	if err != nil || n != 16 {
		t.Fatalf("Write = (%d, %v), want (16, nil)", n, err)
	}
	if lb.Len() != 8 {
		t.Fatalf("Len() = %d, want 8", lb.Len())
	}
	// 3 old bytes + 16 new bytes - 8 cap = 11 dropped
	if lb.Dropped() != 11 {
		t.Fatalf("Dropped() = %d, want 11", lb.Dropped())
	}
	if got := string(lb.Drain()); got != "89abcdef" {
		t.Fatalf("Drain() = %q, want %q", got, "89abcdef")
	}
}

func TestLogBuffReadInterleavedWithWrite(t *testing.T) {
	lb := NewLogBuff(10)
	_, _ = lb.Write([]byte("abcdef"))

	buf := make([]byte, 4)
	n, err := lb.Read(buf)
	if err != nil || n != 4 || string(buf[:n]) != "abcd" {
		t.Fatalf("Read 1 = (%d, %v, %q), want (4, nil, %q)", n, err, buf[:n], "abcd")
	}

	// Write again while start != 0 and len(buf) < maxSize
	_, _ = lb.Write([]byte("ghijk"))
	if lb.Len() != 7 {
		t.Fatalf("Len() = %d, want 7", lb.Len())
	}

	// Overflow while wrapped
	_, _ = lb.Write([]byte("lmnop"))
	// Had "efghijk" (7) + "lmnop" (5) = 12 -> keeps last 10: "ghijklmnop"
	rest, err := io.ReadAll(lb)
	if err != nil {
		t.Fatalf("ReadAll error: %v", err)
	}
	if string(rest) != "ghijklmnop" {
		t.Fatalf("ReadAll = %q, want %q", rest, "ghijklmnop")
	}

	// Next read should return io.EOF
	n, err = lb.Read(buf)
	if n != 0 || err != io.EOF {
		t.Fatalf("empty Read = (%d, %v), want (0, io.EOF)", n, err)
	}
}

func TestLogBuffZeroValueDefaults(t *testing.T) {
	var lb LogBuff
	_, err := lb.Write([]byte("abc"))
	if err != nil {
		t.Fatalf("Write on zero-value LogBuff failed: %v", err)
	}
	if lb.maxSize != DefaultLogBuffSize {
		t.Fatalf("maxSize = %d, want %d", lb.maxSize, DefaultLogBuffSize)
	}
	if got := string(lb.Drain()); got != "abc" {
		t.Fatalf("Drain() = %q, want %q", got, "abc")
	}
}

func TestLoggerColorIsolation(t *testing.T) {
	var plainOut, colorOut bytes.Buffer

	lPlain := NewLogger("plain")
	lPlain.out = &plainOut
	lPlain.LogToStdout()
	lPlain.WithColors(false)

	lColor := NewLogger("color")
	lColor.out = &colorOut
	lColor.LogToStdout()
	lColor.WithColors(true)

	// Enabling color on lColor must not mutate lPlain's labels.
	lPlain.Infof("hello plain")
	lColor.Infof("hello color")

	if strings.Contains(plainOut.String(), "\x1b[") {
		t.Fatalf("plain logger unexpectedly contained ANSI escape codes: %q", plainOut.String())
	}
	if !strings.Contains(plainOut.String(), " INFO ") {
		t.Fatalf("plain logger missing plain INFO label: %q", plainOut.String())
	}
	if !strings.Contains(colorOut.String(), "\x1b[") {
		t.Fatalf("color logger missing ANSI escape codes: %q", colorOut.String())
	}
}

func TestLoggerCallerInfo(t *testing.T) {
	var out bytes.Buffer
	l := NewLogger("test")
	l.out = &out
	l.LogToStdout()
	l.WithCallerInfo(true)

	l.Infof("text msg")
	if !strings.Contains(out.String(), "slog_test.go:") {
		t.Fatalf("expected caller to point to slog_test.go, got: %q", out.String())
	}
	if strings.Contains(out.String(), "slog.go:") {
		t.Fatalf("caller should not point to slog.go, got: %q", out.String())
	}

	out.Reset()
	l.WithJSON(true)
	l.InfoWith("json msg", F("k", 42))

	var entry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &entry); err != nil {
		t.Fatalf("invalid JSON output %q: %v", out.String(), err)
	}
	caller, _ := entry["caller"].(string)
	if !strings.HasPrefix(caller, "slog_test.go:") {
		t.Fatalf("expected JSON caller prefix slog_test.go:, got %q", caller)
	}
	if entry["message"] != "json msg" || entry["level"] != "info" || entry["scope"] != "test" {
		t.Fatalf("unexpected JSON fields: %#v", entry)
	}
}

func TestLoggerLevelsAndBufferOut(t *testing.T) {
	var out bytes.Buffer
	l := NewLogger("srv")
	l.out = &out
	l.logBuff = NewLogBuff(64)
	l.LogToStdout()

	if err := l.SetLevel("invalid"); err == nil {
		t.Fatalf("expected error for invalid log level")
	}
	if err := l.SetLevel("debug"); err != nil {
		t.Fatalf("SetLevel(debug) failed: %v", err)
	}
	if !l.IsDebug() {
		t.Fatalf("expected IsDebug() == true")
	}

	l.LogToBuffer()
	l.Debugf("first-line")
	l.Infof("second-line-that-is-longer-than-buffer-cap-012345678901234567890123456789")
	if out.Len() != 0 {
		t.Fatalf("expected nothing written to out while buffering, got %q", out.String())
	}
	if l.logBuff.Len() > 64 {
		t.Fatalf("buffer exceeded cap: %d > 64", l.logBuff.Len())
	}

	l.BufferOut()
	l.LogToStdout()
	if out.Len() == 0 || out.Len() > 64 {
		t.Fatalf("unexpected flushed size: %d", out.Len())
	}
	if !strings.Contains(out.String(), "0123456789") {
		t.Fatalf("expected flushed output to contain recent tail, got %q", out.String())
	}

	out.Reset()
	if err := l.SetLevel("off"); err != nil {
		t.Fatalf("SetLevel(off) failed: %v", err)
	}
	l.Errorf("suppressed")
	if out.Len() != 0 {
		t.Fatalf("expected no output when level is off, got %q", out.String())
	}
}

func TestLoggerConcurrentRaceSafety(t *testing.T) {
	l := NewLogger("race")
	l.out = io.Discard
	l.logBuff = NewLogBuff(1024)
	l.LogToStdout()

	var wg sync.WaitGroup
	const workers = 8
	const iters = 200

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < iters; j++ {
				l.Printf("plain %d %d", id, j)
				l.Debugf("debug %d %d", id, j)
				l.DWarnf("dwarn %d %d", id, j)
				l.DErrorf("derror %d %d", id, j)
				l.Infof("info %d %d", id, j)
				l.Warnf("warn %d %d", id, j)
				l.Errorf("error %d %d", id, j)
				l.InfoWith("info-with", F("worker", id), F("iter", j))
				l.DebugWith("debug-with", F("worker", id))
				l.WarnWith("warn-with", F("worker", id))
				l.ErrorWith("error-with", F("worker", id))
				l.DWarnWith("dwarn-with", F("worker", id))
				l.DErrorWith("derror-with", F("worker", id))
				_ = l.IsDebug()
			}
		}(i)
	}

	// Concurrently mutate logger configuration and toggle buffer mode.
	wg.Add(1)
	go func() {
		defer wg.Done()
		levels := []string{"debug", "info", "warn", "error", "off"}
		for j := 0; j < iters; j++ {
			l.WithColors(j%2 == 0)
			l.WithJSON(j%3 == 0)
			l.WithCallerInfo(j%2 == 1)
			_ = l.SetLevel(levels[j%len(levels)])
			if j%4 == 0 {
				l.LogToBuffer()
			} else if j%4 == 2 {
				l.BufferOut()
				l.LogToStdout()
			}
		}
		l.BufferOut()
		l.LogToStdout()
	}()

	wg.Wait()
}
