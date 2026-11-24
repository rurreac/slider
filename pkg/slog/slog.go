package slog

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// DefaultLogBuffSize is the default maximum capacity (2 MiB) of a LogBuff ring buffer.
const DefaultLogBuffSize = 2 * 1024 * 1024

// LogBuff is a concurrency-safe bounded ring buffer used to hold deferred log
// output while the interactive console is active.
type LogBuff struct {
	mu      sync.Mutex
	buf     []byte
	maxSize int
	start   int
	size    int
	dropped int64
}

// NewLogBuff creates a bounded LogBuff with the given maximum byte capacity.
// If maxSize <= 0, DefaultLogBuffSize is used.
func NewLogBuff(maxSize int) *LogBuff {
	if maxSize <= 0 {
		maxSize = DefaultLogBuffSize
	}
	return &LogBuff{
		maxSize: maxSize,
	}
}

func (lb *LogBuff) copyOrderedLocked(dst []byte) int {
	n := lb.size
	if len(dst) < n {
		n = len(dst)
	}
	if n == 0 {
		return 0
	}
	if lb.start+n <= len(lb.buf) {
		return copy(dst, lb.buf[lb.start:lb.start+n])
	}
	first := copy(dst, lb.buf[lb.start:])
	second := copy(dst[first:], lb.buf[:n-first])
	return first + second
}

// Write appends p to the ring buffer, overwriting the oldest bytes if the
// buffer exceeds its configured capacity.
func (lb *LogBuff) Write(p []byte) (int, error) {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}
	if lb.maxSize <= 0 {
		lb.maxSize = DefaultLogBuffSize
	}

	// If the single write is at least as large as the entire buffer, keep only
	// the trailing maxSize bytes.
	if len(p) >= lb.maxSize {
		lb.dropped += int64(lb.size + len(p) - lb.maxSize)
		if len(lb.buf) < lb.maxSize {
			lb.buf = make([]byte, lb.maxSize)
		}
		copy(lb.buf, p[len(p)-lb.maxSize:])
		lb.start = 0
		lb.size = lb.maxSize
		return len(p), nil
	}

	// Fits without overflowing maxSize.
	if lb.size+len(p) <= lb.maxSize {
		if len(lb.buf) < lb.maxSize {
			needed := lb.size + len(p)
			if lb.start == 0 && needed <= len(lb.buf) {
				copy(lb.buf[lb.size:], p)
				lb.size = needed
				return len(p), nil
			}
			newLen := len(lb.buf) * 2
			if newLen < needed {
				newLen = needed
			}
			if newLen > lb.maxSize {
				newLen = lb.maxSize
			}
			newBuf := make([]byte, newLen)
			lb.copyOrderedLocked(newBuf)
			copy(newBuf[lb.size:], p)
			lb.buf = newBuf
			lb.start = 0
			lb.size = needed
			return len(p), nil
		}

		writePos := (lb.start + lb.size) % lb.maxSize
		first := copy(lb.buf[writePos:], p)
		if first < len(p) {
			copy(lb.buf[0:], p[first:])
		}
		lb.size += len(p)
		return len(p), nil
	}

	// Overflows maxSize: promote backing slice to full ring capacity and wrap.
	if len(lb.buf) < lb.maxSize {
		newBuf := make([]byte, lb.maxSize)
		lb.copyOrderedLocked(newBuf)
		lb.buf = newBuf
		lb.start = 0
	}

	writePos := (lb.start + lb.size) % lb.maxSize
	first := copy(lb.buf[writePos:], p)
	if first < len(p) {
		copy(lb.buf[0:], p[first:])
	}
	overflow := lb.size + len(p) - lb.maxSize
	lb.start = (lb.start + overflow) % lb.maxSize
	lb.size = lb.maxSize
	lb.dropped += int64(overflow)
	return len(p), nil
}

// Read drains up to len(p) bytes from the buffer in FIFO order.
func (lb *LogBuff) Read(p []byte) (int, error) {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	if lb.size == 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	n := lb.copyOrderedLocked(p)
	lb.start = (lb.start + n) % len(lb.buf)
	lb.size -= n
	if lb.size == 0 {
		lb.start = 0
	}
	return n, nil
}

// Drain atomically returns all buffered bytes in FIFO order and resets the
// buffer, releasing its backing slice.
func (lb *LogBuff) Drain() []byte {
	lb.mu.Lock()
	defer lb.mu.Unlock()

	if lb.size == 0 {
		return nil
	}
	out := make([]byte, lb.size)
	lb.copyOrderedLocked(out)
	lb.start = 0
	lb.size = 0
	lb.dropped = 0
	lb.buf = nil
	return out
}

// Len returns the number of unread bytes currently stored in the buffer.
func (lb *LogBuff) Len() int {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.size
}

// Dropped returns the number of bytes evicted due to ring buffer overflow since
// the last Drain.
func (lb *LogBuff) Dropped() int64 {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.dropped
}

type Logger struct {
	mu         sync.RWMutex
	logLevel   int
	logger     *log.Logger
	logBuff    *LogBuff
	out        io.Writer
	colorOn    bool
	callerOn   bool
	jsonOn     bool
	prefix     string
	labelDebug string
	labelInfo  string
	labelWarn  string
	labelError string
	labelFatal string
}

const (
	lvlDebug = 0
	lvlInfo  = 1
	lvlWarn  = 2
	lvlError = 3
	disabled = 9
)

const (
	tagPlain = iota
	tagDebug
	tagInfo
	tagWarn
	tagError
	tagFatal
)

func NewLogger(prefix string) *Logger {
	lb := NewLogBuff(DefaultLogBuffSize)
	l := &Logger{
		logLevel: lvlInfo,
		logger:   log.New(os.Stdout, prefix, log.LstdFlags|log.Lmsgprefix),
		logBuff:  lb,
		out:      os.Stdout,
		colorOn:  false,
		callerOn: false,
		jsonOn:   false,
		prefix:   prefix,
	}
	l.setColorLocked(false)
	return l
}

func NewDummyLog() *log.Logger {
	return log.New(io.Discard, "", 0)
}

func (l *Logger) setColorLocked(colorOn bool) {
	l.colorOn = colorOn
	l.labelDebug = colorDebug(colorOn)
	l.labelInfo = colorInfo(colorOn)
	l.labelWarn = colorWarn(colorOn)
	l.labelError = colorError(colorOn)
	l.labelFatal = colorFatal(colorOn)
}

func (l *Logger) labelForLocked(tag int) string {
	switch tag {
	case tagDebug:
		return l.labelDebug
	case tagInfo:
		return l.labelInfo
	case tagWarn:
		return l.labelWarn
	case tagError:
		return l.labelError
	case tagFatal:
		return l.labelFatal
	default:
		return ""
	}
}

func (l *Logger) WithColors(colorOn bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.setColorLocked(colorOn)
}

// WithJSON enables or disables JSON formatting for logs
func (l *Logger) WithJSON(jsonOn bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.jsonOn = jsonOn
	if jsonOn {
		// Disable colors when JSON is enabled
		l.setColorLocked(false)
		// Remove timestamp and prefix from standard logger when using JSON
		l.logger.SetFlags(0)
		l.logger.SetPrefix("")
	} else {
		// Restore standard formatting
		l.logger.SetFlags(log.LstdFlags | log.Lmsgprefix)
		l.logger.SetPrefix(l.prefix)
	}
}

// WithCallerInfo enables or disables automatic caller information display for all logs
func (l *Logger) WithCallerInfo(enabled bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.callerOn = enabled
}

// getCallerLocked returns caller information if callerOn is true, empty string otherwise.
// Caller must hold l.mu (RLock or Lock).
func (l *Logger) getCallerLocked(skip int) string {
	if !l.callerOn {
		return ""
	}
	_, file, line, ok := runtime.Caller(skip + 1)
	if !ok {
		return ""
	}
	// For text output, format with brackets and grey color
	// For JSON output, this will be cleaned up by the caller
	return fmt.Sprintf(
		" <%s> ",
		colorGreyOut(
			fmt.Sprintf("%s:%d", filepath.Base(file), line),
			l.colorOn),
	)
}

func (l *Logger) LogToBuffer() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logger.SetOutput(l.logBuff)
}

func (l *Logger) LogToStdout() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.logger.SetOutput(l.out)
}

func (l *Logger) BufferOut() {
	data := l.logBuff.Drain()
	if len(data) == 0 {
		return
	}
	l.mu.RLock()
	out := l.out
	l.mu.RUnlock()
	_, _ = out.Write(data)
}

func (l *Logger) logf(minLevel int, exactDebug bool, jsonLevel string, tag int, fatal bool, t string, args ...any) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if exactDebug {
		if l.logLevel != lvlDebug {
			return
		}
	} else if minLevel >= 0 && l.logLevel > minLevel {
		return
	}

	caller := l.getCallerLocked(2)
	if l.jsonOn {
		msg := fmt.Sprintf(t, args...)
		callerInfo := ""
		if caller != "" {
			callerInfo = strings.Trim(strings.TrimSpace(caller), "<>")
		}
		jsonMsg := l.formatAsJSONLocked(msg, jsonLevel, nil, callerInfo)
		if fatal {
			l.logger.Fatalln(jsonMsg)
		}
		l.logger.Println(jsonMsg)
		return
	}

	if tag == tagPlain {
		l.logger.Printf("  --  %s"+t, append([]any{caller}, args...)...)
		return
	}
	label := l.labelForLocked(tag)
	if fatal {
		l.logger.Fatalf(" "+label+" %s"+t, append([]any{caller}, args...)...)
	}
	l.logger.Printf(" "+label+" %s"+t, append([]any{caller}, args...)...)
}

func (l *Logger) logWith(minLevel int, exactDebug bool, jsonLevel string, tag int, fatal bool, msg string, fields ...Field) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	if exactDebug {
		if l.logLevel != lvlDebug {
			return
		}
	} else if minLevel >= 0 && l.logLevel > minLevel {
		return
	}

	caller := l.getCallerLocked(2)
	if l.jsonOn {
		callerInfo := ""
		if caller != "" {
			callerInfo = strings.Trim(strings.TrimSpace(caller), "<>")
		}
		jsonMsg := l.formatAsJSONLocked(msg, jsonLevel, fields, callerInfo)
		if fatal {
			l.logger.Fatalln(jsonMsg)
		}
		l.logger.Println(jsonMsg)
		return
	}

	fmtFields := l.formatWithFieldsLocked(msg, fields)
	label := l.labelForLocked(tag)
	if fatal {
		l.logger.Fatalf(" "+label+" %s%s", caller, fmtFields)
	}
	l.logger.Printf(" "+label+" %s%s", caller, fmtFields)
}

func (l *Logger) Printf(t string, args ...any) {
	l.logf(-1, false, "", tagPlain, false, t, args...)
}

func (l *Logger) Debugf(t string, args ...any) {
	l.logf(lvlDebug, true, "debug", tagDebug, false, t, args...)
}

func (l *Logger) DWarnf(t string, args ...any) {
	l.logf(lvlDebug, true, "warn", tagWarn, false, t, args...)
}

func (l *Logger) DErrorf(t string, args ...any) {
	l.logf(lvlDebug, true, "error", tagError, false, t, args...)
}

func (l *Logger) Warnf(t string, args ...any) {
	l.logf(lvlWarn, false, "warn", tagWarn, false, t, args...)
}

func (l *Logger) Infof(t string, args ...any) {
	l.logf(lvlInfo, false, "info", tagInfo, false, t, args...)
}

func (l *Logger) Fatalf(t string, args ...any) {
	l.logf(-1, false, "fatal", tagFatal, true, t, args...)
}

func (l *Logger) Errorf(t string, args ...any) {
	l.logf(lvlError, false, "error", tagError, false, t, args...)
}

// InfoWith logs an info message with structured fields
func (l *Logger) InfoWith(msg string, fields ...Field) {
	l.logWith(lvlInfo, false, "info", tagInfo, false, msg, fields...)
}

// DebugWith logs a debug message with structured fields
func (l *Logger) DebugWith(msg string, fields ...Field) {
	l.logWith(lvlDebug, true, "debug", tagDebug, false, msg, fields...)
}

// WarnWith logs a warning message with structured fields
func (l *Logger) WarnWith(msg string, fields ...Field) {
	l.logWith(lvlWarn, false, "warn", tagWarn, false, msg, fields...)
}

// ErrorWith logs an error message with structured fields
func (l *Logger) ErrorWith(msg string, fields ...Field) {
	l.logWith(lvlError, false, "error", tagError, false, msg, fields...)
}

// FatalWith logs a fatal message with structured fields, then exits
func (l *Logger) FatalWith(msg string, fields ...Field) {
	l.logWith(-1, false, "fatal", tagFatal, true, msg, fields...)
}

// DWarnWith logs a warning message with structured fields (debug level only)
func (l *Logger) DWarnWith(msg string, fields ...Field) {
	l.logWith(lvlDebug, true, "warn", tagWarn, false, msg, fields...)
}

// DErrorWith logs an error message with structured fields (debug level only)
func (l *Logger) DErrorWith(msg string, fields ...Field) {
	l.logWith(lvlDebug, true, "error", tagError, false, msg, fields...)
}

func (l *Logger) SetLevel(verbosity string) error {
	var level int
	switch strings.ToUpper(verbosity) {
	case "DEBUG":
		level = lvlDebug
	case "INFO":
		level = lvlInfo
	case "WARN":
		level = lvlWarn
	case "ERROR":
		level = lvlError
	case "OFF":
		level = disabled
	default:
		return fmt.Errorf("expected one of [debug|info|warn|error|off]")
	}
	l.mu.Lock()
	l.logLevel = level
	l.mu.Unlock()
	return nil
}

// IsDebug returns true if the logger is set to debug level
func (l *Logger) IsDebug() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.logLevel == lvlDebug
}

// Field represents a structured log field with a key-value pair
type Field struct {
	Key   string
	Value any
}

// F is a helper function to create a Field for structured logging
func F(key string, value any) Field {
	return Field{Key: key, Value: value}
}

// formatWithFieldsLocked formats a message with structured fields.
// Caller must hold l.mu (RLock or Lock).
func (l *Logger) formatWithFieldsLocked(msg string, fields []Field) string {
	if l.jsonOn {
		return l.formatAsJSONLocked(msg, "", fields, "")
	}

	if len(fields) == 0 {
		return msg
	}

	var sb strings.Builder
	sb.WriteString(msg)

	for _, field := range fields {
		sb.WriteString(" ")
		sb.WriteString(colorGreyOut(field.Key+"=", l.colorOn))
		switch field.Value.(type) {
		case int, int64, uint, uint64, float64, float32:
			sb.WriteString(fmt.Sprintf("%v", field.Value))
		default:
			sb.WriteString(fmt.Sprintf("\"%v\"", field.Value))
		}
	}

	return sb.String()
}

// formatAsJSONLocked formats a log entry as JSON.
// Caller must hold l.mu (RLock or Lock).
func (l *Logger) formatAsJSONLocked(msg string, level string, fields []Field, caller string) string {
	logEntry := map[string]interface{}{
		"timestamp": time.Now().Format(time.RFC3339),
		"scope":     l.prefix,
		"message":   msg,
	}

	if level != "" {
		logEntry["level"] = level
	}

	if caller != "" {
		logEntry["caller"] = caller
	}

	// Add structured fields
	for _, field := range fields {
		logEntry[field.Key] = field.Value
	}

	jsonBytes, err := json.Marshal(logEntry)
	if err != nil {
		// Fallback to plain text if JSON marshaling fails
		return fmt.Sprintf("JSON_ERROR: %v - %s", err, msg)
	}

	return string(jsonBytes)
}
