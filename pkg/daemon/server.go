package daemon

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ServerOptions configures the headless sliderd HTTP/SSE listener.
type ServerOptions struct {
	Dir        string     // config directory (defaults to UserConfigDir/slider-desktop)
	UseTCP     bool       // force loopback TCP + bearer token (default on Windows)
	ListenAddr string     // TCP listen address when UseTCP is true (default "127.0.0.1:0")
	SocketPath string     // explicit Unix socket path override (Unix only)
	API        APIOptions // optional shortcuts / toast settings
}

// DaemonInfo is written atomically (0600) to daemon.json so native macOS
// (Xcode/SwiftUI) or other local clients can discover and authenticate to sliderd.
type DaemonInfo struct {
	Transport string `json:"transport"` // "unix" or "tcp"
	Socket    string `json:"socket,omitempty"`
	Addr      string `json:"addr,omitempty"`
	Token     string `json:"token,omitempty"`
	PID       int    `json:"pid"`
}

// Server owns the headless daemon HTTP listener, single-instance lock, and
// daemon.json discovery file.
type Server struct {
	info       DaemonInfo
	infoPath   string
	sockPath   string
	ln         net.Listener
	httpSrv    *http.Server
	unlock     func()
	closeOnce  sync.Once
}

// DefaultConfigDir returns the user-owned slider-desktop config directory.
func DefaultConfigDir() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "slider-desktop")
}

// StartDaemonServer starts the headless API server for native clients (such as
// the Xcode macOS app). On macOS/Linux it defaults to a 0600 Unix socket inside
// a 0700 user-owned directory; on Windows (or with UseTCP) it binds 127.0.0.1
// with a 256-bit bearer token, strict Host allowlist, and Origin rejection.
func StartDaemonServer(ctrl *Controller, opts ServerOptions) (*Server, error) {
	dir := opts.Dir
	if dir == "" {
		dir = DefaultConfigDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := acquireLock(filepath.Join(dir, "sliderd.lock"))
	if err != nil {
		return nil, err
	}

	useTCP := opts.UseTCP || runtime.GOOS == "windows"
	handler := NewAPIHandler(ctrl, nil, opts.API)

	s := &Server{
		infoPath: filepath.Join(dir, "daemon.json"),
		unlock:   unlock,
	}

	if useTCP {
		addr := opts.ListenAddr
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		host, _, err := net.SplitHostPort(addr)
		if err != nil || (host != "127.0.0.1" && host != "::1" && host != "localhost") {
			unlock()
			return nil, fmt.Errorf("sliderd TCP listener must bind loopback only, got %q", addr)
		}
		raw := make([]byte, 32) // 256-bit CSPRNG bearer token
		if _, err := rand.Read(raw); err != nil {
			unlock()
			return nil, err
		}
		token := hex.EncodeToString(raw)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			unlock()
			return nil, err
		}
		boundAddr := ln.Addr().String()
		_, port, _ := net.SplitHostPort(boundAddr)
		s.ln = ln
		s.info = DaemonInfo{
			Transport: "tcp",
			Addr:      boundAddr,
			Token:     token,
			PID:       os.Getpid(),
		}
		handler = daemonSecurityGate(token, port, handler)
	} else {
		sockPath := opts.SocketPath
		if sockPath == "" {
			sockPath, err = secureUnixSocketPath(dir, "api.sock")
			if err != nil {
				unlock()
				return nil, err
			}
		}
		ln, err := listenUnixSecure(sockPath)
		if err != nil {
			unlock()
			return nil, err
		}
		s.ln = ln
		s.sockPath = sockPath
		s.info = DaemonInfo{
			Transport: "unix",
			Socket:    sockPath,
			PID:       os.Getpid(),
		}
		handler = originRejectGate(handler)
	}

	if err := writeAtomic0600(s.infoPath, s.info); err != nil {
		_ = s.ln.Close()
		if s.sockPath != "" {
			_ = os.Remove(s.sockPath)
		}
		unlock()
		return nil, err
	}

	s.httpSrv = &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := s.httpSrv.Serve(s.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	return s, nil
}

// Info returns the connection metadata for this running daemon.
func (s *Server) Info() DaemonInfo { return s.info }

// Close gracefully shuts down the HTTP server, removes daemon.json and any
// Unix socket, and releases the single-instance lock.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		if s.httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = s.httpSrv.Shutdown(ctx)
			cancel()
		}
		if s.ln != nil {
			_ = s.ln.Close()
		}
		if s.sockPath != "" {
			_ = os.Remove(s.sockPath)
		}
		if s.infoPath != "" {
			_ = os.Remove(s.infoPath)
		}
		if s.unlock != nil {
			s.unlock()
		}
	})
}

// daemonSecurityGate enforces three controls on loopback TCP listeners:
//  1. Rejects any browser Origin header (blocks CSWSH and cross-origin XHR).
//  2. Enforces strict loopback Host header (blocks DNS rebinding).
//  3. Requires Authorization: Bearer <token> checked in constant time.
func daemonSecurityGate(token, port string, next http.Handler) http.Handler {
	allowedHosts := map[string]struct{}{
		"127.0.0.1:" + port: {},
		"localhost:" + port: {},
		"[::1]:" + port:     {},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			http.Error(w, "cross-origin requests forbidden", http.StatusForbidden)
			return
		}
		if _, ok := allowedHosts[strings.ToLower(r.Host)]; !ok {
			http.Error(w, "invalid host header", http.StatusForbidden)
			return
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originRejectGate rejects cross-origin requests even over Unix sockets.
func originRejectGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			http.Error(w, "cross-origin requests forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// writeAtomic0600 writes v as indented JSON to path with 0600 permissions via
// temp-file + chmod + atomic rename.
func writeAtomic0600(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}
