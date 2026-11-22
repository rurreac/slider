//go:build !windows

package daemon

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// acquireLock takes a non-blocking exclusive flock on lockPath so only one
// sliderd instance owns a config directory at a time.
func acquireLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("another sliderd is already running (%w)", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// secureUnixSocketPath returns a Unix socket path guaranteed to fit within
// macOS's 104-byte sun_path limit, inside a 0700 directory verified to be owned
// by the current user (preventing /tmp symlink/squatting attacks).
func secureUnixSocketPath(dir, name string) (string, error) {
	candidate := filepath.Join(dir, name)
	if len(candidate) < 96 {
		if err := ensureOwnedDir(dir); err != nil {
			return "", err
		}
		return candidate, nil
	}
	fallbackDir := filepath.Join(os.TempDir(), fmt.Sprintf("slider-uid-%d", os.Getuid()))
	if err := ensureOwnedDir(fallbackDir); err != nil {
		return "", err
	}
	return filepath.Join(fallbackDir, name), nil
}

func ensureOwnedDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("socket dir %q is not a real directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("socket dir %q owned by uid %d, want %d", dir, st.Uid, os.Getuid())
	}
	return os.Chmod(dir, 0o700)
}

func listenUnixSecure(sockPath string) (net.Listener, error) {
	if err := ensureOwnedDir(filepath.Dir(sockPath)); err != nil {
		return nil, err
	}
	// Remove stale socket only inside our verified 0700 user-owned directory.
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket %q", sockPath)
		}
		_ = os.Remove(sockPath)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	return ln, nil
}
