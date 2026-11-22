//go:build windows

package daemon

import (
	"errors"
	"net"
	"os"
	"path/filepath"
)

func acquireLock(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func secureUnixSocketPath(dir, name string) (string, error) {
	return "", errors.New("unix sockets not used on windows")
}

func listenUnixSecure(sockPath string) (net.Listener, error) {
	return nil, errors.New("unix sockets not used on windows")
}
