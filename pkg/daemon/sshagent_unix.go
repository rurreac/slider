//go:build !windows

package daemon

import (
	"io"
	"net"
	"os"
	"time"
)

func dialSSHAgent(sock string) (io.ReadWriteCloser, error) {
	return net.DialTimeout("unix", sock, 2*time.Second)
}

func defaultSystemSSHAgentSocket() string {
	return os.Getenv("SSH_AUTH_SOCK")
}

func sshAgentSocketExists(sock string) bool {
	if sock == "" {
		return false
	}
	_, err := os.Stat(sock)
	return err == nil
}
