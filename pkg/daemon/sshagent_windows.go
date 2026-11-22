//go:build windows

package daemon

import (
	"io"
	"os"
)

const windowsOpenSSHAgentPipe = `\\.\pipe\openssh-ssh-agent`

func dialSSHAgent(sock string) (io.ReadWriteCloser, error) {
	return os.OpenFile(sock, os.O_RDWR, 0)
}

func defaultSystemSSHAgentSocket() string {
	if s := os.Getenv("SSH_AUTH_SOCK"); s != "" {
		return s
	}
	return windowsOpenSSHAgentPipe
}

func sshAgentSocketExists(sock string) bool {
	if sock == "" {
		return false
	}
	if _, err := os.Stat(sock); err == nil {
		return true
	}
	f, err := os.OpenFile(sock, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}
