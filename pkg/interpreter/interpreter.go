package interpreter

import (
	"bufio"
	"io"
	"strings"
)

// BaseInfo contains common system information shared between
// local Interpreter and RemoteSession.
type BaseInfo struct {
	Arch      string   `json:"Arch"`
	System    string   `json:"System"`
	User      string   `json:"User"`
	HomeDir   string   `json:"HomeDir"`
	Hostname  string   `json:"Hostname"`
	PtyOn     bool     `json:"PtyOn"`
	ColorOn   bool     `json:"ColorOn"`
	SliderDir string   `json:"SliderDir"`
	LaunchDir string   `json:"LaunchDir"`
	Distro    string   `json:"Distro,omitempty"`
	Shell     string   `json:"Shell,omitempty"`
	AdvShell  string   `json:"AdvShell,omitempty"`
	Tags      []string `json:"Tags,omitempty"`
}

// Info contains the basic information a remote needs from the peer
type Info struct {
	BaseInfo
}

// Pty defines a platform-independent interface for PTY operations
type Pty interface {
	io.ReadWriteCloser
	Resize(cols, rows uint32) error
	Wait() error
}

// parseOSReleaseID extracts the lowercased, unquoted ID field from an
// os-release stream, returning "" when absent or empty.
func parseOSReleaseID(r io.Reader) string {
	if r == nil {
		return ""
	}
	scanner := bufio.NewScanner(r)
	var id string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "ID" {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		id = strings.ToLower(strings.TrimSpace(val))
	}
	return id
}

// stripExeSuffix strips a trailing .exe suffix case-insensitively when
// non-empty characters precede it.
func stripExeSuffix(name string) string {
	if len(name) > 4 && strings.EqualFold(name[len(name)-4:], ".exe") {
		return name[:len(name)-4]
	}
	return name
}
