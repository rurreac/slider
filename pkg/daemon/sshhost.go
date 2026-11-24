package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// sshHubHandle is the virtual hub handle under which Direct SSH hosts are
// projected into Sessions(), Shells, Sftp, Forwarder, and slider-ctl.
const sshHubHandle = "ssh"

// SSHHost is an explicitly saved Direct SSH target (<configDir>/ssh_hosts.json).
type SSHHost struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Hostname     string   `json:"hostname"`
	Port         int      `json:"port,omitempty"`
	User         string   `json:"user,omitempty"`
	IdentityFile string   `json:"identity_file,omitempty"`
	ProxyJump    string   `json:"proxy_jump,omitempty"`
	AgentSocket  string   `json:"agent_socket,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	System       string   `json:"system,omitempty"`
}

func (h SSHHost) effectivePort() int {
	if h.Port > 0 {
		return h.Port
	}
	return 22
}

func (h SSHHost) effectiveUser() string {
	if h.User != "" {
		return h.User
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "root"
}

func (h SSHHost) addr() string {
	return net.JoinHostPort(h.Hostname, strconv.Itoa(h.effectivePort()))
}

// SSHAgentOption describes an available SSH agent source on this machine.
type SSHAgentOption struct {
	Mode      string `json:"mode"` // "auto" | "1password" | "custom" | "none"
	Label     string `json:"label"`
	Socket    string `json:"socket,omitempty"`
	Available bool   `json:"available"`
}

// UnknownHostKeyError is returned when a Direct SSH host presents a key not yet
// present in ~/.ssh/known_hosts so the UI can offer a TOFU confirmation prompt.
type UnknownHostKeyError struct {
	Host          string `json:"host"`
	Addr          string `json:"addr"`
	KeyType       string `json:"key_type"`
	Fingerprint   string `json:"fingerprint"`
	AuthorizedKey string `json:"authorized_key"`
}

func (e *UnknownHostKeyError) Error() string {
	return fmt.Sprintf("unknown SSH host key for %s (%s %s)", e.Host, e.KeyType, e.Fingerprint)
}

// SSHManager manages explicitly saved Direct SSH hosts and their pooled
// *ssh.Client connections.
type SSHManager struct {
	mu           sync.Mutex
	hosts        []SSHHost
	nextID       int64
	conns        map[int64]*ssh.Client
	storePath    string
	knownHosts   string
	getAgentConf func() (mode, customSock string)
}

func newSSHManager(getAgentConf func() (mode, customSock string)) *SSHManager {
	dir := filepath.Dir(settingsFile())
	home, _ := os.UserHomeDir()
	kh := ""
	if home != "" {
		kh = filepath.Join(home, ".ssh", "known_hosts")
	}
	m := &SSHManager{
		conns:        make(map[int64]*ssh.Client),
		storePath:    filepath.Join(dir, "ssh_hosts.json"),
		knownHosts:   kh,
		getAgentConf: getAgentConf,
	}
	m.load()
	return m
}

func (m *SSHManager) load() {
	b, err := os.ReadFile(m.storePath)
	if err != nil {
		return
	}
	var list []SSHHost
	if json.Unmarshal(b, &list) != nil {
		return
	}
	var maxID int64
	for _, h := range list {
		if h.ID > maxID {
			maxID = h.ID
		}
	}
	m.hosts = list
	m.nextID = maxID
}

func (m *SSHManager) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.storePath), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m.hosts, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.storePath, b, 0o600)
}

// List returns a copy of all saved Direct SSH hosts.
func (m *SSHManager) List() []SSHHost {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SSHHost, len(m.hosts))
	copy(out, m.hosts)
	return out
}

// Get returns a saved Direct SSH host by ID.
func (m *SSHManager) Get(id int64) (SSHHost, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range m.hosts {
		if h.ID == id {
			return h, true
		}
	}
	return SSHHost{}, false
}

// Upsert creates or updates a saved Direct SSH host.
func (m *SSHManager) Upsert(h SSHHost) (SSHHost, error) {
	h.Name = strings.TrimSpace(h.Name)
	h.Hostname = strings.TrimSpace(h.Hostname)
	h.User = strings.TrimSpace(h.User)
	h.IdentityFile = strings.TrimSpace(h.IdentityFile)
	h.ProxyJump = strings.TrimSpace(h.ProxyJump)
	h.AgentSocket = strings.TrimSpace(h.AgentSocket)
	if h.Hostname == "" {
		return SSHHost{}, errors.New("hostname is required")
	}
	if h.Name == "" {
		h.Name = h.Hostname
	}
	if h.Port <= 0 {
		h.Port = 22
	}
	h.Tags = normalizeSSHTags(h.Tags)

	m.mu.Lock()
	defer m.mu.Unlock()
	if h.ID > 0 {
		for i := range m.hosts {
			if m.hosts[i].ID == h.ID {
				m.hosts[i] = h
				if cli, ok := m.conns[h.ID]; ok {
					_ = cli.Close()
					delete(m.conns, h.ID)
				}
				return h, m.saveLocked()
			}
		}
	}
	// If updating by existing name, replace in place.
	for i := range m.hosts {
		if strings.EqualFold(m.hosts[i].Name, h.Name) {
			h.ID = m.hosts[i].ID
			m.hosts[i] = h
			if cli, ok := m.conns[h.ID]; ok {
				_ = cli.Close()
				delete(m.conns, h.ID)
			}
			return h, m.saveLocked()
		}
	}
	m.nextID++
	h.ID = m.nextID
	m.hosts = append(m.hosts, h)
	sort.Slice(m.hosts, func(i, j int) bool {
		return strings.ToLower(m.hosts[i].Name) < strings.ToLower(m.hosts[j].Name)
	})
	return h, m.saveLocked()
}

// Delete removes a saved Direct SSH host and closes any pooled connection.
func (m *SSHManager) Delete(id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := -1
	for i, h := range m.hosts {
		if h.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("no SSH host with id %d", id)
	}
	m.hosts = append(m.hosts[:idx], m.hosts[idx+1:]...)
	if cli, ok := m.conns[id]; ok {
		_ = cli.Close()
		delete(m.conns, id)
	}
	return m.saveLocked()
}

// CloseAll tears down every pooled SSH client (called on shutdown).
func (m *SSHManager) CloseAll() {
	m.mu.Lock()
	conns := m.conns
	m.conns = make(map[int64]*ssh.Client)
	m.mu.Unlock()
	for _, cli := range conns {
		_ = cli.Close()
	}
}

// DropClient closes a cached client so the next call dials fresh.
func (m *SSHManager) DropClient(id int64) {
	m.mu.Lock()
	cli, ok := m.conns[id]
	if ok {
		delete(m.conns, id)
	}
	m.mu.Unlock()
	if ok {
		_ = cli.Close()
	}
}

// Client returns a live pooled *ssh.Client for the saved host, dialing lazily.
func (m *SSHManager) Client(id int64) (*ssh.Client, SSHHost, error) {
	h, ok := m.Get(id)
	if !ok {
		return nil, SSHHost{}, fmt.Errorf("no SSH host with id %d", id)
	}

	m.mu.Lock()
	existing := m.conns[id]
	m.mu.Unlock()
	if existing != nil {
		// Quick liveness probe; if dead, drop and redial.
		if _, _, err := existing.SendRequest("keepalive@slider", true, nil); err == nil {
			return existing, h, nil
		}
		m.DropClient(id)
	}

	cli, err := m.dialHost(h, 0)
	if err != nil {
		return nil, h, err
	}

	m.mu.Lock()
	if prev, exists := m.conns[id]; exists {
		m.mu.Unlock()
		_ = cli.Close()
		return prev, h, nil
	}
	m.conns[id] = cli
	m.mu.Unlock()

	go m.keepaliveLoop(id, cli)
	return cli, h, nil
}

func (m *SSHManager) keepaliveLoop(id int64, cli *ssh.Client) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		if _, _, err := cli.SendRequest("keepalive@slider", true, nil); err != nil {
			m.mu.Lock()
			if m.conns[id] == cli {
				delete(m.conns, id)
			}
			m.mu.Unlock()
			_ = cli.Close()
			return
		}
	}
}

func (m *SSHManager) dialHost(h SSHHost, depth int) (*ssh.Client, error) {
	if depth > 4 {
		return nil, errors.New("ProxyJump chain too deep")
	}
	cfg, agentCleanup, err := m.clientConfig(h)
	if err != nil {
		return nil, err
	}
	if agentCleanup != nil {
		defer agentCleanup()
	}

	targetAddr := h.addr()
	if h.ProxyJump != "" {
		jumpHost, err := m.resolveJumpHost(h.ProxyJump)
		if err != nil {
			return nil, fmt.Errorf("resolve ProxyJump %q: %w", h.ProxyJump, err)
		}
		jumpCli, err := m.dialHost(jumpHost, depth+1)
		if err != nil {
			return nil, fmt.Errorf("dial ProxyJump %s: %w", jumpHost.Name, err)
		}
		conn, err := jumpCli.Dial("tcp", targetAddr)
		if err != nil {
			_ = jumpCli.Close()
			return nil, fmt.Errorf("tunnel via %s to %s: %w", jumpHost.Name, targetAddr, err)
		}
		ncc, chans, reqs, err := ssh.NewClientConn(conn, targetAddr, cfg)
		if err != nil {
			_ = conn.Close()
			_ = jumpCli.Close()
			return nil, err
		}
		cli := ssh.NewClient(ncc, chans, reqs)
		go func() {
			_ = cli.Wait()
			_ = jumpCli.Close()
		}()
		return cli, nil
	}

	return ssh.Dial("tcp", targetAddr, cfg)
}

func (m *SSHManager) resolveJumpHost(spec string) (SSHHost, error) {
	spec = strings.TrimSpace(spec)
	// First check saved SSH hosts by name.
	m.mu.Lock()
	for _, h := range m.hosts {
		if strings.EqualFold(h.Name, spec) {
			m.mu.Unlock()
			return h, nil
		}
	}
	m.mu.Unlock()
	return parseSSHSpec(spec)
}

func parseSSHSpec(spec string) (SSHHost, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return SSHHost{}, errors.New("empty SSH target")
	}
	var h SSHHost
	if at := strings.LastIndex(spec, "@"); at >= 0 {
		h.User = spec[:at]
		spec = spec[at+1:]
	}
	if host, portStr, err := net.SplitHostPort(spec); err == nil {
		p, pErr := strconv.Atoi(portStr)
		if pErr != nil || p <= 0 || p > 65535 {
			return SSHHost{}, fmt.Errorf("invalid port %q", portStr)
		}
		h.Hostname = host
		h.Port = p
	} else {
		h.Hostname = spec
		h.Port = 22
	}
	h.Name = h.Hostname
	return h, nil
}

func (m *SSHManager) clientConfig(h SSHHost) (*ssh.ClientConfig, func(), error) {
	var auths []ssh.AuthMethod
	var cleanup func()

	// 1. Selected SSH agent (per-host override > global setting).
	sock := m.effectiveAgentSocket(h.AgentSocket)
	if sock != "" {
		if conn, err := dialSSHAgent(sock); err == nil {
			ag := agent.NewClient(conn)
			auths = append(auths, ssh.PublicKeysCallback(ag.Signers))
			cleanup = func() { _ = conn.Close() }
		}
	}

	// 2. Explicit IdentityFile or default unencrypted keys.
	var keyFiles []string
	if h.IdentityFile != "" {
		keyFiles = append(keyFiles, expandTilde(h.IdentityFile))
	} else if home, err := os.UserHomeDir(); err == nil {
		for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			keyFiles = append(keyFiles, filepath.Join(home, ".ssh", name))
		}
	}
	var signers []ssh.Signer
	for _, kf := range keyFiles {
		raw, err := os.ReadFile(kf)
		if err != nil {
			continue
		}
		if signer, err := ssh.ParsePrivateKey(raw); err == nil {
			signers = append(signers, signer)
		}
	}
	if len(signers) > 0 {
		auths = append(auths, ssh.PublicKeys(signers...))
	}

	if len(auths) == 0 {
		if cleanup != nil {
			cleanup()
		}
		return nil, nil, errors.New("no SSH auth available (configure an SSH agent or IdentityFile)")
	}

	return &ssh.ClientConfig{
		User:            h.effectiveUser(),
		Auth:            auths,
		HostKeyCallback: m.hostKeyCallback(h),
		Timeout:         10 * time.Second,
	}, cleanup, nil
}

func (m *SSHManager) hostKeyCallback(h SSHHost) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if m.knownHosts != "" {
			if cb, err := knownhosts.New(m.knownHosts); err == nil {
				err = cb(hostname, remote, key)
				if err == nil {
					return nil
				}
				var keyErr *knownhosts.KeyError
				if errors.As(err, &keyErr) && len(keyErr.Want) > 0 {
					return fmt.Errorf("SSH host key mismatch for %s (possible MITM; check %s)", hostname, m.knownHosts)
				}
			}
		}
		return &UnknownHostKeyError{
			Host:          h.Name,
			Addr:          knownhosts.Normalize(hostname),
			KeyType:       key.Type(),
			Fingerprint:   ssh.FingerprintSHA256(key),
			AuthorizedKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		}
	}
}

// TrustHostKey appends an accepted host key to known_hosts (TOFU).
func (m *SSHManager) TrustHostKey(addr, authorizedKey string) error {
	if m.knownHosts == "" {
		return errors.New("known_hosts path unavailable")
	}
	addr = strings.TrimSpace(addr)
	authorizedKey = strings.TrimSpace(authorizedKey)
	if addr == "" || authorizedKey == "" {
		return errors.New("addr and authorized_key are required")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(m.knownHosts), 0o700); err != nil {
		return err
	}
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, pub) + "\n"
	f, err := os.OpenFile(m.knownHosts, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.WriteString(line)
	return err
}

func (m *SSHManager) effectiveAgentSocket(hostOverride string) string {
	ov := strings.TrimSpace(hostOverride)
	if strings.EqualFold(ov, "none") {
		return ""
	}
	if ov != "" {
		return expandTilde(ov)
	}
	mode, custom := "auto", ""
	if m.getAgentConf != nil {
		mode, custom = m.getAgentConf()
	}
	return resolveSSHAgentSocket(mode, custom)
}

func resolveSSHAgentSocket(mode, custom string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "none":
		return ""
	case "1password":
		return onePasswordAgentSocket()
	case "custom":
		return expandTilde(strings.TrimSpace(custom))
	default: // "auto"
		return defaultSystemSSHAgentSocket()
	}
}

func onePasswordAgentSocket() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Group Containers", "2BUA8C4S2C.com.1password", "t", "agent.sock")
	}
	return filepath.Join(home, ".1password", "agent.sock")
}

// detectSSHAgents returns selectable SSH agent options for this machine.
// Third-party agents are only listed when their socket exists on this machine
// (or when already selected, so a temporarily stopped agent stays visible as
// "missing" instead of vanishing).
func detectSSHAgents(curMode, curCustom string) []SSHAgentOption {
	sysSock := defaultSystemSSHAgentSocket()
	sysLabel := "System SSH Agent (SSH_AUTH_SOCK)"
	if runtime.GOOS == "windows" {
		sysLabel = "Windows OpenSSH Agent (openssh-ssh-agent)"
	}

	opts := []SSHAgentOption{
		{Mode: "auto", Label: sysLabel, Socket: sysSock, Available: sshAgentSocketExists(sysSock)},
	}

	if runtime.GOOS != "windows" {
		opSock := onePasswordAgentSocket()
		opAvail := sshAgentSocketExists(opSock)
		if opAvail || curMode == "1password" {
			opts = append(opts, SSHAgentOption{
				Mode:      "1password",
				Label:     "1Password SSH Agent",
				Socket:    opSock,
				Available: opAvail,
			})
		}

		home, _ := os.UserHomeDir()
		xdgRun := os.Getenv("XDG_RUNTIME_DIR")

		type agentCandidate struct {
			label string
			paths []string
		}
		var candidates []agentCandidate
		if runtime.GOOS == "darwin" && home != "" {
			candidates = append(candidates,
				agentCandidate{
					label: "Secretive SSH Agent",
					paths: []string{filepath.Join(home, "Library", "Containers", "com.maxgoedjen.Secretive.SecretAgent", "Data", "socket.ssh")},
				},
				agentCandidate{
					label: "Bitwarden SSH Agent",
					paths: []string{
						filepath.Join(home, "Library", "Containers", "com.bitwarden.desktop", "Data", ".bitwarden-ssh-agent.sock"),
						filepath.Join(home, ".bitwarden-ssh-agent.sock"),
					},
				},
			)
		} else if home != "" {
			candidates = append(candidates,
				agentCandidate{
					label: "Bitwarden SSH Agent",
					paths: []string{filepath.Join(home, ".bitwarden-ssh-agent.sock")},
				},
			)
		}
		var gpgPaths []string
		if xdgRun != "" {
			gpgPaths = append(gpgPaths, filepath.Join(xdgRun, "gnupg", "S.gpg-agent.ssh"))
		}
		if home != "" {
			gpgPaths = append(gpgPaths, filepath.Join(home, ".gnupg", "S.gpg-agent.ssh"))
		}
		candidates = append(candidates, agentCandidate{label: "GPG Agent (SSH / YubiKey)", paths: gpgPaths})

		if runtime.GOOS == "linux" && xdgRun != "" {
			candidates = append(candidates, agentCandidate{
				label: "GNOME Keyring / GCR SSH Agent",
				paths: []string{
					filepath.Join(xdgRun, "gcr", "ssh"),
					filepath.Join(xdgRun, "keyring", "ssh"),
				},
			})
		}

		for _, c := range candidates {
			for _, p := range c.paths {
				if p == "" {
					continue
				}
				avail := sshAgentSocketExists(p)
				if avail || (curMode == "custom" && curCustom == p) {
					opts = append(opts, SSHAgentOption{
						Mode:      "custom",
						Label:     c.label,
						Socket:    p,
						Available: avail,
					})
					break
				}
			}
		}
	}

	opts = append(opts,
		SSHAgentOption{Mode: "custom", Label: "Custom Socket Path…", Socket: curCustom, Available: sshAgentSocketExists(curCustom)},
		SSHAgentOption{Mode: "none", Label: "No Agent (Identity Files Only)", Available: true},
	)
	return opts
}

// parseSSHConfigFile parses an OpenSSH config file (and 1-level Include globs)
// for opt-in host import. Wildcard-only Host patterns (like `*`) are skipped.
func parseSSHConfigFile(path string) ([]SSHHost, error) {
	return parseSSHConfigDepth(path, 0)
}

func parseSSHConfigDepth(path string, depth int) ([]SSHHost, error) {
	if depth > 2 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var out []SSHHost
	var current []*SSHHost
	flush := func() {
		for _, h := range current {
			if h.Hostname == "" {
				h.Hostname = h.Name
			}
			if h.Port == 0 {
				h.Port = 22
			}
			out = append(out, *h)
		}
		current = nil
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Split key and value on whitespace or '='.
		key, val, ok := splitSSHConfigLine(line)
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "include":
			for _, pattern := range strings.Fields(val) {
				p := expandTilde(pattern)
				if !filepath.IsAbs(p) {
					p = filepath.Join(filepath.Dir(path), p)
				}
				matches, _ := filepath.Glob(p)
				for _, m := range matches {
					if sub, err := parseSSHConfigDepth(m, depth+1); err == nil {
						out = append(out, sub...)
					}
				}
			}
		case "host":
			flush()
			for _, alias := range strings.Fields(val) {
				if strings.ContainsAny(alias, "*?!") {
					continue
				}
				current = append(current, &SSHHost{Name: alias, Port: 22})
			}
		case "hostname":
			for _, h := range current {
				if h.Hostname == "" {
					h.Hostname = val
				}
			}
		case "user":
			for _, h := range current {
				if h.User == "" {
					h.User = val
				}
			}
		case "port":
			if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
				for _, h := range current {
					if h.Port == 22 {
						h.Port = p
					}
				}
			}
		case "identityfile":
			for _, h := range current {
				if h.IdentityFile == "" {
					h.IdentityFile = val
				}
			}
		case "proxyjump":
			for _, h := range current {
				if h.ProxyJump == "" {
					h.ProxyJump = val
				}
			}
		}
	}
	flush()
	return out, nil
}

func splitSSHConfigLine(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' || line[i] == '\t' || line[i] == '=' {
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(strings.TrimLeft(line[i:], " \t="))
			v = strings.Trim(v, `"`)
			return k, v, k != "" && v != ""
		}
	}
	return "", "", false
}

func expandTilde(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

func normalizeSSHTags(tags []string) []string {
	seen := make(map[string]struct{}, len(tags))
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		for _, part := range strings.Split(raw, ",") {
			t := strings.TrimSpace(strings.TrimPrefix(part, "@"))
			if t == "" {
				continue
			}
			low := strings.ToLower(t)
			if _, dup := seen[low]; dup {
				continue
			}
			seen[low] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

// sshPTYConn wraps an *ssh.Session's stdin/stdout/stderr as an io.ReadWriteCloser.
type sshPTYConn struct {
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader
}

func (c *sshPTYConn) Read(p []byte) (int, error)  { return c.stdout.Read(p) }
func (c *sshPTYConn) Write(p []byte) (int, error) { return c.stdin.Write(p) }
func (c *sshPTYConn) Close() error {
	_ = c.stdin.Close()
	return c.sess.Close()
}

// startDirectSSHShell opens an interactive PTY shell over a pooled Direct SSH
// client, honoring an optional initial working directory.
func startDirectSSHShell(cli *ssh.Client, cols, rows uint32, cwd string) (*localShell, error) {
	sess, err := cli.NewSession()
	if err != nil {
		return nil, fmt.Errorf("new ssh session: %w", err)
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", int(rows), int(cols), modes); err != nil {
		_ = sess.Close()
		return nil, fmt.Errorf("request pty: %w", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	if cwd != "" {
		quoted := "'" + strings.ReplaceAll(cwd, "'", `'\''`) + "'"
		cmd := fmt.Sprintf("cd %s 2>/dev/null; exec \"${SHELL:-/bin/sh}\" -l", quoted)
		if err := sess.Start(cmd); err != nil {
			_ = sess.Close()
			return nil, fmt.Errorf("start ssh shell: %w", err)
		}
	} else {
		if err := sess.Shell(); err != nil {
			_ = sess.Close()
			return nil, fmt.Errorf("start ssh shell: %w", err)
		}
	}
	return &localShell{
		io:     &sshPTYConn{sess: sess, stdin: stdin, stdout: stdout},
		resize: func(c, r uint32) error { return sess.WindowChange(int(r), int(c)) },
		wait:   sess.Wait,
	}, nil
}

// sshDialContext adapts ssh.Client.Dial for socks5.Config.Dial.
func sshDialContext(cli *ssh.Client) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		return cli.Dial(network, addr)
	}
}

// SSHAgentKeyInfo describes a public key currently offered by the selected SSH agent.
type SSHAgentKeyInfo struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment"`
}

// ListAgentKeys queries the resolved SSH agent socket and returns the loaded public keys.
func (m *SSHManager) ListAgentKeys(mode, custom string) ([]SSHAgentKeyInfo, string, error) {
	sock := resolveSSHAgentSocket(mode, custom)
	if sock == "" {
		return []SSHAgentKeyInfo{}, "", nil
	}
	conn, err := dialSSHAgent(sock)
	if err != nil {
		return nil, sock, err
	}
	defer func() { _ = conn.Close() }()
	keys, err := agent.NewClient(conn).List()
	if err != nil {
		return nil, sock, err
	}
	out := make([]SSHAgentKeyInfo, 0, len(keys))
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		fp := ""
		if err == nil {
			fp = ssh.FingerprintSHA256(pub)
		}
		out = append(out, SSHAgentKeyInfo{
			Type:        strings.TrimPrefix(k.Format, "ssh-"),
			Fingerprint: fp,
			Comment:     k.Comment,
		})
	}
	return out, sock, nil
}

// TestHost dials an SSHHost without caching it in the pool and returns the
// handshake latency in milliseconds.
func (m *SSHManager) TestHost(h SSHHost) (int64, error) {
	if strings.TrimSpace(h.Hostname) == "" {
		return 0, errors.New("hostname is required")
	}
	if h.Port <= 0 {
		h.Port = 22
	}
	start := time.Now()
	cli, err := m.dialHost(h, 0)
	if err != nil {
		return 0, err
	}
	_ = cli.Close()
	return time.Since(start).Milliseconds(), nil
}
