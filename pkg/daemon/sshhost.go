package daemon

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/x509"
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

// PassphraseRequiredError is returned when an SSH identity file is encrypted
// and has not yet been unlocked in memory so the UI can prompt for its passphrase.
type PassphraseRequiredError struct {
	KeyPath string `json:"key_path"`
}

func (e *PassphraseRequiredError) Error() string {
	return fmt.Sprintf("passphrase required for SSH identity file %s", e.KeyPath)
}

// maxSSHKeyFileBytes caps reads of SSH private key files so accidentally
// selecting a huge file cannot exhaust memory.
const maxSSHKeyFileBytes = 64 << 10 // 64 KiB

type unlockedKeyEntry struct {
	signer  ssh.Signer
	modTime time.Time
	size    int64
}

// SSHManager manages explicitly saved Direct SSH hosts and their pooled
// *ssh.Client connections.
type SSHManager struct {
	mu              sync.Mutex
	hosts           []SSHHost
	nextID          int64
	conns           map[int64]*ssh.Client
	unlockedKeys    map[string]unlockedKeyEntry // cleaned expanded key path -> decrypted signer (in-memory only)
	storePath       string
	knownHosts      string
	extraKnownHosts []string // additional read-only known_hosts files (e.g. ~/.ssh/known_hosts2, /etc/ssh/ssh_known_hosts)
	getAgentConf    func() (mode, customSock string)
}

func newSSHManager(getAgentConf func() (mode, customSock string)) *SSHManager {
	dir := filepath.Dir(settingsFile())
	home, _ := os.UserHomeDir()
	kh := ""
	var extra []string
	if home != "" {
		kh = filepath.Join(home, ".ssh", "known_hosts")
		extra = append(extra, filepath.Join(home, ".ssh", "known_hosts2"))
	}
	if runtime.GOOS != "windows" {
		extra = append(extra, "/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2")
	} else if pd := os.Getenv("ProgramData"); pd != "" {
		extra = append(extra, filepath.Join(pd, "ssh", "ssh_known_hosts"))
	}
	m := &SSHManager{
		conns:           make(map[int64]*ssh.Client),
		unlockedKeys:    make(map[string]unlockedKeyEntry),
		storePath:       filepath.Join(dir, "ssh_hosts.json"),
		knownHosts:      kh,
		extraKnownHosts: extra,
		getAgentConf:    getAgentConf,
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

// CloseAll tears down every pooled SSH client and clears unlocked keys (called on shutdown).
func (m *SSHManager) CloseAll() {
	m.mu.Lock()
	conns := m.conns
	m.conns = make(map[int64]*ssh.Client)
	clear(m.unlockedKeys)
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

	// 2. Explicit IdentityFile or default keys.
	var keyFiles []string
	explicitKey := h.IdentityFile != ""
	if explicitKey {
		keyFiles = append(keyFiles, cleanKeyPath(h.IdentityFile))
	} else if home, err := os.UserHomeDir(); err == nil {
		for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			keyFiles = append(keyFiles, filepath.Join(home, ".ssh", name))
		}
	}
	var signers []ssh.Signer
	var lockedKey string
	for _, kf := range keyFiles {
		info, err := os.Stat(kf)
		if err != nil {
			if explicitKey {
				if cleanup != nil {
					cleanup()
				}
				return nil, nil, fmt.Errorf("read identity file %s: %w", h.IdentityFile, err)
			}
			continue
		}
		if signer, ok := m.unlockedSigner(kf, info.ModTime(), info.Size()); ok {
			signers = append(signers, signer)
			continue
		}
		raw, _, _, err := readSSHKeyFile(kf)
		if err != nil {
			if explicitKey {
				if cleanup != nil {
					cleanup()
				}
				return nil, nil, fmt.Errorf("read identity file %s: %w", h.IdentityFile, err)
			}
			continue
		}
		signer, err := ssh.ParsePrivateKey(raw)
		clear(raw)
		if err == nil {
			signers = append(signers, signer)
			continue
		}
		var passErr *ssh.PassphraseMissingError
		if errors.As(err, &passErr) {
			if explicitKey {
				if cleanup != nil {
					cleanup()
				}
				return nil, nil, &PassphraseRequiredError{KeyPath: h.IdentityFile}
			}
			if lockedKey == "" {
				lockedKey = kf
			}
			continue
		}
		if explicitKey {
			if cleanup != nil {
				cleanup()
			}
			return nil, nil, fmt.Errorf("parse identity file %s: %w", h.IdentityFile, err)
		}
	}
	if len(signers) > 0 {
		auths = append(auths, ssh.PublicKeys(signers...))
	}

	if len(auths) == 0 {
		if cleanup != nil {
			cleanup()
		}
		if lockedKey != "" {
			return nil, nil, &PassphraseRequiredError{KeyPath: lockedKey}
		}
		return nil, nil, errors.New("no SSH auth available (configure an SSH agent or IdentityFile)")
	}

	return &ssh.ClientConfig{
		User:              h.effectiveUser(),
		Auth:              auths,
		HostKeyCallback:   m.hostKeyCallback(h),
		HostKeyAlgorithms: m.preferredHostKeyAlgos(h.addr()),
		Timeout:           10 * time.Second,
	}, cleanup, nil
}

// dummyProbeKey is a valid, unmatchable public key used solely to query
// knownhosts callbacks for which key algorithms are already recorded for a host.
var dummyProbeKey, _ = ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))

// defaultHostKeyAlgos mirrors golang.org/x/crypto/ssh's default preference
// order for fallback when a host has known_hosts entries.
var defaultHostKeyAlgos = []string{
	ssh.CertAlgoED25519v01,
	ssh.CertAlgoSKED25519v01,
	ssh.CertAlgoRSASHA512v01,
	ssh.CertAlgoRSASHA256v01,
	ssh.CertAlgoECDSA256v01,
	ssh.CertAlgoECDSA384v01,
	ssh.CertAlgoECDSA521v01,
	ssh.CertAlgoSKECDSA256v01,
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoSKED25519,
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoSKECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSA,
}

// preferredHostKeyAlgos inspects known_hosts for addr and returns a
// HostKeyAlgorithms list that prioritizes algorithms already recorded for that
// host (matching OpenSSH's behavior so a server offering multiple key types or
// host certificates negotiates the key type present in known_hosts).
// Returns nil when no explicit host keys are recorded for addr.
func (m *SSHManager) preferredHostKeyAlgos(addr string) []string {
	if dummyProbeKey == nil || addr == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var pref []string
	add := func(algo string) {
		if _, ok := seen[algo]; ok {
			return
		}
		seen[algo] = struct{}{}
		pref = append(pref, algo)
	}

	dummyRemote := &net.TCPAddr{}
	for _, khFile := range m.knownHostFiles() {
		_, cbPlain, err := loadKnownHostsCallbacks(khFile)
		if err != nil || cbPlain == nil {
			continue
		}
		err = cbPlain(addr, dummyRemote, dummyProbeKey)
		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) || len(keyErr.Want) == 0 {
			continue
		}
		for _, want := range keyErr.Want {
			if want.Key == nil {
				continue
			}
			kt := want.Key.Type()
			if kt == ssh.KeyAlgoRSA {
				add(ssh.KeyAlgoRSASHA512)
				add(ssh.KeyAlgoRSASHA256)
				add(ssh.KeyAlgoRSA)
			} else {
				add(kt)
			}
		}
	}
	if len(pref) == 0 {
		return nil
	}
	for _, algo := range defaultHostKeyAlgos {
		add(algo)
	}
	return pref
}

func (m *SSHManager) knownHostFiles() []string {
	files := make([]string, 0, 1+len(m.extraKnownHosts))
	if m.knownHosts != "" {
		files = append(files, m.knownHosts)
	}
	files = append(files, m.extraKnownHosts...)
	return files
}

func (m *SSHManager) hostKeyCallback(h SSHHost) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		cert, isCert := key.(*ssh.Certificate)
		for _, khFile := range m.knownHostFiles() {
			cbAll, cbPlain, err := loadKnownHostsCallbacks(khFile)
			if err != nil {
				continue
			}
			if isCert {
				// 1. For OpenSSH host certificates, verify against @cert-authority
				// entries first (cbAll).
				if cbAll != nil {
					if err := cbAll(hostname, remote, key); err == nil {
						return nil
					} else {
						var revErr *knownhosts.RevokedError
						if errors.As(err, &revErr) {
							return fmt.Errorf("SSH host key is revoked for %s (check %s)", hostname, khFile)
						}
					}
				}
				// 2. If no @cert-authority matched, fall back to checking the
				// certificate's underlying host public key against plain
				// known_hosts entries (cbPlain, excluding @cert-authority lines
				// so wildcard CAs never cause false MITM mismatches).
				if cbPlain != nil && cert.Key != nil {
					if err := cbPlain(hostname, remote, cert.Key); err == nil {
						return nil
					} else {
						var revErr *knownhosts.RevokedError
						if errors.As(err, &revErr) {
							return fmt.Errorf("SSH host key is revoked for %s (check %s)", hostname, khFile)
						}
						var keyErr *knownhosts.KeyError
						if errors.As(err, &keyErr) && len(keyErr.Want) > 0 {
							return fmt.Errorf("SSH host key mismatch for %s (possible MITM; check %s)", hostname, khFile)
						}
					}
				}
			} else if cbPlain != nil {
				// Plain host key: check against non-@cert-authority entries.
				if err := cbPlain(hostname, remote, key); err == nil {
					return nil
				} else {
					var revErr *knownhosts.RevokedError
					if errors.As(err, &revErr) {
						return fmt.Errorf("SSH host key is revoked for %s (check %s)", hostname, khFile)
					}
					var keyErr *knownhosts.KeyError
					if errors.As(err, &keyErr) && len(keyErr.Want) > 0 {
						return fmt.Errorf("SSH host key mismatch for %s (possible MITM; check %s)", hostname, khFile)
					}
				}
			}
		}
		trustKey := key
		if isCert && cert.Key != nil {
			trustKey = cert.Key
		}
		return &UnknownHostKeyError{
			Host:          h.Name,
			Addr:          knownhosts.Normalize(hostname),
			KeyType:       trustKey.Type(),
			Fingerprint:   ssh.FingerprintSHA256(trustKey),
			AuthorizedKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(trustKey))),
		}
	}
}

// loadKnownHostsCallbacks returns two callbacks for a known_hosts file:
//   - cbAll:   all valid lines (including @cert-authority), used to verify host
//              certificates.
//   - cbPlain: all valid lines EXCEPT @cert-authority, used for plain host keys
//              and HostKeyAlgorithms lookup. This works around a known bug in
//              x/crypto/ssh/knownhosts where @cert-authority lines (e.g.
//              "@cert-authority * ...") are matched by plain host-key checks
//              and cause false MITM mismatches.
//
// Malformed or unsupported lines are skipped (matching OpenSSH behavior).
func loadKnownHostsCallbacks(path string) (cbAll, cbPlain ssh.HostKeyCallback, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	hasCertAuth := strings.Contains(string(raw), "@cert-authority")
	if !hasCertAuth {
		if cb, err := knownhosts.New(path); err == nil {
			return cb, cb, nil
		}
	}

	var allLines, plainLines []string
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		marker, _, _, _, _, pErr := ssh.ParseKnownHosts([]byte(line + "\n"))
		if pErr != nil {
			continue
		}
		allLines = append(allLines, line)
		if marker != "cert-authority" {
			plainLines = append(plainLines, line)
		}
	}
	if len(allLines) == 0 {
		return nil, nil, errors.New("no valid entries in known_hosts")
	}
	cbAll, err = knownhostsFromLines(allLines)
	if err != nil {
		return nil, nil, err
	}
	if len(plainLines) == len(allLines) {
		return cbAll, cbAll, nil
	}
	if len(plainLines) > 0 {
		cbPlain, _ = knownhostsFromLines(plainLines)
	}
	return cbAll, cbPlain, nil
}

func knownhostsFromLines(lines []string) (ssh.HostKeyCallback, error) {
	tmp, err := os.CreateTemp("", "slider-kh-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	for _, line := range lines {
		if _, err := tmp.WriteString(line + "\n"); err != nil {
			_ = tmp.Close()
			return nil, err
		}
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	return knownhosts.New(tmpPath)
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

func cleanKeyPath(path string) string {
	return filepath.Clean(expandTilde(strings.TrimSpace(path)))
}

func readSSHKeyFile(cleanedPath string) ([]byte, time.Time, int64, error) {
	f, err := os.Open(cleanedPath)
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, time.Time{}, 0, errors.New("identity file path must be a regular file")
	}
	if info.Size() > maxSSHKeyFileBytes {
		return nil, time.Time{}, 0, errors.New("identity file is too large to be an SSH private key")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSSHKeyFileBytes+1))
	if err != nil {
		return nil, time.Time{}, 0, err
	}
	if len(raw) > maxSSHKeyFileBytes {
		clear(raw)
		return nil, time.Time{}, 0, errors.New("identity file is too large to be an SSH private key")
	}
	return raw, info.ModTime(), info.Size(), nil
}

func (m *SSHManager) unlockedSigner(cleanedPath string, modTime time.Time, size int64) (ssh.Signer, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unlockedKeys == nil {
		return nil, false
	}
	entry, ok := m.unlockedKeys[cleanedPath]
	if !ok {
		return nil, false
	}
	if !entry.modTime.Equal(modTime) || entry.size != size {
		delete(m.unlockedKeys, cleanedPath)
		return nil, false
	}
	return entry.signer, true
}

// CheckKeyStatus inspects an SSH identity file and reports whether it is
// encrypted with a passphrase and whether it is currently unlocked in memory.
func (m *SSHManager) CheckKeyStatus(path string) (encrypted bool, unlocked bool, err error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return false, false, errors.New("identity file path is required")
	}
	cleaned := cleanKeyPath(trimmed)
	raw, modTime, size, err := readSSHKeyFile(cleaned)
	if err != nil {
		return false, false, err
	}
	defer clear(raw)
	if _, err := ssh.ParsePrivateKey(raw); err == nil {
		return false, true, nil
	} else {
		var passErr *ssh.PassphraseMissingError
		if errors.As(err, &passErr) {
			_, ok := m.unlockedSigner(cleaned, modTime, size)
			return true, ok, nil
		}
		return false, false, fmt.Errorf("invalid SSH private key: %w", err)
	}
}

// UnlockKey decrypts a passphrase-protected SSH private key and caches the
// resulting ssh.Signer in memory for the lifetime of the daemon process.
// The passphrase is never persisted to disk.
func (m *SSHManager) UnlockKey(path, passphrase string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return errors.New("identity file path is required")
	}
	cleaned := cleanKeyPath(trimmed)
	raw, modTime, size, err := readSSHKeyFile(cleaned)
	if err != nil {
		return err
	}
	defer clear(raw)
	if _, err := ssh.ParsePrivateKey(raw); err == nil {
		return nil
	}
	passBytes := []byte(passphrase)
	defer clear(passBytes)
	signer, err := ssh.ParsePrivateKeyWithPassphrase(raw, passBytes)
	if err != nil {
		if errors.Is(err, x509.IncorrectPasswordError) {
			return errors.New("incorrect passphrase")
		}
		return fmt.Errorf("unlock SSH key: %w", err)
	}
	m.mu.Lock()
	if m.unlockedKeys == nil {
		m.unlockedKeys = make(map[string]unlockedKeyEntry)
	}
	m.unlockedKeys[cleaned] = unlockedKeyEntry{
		signer:  signer,
		modTime: modTime,
		size:    size,
	}
	m.mu.Unlock()
	return nil
}

// LockKey removes a decrypted key from memory (or all keys when path is empty).
func (m *SSHManager) LockKey(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unlockedKeys == nil {
		return
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		clear(m.unlockedKeys)
		return
	}
	delete(m.unlockedKeys, cleanKeyPath(trimmed))
}
