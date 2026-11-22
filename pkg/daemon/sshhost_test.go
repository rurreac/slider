package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseSSHConfigFile(t *testing.T) {
	dir := t.TempDir()
	inc := filepath.Join(dir, "extra.conf")
	if err := os.WriteFile(inc, []byte(`
Host db-prod
  HostName 10.0.2.5
  User postgres
  Port 2222
  ProxyJump bastion
`), 0o600); err != nil {
		t.Fatalf("write extra.conf: %v", err)
	}
	cfg := filepath.Join(dir, "config")
	if err := os.WriteFile(cfg, []byte(`
Include extra.conf

Host *
  ServerAliveInterval 60

Host bastion web-01
  HostName 192.168.1.10
  User ops
  IdentityFile ~/.ssh/id_ed25519
`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	hosts, err := parseSSHConfigFile(cfg)
	if err != nil {
		t.Fatalf("parseSSHConfigFile: %v", err)
	}
	if len(hosts) != 3 {
		t.Fatalf("len(hosts) = %d, want 3 (%+v)", len(hosts), hosts)
	}
	if hosts[0].Name != "db-prod" || hosts[0].Port != 2222 || hosts[0].ProxyJump != "bastion" {
		t.Fatalf("unexpected db-prod: %+v", hosts[0])
	}
	if hosts[1].Name != "bastion" || hosts[1].Hostname != "192.168.1.10" || hosts[1].User != "ops" {
		t.Fatalf("unexpected bastion: %+v", hosts[1])
	}
	if hosts[2].Name != "web-01" || hosts[2].Hostname != "192.168.1.10" {
		t.Fatalf("unexpected web-01: %+v", hosts[2])
	}
}

func TestSSHManager_CRUDAndPersistence(t *testing.T) {
	dir := t.TempDir()
	orig := settingsPathOverride
	settingsPathOverride = filepath.Join(dir, "settings.json")
	t.Cleanup(func() { settingsPathOverride = orig })

	m := newSSHManager(func() (string, string) { return "none", "" })
	h, err := m.Upsert(SSHHost{Name: "prod-1", Hostname: "10.0.0.1", User: "alice", Tags: []string{"@prod", "web,prod"}})
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if h.ID != 1 || h.Port != 22 || len(h.Tags) != 2 {
		t.Fatalf("unexpected saved host: %+v", h)
	}

	// Reload from disk.
	m2 := newSSHManager(func() (string, string) { return "none", "" })
	got, ok := m2.Get(1)
	if !ok || got.Name != "prod-1" || got.User != "alice" {
		t.Fatalf("reloaded host = (%+v, %v)", got, ok)
	}

	if err := m2.Delete(1); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if len(m2.List()) != 0 {
		t.Fatalf("expected empty list after delete")
	}
}

func TestSSHManager_KnownHostsTOFUAndMismatch(t *testing.T) {
	dir := t.TempDir()
	m := &SSHManager{knownHosts: filepath.Join(dir, "known_hosts")}

	_, priv1, _ := ed25519.GenerateKey(rand.Reader)
	signer1, _ := ssh.NewSignerFromKey(priv1)
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	signer2, _ := ssh.NewSignerFromKey(priv2)

	h := SSHHost{Name: "box", Hostname: "127.0.0.1", Port: 2222}
	cb := m.hostKeyCallback(h)
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222}

	// 1. Unknown host -> *UnknownHostKeyError
	err := cb("127.0.0.1:2222", addr, signer1.PublicKey())
	var unk *UnknownHostKeyError
	if !errors.As(err, &unk) {
		t.Fatalf("expected UnknownHostKeyError, got %v", err)
	}

	// 2. Trust host key -> succeeds on retry
	if err := m.TrustHostKey(unk.Addr, unk.AuthorizedKey); err != nil {
		t.Fatalf("TrustHostKey: %v", err)
	}
	if err := cb("127.0.0.1:2222", addr, signer1.PublicKey()); err != nil {
		t.Fatalf("expected trusted key to succeed, got %v", err)
	}

	// 3. Different key for same host -> hard mismatch error (NOT UnknownHostKeyError)
	err = cb("127.0.0.1:2222", addr, signer2.PublicKey())
	if err == nil || errors.As(err, &unk) {
		t.Fatalf("expected hard mismatch error, got %v", err)
	}
}

func TestResolveSSHAgentSocket(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "/tmp/test-agent.sock")
	if got := resolveSSHAgentSocket("auto", ""); got != "/tmp/test-agent.sock" {
		t.Fatalf("auto = %q, want /tmp/test-agent.sock", got)
	}
	if got := resolveSSHAgentSocket("none", "/tmp/x.sock"); got != "" {
		t.Fatalf("none = %q, want empty", got)
	}
	if got := resolveSSHAgentSocket("custom", "/tmp/custom.sock"); got != "/tmp/custom.sock" {
		t.Fatalf("custom = %q, want /tmp/custom.sock", got)
	}
	if got := resolveSSHAgentSocket("1password", ""); got == "" {
		t.Fatal("expected non-empty 1password default socket path")
	}

	// Verify IdentityFile parsing helper works with a fresh ed25519 PEM key.
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("WriteFile key: %v", err)
	}
	m := &SSHManager{getAgentConf: func() (string, string) { return "none", "" }}
	cfg, cleanup, err := m.clientConfig(SSHHost{Name: "k", Hostname: "127.0.0.1", IdentityFile: keyPath})
	if err != nil {
		t.Fatalf("clientConfig with IdentityFile: %v", err)
	}
	if cleanup != nil {
		cleanup()
	}
	if len(cfg.Auth) != 1 {
		t.Fatalf("len(cfg.Auth) = %d, want 1", len(cfg.Auth))
	}
}

func TestDetectSSHAgents_OnlyShowsDetectedOrSelected(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(fakeHome, "run"))
	t.Setenv("SSH_AUTH_SOCK", "")

	// With an empty HOME, 1Password should NOT be listed when mode is "auto".
	opts := detectSSHAgents("auto", "")
	for _, o := range opts {
		if o.Mode == "1password" {
			t.Fatalf("did not expect undetected 1password in options: %+v", opts)
		}
	}

	// If the user previously selected 1password, keep it listed with Available=false.
	optsSel := detectSSHAgents("1password", "")
	foundOP := false
	for _, o := range optsSel {
		if o.Mode == "1password" {
			foundOP = true
			if o.Available {
				t.Fatalf("expected 1password Available=false when socket missing")
			}
		}
	}
	if !foundOP {
		t.Fatalf("expected selected 1password to stay listed as missing")
	}

	// Create a fake Bitwarden socket and verify it is auto-discovered.
	bwSock := filepath.Join(fakeHome, ".bitwarden-ssh-agent.sock")
	if err := os.WriteFile(bwSock, nil, 0o600); err != nil {
		t.Fatalf("write fake bitwarden sock: %v", err)
	}
	optsBW := detectSSHAgents("auto", "")
	foundBW := false
	for _, o := range optsBW {
		if o.Socket == bwSock && o.Available {
			foundBW = true
		}
	}
	if !foundBW {
		t.Fatalf("expected detected Bitwarden agent in options: %+v", optsBW)
	}
}
