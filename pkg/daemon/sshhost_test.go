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

func TestSSHManager_HostCertificateVerificationAndTOFU(t *testing.T) {
	dir := t.TempDir()
	userKH := filepath.Join(dir, "known_hosts")
	sysKH := filepath.Join(dir, "ssh_known_hosts")

	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caPriv)
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)

	cert := &ssh.Certificate{
		Key:             hostSigner.PublicKey(),
		Serial:          1,
		CertType:        ssh.HostCert,
		KeyId:           "claude-host-cert",
		ValidPrincipals: []string{"claude.example.com"},
		ValidAfter:      0,
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}

	h := SSHHost{Name: "claude", Hostname: "claude.example.com", Port: 22}
	addr := &net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 22}

	// 1. Without @cert-authority, TOFU returns UnknownHostKeyError with the
	// underlying host key, and TrustHostKey makes subsequent verification succeed.
	m := &SSHManager{knownHosts: userKH, extraKnownHosts: []string{sysKH}}
	cb := m.hostKeyCallback(h)
	err := cb("claude.example.com:22", addr, cert)
	var unk *UnknownHostKeyError
	if !errors.As(err, &unk) {
		t.Fatalf("expected UnknownHostKeyError for untrusted cert, got %v", err)
	}
	if unk.KeyType != hostSigner.PublicKey().Type() {
		t.Fatalf("expected underlying key type %s, got %s", hostSigner.PublicKey().Type(), unk.KeyType)
	}
	if err := m.TrustHostKey(unk.Addr, unk.AuthorizedKey); err != nil {
		t.Fatalf("TrustHostKey: %v", err)
	}
	if err := cb("claude.example.com:22", addr, cert); err != nil {
		t.Fatalf("expected cert to verify after TOFU trust of underlying key, got %v", err)
	}

	// 2. With @cert-authority in system ssh_known_hosts (and empty user known_hosts),
	// the host certificate verifies automatically without any TOFU prompt.
	caLine := "@cert-authority *.example.com " + string(ssh.MarshalAuthorizedKey(caSigner.PublicKey()))
	if err := os.WriteFile(sysKH, []byte(caLine), 0o644); err != nil {
		t.Fatalf("write sysKH: %v", err)
	}
	m2 := &SSHManager{knownHosts: filepath.Join(dir, "empty_known_hosts"), extraKnownHosts: []string{sysKH}}
	if err := m2.hostKeyCallback(h)("claude.example.com:22", addr, cert); err != nil {
		t.Fatalf("expected cert to verify via @cert-authority in system known_hosts, got %v", err)
	}

	// 3. A malformed/unsupported line in known_hosts must not break valid lines.
	noisyKH := filepath.Join(dir, "noisy_known_hosts")
	noisyContent := "bad-host unsupported-key-type not-valid-base64!!!\n" + caLine
	if err := os.WriteFile(noisyKH, []byte(noisyContent), 0o600); err != nil {
		t.Fatalf("write noisyKH: %v", err)
	}
	m3 := &SSHManager{knownHosts: noisyKH}
	if err := m3.hostKeyCallback(h)("claude.example.com:22", addr, cert); err != nil {
		t.Fatalf("expected cert to verify despite malformed line in known_hosts, got %v", err)
	}

	// 4. preferredHostKeyAlgos prioritizes key algorithms already in known_hosts
	// and ignores @cert-authority wildcard entries.
	algos := m.preferredHostKeyAlgos("claude.example.com:22")
	if len(algos) == 0 || algos[0] != ssh.KeyAlgoED25519 {
		t.Fatalf("preferredHostKeyAlgos = %v, want %s first", algos, ssh.KeyAlgoED25519)
	}
	if got := m.preferredHostKeyAlgos("unknown.example.com:22"); got != nil {
		t.Fatalf("preferredHostKeyAlgos(unknown) = %v, want nil", got)
	}

	// 5. A wildcard @cert-authority line in known_hosts must NOT cause a false
	// MITM mismatch when connecting to a host with a plain host key.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherPriv)
	err = m2.hostKeyCallback(SSHHost{Name: "other", Hostname: "other.example.com", Port: 22})("other.example.com:22", addr, otherSigner.PublicKey())
	if !errors.As(err, &unk) {
		t.Fatalf("expected UnknownHostKeyError (not MITM mismatch) when only @cert-authority matches, got %v", err)
	}

	// 6. A @revoked entry in known_hosts must be hard-rejected (never downgraded
	// to UnknownHostKeyError / TOFU), for both plain keys and certificates.
	revKH := filepath.Join(dir, "revoked_known_hosts")
	revLine := "@revoked * " + string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))
	if err := os.WriteFile(revKH, []byte(revLine), 0o600); err != nil {
		t.Fatalf("write revKH: %v", err)
	}
	mRev := &SSHManager{knownHosts: revKH}
	if err := mRev.hostKeyCallback(h)("claude.example.com:22", addr, hostSigner.PublicKey()); err == nil || errors.As(err, &unk) {
		t.Fatalf("expected hard revocation error for revoked plain key, got %v", err)
	}
	if err := mRev.hostKeyCallback(h)("claude.example.com:22", addr, cert); err == nil || errors.As(err, &unk) {
		t.Fatalf("expected hard revocation error for cert with revoked host key, got %v", err)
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

func TestSSHManager_EncryptedIdentityFileUnlock(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)

	// Unencrypted key.
	plainBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	plainPath := filepath.Join(dir, "id_plain")
	if err := os.WriteFile(plainPath, pem.EncodeToMemory(plainBlock), 0o600); err != nil {
		t.Fatalf("WriteFile plain: %v", err)
	}

	// Passphrase-protected key.
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("s3cr3t!"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	encPath := filepath.Join(dir, "id_enc")
	if err := os.WriteFile(encPath, pem.EncodeToMemory(encBlock), 0o600); err != nil {
		t.Fatalf("WriteFile enc: %v", err)
	}

	m := &SSHManager{getAgentConf: func() (string, string) { return "none", "" }}

	enc, unlocked, err := m.CheckKeyStatus(plainPath)
	if err != nil || enc || !unlocked {
		t.Fatalf("CheckKeyStatus(plain) = (%v, %v, %v), want (false, true, nil)", enc, unlocked, err)
	}

	enc, unlocked, err = m.CheckKeyStatus(encPath)
	if err != nil || !enc || unlocked {
		t.Fatalf("CheckKeyStatus(enc) = (%v, %v, %v), want (true, false, nil)", enc, unlocked, err)
	}

	// clientConfig must return PassphraseRequiredError while locked.
	_, _, err = m.clientConfig(SSHHost{Name: "k", Hostname: "127.0.0.1", IdentityFile: encPath, AgentSocket: "none"})
	var passErr *PassphraseRequiredError
	if !errors.As(err, &passErr) || passErr.KeyPath != encPath {
		t.Fatalf("expected PassphraseRequiredError for %s, got %v", encPath, err)
	}

	// Wrong passphrase fails.
	if err := m.UnlockKey(encPath, "wrong"); err == nil {
		t.Fatal("expected UnlockKey with wrong passphrase to fail")
	}

	// Correct passphrase unlocks and caches signer in memory.
	if err := m.UnlockKey(encPath, "s3cr3t!"); err != nil {
		t.Fatalf("UnlockKey with right passphrase failed: %v", err)
	}

	enc, unlocked, err = m.CheckKeyStatus(encPath)
	if err != nil || !enc || !unlocked {
		t.Fatalf("CheckKeyStatus(enc after unlock) = (%v, %v, %v), want (true, true, nil)", enc, unlocked, err)
	}

	cfg, cleanup, err := m.clientConfig(SSHHost{Name: "k", Hostname: "127.0.0.1", IdentityFile: encPath, AgentSocket: "none"})
	if err != nil {
		t.Fatalf("clientConfig after unlock failed: %v", err)
	}
	if cleanup != nil {
		cleanup()
	}
	if len(cfg.Auth) != 1 {
		t.Fatalf("len(cfg.Auth) = %d, want 1", len(cfg.Auth))
	}

	// LockKey removes the cached signer so it requires passphrase again.
	m.LockKey(encPath)
	enc, unlocked, err = m.CheckKeyStatus(encPath)
	if err != nil || !enc || unlocked {
		t.Fatalf("CheckKeyStatus(enc after lock) = (%v, %v, %v), want (true, false, nil)", enc, unlocked, err)
	}

	// Re-unlock, then overwrite key file on disk -> cache must invalidate.
	if err := m.UnlockKey(encPath, "s3cr3t!"); err != nil {
		t.Fatalf("re-UnlockKey: %v", err)
	}
	_, priv2, _ := ed25519.GenerateKey(rand.Reader)
	encBlock2, err := ssh.MarshalPrivateKeyWithPassphrase(priv2, "changed", []byte("new-pass"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase 2: %v", err)
	}
	if err := os.WriteFile(encPath, pem.EncodeToMemory(encBlock2), 0o600); err != nil {
		t.Fatalf("overwrite enc: %v", err)
	}
	enc, unlocked, err = m.CheckKeyStatus(encPath)
	if err != nil || !enc || unlocked {
		t.Fatalf("CheckKeyStatus(after disk overwrite) = (%v, %v, %v), want (true, false, nil)", enc, unlocked, err)
	}

	// Oversized file (>64 KiB) is rejected cleanly.
	bigPath := filepath.Join(dir, "huge.key")
	if err := os.WriteFile(bigPath, make([]byte, maxSSHKeyFileBytes+1), 0o600); err != nil {
		t.Fatalf("WriteFile big: %v", err)
	}
	if _, _, err := m.CheckKeyStatus(bigPath); err == nil {
		t.Fatal("expected CheckKeyStatus on oversized file to fail")
	}

	// Non-regular path (directory) is rejected cleanly.
	if _, _, err := m.CheckKeyStatus(dir); err == nil {
		t.Fatal("expected CheckKeyStatus on directory to fail")
	}

	// CloseAll clears cached unlocked signers from memory.
	if err := m.UnlockKey(encPath, "new-pass"); err != nil {
		t.Fatalf("UnlockKey(new-pass): %v", err)
	}
	m.CloseAll()
	enc, unlocked, err = m.CheckKeyStatus(encPath)
	if err != nil || !enc || unlocked {
		t.Fatalf("CheckKeyStatus(after CloseAll) = (%v, %v, %v), want (true, false, nil)", enc, unlocked, err)
	}
}
