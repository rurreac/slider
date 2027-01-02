package scrypt

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestNewKeyPair(t *testing.T) {
	keyPair, err := NewKeyPair()
	if err != nil {
		t.Fatalf("Failed to generate P-384 key pair: %v", err)
	}
	if keyPair.PrivateKey == "" {
		t.Error("Private key is empty")
	}
	if keyPair.FingerPrint == "" {
		t.Error("Fingerprint is empty")
	}
	if !strings.HasPrefix(keyPair.SSHPublicKey, ssh.KeyAlgoECDSA384+" ") {
		t.Errorf("expected %s public key, got %q", ssh.KeyAlgoECDSA384, keyPair.SSHPublicKey)
	}
	signer, err := SignerFromKey(keyPair.PrivateKey)
	if err != nil {
		t.Fatalf("SignerFromKey failed for P-384 key: %v", err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoECDSA384 {
		t.Errorf("expected signer key type %s, got %s", ssh.KeyAlgoECDSA384, signer.PublicKey().Type())
	}
}

func TestNewEd25519KeyPair(t *testing.T) {
	// Test key generation
	keyPair, err := NewEd25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Verify key pair components
	if keyPair.PrivateKey == "" {
		t.Error("Private key is empty")
	}

	if keyPair.FingerPrint == "" {
		t.Error("Fingerprint is empty")
	}
}

func TestSignerFromKey(t *testing.T) {
	// Generate a key pair
	keyPair, err := NewEd25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Test creating a signer from the key
	signer, err := SignerFromKey(keyPair.PrivateKey)
	if err != nil {
		t.Fatalf("Failed to create signer from key: %v", err)
	}

	// Verify that the signer is valid
	if signer == nil {
		t.Error("Signer is nil")
	}

	// Test with invalid key
	_, err = SignerFromKey("invalid-key-data")
	if err == nil {
		t.Error("Expected error with invalid key data, got nil")
	}
}

func TestFingerprintGeneration(t *testing.T) {
	// Generate a key pair
	keyPair, err := NewEd25519KeyPair()
	if err != nil {
		t.Fatalf("Failed to generate key pair: %v", err)
	}

	// Create signer to get the public key
	signer, err := SignerFromKey(keyPair.PrivateKey)
	if err != nil {
		t.Fatalf("Failed to create signer from key: %v", err)
	}

	// Generate fingerprint from public key
	fingerprint, err := GenerateFingerprint(signer.PublicKey())
	if err != nil {
		t.Fatalf("Failed to generate fingerprint: %v", err)
	}

	// Verify fingerprint is not empty
	if fingerprint == "" {
		t.Error("Generated fingerprint is empty")
	}

	// Generate fingerprint again and verify it's consistent
	fingerprint2, err := GenerateFingerprint(signer.PublicKey())
	if err != nil {
		t.Fatalf("Failed to regenerate fingerprint: %v", err)
	}

	// Verify both fingerprints match
	if fingerprint != fingerprint2 {
		t.Errorf("Fingerprints do not match: %s != %s", fingerprint, fingerprint2)
	}

	// Verify the fingerprint matches the one in the key pair
	if fingerprint != keyPair.FingerPrint {
		t.Errorf("Generated fingerprint does not match key pair's fingerprint: %s != %s",
			fingerprint, keyPair.FingerPrint)
	}
}

func TestSSHSignerFromFile(t *testing.T) {
	// Create a temporary directory for testing
	tmpDir, err := os.MkdirTemp("", "ssh-key-test")
	if err != nil {
		t.Fatalf("Failed to create temp directory: %v", err)
	}
	tmpPath := tmpDir + "/testkey.json"
	// Clean up after the test
	defer func() { _ = os.RemoveAll(tmpDir) }()

	serverKeyPair, kErr := ServerKeyPairFromFile(tmpPath)
	if kErr != nil {
		t.Fatalf("Failed to load Server Key: %v", kErr)
	}
	signer1, prErr := SignerFromKey(serverKeyPair.PrivateKey)
	if prErr != nil {
		t.Fatalf("Failed generate SSH signer: %v", prErr)
	}

	serverKeyPair2, k2Err := ServerKeyPairFromFile(tmpPath)
	if k2Err != nil {
		t.Fatalf("Failed to load Server Key: %v", k2Err)
	}
	signer2, pr2Err := SignerFromKey(serverKeyPair2.PrivateKey)
	if pr2Err != nil {
		t.Fatalf("Failed generate SSH signer: %v", pr2Err)
	}

	// Verify both signers have the same public key
	pubKey1 := base64.StdEncoding.EncodeToString(signer1.PublicKey().Marshal())
	pubKey2 := base64.StdEncoding.EncodeToString(signer2.PublicKey().Marshal())

	if pubKey1 != pubKey2 {
		t.Errorf("Public keys don't match after writing/reading:\n%s\n%s", pubKey1, pubKey2)
	}

	// Test with invalid file path
	_, err = ServerKeyPairFromFile("/non-existent-directory/non-existent-file")
	if err == nil {
		t.Error("Expected error with invalid file path, got nil")
	}
}

func TestCreateTLSServerCertificate_BrowserFriendly(t *testing.T) {
	ca, err := CreateCA()
	if err != nil {
		t.Fatalf("CreateCA failed: %v", err)
	}
	gc, err := ca.CreateTLSServerCertificate("example.local")
	if err != nil {
		t.Fatalf("CreateTLSServerCertificate failed: %v", err)
	}

	// Leaf key must be ECDSA P-384 for broad browser support and NIST alignment.
	pub, ok := gc.Cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected ECDSA public key, got %T", gc.Cert.PublicKey)
	}
	if pub.Curve != elliptic.P384() {
		t.Errorf("expected P-384 curve, got %v", pub.Curve)
	}

	// CA key must also be ECDSA P-384.
	caPub, ok := ca.CAPublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected ECDSA CA public key, got %T", ca.CAPublicKey)
	}
	if caPub.Curve != elliptic.P384() {
		t.Errorf("expected CA P-384 curve, got %v", caPub.Curve)
	}

	// Leaf must verify against the CA pool.
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("failed to append CA PEM to root pool")
	}
	if _, err := gc.Cert.Verify(x509.VerifyOptions{
		DNSName: "example.local",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("leaf cert failed verification against CA: %v", err)
	}

	// Must carry serverAuth and the documented SANs.
	foundServerAuth := false
	for _, u := range gc.Cert.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth {
			foundServerAuth = true
		}
	}
	if !foundServerAuth {
		t.Error("expected ExtKeyUsageServerAuth")
	}
	hasDNS := func(name string) bool {
		for _, d := range gc.Cert.DNSNames {
			if d == name {
				return true
			}
		}
		return false
	}
	if !hasDNS("localhost") || !hasDNS("example.local") {
		t.Errorf("expected DNS SANs localhost and example.local, got %v", gc.Cert.DNSNames)
	}
	if gc.Cert.Subject.CommonName != "example.local" {
		t.Errorf("expected CN example.local, got %q", gc.Cert.Subject.CommonName)
	}
	if len(gc.Cert.IPAddresses) == 0 || !gc.Cert.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("expected loopback IP SAN 127.0.0.1, got %v", gc.Cert.IPAddresses)
	}

	// The generated TLS cert must be usable.
	if len(gc.TLSCert.Certificate) == 0 {
		t.Error("expected a usable TLS certificate")
	}
}

func TestServerKeyPairFromFile_ReloadAndSign(t *testing.T) {
	tmpDir := t.TempDir()
	storePath := filepath.Join(tmpDir, "server-cert.json")

	kp1, err := ServerKeyPairFromFile(storePath)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	kp2, err := ServerKeyPairFromFile(storePath)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}

	if kp2.CertificateAuthority == nil || kp2.CertificateAuthority.CAPrivateKey == nil {
		t.Fatal("reloaded CA has nil CAPrivateKey")
	}
	gc, err := kp2.CertificateAuthority.CreateTLSServerCertificate("reloaded.local")
	if err != nil {
		t.Fatalf("CreateTLSServerCertificate after reload: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(kp1.CertificateAuthority.CertPEM)
	if _, err := gc.Cert.Verify(x509.VerifyOptions{
		DNSName: "reloaded.local",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("leaf cert from reloaded CA failed verify: %v", err)
	}
}

func TestServerKeyPairFromFile_LegacyEd25519Compat(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Legacy Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	var certPEM, keyPEM bytes.Buffer
	_ = pem.Encode(&certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	_ = pem.Encode(&keyPEM, &pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})

	sshBlock, err := ssh.MarshalPrivateKey(crypto.PrivateKey(priv), "")
	if err != nil {
		t.Fatalf("ssh.MarshalPrivateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	fp, err := GenerateFingerprint(sshPub)
	if err != nil {
		t.Fatalf("GenerateFingerprint: %v", err)
	}

	// Simulate the legacy on-disk JSON layout with Ed25519 byte fields.
	legacyJSON := map[string]any{
		"CertificateAuthority": map[string]any{
			"CAPrivateKey": priv,
			"CAPublicKey":  pub,
			"CertPEM":      certPEM.Bytes(),
			"KeyPEM":       keyPEM.Bytes(),
		},
		"KeyPair": map[string]any{
			"PrivateKey":    base64.RawStdEncoding.EncodeToString(pkcs8),
			"SSHPrivateKey": string(pem.EncodeToMemory(sshBlock)),
			"SSHPublicKey":  string(ssh.MarshalAuthorizedKey(sshPub)),
			"FingerPrint":   fp,
		},
	}
	raw, err := json.Marshal(legacyJSON)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	storePath := filepath.Join(t.TempDir(), "legacy-server-cert.json")
	if err := os.WriteFile(storePath, raw, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	loaded, err := ServerKeyPairFromFile(storePath)
	if err != nil {
		t.Fatalf("ServerKeyPairFromFile on legacy Ed25519 store: %v", err)
	}
	signer, err := SignerFromKey(loaded.PrivateKey)
	if err != nil {
		t.Fatalf("SignerFromKey on legacy Ed25519 store: %v", err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Errorf("expected %s signer, got %s", ssh.KeyAlgoED25519, signer.PublicKey().Type())
	}
	gc, err := loaded.CertificateAuthority.CreateTLSServerCertificate("legacy.local")
	if err != nil {
		t.Fatalf("CreateTLSServerCertificate with legacy Ed25519 CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(loaded.CertificateAuthority.CertPEM)
	if _, err := gc.Cert.Verify(x509.VerifyOptions{
		DNSName: "legacy.local",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("leaf cert signed by legacy Ed25519 CA failed verify: %v", err)
	}
}
