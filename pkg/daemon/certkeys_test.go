package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/rurreac/slider/pkg/scrypt"

	"golang.org/x/crypto/ssh"
)

func TestDeriveCertKeys_ECDSA384AndLegacyEd25519(t *testing.T) {
	t.Run("ecdsa-p384", func(t *testing.T) {
		kp, err := scrypt.NewKeyPair()
		if err != nil {
			t.Fatalf("NewKeyPair: %v", err)
		}
		got, err := deriveCertKeys(kp.PrivateKey, kp.FingerPrint)
		if err != nil {
			t.Fatalf("deriveCertKeys(P-384): %v", err)
		}
		if !strings.HasPrefix(got.SSHPublic, ssh.KeyAlgoECDSA384+" ") {
			t.Errorf("expected %s public key, got %q", ssh.KeyAlgoECDSA384, got.SSHPublic)
		}
		if got.SSHPublic != kp.SSHPublicKey {
			t.Errorf("derived SSHPublic does not match KeyPair.SSHPublicKey")
		}
	})

	t.Run("legacy-ed25519", func(t *testing.T) {
		kp, err := scrypt.NewEd25519KeyPair()
		if err != nil {
			t.Fatalf("NewEd25519KeyPair: %v", err)
		}
		got, err := deriveCertKeys(kp.PrivateKey, kp.FingerPrint)
		if err != nil {
			t.Fatalf("deriveCertKeys(Ed25519): %v", err)
		}
		if !strings.HasPrefix(got.SSHPublic, ssh.KeyAlgoED25519+" ") {
			t.Errorf("expected %s public key, got %q", ssh.KeyAlgoED25519, got.SSHPublic)
		}
		if got.SSHPublic != kp.SSHPublicKey {
			t.Errorf("derived SSHPublic does not match KeyPair.SSHPublicKey")
		}
	})
}

func TestGenerateCerts_P384(t *testing.T) {
	outDir := t.TempDir()
	res, err := GenerateCerts([]string{"hub.local"}, outDir, true)
	if err != nil {
		t.Fatalf("GenerateCerts: %v", err)
	}
	for _, path := range []string{res.CA, res.Cert} {
		raw, rErr := os.ReadFile(path)
		if rErr != nil {
			t.Fatalf("read %s: %v", path, rErr)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			t.Fatalf("no PEM block in %s", path)
		}
		cert, pErr := x509.ParseCertificate(block.Bytes)
		if pErr != nil {
			t.Fatalf("parse cert %s: %v", path, pErr)
		}
		pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P384() {
			t.Errorf("%s: expected ECDSA P-384, got %T", path, cert.PublicKey)
		}
	}
}
