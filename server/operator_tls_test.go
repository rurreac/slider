package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rurreac/slider/pkg/scrypt"
)

func TestBuildOperatorTLSConfig_NoFlags(t *testing.T) {
	cfg, err := buildOperatorTLSConfig("", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg != nil {
		t.Fatalf("expected nil config when no TLS flags are set, got %+v", cfg)
	}
}

func TestBuildOperatorTLSConfig_CertRequiresKey(t *testing.T) {
	if _, err := buildOperatorTLSConfig("", "cert.pem", ""); err == nil {
		t.Fatal("expected error when --tls-cert is set without --tls-key")
	}
	if _, err := buildOperatorTLSConfig("", "", "key.pem"); err == nil {
		t.Fatal("expected error when --tls-key is set without --tls-cert")
	}
}

func TestBuildOperatorTLSConfig_MissingAndEmptyCA(t *testing.T) {
	if _, err := buildOperatorTLSConfig("/does/not/exist.pem", "", ""); err == nil {
		t.Fatal("expected error for a missing CA file")
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if wErr := os.WriteFile(empty, nil, 0600); wErr != nil {
		t.Fatalf("write empty CA: %v", wErr)
	}
	if _, err := buildOperatorTLSConfig(empty, "", ""); err == nil {
		t.Fatal("expected error for an empty CA file")
	}
}

func TestBuildOperatorTLSConfig_CAVerifiesHub(t *testing.T) {
	ca, err := scrypt.CreateCA()
	if err != nil {
		t.Fatalf("new CA: %v", err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if wErr := os.WriteFile(caPath, ca.CertPEM, 0600); wErr != nil {
		t.Fatalf("write CA: %v", wErr)
	}
	cfg, err := buildOperatorTLSConfig(caPath, "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg == nil || cfg.RootCAs == nil {
		t.Fatal("expected a config with RootCAs set from the CA")
	}
	if cfg.InsecureSkipVerify {
		t.Fatal("expected verification to be enabled when a CA is provided")
	}
	if len(cfg.Certificates) != 0 {
		t.Fatal("expected no client certificate when only --tls-ca is set")
	}
}
