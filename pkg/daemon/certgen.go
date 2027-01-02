package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/scrypt"
)

// certNameSanitizer keeps generated file names filesystem-friendly (mirrors the
// `slider cert` command).
var certNameSanitizer = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// GenerateCerts mirrors `slider cert`: it loads or creates the CA store in
// outDir, writes the CA certificate (and optionally the CA private key), and
// issues a CA-signed ECDSA P-384 server certificate for each serverNames entry
// (a comma-separated SAN list; the first name names the files). An empty
// serverNames defaults to "localhost" and an empty outDir to Slider's home. It
// returns the first certificate/key plus the CA path so the UI can fill fields.
func GenerateCerts(serverNames []string, outDir string, caKey bool) (localHubTLS, error) {
	if outDir == "" {
		outDir = conf.GetSliderHome()
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return localHubTLS{}, fmt.Errorf("create output directory %q: %w", outDir, err)
	}
	storePath := filepath.Join(outDir, conf.ServerCertFile)
	keyPair, err := scrypt.ServerKeyPairFromFile(storePath)
	if err != nil {
		return localHubTLS{}, fmt.Errorf("load or create CA store %q: %w", storePath, err)
	}
	if keyPair.CertificateAuthority == nil {
		return localHubTLS{}, fmt.Errorf("CA store %q has no certificate authority", storePath)
	}
	caPath := filepath.Join(outDir, "ca_cert.pem")
	if wErr := os.WriteFile(caPath, keyPair.CertificateAuthority.CertPEM, 0o644); wErr != nil {
		return localHubTLS{}, fmt.Errorf("write CA certificate %q: %w", caPath, wErr)
	}
	if caKey {
		caKeyPath := filepath.Join(outDir, "ca_key.pem")
		if wErr := os.WriteFile(caKeyPath, keyPair.CertificateAuthority.KeyPEM, 0o600); wErr != nil {
			return localHubTLS{}, fmt.Errorf("write CA key %q: %w", caKeyPath, wErr)
		}
	}
	if len(serverNames) == 0 {
		serverNames = []string{"localhost"}
	}
	out := localHubTLS{CA: caPath}
	for _, entry := range serverNames {
		var names []string
		for _, n := range strings.Split(entry, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			names = []string{"localhost"}
		}
		gc, gErr := keyPair.CertificateAuthority.CreateTLSServerCertificate(names...)
		if gErr != nil {
			return localHubTLS{}, fmt.Errorf("create certificate for %q: %w", entry, gErr)
		}
		base := certNameSanitizer.ReplaceAllString(names[0], "_")
		if base == "" {
			base = "localhost"
		}
		certPath := filepath.Join(outDir, base+".crt")
		keyPath := filepath.Join(outDir, base+".key")
		if wErr := os.WriteFile(certPath, gc.CertPEM, 0o644); wErr != nil {
			return localHubTLS{}, fmt.Errorf("write certificate %q: %w", certPath, wErr)
		}
		if wErr := os.WriteFile(keyPath, gc.KeyPEM, 0o600); wErr != nil {
			return localHubTLS{}, fmt.Errorf("write key %q: %w", keyPath, wErr)
		}
		if out.Cert == "" {
			out.Cert, out.Key = certPath, keyPath
		}
	}
	return out, nil
}

// localHubTLS is the TLS material issued for the local hub.
type localHubTLS struct {
	Cert string `json:"cert"` // server certificate path (--listener-cert)
	Key  string `json:"key"`  // server key path (--listener-key)
	CA   string `json:"ca"`   // CA certificate path (--listener-ca)
}

// ensureLocalHubTLS issues TLS material for the local hub the same way the
// `slider cert` command does: it loads (or creates) the CA store the hub itself
// uses, issues a CA-signed ECDSA P-384 server certificate with loopback SANs,
// and also writes out the CA certificate. Reusing the same ca-store keeps the
// hub's CA, server key and the operator key the GUI auto-attaches with all
// consistent.
func ensureLocalHubTLS() (localHubTLS, error) {
	home := conf.GetSliderHome()
	storePath := home + conf.ServerCertFile

	keyPair, err := scrypt.ServerKeyPairFromFile(storePath)
	if err != nil {
		return localHubTLS{}, fmt.Errorf("failed to load or create CA store %q: %w", storePath, err)
	}
	if keyPair.CertificateAuthority == nil {
		return localHubTLS{}, fmt.Errorf("CA store %q has no certificate authority", storePath)
	}

	gc, gErr := keyPair.CertificateAuthority.CreateTLSServerCertificate("localhost")
	if gErr != nil {
		return localHubTLS{}, fmt.Errorf("failed to issue server certificate: %w", gErr)
	}

	out := localHubTLS{
		Cert: filepath.Join(home, "localhost.crt"),
		Key:  filepath.Join(home, "localhost.key"),
		CA:   filepath.Join(home, "ca_cert.pem"),
	}
	if wErr := os.WriteFile(out.Cert, gc.CertPEM, 0o644); wErr != nil {
		return localHubTLS{}, fmt.Errorf("failed to write certificate %q: %w", out.Cert, wErr)
	}
	if wErr := os.WriteFile(out.Key, gc.KeyPEM, 0o600); wErr != nil {
		return localHubTLS{}, fmt.Errorf("failed to write key %q: %w", out.Key, wErr)
	}
	if wErr := os.WriteFile(out.CA, keyPair.CertificateAuthority.CertPEM, 0o644); wErr != nil {
		return localHubTLS{}, fmt.Errorf("failed to write CA certificate %q: %w", out.CA, wErr)
	}
	return out, nil
}

// ensureOperatorClientCert issues an ECDSA client certificate signed by the
// local hub's CA, so the GUI can authenticate as a TLS client when the hub runs
// with --listener-ca (mandatory mTLS). It is written once and reused.
func ensureOperatorClientCert() (certPath, keyPath string, err error) {
	home := conf.GetSliderHome()
	certPath = filepath.Join(home, "operator.crt")
	keyPath = filepath.Join(home, "operator.key")

	keyPair, err := scrypt.ServerKeyPairFromFile(home + conf.ServerCertFile)
	if err != nil {
		return "", "", err
	}
	ca := keyPair.CertificateAuthority
	if ca == nil {
		return "", "", fmt.Errorf("CA store has no certificate authority")
	}

	priv, gErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if gErr != nil {
		return "", "", gErr
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "slider-operator"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, cErr := x509.CreateCertificate(rand.Reader, tmpl, ca.Template, &priv.PublicKey, ca.CAPrivateKey)
	if cErr != nil {
		return "", "", fmt.Errorf("failed to sign operator cert: %w", cErr)
	}
	if wErr := writePEMFile(certPath, "CERTIFICATE", der, 0o644); wErr != nil {
		return "", "", wErr
	}
	keyDER, kErr := x509.MarshalPKCS8PrivateKey(priv)
	if kErr != nil {
		return "", "", kErr
	}
	if wErr := writePEMFile(keyPath, "PRIVATE KEY", keyDER, 0o600); wErr != nil {
		return "", "", wErr
	}
	return certPath, keyPath, nil
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func writePEMFile(path, blockType string, der []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	return pem.Encode(f, &pem.Block{Type: blockType, Bytes: der})
}
