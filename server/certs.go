package server

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/slog"
	"strings"
	"sync/atomic"
)

func (s *server) loadCertJar() error {
	var sfErr error
	s.certSaveOn, sfErr = safeEnabled()
	if sfErr != nil {
		s.WarnWith("Can't save CertJar", slog.F("err", sfErr))
	}

	_, sErr := os.Stat(s.certJarFile)
	if sErr != nil {
		if os.IsNotExist(sErr) {
			_, nErr := s.newCertItem()
			s.Warnf("Slider Certificates file not found, initialized with a new certificate")
			return nErr
		}
		return fmt.Errorf("failed to load %s file - %v", s.certJarFile, sErr)
	}

	file, fErr := os.ReadFile(s.certJarFile)
	if fErr != nil {
		return fmt.Errorf("failed to load %s file - %v", s.certJarFile, fErr)
	}

	s.certTrackMutex.Lock()
	if jErr := json.Unmarshal(file, &s.certTrack.Certs); jErr != nil {
		return fmt.Errorf("failed to parse %s file - %v", s.certJarFile, jErr)
	}
	s.certTrack.CertActive = int64(len(s.certTrack.Certs))
	s.certTrackMutex.Unlock()

	if s.certTrack.CertActive == 0 {
		if _, nErr := s.newCertItem(); nErr != nil {
			return fmt.Errorf("failed to initialize Certificate Jar - %v", nErr)
		}
		s.Warnf("Certificate Jar was empty, initialized with a new certificate")
		return nil
	}

	// Calculate latest CertID
	var ids []int64
	for i := range s.certTrack.Certs {
		ids = append(ids, i)
	}
	slices.Sort(ids)
	s.certTrackMutex.Lock()
	s.certTrack.CertCount = ids[len(ids)-1]
	s.certTrackMutex.Unlock()

	s.InfoWith("Loaded certificates from cert jar", slog.F("cert_count", s.certTrack.CertActive), slog.F("cert_jar", s.certJarFile))

	return nil
}

func safeEnabled() (bool, error) {
	saveJar := os.Getenv(conf.SliderCertJarEnvVar)
	switch saveJar {
	case "1", "", "true":
		return true, nil
	case "0", "false":
		return false, fmt.Errorf("environment variable \"%s\" set to \"%s\", certificate changes won't be saved", conf.SliderCertJarEnvVar, saveJar)
	}
	return false, fmt.Errorf("unknown Environment variable \"%s\" value \"%s\", certificate changes won't be saved", conf.SliderCertJarEnvVar, saveJar)
}

func (s *server) newCertItem() (*scrypt.KeyPair, error) {
	keypair, err := scrypt.NewKeyPair()
	if err != nil {
		return &scrypt.KeyPair{}, fmt.Errorf("failed to generate certificate: %s", err)
	}

	s.certTrackMutex.Lock()
	cc := atomic.AddInt64(&s.certTrack.CertCount, 1)
	ca := atomic.AddInt64(&s.certTrack.CertActive, 1)
	s.certTrack.CertCount = cc
	s.certTrack.CertActive = ca
	s.certTrack.Certs[cc] = keypair

	if s.certSaveOn {
		s.saveCertJar()
	}

	s.certTrackMutex.Unlock()

	return keypair, nil
}

func (s *server) dropCertItem(certID int64) error {
	_, err := s.getCert(certID)
	if err != nil {
		return err
	}

	s.certTrackMutex.Lock()
	ca := atomic.AddInt64(&s.certTrack.CertActive, -1)
	s.certTrack.CertActive = ca
	delete(s.certTrack.Certs, certID)

	if s.certSaveOn {
		s.saveCertJar()
	}

	s.certTrackMutex.Unlock()

	return nil
}

func (s *server) saveCertJar() {
	jsonCertJar, jErr := json.Marshal(s.certTrack.Certs)
	if jErr != nil {
		s.ErrorWith("Failed to marshall Certificate Jar", slog.F("err", jErr))
		return
	}

	// Create or truncate, it's ok to trash existing content
	file, oErr := os.OpenFile(s.certJarFile, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if oErr != nil {
		s.ErrorWith("Failed to save Certificate Jar to File",
			slog.F("file", s.certJarFile),
			slog.F("err", oErr))
		return
	}
	defer func() { _ = file.Close() }()
	_, wErr := file.Write(jsonCertJar)
	if wErr != nil {
		s.ErrorWith("Failed to save Certificate Jar to File",
			slog.F("file", s.certJarFile),
			slog.F("err", wErr))
		return
	}
}

func (s *server) getCert(certID int64) (*scrypt.KeyPair, error) {
	if kp, ok := s.certTrack.Certs[certID]; ok {
		return kp, nil
	}
	return &scrypt.KeyPair{}, fmt.Errorf("certID %d not found in cert jar", certID)
}

func sshKeyFilePrefix(sshPublicKey string) (string, error) {
	switch {
	case strings.HasPrefix(sshPublicKey, "ecdsa-sha2-"):
		return "id_ecdsa", nil
	case strings.HasPrefix(sshPublicKey, "ssh-ed25519"):
		return "id_ed25519", nil
	default:
		return "", fmt.Errorf("unsupported SSH key algorithm")
	}
}

func (s *server) savePrivateKey(certID int64) (string, error) {
	keyPair, err := s.getCert(certID)
	if err != nil {
		return "", fmt.Errorf("certID %d not found in cert jar", certID)
	}
	prefix, pErr := sshKeyFilePrefix(keyPair.SSHPublicKey)
	if pErr != nil {
		return "", pErr
	}
	privateKeyPath := fmt.Sprintf("%s%s_cert%d", conf.GetSSHCertsPath(), prefix, certID)
	privateKey, pvOErr := os.OpenFile(
		privateKeyPath,
		os.O_RDWR|os.O_CREATE|os.O_TRUNC,
		0600)
	if pvOErr != nil {
		return "", fmt.Errorf("failed to open private key file")
	}
	defer func() { _ = privateKey.Close() }()
	_, pvWErr := privateKey.Write([]byte(keyPair.SSHPrivateKey))
	if pvWErr != nil {
		return "", fmt.Errorf("failed to write private key file")
	}
	return privateKeyPath, nil
}

func (s *server) savePublicKey(certID int64) (string, error) {
	keyPair, err := s.getCert(certID)
	if err != nil {
		return "", fmt.Errorf("certID %d not found in cert jar", certID)
	}
	prefix, pErr := sshKeyFilePrefix(keyPair.SSHPublicKey)
	if pErr != nil {
		return "", pErr
	}
	publicKeyPath := fmt.Sprintf("%s%s_cert%d.pub", conf.GetSSHCertsPath(), prefix, certID)
	publicKey, pvOErr := os.OpenFile(
		publicKeyPath,
		os.O_RDWR|os.O_CREATE|os.O_TRUNC,
		0644)
	if pvOErr != nil {
		return "", fmt.Errorf("failed to open public key file")
	}
	defer func() { _ = publicKey.Close() }()
	_, pvWErr := publicKey.Write([]byte(keyPair.SSHPublicKey))
	if pvWErr != nil {
		return "", fmt.Errorf("failed to write public key file")
	}
	return publicKeyPath, nil
}

func (s *server) saveCACert() (string, error) {
	pem := s.CertificateAuthority.CertPEM
	caCertPath := fmt.Sprintf("%sca_cert.pem", conf.GetSliderHome())
	caCert, cErr := os.OpenFile(
		caCertPath,
		os.O_RDWR|os.O_CREATE|os.O_TRUNC,
		0600)
	if cErr != nil {
		return "", fmt.Errorf("failed to open CA pem file")
	}
	defer func() { _ = caCert.Close() }()
	_, pWErr := caCert.Write(pem)
	if pWErr != nil {
		return "", fmt.Errorf("failed to write CA cert file")
	}
	return caCertPath, nil
}

func (s *server) saveCAKey() (string, error) {
	pem := s.CertificateAuthority.KeyPEM
	caKeyPath := fmt.Sprintf("%sca_key.pem", conf.GetSliderHome())
	caKey, cErr := os.OpenFile(
		caKeyPath,
		os.O_RDWR|os.O_CREATE|os.O_TRUNC,
		0600)
	if cErr != nil {
		return "", fmt.Errorf("failed to open CA key file")
	}
	defer func() { _ = caKey.Close() }()
	_, pWErr := caKey.Write(pem)
	if pWErr != nil {
		return "", fmt.Errorf("failed to write CA key file")
	}
	return caKeyPath, nil
}
