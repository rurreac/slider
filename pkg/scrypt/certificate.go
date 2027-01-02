package scrypt

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// CertificateAuthority holds the CA certificate and private key.
type CertificateAuthority struct {
	Template     *x509.Certificate `json:"Template"`
	CAPrivateKey crypto.Signer     `json:"-"`
	CAPublicKey  crypto.PublicKey  `json:"-"`
	CertPEM      []byte            `json:"CertPEM"`
	KeyPEM       []byte            `json:"KeyPEM"`
}

// UnmarshalJSON reconstructs CAPrivateKey, CAPublicKey, and Template from
// CertPEM and KeyPEM so both legacy Ed25519 stores and newer ECDSA/PQC stores
// deserialize cleanly without tying the JSON schema to a single key type.
func (ca *CertificateAuthority) UnmarshalJSON(data []byte) error {
	type rawCA struct {
		Template *x509.Certificate `json:"Template"`
		CertPEM  []byte            `json:"CertPEM"`
		KeyPEM   []byte            `json:"KeyPEM"`
	}
	var raw rawCA
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	ca.CertPEM = raw.CertPEM
	ca.KeyPEM = raw.KeyPEM
	ca.Template = raw.Template

	if len(raw.CertPEM) > 0 {
		if block, _ := pem.Decode(raw.CertPEM); block != nil {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return fmt.Errorf("failed to parse CA certificate PEM: %w", err)
			}
			ca.Template = cert
		}
	}
	if len(raw.KeyPEM) > 0 {
		block, _ := pem.Decode(raw.KeyPEM)
		if block == nil {
			return fmt.Errorf("failed to decode CA private key PEM")
		}
		priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("failed to parse CA private key: %w", err)
		}
		signer, ok := priv.(crypto.Signer)
		if !ok {
			return fmt.Errorf("CA private key %T does not implement crypto.Signer", priv)
		}
		ca.CAPrivateKey = signer
		ca.CAPublicKey = signer.Public()
	}
	return nil
}

// GeneratedCertificate holds a generated certificate and its details.
type GeneratedCertificate struct {
	Cert       *x509.Certificate `json:"Cert"`
	PrivateKey crypto.Signer     `json:"-"`
	CertPEM    []byte            `json:"CertPEM"`
	KeyPEM     []byte            `json:"KeyPEM"`
	TLSCert    tls.Certificate   `json:"TLSCert"`
}

// CreateCA creates a new ECDSA P-384 certificate authority.
func CreateCA() (*CertificateAuthority, error) {
	privateKey, gErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if gErr != nil {
		return nil, fmt.Errorf("failed to generate CA key pair: %v", gErr)
	}

	// Create a certificate template for the CA
	serialNumber, rErr := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if rErr != nil {
		return nil, fmt.Errorf("failed to generate serial number: %v", rErr)
	}

	caTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "Root CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	// Self-sign the CA certificate
	caCertDER, cErr := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &privateKey.PublicKey, privateKey)
	if cErr != nil {
		return nil, fmt.Errorf("failed to create CA certificate: %v", cErr)
	}

	caCert, pcErr := x509.ParseCertificate(caCertDER)
	if pcErr != nil {
		return nil, fmt.Errorf("failed to parse CA certificate: %v", pcErr)
	}

	// Encode the CA certificate in PEM format
	caCertPEM := new(bytes.Buffer)
	peErr := pem.Encode(caCertPEM, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: caCertDER,
	})
	if peErr != nil {
		return nil, fmt.Errorf("failed to encode CA certificate to PEM: %v", peErr)
	}

	// Encode the CA private key in PEM format
	pvKeyBytes, mErr := x509.MarshalPKCS8PrivateKey(privateKey)
	if mErr != nil {
		return nil, fmt.Errorf("failed to marshal private key: %v", mErr)
	}

	caKeyPEM := new(bytes.Buffer)
	keErr := pem.Encode(caKeyPEM, &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pvKeyBytes,
	})
	if keErr != nil {
		return nil, fmt.Errorf("failed to encode CA key to PEM: %v", keErr)
	}

	return &CertificateAuthority{
		Template:     caCert,
		CAPrivateKey: privateKey,
		CAPublicKey:  &privateKey.PublicKey,
		CertPEM:      caCertPEM.Bytes(),
		KeyPEM:       caKeyPEM.Bytes(),
	}, nil
}

// CreateCertificate creates a new ECDSA P-384 certificate signed by the CA.
func (ca *CertificateAuthority) CreateCertificate(isServer bool) (*GeneratedCertificate, error) {
	privateKey, gErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if gErr != nil {
		return nil, fmt.Errorf("failed to generate key pair: %v", gErr)
	}

	// Create a certificate template
	serialNumber, rErr := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if rErr != nil {
		return nil, fmt.Errorf("failed to generate serial number: %v", rErr)
	}

	notBefore := time.Now()
	// Set the notAfter time to 1 minute from now for client certs
	// to give a short-lived certificate only for performing the authentication
	notAfter := notBefore.Add(time.Minute)
	if isServer {
		notAfter = notBefore.AddDate(2, 0, 0)
	}

	certTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}

	// Add appropriate ExtKeyUsage fields based on whether it's a server or client cert
	if isServer {
		certTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		certTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	// Sign the certificate with the CA
	certDER, ccErr := x509.CreateCertificate(rand.Reader, certTemplate, ca.Template, &privateKey.PublicKey, ca.CAPrivateKey)
	if ccErr != nil {
		return nil, fmt.Errorf("failed to create certificate: %v", ccErr)
	}

	// Parse the certificate to get the x509.Certificate object
	cert, pcErr := x509.ParseCertificate(certDER)
	if pcErr != nil {
		return nil, fmt.Errorf("failed to parse certificate: %v", pcErr)
	}

	// Encode the certificate in PEM format
	certPEM := new(bytes.Buffer)
	peErr := pem.Encode(certPEM, &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})
	if peErr != nil {
		return nil, fmt.Errorf("failed to encode certificate to PEM: %v", peErr)
	}

	// Encode the private key in PEM format
	privKeyBytes, mErr := x509.MarshalPKCS8PrivateKey(privateKey)
	if mErr != nil {
		return nil, fmt.Errorf("failed to marshal private key: %v", mErr)
	}

	keyPEM := new(bytes.Buffer)
	keErr := pem.Encode(keyPEM, &pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privKeyBytes,
	})
	if keErr != nil {
		return nil, fmt.Errorf("failed to encode key to PEM: %v", keErr)
	}

	// Create a TLS certificate
	tlsCert, tErr := tls.X509KeyPair(certPEM.Bytes(), keyPEM.Bytes())
	if tErr != nil {
		return nil, fmt.Errorf("failed to create TLS certificate: %v", tErr)
	}

	return &GeneratedCertificate{
		Cert:       cert,
		PrivateKey: privateKey,
		CertPEM:    certPEM.Bytes(),
		KeyPEM:     keyPEM.Bytes(),
		TLSCert:    tlsCert,
	}, nil
}

// CreateTLSServerCertificate creates an ECDSA P-384 TLS server certificate for
// the given server names, signed by the CA.
// The first name is used as the Common Name; every name becomes a SAN.
// The loopback (localhost / 127.0.0.1) is always included as a convenience SAN.
// With no names it defaults to "localhost".
func (ca *CertificateAuthority) CreateTLSServerCertificate(serverNames ...string) (*GeneratedCertificate, error) {
	// Normalize the names: trim, drop empties, default to localhost.
	names := make([]string, 0, len(serverNames))
	for _, n := range serverNames {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		names = []string{"localhost"}
	}
	commonName := names[0]

	// Generate an ECDSA P-384 key for broad browser support and NIST alignment.
	privateKey, gErr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if gErr != nil {
		return nil, fmt.Errorf("failed to generate key pair: %v", gErr)
	}

	serialNumber, rErr := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if rErr != nil {
		return nil, fmt.Errorf("failed to generate serial number: %v", rErr)
	}

	notBefore := time.Now()
	notAfter := notBefore.AddDate(2, 0, 0)

	// Build SANs from the names, always including the loopback so a cert works
	// locally too. Each name is classified as an IP or DNS SAN, and duplicates
	// are dropped.
	var dnsNames []string
	var ipAddrs []net.IP
	dnsSeen := make(map[string]bool)
	ipSeen := make(map[string]bool)
	addName := func(n string) {
		if ip := net.ParseIP(n); ip != nil {
			if key := ip.String(); !ipSeen[key] {
				ipSeen[key] = true
				ipAddrs = append(ipAddrs, ip)
			}
			return
		}
		if !dnsSeen[n] {
			dnsSeen[n] = true
			dnsNames = append(dnsNames, n)
		}
	}
	addName("localhost")
	addName("127.0.0.1")
	for _, n := range names {
		addName(n)
	}

	certTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: commonName,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		IPAddresses:           ipAddrs,
		DNSNames:              dnsNames,
	}

	// Sign the leaf with the CA.
	certDER, ccErr := x509.CreateCertificate(rand.Reader, certTemplate, ca.Template, &privateKey.PublicKey, ca.CAPrivateKey)
	if ccErr != nil {
		return nil, fmt.Errorf("failed to create certificate: %v", ccErr)
	}

	cert, pcErr := x509.ParseCertificate(certDER)
	if pcErr != nil {
		return nil, fmt.Errorf("failed to parse certificate: %v", pcErr)
	}

	certPEM := new(bytes.Buffer)
	if peErr := pem.Encode(certPEM, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); peErr != nil {
		return nil, fmt.Errorf("failed to encode certificate to PEM: %v", peErr)
	}

	privKeyBytes, mErr := x509.MarshalPKCS8PrivateKey(privateKey)
	if mErr != nil {
		return nil, fmt.Errorf("failed to marshal private key: %v", mErr)
	}
	keyPEM := new(bytes.Buffer)
	if keErr := pem.Encode(keyPEM, &pem.Block{Type: "PRIVATE KEY", Bytes: privKeyBytes}); keErr != nil {
		return nil, fmt.Errorf("failed to encode key to PEM: %v", keErr)
	}

	tlsCert, tErr := tls.X509KeyPair(certPEM.Bytes(), keyPEM.Bytes())
	if tErr != nil {
		return nil, fmt.Errorf("failed to create TLS certificate: %v", tErr)
	}

	return &GeneratedCertificate{
		Cert:       cert,
		PrivateKey: privateKey,
		CertPEM:    certPEM.Bytes(),
		KeyPEM:     keyPEM.Bytes(),
		TLSCert:    tlsCert,
	}, nil
}

// GetTLSClientConfig returns a TLS config for a client using the CA and client certificate
func (ca *CertificateAuthority) GetTLSClientConfig(clientCert *GeneratedCertificate) *tls.Config {
	// Create a cert pool and add the CA's cert to it
	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(ca.CertPEM)

	return &tls.Config{
		RootCAs:      certPool,
		Certificates: []tls.Certificate{clientCert.TLSCert},
		MinVersion:   tls.VersionTLS13,
		ServerName:   "localhost",
	}
}

// GetTLSServerConfig returns a TLS config for a server using the CA and server certificate
func (ca *CertificateAuthority) GetTLSServerConfig(serverCert *GeneratedCertificate, verifyClientCert bool) *tls.Config {
	// Create a cert pool and add the CA's cert to it
	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(ca.CertPEM)

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{serverCert.TLSCert},
		MinVersion:   tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
		},
	}

	if verifyClientCert {
		tlsConfig.ClientCAs = certPool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return tlsConfig
}

// GetTLSClientVerifiedConfig returns a TLS config for a server using a provided CA
func GetTLSClientVerifiedConfig(caCert []byte) *tls.Config {
	// Create a cert pool and add the CA's cert to it
	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(caCert)

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
		},
	}

	tlsConfig.ClientCAs = certPool
	tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert

	return tlsConfig
}

// GetTLSServerVerifiedConfig returns a TLS config from a provided CA
func GetTLSServerVerifiedConfig(caCert []byte) *tls.Config {
	certPool := x509.NewCertPool()
	certPool.AppendCertsFromPEM(caCert)

	return &tls.Config{
		RootCAs:    certPool,
		MinVersion: tls.VersionTLS13,
	}
}
