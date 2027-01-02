package daemon

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// certKeys is a jar entry's key material in every form the GUI offers.
type certKeys struct {
	PrivateKey  string `json:"private_key"` // base64, as stored in the jar
	Fingerprint string `json:"fingerprint"`
	SSHPublic   string `json:"ssh_public"`  // authorized_keys line
	SSHPrivate  string `json:"ssh_private"` // OpenSSH PEM
}

// deriveCertKeys turns a jar entry's base64 PKCS#8 private key into the SSH
// public and private key forms, the same transforms Slider's scrypt applies.
func deriveCertKeys(b64, fingerprint string) (certKeys, error) {
	raw, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil {
		return certKeys{}, fmt.Errorf("decode private key: %w", err)
	}
	priv, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return certKeys{}, fmt.Errorf("parse private key: %w", err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return certKeys{}, fmt.Errorf("unsupported private key type %T", priv)
	}
	pvBlock, err := ssh.MarshalPrivateKey(crypto.PrivateKey(signer), "")
	if err != nil {
		return certKeys{}, fmt.Errorf("marshal ssh private key: %w", err)
	}
	pub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return certKeys{}, fmt.Errorf("derive ssh public key: %w", err)
	}
	return certKeys{
		PrivateKey:  b64,
		Fingerprint: fingerprint,
		SSHPublic:   string(ssh.MarshalAuthorizedKey(pub)),
		SSHPrivate:  string(pem.EncodeToMemory(pvBlock)),
	}, nil
}
