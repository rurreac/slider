package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/scrypt"

	"github.com/spf13/cobra"
)

// certNameSanitizer keeps generated file names filesystem-friendly.
var certNameSanitizer = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func newCertCommand() *cobra.Command {
	var (
		serverNames []string
		outDir      string
		dumpCAKey   bool
	)

	cmd := &cobra.Command{
		Use:   "cert",
		Short: "Dumps the CA and issues signed TLS listener certificates and keys",
		Long: `Loads or creates a CA store if not exists and issues browser-friendly (ECDSA P-384) 
signed TLS server certificates.

The CA certificate is also written out so it can be trusted by clients or passed
to --listener-ca for mTLS.

Each --servername flag produces one certificate. A comma-separated list within a
single flag adds every name as a SAN on that certificate. 

The flag may be repeated to issue several certificates in one run:
  slider cert --servername=a.example.com,b.example.com --servername=c.example.org

`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Prepare the output directory where the store, cert, key and CA live.
			if outDir == "" {
				outDir = "."
			}
			if mErr := os.MkdirAll(outDir, 0700); mErr != nil {
				return fmt.Errorf("failed to create output directory %q: %w", outDir, mErr)
			}

			// Load the CA store / generate and persist a new CA if none
			storePath := filepath.Join(outDir, conf.ServerCertFile)

			keyPair, err := scrypt.ServerKeyPairFromFile(storePath)
			if err != nil {
				return fmt.Errorf("failed to load or create CA store %q: %w", storePath, err)
			}
			if keyPair.CertificateAuthority == nil {
				return fmt.Errorf("CA store %q does not contain a certificate authority", storePath)
			}

			// Dump the CA certificate once; every issued cert is signed.
			caPath := filepath.Join(outDir, "ca_cert.pem")
			if wErr := os.WriteFile(caPath, keyPair.CertificateAuthority.CertPEM, 0644); wErr != nil {
				return fmt.Errorf("failed to write CA certificate %q: %w", caPath, wErr)
			}

			fmt.Printf("\nCA Store path:   %s\n", storePath)
			fmt.Printf("CA certificate:  %s\n", caPath)

			// Optionally dump the CA private key so certificates can be signed
			// with external tooling. It is secret, so restrict its permissions.
			if dumpCAKey {
				caKeyPath := filepath.Join(outDir, "ca_key.pem")
				if wErr := os.WriteFile(caKeyPath, keyPair.CertificateAuthority.KeyPEM, 0600); wErr != nil {
					return fmt.Errorf("failed to write CA key %q: %w", caKeyPath, wErr)
				}
				fmt.Printf("CA key:          %s\n", caKeyPath)
			}

			var firstCert, firstKey string
			for _, entry := range serverNames {
				// Each --servername entry is a comma-separated SAN list for one
				// certificate; the first name names the output files.
				var names []string
				for n := range strings.SplitSeq(entry, ",") {
					if n = strings.TrimSpace(n); n != "" {
						names = append(names, n)
					}
				}
				if len(names) == 0 {
					names = []string{"localhost"}
				}

				gc, gErr := keyPair.CertificateAuthority.CreateTLSServerCertificate(names...)
				if gErr != nil {
					return fmt.Errorf("failed to create certificate for %q: %w", entry, gErr)
				}

				base := certNameSanitizer.ReplaceAllString(names[0], "_")
				if base == "" {
					base = "localhost"
				}
				certPath := filepath.Join(outDir, base+".crt")
				keyPath := filepath.Join(outDir, base+".key")

				if wErr := os.WriteFile(certPath, gc.CertPEM, 0644); wErr != nil {
					return fmt.Errorf("failed to write certificate %q: %w", certPath, wErr)
				}
				if wErr := os.WriteFile(keyPath, gc.KeyPEM, 0600); wErr != nil {
					return fmt.Errorf("failed to write key %q: %w", keyPath, wErr)
				}

				fmt.Printf("\nServer names:    %s\n", strings.Join(names, ", "))
				fmt.Printf("Certificate:     %s\n", certPath)
				fmt.Printf("Private key:     %s\n", keyPath)

				if firstCert == "" {
					firstCert, firstKey = certPath, keyPath
				}
			}

			fmt.Printf("\nRun with TLS:\n  slider <server|client> --listener-cert %s --listener-key %s\n\n", firstCert, firstKey)
			return nil
		},
	}

	cmd.Flags().StringArrayVar(&serverNames, "servername", []string{"localhost"},
		"Server name(s) for a certificate; allows comma-separate SANs")
	cmd.Flags().StringVar(&outDir, "out", conf.GetSliderHome(), "Directory where the certificates, keys and CA are written")
	cmd.Flags().BoolVar(&dumpCAKey, "ca-key", false, "Also dump the CA private key")

	return cmd
}

func init() {
	rootCmd.AddCommand(newCertCommand())
}
