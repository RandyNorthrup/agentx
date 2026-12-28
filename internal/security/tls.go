package security

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	caValidityYears  = 10
	leafValidityDays = 365
	pkiDirMode       = 0o700
	pkiKeyFileMode   = 0o600
	pkiCertFileMode  = 0o644
	sha256HexLen     = 64
	serialBitLength  = 128
	caCertFilename   = "ca.crt"
	caKeyFilename    = "ca.key"
	leafCertFilename = "hub.crt"
	leafKeyFilename  = "hub.key"
)

// PKIBundle holds the Hub's local CA and TLS 1.3 leaf certificate material.
type PKIBundle struct {
	CACertPEM  []byte
	LeafCert   tls.Certificate
	CASHA256   string
	LeafExpiry time.Time
}

// CertSHA256 returns the lowercase hex SHA-256 fingerprint of a DER-encoded certificate.
func CertSHA256(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return hex.EncodeToString(sum[:])
}

// IsValidSHA256Hex returns true if s is a 64-character hex string.
func IsValidSHA256Hex(s string) bool {
	if len(s) != sha256HexLen {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// EnsurePKI loads existing Hub CA/leaf certificates or generates a fresh local PKI if missing.
func EnsurePKI(pkiDir string, extraHosts []string) (*PKIBundle, error) {
	if err := os.MkdirAll(pkiDir, pkiDirMode); err != nil {
		return nil, fmt.Errorf("create pki directory: %w", err)
	}

	caCertPath := filepath.Join(pkiDir, caCertFilename)
	caKeyPath := filepath.Join(pkiDir, caKeyFilename)
	leafCertPath := filepath.Join(pkiDir, leafCertFilename)
	leafKeyPath := filepath.Join(pkiDir, leafKeyFilename)

	caCert, caKey, caPEM, err := loadOrCreateCA(caCertPath, caKeyPath)
	if err != nil {
		return nil, err
	}

	leafCert, leafKey, leafPEM, err := loadOrCreateLeaf(leafCertPath, leafKeyPath, caCert, caKey, extraHosts)
	if err != nil {
		return nil, err
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafCert.Raw, caCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}
	_ = leafPEM
	return &PKIBundle{
		CACertPEM:  caPEM,
		LeafCert:   tlsCert,
		CASHA256:   CertSHA256(caCert.Raw),
		LeafExpiry: leafCert.NotAfter,
	}, nil
}

// RenewLeaf regenerates the Hub's leaf certificate signed by the existing local CA.
func RenewLeaf(pkiDir string, extraHosts []string) (*PKIBundle, error) {
	leafCertPath := filepath.Join(pkiDir, leafCertFilename)
	leafKeyPath := filepath.Join(pkiDir, leafKeyFilename)
	_ = os.Remove(leafCertPath)
	_ = os.Remove(leafKeyPath)
	return EnsurePKI(pkiDir, extraHosts)
}

func loadOrCreateCA(certPath, keyPath string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		cert, err := parseCertPEM(certPEM)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse ca cert: %w", err)
		}
		key, err := parseECKeyPEM(keyPEM)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse ca key: %w", err)
		}
		return cert, key, certPEM, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "AgentX Local Root CA",
			Organization: []string{"AgentX Local LAN"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(caValidityYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create ca cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse generated ca cert: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, pkiCertFileMode); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, pkiKeyFileMode); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca key: %w", err)
	}
	return cert, key, certPEM, nil
}

func loadOrCreateLeaf(certPath, keyPath string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, extraHosts []string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if certErr == nil && keyErr == nil {
		cert, err := parseCertPEM(certPEM)
		if err == nil && time.Now().UTC().Before(cert.NotAfter) {
			key, err := parseECKeyPEM(keyPEM)
			if err == nil && leafCoversExtraHosts(cert, extraHosts) {
				return cert, key, certPEM, nil
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}

	dnsNames := []string{"localhost"}
	if hostname, err := os.Hostname(); err == nil && hostname != "" {
		dnsNames = append(dnsNames, hostname)
	}
	ips := LocalPrivateIPs()
	for _, h := range extraHosts {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			continue
		}
		if ip := net.ParseIP(trimmed); ip != nil {
			ips = append(ips, ip)
		} else {
			dnsNames = append(dnsNames, trimmed)
		}
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "AgentX Hub",
			Organization: []string{"AgentX Local LAN"},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.AddDate(0, 0, leafValidityDays),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dedupeStrings(dnsNames),
		IPAddresses: dedupeIPs(ips),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create leaf cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse generated leaf cert: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, pkiCertFileMode); err != nil {
		return nil, nil, nil, fmt.Errorf("write leaf cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, pkiKeyFileMode); err != nil {
		return nil, nil, nil, fmt.Errorf("write leaf key: %w", err)
	}
	return cert, key, certPEM, nil
}

func leafCoversExtraHosts(cert *x509.Certificate, extraHosts []string) bool {
	for _, h := range extraHosts {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			continue
		}
		if err := cert.VerifyHostname(trimmed); err != nil {
			return false
		}
	}
	return true
}

// ServerTLSConfig returns a TLS 1.3-only server configuration for the Hub.
func ServerTLSConfig(bundle *PKIBundle) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{bundle.LeafCert},
	}
}

// PinnedClientTLSConfig builds a TLS 1.3 client configuration that verifies the Hub's
// X.509 certificate chain against the CA pinned by SHA-256 fingerprint.
func PinnedClientTLSConfig(serverName, expectedCASHA256 string) (*tls.Config, error) {
	expected := strings.ToLower(strings.TrimSpace(expectedCASHA256))
	if !IsValidSHA256Hex(expected) {
		return nil, errors.New("expected CA SHA-256 fingerprint must be 64 hex chars")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		InsecureSkipVerify: true, // Custom VerifyPeerCertificate performs full X.509 + CA SHA-256 pinning.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) < 2 {
				return errors.New("hub did not present leaf + pinned local CA certificate chain")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse hub leaf certificate: %w", err)
			}
			ca, err := x509.ParseCertificate(rawCerts[len(rawCerts)-1])
			if err != nil {
				return fmt.Errorf("parse hub CA certificate: %w", err)
			}
			actual := CertSHA256(ca.Raw)
			if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
				return fmt.Errorf("hub CA fingerprint mismatch: got %s, expected %s", actual, expected)
			}
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			verifyOpts := x509.VerifyOptions{
				Roots:     roots,
				DNSName:   serverName,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			if _, err := leaf.Verify(verifyOpts); err != nil {
				return fmt.Errorf("hub certificate chain verification failed: %w", err)
			}
			return nil
		},
	}, nil
}

// TOFUClientTLSConfig builds a TLS 1.3 client configuration for initial LAN self-enrollment.
// It verifies the Hub's leaf-to-CA signature and hostname/IP SANs, then reports the observed
// local Root CA SHA-256 fingerprint via onCASHA256 so the client can pin it permanently.
func TOFUClientTLSConfig(serverName string, onCASHA256 func(string)) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         serverName,
		InsecureSkipVerify: true, // Custom VerifyPeerCertificate validates full leaf->CA chain & captures CA pin.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) < 2 {
				return errors.New("hub did not present leaf + local CA certificate chain")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse hub leaf certificate: %w", err)
			}
			ca, err := x509.ParseCertificate(rawCerts[len(rawCerts)-1])
			if err != nil {
				return fmt.Errorf("parse hub CA certificate: %w", err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			verifyOpts := x509.VerifyOptions{
				Roots:     roots,
				DNSName:   serverName,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			if _, err := leaf.Verify(verifyOpts); err != nil {
				return fmt.Errorf("hub certificate chain verification failed: %w", err)
			}
			if onCASHA256 != nil {
				onCASHA256(CertSHA256(ca.Raw))
			}
			return nil
		},
	}
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), serialBitLength)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate cert serial: %w", err)
	}
	return serial, nil
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseECKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func dedupeIPs(in []net.IP) []net.IP {
	seen := make(map[string]struct{}, len(in))
	out := make([]net.IP, 0, len(in))
	for _, ip := range in {
		if ip == nil {
			continue
		}
		k := ip.String()
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, ip)
	}
	return out
}
