package uplink

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/plexsphere/plexd/internal/fsutil"
)

// tlsKeyFileName is the file under the data directory that holds the
// listener's TLS key.
const tlsKeyFileName = "uplink-tls.key"

// LoadOrGenerateKey returns the listener's TLS key, an ECDSA P-256 key held
// in <dataDir>/uplink-tls.key as a PKCS#8 PEM block PRIVATE KEY. A missing
// file is generated once, written at 0600, and logged with Info "uplink:
// generated TLS key". A file with group or other permission bits logs Warn
// "uplink: TLS key file has unexpected permissions" and is used. Windows
// has no such bits: Go reports every writable file there as 0666, so the
// check is skipped. A file that cannot be read, does not parse or holds
// another key type is an error naming the path, and is left as it is: a
// new key would break every pin of the old one's fingerprint.
func LoadOrGenerateKey(dataDir string, logger *slog.Logger) (*ecdsa.PrivateKey, error) {
	path := filepath.Join(dataDir, tlsKeyFileName)
	key, err := loadKey(path, logger)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("uplink: TLS key %s: %w", path, err)
	}

	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("uplink: TLS key %s: generate: %w", path, err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("uplink: TLS key %s: marshal: %w", path, err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("uplink: TLS key %s: %w", path, err)
	}
	if err := fsutil.WriteFileAtomic(dataDir, tlsKeyFileName, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, fmt.Errorf("uplink: TLS key %s: write: %w", path, err)
	}
	fingerprint, err := Fingerprint(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	logger.Info("uplink: generated TLS key", "path", path, "fingerprint", fingerprint)
	return key, nil
}

// loadKey reads the key at path. An error wrapping fs.ErrNotExist means
// there is no file.
func loadKey(path string, logger *slog.Logger) (*ecdsa.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode&0o077 != 0 {
		logger.Warn("uplink: TLS key file has unexpected permissions", "path", path, "mode", fmt.Sprintf("%04o", mode))
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("holds no PEM block PRIVATE KEY")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("holds a %T, not an ECDSA P-256 key", parsed)
	}
	return key, nil
}

// Fingerprint is the fingerprint clients pin the listener's key with: the
// SHA-256 of the DER-encoded SubjectPublicKeyInfo of pub in standard
// base64, 44 characters, as curl's --pinnedpubkey sha256// takes it.
func Fingerprint(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("uplink: fingerprint: %w", err)
	}
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// certificate is the listener's certificate for key, self-signed in memory
// at now: a random 128-bit serial, subject CN "plexd uplink", valid from an
// hour before now for ten years, for server authentication, without a
// subject alternative name. Clients pin the key and do not verify the
// certificate.
func certificate(key *ecdsa.PrivateKey, now time.Time) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("uplink: certificate: serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "plexd uplink"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("uplink: certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("uplink: certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}
