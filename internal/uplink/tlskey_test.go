package uplink

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// logBuffer collects JSON log lines; the server logs from goroutines of
// its own.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// records returns the attributes of every record with msg, values as
// strings, without time, level and msg.
func (b *logBuffer) records(t *testing.T, msg string) []map[string]any {
	t.Helper()
	b.mu.Lock()
	data := b.buf.String()
	b.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(data, "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if m[slog.MessageKey] != msg {
			continue
		}
		delete(m, slog.TimeKey)
		delete(m, slog.MessageKey)
		out = append(out, m)
	}
	return out
}

// String returns everything logged.
func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newLogger() (*slog.Logger, *logBuffer) {
	b := &logBuffer{}
	return slog.New(slog.NewJSONHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})), b
}

func TestLoadOrGenerateKey_GeneratesOnceAndReloads(t *testing.T) {
	dir := t.TempDir()
	logger, logs := newLogger()
	key, err := LoadOrGenerateKey(dir, logger)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey: %v", err)
	}
	path := filepath.Join(dir, "uplink-tls.key")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := info.Mode().Perm(); runtime.GOOS != "windows" && mode != 0o600 {
		t.Errorf("mode = %04o, want 0600", mode)
	}
	data, _ := os.ReadFile(path)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("file = %q, want one PEM block PRIVATE KEY", data)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	if ec, ok := parsed.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P256() || !ec.Equal(key) {
		t.Errorf("file holds %T, want the returned P-256 key", parsed)
	}

	fingerprint, err := Fingerprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	generated := logs.records(t, "uplink: generated TLS key")
	if len(generated) != 1 || generated[0]["path"] != path || generated[0]["fingerprint"] != fingerprint {
		t.Errorf("generated records = %v, want one with path %s and fingerprint %s", generated, path, fingerprint)
	}

	again, err := LoadOrGenerateKey(dir, logger)
	if err != nil {
		t.Fatalf("second LoadOrGenerateKey: %v", err)
	}
	if got, _ := Fingerprint(&again.PublicKey); got != fingerprint {
		t.Errorf("second fingerprint = %s, want %s", got, fingerprint)
	}
	if n := len(logs.records(t, "uplink: generated TLS key")); n != 1 {
		t.Errorf("generated records after the second call = %d, want 1", n)
	}
	if n := len(logs.records(t, "uplink: TLS key file has unexpected permissions")); n != 0 {
		t.Errorf("permission warnings = %d, want none for 0600", n)
	}
}

func TestLoadOrGenerateKey_RefusesWhatItCannotUse(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, err := x509.MarshalPKCS8PrivateKey(p384)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
	}{
		{"garbage", []byte("not a key\n")},
		{"an Ed25519 key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})},
		{"a P-384 key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER})},
		{"a PRIVATE KEY block of garbage", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("garbage")})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "uplink-tls.key")
			if err := os.WriteFile(path, tt.data, 0o600); err != nil {
				t.Fatal(err)
			}
			logger, _ := newLogger()
			key, err := LoadOrGenerateKey(dir, logger)
			if err == nil {
				t.Fatalf("LoadOrGenerateKey = %v, want an error", key)
			}
			if !strings.HasPrefix(err.Error(), "uplink: TLS key "+path+": ") {
				t.Errorf("error = %q, want one naming %s", err, path)
			}
			if got, _ := os.ReadFile(path); !bytes.Equal(got, tt.data) {
				t.Errorf("file after the error = %q, want it unchanged", got)
			}
		})
	}
}

func TestLoadOrGenerateKey_WarnsOnPermissions(t *testing.T) {
	dir := t.TempDir()
	logger, logs := newLogger()
	key, err := LoadOrGenerateKey(dir, logger)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey: %v", err)
	}
	path := filepath.Join(dir, "uplink-tls.key")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrGenerateKey(dir, logger)
	if err != nil {
		t.Fatalf("LoadOrGenerateKey of a 0644 file: %v", err)
	}
	if !again.Equal(key) {
		t.Error("LoadOrGenerateKey of a 0644 file returned another key")
	}
	warned := logs.records(t, "uplink: TLS key file has unexpected permissions")
	if runtime.GOOS == "windows" {
		// Windows has no group or other bits: the file reads 0666.
		if len(warned) != 0 {
			t.Errorf("warnings = %v, want none on windows", warned)
		}
		return
	}
	if len(warned) != 1 || warned[0]["path"] != path || warned[0]["mode"] != "0644" || warned[0][slog.LevelKey] != "WARN" {
		t.Errorf("warnings = %v, want one Warn with path %s and mode 0644", warned, path)
	}
}

// The vector was made once with OpenSSL 3.0.13: openssl genpkey -algorithm
// EC -pkeyopt ec_paramgen_curve:P-256, then openssl pkey -pubout for the
// public key below, and openssl pkey -pubout -outform DER | openssl dgst
// -sha256 -binary | base64 for its fingerprint.
const (
	vectorPublicKey = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEd3wVH9DxqGjIJ9DDyVUVLVBYsQ4i
kPepmgTCq55peymFz8sfw3uUAD93rguHSAHu1TpFqXRjJfu7pSahYbZ3IQ==
-----END PUBLIC KEY-----
`
	vectorFingerprint = "vKcRmjlnEwEQK0WvD1vwk/n2KPQ5HBdFxyDDFW2xcMY="
)

func TestFingerprint_OpenSSLVector(t *testing.T) {
	block, _ := pem.Decode([]byte(vectorPublicKey))
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	got, err := Fingerprint(pub)
	if err != nil {
		t.Fatalf("Fingerprint: %v", err)
	}
	if got != vectorFingerprint || len(got) != 44 {
		t.Errorf("Fingerprint = %q (%d characters), want %q (44)", got, len(got), vectorFingerprint)
	}
	if _, err := Fingerprint("not a key"); err == nil {
		t.Error("Fingerprint of a string = nil error, want one")
	}
}

func TestCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	cert, err := certificate(key, now)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	leaf := cert.Leaf
	if leaf.Subject.CommonName != "plexd uplink" || len(leaf.Subject.Names) != 1 {
		t.Errorf("subject = %v, want CN plexd uplink alone", leaf.Subject)
	}
	if !leaf.NotBefore.Equal(now.Add(-time.Hour)) || !leaf.NotAfter.Equal(now.AddDate(10, 0, 0)) {
		t.Errorf("validity = %v to %v, want an hour back to ten years ahead", leaf.NotBefore, leaf.NotAfter)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("key usage = %v and %v, want digital signature and server auth", leaf.KeyUsage, leaf.ExtKeyUsage)
	}
	if len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.URIs) != 0 || len(leaf.EmailAddresses) != 0 {
		t.Errorf("subject alternative names = %v %v %v %v, want none", leaf.DNSNames, leaf.IPAddresses, leaf.URIs, leaf.EmailAddresses)
	}
	if leaf.SerialNumber.Sign() < 0 || leaf.SerialNumber.BitLen() > 128 {
		t.Errorf("serial = %v, want a non-negative number of at most 128 bits", leaf.SerialNumber)
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Errorf("the certificate's signature under its own key: %v", err)
	}
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		t.Error("the certificate does not hold the key's public half")
	}
	if cert.PrivateKey != key {
		t.Error("the certificate does not carry the key")
	}
	other, err := certificate(key, now)
	if err != nil {
		t.Fatalf("second certificate: %v", err)
	}
	if other.Leaf.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
		t.Error("two certificates share a serial")
	}
}
