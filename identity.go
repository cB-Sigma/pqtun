// Package pqtun carries TCP connections over TLS 1.3 with a post-quantum key
// exchange (hybrid X25519 + ML-KEM-768) and post-quantum identities (ML-DSA-65),
// with peers pinned by key fingerprint instead of a certificate authority.
//
// Everything cryptographic is Go's standard library: crypto/tls does the
// handshake, crypto/mldsa the signatures. This package chooses the settings,
// generates and loads keys, checks pins and copies bytes.
package pqtun

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

// Fingerprint identifies a peer: "pq1" followed by the SHA-256 of the peer's
// SubjectPublicKeyInfo in lower-case base32 without padding.
type Fingerprint string

const fingerprintPrefix = "pq1"

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// FingerprintOf returns the fingerprint of a DER-encoded SubjectPublicKeyInfo.
func FingerprintOf(spki []byte) Fingerprint {
	sum := sha256.Sum256(spki)
	return Fingerprint(fingerprintPrefix + strings.ToLower(b32.EncodeToString(sum[:])))
}

// ParseFingerprint checks the form of a fingerprint written by a person.
func ParseFingerprint(s string) (Fingerprint, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !strings.HasPrefix(s, fingerprintPrefix) {
		return "", fmt.Errorf("fingerprint %q: does not start with %q", s, fingerprintPrefix)
	}
	raw, err := b32.DecodeString(strings.ToUpper(s[len(fingerprintPrefix):]))
	if err != nil || len(raw) != sha256.Size {
		return "", fmt.Errorf("fingerprint %q: not a pqtun fingerprint", s)
	}
	// Base32 ignores the spare bits of the last character, so several
	// spellings decode alike. Only the one pqtun prints can ever match.
	if fp := fingerprintPrefix + strings.ToLower(b32.EncodeToString(raw)); fp != s {
		return "", fmt.Errorf("fingerprint %q: not a pqtun fingerprint (did you mean %s?)", s, fp)
	}
	return Fingerprint(s), nil
}

// Identity is this end's ML-DSA-65 key and the self-signed certificate that
// carries it in the handshake. The certificate is made afresh at load time:
// peers pin the key, never the certificate.
type Identity struct {
	Key         *mldsa.PrivateKey
	Fingerprint Fingerprint
	cert        tls.Certificate
}

const pemType = "PRIVATE KEY"

// GenerateKeyFile writes a new ML-DSA-65 private key (PKCS #8, PEM) to path,
// readable by its owner only. It refuses to overwrite a file.
func GenerateKeyFile(path string) (*Identity, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if err := pem.Encode(f, &pem.Block{Type: pemType, Bytes: der}); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return NewIdentity(key)
}

// LoadKeyFile reads a key written by GenerateKeyFile.
func LoadKeyFile(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != pemType {
		return nil, fmt.Errorf("%s: no %q PEM block", path, pemType)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := parsed.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: a %T key, not ML-DSA", path, parsed)
	}
	if key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, fmt.Errorf("%s: %v key, pqtun uses ML-DSA-65", path, key.PublicKey().Parameters())
	}
	return NewIdentity(key)
}

// NewIdentity wraps an ML-DSA-65 key.
func NewIdentity(key *mldsa.PrivateKey) (*Identity, error) {
	if key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("pqtun: identity keys are ML-DSA-65")
	}
	spki, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		return nil, err
	}
	fp := FingerprintOf(spki)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: string(fp)},
		// Wide validity: nothing checks it (peers pin the key), but some TLS
		// stacks refuse a certificate outside its dates.
		NotBefore:   now.Add(-24 * time.Hour),
		NotAfter:    now.Add(100 * 365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{"pqtun"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		return nil, err
	}
	return &Identity{
		Key:         key,
		Fingerprint: fp,
		cert:        tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}, nil
}
