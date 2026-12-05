package pqtun

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
)

// KeyExchanges are the only TLS key exchanges pqtun accepts, most preferred
// first. Each is or contains ML-KEM (FIPS 203); there is no classical fallback.
var KeyExchanges = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
}

// ErrNotPostQuantum is returned when a handshake completed without one of
// KeyExchanges. crypto/tls should never allow that with pqtun's settings; the
// check is there so that a mistake fails closed.
var ErrNotPostQuantum = errors.New("pqtun: key exchange is not post-quantum")

// peerCheck returns a VerifyConnection function that requires a post-quantum
// key exchange and a peer whose ML-DSA-65 key is allowed by allowed.
// It records the peer's fingerprint in *seen.
func peerCheck(allowed func(Fingerprint) bool, seen *Fingerprint) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || !slices.Contains(KeyExchanges, cs.CurveID) {
			return fmt.Errorf("%w: %v", ErrNotPostQuantum, cs.CurveID)
		}
		if len(cs.PeerCertificates) == 0 {
			return errors.New("pqtun: peer sent no key")
		}
		leaf := cs.PeerCertificates[0]
		pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
		if !ok || pub.Parameters() != mldsa.MLDSA65() {
			return fmt.Errorf("pqtun: peer key is %v, not ML-DSA-65", leaf.PublicKeyAlgorithm)
		}
		fp := FingerprintOf(leaf.RawSubjectPublicKeyInfo)
		*seen = fp
		if !allowed(fp) {
			return fmt.Errorf("pqtun: peer %s is not allowed", fp)
		}
		return nil
	}
}

func baseConfig(id *Identity) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: KeyExchanges,
		Certificates:     []tls.Certificate{id.cert},
		// The peer is checked by its pinned key in VerifyConnection, not by
		// a certificate authority. crypto/tls still verifies the handshake
		// signature (CertificateVerify) against that key.
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"pqtun/1"},
	}
}

// serverConfig is per connection, so that the peer seen can be reported.
func serverConfig(id *Identity, allowed func(Fingerprint) bool, seen *Fingerprint) *tls.Config {
	c := baseConfig(id)
	c.ClientAuth = tls.RequireAnyClientCert
	c.VerifyConnection = peerCheck(allowed, seen)
	return c
}

func clientConfig(id *Identity, allowed func(Fingerprint) bool, seen *Fingerprint) *tls.Config {
	c := baseConfig(id)
	c.ServerName = "pqtun"
	c.VerifyConnection = peerCheck(allowed, seen)
	return c
}

// keyName reports the peer key algorithm for logs.
func keyName(cs tls.ConnectionState) string {
	if len(cs.PeerCertificates) == 0 {
		return ""
	}
	if cs.PeerCertificates[0].PublicKeyAlgorithm == x509.MLDSA {
		if pub, ok := cs.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); ok {
			return pub.Parameters().String()
		}
	}
	return cs.PeerCertificates[0].PublicKeyAlgorithm.String()
}
