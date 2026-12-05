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

// peerCheck is the VerifyConnection function of both ends: it requires a
// post-quantum key exchange and an ML-DSA-65 peer key.
//
// It does not decide whether the peer is allowed. crypto/tls calls
// VerifyConnection before it checks the peer's handshake signature, so an
// allowlist check here would let anyone holding only a public key learn
// whether that key is allowed (different alerts) and would put an unproven
// fingerprint in the logs. The allowlist is checked by peerOf after the
// handshake has completed, when the peer has proven it holds the key.
func peerCheck(cs tls.ConnectionState) error {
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
	return nil
}

// peerOf returns the fingerprint of a completed handshake's peer, checked
// again as peerCheck checked it, so that this never depends on
// VerifyConnection having run.
func peerOf(cs tls.ConnectionState) (Fingerprint, error) {
	if !cs.HandshakeComplete {
		return "", errors.New("pqtun: handshake not complete")
	}
	if err := peerCheck(cs); err != nil {
		return "", err
	}
	return FingerprintOf(cs.PeerCertificates[0].RawSubjectPublicKeyInfo), nil
}

func baseConfig(id *Identity) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: KeyExchanges,
		Certificates:     []tls.Certificate{id.cert},
		// The peer is checked by its pinned key (peerCheck, then the
		// allowlist after the handshake), not by a certificate authority.
		// crypto/tls verifies the handshake signature (CertificateVerify)
		// against the peer's leaf key.
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"pqtun/1"},
	}
}

func serverConfig(id *Identity) *tls.Config {
	c := baseConfig(id)
	c.ClientAuth = tls.RequireAnyClientCert
	c.VerifyConnection = peerCheck
	return c
}

func clientConfig(id *Identity) *tls.Config {
	c := baseConfig(id)
	c.ServerName = "pqtun"
	c.VerifyConnection = peerCheck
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
