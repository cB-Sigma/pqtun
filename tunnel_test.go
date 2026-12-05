package pqtun

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newID(t *testing.T) *Identity {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewIdentity(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func only(fps ...Fingerprint) func(Fingerprint) bool {
	return func(fp Fingerprint) bool {
		for _, f := range fps {
			if f == fp {
				return true
			}
		}
		return false
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// echo serves a plain TCP echo, standing in for the legacy application.
func echo(t *testing.T) string {
	ln := listen(t)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.(*net.TCPConn).CloseWrite()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

func logger(t *testing.T) *slog.Logger {
	return slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}

// start runs a server in front of target and a client in front of the
// server, and returns the client's plain address.
func start(t *testing.T, srvID, cliID *Identity, srvAllows, cliAllows func(Fingerprint) bool, target string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sln, cln := listen(t), listen(t)
	srv := &Server{Identity: srvID, Allowed: srvAllows, Target: target, Logger: logger(t)}
	cli := &Client{Identity: cliID, Allowed: cliAllows, Remote: sln.Addr().String(), Logger: logger(t)}
	done := make(chan struct{}, 2)
	go func() { srv.Serve(ctx, sln); done <- struct{}{} }()
	go func() { cli.Serve(ctx, cln); done <- struct{}{} }()
	t.Cleanup(func() { cancel(); <-done; <-done })
	return cln.Addr().String()
}

func roundTrip(t *testing.T, addr string, payload []byte) ([]byte, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() {
		c.Write(payload)
		c.(*net.TCPConn).CloseWrite()
	}()
	return io.ReadAll(c)
}

func TestTunnel(t *testing.T) {
	srvID, cliID := newID(t), newID(t)
	addr := start(t, srvID, cliID, only(cliID.Fingerprint), only(srvID.Fingerprint), echo(t))

	payload := make([]byte, 3<<20) // several TLS records, and a half-close at the end
	rand.Read(payload)
	got, err := roundTrip(t, addr, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo returned %d bytes, want the %d sent", len(got), len(payload))
	}
	// Several at once.
	errs := make(chan error, 8)
	for i := range 8 {
		go func() {
			p := bytes.Repeat([]byte{byte(i)}, 1000+i)
			got, err := roundTrip(t, addr, p)
			if err == nil && !bytes.Equal(got, p) {
				err = errors.New("mismatch")
			}
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

func TestRefusals(t *testing.T) {
	target := echo(t)
	srvID, cliID, stranger := newID(t), newID(t), newID(t)
	for name, tc := range map[string]struct{ srvAllows, cliAllows func(Fingerprint) bool }{
		"client not in server's peers": {only(stranger.Fingerprint), only(srvID.Fingerprint)},
		"server not the pinned key":    {only(cliID.Fingerprint), only(stranger.Fingerprint)},
		"nil Allowed":                  {nil, only(srvID.Fingerprint)},
	} {
		t.Run(name, func(t *testing.T) {
			addr := start(t, srvID, cliID, tc.srvAllows, tc.cliAllows, target)
			got, _ := roundTrip(t, addr, []byte("hello"))
			if len(got) != 0 {
				t.Fatalf("got %q through a tunnel that should have been refused", got)
			}
		})
	}
}

// A TLS client limited to classical key exchange must not get through, and
// neither may one with a classical key.
func TestClassicalRefused(t *testing.T) {
	srvID, cliID := newID(t), newID(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sln := listen(t)
	srv := &Server{Identity: srvID, Allowed: func(Fingerprint) bool { return true }, Target: echo(t), Logger: logger(t)}
	go srv.Serve(ctx, sln)

	dial := func(cfg *tls.Config) error {
		cfg.InsecureSkipVerify = true
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", sln.Addr().String(), cfg)
		if err != nil {
			return err
		}
		defer c.Close()
		// A TLS 1.3 server reports a refused client certificate after the
		// client thinks the handshake is done: look for it on the first read.
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte("x"))
		_, err = c.Read(make([]byte, 1))
		return err
	}

	if err := dial(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, Certificates: []tls.Certificate{cliID.cert}}); err == nil {
		t.Error("classical key exchange was accepted")
	}
	if err := dial(&tls.Config{MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cliID.cert}}); err == nil {
		t.Error("TLS 1.2 was accepted")
	}
	if err := dial(&tls.Config{Certificates: []tls.Certificate{ecdsaCert(t)}}); err == nil {
		t.Error("an ECDSA client key was accepted")
	}
	if err := dial(&tls.Config{}); err == nil {
		t.Error("a client without a key was accepted")
	}
	// And the control: the same raw client with an ML-DSA key gets through.
	if err := dial(&tls.Config{Certificates: []tls.Certificate{cliID.cert}}); err != nil {
		t.Errorf("a plain crypto/tls client with an ML-DSA key: %v", err)
	}
}

func ecdsaCert(t *testing.T) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	id, err := GenerateKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v, want 0600", st.Mode().Perm())
	}
	again, err := LoadKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Fingerprint != id.Fingerprint {
		t.Errorf("fingerprint changed on reload: %s, %s", id.Fingerprint, again.Fingerprint)
	}
	if _, err := GenerateKeyFile(path); err == nil {
		t.Error("keygen overwrote an existing key")
	}
	if _, err := ParseFingerprint(string(id.Fingerprint)); err != nil {
		t.Error(err)
	}
	if _, err := ParseFingerprint(strings.ToUpper(string(id.Fingerprint))); err != nil {
		t.Error("upper-case fingerprint refused:", err)
	}
	for _, bad := range []string{"", "pq1", "pq1abc", "sha256:abc", string(id.Fingerprint) + "a"} {
		if _, err := ParseFingerprint(bad); err == nil {
			t.Errorf("ParseFingerprint(%q) accepted", bad)
		}
	}
}

func TestPeersFile(t *testing.T) {
	a, b := newID(t), newID(t)
	path := filepath.Join(t.TempDir(), "peers")
	os.WriteFile(path, []byte("# peers\n"+string(a.Fingerprint)+"  gateway 1  # pump house\n\n"), 0o644)
	pf, err := OpenPeersFile(path)
	if err != nil {
		t.Fatal(err)
	}
	peers, _ := pf.Peers()
	if peers[a.Fingerprint] != "gateway 1" || len(peers) != 1 {
		t.Fatalf("peers = %v", peers)
	}
	// Changed: picked up without reopening.
	os.WriteFile(path, []byte(string(b.Fingerprint)+"\n"), 0o644)
	os.Chtimes(path, time.Now().Add(time.Minute), time.Now().Add(time.Minute))
	if peers, _ = pf.Peers(); len(peers) != 1 || peers[b.Fingerprint] != "" {
		t.Fatalf("after change: %v", peers)
	}
	if _, ok := peers[b.Fingerprint]; !ok {
		t.Fatal("new peer not seen")
	}
	// Broken: the last good set stays, with an error.
	os.WriteFile(path, []byte("not a fingerprint\n"), 0o644)
	os.Chtimes(path, time.Now().Add(2*time.Minute), time.Now().Add(2*time.Minute))
	peers, err = pf.Peers()
	if err == nil {
		t.Error("broken peers file: no error")
	}
	if _, ok := peers[b.Fingerprint]; !ok {
		t.Error("broken peers file: last good set lost")
	}
}
