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
	"sync"
	"syscall"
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
	w := &testWriter{t: t}
	t.Cleanup(func() { w.mu.Lock(); w.done = true; w.mu.Unlock() })
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// testWriter logs through t until the test's cleanup, after which servers
// still winding down write nowhere (t.Log after a test ends panics).
type testWriter struct {
	t    *testing.T
	mu   sync.Mutex
	done bool
}

func (w *testWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.done {
		w.t.Log(strings.TrimSpace(string(p)))
	}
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
	write := func(content string, mtime time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(path, mtime, mtime)
	}
	fixed := time.Now().Add(-time.Hour)
	write("# peers\n"+string(a.Fingerprint)+"  gateway 1  # pump house\n\n", fixed)
	pf, err := OpenPeersFile(path)
	if err != nil {
		t.Fatal(err)
	}
	peers, _ := pf.Peers()
	if peers[a.Fingerprint] != "gateway 1" || len(peers) != 1 {
		t.Fatalf("peers = %v", peers)
	}

	// Replaced by another peer, same size, same modification time (cp -p,
	// rsync -a): the change must still be seen.
	write("# peers\n"+string(b.Fingerprint)+"  gateway 1  # pump house\n\n", fixed)
	peers, _ = pf.Peers()
	if _, ok := peers[a.Fingerprint]; ok {
		t.Error("a removed peer is still allowed after a same-size, same-mtime edit")
	}
	if _, ok := peers[b.Fingerprint]; !ok {
		t.Error("new peer not seen")
	}

	// Broken, then deleted: fail closed.
	write("not a fingerprint\n", time.Now())
	if peers, err = pf.Peers(); err == nil || len(peers) != 0 {
		t.Errorf("broken peers file: %v, %v; want no peers and an error", peers, err)
	}
	os.Remove(path)
	if peers, err = pf.Peers(); err == nil || len(peers) != 0 {
		t.Errorf("deleted peers file: %v, %v; want no peers and an error", peers, err)
	}
}

func TestFingerprintCanonical(t *testing.T) {
	// 256 bits in base32 leave one data bit and four spare bits in the last
	// character, so it is always 'a' or 'q' (two different fingerprints).
	// The other 30 spellings decode to one of them and must be refused.
	fp := string(newID(t).Fingerprint)
	var accepted []string
	for _, c := range "abcdefghijklmnopqrstuvwxyz234567" {
		alt := fp[:len(fp)-1] + string(c)
		if _, err := ParseFingerprint(alt); err == nil {
			accepted = append(accepted, string(c))
		}
	}
	if strings.Join(accepted, "") != "aq" {
		t.Errorf("last characters accepted: %v, want [a q]", accepted)
	}
}

// Accept errors other than a closed listener (EMFILE and the like) must not
// stop the server.
func TestAcceptErrorsDoNotStop(t *testing.T) {
	ln := &flakyListener{Listener: listen(t), fails: 5}
	srvID, cliID := newID(t), newID(t)
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{Identity: srvID, Allowed: only(cliID.Fingerprint), Target: echo(t), Logger: logger(t)}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	cln := listen(t)
	cli := &Client{Identity: cliID, Allowed: only(srvID.Fingerprint), Remote: ln.Addr().String(), Logger: logger(t)}
	go cli.Serve(ctx, cln)
	got, err := roundTrip(t, cln.Addr().String(), []byte("still here"))
	if err != nil || string(got) != "still here" {
		t.Fatalf("after accept errors: %q, %v", got, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve returned %v after cancel, want nil", err)
	}
}

type flakyListener struct {
	net.Listener
	fails int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fails > 0 {
		l.fails--
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	}
	return l.Listener.Accept()
}

// A tunnel cut short on the encrypted side must reach the application as a
// reset, not as a clean end of stream.
func TestTruncationIsNotCleanEOF(t *testing.T) {
	srvID, cliID := newID(t), newID(t)
	app := listen(t)
	defer app.Close()
	readErr := make(chan error, 1)
	go func() {
		c, err := app.Accept()
		if err != nil {
			readErr <- err
			return
		}
		_, err = io.ReadAll(c)
		readErr <- err
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sln := listen(t)
	srv := &Server{Identity: srvID, Allowed: only(cliID.Fingerprint), Target: app.Addr().String(), Logger: logger(t)}
	go srv.Serve(ctx, sln)

	raw, err := net.Dial("tcp", sln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, clientConfig(cliID))
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	conn.Write([]byte("partial"))
	time.Sleep(100 * time.Millisecond)
	raw.Close() // no close_notify

	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("the application saw a clean end of stream after the tunnel was cut")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the application never saw the tunnel end")
	}
}

// Handshakes beyond MaxHandshakes are closed at once instead of queuing.
func TestMaxHandshakes(t *testing.T) {
	srvID := newID(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sln := listen(t)
	srv := &Server{Identity: srvID, Allowed: func(Fingerprint) bool { return true }, Target: echo(t), MaxHandshakes: 2, Logger: logger(t)}
	go srv.Serve(ctx, sln)
	// Two silent connections hold both slots.
	for range 2 {
		c, err := net.Dial("tcp", sln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	time.Sleep(100 * time.Millisecond)
	c, err := net.Dial("tcp", sln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("third connection: %v, want it closed at once", err)
	}
}
