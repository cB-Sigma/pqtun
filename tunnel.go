package pqtun

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults for the timeouts a zero value leaves unset.
const (
	DefaultHandshakeTimeout = 10 * time.Second
	DefaultDialTimeout      = 10 * time.Second
	// DefaultMaxHandshakes bounds the work unauthenticated connections can
	// cause: each handshake costs an ML-KEM operation and an ML-DSA signature.
	DefaultMaxHandshakes = 256
)

// Server accepts pqtun connections from allowed peers and forwards each one,
// decrypted, to a plain TCP address.
type Server struct {
	Identity *Identity
	// Allowed reports whether a peer may connect. It is asked once per
	// connection, so it may change while the server runs.
	Allowed func(Fingerprint) bool
	// Target is the plain TCP address connections are forwarded to.
	Target string

	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	// MaxHandshakes caps handshakes in progress; connections beyond it are
	// closed at once. Zero means DefaultMaxHandshakes.
	MaxHandshakes int
	Logger        *slog.Logger
}

// Client accepts plain TCP connections and forwards each one over pqtun to a
// Server whose key is allowed.
type Client struct {
	Identity *Identity
	// Allowed reports whether the server's key is the one expected.
	Allowed func(Fingerprint) bool
	// Remote is the pqtun server address.
	Remote string

	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	// MaxHandshakes caps handshakes in progress; connections beyond it are
	// closed at once. Zero means DefaultMaxHandshakes.
	MaxHandshakes int
	Logger        *slog.Logger
}

// Serve accepts on ln until ctx is done or ln fails. It closes ln on return,
// closes open tunnels and waits for them to end.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	return serve(ctx, ln, s.logger(), s.MaxHandshakes, s.handle)
}

// Serve accepts plain connections on ln until ctx is done or ln fails. It
// closes ln on return, closes open tunnels and waits for them to end.
func (c *Client) Serve(ctx context.Context, ln net.Listener) error {
	return serve(ctx, ln, c.logger(), c.MaxHandshakes, c.handle)
}

// limiter admits a bounded number of handshakes at a time.
type limiter chan struct{}

func (l limiter) try() bool {
	select {
	case l <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l limiter) done() { <-l }

func serve(ctx context.Context, ln net.Listener, log *slog.Logger, maxHandshakes int, handle func(context.Context, net.Conn, limiter)) error {
	var wg sync.WaitGroup
	defer wg.Wait() // runs last: after cancel has closed the listener and the tunnels
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	if maxHandshakes <= 0 {
		maxHandshakes = DefaultMaxHandshakes
	}
	hs := make(limiter, maxHandshakes)
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Out of file descriptors (EMFILE, ENFILE), ENOBUFS and the like:
			// back off and keep serving, as net/http does. Returning here
			// would let anyone stop the server by opening connections.
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			log.Warn("accept failed, retrying", "err", err, "in", delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			handle(ctx, conn, hs)
		}()
	}
}

func (s *Server) handle(ctx context.Context, raw net.Conn, hs limiter) {
	defer raw.Close()
	log := s.logger().With("from", raw.RemoteAddr().String())
	if !hs.try() {
		log.Warn("too many handshakes in progress, connection closed")
		return
	}
	conn := tls.Server(&watchedConn{Conn: raw}, serverConfig(s.Identity))
	hctx, cancel := context.WithTimeout(ctx, or(s.HandshakeTimeout, DefaultHandshakeTimeout))
	err := conn.HandshakeContext(hctx)
	cancel()
	hs.done()
	if err != nil {
		log.Warn("handshake failed", "err", err)
		return
	}
	cs := conn.ConnectionState()
	peer, err := peerOf(cs)
	if err == nil && (s.Allowed == nil || !s.Allowed(peer)) {
		err = fmt.Errorf("pqtun: peer %s is not allowed", peer)
	}
	if err != nil {
		log.Warn("peer refused", "err", err)
		abort(conn)
		return
	}
	log = log.With("peer", string(peer))

	d := net.Dialer{Timeout: or(s.DialTimeout, DefaultDialTimeout)}
	target, err := d.DialContext(ctx, "tcp", s.Target)
	if err != nil {
		log.Error("target unreachable", "to", s.Target, "err", err)
		abort(conn)
		return
	}
	defer target.Close()
	defer context.AfterFunc(ctx, func() { abort(conn); abort(target) })()
	log.Info("tunnel open", "to", s.Target, "kex", cs.CurveID.String(), "key", keyName(cs))
	start := time.Now()
	received, sent, err := pipe(conn, target)
	closed(log, start, sent, received, err)
}

func (c *Client) handle(ctx context.Context, local net.Conn, hs limiter) {
	defer local.Close()
	log := c.logger().With("from", local.RemoteAddr().String(), "to", c.Remote)
	if !hs.try() {
		log.Warn("too many handshakes in progress, connection closed")
		abort(local)
		return
	}
	hctx, cancel := context.WithTimeout(ctx, or(c.DialTimeout, DefaultDialTimeout)+or(c.HandshakeTimeout, DefaultHandshakeTimeout))
	nd := net.Dialer{Timeout: or(c.DialTimeout, DefaultDialTimeout)}
	raw, err := nd.DialContext(hctx, "tcp", c.Remote)
	var conn *tls.Conn
	if err == nil {
		conn = tls.Client(&watchedConn{Conn: raw}, clientConfig(c.Identity))
		if err = conn.HandshakeContext(hctx); err != nil {
			raw.Close()
		}
	}
	cancel()
	hs.done()
	if err != nil {
		log.Warn("handshake failed", "err", err)
		abort(local)
		return
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	peer, err := peerOf(cs)
	if err == nil && (c.Allowed == nil || !c.Allowed(peer)) {
		err = fmt.Errorf("pqtun: server key %s is not the pinned one", peer)
	}
	if err != nil {
		log.Warn("server refused", "err", err)
		abort(conn)
		abort(local)
		return
	}
	defer context.AfterFunc(ctx, func() { abort(conn); abort(local) })()
	log = log.With("peer", string(peer))
	log.Info("tunnel open", "kex", cs.CurveID.String(), "key", keyName(cs))
	start := time.Now()
	sent, received, err := pipe(local, conn)
	closed(log, start, sent, received, err)
}

type closeWriter interface{ CloseWrite() error }

// errTruncated ends a tunnel whose peer stopped without a TLS close_notify.
// crypto/tls reports that as a clean io.EOF when it falls on a record
// boundary, which would let a forged TCP FIN end the stream unnoticed.
var errTruncated = errors.New("pqtun: peer ended the connection without TLS close_notify")

// watchedConn records whether the connection under a tls.Conn has ended. A
// tls.Conn that returns io.EOF after a close_notify has not read the TCP end
// (it stops at the alert), so an ended watchedConn means a truncation.
type watchedConn struct {
	net.Conn
	ended atomic.Bool
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.ended.Store(true)
	}
	return n, err
}

// truncated reports whether a clean end read from c was in fact a truncation.
func truncated(c net.Conn) bool {
	tc, ok := c.(*tls.Conn)
	if !ok {
		return false
	}
	w, ok := tc.NetConn().(*watchedConn)
	return ok && w.ended.Load()
}

// abort closes c so that its peer sees a failure, not an orderly end: a TCP
// reset, and for TLS no close_notify (which would read as a clean EOF).
func abort(c net.Conn) {
	raw := c
	if tc, ok := c.(*tls.Conn); ok {
		raw = tc.NetConn()
	}
	if w, ok := raw.(*watchedConn); ok {
		raw = w.Conn
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		tcp.SetLinger(0)
	}
	raw.Close()
}

// pipe copies both ways until both directions end, passing on half-closes. It
// returns the bytes copied from a to b and from b to a, and the first error
// that ended a direction, if any.
func pipe(a, b net.Conn) (aToB, bToA int64, err error) {
	var wg sync.WaitGroup
	var n1, n2 atomic.Int64
	var once sync.Once
	cp := func(dst, src net.Conn, n *atomic.Int64) {
		defer wg.Done()
		c, cerr := io.Copy(dst, src)
		n.Store(c)
		if cerr == nil && truncated(src) {
			cerr = errTruncated
		}
		if cw, ok := dst.(closeWriter); ok && cerr == nil {
			cw.CloseWrite()
			return
		}
		if cerr != nil {
			once.Do(func() { err = cerr })
		}
		// An error one way ends both ways, with a reset rather than a clean
		// close: a tunnel cut short (a TLS stream ending without
		// close_notify, perhaps a forged FIN) must not look to the
		// application like a complete stream.
		abort(a)
		abort(b)
	}
	wg.Add(2)
	go cp(b, a, &n1)
	go cp(a, b, &n2)
	wg.Wait()
	if errors.Is(err, net.ErrClosed) {
		err = nil // our own Close after the other direction ended
	}
	return n1.Load(), n2.Load(), err
}

// closed logs the end of a tunnel, as a warning if it ended in an error (for
// a client, that is also how a server's refusal shows: TLS 1.3 tells the
// client after its side of the handshake is done).
func closed(log *slog.Logger, start time.Time, sent, received int64, err error) {
	args := []any{"sent", sent, "received", received, "duration", time.Since(start).Round(time.Millisecond)}
	if err != nil {
		log.Warn("tunnel closed", append(args, "err", err)...)
		return
	}
	log.Info("tunnel closed", args...)
}

func or(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (s *Server) logger() *slog.Logger { return orLogger(s.Logger) }
func (c *Client) logger() *slog.Logger { return orLogger(c.Logger) }

func orLogger(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}
	return slog.New(slog.DiscardHandler)
}
