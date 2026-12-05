package pqtun

import (
	"context"
	"crypto/tls"
	"errors"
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
	Logger           *slog.Logger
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
	Logger           *slog.Logger
}

// Serve accepts on ln until ctx is done or ln fails. It closes ln on return
// and waits for open tunnels to finish.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	return serve(ctx, ln, s.logger(), s.handle)
}

// Serve accepts plain connections on ln until ctx is done or ln fails. It
// closes ln on return and waits for open tunnels to finish.
func (c *Client) Serve(ctx context.Context, ln net.Listener) error {
	return serve(ctx, ln, c.logger(), c.handle)
}

func serve(ctx context.Context, ln net.Listener, log *slog.Logger, handle func(context.Context, net.Conn)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	var wg sync.WaitGroup
	defer wg.Wait()
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				// Out of file descriptors and the like: back off, as net/http does.
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				log.Warn("accept failed, retrying", "err", err, "in", delay)
				time.Sleep(delay)
				continue
			}
			return err
		}
		delay = 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			handle(ctx, conn)
		}()
	}
}

func (s *Server) handle(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	log := s.logger().With("from", raw.RemoteAddr().String())
	var peer Fingerprint
	allowed := s.Allowed
	if allowed == nil {
		allowed = func(Fingerprint) bool { return false }
	}
	conn := tls.Server(raw, serverConfig(s.Identity, allowed, &peer))
	hctx, cancel := context.WithTimeout(ctx, or(s.HandshakeTimeout, DefaultHandshakeTimeout))
	err := conn.HandshakeContext(hctx)
	cancel()
	if err != nil {
		log.Warn("handshake refused", "peer", string(peer), "err", err)
		return
	}
	cs := conn.ConnectionState()
	log = log.With("peer", string(peer))

	d := net.Dialer{Timeout: or(s.DialTimeout, DefaultDialTimeout)}
	target, err := d.DialContext(ctx, "tcp", s.Target)
	if err != nil {
		log.Error("target unreachable", "to", s.Target, "err", err)
		return
	}
	defer target.Close()
	defer context.AfterFunc(ctx, func() { conn.Close(); target.Close() })()
	log.Info("tunnel open", "to", s.Target, "kex", cs.CurveID.String(), "key", keyName(cs))
	start := time.Now()
	received, sent, err := pipe(conn, target)
	closed(log, start, sent, received, err)
}

func (c *Client) handle(ctx context.Context, local net.Conn) {
	defer local.Close()
	log := c.logger().With("from", local.RemoteAddr().String(), "to", c.Remote)
	var peer Fingerprint
	allowed := c.Allowed
	if allowed == nil {
		allowed = func(Fingerprint) bool { return false }
	}
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: or(c.DialTimeout, DefaultDialTimeout)},
		Config:    clientConfig(c.Identity, allowed, &peer),
	}
	hctx, cancel := context.WithTimeout(ctx, or(c.DialTimeout, DefaultDialTimeout)+or(c.HandshakeTimeout, DefaultHandshakeTimeout))
	nc, err := d.DialContext(hctx, "tcp", c.Remote)
	cancel()
	if err != nil {
		log.Warn("tunnel refused", "peer", string(peer), "err", err)
		return
	}
	conn := nc.(*tls.Conn)
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close(); local.Close() })()
	cs := conn.ConnectionState()
	log = log.With("peer", string(peer))
	log.Info("tunnel open", "kex", cs.CurveID.String(), "key", keyName(cs))
	start := time.Now()
	sent, received, err := pipe(local, conn)
	closed(log, start, sent, received, err)
}

type closeWriter interface{ CloseWrite() error }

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
		if cw, ok := dst.(closeWriter); ok && cerr == nil {
			cw.CloseWrite()
			return
		}
		if cerr != nil {
			once.Do(func() { err = cerr })
		}
		// An error one way ends both ways.
		a.Close()
		b.Close()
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
