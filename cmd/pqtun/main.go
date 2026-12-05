// Command pqtun puts post-quantum encryption on any TCP connection.
//
//	pqtun keygen [-o pqtun.key]
//	pqtun fingerprint [-key pqtun.key]
//	pqtun server -listen :9443 -to 127.0.0.1:1883 -peers peers.txt
//	pqtun client -listen 127.0.0.1:1883 -to server:9443 -pin pq1...
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/cB-Sigma/pqtun"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = ""

const usage = `pqtun: post-quantum encryption for any TCP connection.

Usage:
  pqtun keygen      [-o FILE]                  make this end's key, print its fingerprint
  pqtun fingerprint [-key FILE]                print the fingerprint of a key
  pqtun server -listen ADDR -to ADDR -peers FILE [-key FILE]
                                               accept pqtun, forward plain TCP to -to
  pqtun client -listen ADDR -to ADDR -pin FP [-pin FP...] [-key FILE]
                                               accept plain TCP, forward over pqtun to -to
  pqtun version

The key is read from -key, else $PQTUN_KEY, else $CREDENTIALS_DIRECTORY/pqtun.key
(systemd LoadCredential), else ./pqtun.key.

Run "pqtun COMMAND -h" for the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "keygen":
		err = keygen(args)
	case "fingerprint":
		err = fingerprint(args)
	case "server":
		err = server(args)
	case "client":
		err = client(args)
	case "version", "-version", "--version":
		fmt.Println("pqtun", versionString())
	case "help", "-h", "-help", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "pqtun: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "pqtun:", err)
		}
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("o", "pqtun.key", "file to write the private key to (never overwritten)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, err := pqtun.GenerateKeyFile(*out)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s (ML-DSA-65, keep it private)\n", *out)
	fmt.Println(id.Fingerprint)
	return nil
}

func fingerprint(args []string) error {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	key := fs.String("key", "", "private key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, err := loadKey(*key)
	if err != nil {
		return err
	}
	fmt.Println(id.Fingerprint)
	return nil
}

type common struct {
	listen, to, key, logFormat string
	fs                         *flag.FlagSet
}

func newCommon(name, listenHelp, toHelp string) *common {
	c := &common{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	c.fs.StringVar(&c.listen, "listen", "", listenHelp)
	c.fs.StringVar(&c.to, "to", "", toHelp)
	c.fs.StringVar(&c.key, "key", "", "private key file (see pqtun -h for the default)")
	c.fs.StringVar(&c.logFormat, "log", "text", "log format: text or json")
	return c
}

func (c *common) parse(args []string) (*pqtun.Identity, *slog.Logger, error) {
	if err := c.fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if c.fs.NArg() > 0 {
		return nil, nil, fmt.Errorf("%s: unexpected argument %q", c.fs.Name(), c.fs.Arg(0))
	}
	if c.listen == "" || c.to == "" {
		return nil, nil, fmt.Errorf("%s: -listen and -to are required", c.fs.Name())
	}
	var h slog.Handler
	switch c.logFormat {
	case "text":
		h = slog.NewTextHandler(os.Stderr, nil)
	case "json":
		h = slog.NewJSONHandler(os.Stderr, nil)
	default:
		return nil, nil, fmt.Errorf("-log: %q is not text or json", c.logFormat)
	}
	id, err := loadKey(c.key)
	if err != nil {
		return nil, nil, err
	}
	return id, slog.New(h), nil
}

type pinList []pqtun.Fingerprint

func (p *pinList) String() string { return fmt.Sprint(*p) }
func (p *pinList) Set(s string) error {
	for f := range strings.SplitSeq(s, ",") {
		fp, err := pqtun.ParseFingerprint(f)
		if err != nil {
			return err
		}
		*p = append(*p, fp)
	}
	return nil
}

func server(args []string) error {
	c := newCommon("server", "address to accept pqtun connections on, e.g. :9443", "plain TCP address to forward to, e.g. 127.0.0.1:1883")
	peersPath := c.fs.String("peers", "", "file of allowed client fingerprints, read again when it changes")
	id, log, err := c.parse(args)
	if err != nil {
		return err
	}
	if *peersPath == "" {
		return errors.New("server: -peers is required")
	}
	pf, err := pqtun.OpenPeersFile(*peersPath)
	if err != nil {
		return err
	}
	allowed := func(fp pqtun.Fingerprint) bool {
		peers, err := pf.Peers()
		if err != nil {
			log.Error("peers file unreadable: refusing every peer until it is fixed", "err", err)
			return false
		}
		_, ok := peers[fp]
		return ok
	}
	ln, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	log.Info("pqtun server", "version", versionString(), "listen", ln.Addr().String(), "to", c.to, "fingerprint", string(id.Fingerprint))
	s := &pqtun.Server{Identity: id, Allowed: allowed, Target: c.to, Logger: log}
	return s.Serve(signalContext(), ln)
}

func client(args []string) error {
	c := newCommon("client", "plain TCP address for the application to connect to, e.g. 127.0.0.1:1883", "pqtun server address, e.g. server.example:9443")
	var pins pinList
	c.fs.Var(&pins, "pin", "fingerprint of the server's key (repeat, or separate with commas, to allow several)")
	id, log, err := c.parse(args)
	if err != nil {
		return err
	}
	if len(pins) == 0 {
		return errors.New("client: -pin is required")
	}
	ln, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	log.Info("pqtun client", "version", versionString(), "listen", ln.Addr().String(), "to", c.to, "fingerprint", string(id.Fingerprint))
	cl := &pqtun.Client{
		Identity: id,
		Allowed: func(fp pqtun.Fingerprint) bool {
			for _, p := range pins {
				if p == fp {
					return true
				}
			}
			return false
		},
		Remote: c.to,
		Logger: log,
	}
	return cl.Serve(signalContext(), ln)
}

func loadKey(flagPath string) (*pqtun.Identity, error) {
	path := flagPath
	if path == "" {
		path = os.Getenv("PQTUN_KEY")
	}
	if path == "" {
		if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
			// Under systemd the key is the credential, or nothing: never
			// fall back to a file in the working directory.
			path = filepath.Join(dir, "pqtun.key")
		}
	}
	if path == "" {
		path = "pqtun.key"
	}
	id, err := pqtun.LoadKeyFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w (make one with: pqtun keygen -o %s)", err, path)
	}
	if err == nil {
		if st, serr := os.Stat(path); serr == nil && st.Mode().Perm()&0o004 != 0 {
			fmt.Fprintf(os.Stderr, "pqtun: warning: %s is readable by every user (mode %v); chmod o-r %s\n", path, st.Mode().Perm(), path)
		}
	}
	return id, err
}

func signalContext() context.Context {
	ctx, _ := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	return ctx
}

func versionString() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
