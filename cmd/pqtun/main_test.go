package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCLI builds the command and runs it as a user would: two keygens, a
// server in front of a plain TCP application, a client in front of the server.
func TestCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "pqtun")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("pqtun %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	srvFP := run("keygen", "-o", "srv.key")
	cliFP := run("keygen", "-o", "cli.key")
	if got := run("fingerprint", "-key", "srv.key"); got != srvFP {
		t.Fatalf("fingerprint %s, keygen said %s", got, srvFP)
	}
	if err := exec.Command(bin, "keygen", "-o", filepath.Join(dir, "srv.key")).Run(); err == nil {
		t.Fatal("keygen overwrote a key")
	}
	os.WriteFile(filepath.Join(dir, "peers.txt"), []byte(cliFP+"  test-client\n"), 0o644)

	// The legacy application: answers one line.
	app, _ := net.Listen("tcp", "127.0.0.1:0")
	defer app.Close()
	go func() {
		for {
			c, err := app.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			io.WriteString(c, "legacy app got: "+line)
			c.Close()
		}
	}()

	srvAddr, cliAddr := freeAddr(t), freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := func(env []string, args ...string) *syncBuffer {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), env...)
		log := &syncBuffer{}
		cmd.Stderr = log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cancel()
			cmd.Wait()
			t.Logf("pqtun %s:\n%s", args[0], log.String())
		})
		return log
	}
	start(nil, "server", "-listen", srvAddr, "-to", app.Addr().String(), "-peers", "peers.txt", "-key", "srv.key")
	cliLog := start([]string{"PQTUN_KEY=cli.key"}, "client", "-listen", cliAddr, "-to", srvAddr, "-pin", srvFP)

	var c net.Conn
	var err error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if c, err = net.Dial("tcp", cliAddr); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "hello\n")
	got, _ := io.ReadAll(c)
	if string(got) != "legacy app got: hello\n" {
		t.Fatalf("got %q", got)
	}
	time.Sleep(100 * time.Millisecond)
	if !strings.Contains(cliLog.String(), "kex=X25519MLKEM768 key=ML-DSA-65") {
		t.Errorf("client log does not show the post-quantum handshake")
	}
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// syncBuffer is a log the process writes while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
