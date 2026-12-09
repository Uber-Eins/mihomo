//go:build !no_tor

package outbound

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
)

const (
	torTestMode    = "MIHOMO_TEST_TOR"
	torTestDelay   = "MIHOMO_TEST_TOR_PORT_DELAY"
	torTestLock    = "MIHOMO_TEST_TOR_LOCK"
	torTestTimeout = 5 * time.Second
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(torTestMode); mode != "" {
		if err := runFakeTor(mode); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runFakeTor(mode string) error {
	args := make(map[string]string)
	for i := 1; i+1 < len(os.Args); i += 2 {
		args[os.Args[i]] = os.Args[i+1]
	}
	dataDir := args["--DataDirectory"]
	if os.Getenv(torTestLock) != "" {
		file := filepath.Join(dataDir, "helper-lock")
		lock, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				_ = os.WriteFile(filepath.Join(dataDir, "helper-conflict"), nil, 0o600)
			}
			return err
		}
		lock.Close()
		defer os.Remove(file)
	}
	starts, err := os.OpenFile(filepath.Join(dataDir, "helper-starts"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(starts, os.Getpid())
	starts.Close()
	if err != nil {
		return err
	}
	if mode == "exit" {
		return errors.New("fake tor exited before publishing its control port")
	}
	if delay := os.Getenv(torTestDelay); delay != "" {
		d, err := time.ParseDuration(delay)
		if err != nil {
			return err
		}
		time.Sleep(d)
	}

	control, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer control.Close()
	socks, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer socks.Close()
	if err := os.WriteFile(args["--ControlPortWriteToFile"], []byte("PORT="+control.Addr().String()+"\n"), 0o600); err != nil {
		return err
	}
	conn, err := control.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()

	var proxy string
	var user socks5.User
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		command, value, _ := strings.Cut(scanner.Text(), " ")
		reply := "250 OK\r\n"
		switch command {
		case "PROTOCOLINFO":
			if mode == "stall-control" {
				if err := os.WriteFile(filepath.Join(dataDir, "helper-control"), nil, 0o600); err != nil {
					return err
				}
				_, err := io.Copy(io.Discard, conn)
				return err
			}
			reply = "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n"
		case "AUTHENTICATE", "TAKEOWNERSHIP":
		case "SETCONF":
			for _, field := range strings.Fields(value) {
				key, val, _ := strings.Cut(field, "=")
				switch key {
				case "Socks5Proxy":
					proxy = val
				case "Socks5ProxyUsername":
					user.Username = val
				case "Socks5ProxyPassword":
					user.Password = val
				case "DisableNetwork":
					if val == "0" {
						go serveFakeTorSOCKS(socks, proxy, user)
					}
				}
			}
		case "GETINFO":
			reply = fmt.Sprintf("250-net/listeners/socks=%q\r\n250 OK\r\n", socks.Addr().String())
		case "QUIT":
			_, err := io.WriteString(conn, "250 closing connection\r\n")
			return err
		default:
			return fmt.Errorf("unexpected control command: %s", scanner.Text())
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func serveFakeTorSOCKS(listener net.Listener, proxy string, user socks5.User) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go fakeTorSOCKS(conn, proxy, user)
	}
}

func fakeTorSOCKS(conn net.Conn, proxy string, user socks5.User) {
	defer conn.Close()
	var buf [socks5.MaxAddrLen]byte
	if _, err := io.ReadFull(conn, buf[:3]); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, buf[:3]); err != nil || buf[1] != socks5.CmdConnect {
		return
	}
	addr, err := socks5.ReadAddr(conn, buf[:])
	if err != nil {
		return
	}
	reply := []byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}
	if !strings.HasPrefix(addr.String(), "fail.") {
		upstream, err := net.DialTimeout("tcp", proxy, torTestTimeout)
		if err == nil {
			defer upstream.Close()
			if bound, err := socks5.ClientHandshake(upstream, addr, socks5.CmdConnect, &user); err == nil {
				if _, err := conn.Write(append([]byte{5, 0, 0}, bound...)); err == nil {
					N.Relay(conn, upstream)
				}
				return
			}
		}
	}
	_, _ = conn.Write(reply)
}

type torTestDialer struct {
	C.Dialer
}

func (torTestDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host != "127.0.0.1" && host != "echo.invalid" {
		return nil, fmt.Errorf("unexpected bridge destination %s", address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
}

func setupTestTor(t *testing.T, mode string) {
	t.Helper()
	t.Setenv(torTestMode, mode)
	t.Setenv(torTestDelay, "")
	t.Setenv(torTestLock, "")
	t.Setenv("GORACE", os.Getenv("GORACE")+" atexit_sleep_ms=0")
	home := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	t.Cleanup(func() { C.SetHomeDir(home) })
}

func newTestTor(t *testing.T) *Tor {
	t.Helper()
	proxy, err := NewTor(TorOption{
		BasicOption:    BasicOption{DialerForAPI: torTestDialer{}},
		Name:           t.Name(),
		ExecutablePath: os.Args[0],
		DataDirectory:  "tor",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		proxy.mu.Lock()
		p, start := proxy.process, proxy.starting
		proxy.mu.Unlock()
		_ = proxy.Close()
		if start != nil {
			waitTestTor(t, start.done, "startup to finish")
		}
		if p != nil {
			waitTestTor(t, p.done, "process to exit")
		}
	})
	return proxy
}

func torEchoTarget(t *testing.T) C.Metadata {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(torTestTimeout))
				if _, err := io.WriteString(conn, "ready\n"); err == nil {
					_, _ = io.Copy(conn, conn)
				}
			}()
		}
	}()
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	return C.Metadata{DstIP: addr.Addr().Unmap(), DstPort: addr.Port()}
}

func testTorEcho(proxy *Tor, target C.Metadata) error {
	ctx, cancel := context.WithTimeout(context.Background(), torTestTimeout)
	defer cancel()
	conn, err := proxy.DialContext(ctx, &target)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(torTestTimeout))
	payload := strings.Repeat("echo through tor\n", 4096)
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(conn, payload)
		written <- err
	}()
	want := "ready\n" + payload
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if err := <-written; err != nil {
		return err
	}
	if string(buf) != want {
		return errors.New("echo payload mismatch")
	}
	return nil
}

func waitTestTor(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(torTestTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func waitTestTorFile(t *testing.T, proxy *Tor, name string) *torProcess {
	t.Helper()
	deadline := time.After(torTestTimeout)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(filepath.Join(proxy.dataDir, name)); err == nil {
			torDataDirOwners.Lock()
			owner := torDataDirOwners.m[proxy.dataDir]
			var p *torProcess
			if owner != nil {
				p = owner.process
			}
			torDataDirOwners.Unlock()
			if p != nil {
				return p
			}
		}
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for fake tor to write %s", name)
		case <-ticker.C:
		}
	}
}

func checkTorStarts(t *testing.T, proxy *Tor, want int) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(proxy.dataDir, "helper-starts"))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(strings.Fields(string(data))); got != want {
		t.Fatalf("tor starts = %d, want %d", got, want)
	}
}

func TestTorConcurrentDial(t *testing.T) {
	setupTestTor(t, "run")
	proxy := newTestTor(t)
	target := torEchoTarget(t)
	const count = 8
	begin := make(chan struct{})
	results := make(chan error, count)
	for i := 0; i < count; i++ {
		addr := target
		if i%2 != 0 {
			addr.Host, addr.DstIP = "echo.invalid", netip.Addr{}
		}
		go func() {
			<-begin
			results <- testTorEcho(proxy, addr)
		}()
	}
	close(begin)
	for i := 0; i < count; i++ {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	checkTorStarts(t, proxy, 1)
}

func TestTorSOCKSError(t *testing.T) {
	setupTestTor(t, "run")
	proxy := newTestTor(t)
	ctx, cancel := context.WithTimeout(context.Background(), torTestTimeout)
	defer cancel()
	conn, err := proxy.DialContext(ctx, &C.Metadata{Host: "fail.invalid", DstPort: 443})
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, socks5.ErrHostUnreachable) {
		t.Fatalf("DialContext error = %v, want SOCKS REP 4", err)
	}
}

func TestTorRestart(t *testing.T) {
	setupTestTor(t, "run")
	proxy := newTestTor(t)
	target := torEchoTarget(t)
	if err := testTorEcho(proxy, target); err != nil {
		t.Fatal(err)
	}
	p := proxy.process
	if err := p.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	waitTestTor(t, p.done, "killed process to exit")
	if err := testTorEcho(proxy, target); err != nil {
		t.Fatal(err)
	}
	checkTorStarts(t, proxy, 2)
}

func TestTorTakeover(t *testing.T) {
	setupTestTor(t, "run")
	t.Setenv(torTestLock, "1")
	old, next := newTestTor(t), newTestTor(t)
	target := torEchoTarget(t)
	if err := testTorEcho(old, target); err != nil {
		t.Fatal(err)
	}
	p := old.process
	if err := testTorEcho(next, target); err != nil {
		t.Fatal(err)
	}
	waitTestTor(t, p.done, "old process to exit")
	_ = old.Close()
	if err := testTorEcho(next, target); err != nil {
		t.Fatal(err)
	}
	checkTorStarts(t, next, 2)
}

func TestTorCloseDuringStartup(t *testing.T) {
	for _, phase := range []string{"control-port", "control-command"} {
		t.Run(phase, func(t *testing.T) {
			mode, ready := "run", "helper-starts"
			if phase == "control-command" {
				mode, ready = "stall-control", "helper-control"
			}
			setupTestTor(t, mode)
			if phase == "control-port" {
				t.Setenv(torTestDelay, "10s")
			}
			proxy := newTestTor(t)
			target := &C.Metadata{Host: "fail.invalid", DstPort: 443}
			shortDial := make(chan error, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			go func() {
				_, err := proxy.DialContext(ctx, target)
				shortDial <- err
			}()
			select {
			case err := <-shortDial:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("short dial error = %v, want DeadlineExceeded", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("short dial did not respect its context")
			}
			p := waitTestTorFile(t, proxy, ready)
			select {
			case <-p.done:
				t.Fatal("short dial stopped the shared startup")
			default:
			}
			proxy.mu.Lock()
			start := proxy.starting
			proxy.mu.Unlock()
			if start == nil {
				t.Fatal("expected startup to still be pending")
			}
			longDial := make(chan error, 1)
			go func() {
				_, err := proxy.DialContext(context.Background(), target)
				longDial <- err
			}()

			closed := make(chan struct{})
			go func() {
				_ = proxy.Close()
				close(closed)
			}()
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("Close blocked on startup")
			}
			select {
			case err := <-longDial:
				if !errors.Is(err, errTorClosed) {
					t.Fatalf("waiting dial error = %v, want errTorClosed", err)
				}
			case <-time.After(torTestTimeout):
				t.Fatal("waiting dial did not return after Close")
			}
			waitTestTor(t, p.done, "canceled process to exit")
			waitTestTor(t, start.done, "canceled startup to finish")
		})
	}
}

func TestTorConcurrentTakeover(t *testing.T) {
	setupTestTor(t, "run")
	t.Setenv(torTestLock, "1")
	t.Setenv(torTestDelay, "300ms")
	first, second := newTestTor(t), newTestTor(t)
	target := torEchoTarget(t)
	begin := make(chan struct{})
	results := make(chan error, 2)
	for _, proxy := range []*Tor{first, second} {
		go func(proxy *Tor) {
			<-begin
			results <- testTorEcho(proxy, target)
		}(proxy)
	}
	close(begin)
	a, b := <-results, <-results
	if a != nil && b != nil {
		t.Errorf("neither dial succeeded: %v; %v", a, b)
	}
	if _, err := os.Stat(filepath.Join(first.dataDir, "helper-conflict")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("same-directory process overlap check: %v", err)
	}
	checkTorStarts(t, first, 2)
}

func TestTorStartupFailureRetry(t *testing.T) {
	setupTestTor(t, "exit")
	proxy := newTestTor(t)
	target := torEchoTarget(t)
	if err := testTorEcho(proxy, target); err == nil || !strings.Contains(err.Error(), "tor exited during startup") {
		t.Fatalf("startup error = %v, want early exit", err)
	}
	t.Setenv(torTestMode, "run")
	if err := testTorEcho(proxy, target); err != nil {
		t.Fatal(err)
	}
	checkTorStarts(t, proxy, 2)
}

func TestTorWaitControlPort(t *testing.T) {
	file := filepath.Join(t.TempDir(), "control-port")
	p := &torProcess{done: make(chan struct{})}
	if err := os.WriteFile(file, []byte("PORT=127.0.0.1:"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if addr, err := p.waitControlPort(ctx, file); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("partial line: got %q, %v; want deadline error", addr, err)
	}
	if err := os.WriteFile(file, []byte("PORT=127.0.0.1:1234\r\nPORT=127.0.0.1:5678\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), torTestTimeout)
	defer cancel()
	if addr, err := p.waitControlPort(ctx, file); addr != "127.0.0.1:1234" || err != nil {
		t.Fatalf("multiple lines: got %q, %v; want first address", addr, err)
	}
}

func TestTorInvalidOptions(t *testing.T) {
	for _, tc := range []struct {
		option TorOption
		want   string
	}{
		{TorOption{BasicOption: BasicOption{ProviderName: "remote"}}, "Tor outbound is not allowed in proxy providers"},
		{TorOption{UDP: true}, "Tor does not support UDP"},
	} {
		if _, err := NewTor(tc.option); err == nil || err.Error() != tc.want {
			t.Errorf("NewTor(%+v) error = %v, want %q", tc.option, err, tc.want)
		}
	}
}
