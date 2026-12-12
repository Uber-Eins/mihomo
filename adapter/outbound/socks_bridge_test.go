package outbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/socks5"
)

func TestSocksBridgeUDPAssociate(t *testing.T) {
	const host = "udp-bridge.invalid"
	listenUDP := func() *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	echo := listenUDP()
	target := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	socksBridgeTestHosts(t, map[string]netip.Addr{host: target.Addr()})
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	dialer := &socksBridgeTestDialer{dialed: make(chan netip.AddrPort, 1), closed: make(chan struct{})}
	bridge, err := newSocksBridge("test", "udp-associate", dialer, C.IPv4Only)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bridge.listener.Close() })
	control, err := net.DialTimeout("tcp", bridge.listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = control.Close() })
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	bound, err := socks5.ClientHandshake(control, socks5.ParseAddr("0.0.0.0:0"), socks5.CmdUDPAssociate,
		&socks5.User{Username: bridge.user, Password: bridge.pass})
	if err != nil {
		t.Fatal(err)
	}
	relay := bound.UDPAddr().AddrPort()
	if !relay.Addr().IsLoopback() {
		t.Fatalf("UDP relay bound to %s, want loopback", relay)
	}

	const message = "udp echo"
	packet, err := socks5.EncodeUDPPacket(socks5.ParseAddr(net.JoinHostPort(host, strconv.Itoa(int(target.Port())))), []byte(message))
	if err != nil {
		t.Fatal(err)
	}
	client := listenUDP()
	send := func(conn *net.UDPConn, data []byte) {
		t.Helper()
		if _, err := conn.WriteToUDPAddrPort(data, relay); err != nil {
			t.Fatal(err)
		}
	}
	expectDrop := func(conn *net.UDPConn, data []byte) {
		t.Helper()
		send(conn, data)
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, _, err := conn.ReadFromUDPAddrPort(make([]byte, 128)); err == nil {
			t.Fatalf("unexpected %d-byte reply", n)
		} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
			t.Fatal(err)
		}
	}
	send(client, packet)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 128)
	n, from, err := client.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	addr, body, err := socks5.DecodeUDPPacket(buf[:n])
	if err != nil || string(body) != message || addr.String() != target.String() || from != relay {
		t.Fatalf("unexpected UDP reply: %s via %s, payload %q, error %v", addr, from, body, err)
	}
	select {
	case got := <-dialer.dialed:
		if got != target {
			t.Fatalf("dialed %s instead of resolved target %s", got, target)
		}
	default:
		t.Fatal("UDP did not pass through the outbound dialer")
	}

	fragment := append([]byte(nil), packet...)
	fragment[2] = 1
	expectDrop(client, fragment)
	expectDrop(listenUDP(), packet)
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dialer.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("closing the TCP control connection did not close the outbound packet socket")
	}
	expectDrop(client, packet)
}

func socksBridgeTestHosts(t *testing.T, entries map[string]netip.Addr) {
	t.Helper()
	previous := resolver.DefaultHosts
	hosts := resolver.NewHosts(trie.New[resolver.HostValue]())
	for name, ip := range entries {
		value, err := resolver.NewHostValueByIPs([]netip.Addr{ip})
		if err != nil {
			t.Fatal(err)
		}
		if err := hosts.Insert(name, value); err != nil {
			t.Fatal(err)
		}
	}
	resolver.DefaultHosts = hosts
	t.Cleanup(func() { resolver.DefaultHosts = previous })
}

type socksBridgeTestDialer struct {
	dialed chan netip.AddrPort
	closed chan struct{}
}

func (d *socksBridgeTestDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, fmt.Errorf("expected the UDP dialer")
}

func (d *socksBridgeTestDialer) ListenPacket(ctx context.Context, network string, address string, target netip.AddrPort) (net.PacketConn, error) {
	var config net.ListenConfig
	conn, err := config.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	d.dialed <- target
	return &socksBridgeTestPacketConn{PacketConn: conn, closed: d.closed}, nil
}

type socksBridgeTestPacketConn struct {
	net.PacketConn
	closed chan struct{}
}

func (c *socksBridgeTestPacketConn) Close() error {
	err := c.PacketConn.Close()
	close(c.closed)
	return err
}

func TestSocksBridgeUDPReopensDeadUpstream(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	target := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(buf[:n], from)
		}
	}()

	dialer := &socksBridgeReopenDialer{}
	bridge, err := newSocksBridge("test", "udp-reopen", dialer, C.IPv4Only)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bridge.listener.Close() })
	control, err := net.DialTimeout("tcp", bridge.listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = control.Close() })
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	bound, err := socks5.ClientHandshake(control, socks5.ParseAddr("0.0.0.0:0"), socks5.CmdUDPAssociate,
		&socks5.User{Username: bridge.user, Password: bridge.pass})
	if err != nil {
		t.Fatal(err)
	}
	relay := bound.UDPAddr().AddrPort()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	packet, err := socks5.EncodeUDPPacket(socks5.ParseAddrToSocksAddr(net.UDPAddrFromAddrPort(target)), []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	echoOnce := func() {
		t.Helper()
		if _, err := client.WriteToUDPAddrPort(packet, relay); err != nil {
			t.Fatal(err)
		}
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 128)
		n, _, err := client.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal(err)
		}
		if _, body, err := socks5.DecodeUDPPacket(buf[:n]); err != nil || string(body) != "ping" {
			t.Fatalf("unexpected reply %q, %v", body, err)
		}
	}
	echoOnce()
	// Simulate the upstream socket dying, e.g. an idle timeout in a dialer-proxy.
	_ = dialer.socket(0).Close()
	echoOnce()
	if got := dialer.count(); got != 2 {
		t.Fatalf("opened %d upstream sockets, want 2", got)
	}
}

type socksBridgeReopenDialer struct {
	mu    sync.Mutex
	conns []net.PacketConn
}

func (d *socksBridgeReopenDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, fmt.Errorf("expected the UDP dialer")
}

func (d *socksBridgeReopenDialer) ListenPacket(ctx context.Context, network string, address string, _ netip.AddrPort) (net.PacketConn, error) {
	var config net.ListenConfig
	conn, err := config.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.conns = append(d.conns, conn)
	d.mu.Unlock()
	return conn, nil
}

func (d *socksBridgeReopenDialer) socket(i int) net.PacketConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conns[i]
}

func (d *socksBridgeReopenDialer) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.conns)
}
