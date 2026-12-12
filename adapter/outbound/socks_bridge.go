package outbound

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/common/contextutils"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/socks5"
)

// socksBridge sends a child process's traffic through an outbound's dialer.
type socksBridge struct {
	listener net.Listener
	user     string
	pass     string
}

func newSocksBridge(label, name string, dialer C.Dialer, prefer C.DNSPrefer) (*socksBridge, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen %s bridge: %w", strings.ToLower(label), err)
	}
	b := &socksBridge{listener: listener, user: socksBridgeCredential(), pass: socksBridgeCredential()}
	authenticator := auth.NewAuthenticator([]auth.AuthUser{{User: b.user, Pass: b.pass}})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go socksBridgeHandle(label, name, conn, authenticator, dialer, prefer)
		}
	}()
	return b, nil
}

func socksBridgeHandle(label, name string, conn net.Conn, authenticator auth.Authenticator, dialer C.Dialer, prefer C.DNSPrefer) {
	var relay *net.UDPConn
	addr, command, _, err := socks5.ServerHandshakeWithUDP(conn, authenticator, func() (net.Addr, error) {
		var err error
		relay, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		return relay.LocalAddr(), nil
	})
	if err != nil {
		if relay != nil {
			_ = relay.Close()
		}
		_ = conn.Close()
		return
	}
	if command == socks5.CmdUDPAssociate {
		socksBridgeUDP(conn, relay, dialer, prefer)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
	remote, err := dialer.DialContext(ctx, "tcp", addr.String())
	cancel()
	if err != nil {
		log.Debugln("[%s](%s) relay connection to %s failed: %v", label, name, addr, err)
		_ = conn.Close()
		return
	}
	N.Relay(conn, remote)
}

func socksBridgeUDP(control net.Conn, relay *net.UDPConn, dialer C.Dialer, prefer C.DNSPrefer) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer control.Close()
	defer relay.Close()
	go func() {
		_, _ = io.Copy(io.Discard, control)
		cancel()
		_ = relay.Close()
	}()

	type upstream struct {
		conn net.PacketConn
		addr *net.UDPAddr
	}
	targets := make(map[string]upstream)
	var client netip.AddrPort
	buffer := pool.Get(65535)
	defer pool.Put(buffer)
	for {
		n, from, err := relay.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		if client.IsValid() && from != client {
			continue
		}
		target, payload, err := socks5.DecodeUDPPacket(buffer[:n])
		if err != nil {
			continue
		}
		client = from
		for attempt := 0; attempt < 2; attempt++ {
			remote, ok := targets[string(target)]
			if !ok {
				address, err := resolveUDPAddr(ctx, "udp", target.String(), prefer)
				if err != nil {
					break
				}
				socket, err := dialer.ListenPacket(ctx, "udp", "", address.AddrPort())
				if err != nil {
					break
				}
				contextutils.AfterFunc(ctx, func() { _ = socket.Close() })
				remote = upstream{conn: socket, addr: address}
				targets[string(target)] = remote
				go socksBridgeUDPReplies(relay, client, socket)
			}
			if _, err := remote.conn.WriteTo(payload, remote.addr); err == nil {
				break
			}
			// The upstream socket died (e.g. a dialer-proxy idle timeout); open a fresh one.
			_ = remote.conn.Close()
			delete(targets, string(target))
		}
	}
}

func socksBridgeUDPReplies(relay *net.UDPConn, client netip.AddrPort, remote net.PacketConn) {
	buffer := pool.Get(65535)
	defer pool.Put(buffer)
	for {
		n, from, err := remote.ReadFrom(buffer)
		if err != nil {
			return
		}
		packet, err := socks5.EncodeUDPPacket(socks5.ParseAddrToSocksAddr(from), buffer[:n])
		if err == nil {
			_, _ = relay.WriteToUDPAddrPort(packet, client)
		}
	}
}

func socksBridgeCredential() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
