//go:build !no_xray

package outbound

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	M "github.com/metacubex/sing/common/metadata"
)

const xrayTestUUID = "9554c7d0-816c-4b26-bb4a-71624da93c92"

func TestXraySideload(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray not in PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	target := xrayTestEcho(t)
	socksBridgeTestHosts(t, map[string]netip.Addr{"target.invalid": target.Addr()})
	server := xrayTestServer(t, executable, target, nil)
	ConfigureXraySideload(executable)
	t.Cleanup(func() { ConfigureXraySideload("") })

	newProxy := func(name, host string, dialer *xrayTestBridgeDialer) *xrayVless {
		t.Helper()
		proxy, err := NewXrayVless(executable, BasicOption{DialerForAPI: dialer}, map[string]any{
			"type": "vless", "name": name, "server": host, "port": int(server.Port()), "uuid": xrayTestUUID, "udp": true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close() })
		return proxy.(*xrayVless)
	}
	dial := func(proxy *xrayVless) C.Conn {
		t.Helper()
		conn, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "target.invalid", DstPort: target.Port()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	dialer1 := &xrayTestBridgeDialer{target: server}
	first := newProxy("first", "first.vps.invalid", dialer1)
	if first.Type() != C.Vless || !first.SupportUDP() || !first.SupportUOT() || !first.ProxyInfo().XUDP {
		t.Fatalf("unexpected adapter: %s %+v", first.Type(), first.ProxyInfo())
	}
	open := dial(first)
	if got := open.RemoteDestination(); got != "first.vps.invalid" {
		t.Fatalf("reported proxy peer = %s, want first.vps.invalid", got)
	}
	xrayTestTCP(t, open, "first TCP")
	process, bridge := sharedXray.process, first.node.registration.bridge
	xrayTestUserCount(t, process, 1)
	xrayTestUDP(t, ctx, first, target.Port())
	if !dialer1.used("first.vps.invalid") {
		t.Fatal("the first VPS domain did not reach its own dialer")
	}

	same := newProxy("first", "first.vps.invalid", dialer1)
	xrayTestTCP(t, dial(same), "same config")
	if same.node != first.node || first.node.registration.bridge != bridge || first.node.refs != 2 {
		t.Fatal("identical configuration did not reuse the registration and bridge")
	}
	if err := same.Close(); err != nil {
		t.Fatal(err)
	}
	xrayTestUserCount(t, process, 1)

	dialer2 := &xrayTestBridgeDialer{target: server}
	second := newProxy("second", "second.vps.invalid", dialer2)
	xrayTestTCP(t, dial(second), "second TCP")
	xrayTestUDP(t, ctx, second, target.Port())
	xrayTestUserCount(t, process, 2)
	if !dialer2.used("second.vps.invalid") {
		t.Fatal("the second VPS domain did not reach its own dialer")
	}
	xrayTestTCP(t, open, "first after adding second")

	replacement := newProxy("second", "replacement.vps.invalid", dialer2)
	xrayTestTCP(t, dial(second), "old registration before replacement dials")
	if dialer2.used("replacement.vps.invalid") {
		t.Fatal("parsing replaced a live registration before its first use")
	}
	xrayTestTCP(t, dial(replacement), "replacement TCP")
	xrayTestTCP(t, dial(second), "old adapter did not restore the previous registration")
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	xrayTestTCP(t, dial(replacement), "replacement after old Close")
	if !dialer2.used("replacement.vps.invalid") {
		t.Fatal("replacement did not get its new server")
	}
	xrayTestUserCount(t, process, 2)
	if err := replacement.Close(); err != nil {
		t.Fatal(err)
	}
	xrayTestWaitRemoval(t, ctx, replacement)
	xrayTestUserCount(t, process, 1)
	if sharedXray.process != process {
		t.Fatal("node updates restarted the shared Xray")
	}
	xrayTestTCP(t, open, "first after removing second")

	if err := process.command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-process.closed
	xrayTestTCP(t, dial(first), "first after Xray restart")
	if sharedXray.process == process {
		t.Fatal("Xray did not restart")
	}
	xrayTestUserCount(t, sharedXray.process, 1)
	ConfigureXraySideload("")
	if sharedXray.process != nil {
		t.Fatal("removing sideload left the process running")
	}
	if _, err := first.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "target.invalid", DstPort: target.Port()}); err == nil {
		t.Fatal("an old adapter restarted Xray after removing sideload")
	}
}

func TestXraySideloadBatches(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray not in PATH")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("batch test requires /bin/sh")
	}
	dir := t.TempDir()
	t.Setenv("XRAY_TEST_DIR", dir)
	t.Setenv("XRAY_TEST_REAL", executable)
	wrapper := filepath.Join(dir, "xray")
	if err := os.WriteFile(wrapper, []byte(`#!/bin/sh
if [ "$1" = api ]; then
    printf '%s\n' "$2" >> "$XRAY_TEST_DIR/calls"
    while [ -f "$XRAY_TEST_DIR/$2.hold" ]; do sleep 0.01; done
    if [ "$2" = adu ] && [ -f "$XRAY_TEST_DIR/adu.fail" ]; then
        rm "$XRAY_TEST_DIR/adu.fail"
        printf 'Added 0 user(s) in total.\n'
        exit 0
    fi
fi
exec "$XRAY_TEST_REAL" "$@"
`), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	target := xrayTestEcho(t)
	server := xrayTestServer(t, executable, target, nil)
	ConfigureXraySideload(wrapper)
	t.Cleanup(func() { ConfigureXraySideload("") })

	dialer := &xrayTestBridgeDialer{target: server}
	newProxy := func(name string) *xrayVless {
		t.Helper()
		proxy, err := NewXrayVless(wrapper, BasicOption{DialerForAPI: dialer}, map[string]any{
			"type": "vless", "name": name, "server": "vps.invalid", "port": int(server.Port()), "uuid": xrayTestUUID,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = proxy.Close() })
		return proxy.(*xrayVless)
	}
	echo := func(proxy *xrayVless) error {
		msg := proxy.Name()
		conn, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "target.invalid", DstPort: target.Port()})
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			return err
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			return err
		}
		if string(buf) != msg {
			return fmt.Errorf("TCP echo = %q, want %q", buf, msg)
		}
		return nil
	}
	counts := func() map[string]int {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "calls"))
		if err != nil {
			t.Fatal(err)
		}
		result := make(map[string]int)
		for _, line := range strings.Fields(string(data)) {
			result[line]++
		}
		return result
	}
	hold := func(action string) func() {
		t.Helper()
		path := filepath.Join(dir, action+".hold")
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		return func() { _ = os.Remove(path) }
	}
	waitUntil := func(condition func() bool) {
		t.Helper()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for !condition() {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-ticker.C:
			}
		}
	}
	wait := func(result <-chan error) {
		t.Helper()
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	const size = 50
	queued := func(n int) bool {
		sharedXray.Lock()
		defer sharedXray.Unlock()
		return len(sharedXray.pending) == n
	}

	first, leader := newProxy("first"), newProxy("leader")
	if err := echo(first); err != nil {
		t.Fatal(err)
	}
	nodes := make([]*xrayVless, size)
	for i := range nodes {
		nodes[i] = newProxy(fmt.Sprintf("node-%d", i))
	}
	unblockAdd := hold("ado")
	defer unblockAdd()
	results := make(chan error, size+2)
	go func() { results <- echo(leader) }()
	waitUntil(func() bool { return counts()["ado"] == 2 })
	for _, node := range nodes {
		node := node
		go func() { results <- echo(node) }()
	}
	go func() { results <- echo(nodes[0]) }() // joins the existing request
	waitUntil(func() bool { return queued(size) })

	fast := make(chan error, 1)
	go func() { fast <- echo(first) }()
	wait(fast) // the held CLI can't finish until after this installed node echoes
	unblockAdd()
	for i := 0; i < size+2; i++ {
		wait(results)
	}
	for _, action := range []string{"ado", "adrules", "adu"} {
		if n := counts()[action]; n != 3 {
			t.Fatalf("%s ran %d times, want startup, leader and one batch for %d nodes", action, n, size)
		}
	}
	xrayTestUserCount(t, sharedXray.process, size+2)

	unblockRemove := hold("rmu")
	defer unblockRemove()
	if err := leader.Close(); err != nil {
		t.Fatal(err)
	}
	waitUntil(func() bool { return counts()["rmu"] == 2 })
	for _, node := range nodes {
		if err := node.Close(); err != nil {
			t.Fatal(err)
		}
	}
	waitUntil(func() bool { return queued(size) })
	unblockRemove()
	xrayTestWaitRemoval(t, ctx, leader)
	for _, node := range nodes {
		xrayTestWaitRemoval(t, ctx, node)
	}
	for _, action := range []string{"rmu", "rmrules", "rmo"} {
		want := 2
		if action == "rmu" {
			want++ // bootstrap user
		}
		if n := counts()[action]; n != want {
			t.Fatalf("%s ran %d times, want %d", action, n, want)
		}
	}
	xrayTestUserCount(t, sharedXray.process, 1)
	if err := echo(first); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "adu.fail"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	old := sharedXray.process
	unblockFailure := hold("adu")
	defer unblockFailure()
	failed, next := newProxy("failed-batch"), newProxy("waiting-for-restart")
	go func() { results <- echo(failed) }()
	waitUntil(func() bool { return counts()["adu"] == 4 })
	go func() { results <- echo(next) }()
	waitUntil(func() bool { return queued(1) })
	unblockFailure()
	wait(results)
	wait(results)
	if sharedXray.process == old || !old.exited() {
		t.Fatal("the mismatched adu count did not restart Xray")
	}
	for _, action := range []string{"ado", "adrules", "adu"} {
		if n := counts()[action]; n != 5 {
			t.Fatalf("%s ran %d times, want the original batches plus failure and restart", action, n)
		}
	}
	xrayTestUserCount(t, sharedXray.process, 3)
	if err := echo(first); err != nil {
		t.Fatal(err)
	}

	invalid, err := NewNativeXrayOutbound(wrapper, BasicOption{}, map[string]any{
		"tag": "broken", "protocol": "vless", "settings": map[string]any{
			"address": "vps.invalid", "port": 443, "id": xrayTestUUID, "encryption": "invalid",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer invalid.Close()
	old = sharedXray.process
	before, after := newProxy("before"), newProxy("after")
	bad := make(chan error, 1)
	func() {
		sharedXray.updates.Lock()
		defer sharedXray.updates.Unlock()
		go func() { results <- echo(before) }()
		waitUntil(func() bool { return queued(1) })
		go func() { bad <- echo(invalid.(*xrayVless)) }()
		waitUntil(func() bool { return queued(2) })
		go func() { results <- echo(after) }()
		waitUntil(func() bool { return queued(3) })
	}()
	wait(results)
	wait(results)
	if err := <-bad; err == nil || !strings.Contains(err.Error(), "broken") || !strings.Contains(err.Error(), "encryption") {
		t.Fatalf("invalid node error: %v", err)
	}
	if sharedXray.process != old {
		t.Fatal("invalid outbound restarted Xray")
	}
	xrayTestUserCount(t, old, 5)
	if err := echo(first); err != nil {
		t.Fatal(err)
	}
}

func TestXraySideloadUDPTransport(t *testing.T) {
	executable, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray not in PATH")
	}
	for _, network := range []string{"mkcp", "xhttp"} {
		t.Run(network, func(t *testing.T) {
			const vps = "udp-vps.invalid"
			target := xrayTestEcho(t)
			stream := xrayJSON{"network": network}
			node := map[string]any{"type": "vless", "name": network, "network": network, "server": vps, "uuid": xrayTestUUID, "udp": true}
			var trustedCert string
			if network == "xhttp" {
				cert, key := xrayTestCertificate(t, vps)
				trustedCert = cert
				node["tls"] = true
				node["alpn"] = []string{"h3"}
				node["xhttp-opts"] = map[string]any{"mode": "stream-one"}
				stream["security"] = "tls"
				stream["tlsSettings"] = xrayJSON{
					"alpn": []string{"h3"}, "certificates": []xrayJSON{{"certificateFile": cert, "keyFile": key}},
				}
			}
			server := xrayTestServer(t, executable, target, stream)
			socksBridgeTestHosts(t, map[string]netip.Addr{vps: server.Addr(), "target.invalid": target.Addr()})
			node["port"] = int(server.Port())

			ConfigureXraySideload(executable)
			t.Cleanup(func() { ConfigureXraySideload("") })
			dialer := &xrayTestBridgeDialer{target: server}
			adapter, err := NewXrayVless(executable, BasicOption{DialerForAPI: dialer}, node)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = adapter.Close() })
			proxy := adapter.(*xrayVless)
			if trustedCert != "" {
				// Trust this fixture in Xray only; don't disable verification or change the machine trust store.
				settings := proxy.spec.outbound["streamSettings"].(xrayJSON)["tlsSettings"].(xrayJSON)
				settings["certificates"] = []xrayJSON{{"certificateFile": trustedCert, "usage": "verify"}}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			conn, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "target.invalid", DstPort: target.Port()})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			xrayTestTCP(t, conn, "TCP echo over "+network)
			xrayTestUDP(t, ctx, proxy, target.Port())
			if !dialer.usedUDP(server) {
				t.Fatalf("%s did not use the outbound UDP dialer for the resolved VPS address", network)
			}
		})
	}
}

func xrayTestCertificate(t *testing.T, name string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encoded}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func xrayTestWaitRemoval(t *testing.T, ctx context.Context, proxy *xrayVless) {
	t.Helper()
	for {
		sharedXray.Lock()
		request := proxy.node.request
		registered := sharedXray.nodes[proxy.node.id] == proxy.node
		sharedXray.Unlock()
		if !registered {
			return
		}
		if request == nil {
			t.Fatalf("%s is still registered without a pending removal", proxy.Name())
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-request.done:
			if request.err != nil {
				t.Fatal(request.err)
			}
		}
	}
}

func xrayTestEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteToUDP(buf[:n], from)
		}
	}()
	return addr
}

func xrayTestServer(t *testing.T, executable string, target netip.AddrPort, stream xrayJSON) netip.AddrPort {
	t.Helper()
	addr, api, err := xrayPorts()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(xrayJSON{
		"log": xrayJSON{"loglevel": "warning"},
		"api": xrayJSON{"tag": "api", "listen": api, "services": []string{"HandlerService"}},
		"inbounds": []xrayJSON{{
			"tag": "server", "listen": addr.Addr().String(), "port": addr.Port(), "protocol": "vless",
			"settings":       xrayJSON{"clients": []xrayJSON{{"id": xrayTestUUID, "email": "test"}}, "decryption": "none"},
			"streamSettings": stream,
		}},
		"outbounds": []xrayJSON{
			{"tag": "deny", "protocol": "blackhole"},
			{"tag": "echo", "protocol": "freedom", "settings": xrayJSON{
				"redirect": target.String(), "finalRules": []xrayJSON{{"action": "allow", "ips": []string{"127.0.0.1/32"}}},
			}},
		},
		"routing": xrayRouting([]xrayJSON{{"type": "field", "domain": []string{"full:target.invalid"}, "outboundTag": "echo"}}),
	})
	if err != nil {
		t.Fatal(err)
	}
	server := exec.Command(executable, "run", "-config", "stdin:")
	server.Stdin = bytes.NewReader(data)
	var output bytes.Buffer
	server.Stdout, server.Stderr = &output, &output
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = server.Process.Kill()
		_ = server.Wait()
		if t.Failed() {
			t.Log(output.String())
		}
	})
	p := &xrayProcess{executable: executable, api: api}
	if _, err := p.call("inboundusercount", nil, "-tag=server"); err != nil {
		t.Fatal(err)
	}
	return addr
}

func xrayTestTCP(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); string(buf) != msg || err != nil {
		t.Fatalf("TCP echo = %q, %v; want %q", buf, err, msg)
	}
}

func xrayTestUDP(t *testing.T, ctx context.Context, proxy *xrayVless, port uint16) {
	t.Helper()
	metadata := &C.Metadata{NetWork: C.UDP, Host: "target.invalid", DstPort: port}
	pc, err := proxy.ListenPacketContext(ctx, metadata)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := pc.WriteTo([]byte("UDP echo"), M.ParseSocksaddrHostPort(metadata.Host, metadata.DstPort)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	if n, _, err := pc.ReadFrom(buf); string(buf[:n]) != "UDP echo" || err != nil {
		t.Fatalf("UDP echo = %q, %v", buf[:n], err)
	}
}

func xrayTestUserCount(t *testing.T, p *xrayProcess, want int) {
	t.Helper()
	out, err := exec.Command(p.executable, "api", "inboundusercount", "-s="+p.api, "-tag="+xrayInbound).CombinedOutput()
	if err != nil {
		t.Fatalf("inboundusercount: %v: %s", err, out)
	}
	var count struct{ Count int }
	if err := json.Unmarshal(out, &count); err != nil || count.Count != want {
		t.Fatalf("users = %s, %v; want %d", out, err, want)
	}
}

type xrayTestBridgeDialer struct {
	target netip.AddrPort
	mu     sync.Mutex
	addrs  []string
	udp    []netip.AddrPort
}

func (d *xrayTestBridgeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, addr)
	d.mu.Unlock()
	var raw net.Dialer
	return raw.DialContext(ctx, network, d.target.String())
}

func (d *xrayTestBridgeDialer) ListenPacket(ctx context.Context, network, address string, target netip.AddrPort) (net.PacketConn, error) {
	d.mu.Lock()
	d.udp = append(d.udp, target)
	d.mu.Unlock()
	var config net.ListenConfig
	return config.ListenPacket(ctx, network, address)
}

func (d *xrayTestBridgeDialer) usedUDP(target netip.AddrPort) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, addr := range d.udp {
		if addr == target {
			return true
		}
	}
	return false
}

func (d *xrayTestBridgeDialer) used(host string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, addr := range d.addrs {
		if strings.HasPrefix(addr, host+":") {
			return true
		}
	}
	return false
}
