//go:build !no_xray

package config

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestXraySideloadConfig(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "missing-xray")
	const nodes = `
proxies:
  - name: top
    type: vless
    server: vps.invalid
    port: 443
    uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92
proxy-providers:
  inline:
    type: inline
    override: {allow-fallback: true}
    payload:
      - name: provider
        type: vless
        server: vps.invalid
        port: 443
        uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92
`
	raw, err := UnmarshalRawConfig([]byte("experimental:\n  sideload-xray-core: " + executable + "\n" + nodes))
	if err != nil {
		t.Fatal(err)
	}
	exp, err := parseExperimental(raw)
	if err != nil {
		t.Fatal(err)
	}
	if exp.SideloadXrayCore != executable {
		t.Fatalf("ignored experimental config: %+v", exp)
	}
	proxies, providers, err := parseProxies(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []C.Proxy{proxies["top"], providers["inline"].Proxies()[0]} {
		t.Cleanup(func() { _ = p.Close() })
		if p.Type() != C.Vless {
			t.Fatalf("%s is not a VLESS adapter: %s", p.Name(), p.Type())
		}
		_, err := p.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "target.invalid", DstPort: 80})
		if err == nil || !strings.Contains(err.Error(), "start "+executable) {
			t.Fatalf("%s should fail on starting Xray, got %v", p.Name(), err)
		}
	}

	const legacy = `
proxies:
  - {name: legacy, type: vless, server: vps.invalid, port: 443, uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92, network: h2}
`
	raw, err = UnmarshalRawConfig([]byte("experimental:\n  sideload-xray-core: xray\n" + legacy))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseProxies(raw); err == nil || !strings.Contains(err.Error(), `"legacy"`) || !strings.Contains(err.Error(), "legacy h2") {
		t.Fatalf("h2 with sideload should be rejected with proxy name, got %v", err)
	}
	raw, err = UnmarshalRawConfig([]byte(legacy))
	if err != nil {
		t.Fatal(err)
	}
	native, _, err := parseProxies(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = native["legacy"].Close() })
	if raw.Experimental.SideloadXrayCore != "" || native["legacy"].Type() != C.Vless {
		t.Fatal("removing sideload did not restore native VLESS")
	}
}

func TestXrayProviderAllowFallback(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
experimental: {sideload-xray-core: xray}
proxy-providers:
  strict:
    type: inline
    override: {allow-fallback: false}
    payload: &nodes
      - {name: legacy, type: vless, server: vpn.example, port: 443, uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92, alterId: 0, cipher: auto}
      - {name: broken, type: vless, server: vpn.example, port: 443}
      - {tag: invalid-native, protocol: vless, streamSettings: {tlsSettings: {masterKeyLog: log}}}
      - {name: other, type: http, server: vpn.example, port: 80}
  compat:
    type: inline
    override: {allow-fallback: true, additional-prefix: pre-, interface-name: test0}
    payload: *nodes
`))
	if err != nil {
		t.Fatal(err)
	}
	_, providers, err := parseProxies(raw)
	if err != nil {
		t.Fatal(err)
	}
	strict, compat := providers["strict"].Proxies(), providers["compat"].Proxies()
	for _, node := range append(strict, compat...) {
		defer node.Close()
	}
	if len(strict) != 1 || strict[0].Name() != "other" {
		t.Fatalf("unexpected strict nodes: %v", strict)
	}
	if len(compat) != 2 || compat[0].Name() != "pre-legacy" || compat[0].Type() != C.Vless ||
		compat[0].ProxyInfo().Interface != "test0" || compat[1].Name() != "pre-other" {
		t.Fatalf("unexpected fallback nodes: %v", compat)
	}
}

func TestNativeXrayProvider(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
experimental: {sideload-xray-core: xray}
proxies:
  - {tag: top, protocol: vless, settings: {address: vpn.example, port: 443}}
proxy-providers:
  inline:
    type: inline
    filter: ^keep
    exclude-filter: excluded
    exclude-type: vmess
    dialer-proxy: upstream
    override: {additional-prefix: pre-, dialer-proxy: top, udp: false, interface-name: test0, routing-mark: 99, tfo: true, mptcp: true, ip-version: ipv6}
    payload:
      - {TAG: keep-native, PROTOCOL: vless, streamSettings: {sockopt: {mark: 12}}}
      - {tag: keep-log, protocol: vless, streamSettings: {tlsSettings: {masterKeyLog: log}}}
      - {tag: keep-native, protocol: vless}
      - {tag: keep-excluded, protocol: vless}
      - {tag: filtered, protocol: vless}
      - {tag: keep-other, protocol: vmess}
      - {name: keep-bad, type: vless, network: h2, server: vpn.example, port: 443, uuid: bad}
      - {name: keep-http, type: http, server: vpn.example, port: 80}
`))
	if err != nil {
		t.Fatal(err)
	}
	proxies, providers, err := parseProxies(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer proxies["top"].Close()
	nodes := providers["inline"].Proxies()
	for _, node := range nodes {
		defer node.Close()
	}
	if len(nodes) != 2 || nodes[0].Name() != "pre-keep-native" || nodes[1].Name() != "pre-keep-http" {
		t.Fatalf("unexpected provider nodes: %v", nodes)
	}
	info := nodes[0].ProxyInfo()
	if info.DialerProxy != "top" || info.Interface != "test0" || info.RoutingMark != 99 || !info.TFO || !info.MPTCP || nodes[0].SupportUDP() || proxies["top"].Addr() != "vpn.example:443" {
		t.Fatalf("unexpected native options: %+v", nodes[0].ProxyInfo())
	}
}
