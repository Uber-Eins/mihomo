//go:build !no_xray

package config

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func parseTestConfig(t *testing.T, config string) (map[string]C.Proxy, map[string][]C.Proxy, error) {
	t.Helper()
	raw, err := UnmarshalRawConfig([]byte(config))
	if err != nil {
		t.Fatal(err)
	}
	sideload, err := parseSideload(raw)
	if err != nil {
		return nil, nil, err
	}
	proxies, providers, err := parseProxies(raw, sideload)
	if err != nil {
		return nil, nil, err
	}
	nodes := map[string][]C.Proxy{}
	for name, pd := range providers {
		nodes[name] = pd.Proxies()
		for _, p := range nodes[name] {
			t.Cleanup(func() { _ = p.Close() })
		}
	}
	for _, p := range proxies {
		t.Cleanup(func() { _ = p.Close() })
	}
	return proxies, nodes, nil
}

// usesXray reports whether dialing p tries to start the given Xray executable.
func usesXray(p C.Proxy, executable string) bool {
	_, err := p.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "target.invalid", DstPort: 80})
	return err != nil && strings.Contains(err.Error(), "start "+executable)
}

func names(proxies []C.Proxy) []string {
	var out []string
	for _, p := range proxies {
		out = append(out, p.Name())
	}
	return out
}

func TestXraySideloadConfig(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "missing-xray")
	const nodes = `
proxies:
  - {name: top, type: vless, server: vps.invalid, port: 443, uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92}
proxy-providers:
  inline:
    type: inline
    payload:
      - {name: provider, type: vless, server: vps.invalid, port: 443, uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92}
`
	enabled := "experimental: {sideload: true}\nsideload: {path: {xray: " + executable + "}, protocol: {vless: [xray]}}\n"
	proxies, providers, err := parseTestConfig(t, enabled+nodes)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []C.Proxy{proxies["top"], providers["inline"][0]} {
		if p.Type() != C.Vless || !usesXray(p, executable) {
			t.Fatalf("%s should be handled by Xray", p.Name())
		}
	}

	// A path alone does not hand VLESS to Xray, and nothing applies without the experimental switch.
	for _, config := range []string{
		"experimental: {sideload: true}\nsideload: {path: {xray: " + executable + "}}\n",
		"sideload: {path: {xray: " + executable + "}, protocol: {vless: [xray]}}\n",
	} {
		proxies, providers, err := parseTestConfig(t, config+nodes)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []C.Proxy{proxies["top"], providers["inline"][0]} {
			if p.Type() != C.Vless || usesXray(p, executable) {
				t.Fatalf("%s should use mihomo VLESS with %q", p.Name(), config)
			}
		}
	}

	const legacy = "proxies:\n  - {name: legacy, type: vless, server: vps.invalid, port: 443, uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92, network: h2}\n"
	if _, _, err := parseTestConfig(t, enabled+legacy); err == nil || !strings.Contains(err.Error(), `"legacy"`) || !strings.Contains(err.Error(), "legacy h2") {
		t.Fatalf("h2 with sideload should be rejected with proxy name, got %v", err)
	}
	fallback := "experimental: {sideload: true}\nsideload: {path: {xray: " + executable + "}, protocol: {vless: [xray, mihomo]}}\n"
	proxies, _, err = parseTestConfig(t, fallback+legacy)
	if err != nil {
		t.Fatal(err)
	}
	if p := proxies["legacy"]; p.Type() != C.Vless || usesXray(p, executable) {
		t.Fatal("legacy h2 should fall back to mihomo VLESS")
	}
}

func TestSideloadImplementationErrors(t *testing.T) {
	for config, want := range map[string]string{
		"sideload: {path: {xray: xray}, protocol: {vmess: [xray]}}":                     "vmess: Xray sideload does not support",
		"sideload: {protocol: {vless: [xray]}}":                                         "requires sideload.path.xray",
		"sideload: {path: {xray: xray}, protocol: {vless: [sing-box]}}":                 `unknown implementation "sing-box"`,
		"sideload: {path: {xray: xray}, protocol: {vless: [xray, xray]}}":               "duplicate implementation",
		"sideload: {path: {xray: xray}, protocol: {vless: []}}":                         "implementation list is empty",
		"proxy-providers: {p: {type: inline, payload: [], implement: {vless: [xray]}}}": "implement: vless: xray requires sideload.path.xray",
	} {
		_, _, err := parseTestConfig(t, "experimental: {sideload: true}\n"+config)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want error containing %q, got %v", config, want, err)
		}
	}
}

func TestXrayProviderImplement(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "missing-xray")
	_, providers, err := parseTestConfig(t, `
experimental: {sideload: true}
sideload: {path: {xray: `+executable+`}, protocol: {vless: [xray]}}
proxy-providers:
  strict:
    type: inline
    payload: &nodes
      - {name: xray, type: vless, server: vpn.example, port: 443, uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92}
      - {name: legacy, type: vless, server: vpn.example, port: 443, uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92, alterId: 0, cipher: auto}
      - {name: broken, type: vless, server: vpn.example, port: 443}
      - {tag: native, protocol: vless, settings: {address: vpn.example, port: 443}}
      - {name: other, type: http, server: vpn.example, port: 80}
  compat:
    type: inline
    implement: {vless: [xray, mihomo]}
    override: {additional-prefix: pre-, interface-name: test0}
    payload: *nodes
  mihomo:
    type: inline
    implement: {vless: [mihomo]}
    payload: [{name: forced, type: vless, server: vpn.example, port: 443, uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92}]
`)
	if err != nil {
		t.Fatal(err)
	}
	strict, compat, mihomo := providers["strict"], providers["compat"], providers["mihomo"]
	if got := strings.Join(names(strict), ","); got != "xray,other" || !usesXray(strict[0], executable) {
		t.Fatalf("unexpected strict nodes: %s", got)
	}
	if got := strings.Join(names(compat), ","); got != "pre-xray,pre-legacy,pre-other" ||
		!usesXray(compat[0], executable) || usesXray(compat[1], executable) || compat[1].ProxyInfo().Interface != "test0" {
		t.Fatalf("unexpected fallback nodes: %s", got)
	}
	if len(mihomo) != 1 || usesXray(mihomo[0], executable) {
		t.Fatal("implement: {vless: [mihomo]} should override the global order")
	}
}

func TestSideloadXrayProxies(t *testing.T) {
	proxies, _, err := parseTestConfig(t, `
experimental: {sideload: true}
sideload:
  path: {xray: xray}
  proxies:
    xray:
      - {TAG: native, PROTOCOL: vless, settings: {address: vpn.example, port: 443}, streamSettings: {sockopt: {mark: 12}}, udp: false, interface-name: test0, tfo: true}
`)
	if err != nil {
		t.Fatal(err)
	}
	p := proxies["native"]
	info := p.ProxyInfo()
	if p.Addr() != "vpn.example:443" || info.Interface != "test0" || info.RoutingMark != 12 || !info.TFO || p.SupportUDP() {
		t.Fatalf("unexpected native options: %s %+v", p.Addr(), info)
	}

	for config, want := range map[string]string{
		"proxies: [{tag: native, protocol: vless}]":                     "belong in sideload.proxies.xray",
		"sideload: {proxies: {xray: [{tag: native, protocol: vless}]}}": "requires sideload.path.xray",
		"sideload: {path: {xray: xray}, proxies: {xray: [{tag: n, protocol: vless}]}}\nproxies: [{name: n, type: http, server: vpn.example, port: 80}]": "duplicate name",
	} {
		_, _, err := parseTestConfig(t, "experimental: {sideload: true}\n"+config)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want error containing %q, got %v", config, want, err)
		}
	}
}

func TestSideloadTorPath(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "missing-tor")
	proxies, _, err := parseTestConfig(t, `
experimental: {sideload: true}
sideload: {path: {tor: `+executable+`}}
proxies:
  - {name: tor, type: tor}
`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = proxies["tor"].DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "target.invalid", DstPort: 80})
	if err == nil || !strings.Contains(err.Error(), executable) {
		t.Fatalf("tor should start the sideload executable, got %v", err)
	}
}
