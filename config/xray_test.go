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
