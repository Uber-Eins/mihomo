//go:build !no_tor

package config

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestSideloadTorPath(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "missing-tor")
	raw, err := UnmarshalRawConfig([]byte(`
experimental: {sideload: true}
sideload: {path: {tor: ` + executable + `}}
proxies:
  - {name: tor, type: tor}
`))
	if err != nil {
		t.Fatal(err)
	}
	sideload, err := parseSideload(raw)
	if err != nil {
		t.Fatal(err)
	}
	proxies, _, err := parseProxies(raw, sideload)
	if err != nil {
		t.Fatal(err)
	}
	tor := proxies["tor"]
	t.Cleanup(func() { _ = tor.Close() })
	_, err = tor.DialContext(context.Background(), &C.Metadata{NetWork: C.TCP, Host: "target.invalid", DstPort: 80})
	if err == nil || !strings.Contains(err.Error(), executable) {
		t.Fatalf("tor should start the sideload executable, got %v", err)
	}
}
