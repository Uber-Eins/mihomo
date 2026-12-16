//go:build no_xray

package config

import (
	"strings"
	"testing"
)

func TestSideloadXrayDisabledByBuildTag(t *testing.T) {
	for _, config := range []string{
		"sideload: {path: {xray: xray}, protocol: {vless: [xray, mihomo]}}",
		"sideload: {path: {xray: xray}}\nproxy-providers: {p: {type: inline, payload: [], implement: {vless: [xray]}}}",
	} {
		raw, err := UnmarshalRawConfig([]byte("experimental: {sideload: true}\n" + config))
		if err != nil {
			t.Fatal(err)
		}
		sideload, err := parseSideload(raw)
		if err == nil {
			_, _, err = parseProxies(raw, sideload)
		}
		if err == nil || !strings.Contains(err.Error(), "no_xray build tag") {
			t.Errorf("%s: want no_xray error, got %v", config, err)
		}
	}
}
