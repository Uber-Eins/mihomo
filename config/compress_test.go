package config_test

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/log"
	"github.com/stretchr/testify/require"
)

func TestCompressPayloadValidation(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	parse := func(line string) (*config.Config, error) {
		return executor.ParseWithBytes([]byte(fmt.Sprintf(`
rule-providers:
  ads: {type: inline, behavior: domain, payload: [ads.example]}
compress-rules:
  all:
    format: mrs
    path: ./compress/all
    payload:
      - GEOSITE,ads
      - GEOIP,cn
      - IP-ASN,42
      - NOT,((GEOIP,us))
      - %s
      - RULE-SET,ads
`, line)))
	}
	for _, line := range []string{"DOMIAN-SUFFIX,test", "MATCH", "SUB-RULE,(DOMAIN,test)", "DOMAIN-REGEX,[", "DOMAIN,a/b", "GEOSITE,", "OR,((RULE-SET,missing),(DOMAIN,test))"} {
		_, err := parse(line)
		require.ErrorContains(t, err, "compress-rules[all]", line)
	}
	cfg, err := parse("OR,((RULE-SET,ads),(DOMAIN,other.test))")
	require.NoError(t, err)
	require.Equal(t, 1, cfg.RuleProviders["ads"].Count())
	for _, path := range []string{C.Path.GeoSite(), C.Path.GeoIP(), C.Path.MMDB(), C.Path.ASN()} {
		_, err := os.Stat(path)
		require.True(t, os.IsNotExist(err))
	}
}

func TestParseCompressRules(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	cfg, err := executor.ParseWithBytes([]byte(`
rule-providers:
  ads:
    type: inline
    behavior: domain
    payload: [ads.example]
compress-rules:
  all:
    format: mrs
    path: ./compress/all
    payload:
      - RULE-SET,ads
      - IP-CIDR,10.0.0.0/8,no-resolve
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [1.1.1.1]
  nameserver-policy:
    "rule-compressed:all,all": 8.8.8.8
  fake-ip-filter: ["rule-compressed:all"]
sniffer:
  skip-dst-address: ["rule-compressed:all"]
rules:
  - RULE-COMPRESSED,all,REJECT,no-resolve
  - RULE-COMPRESSED,all,DIRECT
`))
	require.NoError(t, err)
	require.Len(t, cfg.Rules, 2)
	require.Equal(t, C.RuleCompressed, cfg.Rules[0].RuleType())
	require.Nil(t, cfg.RuleProviders["ads"].Strategy())
	ready := make(chan struct{})
	defer cfg.CompressRules["all"].Start(cfg.RuleProviders, utils.NewCallback[P.RuleProvider](), func() { close(ready) })()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("compressed matcher was not published")
	}
	require.Nil(t, cfg.RuleProviders["ads"].Strategy())
	require.Len(t, cfg.DNS.NameServerPolicy, 2)
	for _, policy := range cfg.DNS.NameServerPolicy {
		require.True(t, policy.Matcher.MatchDomain("ads.example"))
	}
	require.True(t, cfg.DNS.FakeIPSkipper.ShouldSkipped("ads.example"))
	require.False(t, cfg.DNS.FakeIPSkipper.ShouldSkipped("other.example"))
	require.True(t, cfg.Sniffer.SkipDstAddress[0].MatchIp(netip.MustParseAddr("10.1.2.3")))
	md := &C.Metadata{Host: "ads.example"}
	calls := 0
	helper := C.RuleMatchHelper{ResolveIP: func() {
		calls++
		md.DstIP = netip.MustParseAddr("10.1.2.3")
	}}
	ok, target := cfg.Rules[1].Match(md, helper)
	require.True(t, ok)
	require.Equal(t, "DIRECT", target)
	require.Zero(t, calls)
	md.Host = "other.example"
	ok, _ = cfg.Rules[0].Match(md, helper)
	require.False(t, ok)
	require.Zero(t, calls)
	ok, _ = cfg.Rules[1].Match(md, helper)
	require.True(t, ok)
	require.Equal(t, 1, calls)
	ok, target = cfg.Rules[0].Match(md, helper)
	require.True(t, ok)
	require.Equal(t, "REJECT", target)
	require.Equal(t, 1, calls)
}

func TestSharedCompressProvider(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	for where, use := range map[string]string{
		"rules[0]":              "rules:\n  - OR,((RULE-SET,ads),(DOMAIN,other.example)),DIRECT",
		"sub-rules[test][0]":    "sub-rules:\n  test:\n    - RULE-SET,ads,DIRECT",
		"dns.nameserver-policy": "dns:\n  nameserver-policy:\n    'rule-set:ads': 8.8.8.8",
		"dns.fake-ip-filter":    "dns:\n  enhanced-mode: fake-ip\n  fake-ip-filter: ['rule-set:ads']",
		"sniffer.skip-domain":   "sniffer:\n  skip-domain: ['rule-set:ads']",
	} {
		t.Run(where, func(t *testing.T) {
			events := log.Subscribe()
			cfg, err := executor.ParseWithBytes([]byte(`
rule-providers:
  ads: {type: inline, behavior: domain, payload: [ads.example]}
compress-rules:
  all: {format: mrs, path: ./compress/all, payload: ["RULE-SET,ads"]}
` + use))
			log.UnSubscribe(events)
			require.NoError(t, err)
			require.Equal(t, 1, cfg.RuleProviders["ads"].Count())
			for event := range events {
				if event.LogLevel == log.WARNING && strings.Contains(event.Payload, "[ads]") && strings.Contains(event.Payload, where) {
					return
				}
			}
			t.Fatal("missing warning for shared provider")
		})
	}
}
