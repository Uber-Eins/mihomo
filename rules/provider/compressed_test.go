package provider_test

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/component/mmdb"
	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func compressHome(t *testing.T) string {
	old := C.Path.HomeDir()
	t.Cleanup(func() { C.SetHomeDir(old) })
	C.SetHomeDir(t.TempDir())
	return C.Path.Resolve("cache")
}

func waitForSwap(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("compressed matcher was not published")
	}
}

func TestCompressedSources(t *testing.T) {
	dir := compressHome(t)
	writeGeo := func(domain string) {
		data, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{{
			CountryCode: "TEST", Domain: []*router.Domain{
				{Type: router.Domain_Full, Value: domain},
				{Type: router.Domain_Domain, Value: "geo.org"},
				{Type: router.Domain_Plain, Value: "tracker"},
				{Type: router.Domain_Regex, Value: `^banner\d+`},
			},
		}}})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(C.Path.GeoSite(), data, 0644))
	}
	writeGeo("full.org")
	providers := map[string]P.RuleProvider{
		"classical": RP.NewInlineProvider("classical", P.Classical, []string{
			"DOMAIN,sub.a.com", "SRC-IP-CIDR,192.0.2.0/24", "DOMAIN-KEYWORD,tracker", "IP-CIDR,10.0.0.0/9,no-resolve",
		}, rules.ParseRule),
	}
	for name, input := range map[string]struct {
		behavior P.RuleBehavior
		text     string
	}{
		"domains": {P.Domain, ".only.net\n+.a.com\n"},
		"ips":     {P.IPCIDR, "10.128.0.0/9\n"},
	} {
		var buf bytes.Buffer
		require.NoError(t, RP.ConvertToMrs([]byte(input.text), input.behavior, P.TextRule, &buf))
		path := C.Path.Resolve(name + ".mrs")
		require.NoError(t, os.WriteFile(path, buf.Bytes(), 0644))
		providers[name] = RP.NewRuleSetProvider(name, input.behavior, P.MrsRule, 0, resource.NewFileVehicle(path), nil, nil, rules.ParseRule)
	}
	sets, err := RP.ParseCompressRules(map[string]RP.CompressConfig{"all": {Path: dir, Format: "mrs", Payload: []string{
		"RULE-SET,classical", "RULE-SET,domains", "RULE-SET,ips", "GEOSITE,test", "IP-CIDR6,2001:db8::/32",
	}}}, providers, rules.ParseRule)
	require.NoError(t, err)
	set := sets["all"]
	rule := set.Rule("REJECT", false)
	matches := func(md C.Metadata) bool {
		ok, _ := rule.Match(&md, C.RuleMatchHelper{})
		return ok
	}
	require.False(t, matches(C.Metadata{Host: "a.com"}))
	ready := make(chan struct{}, 1)
	defer set.Start(providers, utils.NewCallback[P.RuleProvider](), func() { ready <- struct{}{} })()
	waitForSwap(t, ready)
	for _, host := range []string{"sub.a.com", "a.com", "x.only.net", "full.org", "sub.geo.org", "tracker.test", "banner44.org"} {
		require.True(t, matches(C.Metadata{Host: host}), host)
	}
	for _, host := range []string{"only.net", "x.full.org"} {
		require.False(t, matches(C.Metadata{Host: host}), host)
	}
	ip := netip.MustParseAddr("192.0.2.8")
	require.False(t, matches(C.Metadata{DstIP: ip}))
	require.True(t, matches(C.Metadata{SrcIP: ip}))
	require.True(t, matches(C.Metadata{DstIP: netip.MustParseAddr("2001:db8::8")}))
	data, err := os.ReadFile(filepath.Join(dir, "ipcidr.mrs"))
	require.NoError(t, err)
	var prefixes bytes.Buffer
	require.NoError(t, RP.ConvertToMrs(data, P.IPCIDR, P.MrsRule, &prefixes))
	require.Equal(t, "10.0.0.0/8\n2001:db8::/32\n", prefixes.String())
	text, err := os.ReadFile(filepath.Join(dir, "classical.txt"))
	require.NoError(t, err)
	require.Equal(t, "SRC-IP-CIDR,192.0.2.0/24\nDOMAIN-KEYWORD,tracker\nDOMAIN-REGEX,^banner\\d+\n", string(text))
	writeGeo("changed.org")
	geodata.ClearGeoSiteCache()
	waitForSwap(t, ready)
	require.True(t, matches(C.Metadata{Host: "changed.org"}))
	require.False(t, matches(C.Metadata{Host: "full.org"}))
}

func TestCompressCacheAndUpdate(t *testing.T) {
	dir := compressHome(t)
	path := C.Path.Resolve("domains.txt")
	require.NoError(t, os.WriteFile(path, []byte("first.test\n"), 0644))
	p := RP.NewRuleSetProvider("list", P.Domain, P.TextRule, 0, resource.NewFileVehicle(path), nil, nil, rules.ParseRule)
	providers := map[string]P.RuleProvider{"list": p}
	RP.SetTunnel(tunnel.Tunnel)
	defer RP.SetTunnel(nil)
	updates := tunnel.Tunnel.RuleUpdateCallback()
	ready := make(chan struct{}, 1)
	var parsed atomic.Int32
	parse := func(tp, payload, target string, params []string, sub map[string][]C.Rule) (C.Rule, error) {
		parsed.Add(1)
		return rules.ParseRule(tp, payload, target, params, sub)
	}
	start := func() (C.Rule, func()) {
		sets, err := RP.ParseCompressRules(map[string]RP.CompressConfig{"all": {Path: dir, Format: "mrs", Payload: []string{"RULE-SET,list"}}}, providers, parse)
		require.NoError(t, err)
		require.NoError(t, p.Update())
		require.Nil(t, p.Strategy())
		stop := sets["all"].Start(providers, updates, func() { ready <- struct{}{} })
		waitForSwap(t, ready)
		return sets["all"].Rule("REJECT", false), stop
	}
	_, stop := start()
	stop()
	require.Equal(t, int32(1), parsed.Swap(0))
	file := filepath.Join(dir, "domain.mrs")
	stamp := time.Unix(100, 0)
	require.NoError(t, os.Chtimes(file, stamp, stamp))
	rule, stop := start()
	defer stop()
	require.Zero(t, parsed.Load())
	require.Nil(t, p.Strategy())
	info, err := os.Stat(file)
	require.NoError(t, err)
	require.Equal(t, stamp, info.ModTime())
	matches := func(host string) bool {
		ok, _ := rule.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{ResolveIP: func() { t.Fatal("empty IP set must not resolve") }})
		return ok
	}
	require.True(t, matches("first.test"))
	require.NoError(t, os.WriteFile(path, []byte("second.test\n"), 0644))
	require.NoError(t, p.Update())
	waitForSwap(t, ready)
	require.False(t, matches("first.test"))
	require.True(t, matches("second.test"))
	require.Nil(t, p.Strategy())
}

func TestCompressedFallback(t *testing.T) {
	dir := compressHome(t)
	defer geodata.ClearGeoSiteCache()
	writeSite := func(host string) {
		data, err := proto.Marshal(&router.GeoSiteList{Entry: []*router.GeoSite{{
			CountryCode: "LOCAL", Domain: []*router.Domain{
				{Type: router.Domain_Full, Value: host, Attribute: []*router.Domain_Attribute{{Key: "ads"}}},
				{Type: router.Domain_Full, Value: "ignored.test"},
			},
		}}})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(C.Path.GeoSite(), data, 0644))
	}
	writeSite("cold.test")
	path := C.Path.Resolve("domains.txt")
	require.NoError(t, os.WriteFile(path, []byte("source.test\n"), 0644))
	p := RP.NewRuleSetProvider("list", P.Domain, P.TextRule, 0, resource.NewFileVehicle(path), nil, nil, rules.ParseRule)
	providers := map[string]P.RuleProvider{"list": p}
	cfg := map[string]RP.CompressConfig{"all": {Path: dir, Format: "mrs", Payload: []string{
		"RULE-SET,list", "DOMAIN,inline.test", "IP-CIDR,10.0.0.0/8", "GEOSITE,local@ads", "DOMAIN-KEYWORD,tracker",
	}}}
	var parses atomic.Int32
	building, resume := make(chan struct{}), make(chan struct{}, 1)
	parse := func(tp, payload, target string, params []string, sub map[string][]C.Rule) (C.Rule, error) {
		if tp == "DOMAIN-KEYWORD" {
			if parses.Add(1) == 1 {
				writeSite("built.test")
				shared, err := geodata.LoadGeoSiteMatcher("local@ads")
				require.NoError(t, err)
				require.True(t, shared.ApplyDomain("built.test"))
				payload = "fallback-only"
			} else {
				close(building)
				<-resume
			}
		}
		return rules.ParseRule(tp, payload, target, params, sub)
	}
	sets, err := RP.ParseCompressRules(cfg, providers, parse)
	require.NoError(t, err)
	set := sets["all"]
	ready := make(chan struct{}, 1)
	defer set.Start(providers, utils.NewCallback[P.RuleProvider](), func() { ready <- struct{}{} })()
	defer close(resume)
	waitForSwap(t, building)
	require.NotNil(t, p.Strategy())
	require.Zero(t, RP.CompressedCount("all"))
	rule := set.Rule("DIRECT", false)
	require.False(t, rule.MatchDomain("ignored.test"))
	for _, host := range []string{"source.test", "inline.test", "fallback-only.test", "cold.test"} {
		require.True(t, rule.MatchDomain(host))
	}
	md := &C.Metadata{Host: "other.test"}
	helper := C.RuleMatchHelper{ResolveIP: func() { md.DstIP = netip.MustParseAddr("10.1.2.3") }}
	ok, _ := set.Rule("DIRECT", true).Match(md, helper)
	require.False(t, ok)
	require.False(t, md.DstIP.IsValid())
	ok, target := rule.Match(md, helper)
	require.True(t, ok)
	require.Equal(t, "DIRECT", target)
	resume <- struct{}{}
	waitForSwap(t, ready)
	require.Nil(t, p.Strategy())
	require.Zero(t, p.Count())
	require.True(t, rule.MatchDomain("source.test"))
	require.False(t, rule.MatchDomain("cold.test"))
	require.True(t, rule.MatchDomain("built.test"))
	require.False(t, rule.MatchDomain("fallback-only.test"))
	require.True(t, rule.MatchDomain("tracker.test"))
	require.True(t, rule.MatchIp(md.DstIP))
}

func TestCompressedGeoIP(t *testing.T) {
	dir := compressHome(t)
	defer geodata.SetGeodataMode(geodata.GeodataMode())
	geodata.SetGeodataMode(true)
	defer geodata.ClearGeoIPCache()
	write := func(first byte) {
		data, err := proto.Marshal(&router.GeoIPList{Entry: []*router.GeoIP{{
			CountryCode: "XX", Cidr: []*router.CIDR{{Ip: []byte{first, 0, 0, 0}, Prefix: 8}},
		}}})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(C.Path.GeoIP(), data, 0644))
	}
	write(11)
	sets, err := RP.ParseCompressRules(map[string]RP.CompressConfig{"ip": {
		Path: dir, Format: "mrs", Payload: []string{"GEOIP,XX,src"},
	}}, nil, rules.ParseRule)
	require.NoError(t, err)
	ready := make(chan struct{}, 1)
	defer sets["ip"].Start(nil, utils.NewCallback[P.RuleProvider](), func() { ready <- struct{}{} })()
	waitForSwap(t, ready)
	rule := sets["ip"].Rule("DIRECT", false)
	old := netip.MustParseAddr("11.0.0.1")
	require.True(t, rule.MatchIp(old))
	require.Equal(t, 1, RP.CompressedCount("ip"))
	text, err := os.ReadFile(filepath.Join(dir, "classical.txt"))
	require.NoError(t, err)
	require.Empty(t, text)
	write(12)
	shared, err := geodata.LoadGeoIPMatcher("xx")
	require.NoError(t, err)
	require.False(t, shared.Match(old))
	geodata.ClearGeoIPCache()
	waitForSwap(t, ready)
	require.False(t, rule.MatchIp(old))
	require.True(t, rule.MatchIp(netip.MustParseAddr("12.0.0.1")))
}

// A single 24-bit node: 0.0.0.0/1 points to the first record, 128.0.0.0/1 is empty.
func tinyMMDB(kind, record string) []byte {
	data := make([]byte, 6+16)
	data[2], data[5] = 17, 1
	data = append(data, record...)
	data = append(data, "\xab\xcd\xefMaxMind.com\xe4\x4anode_count\xa1\x01\x4brecord_size\xa1\x18\x4aip_version\xa1\x04\x4ddatabase_type"...)
	return append(append(data, byte(0x40+len(kind))), kind...)
}

func TestCompressedMMDB(t *testing.T) {
	dir := compressHome(t)
	for _, tc := range []struct{ kind, record string }{
		{"GeoLite2-Country", "\xe1\x47country\xe1\x48iso_code\x42XX"},
		{"sing-geoip", "\x42xx"},
		{"Meta-geoip0", "\x02\x04\x42yy\x42xx"},
		{"GeoLite2-ASN", "\xe1\x58autonomous_system_number\xc1\x2a"},
		{"ipinfo generic_asn_free.mmdb", "\xe1\x43asn\x44AS42"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			path, reload := C.Path.MMDB(), mmdb.ReloadIP
			payload := []string{"GEOIP,XX", "GEOIP,lan,src", "GEOIP,!yy", "GEOIP,private"}
			leftovers := "GEOIP,lan\nGEOIP,!yy\nGEOIP,private\n"
			if tc.kind == "GeoLite2-ASN" || tc.kind == "ipinfo generic_asn_free.mmdb" {
				path, reload = C.Path.ASN(), mmdb.ReloadASN
				payload, leftovers = []string{"IP-ASN,42,no-resolve"}, ""
				if tc.kind == "GeoLite2-ASN" {
					payload = append(payload, "IP-ASN,0")
					leftovers = "IP-ASN,0\n"
				}
			}
			db := tinyMMDB(tc.kind, tc.record)
			require.NoError(t, os.WriteFile(path, db, 0644))
			sets, err := RP.ParseCompressRules(map[string]RP.CompressConfig{"test": {
				Path: dir, Format: "mrs", Payload: payload,
			}}, nil, rules.ParseRule)
			require.NoError(t, err)
			ready := make(chan struct{}, 1)
			defer sets["test"].Start(nil, utils.NewCallback[P.RuleProvider](), func() { ready <- struct{}{} })()
			waitForSwap(t, ready)
			text, err := os.ReadFile(filepath.Join(dir, "classical.txt"))
			require.NoError(t, err)
			require.Equal(t, leftovers, string(text))
			check := func(want string) {
				data, err := os.ReadFile(filepath.Join(dir, "ipcidr.mrs"))
				require.NoError(t, err)
				var prefixes bytes.Buffer
				require.NoError(t, RP.ConvertToMrs(data, P.IPCIDR, P.MrsRule, &prefixes))
				require.Equal(t, want, prefixes.String())
			}
			check("0.0.0.0/1\n")
			db[2], db[5] = db[5], db[2]
			require.NoError(t, os.WriteFile(path, db, 0644))
			reload()
			waitForSwap(t, ready)
			check("128.0.0.0/1\n")
		})
	}
}
