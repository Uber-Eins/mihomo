package provider

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/component/mmdb"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules/common"

	"github.com/oschwald/maxminddb-golang"
)

type compressBuilder struct {
	set       *CompressedSet
	providers map[string]P.RuleProvider
	domains   trie.CollapsedDomainBuilder
	ips       *cidr.IpCidrSet
	codes     map[string]bool
	asns      map[string]bool
	seen      map[string]bool
	leftovers strings.Builder
	sources   cacheMetadata
}

func (b *compressBuilder) add(line string) error {
	tp, value, _, params := common.ParseRulePayload(line, false)
	switch tp {
	case "IP-CIDR", "IP-CIDR6", "RULE-SET", "GEOIP", "IP-ASN":
		if _, drop := common.ParseParams(params); drop {
			b.sources.DroppedParams = true
			line = tp + "," + value
		}
	}
	switch tp {
	case "RULE-SET":
		return b.provider(value)
	case "GEOSITE":
		if b.sources.GeoSite == "" {
			hash, err := geoHash(geodata.InitGeoSite, C.Path.GeoSite)
			if err != nil {
				return err
			}
			b.sources.GeoSite = hash
		}
		// The complement of a list cannot be represented as a union.
		if !strings.HasPrefix(value, "!") {
			return b.geoSite(value)
		}
	case "DOMAIN", "DOMAIN-SUFFIX":
		// Classical DOMAIN treats wildcards literally, unlike domain providers.
		if !strings.ContainsAny(value, "+*") && !strings.HasPrefix(value, ".") {
			if tp == "DOMAIN-SUFFIX" {
				value = "+." + value
			}
			return b.domains.Insert(value)
		}
	case "IP-CIDR", "IP-CIDR6":
		return b.ips.AddIpCidrForString(value)
	case "GEOIP":
		code := strings.ToLower(value)
		if code == "lan" {
			break
		}
		if b.codes == nil {
			b.codes = make(map[string]bool)
		}
		if code != "private" && !strings.HasPrefix(code, "!") {
			b.codes[code] = true
			return nil
		}
	case "IP-ASN":
		b.asns[value] = true
		return nil
	}
	b.leftover(line)
	return nil
}

func (b *compressBuilder) leftover(line string) {
	if !b.seen[line] {
		b.seen[line] = true
		b.leftovers.WriteString(line)
		b.leftovers.WriteByte('\n')
	}
}

// The updater closes the shared mmap before rewriting it. Walk a snapshot
// so the iterator and the fingerprint always refer to the same data.
func mmdbSnapshot(init func() error, path func() string) (*maxminddb.Reader, string, error) {
	if err := init(); err != nil {
		return nil, "", err
	}
	data, err := os.ReadFile(path())
	if err != nil {
		return nil, "", err
	}
	db, err := maxminddb.FromBytes(data)
	return db, fmt.Sprintf("%x", sha256.Sum256(data)), err
}

func (b *compressBuilder) geoIP() error {
	if !geodata.GeodataMode() && len(b.codes) > 0 {
		db, hash, err := mmdbSnapshot(geodata.InitGeoIP, C.Path.MMDB)
		if err != nil {
			return err
		}
		b.sources.GeoIP = hash
		return mmdb.NewIPReader(db).NetworksForCodes(b.codes, b.ips.AddIpCidr)
	}
	hash, err := geoIPHash()
	if err != nil {
		return err
	}
	b.sources.GeoIP = hash
	for code := range b.codes {
		loader, err := geodata.GetGeoDataLoader(geodata.LoaderName())
		if err != nil {
			return err
		}
		list, err := loader.LoadGeoIP(code)
		if err != nil {
			return err
		}
		for _, block := range list {
			ip, _ := netip.AddrFromSlice(block.Ip)
			if err := b.ips.AddIpCidr(netip.PrefixFrom(ip, int(block.Prefix))); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *compressBuilder) ipASN() error {
	db, hash, err := mmdbSnapshot(geodata.InitASN, C.Path.ASN)
	if err != nil {
		return err
	}
	b.sources.ASN = hash
	r := mmdb.ASNReader{Reader: db}
	for asn := range b.asns {
		if strings.HasPrefix(asn, "!") || !r.CanEnumerate(asn) {
			b.leftover("IP-ASN," + asn)
			delete(b.asns, asn)
		}
	}
	if len(b.asns) == 0 {
		return nil
	}
	return r.NetworksForASNs(b.asns, b.ips.AddIpCidr)
}

func (b *compressBuilder) geoSite(code string) error {
	domains, err := geodata.LoadGeoSiteDomains(code)
	if err != nil {
		return err
	}
	for _, d := range domains {
		var line string
		switch d.Type {
		case router.Domain_Full:
			line = "DOMAIN," + d.Value
		case router.Domain_Domain:
			line = "DOMAIN-SUFFIX," + d.Value
		case router.Domain_Plain:
			line = "DOMAIN-KEYWORD," + d.Value
		case router.Domain_Regex:
			line = "DOMAIN-REGEX," + d.Value
		default:
			return fmt.Errorf("unsupported geosite domain type %v", d.Type)
		}
		if err := b.add(line); err != nil {
			return err
		}
	}
	return nil
}

func (b *compressBuilder) provider(name string) error {
	if b.sources.Providers[name] != "" {
		return nil
	}
	source, err := readSource(b.providers[name])
	if err != nil {
		return fmt.Errorf("rule set [%s]: %w", name, err)
	}
	b.sources.Providers[name] = source.hash()
	if source.format == P.MrsRule {
		strategy, err := rulesParse(source.data, newStrategy(source.behavior, nil), source.format)
		if err != nil {
			return err
		}
		switch s := strategy.(type) {
		case *domainStrategy:
			if s.domainSet != nil {
				s.domainSet.Foreach(func(key string) bool {
					err = b.domains.Insert(key)
					return err == nil
				})
			}
		case *ipcidrStrategy:
			s.cidrSet.Foreach(func(prefix netip.Prefix) bool {
				err = b.ips.AddIpCidr(prefix)
				return err == nil
			})
		}
		return err
	}
	add := b.add
	switch source.behavior {
	case P.Domain:
		add = b.domains.Insert
	case P.IPCIDR:
		add = b.ips.AddIpCidrForString
	}
	if source.data == nil {
		for _, line := range source.inline {
			if line != "" {
				if err := add(line); err != nil {
					return err
				}
			}
		}
	} else {
		parseErr := parseRuleLines(source.data, source.format, func(line string) {
			if err == nil {
				err = add(line)
			}
		})
		if parseErr != nil {
			return parseErr
		}
	}
	return err
}

func (b *compressBuilder) build() (*compressedMatcher, error) {
	b.asns = make(map[string]bool)
	for _, line := range b.set.payload {
		if err := b.add(line); err != nil {
			return nil, fmt.Errorf("%s: %w", line, err)
		}
	}
	if b.codes != nil {
		if err := b.geoIP(); err != nil {
			return nil, err
		}
	}
	if len(b.asns) > 0 {
		if err := b.ipASN(); err != nil {
			return nil, err
		}
	}
	m := &compressedMatcher{sources: b.sources}
	if err := m.parseClassical(b.leftovers.String(), b.set.parse); err != nil {
		return nil, err
	}
	if err := b.ips.Merge(); err != nil {
		return nil, err
	}
	m.ips.cidrSet = b.ips
	b.ips.Foreach(func(netip.Prefix) bool {
		m.ips.count++
		return true
	})
	m.domains.domainSet, m.domains.count = b.domains.Build()
	return m, nil
}

func (m *compressedMatcher) parseClassical(text string, parse common.ParseRuleFunc) error {
	m.classical.parse = parse
	for text != "" {
		var line string
		line, text, _ = strings.Cut(text, "\n")
		rule, err := m.classical.payloadToRule(line)
		if err != nil {
			return fmt.Errorf("%s: %w", line, err)
		}
		m.classical.rules = append(m.classical.rules, rule)
		m.classical.count++
	}
	return nil
}
