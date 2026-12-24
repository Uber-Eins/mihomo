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
	"github.com/metacubex/mihomo/log"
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
	classical classicalStrategy
	sources   cacheMetadata
}

type skippedLines struct {
	count int
	first string
}

func (s *skippedLines) check(line string, err error) error {
	if err == nil || err == trie.ErrDomainArenaFull {
		return err
	}
	s.skip(line)
	return nil
}

func (s *skippedLines) skip(line string) {
	if s.count == 0 {
		s.first = line
	}
	s.count++
}

func (s *skippedLines) warn(source string) {
	if s.count > 0 {
		log.Warnln("[Compress] %s: skipped %d invalid lines; first: %s", source, s.count, s.first)
	}
}

func (b *compressBuilder) insertDomain(value string) error {
	if err := checkDomainSlash(value); err != nil {
		return err
	}
	return b.domains.Insert(value)
}

func (b *compressBuilder) add(line string, skipped *skippedLines) error {
	tp, value, _, params := common.ParseRulePayload(line, false)
	if value == "" || tp == "RULE-SET" || (value == "!" && (tp == "GEOSITE" || tp == "GEOIP" || tp == "IP-ASN")) {
		skipped.skip(line)
		return nil
	}
	original := line
	switch tp {
	case "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN":
		if _, drop := common.ParseParams(params); drop {
			b.sources.DroppedParams = true
			line = tp + "," + value
		}
	}
	switch tp {
	case "GEOSITE":
		if !b.set.expand.GeoSite {
			break
		}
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
			return skipped.check(line, b.insertDomain(value))
		}
		if err := checkDomainSlash(value); err != nil {
			return skipped.check(line, err)
		}
	case "IP-CIDR", "IP-CIDR6":
		return skipped.check(original, b.ips.AddIpCidrForString(value))
	case "GEOIP":
		code := strings.ToLower(value)
		if !b.set.expand.GeoIP || code == "lan" {
			break
		}
		if b.codes == nil {
			b.codes = make(map[string]bool)
		}
		if !strings.HasPrefix(code, "!") {
			b.codes[code] = true
			return nil
		}
	case "IP-ASN":
		if !b.set.expand.IPASN {
			break
		}
		b.asns[value] = true
		return nil
	}
	if err := b.leftover(line); err != nil {
		if _, syntaxErr := b.set.syntax(tp, value, "", params, nil); syntaxErr != nil {
			return skipped.check(original, syntaxErr)
		}
		return err
	}
	return nil
}

func (b *compressBuilder) leftover(line string) error {
	if !b.seen[line] {
		if err := b.classical.insert(line); err != nil {
			return err
		}
		b.seen[line] = true
		b.leftovers.WriteString(line)
		b.leftovers.WriteByte('\n')
	}
	return nil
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
	hash, err := geoIPHash(geodata.InitGeoIP)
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
			if err := b.leftover("IP-ASN," + asn); err != nil {
				return err
			}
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
	var skipped skippedLines
	defer skipped.warn("GEOSITE," + code)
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
		if err := b.add(line, &skipped); err != nil {
			return err
		}
	}
	return nil
}

func (b *compressBuilder) provider(name string) error {
	if _, ok := b.sources.Providers[name]; ok {
		return nil
	}
	source, err := readSource(b.providers[name])
	if err != nil {
		return fmt.Errorf("rule set [%s]: %w", name, err)
	}
	fp := providerFingerprint{Hash: source.hash()}
	var skipped skippedLines
	defer skipped.warn("rule set [" + name + "]")
	if source.format == P.MrsRule {
		strategy, err := rulesParse(source.data, newStrategy(source.behavior, nil), source.format)
		if err != nil {
			return err
		}
		fp.Count = strategy.Count()
		b.sources.Providers[name] = fp
		switch s := strategy.(type) {
		case *domainStrategy:
			if s.domainSet != nil {
				s.domainSet.Foreach(func(key string) bool {
					err = skipped.check(key, b.insertDomain(key))
					return err == nil
				})
			}
		case *ipcidrStrategy:
			if s.cidrSet != nil {
				s.cidrSet.Foreach(func(prefix netip.Prefix) bool {
					err = b.ips.AddIpCidr(prefix)
					return err == nil
				})
			}
		}
		return err
	}
	parseErr := source.each(func(line string) {
		if err != nil {
			return
		}
		fp.Count++
		switch source.behavior {
		case P.Domain:
			err = skipped.check(line, b.insertDomain(line))
		case P.IPCIDR:
			err = skipped.check(line, b.ips.AddIpCidrForString(line))
		case P.Classical:
			if tp, value, _, params := common.ParseRulePayload(line, false); tp == "RULE-SET" && source.ruleSet {
				if _, drop := common.ParseParams(params); drop {
					b.sources.DroppedParams = true
				}
				err = b.provider(value)
				return
			}
			err = b.add(line, &skipped)
		}
	})
	if parseErr != nil {
		return parseErr
	}
	fp.Count -= skipped.count
	b.sources.Providers[name] = fp
	return err
}

func (b *compressBuilder) build() (*compressedMatcher, error) {
	b.asns = make(map[string]bool)
	b.classical.parse = b.set.parse
	var skipped skippedLines
	defer skipped.warn(b.set.name)
	for _, line := range b.set.payload {
		tp, value, _, params := common.ParseRulePayload(line, false)
		var err error
		if tp == "RULE-SET" {
			if _, drop := common.ParseParams(params); drop {
				b.sources.DroppedParams = true
			}
			err = b.provider(value)
		} else {
			err = b.add(line, &skipped)
		}
		if err != nil {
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
	m := &compressedMatcher{sources: b.sources, classical: b.classical}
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
		if err := m.classical.insert(line); err != nil {
			return fmt.Errorf("%s: %w", line, err)
		}
	}
	return nil
}
