package provider

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/component/trie"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules/common"
)

type compressBuilder struct {
	set       *CompressedSet
	providers map[string]P.RuleProvider
	domains   trie.CollapsedDomainBuilder
	ips       *cidr.IpCidrSet
	seen      map[string]bool
	leftovers strings.Builder
	sources   cacheMetadata
}

func (b *compressBuilder) add(line string) error {
	tp, value, _, params := common.ParseRulePayload(line, false)
	if tp == "IP-CIDR" || tp == "IP-CIDR6" || tp == "RULE-SET" {
		if _, drop := common.ParseParams(params); drop {
			b.sources.DroppedParams = true
		}
	}
	switch tp {
	case "RULE-SET":
		return b.provider(value)
	case "GEOSITE":
		if b.sources.GeoSite == "" {
			hash, err := geoSiteHash()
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
	}
	if !b.seen[line] {
		b.seen[line] = true
		b.leftovers.WriteString(line)
		b.leftovers.WriteByte('\n')
	}
	return nil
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
	for _, line := range b.set.payload {
		if err := b.add(line); err != nil {
			return nil, fmt.Errorf("%s: %w", line, err)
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
