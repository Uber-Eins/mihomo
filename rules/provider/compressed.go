package provider

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/mmdb"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/rules/logic"
)

type CompressExpand struct {
	GeoSite bool `yaml:"geosite" json:"geosite"`
	GeoIP   bool `yaml:"geoip" json:"geoip"`
	IPASN   bool `yaml:"ip-asn" json:"ip-asn"`
}

type CompressConfig struct {
	Expand  CompressExpand `yaml:"expand" json:"expand"`
	Path    string         `yaml:"path" json:"path"`
	Format  string         `yaml:"format" json:"format"`
	Payload []string       `yaml:"payload" json:"payload"`
}

type CompressedSet struct {
	name, dir  string
	expand     CompressExpand
	payload    []string
	parse      common.ParseRuleFunc
	current    atomic.Pointer[compressedMatcher]
	warnParams sync.Once
}

type compressedMatcher struct {
	domains   domainStrategy
	ips       ipcidrStrategy
	classical classicalStrategy
	sources   cacheMetadata
	fallback  []*baseProvider
	pinned    []*RuleSet
}

func ParseCompressRules(config map[string]CompressConfig, providers map[string]P.RuleProvider, parse common.ParseRuleFunc) (map[string]*CompressedSet, error) {
	sets := make(map[string]*CompressedSet, len(config))
	dirs := make(map[string]bool)
	nested := make(map[string]string)
	for name, cfg := range config {
		dir := filepath.Clean(C.Path.Resolve(cfg.Path))
		if cfg.Format != "mrs" || cfg.Path == "" || dirs[dir] {
			return nil, fmt.Errorf("compress-rules[%s] requires format mrs and a unique directory path", name)
		}
		if !C.Path.IsSafePath(dir) {
			return nil, C.Path.ErrNotSafePath(dir)
		}
		dirs[dir] = true
		s := &CompressedSet{name: name, dir: dir, expand: cfg.Expand, payload: cfg.Payload, parse: parse}
		sets[name] = s
		for _, line := range cfg.Payload {
			tp, value, target, params := common.ParseRulePayload(line, false)
			if tp != "RULE-SET" {
				r, err := s.syntax(tp, value, target, params, nil)
				if err != nil {
					return nil, fmt.Errorf("compress-rules[%s]: %s: %w", name, line, err)
				}
				for _, provider := range r.ProviderNames() {
					if providers[provider] == nil {
						return nil, fmt.Errorf("compress-rules[%s]: rule set [%s] not found", name, provider)
					}
					nested[provider] = "compress-rules[" + name + "]"
				}
				continue
			}
			if providers[value] == nil {
				return nil, fmt.Errorf("compress-rules[%s]: rule set [%s] not found", name, value)
			}
			b := providerBase(providers[value])
			b.compressOnly.Store(true)
			b.strategy.Store(nil)
		}
	}
	for name, where := range nested {
		UseRuleProvider(providers[name], where)
	}
	return sets, nil
}

func (s *CompressedSet) syntax(tp, value, target string, params []string, sub map[string][]C.Rule) (C.Rule, error) {
	switch tp {
	case "MATCH", "SUB-RULE":
		return nil, fmt.Errorf("unsupported rule type: %s", tp)
	case "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN":
		if strings.TrimPrefix(value, "!") == "" {
			return nil, fmt.Errorf("missing subsequent parameters: %s", tp)
		}
		// Only ProviderNames is inspected; geo constructors initialize databases.
		return common.NewMatch(target), nil
	case "DOMAIN", "DOMAIN-SUFFIX":
		if err := checkDomainSlash(value); err != nil {
			return nil, err
		}
		if !strings.ContainsAny(value, "+*") {
			if _, err := trie.ValidAndSplitDomain(value); err != nil {
				return nil, err
			}
		}
	case "AND":
		return logic.NewAND(value, target, s.syntax)
	case "OR":
		return logic.NewOR(value, target, s.syntax)
	case "NOT":
		return logic.NewNOT(value, target, s.syntax)
	}
	return s.parse(tp, value, target, params, sub)
}

// Pin the strategy for matches already in flight when the set is swapped.
type fallbackProvider struct {
	P.RuleProvider
	strategy ruleStrategy
}

func (p fallbackProvider) Match(md *C.Metadata, helper C.RuleMatchHelper) bool {
	return p.strategy.Match(md, helper)
}

func (p fallbackProvider) Strategy() any { return p.strategy }

func (m *compressedMatcher) acquire(p P.RuleProvider, parse common.ParseRuleFunc) (P.RuleProvider, error) {
	b := providerBase(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, inline := p.(*InlineProvider); inline && !b.compressOnly.Load() {
		return p, nil
	}
	if b.users == 0 {
		src, err := readSource(p)
		if err != nil {
			return nil, err
		}
		s, err := src.matcher(parse, true)
		if err != nil {
			return nil, err
		}
		if !b.compressOnly.Load() {
			return fallbackProvider{p, s}, nil
		}
		b.strategy.Store(&s)
	}
	b.users++
	m.fallback = append(m.fallback, b)
	return fallbackProvider{p, *b.strategy.Load()}, nil
}

func (m *compressedMatcher) release() {
	for _, b := range m.fallback {
		b.mu.Lock()
		b.users--
		if b.users == 0 && b.compressOnly.Load() {
			b.strategy.Store(nil)
		}
		b.mu.Unlock()
	}
}

func (s *CompressedSet) parseFallback(tp, value, target string, params []string, sub map[string][]C.Rule) (C.Rule, error) {
	switch tp {
	case "GEOSITE":
		if !s.expand.GeoSite {
			break
		}
		if err := geodata.InitLocalGeoSite(); err != nil {
			return nil, err
		}
		return common.NewUncachedGEOSITE(value)
	case "GEOIP":
		if s.expand.GeoIP && geodata.GeodataMode() && !strings.EqualFold(value, "lan") {
			if err := geodata.InitLocalGeoIP(); err != nil {
				return nil, err
			}
			return common.NewUncachedGEOIP(value)
		}
		fallthrough
	case "RULE-SET", "IP-CIDR", "IP-CIDR6", "IP-ASN":
		// Match the compressed form, which drops these members' src/no-resolve.
		params = nil
	}
	return s.parseLocal(tp, value, target, params, sub)
}

func (s *CompressedSet) parseLocal(tp, value, target string, params []string, sub map[string][]C.Rule) (C.Rule, error) {
	switch tp {
	case "AND":
		return logic.NewAND(value, target, s.parseLocal)
	case "OR":
		return logic.NewOR(value, target, s.parseLocal)
	case "NOT":
		return logic.NewNOT(value, target, s.parseLocal)
	case "GEOSITE":
		if err := geodata.InitLocalGeoSite(); err != nil {
			return nil, err
		}
	case "GEOIP", "SRC-GEOIP":
		if !strings.EqualFold(value, "lan") {
			if err := geodata.InitLocalGeoIP(); err != nil {
				return nil, err
			}
		}
	case "IP-ASN", "SRC-IP-ASN":
		if err := geodata.InitLocalASN(); err != nil {
			return nil, err
		}
	}
	return s.parse(tp, value, target, params, sub)
}

func (s *CompressedSet) fallback(providers map[string]P.RuleProvider) *compressedMatcher {
	log.Warnln("[Compress] %s: matching sources until compression finishes", s.name)
	m := &compressedMatcher{fallback: []*baseProvider{}}
	for _, line := range s.payload {
		tp, value, target, params := common.ParseRulePayload(line, false)
		r, err := s.parseFallback(tp, value, target, params, nil)
		if rs, ok := r.(*RuleSet); ok {
			rs.source, err = m.acquire(providers[value], s.parseFallback)
		}
		if err != nil {
			log.Errorln("[Compress] %s: %s: %v", s.name, line, err)
			continue
		}
		if rs, ok := r.(*RuleSet); ok {
			m.pinned = append(m.pinned, rs)
		}
		m.classical.appendRule(r)
	}
	return m
}

// Serialize large builds, including across config reloads that reuse a directory.
var compressionMu sync.Mutex
var activeCompressed sync.Map

func CompressedCount(name string) int {
	if v, ok := activeCompressed.Load(name); ok {
		return v.(*CompressedSet).count()
	}
	return 0
}

func (s *CompressedSet) count() int {
	if m := s.current.Load(); m != nil && m.fallback == nil {
		return m.domains.Count() + m.ips.Count() + m.classical.Count()
	}
	return 0
}

func (s *CompressedSet) publish(m *compressedMatcher, providers map[string]P.RuleProvider) {
	for name, source := range m.sources.Providers {
		providerBase(providers[name]).compressedCount.Store(int64(source.Count))
	}
	if m.sources.DroppedParams {
		s.warnParams.Do(func() {
			log.Warnln("[Compress] %s: ignoring member src/no-resolve; use SRC-IP-CIDR for source matching", s.name)
		})
	}
	if old := s.current.Swap(m); old != nil {
		old.release()
	}
}

func (s *CompressedSet) Prepare(providers map[string]P.RuleProvider) {
	m := s.cached(s.fingerprint(), providers)
	if m == nil {
		m = s.fallback(providers)
	}
	s.publish(m, providers)
}

func (s *CompressedSet) Start(providers map[string]P.RuleProvider, updates *utils.Callback[P.RuleProvider], refresh func()) func() {
	ctx, cancel := context.WithCancel(context.Background())
	pending := make(chan struct{}, 1)
	schedule := func() {
		select {
		case pending <- struct{}{}:
		default:
		}
	}
	rules := updates.Register(func(p P.RuleProvider) {
		m := s.current.Load()
		if m == nil || m.fallback != nil || m.sources.Providers[p.Name()].Hash != "" {
			schedule()
		}
	})
	geo := geodata.GeoSiteUpdated.Register(func(struct{}) {
		m := s.current.Load()
		if m == nil || m.fallback != nil || m.sources.GeoSite != "" {
			schedule()
		}
	})
	ipUpdates := mmdb.IPUpdated
	if geodata.GeodataMode() {
		ipUpdates = geodata.GeoIPUpdated
	}
	ip := ipUpdates.Register(func(struct{}) {
		m := s.current.Load()
		if m == nil || m.fallback != nil || m.sources.GeoIP != "" {
			schedule()
		}
	})
	asn := mmdb.ASNUpdated.Register(func(struct{}) {
		m := s.current.Load()
		if m == nil || m.fallback != nil || m.sources.ASN != "" {
			schedule()
		}
	})
	payload := s.fingerprint()
	prepared := s.current.Load() != nil
	if !prepared {
		s.Prepare(providers)
	}
	// Initial fetches between Prepare and registration may have changed a source.
	if prepared || s.current.Load().fallback != nil {
		schedule()
	}
	activeCompressed.Store(s.name, s)
	go func() {
		if !prepared && s.current.Load().fallback == nil {
			refresh()
		}
		defer func() {
			if m := s.current.Load(); m.fallback != nil {
				s.current.Store(nil)
				m.release()
			}
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case <-pending:
				compressionMu.Lock()
				if ctx.Err() != nil {
					compressionMu.Unlock()
					return
				}
				m := s.current.Load()
				var err error
				if m.fallback != nil || !m.sources.matches(providers) {
					m, err = s.build(payload, providers)
				}
				compressionMu.Unlock()
				if err != nil {
					log.Errorln("[Compress] %s: %v", s.name, err)
				} else if ctx.Err() == nil {
					s.publish(m, providers)
					refresh()
				}
			}
		}
	}()
	return func() {
		activeCompressed.CompareAndDelete(s.name, s)
		cancel()
		rules.Close()
		geo.Close()
		ip.Close()
		asn.Close()
	}
}

type compressedRule struct {
	common.Base
	set       *CompressedSet
	adapter   string
	noResolve bool
}

func (s *CompressedSet) Rule(adapter string, noResolve bool) *compressedRule {
	return &compressedRule{set: s, adapter: adapter, noResolve: noResolve}
}

func (r *compressedRule) MatchDomain(domain string) bool {
	m := r.set.current.Load()
	if m == nil {
		return false
	}
	md := &C.Metadata{Host: domain, NetWork: C.InvalidNet}
	for _, rs := range m.pinned {
		if rs.MatchDomain(domain) {
			return true
		}
	}
	return m.domains.Match(md, C.RuleMatchHelper{}) || matchRules(m.classical.domainRules, md, C.RuleMatchHelper{})
}

func (r *compressedRule) MatchIp(ip netip.Addr) bool {
	m := r.set.current.Load()
	if m == nil {
		return false
	}
	md := &C.Metadata{DstIP: ip, NetWork: C.InvalidNet}
	for _, rs := range m.pinned {
		if rs.MatchIp(ip) {
			return true
		}
	}
	return m.ips.Match(md, C.RuleMatchHelper{}) || matchRules(m.classical.ipRules, md, C.RuleMatchHelper{})
}

func (r *compressedRule) GetRecodeSize() int   { return r.set.count() }
func (r *compressedRule) RuleType() C.RuleType { return C.RuleCompressed }
func (r *compressedRule) Adapter() string      { return r.adapter }
func (r *compressedRule) Payload() string      { return r.set.name }
func (r *compressedRule) RequiredProtocols() []C.SniffProtocol {
	if m := r.set.current.Load(); m != nil {
		return m.classical.RequiredProtocols()
	}
	return nil
}

func (r *compressedRule) Match(md *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	m := r.set.current.Load()
	if m == nil {
		return false, ""
	}
	if r.noResolve {
		helper.ResolveIP = nil
	}
	return m.domains.Match(md, helper) ||
		m.ips.Count() > 0 && m.ips.Match(md, helper) ||
		m.classical.Match(md, helper), r.adapter
}
