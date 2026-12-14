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
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules/common"
)

type CompressConfig struct {
	Path    string   `yaml:"path" json:"path"`
	Format  string   `yaml:"format" json:"format"`
	Payload []string `yaml:"payload" json:"payload"`
}

type CompressedSet struct {
	name, dir  string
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
}

func ParseCompressRules(config map[string]CompressConfig, providers map[string]P.RuleProvider, parse common.ParseRuleFunc) (map[string]*CompressedSet, error) {
	sets := make(map[string]*CompressedSet, len(config))
	dirs := make(map[string]bool)
	for name, cfg := range config {
		dir := filepath.Clean(C.Path.Resolve(cfg.Path))
		if cfg.Format != "mrs" || cfg.Path == "" || dirs[dir] {
			return nil, fmt.Errorf("compress-rules[%s] requires format mrs and a unique directory path", name)
		}
		if !C.Path.IsSafePath(dir) {
			return nil, C.Path.ErrNotSafePath(dir)
		}
		dirs[dir] = true
		for _, line := range cfg.Payload {
			tp, value, _, _ := common.ParseRulePayload(line, false)
			if tp != "RULE-SET" {
				continue
			}
			if providers[value] == nil {
				return nil, fmt.Errorf("compress-rules[%s]: rule set [%s] not found", name, value)
			}
			b := providerBase(providers[value])
			b.compressOnly = true
			b.strategy.Store(nil)
		}
		sets[name] = &CompressedSet{name: name, dir: dir, payload: cfg.Payload, parse: parse}
	}
	return sets, nil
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
	if !b.compressOnly {
		return p, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.users == 0 {
		src, err := readSource(p)
		if err != nil {
			return nil, err
		}
		s := newStrategy(src.behavior, parse)
		if src.data == nil {
			s = rulesParseInline(src.inline, s)
		} else if s, err = rulesParse(src.data, s, src.format); err != nil {
			return nil, err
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
		if b.users == 0 {
			b.strategy.Store(nil)
		}
		b.mu.Unlock()
	}
}

func (s *CompressedSet) parseFallback(tp, value, target string, params []string, sub map[string][]C.Rule) (C.Rule, error) {
	switch tp {
	case "GEOSITE":
		return common.NewUncachedGEOSITE(value)
	case "GEOIP":
		if geodata.GeodataMode() && !strings.EqualFold(value, "lan") {
			return common.NewUncachedGEOIP(value)
		}
		fallthrough
	case "RULE-SET", "IP-CIDR", "IP-CIDR6", "IP-ASN":
		// Match the compressed form, which drops these members' src/no-resolve.
		params = nil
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
		m.classical.rules = append(m.classical.rules, r)
	}
	return m
}

// Serialize large builds, including across config reloads that reuse a directory.
var compressionMu sync.Mutex
var activeCompressed sync.Map

func CompressedCount(name string) int {
	if v, ok := activeCompressed.Load(name); ok {
		if m := v.(*CompressedSet).current.Load(); m != nil && m.fallback == nil {
			return m.domains.Count() + m.ips.Count() + m.classical.Count()
		}
	}
	return 0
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
		if m == nil || m.fallback != nil || m.sources.Providers[p.Name()] != "" {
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
	publish := func(m *compressedMatcher) {
		if m.sources.DroppedParams {
			s.warnParams.Do(func() {
				log.Warnln("[Compress] %s: ignoring member src/no-resolve; use SRC-IP-CIDR for source matching", s.name)
			})
		}
		if old := s.current.Swap(m); old != nil {
			old.release()
		}
	}
	if m := s.cached(payload, providers); m != nil {
		publish(m)
	} else {
		publish(s.fallback(providers))
		schedule()
	}
	activeCompressed.Store(s.name, s)
	go func() {
		if s.current.Load().fallback == nil {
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
				var m *compressedMatcher
				var err error
				if s.current.Load().fallback == nil {
					m = s.cached(payload, providers)
				}
				if m == nil {
					m, err = s.build(payload, providers)
				}
				compressionMu.Unlock()
				if err != nil {
					log.Errorln("[Compress] %s: %v", s.name, err)
				} else if ctx.Err() == nil {
					publish(m)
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
	ok, _ := r.Match(&C.Metadata{Host: domain}, C.RuleMatchHelper{})
	return ok
}

func (r *compressedRule) MatchIp(ip netip.Addr) bool {
	ok, _ := r.Match(&C.Metadata{DstIP: ip}, C.RuleMatchHelper{})
	return ok
}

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
