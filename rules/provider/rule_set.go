package provider

import (
	"fmt"
	"net/netip"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules/common"
)

type RuleSet struct {
	common.Base
	ruleProviderName string
	adapter          string
	isSrc            bool
	noResolveIP      bool
	source           P.RuleProvider
}

func (rs *RuleSet) RuleType() C.RuleType {
	return C.RuleSet
}

func (rs *RuleSet) Match(metadata *C.Metadata, helper C.RuleMatchHelper) (bool, string) {
	if provider, ok := rs.getProvider(); ok {
		if rs.isSrc {
			metadata.SwapSrcDst()
			defer metadata.SwapSrcDst()

			helper.ResolveIP = nil // src mode should not resolve ip
		} else if rs.noResolveIP {
			helper.ResolveIP = nil
		}
		return provider.Match(metadata, helper), rs.adapter
	}
	return false, ""
}

// MatchDomain implements C.DomainMatcher
func (rs *RuleSet) MatchDomain(domain string) bool {
	return rs.matchPart(&C.Metadata{Host: domain, NetWork: C.InvalidNet}, true)
}

// MatchIp implements C.IpMatcher
func (rs *RuleSet) MatchIp(ip netip.Addr) bool {
	return rs.matchPart(&C.Metadata{DstIP: ip, NetWork: C.InvalidNet}, false)
}

func (rs *RuleSet) matchPart(md *C.Metadata, domain bool) bool {
	p, ok := rs.getProvider()
	if !ok {
		return false
	}
	if c, ok := p.Strategy().(*classicalStrategy); ok {
		rules := c.ipRules
		if domain {
			rules = c.domainRules
		}
		if matchRules(rules, md, C.RuleMatchHelper{}) {
			return true
		}
		for _, rs := range c.sets {
			if rs.matchPart(md, domain) {
				return true
			}
		}
		return false
	}
	return p.Match(md, C.RuleMatchHelper{})
}

func (rs *RuleSet) Adapter() string {
	return rs.adapter
}

func (rs *RuleSet) Payload() string {
	return rs.ruleProviderName
}

func (rs *RuleSet) ProviderNames() []string {
	return []string{rs.ruleProviderName}
}

func (rs *RuleSet) RequiredProtocols() []C.SniffProtocol {
	provider, ok := rs.getProvider()
	if !ok {
		return nil
	}
	requirement, ok := provider.Strategy().(C.ProtocolRequirement)
	if !ok {
		return nil
	}
	return requirement.RequiredProtocols()
}

func (rs *RuleSet) getProvider() (P.RuleProvider, bool) {
	if rs.source != nil {
		return rs.source, true
	}
	pp, ok := tunnel.RuleProviders()[rs.ruleProviderName]
	if ok {
		b := providerBase(pp)
		if b.compressOnly.Load() {
			b.mu.Lock()
			if b.compressOnly.Load() {
				b.loadMatcher(pp)
				UseRuleProvider(pp, "nested RULE-SET")
			}
			b.mu.Unlock()
		}
	}
	return pp, ok
}

func (b *baseProvider) loadMatcher(p P.RuleProvider) {
	src, err := readSource(p)
	if err == nil {
		var strategy ruleStrategy
		strategy, err = src.matcher(b.parse, false)
		if err == nil {
			b.strategy.Store(&strategy)
			return
		}
	}
	log.Errorln("[Compress] rule provider [%s]: %v", p.Name(), err)
}

func NewRuleSet(ruleProviderName string, adapter string, isSrc bool, noResolveIP bool) (*RuleSet, error) {
	rs := &RuleSet{
		Base:             common.Base{},
		ruleProviderName: ruleProviderName,
		adapter:          adapter,
		isSrc:            isSrc,
		noResolveIP:      noResolveIP,
	}
	return rs, nil
}

var _ C.Rule = (*RuleSet)(nil)
var _ C.ProtocolRequirement = (*RuleSet)(nil)

func inlineRuleSetRefs(p P.RuleProvider) []string {
	ip, ok := p.(*InlineProvider)
	if !ok || ip.Behavior() != P.Classical {
		return nil
	}
	var refs []string
	for _, line := range ip.payload {
		if tp, name, _, _ := common.ParseRulePayload(line, false); tp == "RULE-SET" {
			refs = append(refs, name)
		}
	}
	return refs
}

// UseInlineRuleSets validates RULE-SET references in inline classical providers
// and keeps the matchers of the providers they reference.
func UseInlineRuleSets(providers map[string]P.RuleProvider) error {
	const (
		visiting = 1
		done     = 2
	)
	state := make(map[string]int)
	var path []string
	var visit func(name string) error
	visit = func(name string) error {
		switch state[name] {
		case done:
			return nil
		case visiting:
			for i, n := range path {
				if n == name {
					return fmt.Errorf("rule-providers: circular references [%s->%s]", strings.Join(path[i:], "->"), name)
				}
			}
		}
		state[name] = visiting
		path = append(path, name)
		for _, ref := range inlineRuleSetRefs(providers[name]) {
			if providers[ref] == nil {
				return fmt.Errorf("rule-providers[%s]: rule set [%s] not found", name, ref)
			}
			if err := visit(ref); err != nil {
				return err
			}
		}
		path = path[:len(path)-1]
		state[name] = done
		return nil
	}
	for name := range providers {
		if err := visit(name); err != nil {
			return err
		}
	}

	used := make(map[string]bool)
	var use func(name string)
	use = func(name string) {
		if used[name] {
			return
		}
		used[name] = true
		for _, ref := range inlineRuleSetRefs(providers[name]) {
			UseRuleProvider(providers[ref], "rule-providers["+name+"]")
			use(ref)
		}
	}
	for name, p := range providers {
		if !providerBase(p).compressOnly.Load() {
			use(name)
		}
	}
	return nil
}
