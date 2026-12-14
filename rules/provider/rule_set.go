package provider

import (
	"net/netip"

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
		if domain {
			return matchRules(c.domainRules, md, C.RuleMatchHelper{})
		}
		return matchRules(c.ipRules, md, C.RuleMatchHelper{})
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
