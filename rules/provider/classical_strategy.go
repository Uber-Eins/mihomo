package provider

import (
	"fmt"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules/common"
)

type classicalStrategy struct {
	rules                []C.Rule
	domainRules, ipRules []C.Rule
	sets                 []*RuleSet
	count                int
	parse                common.ParseRuleFunc
	// Only inline providers may reference other rule sets; config checks those references.
	allowRuleSet bool
}

func (c *classicalStrategy) Behavior() P.RuleBehavior {
	return P.Classical
}

func (c *classicalStrategy) Match(metadata *C.Metadata, helper C.RuleMatchHelper) bool {
	return matchRules(c.rules, metadata, helper)
}

func matchRules(rules []C.Rule, metadata *C.Metadata, helper C.RuleMatchHelper) bool {
	for _, rule := range rules {
		if m, _ := rule.Match(metadata, helper); m {
			return true
		}
	}

	return false
}

func (c *classicalStrategy) Count() int {
	return c.count
}

func (c *classicalStrategy) Reset() {
	c.rules = nil
	c.domainRules, c.ipRules = nil, nil
	c.sets = nil
	c.count = 0
}

func (c *classicalStrategy) Insert(rule string) {
	if err := c.insert(rule); err != nil {
		log.Warnln("parse classical rule [%s] error: %s", rule, err.Error())
	}
}

func (c *classicalStrategy) insert(line string) error {
	r, err := c.payloadToRule(line)
	if err == nil {
		c.appendRule(r)
	}
	return err
}

func (c *classicalStrategy) appendRule(r C.Rule) {
	c.rules = append(c.rules, r)
	c.count++
	switch r.RuleType() {
	case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE:
		c.domainRules = append(c.domainRules, r)
	case C.GEOIP, C.IPASN, C.IPSuffix, C.IPCIDR:
		c.ipRules = append(c.ipRules, r)
	case C.RuleSet:
		if rs, ok := r.(*RuleSet); ok {
			c.sets = append(c.sets, rs)
		}
	}
}

func (c *classicalStrategy) payloadToRule(rule string) (C.Rule, error) {
	tp, payload, target, params := common.ParseRulePayload(rule, false)
	switch tp {
	case "RULE-SET":
		if c.allowRuleSet {
			break
		}
		fallthrough
	case "MATCH", "SUB-RULE":
		return nil, fmt.Errorf("unsupported rule type on classical rule-set: %s", tp)
	}
	return c.parse(tp, payload, target, params, nil)
}

func (c *classicalStrategy) FinishInsert() {}

func (c *classicalStrategy) RequiredProtocols() (protocols []C.SniffProtocol) {
	for _, rule := range c.rules {
		if requirement, ok := rule.(C.ProtocolRequirement); ok {
			protocols = append(protocols, requirement.RequiredProtocols()...)
		}
	}
	return protocols
}

func NewClassicalStrategy(parse common.ParseRuleFunc) *classicalStrategy {
	return &classicalStrategy{rules: []C.Rule{}, parse: parse}
}

var _ C.ProtocolRequirement = (*classicalStrategy)(nil)
