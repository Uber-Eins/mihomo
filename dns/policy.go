package dns

import (
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
)

type dnsPolicy interface {
	Match(domain string) upstreamSet
}

type domainTriePolicy struct {
	*trie.DomainTrie[upstreamSet]
}

func (p domainTriePolicy) Match(domain string) upstreamSet {
	record := p.DomainTrie.Search(domain)
	if record != nil {
		return record.Data()
	}
	return upstreamSet{}
}

type domainMatcherPolicy struct {
	matcher   C.DomainMatcher
	upstreams upstreamSet
}

func (p domainMatcherPolicy) Match(domain string) upstreamSet {
	if p.matcher.MatchDomain(domain) {
		return p.upstreams
	}
	return upstreamSet{}
}
