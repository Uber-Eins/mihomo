package dns

import (
	"crypto/sha256"
	"strconv"
	"strings"

	D "github.com/miekg/dns"
	"golang.org/x/exp/slices"
)

type dnsRouteID [sha256.Size]byte

type upstreamSet struct {
	clients []dnsClient
	id      dnsRouteID
}

func newUpstreamSet(servers []NameServer, clients []dnsClient) upstreamSet {
	members := make([]string, 0, len(servers))
	for _, server := range servers {
		members = append(members, strconv.Quote(server.Net)+strconv.Quote(server.Addr))
	}
	slices.Sort(members)
	members = slices.Compact(members)
	return upstreamSet{clients: clients, id: sha256.Sum256([]byte(strings.Join(members, ",")))}
}

func (r *Resolver) setFallbackRouteIDs(filterID string) {
	r.onlyFallbackRouteID = sha256.Sum256([]byte("fallback-only:" + string(r.fallback.id[:]) + filterID))
	r.fallbackRouteID = sha256.Sum256([]byte("fallback:" + string(r.main.id[:]) + string(r.fallback.id[:]) + filterID))
}

type queryRoute struct {
	primary  []dnsClient
	fallback []dnsClient
	id       dnsRouteID
}

// route selects both the upstreams and the cache identity. Runtime egress changes
// under respect-rules or proxy group switches do not change this identity.
func (r *Resolver) route(q D.Question) queryRoute {
	domain := strings.TrimRight(D.CanonicalName(q.Name), ".")
	if matched := r.matchPolicy(domain); len(matched.clients) != 0 {
		return queryRoute{primary: matched.clients, id: matched.id}
	}
	if !isIPRequest(q) || len(r.fallback.clients) == 0 {
		return queryRoute{primary: r.main.clients, id: r.main.id}
	}
	if r.shouldOnlyQueryFallback(domain) {
		return queryRoute{primary: r.fallback.clients, id: r.onlyFallbackRouteID}
	}
	return queryRoute{primary: r.main.clients, fallback: r.fallback.clients, id: r.fallbackRouteID}
}
