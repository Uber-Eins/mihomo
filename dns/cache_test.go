package dns

import (
	"context"
	"net"
	"testing"
	"time"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func cacheTestQuery(name string, qtype uint16) *D.Msg {
	return new(D.Msg).SetQuestion(name, qtype)
}

func cacheTestAnswer(q *D.Msg, addr byte) *D.Msg {
	msg := new(D.Msg).SetReply(q)
	msg.Answer = []D.RR{&D.A{
		Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 300},
		A:   net.IPv4(192, 0, 2, addr),
	}}
	return msg
}

func TestDNSCacheKey(t *testing.T) {
	base := cacheTestQuery("EXAMPLE.com.", D.TypeA)
	key := dnsCacheKey(base)
	require.Equal(t, key, dnsCacheKey(cacheTestQuery("example.com.", D.TypeA)))
	q, ok := cacheKeyQuestion(key)
	require.True(t, ok)
	require.Equal(t, D.Question{Name: "example.com.", Qtype: D.TypeA, Qclass: D.ClassINET}, q)

	cd := base.Copy()
	cd.CheckingDisabled = true
	do := base.Copy().SetEdns0(1232, true)
	otherClass := base.Copy()
	otherClass.Question[0].Qclass = D.ClassCHAOS
	for _, request := range []*D.Msg{cd, do, otherClass, cacheTestQuery("example.com.", D.TypeAAAA)} {
		require.NotEqual(t, key, dnsCacheKey(request))
	}
	require.NotEqual(t, dnsCacheKey(cd), dnsCacheKey(do))
	require.Equal(t, key, dnsCacheKey(base.Copy().SetEdns0(1232, false)))

	ecs := func(addr string, family uint16, prefix, scope uint8) string {
		request := base.Copy().SetEdns0(1232, false)
		request.IsEdns0().Option = []D.EDNS0{&D.EDNS0_SUBNET{
			Code: D.EDNS0SUBNET, Family: family, SourceNetmask: prefix, SourceScope: scope, Address: net.ParseIP(addr),
		}}
		return dnsCacheKey(request)
	}
	ipv4 := ecs("192.0.2.1", 1, 24, 0)
	require.Equal(t, ipv4, ecs("192.0.2.255", 1, 24, 4))
	require.NotEqual(t, ipv4, ecs("192.0.3.1", 1, 24, 0))
	require.NotEqual(t, ipv4, ecs("192.0.2.1", 1, 25, 0))
	require.NotEqual(t, ipv4, ecs("::ffff:192.0.2.1", 2, 24, 0))
	require.Equal(t, ecs("2001:db8:1::1", 2, 48, 0), ecs("2001:db8:1::2", 2, 48, 0))
	require.NotEqual(t, key, ecs("192.0.2.1", 1, 0, 0))
}

func TestDNSCacheStaleMaxAge(t *testing.T) {
	now := time.Unix(1_000, 0)
	q := cacheTestQuery("example.com.", D.TypeA)
	key := dnsCacheKey(q)
	msg := cacheTestAnswer(q, 1)
	for _, algorithm := range []string{"lru", "arc"} {
		t.Run(algorithm, func(t *testing.T) {
			for _, tc := range []struct {
				age, offset time.Duration
				rcode       int
				wantHit     bool
			}{
				{time.Hour, time.Second, D.RcodeSuccess, true},
				{time.Hour, -time.Hour, D.RcodeSuccess, true},
				{time.Hour, -time.Hour - time.Second, D.RcodeSuccess, false},
				{0, -time.Second, D.RcodeSuccess, false},
				{time.Hour, time.Second, D.RcodeServerFailure, true},
				{time.Hour, -time.Second, D.RcodeServerFailure, false},
			} {
				cache := Config{CacheAlgorithm: algorithm, CacheStaleMaxAge: &tc.age}.newCache()
				msg := msg.Copy()
				msg.Rcode = tc.rcode
				cache.entries.SetWithExpire(key, cacheEntry{msg: msg}, now.Add(tc.offset))
				_, _, hit := cache.getMsgFromCache(key, now)
				require.Equal(t, tc.wantHit, hit, "age %v, expire offset %v, rcode %d", tc.age, tc.offset, tc.rcode)
				_, _, present := cache.entries.GetWithExpire(key)
				require.Equal(t, tc.wantHit, present, "entries beyond the stale limit should be deleted")
			}
		})
	}
}

type cacheTestClient struct{ refreshed chan struct{} }

func (c cacheTestClient) ExchangeContext(_ context.Context, q *D.Msg) (*D.Msg, error) {
	c.refreshed <- struct{}{}
	return cacheTestAnswer(q, 2), nil
}

func (cacheTestClient) Address() string  { return "test" }
func (cacheTestClient) ResetConnection() {}

func TestExchangeContextRefreshesStaleCache(t *testing.T) {
	client := cacheTestClient{refreshed: make(chan struct{}, 1)}
	r := NewResolverFromClient(client)
	q := cacheTestQuery("example.com.", D.TypeA)
	key := dnsCacheKey(q)
	r.cache.entries.SetWithExpire(key, cacheEntry{msg: cacheTestAnswer(q, 1)}, time.Now().Add(-time.Minute))

	msg, err := r.ExchangeContext(context.Background(), q)
	require.NoError(t, err)
	require.Equal(t, uint32(1), msg.Answer[0].Header().Ttl)
	select {
	case <-client.refreshed:
	case <-time.After(time.Second):
		t.Fatal("stale answer did not initiate a background refresh")
	}
	require.Eventually(t, func() bool {
		msg, expire, hit := r.cache.getMsgFromCache(key, time.Now())
		return hit && expire.After(time.Now()) && msg.Answer[0].(*D.A).A.Equal(net.IPv4(192, 0, 2, 2))
	}, time.Second, time.Millisecond)
}

func TestPutMsgToCachePreservesAnswerOnServerFailure(t *testing.T) {
	cache := Config{}.newCache()
	q := cacheTestQuery("example.com.", D.TypeA)
	key := dnsCacheKey(q)
	old := cacheTestAnswer(q, 1)
	expiry := time.Now().Add(-time.Minute).Truncate(time.Second)
	cache.entries.SetWithExpire(key, cacheEntry{msg: old}, expiry)
	failed := new(D.Msg).SetRcode(q, D.RcodeServerFailure).SetEdns0(1232, true)
	cache.putMsgToCache(key, q.Question[0], failed, dnsRouteID{})
	msg, expire, hit := cache.getMsgFromCache(key, time.Now())
	require.True(t, hit)
	require.Equal(t, old.Rcode, msg.Rcode)
	require.Equal(t, expiry, expire)

	cache.clear()
	cache.putMsgToCache(key, q.Question[0], failed, dnsRouteID{})
	msg, expire, hit = cache.getMsgFromCache(key, time.Now())
	require.True(t, hit)
	require.Equal(t, D.RcodeServerFailure, msg.Rcode)
	require.Nil(t, msg.IsEdns0())
	require.WithinDuration(t, time.Now().Add(serverFailureCacheTTL), expire, time.Second)

	acme := cacheTestQuery("_Acme-Challenge.example.com.", D.TypeTXT)
	cache.putMsgToCache(dnsCacheKey(acme), acme.Question[0], failed, dnsRouteID{})
	_, _, hit = cache.getMsgFromCache(dnsCacheKey(acme), time.Now())
	require.False(t, hit)
}
