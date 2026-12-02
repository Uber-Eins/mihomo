package dns

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/bbolt"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func seedCache(r *Resolver, q *D.Msg, msg *D.Msg, expire time.Time) {
	r.cache.entries.SetWithExpire(dnsCacheKey(q), cacheEntry{msg: msg, routeID: r.route(q.Question[0]).id}, expire)
	r.cache.dirty.Store(true)
}

type cacheDomainMatcher string

func (m cacheDomainMatcher) MatchDomain(domain string) bool { return domain == string(m) }

func TestHandoffCacheRevalidatesRoutes(t *testing.T) {
	servers := func(net, addr string) []NameServer { return []NameServer{{Net: net, Addr: addr}} }
	base := func() Config {
		return Config{
			Main: []NameServer{
				{Net: "https", Addr: "https://192.0.2.1:443/dns-query"},
				{Net: "tcp", Addr: "192.0.2.2:53"},
			},
			Fallback:             servers("tls", "192.0.2.3:853"),
			FallbackFilterID:     "original",
			FallbackDomainFilter: []C.DomainMatcher{cacheDomainMatcher("fallback.example")},
			Policy:               []Policy{{Domain: "policy.example", NameServers: servers("tls", "192.0.2.4:853")}},
		}
	}
	queries := []*D.Msg{
		cacheTestQuery("default.example.", D.TypeCNAME),
		cacheTestQuery("default.example.", D.TypeTXT),
		cacheTestQuery("FALLBACK.example.", D.TypeAAAA),
		cacheTestQuery("POLICY.example.", D.TypeA),
	}
	previous := NewResolver(base())
	for _, q := range queries {
		seedCache(previous.Resolver, q, cacheTestAnswer(q, 1), time.Now().Add(time.Minute))
	}

	for _, tc := range []struct {
		name   string
		change func(*Config)
		want   [4]bool
	}{
		{"main DoH path", func(c *Config) { c.Main[0].Addr += "-new" }, [4]bool{false, false, true, true}},
		{"matched policy", func(c *Config) { c.Policy[0].NameServers[0].Addr = "192.0.2.5:853" }, [4]bool{true, true, true, false}},
		{"fallback upstream", func(c *Config) { c.Fallback[0].Addr = "192.0.2.5:853" }, [4]bool{false, true, false, true}},
		{"fallback filter", func(c *Config) { c.FallbackFilterID = "changed" }, [4]bool{false, true, false, true}},
		{"upstream order, duplicates and params", func(c *Config) {
			c.Main[0].ProxyName = RespectRules
			c.Main[0].PreferH3 = true
			c.Main[0].Params = map[string]string{"ecs": "192.0.2.0/24", "ecs-override": "true", "skip-cert-verify": "true"}
			c.Main = []NameServer{c.Main[1], c.Main[0], c.Main[1]}
			c.Fallback[0].ProxyName = "other"
		}, [4]bool{true, true, true, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.change(&cfg)
			current := NewResolver(cfg)
			current.HandoffCache(previous)
			current.RevalidateCache()
			for i, q := range queries {
				_, _, hit := current.cache.getMsgFromCache(dnsCacheKey(q), time.Now())
				require.Equal(t, tc.want[i], hit, q.Question[0].String())
			}
		})
	}
}

func TestHandoffCacheRetainsMostRecentEntriesAcrossAlgorithms(t *testing.T) {
	prev := NewResolver(Config{CacheMaxSize: 2})
	first := cacheTestQuery("first.example.", D.TypeA)
	second := cacheTestQuery("second.example.", D.TypeA)
	now := time.Now()
	for _, q := range []*D.Msg{first, second} {
		seedCache(prev.Resolver, q, cacheTestAnswer(q, 1), now.Add(time.Minute))
	}
	prev.cache.getMsgFromCache(dnsCacheKey(first), now)
	cur := NewResolver(Config{CacheAlgorithm: "arc", CacheMaxSize: 1})
	cur.HandoffCache(prev)
	_, _, hit := cur.cache.getMsgFromCache(dnsCacheKey(first), now)
	require.True(t, hit)
	_, _, hit = cur.cache.getMsgFromCache(dnsCacheKey(second), now)
	require.False(t, hit)
}

func TestDNSCachePersistenceRoundTrip(t *testing.T) {
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0o600, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	store := &cachefile.CacheFile{DB: db}

	cfg := Config{
		Main:         []NameServer{{Addr: "192.0.2.1:53"}},
		ProxyServer:  []NameServer{{Addr: "192.0.2.2:53"}},
		DirectServer: []NameServer{{Addr: "192.0.2.3:53"}},
		Default:      []NameServer{{Addr: "192.0.2.4:53"}},
	}
	original := NewResolver(cfg)
	q := cacheTestQuery("example.com.", D.TypeA)
	q.CheckingDisabled = true
	old := cacheTestQuery("stale.example.", D.TypeA)
	expire := time.Now().Add(time.Minute).Truncate(time.Second)
	names := []string{"main", "proxy", "direct", "default"}
	resolvers := original.cacheResolvers()
	for i, name := range names {
		seedCache(resolvers[name], q, cacheTestAnswer(q, byte(i+1)), expire)
	}
	seedCache(original.Resolver, old, cacheTestAnswer(old, 1), time.Now().Add(-time.Hour))
	require.NoError(t, original.SaveCache(store))

	cfg.ProxyServer = []NameServer{{Addr: "192.0.2.5:53"}}
	staleMaxAge := 5 * time.Minute
	cfg.CacheStaleMaxAge = &staleMaxAge
	reloaded := NewResolver(cfg)
	require.NoError(t, reloaded.LoadCache(store))
	reloaded.RevalidateCache()
	resolvers = reloaded.cacheResolvers()
	for i, name := range names {
		msg, gotExpire, hit := resolvers[name].cache.getMsgFromCache(dnsCacheKey(q), time.Now())
		if name == "proxy" {
			require.False(t, hit, "changed upstream must invalidate the proxy entry")
			continue
		}
		require.True(t, hit, name)
		require.Equal(t, expire, gotExpire)
		want, err := cacheTestAnswer(q, byte(i+1)).Pack()
		require.NoError(t, err)
		got, err := msg.Pack()
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	_, _, hit := reloaded.cache.getMsgFromCache(dnsCacheKey(old), time.Now())
	require.False(t, hit, "stale age limit must be applied on load")
	_, _, hit = reloaded.cache.getMsgFromCache(dnsCacheKey(cacheTestQuery("example.com.", D.TypeA)), time.Now())
	require.False(t, hit, "the stored key must retain the original CD setting")

	require.NoError(t, store.ClearDNSCache())
	require.NoError(t, store.VisitDNSCache(func(_, _ string, _ []byte) { t.Error("persisted cache was not cleared") }))
}

func TestSaveCacheSkipsUnchanged(t *testing.T) {
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0o600, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	store := &cachefile.CacheFile{DB: db}

	rs := NewResolver(Config{Main: []NameServer{{Addr: "192.0.2.1:53"}}})
	q := cacheTestQuery("example.com.", D.TypeA)
	rs.cache.putMsgToCache(dnsCacheKey(q), q.Question[0], cacheTestAnswer(q, 1), rs.route(q.Question[0]).id)
	require.NoError(t, rs.SaveCache(store))

	count := func() (n int) {
		require.NoError(t, store.VisitDNSCache(func(_, _ string, _ []byte) { n++ }))
		return n
	}
	require.Equal(t, 1, count())
	require.NoError(t, store.ClearDNSCache())
	require.NoError(t, rs.SaveCache(store))
	require.Equal(t, 0, count(), "an unchanged cache must not be rewritten")

	rs.cache.getMsgFromCache(dnsCacheKey(q), time.Now()) // reads do not mark the cache dirty
	require.NoError(t, rs.SaveCache(store))
	require.Equal(t, 0, count())

	rs.ClearCache()
	q2 := cacheTestQuery("example.org.", D.TypeA)
	rs.cache.putMsgToCache(dnsCacheKey(q2), q2.Question[0], cacheTestAnswer(q2, 2), rs.route(q2.Question[0]).id)
	require.NoError(t, rs.SaveCache(store))
	require.Equal(t, 1, count())
}

func TestLoadCacheDoesNotMarkDirty(t *testing.T) {
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0o600, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	store := &cachefile.CacheFile{DB: db}

	cfg := Config{Main: []NameServer{{Addr: "192.0.2.1:53"}}}
	original := NewResolver(cfg)
	q := cacheTestQuery("example.com.", D.TypeA)
	seedCache(original.Resolver, q, cacheTestAnswer(q, 1), time.Now().Add(time.Minute))
	fail := cacheTestQuery("fail.example.", D.TypeA)
	failMsg := cacheTestAnswer(fail, 1)
	failMsg.Rcode = D.RcodeServerFailure
	seedCache(original.Resolver, fail, failMsg, time.Now().Add(5*time.Second))
	require.NoError(t, original.SaveCache(store))

	reloaded := NewResolver(cfg)
	require.NoError(t, reloaded.LoadCache(store))
	reloaded.RevalidateCache()
	for _, r := range reloaded.cacheResolvers() {
		if r != nil {
			require.False(t, r.cache.dirty.Load(), "loading the cache file must not schedule a rewrite")
		}
	}
	_, _, hit := reloaded.cache.getMsgFromCache(dnsCacheKey(q), time.Now())
	require.True(t, hit)
	_, _, hit = reloaded.cache.getMsgFromCache(dnsCacheKey(fail), time.Now())
	require.False(t, hit, "SERVFAIL must not be persisted")
}
