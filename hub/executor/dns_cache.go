package executor

import (
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"
)

var (
	storeDNSCache     bool // guarded by mux
	dnsCacheSaverOnce sync.Once
)

// seedDNSCache warms the new resolvers right after they are created, from the
// previous resolvers on reload or from the cache file on first setup.
func seedDNSCache(current, previous dns.Resolvers, store bool) {
	storeDNSCache = store
	if current.Resolver == nil {
		return
	}
	if previous.Resolver != nil {
		current.HandoffCache(previous)
	} else if storeDNSCache {
		if err := current.LoadCache(cachefile.Cache()); err != nil {
			log.Warnln("[DNS] load cache: %s", err)
		}
	}
}

// revalidateDNSCache drops entries whose route changed. Rule-set policies can
// only be matched after the new rule providers initialize.
func revalidateDNSCache(current dns.Resolvers) {
	if current.Resolver == nil {
		return
	}
	current.RevalidateCache()
	if storeDNSCache {
		dnsCacheSaverOnce.Do(func() {
			go func() {
				ticker := time.NewTicker(5 * time.Minute)
				defer ticker.Stop()
				for range ticker.C {
					checkpointDNSCache()
				}
			}()
		})
	}
}

func checkpointDNSCache() {
	mux.Lock()
	defer mux.Unlock()

	if r, ok := resolver.DefaultResolver.(dns.Resolvers); storeDNSCache && ok {
		if err := r.SaveCache(cachefile.Cache()); err != nil {
			log.Warnln("[DNS] save cache: %s", err)
		}
	}
}

func FlushDNSCache() error {
	mux.Lock()
	defer mux.Unlock()

	if r := resolver.DefaultResolver; r != nil {
		r.ClearCache()
	}
	resolver.SystemResolver.ClearCache()
	return cachefile.Cache().ClearDNSCache()
}
