package dns

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/arc"
	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"
	"github.com/samber/lo"
)

const DefaultCacheStaleMaxAge = 12 * time.Hour
const serverFailureCacheTTL = 5 * time.Second

// The key has a fixed header, a length-prefixed name, and an optional ECS suffix.
func dnsCacheKey(m *D.Msg) string {
	q := m.Question[0]
	name := D.CanonicalName(q.Name)
	key := make([]byte, 7, 7+len(name)+19)
	binary.BigEndian.PutUint16(key, q.Qtype)
	binary.BigEndian.PutUint16(key[2:], q.Qclass)
	binary.BigEndian.PutUint16(key[5:], uint16(len(name)))
	key = append(key, name...)
	if m.CheckingDisabled {
		key[4] |= 1
	}
	if opt := m.IsEdns0(); opt != nil {
		if opt.Do() {
			key[4] |= 2
		}
		for _, option := range opt.Option {
			if subnet, ok := option.(*D.EDNS0_SUBNET); ok {
				key = binary.BigEndian.AppendUint16(key, subnet.Family)
				key = append(key, subnet.SourceNetmask)
				ip := subnet.Address
				if subnet.Family == 1 {
					ip = ip.To4()
				}
				if addr, ok := netip.AddrFromSlice(ip); ok && (subnet.Family == 1 && addr.Is4() || subnet.Family == 2 && addr.Is6()) {
					if prefix := netip.PrefixFrom(addr, int(subnet.SourceNetmask)); prefix.IsValid() {
						key = append(key, prefix.Masked().Addr().AsSlice()...)
					}
				}
				break
			}
		}
	}
	return string(key)
}

func cacheKeyQuestion(key string) (D.Question, bool) {
	if len(key) < 7 {
		return D.Question{}, false
	}
	nameLen := int(binary.BigEndian.Uint16([]byte(key[5:7])))
	if nameLen == 0 || nameLen > len(key)-7 {
		return D.Question{}, false
	}
	return D.Question{
		Name:   key[7 : 7+nameLen],
		Qtype:  binary.BigEndian.Uint16([]byte(key[:2])),
		Qclass: binary.BigEndian.Uint16([]byte(key[2:4])),
	}, true
}

type cacheEntry struct {
	msg     *D.Msg
	routeID dnsRouteID
}

type dnsCache interface {
	GetWithExpire(key string) (cacheEntry, time.Time, bool)
	SetWithExpire(key string, value cacheEntry, expire time.Time)
	RangeWithExpire(func(key string, value cacheEntry, expire time.Time))
	Delete(key string)
	Clear()
}

type responseCache struct {
	mu          sync.Mutex // serializes the check-and-delete and check-and-set operations
	entries     dnsCache
	staleMaxAge time.Duration
	dirty       atomic.Bool // set on any change, cleared by SaveCache
}

func (config Config) newCache() *responseCache {
	size := config.CacheMaxSize
	if size <= 0 {
		size = 4096
	}
	c := &responseCache{staleMaxAge: DefaultCacheStaleMaxAge}
	if config.CacheStaleMaxAge != nil {
		c.staleMaxAge = *config.CacheStaleMaxAge
	}
	switch config.CacheAlgorithm {
	case "arc":
		c.entries = arc.New(arc.WithSize[string, cacheEntry](size))
	default:
		c.entries = lru.New(lru.WithSize[string, cacheEntry](size), lru.WithStale[string, cacheEntry](true))
	}
	return c
}

// usable reports whether an entry may still be served. Expired SERVFAIL is never served stale (RFC 8767).
func (c *responseCache) usable(entry cacheEntry, expire, now time.Time) bool {
	if expire.After(now) {
		return true
	}
	return c.staleMaxAge > 0 && entry.msg.Rcode != D.RcodeServerFailure && !expire.Before(now.Add(-c.staleMaxAge))
}

func (c *responseCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries.Clear()
	c.dirty.Store(true)
}

func (c *responseCache) getMsgFromCache(key string, now time.Time) (*D.Msg, time.Time, bool) {
	c.mu.Lock()
	entry, expire, hit := c.entries.GetWithExpire(key)
	if hit && !c.usable(entry, expire, now) {
		c.entries.Delete(key)
		c.dirty.Store(true)
		hit = false
	}
	c.mu.Unlock()
	if !hit {
		return nil, time.Time{}, false
	}
	return entry.msg.Copy(), expire, true
}

func (c *responseCache) putMsgToCache(key string, q D.Question, msg *D.Msg, id dnsRouteID) {
	if q.Qtype == D.TypeTXT && strings.HasPrefix(D.CanonicalName(q.Name), "_acme-challenge.") {
		log.Debugln("[DNS] dns cache ignored because of acme challenge for: %s", q.Name)
		return
	}

	msg = msg.Copy()
	// OPT records are never cached.
	msg.Extra = lo.Filter(msg.Extra, func(rr D.RR, _ int) bool {
		return rr.Header().Rrtype != D.TypeOPT
	})

	var ttl time.Duration
	if msg.Rcode == D.RcodeServerFailure {
		ttl = serverFailureCacheTTL
	} else {
		ttl = time.Duration(minimalTTL(lo.Concat(msg.Answer, msg.Ns, msg.Extra))) * time.Second
	}
	if ttl == 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if msg.Rcode == D.RcodeServerFailure {
		// A refresh (including a flight shared with a miss) must not replace good data.
		if old, oldExpire, ok := c.entries.GetWithExpire(key); ok && old.msg.Rcode != D.RcodeServerFailure && c.usable(old, oldExpire, time.Now()) {
			return
		}
	}
	c.entries.SetWithExpire(key, cacheEntry{msg: msg, routeID: id}, time.Now().Add(ttl))
	c.dirty.Store(true)
}
