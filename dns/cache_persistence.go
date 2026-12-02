package dns

import (
	"encoding/binary"
	"time"

	"github.com/metacubex/mihomo/component/profile/cachefile"

	D "github.com/miekg/dns"
)

const dnsCacheEntryHeaderSize = 8 + len(dnsRouteID{})

type cacheRecord struct {
	key    string
	entry  cacheEntry
	expire time.Time
}

func (rs Resolvers) cacheResolvers() map[string]*Resolver {
	var defaultResolver *Resolver
	if rs.Resolver != nil {
		defaultResolver = rs.Resolver.defaultResolver
	}
	return map[string]*Resolver{
		"main":    rs.Resolver,
		"proxy":   rs.ProxyResolver,
		"direct":  rs.DirectResolver,
		"default": defaultResolver,
	}
}

func (c *responseCache) snapshot() (records []cacheRecord) {
	c.entries.RangeWithExpire(func(key string, entry cacheEntry, expire time.Time) {
		records = append(records, cacheRecord{key: key, entry: entry, expire: expire})
	})
	return records
}

func (r *Resolver) acceptsCacheRecord(record cacheRecord, now time.Time) bool {
	if !r.cache.usable(record.entry, record.expire, now) {
		return false
	}
	q, ok := cacheKeyQuestion(record.key)
	return ok && r.route(q).id == record.entry.routeID
}

// seedEntries inserts usable records without checking routes, so the cache is warm
// before rule providers are ready. Entries already live stay the most recent.
// markDirty is false when the records come from the cache file itself.
func (r *Resolver) seedEntries(records []cacheRecord, now time.Time, markDirty bool) {
	c := r.cache
	c.mu.Lock()
	defer c.mu.Unlock()

	live := c.snapshot()
	c.entries.Clear()
	for _, record := range records {
		if c.usable(record.entry, record.expire, now) {
			c.entries.SetWithExpire(record.key, record.entry, record.expire)
		}
	}
	for _, record := range live {
		c.entries.SetWithExpire(record.key, record.entry, record.expire)
	}
	if markDirty {
		c.dirty.Store(true)
	}
}

// revalidateEntries drops entries whose route has changed.
func (r *Resolver) revalidateEntries(now time.Time) {
	c := r.cache
	c.mu.Lock()
	defer c.mu.Unlock()

	live := c.snapshot()
	c.entries.Clear()
	dropped := false
	for _, record := range live {
		if r.acceptsCacheRecord(record, now) {
			c.entries.SetWithExpire(record.key, record.entry, record.expire)
		} else {
			dropped = true
		}
	}
	if dropped {
		c.dirty.Store(true)
	}
}

// HandoffCache copies usable entries from the previous resolvers without checking
// routes. Call RevalidateCache once rule providers are ready.
func (rs Resolvers) HandoffCache(previous Resolvers) {
	old := previous.cacheResolvers()
	now := time.Now()
	for name, r := range rs.cacheResolvers() {
		if r != nil && old[name] != nil {
			r.seedEntries(old[name].cache.snapshot(), now, true)
		}
	}
}

// RevalidateCache drops entries whose upstream route differs from the current config.
func (rs Resolvers) RevalidateCache() {
	now := time.Now()
	for _, r := range rs.cacheResolvers() {
		if r != nil {
			r.revalidateEntries(now)
		}
	}
}

func (rs Resolvers) LoadCache(store *cachefile.CacheFile) error {
	resolvers := rs.cacheResolvers()
	now := time.Now()
	records := make(map[string][]cacheRecord)
	if err := store.VisitDNSCache(func(name, key string, value []byte) {
		r := resolvers[name]
		if r == nil || len(value) < dnsCacheEntryHeaderSize {
			return
		}
		expire := time.Unix(int64(binary.BigEndian.Uint64(value)), 0)
		msg := new(D.Msg)
		if err := msg.Unpack(value[dnsCacheEntryHeaderSize:]); err != nil {
			return
		}
		entry := cacheEntry{msg: msg}
		if !r.cache.usable(entry, expire, now) {
			return
		}
		copy(entry.routeID[:], value[8:dnsCacheEntryHeaderSize])
		records[name] = append(records[name], cacheRecord{key: key, entry: entry, expire: expire})
	}); err != nil {
		return err
	}
	for name, r := range resolvers {
		if r != nil {
			r.seedEntries(records[name], now, false)
		}
	}
	return nil
}

// SaveCache writes a snapshot if any cache changed since the last save.
func (rs Resolvers) SaveCache(store *cachefile.CacheFile) (err error) {
	resolvers := rs.cacheResolvers()
	dirty := false
	for _, r := range resolvers {
		if r != nil && r.cache.dirty.Swap(false) {
			dirty = true
		}
	}
	if !dirty {
		return nil
	}
	defer func() {
		if err != nil {
			for _, r := range resolvers {
				if r != nil {
					r.cache.dirty.Store(true)
				}
			}
		}
	}()

	snapshot := make(map[string]map[string][]byte)
	now := time.Now()
	for name, r := range resolvers {
		if r == nil {
			continue
		}
		entries := make(map[string][]byte)
		for _, record := range r.cache.snapshot() {
			// SERVFAIL lives for seconds and is never served stale, so it is not worth saving.
			if record.entry.msg.Rcode == D.RcodeServerFailure || !r.cache.usable(record.entry, record.expire, now) {
				continue
			}
			msg := *record.entry.msg // shallow copy: Pack does not modify records
			msg.Compress = true
			packed, err := msg.Pack()
			if err != nil {
				continue
			}
			value := make([]byte, dnsCacheEntryHeaderSize+len(packed))
			binary.BigEndian.PutUint64(value, uint64(record.expire.Unix()))
			copy(value[8:], record.entry.routeID[:])
			copy(value[dnsCacheEntryHeaderSize:], packed)
			entries[record.key] = value
		}
		if len(entries) != 0 {
			snapshot[name] = entries
		}
	}
	return store.SaveDNSCache(snapshot)
}
