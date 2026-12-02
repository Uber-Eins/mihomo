package cachefile

import "github.com/metacubex/bbolt"

var bucketDNSCache = []byte("dns_cache")

// VisitDNSCache visits the stored entries. Values are valid only during the callback.
func (c *CacheFile) VisitDNSCache(visit func(name, key string, value []byte)) error {
	if c.DB == nil {
		return nil
	}
	return c.DB.View(func(t *bbolt.Tx) error {
		bucket := t.Bucket(bucketDNSCache)
		if bucket == nil {
			return nil
		}
		return bucket.ForEachBucket(func(name []byte) error {
			resolver := bucket.Bucket(name)
			return resolver.ForEach(func(key, value []byte) error {
				if value != nil {
					visit(string(name), string(key), value)
				}
				return nil
			})
		})
	})
}

func (c *CacheFile) SaveDNSCache(snapshot map[string]map[string][]byte) error {
	if c.DB == nil {
		return nil
	}
	return c.DB.Update(func(t *bbolt.Tx) error {
		if t.Bucket(bucketDNSCache) != nil {
			if err := t.DeleteBucket(bucketDNSCache); err != nil {
				return err
			}
		}
		if len(snapshot) == 0 {
			return nil
		}
		bucket, err := t.CreateBucket(bucketDNSCache)
		if err != nil {
			return err
		}
		for name, entries := range snapshot {
			resolver, err := bucket.CreateBucket([]byte(name))
			if err != nil {
				return err
			}
			for key, value := range entries {
				if err = resolver.Put([]byte(key), value); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (c *CacheFile) ClearDNSCache() error {
	return c.SaveDNSCache(nil)
}
