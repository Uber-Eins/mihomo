package arc

import (
	"reflect"
	"testing"
	"time"
)

func TestInsertion(t *testing.T) {
	cache := New[string, string](WithSize[string, string](3))
	if got, want := cache.Len(), 0; got != want {
		t.Errorf("empty cache.Len(): got %d want %d", cache.Len(), want)
	}

	const (
		k1 = "Hello"
		k2 = "Hallo"
		k3 = "Ciao"
		k4 = "Salut"

		v1 = "World"
		v2 = "Worlds"
		v3 = "Welt"
	)

	// Insert the first value
	cache.Set(k1, v1)
	if got, want := cache.Len(), 1; got != want {
		t.Errorf("insertion of key #%d: cache.Len(): got %d want %d", want, cache.Len(), want)
	}
	if got, ok := cache.Get(k1); !ok || got != v1 {
		t.Errorf("cache.Get(%v): got (%v,%t) want (%v,true)", k1, got, ok, v1)
	}

	// Replace existing value for a given key
	cache.Set(k1, v2)
	if got, want := cache.Len(), 1; got != want {
		t.Errorf("re-insertion: cache.Len(): got %d want %d", cache.Len(), want)
	}
	if got, ok := cache.Get(k1); !ok || got != v2 {
		t.Errorf("re-insertion: cache.Get(%v): got (%v,%t) want (%v,true)", k1, got, ok, v2)
	}

	// Add a second different key
	cache.Set(k2, v3)
	if got, want := cache.Len(), 2; got != want {
		t.Errorf("insertion of key #%d: cache.Len(): got %d want %d", want, cache.Len(), want)
	}
	if got, ok := cache.Get(k1); !ok || got != v2 {
		t.Errorf("cache.Get(%v): got (%v,%t) want (%v,true)", k1, got, ok, v2)
	}
	if got, ok := cache.Get(k2); !ok || got != v3 {
		t.Errorf("cache.Get(%v): got (%v,%t) want (%v,true)", k2, got, ok, v3)
	}

	// Fill cache
	cache.Set(k3, v1)
	if got, want := cache.Len(), 3; got != want {
		t.Errorf("insertion of key #%d: cache.Len(): got %d want %d", want, cache.Len(), want)
	}

	// Exceed size, this should not exceed size:
	cache.Set(k4, v1)
	if got, want := cache.Len(), 3; got != want {
		t.Errorf("insertion of key out of size: cache.Len(): got %d want %d", cache.Len(), want)
	}
}

func TestRangeWithExpireAfterDelete(t *testing.T) {
	cache := New[string, int](WithSize[string, int](2))
	expire := time.Unix(100, 0)
	cache.SetWithExpire("frequent", 1, expire)
	cache.Get("frequent")
	cache.SetWithExpire("ghost", 2, expire)
	cache.SetWithExpire("recent", 3, expire)
	cache.Get("ghost") // A cache miss must not promote the ghost into the live lists.

	var keys []string
	cache.RangeWithExpire(func(key string, _ int, got time.Time) {
		keys = append(keys, key)
		if !got.Equal(expire) {
			t.Errorf("entry %q has expiration %v, want %v", key, got, expire)
		}
	})
	if want := []string{"recent", "frequent"}; !reflect.DeepEqual(keys, want) {
		t.Fatalf("live entries %v, want %v", keys, want)
	}

	cache.Delete("recent")
	cache.Delete("frequent")
	cache.SetWithExpire("ghost", 4, expire)
	if got, ok := cache.Get("ghost"); got != 4 || !ok || cache.Len() != 1 {
		t.Fatalf("reinserting a ghost after deletion: Get = (%d, %v), Len = %d", got, ok, cache.Len())
	}
}

func TestEviction(t *testing.T) {
	size := 3
	cache := New[string, string](WithSize[string, string](size))
	if got, want := cache.Len(), 0; got != want {
		t.Errorf("empty cache.Len(): got %d want %d", cache.Len(), want)
	}

	tests := []struct {
		k, v string
	}{
		{"k1", "v1"},
		{"k2", "v2"},
		{"k3", "v3"},
		{"k4", "v4"},
	}
	for i, tt := range tests[:size] {
		cache.Set(tt.k, tt.v)
		if got, want := cache.Len(), i+1; got != want {
			t.Errorf("insertion of key #%d: cache.Len(): got %d want %d", want, cache.Len(), want)
		}
	}

	// Exceed size and check we don't outgrow it:
	cache.Set(tests[size].k, tests[size].v)
	if got := cache.Len(); got != size {
		t.Errorf("insertion of overflow key #%d: cache.Len(): got %d want %d", 4, cache.Len(), size)
	}

	// Check that LRU got evicted:
	if got, ok := cache.Get(tests[0].k); ok || got != "" {
		t.Errorf("cache.Get(%v): got (%v,%t) want (<nil>,true)", tests[0].k, got, ok)
	}

	for _, tt := range tests[1:] {
		if got, ok := cache.Get(tt.k); !ok || got != tt.v {
			t.Errorf("cache.Get(%v): got (%v,%t) want (%v,true)", tt.k, got, ok, tt.v)
		}
	}
}
