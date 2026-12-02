package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDNSCacheConfig(t *testing.T) {
	raw := DefaultRawConfig()
	dns, err := parseDNS(raw, nil)
	require.NoError(t, err)
	require.Equal(t, 12*time.Hour, dns.CacheStaleMaxAge)
	require.Equal(t, raw.Profile.StoreFakeIP, raw.Profile.StoreDNSCache)

	raw, err = UnmarshalRawConfig([]byte("dns:\n  cache-stale-max-age: 0\nprofile:\n  store-dns-cache: true\n"))
	require.NoError(t, err)
	dns, err = parseDNS(raw, nil)
	require.NoError(t, err)
	require.Zero(t, dns.CacheStaleMaxAge)
	profile, err := parseProfile(raw)
	require.NoError(t, err)
	require.True(t, profile.StoreDNSCache)

	raw.DNS.CacheStaleMaxAge = "invalid"
	_, err = parseDNS(raw, nil)
	require.ErrorContains(t, err, "dns.cache-stale-max-age")
}

func TestParseNameServerDHCPAddressExcludesParams(t *testing.T) {
	servers, err := parseNameServer([]string{"dhcp://eth0#outbound&ecs=192.0.2.0/24"}, false, false)
	require.NoError(t, err)
	require.Len(t, servers, 1)
	require.Equal(t, "eth0", servers[0].Addr)
}
