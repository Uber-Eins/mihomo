package trie

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCollapsedDomains(t *testing.T) {
	var builder CollapsedDomainBuilder
	for _, pattern := range []string{
		"1.a.com", "2.a.com", "api.2.a.com", "+.tracking.a.com", "+.a.com",
		"ads.b.com", "track.b.com", "ADS.b.com", ".a.com", "*.a.com",
		".only.org", "www.only.org", ".only.org", "xonly.org",
		"example.net", "api.example.net", "*.test.org", "例子.测试",
	} {
		require.NoError(t, builder.Insert(pattern))
	}
	set, count := builder.Build()
	var actual []string
	set.Foreach(func(key string) bool {
		actual = append(actual, key)
		return true
	})
	require.Len(t, actual, count)
	require.ElementsMatch(t, []string{
		"a.com", ".a.com", "ads.b.com", "track.b.com", ".only.org", "xonly.org",
		"example.net", "api.example.net", "*.test.org", "例子.测试",
	}, actual)
	for _, host := range []string{"a.com", "api.2.a.com", "www.only.org", "xonly.org", "ads.b.com", "a.test.org", "例子.测试"} {
		require.True(t, set.Has(host), host)
	}
	for _, host := range []string{"only.org", "xa.com", "a.ads.b.com", "b.example.net", "b.a.test.org"} {
		require.False(t, set.Has(host), host)
	}
}

func TestCollapsedArena(t *testing.T) {
	var b CollapsedDomainBuilder
	require.Error(t, b.Insert(strings.Repeat("a.", 127)+"com"))
	for _, pattern := range []string{"+.a.com", "+.b.com", "a.com", ".b.com"} {
		require.NoError(t, b.Insert(pattern))
	}
	// Each "+." pattern is stored once and viewed twice.
	require.Len(t, b.offsets, 6)
	require.Equal(t, "\x06moc.a.\x00\x06moc.b.\x00\x05moc.a\x06moc.b.\x00", string(b.arena))
	set, n := b.Build()
	require.Equal(t, 4, n)
	for _, host := range []string{"a.com", "sub.a.com", "b.com", "sub.b.com"} {
		require.True(t, set.Has(host))
	}
}

func BenchmarkCollapseMillion(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var builder CollapsedDomainBuilder
		for j := 0; j < 1_000_000; j++ {
			if err := builder.Insert(strconv.Itoa(j) + ".ads.example.com"); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(cap(builder.arena)+4*cap(builder.offsets))/(1<<20), "MiB/arena+offsets")
		if _, count := builder.Build(); count != 1_000_000 {
			b.Fatal(count)
		}
	}
}
