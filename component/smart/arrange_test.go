package smart

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSpreadCandidates(t *testing.T) {
	base := []NodeWithWeight{{"node-a", 1.00}, {"node-b", 0.96}, {"node-c", 0.86}, {"node-d", 0.84}}
	spread := func(target string, tolerance int) []NodeWithWeight {
		got := append([]NodeWithWeight(nil), base...)
		spreadCandidates(target, got, tolerance)
		return got
	}

	primary := map[string]bool{}
	for _, target := range []string{"site-1", "site-2", "site-3", "site-4", "site-5", "site-6", "site-7", "site-8"} {
		got := spread(target, 15)
		require.Equal(t, got, spread(target, 15))
		require.ElementsMatch(t, base[:3], got[:3])
		require.Equal(t, base[3], got[3])
		primary[got[0].Node] = true
	}
	require.Greater(t, len(primary), 1)

	require.Equal(t, base, spread("site-1", 0))
	require.Equal(t, base, spread("site-1", -1))

	// a node under AllowedWeight never joins the tier, even within the tolerance
	low := []NodeWithWeight{{"node-a", 0.45}, {"node-b", 0.39}, {"node-c", 0.38}}
	for _, target := range []string{"site-1", "site-2", "site-3", "site-4"} {
		got := append([]NodeWithWeight(nil), low...)
		spreadCandidates(target, got, 30)
		require.Equal(t, low, got)
	}
}

func TestSlowNodes(t *testing.T) {
	rates := map[string]float64{"fast": 6000, "ok": 2500, "slow": 1000, "crawl": 125}
	require.Nil(t, SlowNodes(rates, 0, false))
	require.Equal(t, map[string]bool{"crawl": true}, SlowNodes(rates, 500, false))
	require.Equal(t, map[string]bool{"slow": true, "crawl": true}, SlowNodes(rates, 0, true))
	require.Equal(t, map[string]bool{"ok": true, "slow": true, "crawl": true}, SlowNodes(rates, 3000, true))
	// a single measured node can be slow against the configured minimum
	require.Equal(t, map[string]bool{"crawl": true}, SlowNodes(map[string]float64{"crawl": 125}, 500, true))
}

func TestBulkRatePeakAndFade(t *testing.T) {
	const day = 24 * 3600
	const t0 = int64(1_765_000_000)
	var rate BulkRate
	require.False(t, rate.Known())

	rate = rate.Add(4000, t0)
	rate = rate.Add(300, t0+10) // a capped stream does not pull the peak down
	require.True(t, rate.Known())
	require.InDelta(t, 4000, rate.Rate, 1)

	require.InDelta(t, rate.Rate/2, rate.At(rate.Updated+2*day), 1e-6)

	rate = rate.Add(300, t0+20*day) // a peak that is no longer reached fades out
	require.Equal(t, 300.0, rate.Rate)
	require.EqualValues(t, 3, rate.Samples)

	// an older record without a time is not trusted until a new sample stamps it
	legacy := BulkRate{Rate: 5000, Samples: 4}
	require.False(t, legacy.Known())
	require.Equal(t, 300.0, legacy.Add(300, t0).Rate)
}
