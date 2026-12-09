package smart

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSpreadCandidates(t *testing.T) {
	base := []NodeWithWeight{{"node-a", 1.00}, {"node-b", 0.96}, {"node-c", 0.86}, {"node-d", 0.84}}
	spread := func(target string, tolerance int) []NodeWithWeight {
		got := append([]NodeWithWeight(nil), base...)
		SpreadCandidates(target, got, tolerance)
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
		SpreadCandidates(target, got, 30)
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

func TestDelayWeightSpread(t *testing.T) {
	const untested uint16 = 0xffff
	targets := []string{"site-1", "site-2", "site-3", "site-4", "site-5", "site-6", "site-7", "site-8"}

	t.Run("tested tier spreads and keeps slow and untested behind", func(t *testing.T) {
		base := []NodeWithWeight{
			{"hkt-70", DelayWeight(70, 70)},
			{"hkt-80", DelayWeight(80, 70)},
			{"jp-120", DelayWeight(120, 70)},
			{"sg-150", DelayWeight(150, 70)},
			{"far-500", DelayWeight(500, 70)},
			{"untested", DelayWeight(untested, 70)},
		}
		primary := map[string]bool{}
		for _, target := range targets {
			got := append([]NodeWithWeight(nil), base...)
			SpreadCandidates(target, got, 15)
			require.Equal(t, "far-500", got[4].Node)
			require.Equal(t, "untested", got[5].Node)
			primary[got[0].Node] = true
		}
		require.Greater(t, len(primary), 1)

		kept := append([]NodeWithWeight(nil), base...)
		SpreadCandidates("site-1", kept, 0)
		require.Equal(t, base, kept)
	})

	t.Run("all untested nodes spread across targets", func(t *testing.T) {
		base := []NodeWithWeight{
			{"hkt-1", DelayWeight(untested, untested)},
			{"hkt-2", DelayWeight(untested, untested)},
			{"jp-1", DelayWeight(untested, untested)},
			{"sg-1", DelayWeight(untested, untested)},
		}
		primary := map[string]bool{}
		for _, target := range targets {
			got := append([]NodeWithWeight(nil), base...)
			SpreadCandidates(target, got, 15)
			primary[got[0].Node] = true
		}
		require.Greater(t, len(primary), 1)
	})

	t.Run("high-latency tier spreads relative to minDelay", func(t *testing.T) {
		base := []NodeWithWeight{
			{"n-1100", DelayWeight(1100, 1100)},
			{"n-1150", DelayWeight(1150, 1100)},
			{"n-1200", DelayWeight(1200, 1100)},
			{"n-1800", DelayWeight(1800, 1100)},
		}
		primary := map[string]bool{}
		for _, target := range targets {
			got := append([]NodeWithWeight(nil), base...)
			SpreadCandidates(target, got, 15)
			require.Equal(t, "n-1800", got[3].Node)
			primary[got[0].Node] = true
		}
		require.Greater(t, len(primary), 1)
	})
}

func TestRankCandidatesSlowDemotionBeforeSpread(t *testing.T) {
	weights := map[string]float64{
		"slow-hkt": 1.00,
		"fast-sg1": 0.70,
		"fast-sg2": 0.65,
	}
	slow := map[string]bool{"slow-hkt": true}

	primary := map[string]bool{}
	for _, target := range []string{"site-1", "site-2", "site-3", "site-4", "site-5", "site-6", "site-7", "site-8"} {
		names, rankedWeights := rankCandidates(target, weights, 15, slow)
		require.ElementsMatch(t, []string{"fast-sg1", "fast-sg2"}, names[:2])
		require.Equal(t, "slow-hkt", names[2])
		require.Equal(t, 1.00, rankedWeights[2])
		primary[names[0]] = true
	}
	require.Greater(t, len(primary), 1)
}

func TestScanBulkRatesCrossTargetPrior(t *testing.T) {
	const t0 = int64(1_765_000_000)
	marshal := func(r BulkRate) []byte {
		b, err := json.Marshal(r)
		require.NoError(t, err)
		return b
	}

	// 1 sample on a single target is not yet Known
	single := map[string]map[string][]byte{
		"site-a": {"node-a": marshal(BulkRate{Rate: 4000, Samples: 1, Updated: t0})},
	}
	targets, priors := scanBulkRatesFrom(single, t0)
	require.Empty(t, targets)
	require.EqualValues(t, 1, priors["node-a"].Samples)
	require.False(t, priors["node-a"].Known())

	// 2 targets with 1 sample each combine into a Known prior; legacy without Updated is ignored
	cross := map[string]map[string][]byte{
		"site-a": {
			"node-a":      marshal(BulkRate{Rate: 4000, Samples: 1, Updated: t0}),
			"node-b":      marshal(BulkRate{Rate: 2500, Samples: 1, Updated: t0}),
			"node-legacy": marshal(BulkRate{Rate: 9000, Samples: 5}),
		},
		"site-b": {
			"node-a": marshal(BulkRate{Rate: 6000, Samples: 1, Updated: t0}),
		},
	}
	targets, priors = scanBulkRatesFrom(cross, t0)
	require.Empty(t, targets)
	require.True(t, priors["node-a"].Known())
	require.EqualValues(t, 2, priors["node-a"].Samples)
	require.Equal(t, 6000.0, priors["node-a"].Rate)
	require.False(t, priors["node-b"].Known())
	_, hasLegacy := priors["node-legacy"]
	require.False(t, hasLegacy)
}
