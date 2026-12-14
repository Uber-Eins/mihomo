package outboundgroup

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/smart"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules"
	RP "github.com/metacubex/mihomo/rules/provider"

	"github.com/stretchr/testify/require"
)

func TestSmartCompressedCount(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	sets, err := RP.ParseCompressRules(map[string]RP.CompressConfig{"custom": {
		Path: "./cache", Format: "mrs", Payload: []string{
			"DOMAIN-SUFFIX,a.com", "DOMAIN,sub.a.com", "IP-CIDR,10.0.0.0/8", "DOMAIN-KEYWORD,tracker",
		},
	}}, nil, rules.ParseRule)
	require.NoError(t, err)
	const target = "RuleCompressed [custom]"
	kind, name, ok := smart.RulePayload(target)
	require.True(t, ok)
	require.True(t, smart.NeedsASNKey(target, smart.BroadRuleCount, 0))
	s := &Smart{}
	ready := make(chan struct{})
	stop := sets[name].Start(nil, utils.NewCallback[P.RuleProvider](), func() { close(ready) })
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("compressed matcher not ready")
	}
	// The domain set keeps separate terminals for a.com and its suffix.
	require.Equal(t, 4, s.ruleEntryCount(kind, name))
	stop()
	require.Zero(t, s.ruleEntryCount(kind, name))
}

func TestSmartDialTimeout(t *testing.T) {
	const maxTimeout = 5 * time.Second
	require.Equal(t, maxTimeout, smartDialTimeout(0, maxTimeout))
	require.Equal(t, 2*time.Second, smartDialTimeout(2, maxTimeout))
	require.Equal(t, 3*time.Second, smartDialTimeout(600, maxTimeout))
	require.Equal(t, maxTimeout, smartDialTimeout(1500, maxTimeout))
	require.Equal(t, time.Second, smartDialTimeout(2, time.Second))
}

func TestSmartDialFailure(t *testing.T) {
	ctx := context.Background()
	dialErr := errors.New("dial failed")
	require.Equal(t, dialErr, smartDialFailure(ctx, dialErr, 10))
	require.NoError(t, smartDialFailure(ctx, context.Canceled, 10))
	require.NoError(t, smartDialFailure(ctx, nil, 10))

	floor := minSmartDialTimeout.Milliseconds()

	t.Run("tunnel deadline before ours still counts", func(t *testing.T) {
		parentCtx, cancelParent := context.WithTimeout(ctx, time.Millisecond)
		defer cancelParent()
		dialCtx, cancel := context.WithTimeout(parentCtx, time.Hour)
		defer cancel()
		childCtx, cancelChild := context.WithCancel(dialCtx)
		defer cancelChild()
		<-childCtx.Done()
		require.Equal(t, errSmartDialTimeout, smartDialFailure(childCtx, dialErr, floor))
		require.NoError(t, smartDialFailure(childCtx, dialErr, floor-1))
	})

	t.Run("winner cancels racing dial", func(t *testing.T) {
		dialCtx, cancel := context.WithTimeout(ctx, time.Hour)
		defer cancel()
		childCtx, cancelChild := context.WithCancel(dialCtx)
		cancelChild()
		require.NoError(t, smartDialFailure(childCtx, dialErr, floor))
	})

	t.Run("parent cancellation is not a timeout", func(t *testing.T) {
		parentCtx, cancelParent := context.WithCancel(ctx)
		dialCtx, cancel := context.WithTimeout(parentCtx, time.Hour)
		defer cancel()
		cancelParent()
		require.NoError(t, smartDialFailure(dialCtx, dialErr, floor))
	})
}

func TestSmartHedgeDelay(t *testing.T) {
	require.Equal(t, time.Second, smartHedgeDelay(0))
	require.Equal(t, 300*time.Millisecond, smartHedgeDelay(50))
	require.Equal(t, 600*time.Millisecond, smartHedgeDelay(300))
	require.Equal(t, 1500*time.Millisecond, smartHedgeDelay(900))
}

func TestHedgeStrike(t *testing.T) {
	var strike hedgeStrike
	strike = strike.add("primary")
	require.Equal(t, hedgeStrike{primary: "primary", count: 1}, strike)
	strike = strike.add("primary")
	require.Equal(t, 2, strike.count)
	require.Zero(t, strike.add("primary"))
	require.Equal(t, hedgeStrike{primary: "other", count: 1}, strike.add("other"))
}

type hedgeTestConn struct {
	C.Conn
	closed chan struct{}
}

func (c *hedgeTestConn) Close() error {
	close(c.closed)
	return nil
}

func awaitHedge[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatal("timed out waiting for dial")
		var zero T
		return zero
	}
}

func TestHedgedDialContext(t *testing.T) {
	const delay = 15 * time.Millisecond
	dialErr := errors.New("dial failed")

	t.Run("slow primary loses without a failure charge", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		primaryStart := make(chan time.Time, 1)
		backupStart := make(chan time.Time, 1)
		type failure struct{ ctxErr, charge error }
		lost := make(chan failure, 1)
		res, primaryPending := hedgedDialContext(ctx, 2, func(i int) (time.Duration, time.Duration) {
			return time.Duration(i+1) * time.Second, delay
		}, func(ctx context.Context, i int, start time.Time) (C.Conn, int64, error) {
			deadline, _ := ctx.Deadline()
			if deadline.Sub(start) < time.Duration(i+1)*time.Second {
				return nil, 0, errors.New("dial deadline started too early")
			}
			if i == 0 {
				primaryStart <- start
				<-ctx.Done()
				lost <- failure{ctx.Err(), smartDialFailure(ctx, dialErr, time.Since(start).Milliseconds())}
				return nil, 0, dialErr
			}
			backupStart <- start
			return &hedgeTestConn{}, 0, nil
		})
		require.NoError(t, res.error)
		require.Equal(t, 1, res.proxyIndex)
		require.True(t, primaryPending)
		require.GreaterOrEqual(t, awaitHedge(t, ctx, backupStart).Sub(awaitHedge(t, ctx, primaryStart)), delay)
		failureResult := awaitHedge(t, ctx, lost)
		require.ErrorIs(t, failureResult.ctxErr, context.Canceled)
		require.NoError(t, failureResult.charge)
	})

	t.Run("failure starts the next node without waiting", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		res, primaryPending := hedgedDialContext(ctx, 2, func(int) (time.Duration, time.Duration) {
			return time.Second, time.Hour
		}, func(_ context.Context, i int, _ time.Time) (C.Conn, int64, error) {
			if i == 0 {
				return nil, 0, dialErr
			}
			return &hedgeTestConn{}, 0, nil
		})
		require.NoError(t, res.error)
		require.Equal(t, 1, res.proxyIndex)
		require.False(t, primaryPending)
	})

	t.Run("at most three dials in flight", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		started := make(chan int, 5)
		failPrimary := make(chan struct{})
		result := make(chan dialResult, 1)
		go func() {
			res, _ := hedgedDialContext(ctx, 5, func(int) (time.Duration, time.Duration) {
				return time.Second, delay
			}, func(ctx context.Context, i int, _ time.Time) (C.Conn, int64, error) {
				started <- i
				switch i {
				case 0:
					select {
					case <-failPrimary:
						return nil, 0, dialErr
					case <-ctx.Done():
					}
				case 3:
					return &hedgeTestConn{}, 0, nil
				default:
					<-ctx.Done()
				}
				return nil, 0, ctx.Err()
			})
			result <- res
		}()
		first := []int{awaitHedge(t, ctx, started), awaitHedge(t, ctx, started), awaitHedge(t, ctx, started)}
		require.ElementsMatch(t, []int{0, 1, 2}, first)
		select {
		case i := <-started:
			t.Fatalf("node %d started with three dials still in flight", i)
		case <-time.After(3 * delay):
		}
		close(failPrimary)
		res := awaitHedge(t, ctx, result)
		require.NoError(t, res.error)
		require.Equal(t, 3, res.proxyIndex)
	})

	t.Run("late success is closed", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		late := &hedgeTestConn{closed: make(chan struct{})}
		winner := &hedgeTestConn{closed: make(chan struct{})}
		res, _ := hedgedDialContext(ctx, 2, func(int) (time.Duration, time.Duration) {
			return time.Second, delay
		}, func(ctx context.Context, i int, _ time.Time) (C.Conn, int64, error) {
			if i == 0 {
				<-ctx.Done()
				return late, 0, nil
			}
			return winner, 0, nil
		})
		require.NoError(t, res.error)
		require.Same(t, winner, res.conn)
		awaitHedge(t, ctx, late.closed)
		select {
		case <-winner.closed:
			t.Fatal("winner was closed")
		default:
		}
	})

	t.Run("stop retry cancels the race", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		canceled := make(chan error, 1)
		started := make(chan int, 3)
		res, _ := hedgedDialContext(ctx, 3, func(i int) (time.Duration, time.Duration) {
			if i == 0 {
				return time.Second, delay
			}
			return time.Second, time.Hour
		}, func(ctx context.Context, i int, _ time.Time) (C.Conn, int64, error) {
			started <- i
			if i == 0 {
				<-ctx.Done()
				canceled <- ctx.Err()
				return nil, 0, ctx.Err()
			}
			return nil, 0, resolver.ErrIPNotFound
		})
		require.ErrorIs(t, res.error, resolver.ErrIPNotFound)
		require.Equal(t, 1, res.proxyIndex)
		require.ErrorIs(t, awaitHedge(t, ctx, canceled), context.Canceled)
		require.ElementsMatch(t, []int{0, 1}, []int{awaitHedge(t, ctx, started), awaitHedge(t, ctx, started)})
		require.Empty(t, started)
	})
}

func TestBulkDownloadSample(t *testing.T) {
	const mib = 1 << 20
	require.Zero(t, bulkDownloadSample(mib-1, 300, false))
	require.Zero(t, bulkDownloadSample(mib, 299, false))
	require.Zero(t, bulkDownloadSample(mib, 300, true))
	require.InDelta(t, 1024.0/0.3, bulkDownloadSample(mib, 300, false), 1e-9)
	require.Equal(t, 2048.0, bulkDownloadSample(2*mib, 1000, false))
}

func TestCalcMADMetrics(t *testing.T) {
	s := &Smart{}
	const sentinel = float64(0xffff)

	anom, unstable, _, _ := s.calcMADMetrics([]float64{70, 121, 806})
	require.False(t, anom)
	require.False(t, unstable)

	anom, unstable, _, _ = s.calcMADMetrics([]float64{70, 121, 175})
	require.False(t, anom)
	require.False(t, unstable)

	anom, unstable, _, _ = s.calcMADMetrics([]float64{sentinel, 70, 2000})
	require.False(t, anom)
	require.False(t, unstable)

	anom, unstable, _, _ = s.calcMADMetrics([]float64{50, 100, 180, 250, 400})
	require.False(t, anom)
	require.True(t, unstable)

	anom, unstable, _, _ = s.calcMADMetrics([]float64{sentinel, 70, sentinel})
	require.True(t, anom)
	require.True(t, unstable)
}

func TestIsSharedNetworkBlip(t *testing.T) {
	require.True(t, isSharedNetworkBlip(14, 19))
	require.False(t, isSharedNetworkBlip(1, 3))
	require.True(t, isSharedNetworkBlip(2, 3))
	require.False(t, isSharedNetworkBlip(1, 2))
	require.True(t, isSharedNetworkBlip(2, 2))
	require.False(t, isSharedNetworkBlip(0, 0))
}

func TestRankingCacheNeedsRefresh(t *testing.T) {
	items := []smart.NodeRankItem{
		{Name: "A", Rank: smart.RankMostUsed, Weight: 100},
		{Name: "B", Rank: smart.RankRarelyUsed, Weight: 0},
		{Name: "C", Rank: smart.RankRarelyUsed, Weight: 80},
	}

	// Steady state: C is blocked/dead in the tail, age < 30m
	require.False(t, rankingCacheNeedsRefresh(
		items,
		5*time.Minute,
		map[string]bool{"A": true, "B": true, "C": true},
		map[string]bool{"C": true},
	))

	// C recovered (alive and unblocked) behind zero-weight B -> refresh
	require.True(t, rankingCacheNeedsRefresh(
		items,
		5*time.Minute,
		map[string]bool{"A": true, "B": true, "C": true},
		map[string]bool{},
	))

	// MostUsed node A became blocked -> refresh
	require.True(t, rankingCacheNeedsRefresh(
		items,
		5*time.Minute,
		map[string]bool{"A": true, "B": true, "C": true},
		map[string]bool{"A": true, "C": true},
	))

	// Newly alive node D missing from ranking -> refresh
	require.True(t, rankingCacheNeedsRefresh(
		items,
		5*time.Minute,
		map[string]bool{"A": true, "B": true, "C": true, "D": true},
		map[string]bool{"C": true},
	))

	// Cache expired -> refresh
	require.True(t, rankingCacheNeedsRefresh(
		items,
		30*time.Minute,
		map[string]bool{"A": true, "B": true, "C": true},
		map[string]bool{"C": true},
	))
}

func TestBulkRateCrossTargetFreshPrior(t *testing.T) {
	const t0 = int64(1_765_000_000)

	t.Run("two fresh samples on different targets become known", func(t *testing.T) {
		s := &Smart{}
		s.noteBulkRate("site-a", "node-1", 4000, smart.BulkRate{Rate: 4000, Samples: 1, Updated: t0}, t0)
		_, ok := s.bulkRateFor("site-b", "node-1", t0)
		require.False(t, ok)

		s.noteBulkRate("site-b", "node-1", 6000, smart.BulkRate{Rate: 6000, Samples: 1, Updated: t0 + 1}, t0+1)
		rate, ok := s.bulkRateFor("site-c", "node-1", t0+1)
		require.True(t, ok)
		require.InDelta(t, 6000.0, rate, 1e-6)
	})

	t.Run("prior plus post-scan fresh sample becomes known without double counting same-second sample", func(t *testing.T) {
		s := &Smart{}
		priors := map[string]smart.BulkRate{
			"node-1": {Rate: 5000, Samples: 1, Updated: t0 - 10},
		}
		s.bulkScanAt.Store(t0)
		s.bulkPriors.Store(&priors)

		// Same-second fresh sample might already be in the scan: do not double count
		s.noteBulkRate("site-a", "node-1", 5000, smart.BulkRate{Rate: 5000, Samples: 1, Updated: t0}, t0)
		_, ok := s.bulkRateFor("site-b", "node-1", t0)
		require.False(t, ok)

		// Strictly post-scan sample on another target makes it known
		s.noteBulkRate("site-b", "node-1", 7000, smart.BulkRate{Rate: 7000, Samples: 1, Updated: t0 + 1}, t0+1)
		rate, ok := s.bulkRateFor("site-c", "node-1", t0+1)
		require.True(t, ok)
		require.InDelta(t, 7000.0, rate, 1e-6)
	})
}
