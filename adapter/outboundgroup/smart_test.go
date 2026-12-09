package outboundgroup

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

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

func TestBulkDownloadSample(t *testing.T) {
	const mib = 1 << 20
	require.Zero(t, bulkDownloadSample(mib-1, 300, false))
	require.Zero(t, bulkDownloadSample(mib, 299, false))
	require.Zero(t, bulkDownloadSample(mib, 300, true))
	require.InDelta(t, 1024.0/0.3, bulkDownloadSample(mib, 300, false), 1e-9)
	require.Equal(t, 2048.0, bulkDownloadSample(2*mib, 1000, false))
}
