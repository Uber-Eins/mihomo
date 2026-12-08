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
	require.Equal(t, dialErr, smartDialFailure(ctx, dialErr))
	require.NoError(t, smartDialFailure(ctx, context.Canceled))

	t.Run("batch deadline propagates to racing dial", func(t *testing.T) {
		batchCtx, cancel := context.WithTimeoutCause(ctx, time.Millisecond, errSmartDialTimeout)
		defer cancel()
		childCtx, cancelChild := context.WithCancel(batchCtx)
		defer cancelChild()
		<-childCtx.Done()
		require.ErrorIs(t, childCtx.Err(), context.DeadlineExceeded)
		require.Equal(t, errSmartDialTimeout, context.Cause(childCtx))
		require.Equal(t, errSmartDialTimeout, smartDialFailure(childCtx, context.Canceled))
		require.NoError(t, smartDialFailure(childCtx, nil))
	})

	t.Run("winner cancels racing dial", func(t *testing.T) {
		batchCtx, cancel := context.WithTimeoutCause(ctx, time.Hour, errSmartDialTimeout)
		defer cancel()
		childCtx, cancelChild := context.WithCancel(batchCtx)
		cancelChild()
		require.Equal(t, context.Canceled, context.Cause(childCtx))
		require.NoError(t, smartDialFailure(childCtx, dialErr))
	})

	t.Run("parent deadline is not a batch timeout", func(t *testing.T) {
		parentCtx, cancelParent := context.WithTimeout(ctx, -time.Second)
		defer cancelParent()
		batchCtx, cancel := context.WithTimeoutCause(parentCtx, time.Hour, errSmartDialTimeout)
		defer cancel()
		require.Equal(t, context.DeadlineExceeded, context.Cause(batchCtx))
		require.NoError(t, smartDialFailure(batchCtx, dialErr))
	})

	t.Run("parent cancellation is not a batch timeout", func(t *testing.T) {
		parentCtx, cancelParent := context.WithCancel(ctx)
		batchCtx, cancel := context.WithTimeoutCause(parentCtx, time.Hour, errSmartDialTimeout)
		defer cancel()
		cancelParent()
		require.Equal(t, context.Canceled, context.Cause(batchCtx))
		require.NoError(t, smartDialFailure(batchCtx, dialErr))
	})
}
