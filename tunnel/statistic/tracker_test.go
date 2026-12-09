package statistic

import (
	"testing"

	"github.com/metacubex/mihomo/common/atomic"

	"github.com/stretchr/testify/require"
)

func TestBucketWindowActiveSlots(t *testing.T) {
	w := newBucketWindow(10, 100)
	var activeMs atomic.Int64
	w.updateSlot(10, 0, &activeMs)
	w.updateSlot(5, 99, &activeMs) // same slot
	require.EqualValues(t, 100, activeMs.Load())

	w.updateMaxRate(0, &activeMs) // empty reads don't count
	require.EqualValues(t, 100, activeMs.Load())
	w.updateSlot(10, 200, &activeMs) // inactive slot in between
	require.EqualValues(t, 200, activeMs.Load())

	w.updateSlot(10, 1000, &activeMs) // reuses the first bucket, not the count
	require.EqualValues(t, 3, w.activeSlots)
	require.EqualValues(t, 300, activeMs.Load())
}
