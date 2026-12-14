package executor

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

func TestShutdownStopsCompression(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	stopped := 0
	stop := func() { stopped++ }
	stopCompression = []func(){stop, stop}
	Shutdown()
	require.Equal(t, 2, stopped)
	require.Nil(t, stopCompression)
}
