package route

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/metacubex/http/httptest"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"github.com/stretchr/testify/require"
)

func TestCompressedRuleSize(t *testing.T) {
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(t.TempDir())
	sets, err := RP.ParseCompressRules(map[string]RP.CompressConfig{"all": {
		Path: "./cache", Format: "mrs", Payload: []string{"DOMAIN,example.org", "IP-CIDR,10.0.0.0/8", "NETWORK,tcp"},
	}}, nil, rules.ParseRule)
	require.NoError(t, err)
	set := sets["all"]
	ready := make(chan struct{})
	defer set.Start(nil, utils.NewCallback[P.RuleProvider](), func() { close(ready) })()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("compressed matcher not published")
	}
	defer tunnel.UpdateRules(tunnel.UpdateRules([]C.Rule{set.Rule("DIRECT", false)}, nil, nil))
	w := httptest.NewRecorder()
	getRules(w, httptest.NewRequest("GET", "/rules", nil))
	var response struct{ Rules []Rule }
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	require.Len(t, response.Rules, 1)
	require.Equal(t, 3, response.Rules[0].Size)
}
