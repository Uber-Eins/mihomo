//go:build !no_xray

package outbound

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"strconv"

	C "github.com/metacubex/mihomo/constant"

	"github.com/gofrs/uuid/v5"
	shadowsocks "github.com/metacubex/sing-shadowsocks2"
	"github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"
)

const (
	xraySSMethod = "2022-blake3-aes-128-gcm"
	xraySSKey    = "bWlob21vLXhyYXktaXBzaw==" // fixed 16-byte loopback identity key
)

var xrayNamespace = uuid.Must(uuid.FromString("c7bf2ecc-f811-40ac-a6c3-4d697a3740c5"))

type xrayVless struct {
	*Base
	dialerProxy string
	method      shadowsocks.Method
	node        *xrayNode
	spec        *xraySpec
	generation  uint64
	closed      bool // protected by sharedXray
}

type xrayConn struct{ *conn }

func (c *xrayConn) RemoteDestination() string {
	host, _, _ := net.SplitHostPort(c.adapterAddr)
	return host
}

type xraySpec struct {
	executable string
	outbound   xrayJSON
	basic      BasicOption
	dialer     C.Dialer
}

func (s *xraySpec) matches(other *xraySpec) bool {
	a, b := s.basic, other.basic
	return s.executable == other.executable && reflect.DeepEqual(s.outbound, other.outbound) &&
		a.DialerProxy == b.DialerProxy && a.Interface == b.Interface && a.RoutingMark == b.RoutingMark &&
		a.IPVersion == b.IPVersion && a.TFO == b.TFO && a.MPTCP == b.MPTCP &&
		sameXrayDialerInput(a.DialerForAPI, b.DialerForAPI) && sameXrayDialerInput(a.TunnelForAPI, b.TunnelForAPI)
}

func sameXrayDialerInput(a, b any) bool {
	return a == nil && b == nil || a != nil && b != nil &&
		reflect.ValueOf(a).Comparable() && reflect.ValueOf(b).Comparable() && a == b
}

func xrayExecutable(executable string) string {
	if executable != "" && filepath.Base(executable) != executable {
		return C.Path.Resolve(executable)
	}
	return executable
}

func NewXrayVless(executable string, basic BasicOption, mapping map[string]any) (ProxyAdapter, error) {
	option, outbound, err := translateXrayVless(mapping, basic)
	if err != nil {
		return nil, err
	}
	return newXrayOutbound(executable, option, outbound)
}

func copyXrayValue(value any) any {
	switch v := value.(type) {
	case xrayJSON:
		return copyXrayValue(map[string]any(v))
	case map[any]any:
		m := make(map[string]any, len(v))
		for key, item := range v {
			m[fmt.Sprint(key)] = copyXrayValue(item)
		}
		return m
	case map[string]any:
		m := make(map[string]any, len(v))
		for key, item := range v {
			m[key] = copyXrayValue(item)
		}
		return m
	case []any:
		items := make([]any, len(v))
		for i, item := range v {
			items[i] = copyXrayValue(item)
		}
		return items
	default:
		return v
	}
}

func xrayObject(parent map[string]any, key string) (map[string]any, error) {
	if parent[key] == nil {
		parent[key] = map[string]any{}
	}
	obj, ok := parent[key].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an object", key)
	}
	return obj, nil
}

func NewNativeXrayOutbound(executable string, basic BasicOption, mapping map[string]any) (ProxyAdapter, error) {
	if executable == "" {
		return nil, fmt.Errorf("native Xray outbound requires experimental.sideload-xray-core")
	}
	name, _ := mapping["tag"].(string)
	if name == "" {
		return nil, fmt.Errorf("native Xray outbound requires a tag")
	}
	if mapping["protocol"] != "vless" {
		return nil, fmt.Errorf("unsupported Xray protocol %q (only vless is supported)", mapping["protocol"])
	}
	if mapping["proxySettings"] != nil {
		return nil, fmt.Errorf("proxySettings is not supported; use streamSettings.sockopt.dialerProxy instead")
	}
	outbound := copyXrayValue(mapping).(map[string]any)
	stream, err := xrayObject(outbound, "streamSettings")
	if err != nil {
		return nil, err
	}
	sockopt, err := xrayObject(stream, "sockopt")
	if err != nil {
		return nil, err
	}
	basic.DialerProxy, _ = sockopt["dialerProxy"].(string)
	bridge := "bridge-" + xrayNodeID(name).String()
	sockopt["dialerProxy"] = bridge
	xhttp, _ := stream["xhttpSettings"].(map[string]any)
	if download, ok := xhttp["downloadSettings"].(map[string]any); ok {
		sockopt, err := xrayObject(download, "sockopt")
		if err != nil {
			return nil, err
		}
		if proxy, _ := sockopt["dialerProxy"].(string); proxy != "" && proxy != basic.DialerProxy {
			return nil, fmt.Errorf("XHTTP downloadSettings.dialerProxy must match the outbound dialerProxy")
		}
		sockopt["dialerProxy"] = bridge
	}
	// Provider overrides take precedence for both legs, which share one bridge.
	if proxy, ok := outbound["dialer-proxy"].(string); ok {
		basic.DialerProxy = proxy
		delete(outbound, "dialer-proxy")
	}
	if _, err := json.Marshal(outbound); err != nil {
		return nil, err
	}
	settings, _ := outbound["settings"].(map[string]any)
	if servers, _ := settings["vnext"].([]any); settings["address"] == nil && len(servers) > 0 {
		settings, _ = servers[0].(map[string]any)
	}
	option := VlessOption{BasicOption: basic, Name: name, UDP: true, XUDP: true}
	option.Server, _ = settings["address"].(string)
	option.Port, _ = strconv.Atoi(fmt.Sprint(settings["port"]))
	return newXrayOutbound(executable, option, outbound)
}

func newXrayOutbound(executable string, option VlessOption, outbound xrayJSON) (ProxyAdapter, error) {
	id := xrayNodeID(option.Name)
	outbound["tag"] = "vless-" + id.String()
	key := base64.StdEncoding.EncodeToString(id[:])
	method, err := shadowsocks.CreateMethod(xraySSMethod, shadowsocks.MethodOptions{
		// The Xray child checks SS2022 timestamps against the OS clock, so use it here too.
		Password: xraySSKey + ":" + key,
	})
	if err != nil {
		return nil, err
	}
	v := &xrayVless{
		Base: NewBase(BaseOption{
			Name: option.Name, Addr: net.JoinHostPort(option.Server, strconv.Itoa(option.Port)), Type: C.Vless,
			ProviderName: option.ProviderName, UDP: option.UDP, XUDP: option.XUDP, TFO: option.TFO, MPTCP: option.MPTCP,
			Interface: option.Interface, RoutingMark: option.RoutingMark, Prefer: option.IPVersion,
		}),
		dialerProxy: option.DialerProxy, method: method,
	}
	v.spec = &xraySpec{
		executable: xrayExecutable(executable), outbound: outbound, basic: option.BasicOption, dialer: option.NewDialer(v.DialOptions()),
	}
	v.node, v.generation = sharedXray.retain(id.String(), key, option.Name)
	return v, nil
}

func xrayNodeID(name string) uuid.UUID {
	return uuid.NewV5(xrayNamespace, name)
}

func (v *xrayVless) ProxyInfo() C.ProxyInfo {
	info := v.Base.ProxyInfo()
	info.DialerProxy = v.dialerProxy
	return info
}

func (v *xrayVless) SupportUOT() bool {
	return true
}

func (v *xrayVless) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	addr, err := sharedXray.endpoint(ctx, v)
	if err != nil {
		return nil, err
	}
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	c, err := v.method.DialConn(raw, M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort))
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &xrayConn{NewConn(c, v).(*conn)}, nil
}

func (v *xrayVless) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := v.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	addr, err := sharedXray.endpoint(ctx, v)
	if err != nil {
		return nil, err
	}
	var config net.ListenConfig
	pc, err := config.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return NewPacketConn(v.method.DialPacketConn(bufio.NewBindPacketConn(pc, net.UDPAddrFromAddrPort(addr))), v), nil
}

func (v *xrayVless) Close() error {
	sharedXray.release(v)
	return nil
}

func (v *xrayVless) processUnavailable(err error) error {
	return fmt.Errorf("Xray sideload for %q: %w", v.Name(), err)
}
