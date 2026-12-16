//go:build !no_xray

package outbound

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/common/structure"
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

// nativeXrayDialKeys are the mihomo options a native Xray outbound may set at the top level.
var nativeXrayDialKeys = []string{"dialer-proxy", "interface-name", "routing-mark", "tfo", "mptcp", "ip-version", "udp"}

func NewXrayVless(executable string, basic BasicOption, mapping map[string]any) (ProxyAdapter, error) {
	if executable == "" {
		return nil, fmt.Errorf("Xray VLESS requires sideload.path.xray")
	}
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

func walkXray(value any, path string, visit func(map[string]any, string) error) error {
	switch v := value.(type) {
	case map[string]any:
		if err := visit(v, path); err != nil {
			return err
		}
		for key, child := range v {
			if err := walkXray(child, path+"."+key, visit); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range v {
			if err := walkXray(child, fmt.Sprintf("%s[%d]", path, i), visit); err != nil {
				return err
			}
		}
	}
	return nil
}

func normalizeXray(obj map[string]any, path string) error {
	keys := make([]string, 0, len(obj))
	for key := range obj {
		for _, prev := range keys {
			if strings.EqualFold(prev, key) {
				return fmt.Errorf("%s: duplicate keys %q and %q", path, prev, key)
			}
		}
		keys = append(keys, key)
	}
	for _, key := range keys {
		for _, canonical := range []string{
			"tag", "protocol", "streamSettings", "sockopt", "xhttpSettings", "splithttpSettings",
			"extra", "downloadSettings", "tlsSettings", "echSockopt", "dialerProxy", "proxySettings",
			"targetStrategy", "mark", "interface", "tcpFastOpen", "tcpMptcp", "domainStrategy",
		} {
			if strings.EqualFold(key, canonical) {
				if key != canonical {
					obj[canonical] = obj[key]
					delete(obj, key)
					key = canonical
				}
				break
			}
		}
		if file, ok := obj[key].(string); ok && file != "" && strings.HasSuffix(strings.ToLower(key), "file") {
			// Xray resolves relative paths against its own cert location, not mihomo's.
			if !filepath.IsAbs(file) {
				return fmt.Errorf("%s.%s must be an absolute path", path, key)
			}
			info, err := os.Stat(file)
			if err != nil {
				return fmt.Errorf("%s.%s: %w", path, key, err)
			}
			if !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return fmt.Errorf("%s.%s must be a regular file of at most 1 MiB", path, key)
			}
		}
	}
	return nil
}

func bridgeXrayStream(stream map[string]any, proxy, bridge string) error {
	rewrite := func(parent map[string]any, key string) error {
		sock, err := xrayObject(parent, key)
		if err != nil {
			return err
		}
		if p := sock["dialerProxy"]; p != nil && p != "" && p != proxy {
			return fmt.Errorf("%s.dialerProxy must match the outbound dialerProxy", key)
		}
		sock["dialerProxy"], sock["domainStrategy"] = bridge, "AsIs"
		return nil
	}
	if err := rewrite(stream, "sockopt"); err != nil {
		return err
	}
	if tls, ok := stream["tlsSettings"].(map[string]any); ok {
		if err := rewrite(tls, "echSockopt"); err != nil {
			return err
		}
	}
	for _, key := range []string{"xhttpSettings", "splithttpSettings"} {
		http, _ := stream[key].(map[string]any)
		extra, _ := http["extra"].(map[string]any)
		for _, config := range []map[string]any{http, extra} {
			if download, ok := config["downloadSettings"].(map[string]any); ok {
				if err := bridgeXrayStream(download, proxy, bridge); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func NewNativeXrayOutbound(executable string, basic BasicOption, mapping map[string]any) (ProxyAdapter, error) {
	if executable == "" {
		return nil, fmt.Errorf("sideload.proxies.xray requires sideload.path.xray")
	}
	outbound := copyXrayValue(mapping).(map[string]any)
	if err := walkXray(outbound, "outbound", func(obj map[string]any, path string) error {
		return normalizeXray(obj, path)
	}); err != nil {
		return nil, err
	}
	name, _ := outbound["tag"].(string)
	if name == "" {
		return nil, fmt.Errorf("native Xray outbound requires a tag")
	}
	if outbound["protocol"] != "vless" {
		return nil, fmt.Errorf("unsupported Xray protocol %q (only vless is supported)", outbound["protocol"])
	}
	if outbound["proxySettings"] != nil {
		return nil, fmt.Errorf("proxySettings is not supported; use streamSettings.sockopt.dialerProxy instead")
	}
	stream, err := xrayObject(outbound, "streamSettings")
	if err != nil {
		return nil, err
	}
	sockopt, err := xrayObject(stream, "sockopt")
	if err != nil {
		return nil, err
	}
	proxy, _ := sockopt["dialerProxy"].(string)
	dial := map[string]any{"dialer-proxy": proxy}
	for from, to := range map[string]string{"mark": "routing-mark", "interface": "interface-name", "tcpMptcp": "mptcp"} {
		if value, ok := sockopt[from]; ok {
			dial[to] = value
		}
	}
	if tfo, ok := sockopt["tcpFastOpen"]; ok {
		n, _ := strconv.ParseFloat(fmt.Sprint(tfo), 64)
		dial["tfo"] = tfo == true || n > 0
	}
	strategy, _ := sockopt["domainStrategy"].(string)
	switch strings.ToLower(strategy) {
	case "", "asis", "useip", "forceip":
		dial["ip-version"] = "dual"
	case "useipv4", "forceipv4":
		dial["ip-version"] = "ipv4"
	case "useipv6", "forceipv6":
		dial["ip-version"] = "ipv6"
	case "useipv4v6", "forceipv4v6":
		dial["ip-version"] = "ipv4-prefer"
	case "useipv6v4", "forceipv6v4":
		dial["ip-version"] = "ipv6-prefer"
	default:
		return nil, fmt.Errorf("unsupported sockopt.domainStrategy %q", strategy)
	}
	// Top-level mihomo options override the shared bridge's sockopt defaults.
	for _, key := range nativeXrayDialKeys {
		if value, ok := outbound[key]; ok {
			dial[key] = value
			delete(outbound, key)
		}
	}
	opts := struct {
		BasicOption
		UDP bool `proxy:"udp,omitempty"`
	}{basic, true}
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	if err := decoder.Decode(dial, &opts); err != nil {
		return nil, err
	}
	bridge := "bridge-" + xrayNodeID(name).String()
	outbound["targetStrategy"] = "AsIs"
	if err := bridgeXrayStream(stream, proxy, bridge); err != nil {
		return nil, err
	}
	if err := walkXray(outbound, "outbound", func(obj map[string]any, path string) error {
		for key, value := range obj {
			if strings.EqualFold(key, "dialerProxy") && value != bridge {
				return fmt.Errorf("%s.dialerProxy must use the bridge", path)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if _, err := json.Marshal(outbound); err != nil {
		return nil, err
	}
	settings, _ := outbound["settings"].(map[string]any)
	if servers, _ := settings["vnext"].([]any); settings["address"] == nil && len(servers) > 0 {
		settings, _ = servers[0].(map[string]any)
	}
	option := VlessOption{BasicOption: opts.BasicOption, Name: name, UDP: opts.UDP, XUDP: true}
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
