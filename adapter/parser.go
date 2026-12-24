package adapter

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/mihomo/log"
)

var ErrXraySideload = errors.New("invalid Xray outbound")

const (
	ImplementXray   = "xray"
	ImplementMihomo = "mihomo"
)

// xrayProtocols are the proxy types the Xray sideload can take over.
var xrayProtocols = map[string]func(string, outbound.BasicOption, map[string]any) (outbound.ProxyAdapter, error){
	"vless": outbound.NewXrayVless,
}

// mihomoProxyTypes mirrors the cases of parseMihomoProxy.
var mihomoProxyTypes = []string{
	"ss", "ssr", "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria", "hysteria2",
	"wireguard", "tuic", "shadowquic", "gost-relay", "direct", "dns", "reject", "rematch", "ssh",
	"mieru", "anytls", "sudoku", "masque", "trusttunnel", "openvpn", "tailscale", "zerotier",
	"easytier", "tor",
}

// Implementations lists, per proxy type, the implementations to try in order.
// Types without an entry use mihomo only.
type Implementations map[string][]string

// CheckImplementations validates an implementation table; xrayExecutable is
// the configured sideload.path.xray (empty when Xray is not enabled).
func CheckImplementations(table map[string][]string, xrayExecutable string) error {
	for protocol, order := range table {
		if !slices.Contains(mihomoProxyTypes, protocol) {
			return fmt.Errorf("unknown proxy type %q", protocol)
		}
		if len(order) == 0 {
			return fmt.Errorf("%s: implementation list is empty", protocol)
		}
		for i, impl := range order {
			switch impl {
			case ImplementMihomo:
			case ImplementXray:
				if features.NoXray {
					return fmt.Errorf("%s: xray is disabled by the no_xray build tag", protocol)
				}
				if xrayProtocols[protocol] == nil {
					return fmt.Errorf("%s: Xray sideload does not support this protocol yet", protocol)
				}
				if xrayExecutable == "" {
					return fmt.Errorf("%s: xray requires sideload.path.xray", protocol)
				}
			default:
				return fmt.Errorf("%s: unknown implementation %q", protocol, impl)
			}
			if slices.Contains(order[:i], impl) {
				return fmt.Errorf("%s: duplicate implementation %q", protocol, impl)
			}
		}
	}
	return nil
}

func IsNativeXray(mapping map[string]any) bool {
	_, typed := mapping["type"]
	return !typed && NativeXrayKey(mapping, "protocol") != ""
}

func NativeXrayKey(mapping map[string]any, name string) string {
	for key := range mapping {
		if strings.EqualFold(key, name) {
			return key
		}
	}
	return ""
}

func ParseProxy(mapping map[string]any, options ...ProxyOption) (C.Proxy, error) {
	if IsNativeXray(mapping) {
		return nil, errors.New("Xray outbounds belong in sideload.proxies.xray")
	}
	proxyType, existType := mapping["type"].(string)
	if !existType {
		return nil, fmt.Errorf("missing type")
	}

	opt := applyProxyOptions(options...)
	basicOption := outbound.BasicOption{
		DialerForAPI: opt.DialerForAPI,
		TunnelForAPI: opt.TunnelForAPI,
		ProviderName: opt.ProviderName,
	}

	order := opt.Implementations[proxyType]
	if len(order) == 0 {
		return parseMihomoProxy(proxyType, mapping, basicOption, opt)
	}
	// Fall back only on parse errors: a failed connection never switches
	// implementations, so a blocked Xray node cannot be downgraded.
	var errs error
	for i, impl := range order {
		var (
			proxy C.Proxy
			err   error
		)
		if impl == ImplementXray {
			var xray outbound.ProxyAdapter
			if xray, err = xrayProtocols[proxyType](opt.XrayExecutable, basicOption, mapping); err == nil {
				proxy = NewProxy(outbound.NewAutoCloseProxyAdapter(xray))
			} else {
				err = fmt.Errorf("%w: %w", ErrXraySideload, err)
			}
		} else {
			proxy, err = parseMihomoProxy(proxyType, mapping, basicOption, opt)
			if err != nil && len(order) > 1 {
				err = fmt.Errorf("mihomo: %w", err)
			}
		}
		if err == nil {
			return proxy, nil
		}
		if errs == nil {
			errs = err
		} else {
			errs = fmt.Errorf("%w; %w", errs, err)
		}
		if i+1 < len(order) {
			name, _ := mapping["name"].(string)
			log.Warnln("[Proxy] %q: falling back from %s to %s: %v", name, impl, order[i+1], err)
		}
	}
	return nil, errs
}

// ParseXrayOutbound parses an entry of sideload.proxies.xray.
func ParseXrayOutbound(mapping map[string]any, options ...ProxyOption) (C.Proxy, error) {
	opt := applyProxyOptions(options...)
	basicOption := outbound.BasicOption{
		DialerForAPI: opt.DialerForAPI,
		TunnelForAPI: opt.TunnelForAPI,
		ProviderName: opt.ProviderName,
	}
	proxy, err := outbound.NewNativeXrayOutbound(opt.XrayExecutable, basicOption, mapping)
	if err != nil {
		return nil, err
	}
	return NewProxy(outbound.NewAutoCloseProxyAdapter(proxy)), nil
}

func parseMihomoProxy(proxyType string, mapping map[string]any, basicOption outbound.BasicOption, opt proxyOption) (C.Proxy, error) {
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	var (
		proxy outbound.ProxyAdapter
		err   error
	)
	switch proxyType {
	case "ss":
		ssOption := &outbound.ShadowSocksOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, ssOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewShadowSocks(*ssOption)
	case "ssr":
		ssrOption := &outbound.ShadowSocksROption{BasicOption: basicOption}
		err = decoder.Decode(mapping, ssrOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewShadowSocksR(*ssrOption)
	case "socks5":
		socksOption := &outbound.Socks5Option{BasicOption: basicOption}
		err = decoder.Decode(mapping, socksOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewSocks5(*socksOption)
	case "http":
		httpOption := &outbound.HttpOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, httpOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewHttp(*httpOption)
	case "vmess":
		vmessOption := &outbound.VmessOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, vmessOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewVmess(*vmessOption)
	case "vless":
		vlessOption := &outbound.VlessOption{
			BasicOption: basicOption,
			// Keep the default when the option is omitted.
			RealityOpts: outbound.RealityOptions{SupportX25519MLKEM768: true},
		}
		err = decoder.Decode(mapping, vlessOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewVless(*vlessOption)
	case "snell":
		snellOption := &outbound.SnellOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, snellOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewSnell(*snellOption)
	case "trojan":
		trojanOption := &outbound.TrojanOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, trojanOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewTrojan(*trojanOption)
	case "hysteria":
		hyOption := &outbound.HysteriaOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, hyOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewHysteria(*hyOption)
	case "hysteria2":
		hyOption := &outbound.Hysteria2Option{BasicOption: basicOption}
		err = decoder.Decode(mapping, hyOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewHysteria2(*hyOption)
	case "wireguard":
		wgOption := &outbound.WireGuardOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, wgOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewWireGuard(*wgOption)
	case "tuic":
		tuicOption := &outbound.TuicOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, tuicOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewTuic(*tuicOption)
	case "shadowquic":
		shadowQuicOption := &outbound.ShadowQuicOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, shadowQuicOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewShadowQuic(*shadowQuicOption)
	case "gost-relay":
		relayOption := &outbound.GostRelayOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, relayOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewGostRelay(*relayOption)
	case "direct":
		directOption := &outbound.DirectOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, directOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewDirectWithOption(*directOption)
	case "dns":
		dnsOptions := &outbound.DnsOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, dnsOptions)
		if err != nil {
			break
		}
		proxy = outbound.NewDnsWithOption(*dnsOptions)
	case "reject":
		rejectOption := &outbound.RejectOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, rejectOption)
		if err != nil {
			break
		}
		proxy = outbound.NewRejectWithOption(*rejectOption)
	case "rematch":
		rematchOption := &outbound.RematchOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, rematchOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewRematch(*rematchOption)
	case "ssh":
		sshOption := &outbound.SshOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, sshOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewSsh(*sshOption)
	case "mieru":
		mieruOption := &outbound.MieruOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, mieruOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewMieru(*mieruOption)
	case "anytls":
		anytlsOption := &outbound.AnyTLSOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, anytlsOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewAnyTLS(*anytlsOption)
	case "sudoku":
		sudokuOption := &outbound.SudokuOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, sudokuOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewSudoku(*sudokuOption)
	case "masque":
		masqueOption := &outbound.MasqueOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, masqueOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewMasque(*masqueOption)
	case "trusttunnel":
		trustTunnelOption := &outbound.TrustTunnelOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, trustTunnelOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewTrustTunnel(*trustTunnelOption)
	case "naive":
		naiveOption := &outbound.NaiveOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, naiveOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewNaive(*naiveOption)
	case "openvpn":
		openVPNOption := &outbound.OpenVPNOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, openVPNOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewOpenVPN(*openVPNOption)
	case "tailscale":
		tailscaleOption := &outbound.TailscaleOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, tailscaleOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewTailscale(*tailscaleOption)
	case "zerotier":
		zeroTierOption := &outbound.ZeroTierOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, zeroTierOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewZeroTier(*zeroTierOption)
	case "easytier":
		easyTierOption := &outbound.EasyTierOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, easyTierOption)
		if err != nil {
			break
		}
		proxy, err = outbound.NewEasyTier(*easyTierOption)
	case "tor":
		torOption := &outbound.TorOption{BasicOption: basicOption}
		err = decoder.Decode(mapping, torOption)
		if err != nil {
			break
		}
		if torOption.ExecutablePath == "" {
			torOption.ExecutablePath = opt.TorExecutable
		}
		proxy, err = outbound.NewTor(*torOption)
	default:
		return nil, fmt.Errorf("unsupport proxy type: %s", proxyType)
	}

	if err != nil {
		return nil, err
	}

	if muxMapping, muxExist := mapping["smux"].(map[string]any); muxExist {
		muxOption := &outbound.SingMuxOption{}
		if err := decoder.Decode(muxMapping, muxOption); err != nil {
			_ = proxy.Close()
			return nil, err
		}
		if muxOption.Enabled {
			wrapped, err := outbound.NewSingMux(*muxOption, proxy)
			if err != nil {
				_ = proxy.Close()
				return nil, err
			}
			proxy = wrapped
		}
	}

	proxy = outbound.NewAutoCloseProxyAdapter(proxy)
	return NewProxy(proxy), nil
}

type proxyOption struct {
	DialerForAPI    C.Dialer
	TunnelForAPI    C.Tunnel
	ProviderName    string
	Sideload        bool
	XrayExecutable  string
	TorExecutable   string
	Implementations Implementations
}

func applyProxyOptions(options ...ProxyOption) proxyOption {
	opt := proxyOption{}
	for _, o := range options {
		o(&opt)
	}
	return opt
}

type ProxyOption func(opt *proxyOption)

func WithDialerForAPI(dialer C.Dialer) ProxyOption {
	return func(opt *proxyOption) {
		opt.DialerForAPI = dialer
	}
}

func WithTunnelForAPI(tunnel C.Tunnel) ProxyOption {
	return func(opt *proxyOption) {
		opt.TunnelForAPI = tunnel
	}
}

func WithProviderName(name string) ProxyOption {
	return func(opt *proxyOption) {
		opt.ProviderName = name
	}
}

// WithSideload reports whether experimental.sideload is enabled.
func WithSideload(enabled bool) ProxyOption {
	return func(opt *proxyOption) {
		opt.Sideload = enabled
	}
}

func WithXrayExecutable(executable string) ProxyOption {
	return func(opt *proxyOption) {
		opt.XrayExecutable = executable
	}
}

func WithTorExecutable(executable string) ProxyOption {
	return func(opt *proxyOption) {
		opt.TorExecutable = executable
	}
}

// WithImplementations overrides the implementation order per proxy type;
// types missing from table keep any order set by earlier options.
func WithImplementations(table map[string][]string) ProxyOption {
	return func(opt *proxyOption) {
		if len(table) == 0 {
			return
		}
		merged := maps.Clone(opt.Implementations)
		if merged == nil {
			merged = Implementations{}
		}
		maps.Copy(merged, table)
		opt.Implementations = merged
	}
}

// SideloadSettings reports whether sideload is enabled and the
// sideload.path.xray carried by options.
func SideloadSettings(options ...ProxyOption) (enabled bool, xrayExecutable string) {
	opt := applyProxyOptions(options...)
	return opt.Sideload, opt.XrayExecutable
}
