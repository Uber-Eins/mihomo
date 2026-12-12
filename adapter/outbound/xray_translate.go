//go:build !no_xray

package outbound

import (
	"fmt"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/transport/vless/encryption"

	"github.com/samber/lo"
)

type xrayJSON map[string]any

func unsupportedXray(option string) error {
	return fmt.Errorf("Xray sideload: %s is not supported", option)
}

func translateXrayVless(mapping map[string]any, basic BasicOption) (VlessOption, xrayJSON, error) {
	input := struct {
		VlessOption
		Type string        `proxy:"type"`
		Smux SingMuxOption `proxy:"smux,omitempty"`
	}{VlessOption: VlessOption{BasicOption: basic, RealityOpts: RealityOptions{SupportX25519MLKEM768: true}}}
	decoder := structure.NewDecoder(structure.Option{
		TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer, ErrorUnused: true,
	})
	if err := decoder.Decode(mapping, &input); err != nil {
		return input.VlessOption, nil, fmt.Errorf("Xray sideload: %w", err)
	}
	o := input.VlessOption
	// The decoder allocates download-settings.reality-opts itself, so apply the
	// top-level default (ML-KEM on) unless the option is written out.
	if d := o.XHTTPOpts.DownloadSettings; d != nil && d.RealityOpts != nil &&
		!xrayHasKey(mapping, "xhttp-opts", "download-settings", "reality-opts", "support-x25519mlkem768") {
		d.RealityOpts.SupportX25519MLKEM768 = true
	}
	if input.Smux.Enabled {
		return o, nil, unsupportedXray("smux (sing-mux is a different protocol from Xray mux)")
	}
	if o.Server == "" || o.Port < 1 || o.Port > 65535 || o.UUID == "" {
		return o, nil, fmt.Errorf("Xray sideload: VLESS requires server, port (1–65535), and uuid")
	}
	if o.Flow != "" && o.Flow != "xtls-rprx-vision" {
		return o, nil, unsupportedXray("flow " + o.Flow)
	}
	if o.PacketAddr || (o.PacketEncoding != "" && o.PacketEncoding != "xudp") {
		return o, nil, unsupportedXray("packet encoding other than xudp")
	}
	// Native VLESS defaults to XUDP even if xudp is not explicitly enabled.
	o.XUDP = true
	if o.Encryption == "" {
		o.Encryption = "none"
	}
	if _, err := encryption.NewClient(o.Encryption); err != nil {
		return o, nil, fmt.Errorf("Xray sideload: %w", err)
	}
	stream, err := xrayStream(o, "bridge-"+xrayNodeID(o.Name).String())
	if err != nil {
		return o, nil, err
	}
	result := xrayJSON{
		"protocol": "vless", "targetStrategy": "AsIs", "streamSettings": stream,
		"settings": xrayJSON{
			"address": o.Server, "port": o.Port, "id": utils.UUIDMap(o.UUID).String(), "flow": o.Flow, "encryption": o.Encryption,
		},
	}
	if o.UDP {
		// Disable TCP mux. Xray 26.11.9 configures XUDP independently.
		result["mux"] = xrayJSON{
			"enabled": true, "concurrency": -1, "xudpConcurrency": 8, "xudpProxyUDP443": "allow",
		}
	}
	return o, result, nil
}

func xrayStream(o VlessOption, bridge string) (xrayJSON, error) {
	stream := xrayJSON{"sockopt": xrayJSON{"dialerProxy": bridge, "domainStrategy": "AsIs"}}
	network := o.Network
	switch network {
	case "", "tcp", "raw":
		network = "tcp"
	case "ws":
		if o.WSOpts.V2rayHttpUpgrade {
			network = "httpupgrade"
		}
	case "httpupgrade", "grpc", "xhttp":
	case "splithttp":
		network = "xhttp"
	case "kcp", "mkcp":
		network = "kcp"
	case "h2":
		return nil, fmt.Errorf("Xray sideload: legacy h2 transport is not supported by Xray; use an xhttp server")
	case "http":
		return nil, unsupportedXray("http transport (raw HTTP headers do not reproduce mihomo's request framing)")
	case "quic", "h3":
		return nil, fmt.Errorf("Xray sideload: legacy %s transport was removed by Xray; use XHTTP over HTTP/3", network)
	case "hysteria":
		return nil, unsupportedXray("hysteria transport (VLESS has no transport authentication option)")
	case "masque":
		return nil, unsupportedXray("masque transport for VLESS (Xray requires a MASQUE outbound)")
	default:
		return nil, unsupportedXray("network " + network)
	}
	for _, item := range []struct {
		set   bool
		field string
	}{
		{!reflect.ValueOf(o.HTTPOpts).IsZero(), "http-opts"},
		{!reflect.ValueOf(o.HTTP2Opts).IsZero(), "h2-opts"},
		{len(o.WSHeaders) != 0, "ws-headers (use ws-opts.headers)"},
		{network != "ws" && network != "httpupgrade" && !reflect.ValueOf(o.WSOpts).IsZero(), "ws-opts for " + network},
		{network != "grpc" && o.GrpcOpts != (GrpcOptions{}), "grpc-opts for " + network},
		{network != "xhttp" && !reflect.ValueOf(o.XHTTPOpts).IsZero(), "xhttp-opts for " + network},
	} {
		if item.set {
			return nil, unsupportedXray(item.field)
		}
	}
	if o.Flow != "" && o.Encryption == "none" && (network != "tcp" || !o.TLS) {
		return nil, unsupportedXray("Vision without VLESS encryption requires raw TCP with TLS or REALITY")
	}
	stream["network"] = network
	var err error
	switch network {
	case "ws", "httpupgrade":
		if !o.TLS && o.ServerName != "" {
			return nil, unsupportedXray("servername without tls for " + network)
		}
		var settings xrayJSON
		var host string
		settings, host, err = xrayWebSocket(o.WSOpts, network)
		if err == nil {
			stream[network+"Settings"] = settings
			if o.ServerName == "" {
				o.ServerName = host
			}
		}
	case "grpc":
		g := o.GrpcOpts
		if g.MaxConnections != 0 || g.MinStreams != 0 || g.MaxStreams != 0 {
			return nil, unsupportedXray("grpc-opts max-connections/min-streams/max-streams")
		}
		authority := o.ServerName
		if authority == "" {
			authority = net.JoinHostPort(o.Server, strconv.Itoa(o.Port))
		}
		stream["grpcSettings"] = xrayJSON{
			"serviceName": g.GrpcServiceName, "user_agent": g.GrpcUserAgent, "authority": authority, "idle_timeout": g.PingInterval,
		}
	case "xhttp":
		stream["xhttpSettings"], err = xraySplitHTTP(o, bridge)
	}
	if err != nil {
		return nil, err
	}
	return stream, xraySecurity(stream, o, network)
}

func xraySecurity(stream xrayJSON, o VlessOption, network string) error {
	reality := o.RealityOpts
	for _, item := range []struct {
		set   bool
		field string
	}{
		{o.SkipCertVerify && reality.PublicKey == "", "skip-cert-verify"},
		{o.NameCertVerify != "", "name-cert-verify"},
		{o.Fingerprint != "", "fingerprint (certificate pin)"},
		{o.Certificate != "" || o.PrivateKey != "", "certificate/private-key"},
		{o.ECHOpts != (ECHOptions{}), "ech-opts"},
		{o.ShadowTLSOpts != (ShadowTLSOptions{}), "shadow-tls-opts"},
		{o.RestlsOpts != (RestlsOptions{}), "restls-opts"},
		{o.JLSOpts != (JLSOptions{}), "jls-opts"},
		{!reality.SupportX25519MLKEM768, "reality-opts.support-x25519mlkem768: false"},
		{reality.PublicKey == "" && (reality.ShortID != "" || reality.SpiderX != ""), "REALITY without a public key"},
	} {
		if item.set {
			return unsupportedXray(item.field)
		}
	}
	if !o.TLS {
		if reality.PublicKey != "" || o.ClientFingerprint != "" ||
			(o.ServerName != "" && network != "grpc" && network != "ws" && network != "httpupgrade" && network != "xhttp") ||
			(len(o.ALPN) != 0 && network != "xhttp") {
			return unsupportedXray("TLS settings without tls")
		}
		stream["security"] = "none"
		return nil
	}
	fingerprint := o.ClientFingerprint
	switch fingerprint {
	case "none":
		fingerprint = "unsafe" // Xray's spelling for the standard TLS client.
	case "", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq":
	case "chrome120":
		fingerprint = "hellochrome_120"
	case "firefox120":
		fingerprint = "hellofirefox_120"
	case "safari16":
		fingerprint = "hellosafari_16_0"
	default:
		return unsupportedXray("client-fingerprint " + fingerprint)
	}
	serverName := o.ServerName
	if serverName == "" {
		serverName = o.Server
	}
	if reality.PublicKey != "" {
		switch network {
		case "tcp", "xhttp", "grpc":
		default:
			return unsupportedXray("REALITY with " + network)
		}
		if len(o.ALPN) != 0 {
			return unsupportedXray("REALITY with an explicit ALPN")
		}
		if fingerprint == "unsafe" {
			return unsupportedXray("REALITY with client-fingerprint: none")
		}
		if _, err := reality.Parse(); err != nil {
			return fmt.Errorf("Xray sideload: %w", err)
		}
		stream["security"] = "reality"
		settings := xrayJSON{
			"serverName": serverName, "publicKey": reality.PublicKey,
			"shortId": reality.ShortID, "spiderX": reality.SpiderX,
		}
		if fingerprint != "" {
			settings["fingerprint"] = fingerprint
		}
		stream["realitySettings"] = settings
		return nil
	}
	alpn := o.ALPN
	var forcedALPN string
	switch network {
	case "ws", "httpupgrade":
		forcedALPN = "http/1.1"
	case "grpc":
		forcedALPN = "h2"
	}
	if forcedALPN != "" {
		if len(alpn) != 0 && !slices.Equal(alpn, []string{forcedALPN}) {
			return unsupportedXray(network + " with alpn other than " + forcedALPN)
		}
		alpn = []string{forcedALPN}
	}
	stream["security"] = "tls"
	settings := xrayJSON{"serverName": serverName, "alpn": alpn}
	if fingerprint != "" {
		settings["fingerprint"] = fingerprint
	}
	stream["tlsSettings"] = settings
	return nil
}

func xrayWebSocket(ws WSOptions, network string) (xrayJSON, string, error) {
	path, err := url.Parse(ws.Path)
	if err != nil {
		return nil, "", fmt.Errorf("Xray sideload: ws-opts.path: %w", err)
	}
	query := path.Query()
	if query.Get("ed") == "" {
		if ws.MaxEarlyData != 0 {
			if ws.MaxEarlyData < 0 || !strings.EqualFold(ws.EarlyDataHeaderName, "Sec-WebSocket-Protocol") {
				return nil, "", unsupportedXray("ws early data without Sec-WebSocket-Protocol")
			}
			query.Set("ed", strconv.Itoa(ws.MaxEarlyData))
			path.RawQuery = query.Encode()
		} else if ws.EarlyDataHeaderName != "" {
			return nil, "", unsupportedXray("ws-opts.early-data-header-name without early data")
		}
	} else if ed, err := strconv.Atoi(query.Get("ed")); err != nil || ed < 0 {
		return nil, "", unsupportedXray("invalid ws early data in path")
	}
	if network == "httpupgrade" && (ws.V2rayHttpUpgradeFastOpen || query.Get("ed") != "") ||
		network == "ws" && ws.V2rayHttpUpgradeFastOpen {
		return nil, "", unsupportedXray("HTTPUpgrade fast-open or early data")
	}
	headers := make(map[string]string, len(ws.Headers))
	var host string
	for key, value := range ws.Headers {
		if strings.EqualFold(key, "Host") {
			host = value
		} else {
			headers[key] = value
		}
	}
	return xrayJSON{"host": host, "path": path.String(), "headers": headers}, host, nil
}

func xraySplitHTTP(o VlessOption, bridge string) (xrayJSON, error) {
	if !o.TLS && !slices.Equal(o.ALPN, []string{"http/1.1"}) {
		if slices.Equal(o.ALPN, []string{"h3"}) {
			return nil, fmt.Errorf("Xray sideload: XHTTP over HTTP/3 requires TLS")
		}
		return nil, unsupportedXray("cleartext XHTTP over h2c (Xray uses HTTP/1.1 without TLS)")
	}
	x := o.XHTTPOpts
	if x.MaxReceiveBufferPerStream != 0 {
		return nil, unsupportedXray("xhttp-opts.max-receive-buffer-per-stream")
	}
	switch x.Mode {
	case "", "auto", "packet-up", "stream-up", "stream-one":
	default:
		return nil, unsupportedXray("xhttp-opts.mode " + x.Mode)
	}
	host := x.Host
	if host == "" {
		host = o.ServerName
		if host == "" {
			host = o.Server
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			host = "[" + host + "]"
		}
	}
	settings := xrayJSON{
		"host": host, "path": x.Path, "mode": x.Mode, "headers": x.Headers, "noGRPCHeader": x.NoGRPCHeader,
		"xPaddingObfsMode": x.XPaddingObfsMode, "xPaddingKey": x.XPaddingKey, "xPaddingHeader": x.XPaddingHeader,
		"xPaddingPlacement": x.XPaddingPlacement, "xPaddingMethod": x.XPaddingMethod, "uplinkHTTPMethod": x.UplinkHTTPMethod,
		"sessionIDPlacement": x.SessionPlacement, "sessionIDKey": x.SessionKey, "sessionIDTable": x.SessionTable,
		"seqPlacement": x.SeqPlacement, "seqKey": x.SeqKey, "uplinkDataPlacement": x.UplinkDataPlacement, "uplinkDataKey": x.UplinkDataKey,
	}
	xrayRanges(settings, map[string]string{
		"xPaddingBytes": x.XPaddingBytes, "sessionIDLength": x.SessionLength, "uplinkChunkSize": x.UplinkChunkSize,
		"scMaxEachPostBytes": x.ScMaxEachPostBytes, "scMinPostsIntervalMs": x.ScMinPostsIntervalMs,
	})
	if r := x.ReuseSettings; r != nil {
		xmux := xrayJSON{"hKeepAlivePeriod": r.HKeepAlivePeriod}
		xrayRanges(xmux, map[string]string{
			"maxConcurrency": r.MaxConcurrency, "maxConnections": r.MaxConnections, "cMaxReuseTimes": r.CMaxReuseTimes,
			"hMaxRequestTimes": r.HMaxRequestTimes, "hMaxReusableSecs": r.HMaxReusableSecs,
		})
		settings["xmux"] = xmux
	}
	if d := x.DownloadSettings; d != nil {
		if x.Mode == "stream-one" {
			return nil, unsupportedXray("xhttp-opts.download-settings with stream-one")
		}
		o.Server = lo.FromPtrOr(d.Server, o.Server)
		o.Port = lo.FromPtrOr(d.Port, o.Port)
		o.TLS = lo.FromPtrOr(d.TLS, o.TLS)
		o.ALPN = lo.FromPtrOr(d.ALPN, o.ALPN)
		o.ECHOpts = lo.FromPtrOr(d.ECHOpts, o.ECHOpts)
		o.ShadowTLSOpts = lo.FromPtrOr(d.ShadowTLSOpts, o.ShadowTLSOpts)
		o.RestlsOpts = lo.FromPtrOr(d.RestlsOpts, o.RestlsOpts)
		o.JLSOpts = lo.FromPtrOr(d.JLSOpts, o.JLSOpts)
		o.RealityOpts = lo.FromPtrOr(d.RealityOpts, o.RealityOpts)
		o.SkipCertVerify = lo.FromPtrOr(d.SkipCertVerify, o.SkipCertVerify)
		o.NameCertVerify = lo.FromPtrOr(d.NameCertVerify, o.NameCertVerify)
		o.Fingerprint = lo.FromPtrOr(d.Fingerprint, o.Fingerprint)
		o.Certificate = lo.FromPtrOr(d.Certificate, o.Certificate)
		o.PrivateKey = lo.FromPtrOr(d.PrivateKey, o.PrivateKey)
		o.ServerName = lo.FromPtrOr(d.ServerName, o.ServerName)
		o.ClientFingerprint = lo.FromPtrOr(d.ClientFingerprint, o.ClientFingerprint)
		o.XHTTPOpts.Path = lo.FromPtrOr(d.Path, x.Path)
		o.XHTTPOpts.Host = lo.FromPtrOr(d.Host, x.Host)
		o.XHTTPOpts.Headers = lo.FromPtrOr(d.Headers, x.Headers)
		o.XHTTPOpts.MaxReceiveBufferPerStream = lo.FromPtrOr(d.MaxReceiveBufferPerStream, x.MaxReceiveBufferPerStream)
		if d.ReuseSettings != nil {
			o.XHTTPOpts.ReuseSettings = d.ReuseSettings
		}
		if d.TLS != nil && !*d.TLS {
			// A cleartext download stream does not inherit the upload stream's TLS settings.
			if d.RealityOpts == nil {
				o.RealityOpts = RealityOptions{SupportX25519MLKEM768: true}
			}
			if d.ClientFingerprint == nil {
				o.ClientFingerprint = ""
			}
			if d.ServerName == nil {
				o.ServerName = ""
			}
		}
		if o.Server == "" || o.Port < 1 || o.Port > 65535 {
			return nil, fmt.Errorf("Xray sideload: xhttp-opts.download-settings requires a server and port (1–65535)")
		}
		o.XHTTPOpts.DownloadSettings = nil
		download, err := xrayStream(o, bridge)
		if err != nil {
			return nil, fmt.Errorf("xhttp-opts.download-settings: %w", err)
		}
		download["address"], download["port"] = o.Server, o.Port
		settings["downloadSettings"] = download
	}
	return settings, nil
}

// xrayHasKey reports whether a nested option is present in the raw proxy mapping.
func xrayHasKey(mapping map[string]any, path ...string) bool {
	for i, key := range path {
		var value any
		found := false
		for k, v := range mapping {
			if structure.DefaultKeyReplacer.Replace(k) == key {
				value, found = v, true
				break
			}
		}
		if !found {
			return false
		}
		if i == len(path)-1 {
			return true
		}
		if mapping, found = value.(map[string]any); !found {
			return false
		}
	}
	return false
}

func xrayRanges(settings xrayJSON, ranges map[string]string) {
	for key, value := range ranges {
		if value != "" {
			settings[key] = value
		}
	}
}
