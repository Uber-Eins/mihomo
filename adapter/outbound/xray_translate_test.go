//go:build !no_xray

package outbound

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/common/yaml"
)

const xrayTestProxy = `
name: test
type: vless
server: vps.example
port: 443
uuid: 9554c7d0-816c-4b26-bb4a-71624da93c92
`

func TestNativeXrayOutbound(t *testing.T) {
	sock := map[string]any{"dialerProxy": "parent", "mark": 42}
	download := map[string]any{}
	mapping := map[string]any{
		"tag": "native", "protocol": "vless",
		"settings": map[string]any{"vnext": []any{map[any]any{"address": "vpn.example", "port": 443}}},
		"streamSettings": map[string]any{
			"sockopt": sock, "xhttpSettings": map[string]any{"downloadSettings": download},
		},
	}
	if _, err := NewNativeXrayOutbound("", BasicOption{}, mapping); err == nil || !strings.Contains(err.Error(), "experimental.sideload-xray-core") {
		t.Fatalf("missing sideload error: %v", err)
	}
	p, err := NewNativeXrayOutbound("xray", BasicOption{}, mapping)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.Name() != "native" || p.Addr() != "vpn.example:443" || !p.SupportUDP() || p.ProxyInfo().DialerProxy != "parent" {
		t.Fatalf("unexpected native proxy: %s %s %+v", p.Name(), p.Addr(), p.ProxyInfo())
	}
	id := xrayNodeID("native").String()
	got := p.(*xrayVless).spec.outbound
	stream := got["streamSettings"].(map[string]any)
	top := stream["sockopt"].(map[string]any)
	leg := stream["xhttpSettings"].(map[string]any)["downloadSettings"].(map[string]any)["sockopt"].(map[string]any)
	if got["tag"] != "vless-"+id || top["dialerProxy"] != "bridge-"+id || p.ProxyInfo().RoutingMark != 42 || leg["dialerProxy"] != top["dialerProxy"] {
		t.Fatalf("unexpected rewrite: %+v", got)
	}
	if mapping["tag"] != "native" || sock["dialerProxy"] != "parent" || len(download) != 0 {
		t.Fatal("caller mapping mutated")
	}
	download["sockopt"] = map[string]any{"dialerProxy": "other"}
	if _, err := NewNativeXrayOutbound("xray", BasicOption{}, mapping); err == nil || !strings.Contains(err.Error(), "dialerProxy") {
		t.Fatalf("conflicting dialer error: %v", err)
	}
	mapping["protocol"] = "vmess"
	if _, err := NewNativeXrayOutbound("xray", BasicOption{}, mapping); err == nil || !strings.Contains(err.Error(), "vmess") {
		t.Fatalf("protocol error: %v", err)
	}
}

func TestNativeXrayStreams(t *testing.T) {
	for _, transport := range []string{"xhttpSettings", "splithttpSettings"} {
		for _, extra := range []bool{false, true} {
			ech := map[string]any{}
			download := map[string]any{
				"tlssettings":   map[string]any{"echSockopt": ech},
				"xhttpSettings": map[string]any{"downloadSettings": map[string]any{}},
			}
			http := map[string]any{"downloadSettings": download}
			if extra {
				http = map[string]any{"extra": http}
			}
			mapping := map[string]any{"TAG": "native", "Protocol": "vless", "streamsettings": map[string]any{
				"sockopt": map[string]any{"dialerproxy": "parent"}, "tlsSettings": map[string]any{}, transport: http,
			}}
			p, err := NewNativeXrayOutbound("xray", BasicOption{}, mapping)
			if err != nil {
				t.Fatal(err)
			}
			out := p.(*xrayVless).spec.outbound
			p.Close()
			body, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			bridge := "bridge-" + xrayNodeID("native").String()
			if out["streamsettings"] != nil || strings.Count(string(body), `"dialerProxy":"`+bridge+`"`) != 5 || strings.Count(string(body), `"domainStrategy":"AsIs"`) != 5 {
				t.Fatalf("unexpected streams: %s", body)
			}
			ech["dialerProxy"] = "other"
			if _, err := NewNativeXrayOutbound("xray", BasicOption{}, mapping); err == nil || !strings.Contains(err.Error(), "dialerProxy") {
				t.Fatalf("conflicting ECH proxy: %v", err)
			}
		}
	}
}

func TestNativeXrayDialOptions(t *testing.T) {
	for strategy, version := range map[string]string{
		"AsIs": "dual", "UseIP": "dual", "ForceIP": "dual", "UseIPv4": "ipv4", "ForceIPv4": "ipv4",
		"UseIPv6": "ipv6", "ForceIPv6": "ipv6", "UseIPv4v6": "ipv4-prefer", "ForceIPv4v6": "ipv4-prefer",
		"UseIPv6v4": "ipv6-prefer", "ForceIPv6v4": "ipv6-prefer",
	} {
		sock := map[string]any{"domainStrategy": strategy, "interface": "test0", "tcpFastOpen": 2, "tcpMptcp": true}
		mapping := map[string]any{"tag": "native", "protocol": "vless", "targetstrategy": "UseIP", "streamSettings": map[string]any{"sockopt": sock}}
		p, err := NewNativeXrayOutbound("xray", BasicOption{}, mapping)
		if err != nil {
			t.Fatal(err)
		}
		spec := p.(*xrayVless).spec
		p.Close()
		got := spec.outbound["streamSettings"].(map[string]any)["sockopt"].(map[string]any)
		if spec.basic.IPVersion.String() != version || !spec.basic.TFO || !spec.basic.MPTCP || spec.basic.Interface != "test0" || got["domainStrategy"] != "AsIs" || spec.outbound["targetStrategy"] != "AsIs" {
			t.Fatalf("%s: %+v %+v", strategy, spec.basic, spec.outbound)
		}
	}
}

func TestNativeXrayValidation(t *testing.T) {
	large := filepath.Join(t.TempDir(), "cert")
	if err := os.WriteFile(large, make([]byte, 1<<20+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		obj  map[string]any
		want string
	}{
		{map[string]any{"key": 1, "KEY": 2}, "outbound.settings[0]"},
		{map[string]any{"DIALERPROXY": "other"}, "dialerProxy"},
		{map[string]any{"certificateFile": "/dev/zero"}, "certificateFile"},
		{map[string]any{"certificateFILE": large}, "certificateFILE"},
		{map[string]any{"masterkeylog": "log"}, "masterKeyLog"},
	} {
		mapping := map[string]any{"tag": "native", "protocol": "vless", "settings": []any{tc.obj}}
		if _, err := NewNativeXrayOutbound("xray", BasicOption{ProviderName: "test"}, mapping); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: %v", tc.obj, err)
		}
		if tc.want == "masterKeyLog" {
			p, err := NewNativeXrayOutbound("xray", BasicOption{}, mapping)
			if err != nil {
				t.Fatal(err)
			}
			p.Close()
		}
	}
}

func TestTranslateXrayVless(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	executable, _ := exec.LookPath("xray")
	tests := []struct {
		name, yaml, want, wantErr string
	}{
		{"tcp", "udp: true\n", `{
			"protocol":"vless","targetStrategy":"AsIs",
			"settings":{"address":"vps.example","port":443,"id":"9554c7d0-816c-4b26-bb4a-71624da93c92","encryption":"none"},
			"streamSettings":{"network":"tcp","security":"none","sockopt":{"domainStrategy":"AsIs"}},
			"mux":{"enabled":true,"concurrency":-1,"xudpConcurrency":8,"xudpProxyUDP443":"allow"}}`, ""},
		{"tls", "tls: true\nservername: sni.example\nalpn: [h2, http/1.1]\nclient-fingerprint: firefox\nflow: xtls-rprx-vision\nudp: true\n",
			`{"settings":{"flow":"xtls-rprx-vision"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"sni.example","alpn":["h2","http/1.1"],"fingerprint":"firefox"}}}`, ""},
		{"tls default fingerprint", "tls: true\n", `{"streamSettings":{"security":"tls","tlsSettings":{"fingerprint":null}}}`, ""},
		{"tls no fingerprint", "tls: true\nclient-fingerprint: none\n", `{"streamSettings":{"security":"tls","tlsSettings":{"fingerprint":"unsafe"}}}`, ""},
		{"reality", "tls: true\nclient-fingerprint: chrome\nreality-opts: {public-key: " + key + ", short-id: '0123', spider-x: /index}\n",
			`{"streamSettings":{"security":"reality","realitySettings":{"serverName":"vps.example","fingerprint":"chrome","publicKey":"` + key + `","shortId":"0123","spiderX":"/index"}}}`, ""},
		{"reality default fingerprint", "tls: true\nreality-opts: {public-key: " + key + "}\n",
			`{"streamSettings":{"security":"reality","realitySettings":{"fingerprint":null}}}`, ""},
		{"reality ignores skip-cert-verify", "tls: true\nskip-cert-verify: true\nreality-opts: {public-key: " + key + "}\n",
			`{"streamSettings":{"security":"reality"}}`, ""},
		{name: "reality no fingerprint", yaml: "tls: true\nclient-fingerprint: none\nreality-opts: {public-key: " + key + "}\n", wantErr: "client-fingerprint: none"},
		{"encryption", "encryption: mlkem768x25519plus.random.0rtt." + key + "\n",
			`{"settings":{"encryption":"mlkem768x25519plus.random.0rtt.` + key + `"}}`, ""},
		{"xhttp vision with encryption", "network: xhttp\ntls: true\nalpn: [h2]\nflow: xtls-rprx-vision\nencryption: mlkem768x25519plus.random.0rtt." + key + "\nxhttp-opts: {mode: stream-up}\n",
			`{"settings":{"flow":"xtls-rprx-vision","encryption":"mlkem768x25519plus.random.0rtt.` + key + `"},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h2"]},"xhttpSettings":{"mode":"stream-up"}}}`, ""},
		{name: "xhttp vision without encryption", yaml: "network: xhttp\ntls: true\nflow: xtls-rprx-vision\n", wantErr: "Vision without VLESS encryption"},
		{name: "tcp vision without tls or encryption", yaml: "network: tcp\nflow: xtls-rprx-vision\n", wantErr: "Vision without VLESS encryption"},
		{"ws", "network: ws\ntls: true\nws-opts: {path: '/ws?q=v', headers: {Host: edge.example, X-Custom: yes}, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol}\n",
			`{"streamSettings":{"network":"ws","tlsSettings":{"serverName":"edge.example","alpn":["http/1.1"],"fingerprint":null},
				"wsSettings":{"host":"edge.example","path":"/ws?ed=2048&q=v","headers":{"X-Custom":"yes"}}}}`, ""},
		{"httpupgrade", "network: ws\nws-opts: {path: /upgrade, headers: {Host: edge.example}, v2ray-http-upgrade: true}\n",
			`{"streamSettings":{"network":"httpupgrade","httpupgradeSettings":{"host":"edge.example","path":"/upgrade","headers":{}}}}`, ""},
		{"grpc", "network: grpc\ntls: true\ngrpc-opts: {grpc-service-name: tunnel, grpc-user-agent: example, ping-interval: 30}\n",
			`{"streamSettings":{"network":"grpc","tlsSettings":{"alpn":["h2"]},
				"grpcSettings":{"serviceName":"tunnel","user_agent":"example","idle_timeout":30,"authority":"vps.example:443"}}}`, ""},
		{"xhttp", `network: xhttp
tls: true
xhttp-opts:
  path: /up
  mode: stream-up
  x-padding-bytes: 100-200
  session-placement: header
  session-key: X-Session
  reuse-settings: {max-concurrency: 2-4}
  download-settings: {server: download.example, port: 8443, path: /down, alpn: [http/1.1]}
`, `{"streamSettings":{"network":"xhttp","xhttpSettings":{
			"host":"vps.example","path":"/up","mode":"stream-up","xPaddingBytes":"100-200","sessionIDPlacement":"header","sessionIDKey":"X-Session",
			"xmux":{"maxConcurrency":"2-4"},
			"downloadSettings":{"address":"download.example","port":8443,"network":"xhttp","tlsSettings":{"alpn":["http/1.1"]},"xhttpSettings":{"path":"/down"}}}}}`, ""},
		{name: "h2", yaml: "network: h2\n", wantErr: "legacy h2"},
		{name: "http", yaml: "network: http\n", wantErr: "request framing"},
		{"xhttp h3", "network: xhttp\ntls: true\nalpn: [h3]\n",
			`{"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h3"]}}}`, ""},
		{"reality download default ML-KEM", "network: xhttp\ntls: true\nxhttp-opts: {download-settings: {reality-opts: {public-key: " + key + "}}}\n",
			`{"streamSettings":{"xhttpSettings":{"downloadSettings":{"security":"reality","realitySettings":{"publicKey":"` + key + `"}}}}}`, ""},
		{name: "reality download ML-KEM off", yaml: "network: xhttp\ntls: true\nxhttp-opts: {download-settings: {reality-opts: {public-key: " + key + ", support-x25519mlkem768: false}}}\n", wantErr: "support-x25519mlkem768: false"},
		{"cleartext download drops inherited REALITY", "network: xhttp\ntls: true\nclient-fingerprint: chrome\nreality-opts: {public-key: " + key + "}\nxhttp-opts: {download-settings: {tls: false, alpn: [http/1.1]}}\n",
			`{"streamSettings":{"security":"reality","xhttpSettings":{"downloadSettings":{"security":"none"}}}}`, ""},
		{name: "download port out of range", yaml: "network: xhttp\ntls: true\nxhttp-opts: {download-settings: {port: 70000}}\n", wantErr: "download-settings requires"},
		{"h3 download", "network: xhttp\ntls: true\nxhttp-opts: {download-settings: {alpn: [h3]}}\n",
			`{"streamSettings":{"xhttpSettings":{"downloadSettings":{"network":"xhttp","tlsSettings":{"alpn":["h3"]},
				"sockopt":{"domainStrategy":"AsIs"}}}}}`, ""},
		{"kcp", "network: kcp\n", `{"streamSettings":{"network":"kcp","security":"none"}}`, ""},
		{"mkcp", "network: mkcp\n", `{"streamSettings":{"network":"kcp","security":"none"}}`, ""},
		{"mkcp tls", "network: mkcp\ntls: true\n", `{"streamSettings":{"network":"kcp","security":"tls"}}`, ""},
		{name: "mkcp reality", yaml: "network: mkcp\ntls: true\nreality-opts: {public-key: " + key + "}\n", wantErr: "REALITY with kcp"},
		{name: "xhttp h3 without tls", yaml: "network: xhttp\nalpn: [h3]\n", wantErr: "requires TLS"},
		{name: "legacy quic", yaml: "network: quic\n", wantErr: "removed by Xray"},
		{name: "legacy h3", yaml: "network: h3\n", wantErr: "removed by Xray"},
		{name: "hysteria", yaml: "network: hysteria\n", wantErr: "no transport authentication option"},
		{name: "masque", yaml: "network: masque\n", wantErr: "requires a MASQUE outbound"},
		{name: "skip verification", yaml: "tls: true\nskip-cert-verify: true\n", wantErr: "skip-cert-verify"},
		{name: "smux", yaml: "smux: {enabled: true}\n", wantErr: "sing-mux"},
		{name: "smux disabled", yaml: "smux: {enabled: false, protocol: h2mux}\n", want: `{"protocol":"vless"}`},
		{name: "packetaddr", yaml: "packet-encoding: packetaddr\n", wantErr: "packet encoding"},
		{name: "unsupported nested option", yaml: "network: ws\nws-opts: {unexpected: true}\n", wantErr: "unexpected"},
		{name: "unsupported top-level option", yaml: "unexpected: true\n", wantErr: "unexpected"},
		{name: "grpc connection limit", yaml: "network: grpc\ngrpc-opts: {max-connections: 2}\n", wantErr: "max-connections"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var input map[string]any
			if err := yaml.Unmarshal([]byte(xrayTestProxy+tt.yaml), &input); err != nil {
				t.Fatal(err)
			}
			_, translated, err := translateXrayVless(input, BasicOption{})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(translated)
			if err != nil {
				t.Fatal(err)
			}
			var got, want map[string]any
			if err = json.Unmarshal(encoded, &got); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal([]byte(tt.want), &want); err != nil {
				t.Fatal(err)
			}
			assertXrayJSON(t, got, want)
			stream := got["streamSettings"].(map[string]any)
			sockopt := stream["sockopt"].(map[string]any)
			if sockopt["dialerProxy"] != "bridge-"+xrayNodeID("test").String() {
				t.Fatalf("wrong bridge: %v", sockopt)
			}
			if executable != "" {
				check := exec.Command(executable, "run", "-test", "-config", "stdin:")
				check.Stdin = bytes.NewReader(append(append([]byte(`{"outbounds":[`), encoded...), []byte(`]}`)...))
				if out, err := check.CombinedOutput(); err != nil {
					t.Fatalf("Xray rejected translation: %v\n%s\n%s", err, out, encoded)
				}
			}
		})
	}
}

func assertXrayJSON(t *testing.T, got, want map[string]any) {
	t.Helper()
	for k, value := range want {
		if value == nil {
			if _, present := got[k]; present {
				t.Errorf("%s = %v, want omitted field", k, got[k])
			}
			continue
		}
		if nested, ok := value.(map[string]any); ok {
			actual, ok := got[k].(map[string]any)
			if !ok {
				t.Fatalf("%s = %v, want JSON object", k, got[k])
			}
			assertXrayJSON(t, actual, nested)
			continue
		}
		actual, _ := json.Marshal(got[k])
		expected, _ := json.Marshal(value)
		if string(actual) != string(expected) {
			t.Errorf("%s = %s, want %s", k, actual, expected)
		}
	}
}
