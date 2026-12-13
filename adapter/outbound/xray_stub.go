//go:build no_xray

package outbound

import "errors"

func NewNativeXrayOutbound(string, BasicOption, map[string]any) (ProxyAdapter, error) {
	return nil, errors.New("native Xray outbound requires experimental.sideload-xray-core (disabled by the no_xray build tag)")
}

func NewXrayVless(string, BasicOption, map[string]any) (ProxyAdapter, error) {
	return nil, errors.New("Xray sideload support is disabled by the no_xray build tag")
}

func ConfigureXraySideload(string) {}
