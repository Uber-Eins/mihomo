package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/fakeip"
	C "github.com/metacubex/mihomo/constant"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type realIPTestClient map[uint16]D.RR

func (c realIPTestClient) ExchangeContext(_ context.Context, q *D.Msg) (*D.Msg, error) {
	msg := new(D.Msg).SetReply(q)
	if answer := c[q.Question[0].Qtype]; answer != nil {
		msg.Answer = []D.RR{D.Copy(answer)}
	}
	return msg, nil
}

func (realIPTestClient) Address() string  { return "test" }
func (realIPTestClient) ResetConnection() {}

func TestNewRealIPServiceInFakeIPMode(t *testing.T) {
	const host = "example.com."
	upstream := realIPTestClient{
		D.TypeA:     fakeIPTestRR(t, host+" 60 IN A 203.0.113.10"),
		D.TypeAAAA:  fakeIPTestRR(t, host+" 60 IN AAAA 2001:db8::1"),
		D.TypeHTTPS: fakeIPTestRR(t, host+" 60 IN HTTPS 1 . alpn=h2 ipv4hint=203.0.113.10 ipv6hint=2001:db8::1"),
		D.TypeSVCB:  fakeIPTestRR(t, host+" 60 IN SVCB 1 . alpn=h2 ipv4hint=203.0.113.10 ipv6hint=2001:db8::1"),
	}
	r := NewResolverFromClient(upstream)
	mapper := NewEnhancer(EnhancerConfig{
		IPv6:          false,
		EnhancedMode:  C.DNSFakeIP,
		FakeIPPool:    fakeIPTestPool(t, "198.18.0.0/24"),
		FakeIPSkipper: &fakeip.Skipper{},
	})
	defaultService := NewService(r, mapper)
	realIPService := NewRealIPService(r, mapper)
	ctx := context.Background()

	for qtype, answer := range upstream {
		t.Run(D.TypeToString[qtype], func(t *testing.T) {
			query := new(D.Msg).SetQuestion(host, qtype).SetEdns0(1232, true)
			got, err := realIPService.ServeMsg(ctx, query)
			require.NoError(t, err)
			require.Equal(t, []D.RR{answer}, got.Answer)
			require.NotNil(t, got.IsEdns0())
			require.True(t, got.IsEdns0().Do())
		})
	}

	got, err := defaultService.ServeMsg(ctx, new(D.Msg).SetQuestion(host, D.TypeA))
	require.NoError(t, err)
	require.Len(t, got.Answer, 1)
	require.IsType(t, &D.A{}, got.Answer[0])
	ip, ok := netip.AddrFromSlice(got.Answer[0].(*D.A).A)
	require.True(t, ok)
	require.True(t, mapper.IsFakeIP(ip.Unmap()))

	got, err = defaultService.ServeMsg(ctx, new(D.Msg).SetQuestion(host, D.TypeAAAA))
	require.NoError(t, err)
	require.Empty(t, got.Answer)
}
