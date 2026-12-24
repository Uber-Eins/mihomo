package outbound

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/fragment"
	"github.com/metacubex/mihomo/component/loopback"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
)

type Direct struct {
	*Base
	loopBack *loopback.Detector
	fragment *fragment.Config
}

type FragmentOptions struct {
	Packets        string   `proxy:"packets,omitempty"`
	Length         string   `proxy:"length,omitempty"`
	Lengths        []string `proxy:"lengths,omitempty"`
	Delay          string   `proxy:"delay,omitempty"`
	Delays         []string `proxy:"delays,omitempty"`
	MaxSplit       string   `proxy:"max-split,omitempty"`
	MaxSplitCompat string   `proxy:"maxSplit,omitempty"`
}

type DirectOption struct {
	BasicOption
	Name         string           `proxy:"name"`
	FragmentOpts *FragmentOptions `proxy:"fragment-opts,omitempty"`
}

// DialContext implements C.ProxyAdapter
func (d *Direct) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if err := d.loopBack.CheckConn(metadata); err != nil {
		return nil, err
	}
	opts := d.DialOptions()
	opts = append(opts, dialer.WithResolver(resolver.DirectHostResolver))
	c, err := dialer.DialContext(ctx, "tcp", metadata.RemoteAddress(), opts...)
	if err != nil {
		return nil, err
	}
	if d.fragment != nil {
		c = d.fragment.WrapConn(c)
	}
	return d.loopBack.NewConn(NewConn(c, d)), nil
}

// ListenPacketContext implements C.ProxyAdapter
func (d *Direct) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if err := d.loopBack.CheckPacketConn(metadata); err != nil {
		return nil, err
	}
	if err := d.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	packetDialer := dialer.NewDialer(d.DialOptions()...)
	pc, err := packetDialer.ListenPacket(ctx, "udp", "", metadata.AddrPort())
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		// The outbound socket listens on a wildcard address, so it also receives datagrams sent to
		// local addresses such as the TUN address. If it gets the session's source port (macOS picks
		// IPv6 ephemeral ports without checking IPv4 sockets), then once the client closes, packets
		// written back to it reach this socket and get relayed back forever (#3302, #3349).
		// Keep the colliding socket open while listening again, so the kernel cannot reuse the same port.
		if addr, ok := pc.LocalAddr().(interface{ AddrPort() netip.AddrPort }); ok && addr.AddrPort().Port() == metadata.SrcPort {
			conflict := pc
			defer conflict.Close()
			if pc, err = packetDialer.ListenPacket(ctx, "udp", "", metadata.AddrPort()); err != nil {
				return nil, err
			}
		}
	}
	return d.loopBack.NewPacketConn(NewPacketConn(pc, d)), nil
}

func (d *Direct) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if (!metadata.Resolved() || resolver.DirectHostResolver != resolver.DefaultResolver) && metadata.Host != "" {
		ip, err := resolveIPWithResolver(ctx, metadata.Host, d.prefer, resolver.DirectHostResolver)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		metadata.DstIP = ip
	}
	return nil
}

func (d *Direct) IsL3Protocol(metadata *C.Metadata) bool {
	return true // tell DNSDialer don't send domain to DialContext, avoid lookback to DefaultResolver
}

func NewDirectWithOption(option DirectOption) (*Direct, error) {
	var fragCfg *fragment.Config
	if option.FragmentOpts != nil {
		if option.FragmentOpts.MaxSplit != "" && option.FragmentOpts.MaxSplitCompat != "" {
			return nil, errors.New("fragment-opts: cannot set both max-split and maxSplit")
		}
		maxSplit := option.FragmentOpts.MaxSplit
		if maxSplit == "" {
			maxSplit = option.FragmentOpts.MaxSplitCompat
		}
		var err error
		fragCfg, err = fragment.NewConfig(fragment.Option{
			Packets:  option.FragmentOpts.Packets,
			Length:   option.FragmentOpts.Length,
			Lengths:  option.FragmentOpts.Lengths,
			Delay:    option.FragmentOpts.Delay,
			Delays:   option.FragmentOpts.Delays,
			MaxSplit: maxSplit,
		})
		if err != nil {
			return nil, fmt.Errorf("fragment-opts: %w", err)
		}
	}

	return &Direct{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Type:         C.Direct,
			ProviderName: option.ProviderName,
			UDP:          true,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		loopBack: loopback.NewDetector(),
		fragment: fragCfg,
	}, nil
}

func NewDirect() *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:   "DIRECT",
			Type:   C.Direct,
			UDP:    true,
			Prefer: C.DualStack,
		}),
		loopBack: loopback.NewDetector(),
	}
}

func NewCompatible() *Direct {
	return &Direct{
		Base: NewBase(BaseOption{
			Name:   "COMPATIBLE",
			Type:   C.Compatible,
			UDP:    true,
			Prefer: C.DualStack,
		}),
		loopBack: loopback.NewDetector(),
	}
}
