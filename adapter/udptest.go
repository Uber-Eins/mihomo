package adapter

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"net/url"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"

	D "github.com/miekg/dns"
)

// dnsRetransmit is how long a DNS test waits for a reply before sending the query again;
// UDP gives no delivery guarantee, so one lost packet must not fail the whole test.
const dnsRetransmit = time.Second

func isDNSTestURL(rawURL string) bool {
	return strings.HasPrefix(strings.ToLower(rawURL), "dns://")
}

// dnsTest measures the delay of a DNS query over the proxy's UDP relay.
// rawURL is dns://server[:port][/name]; the name defaults to the root zone, asked for NS.
// Any reply to the query counts, whatever its rcode, since only the round trip matters.
// With unifiedDelay the second query is timed, so the relay setup is left out.
func (p *Proxy) dnsTest(ctx context.Context, rawURL string, unifiedDelay bool) (uint16, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, err
	}
	port := u.Port()
	if port == "" {
		port = "53"
	}
	name := D.Fqdn(strings.Trim(u.Path, "/"))
	qtype := D.TypeA
	if name == "." {
		qtype = D.TypeNS
	}

	if !p.SupportUDP() {
		return 0, fmt.Errorf("%s does not support UDP", p.Name())
	}

	metadata := &C.Metadata{NetWork: C.UDP, Type: C.INNER}
	if err = metadata.SetRemoteAddress(net.JoinHostPort(u.Hostname(), port)); err != nil {
		return 0, err
	}

	start := time.Now()
	pc, err := p.ListenPacketContext(ctx, metadata)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = pc.Close()
	}()
	if err = pc.ResolveUDP(ctx, metadata); err != nil {
		return 0, err
	}
	addr := metadata.UDPAddr()

	replies := make(chan uint16, 8)
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				readErr <- err
				return
			}
			msg := new(D.Msg)
			if msg.Unpack(buf[:n]) != nil || !msg.Response {
				continue
			}
			select {
			case replies <- msg.Id:
			default:
			}
		}
	}()

	// query sends the question until a reply arrives and returns when the answered one was sent
	query := func() (time.Time, error) {
		msg := new(D.Msg)
		msg.SetQuestion(name, qtype)
		sent := map[uint16]time.Time{}
		send := func() error {
			msg.Id = uint16(rand.Uint32())
			buf, err := msg.Pack()
			if err != nil {
				return err
			}
			sent[msg.Id] = time.Now()
			_, err = pc.WriteTo(buf, addr)
			return err
		}

		if err := send(); err != nil {
			return time.Time{}, err
		}
		ticker := time.NewTicker(dnsRetransmit)
		defer ticker.Stop()
		for {
			select {
			case id := <-replies:
				if at, ok := sent[id]; ok {
					return at, nil
				}
			case err := <-readErr:
				return time.Time{}, err
			case <-ticker.C:
				if err := send(); err != nil {
					return time.Time{}, err
				}
			case <-ctx.Done():
				return time.Time{}, ctx.Err()
			}
		}
	}

	if _, err = query(); err != nil {
		return 0, err
	}
	end := time.Now()

	if unifiedDelay {
		if at, err := query(); err == nil {
			start, end = at, time.Now()
		}
	}

	t := uint16(end.Sub(start) / time.Millisecond)
	if t == 0 {
		t = 1
	}
	return t, nil
}
