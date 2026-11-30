package fragment_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/fragment"
	"github.com/stretchr/testify/require"
)

func TestNewConfigValidation(t *testing.T) {
	validCases := []struct {
		name string
		opt  fragment.Option
	}{
		{
			name: "omitted packets all-writes mode",
			opt: fragment.Option{
				Lengths: []string{"3-5", "6-8", "10-20"},
			},
		},
		{
			name: "tlshello explicit case-insensitive with all fields",
			opt: fragment.Option{
				Packets:  "TlsHello",
				Lengths:  []string{"3-5", "6-8", "10-20"},
				Delays:   []string{"10-20"},
				MaxSplit: "3-6",
			},
		},
		{
			name: "singular length and delay fallback",
			opt: fragment.Option{
				Packets: "tlshello",
				Length:  "5-10",
				Delay:   "1-3",
			},
		},
		{
			name: "numeric packets single and reversed ranges",
			opt: fragment.Option{
				Packets:  "1-3",
				Lengths:  []string{"5-3", "10"},
				Delays:   []string{"0", "20-10"},
				MaxSplit: "6-3",
			},
		},
		{
			name: "numeric single packet and maxSplit 0",
			opt: fragment.Option{
				Packets:  "1",
				Lengths:  []string{"8"},
				MaxSplit: "0",
			},
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := fragment.NewConfig(tc.opt)
			require.NoError(t, err)
			require.NotNil(t, cfg)
		})
	}

	invalidCases := []struct {
		name string
		opt  fragment.Option
	}{
		{
			name: "empty lengths and length",
			opt:  fragment.Option{Packets: "tlshello"},
		},
		{
			name: "zero length",
			opt:  fragment.Option{Lengths: []string{"0"}},
		},
		{
			name: "zero singular length",
			opt:  fragment.Option{Length: "0"},
		},
		{
			name: "zero range in length",
			opt:  fragment.Option{Lengths: []string{"0-5"}},
		},
		{
			name: "negative length",
			opt:  fragment.Option{Lengths: []string{"-5"}},
		},
		{
			name: "non-numeric length",
			opt:  fragment.Option{Lengths: []string{"abc"}},
		},
		{
			name: "too many dashes",
			opt:  fragment.Option{Lengths: []string{"1-2-3"}},
		},
		{
			name: "packets zero",
			opt: fragment.Option{
				Packets: "0",
				Lengths: []string{"5"},
			},
		},
		{
			name: "packets zero range",
			opt: fragment.Option{
				Packets: "0-3",
				Lengths: []string{"5"},
			},
		},
		{
			name: "packets invalid string",
			opt: fragment.Option{
				Packets: "http",
				Lengths: []string{"5"},
			},
		},
		{
			name: "invalid delay",
			opt: fragment.Option{
				Lengths: []string{"5"},
				Delays:  []string{"-10"},
			},
		},
		{
			name: "invalid singular delay",
			opt: fragment.Option{
				Lengths: []string{"5"},
				Delay:   "bad",
			},
		},
		{
			name: "delay overflow",
			opt: fragment.Option{
				Lengths: []string{"5"},
				Delays:  []string{"18446744073709551615"},
			},
		},
		{
			name: "invalid maxSplit",
			opt: fragment.Option{
				Lengths:  []string{"5"},
				MaxSplit: "bad",
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := fragment.NewConfig(tc.opt)
			require.Error(t, err)
			require.Nil(t, cfg)
		})
	}
}

type recordWireConn struct {
	net.Conn
	mu                sync.Mutex
	writes            [][]byte
	handshakeWriteEnd int
	readSeen          bool
}

func (r *recordWireConn) Write(b []byte) (int, error) {
	cp := bytes.Clone(b)
	r.mu.Lock()
	r.writes = append(r.writes, cp)
	r.mu.Unlock()
	return r.Conn.Write(b)
}

func (r *recordWireConn) Read(b []byte) (int, error) {
	r.mu.Lock()
	if !r.readSeen {
		r.readSeen = true
		r.handshakeWriteEnd = len(r.writes)
	}
	r.mu.Unlock()
	return r.Conn.Read(b)
}

func (r *recordWireConn) initialWrites() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	end := r.handshakeWriteEnd
	if !r.readSeen {
		end = len(r.writes)
	}
	out := make([][]byte, end)
	copy(out, r.writes[:end])
	return out
}

func (r *recordWireConn) allWrites() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]byte, len(r.writes))
	copy(out, r.writes)
	return out
}

type chunkingConn struct {
	net.Conn
	chunkSizes []int
	idx        int
}

func (c *chunkingConn) Write(b []byte) (int, error) {
	if c.idx == 0 && len(c.chunkSizes) > 0 {
		c.idx++
		offset := 0
		for _, sz := range c.chunkSizes {
			if offset >= len(b) {
				break
			}
			end := offset + sz
			if end > len(b) {
				end = len(b)
			}
			n, err := c.Conn.Write(b[offset:end])
			offset += n
			if err != nil {
				return offset, err
			}
		}
		if offset < len(b) {
			n, err := c.Conn.Write(b[offset:])
			offset += n
			if err != nil {
				return offset, err
			}
		}
		return offset, nil
	}
	return c.Conn.Write(b)
}

func newTestTLSServerConfig(t *testing.T, dnsName string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{der},
				PrivateKey:  priv,
			},
		},
	}
}

func parseTLSRecordsPerWrite(t *testing.T, writes [][]byte) [][]byte {
	t.Helper()
	payloads := make([][]byte, 0, len(writes))
	for _, rec := range writes {
		require.GreaterOrEqual(t, len(rec), 6, "wire write too short for TLS record")
		require.Equal(t, byte(0x16), rec[0])
		require.Equal(t, byte(0x03), rec[1])
		require.LessOrEqual(t, rec[2], byte(0x03))
		recLen := int(binary.BigEndian.Uint16(rec[3:5]))
		require.Equal(t, len(rec)-5, recLen)
		payloads = append(payloads, rec[5:])
	}
	return payloads
}

func parseTLSRecordStream(t *testing.T, stream []byte) ([][]byte, []byte) {
	t.Helper()
	var payloads [][]byte
	offset := 0
	for offset+5 <= len(stream) {
		if stream[offset] != 0x16 || stream[offset+1] != 0x03 || stream[offset+2] > 0x03 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(stream[offset+3 : offset+5]))
		require.Greater(t, recLen, 0)
		require.LessOrEqual(t, offset+5+recLen, len(stream), "truncated TLS record in stream")
		payloads = append(payloads, stream[offset+5:offset+5+recLen])
		offset += 5 + recLen
	}
	return payloads, stream[offset:]
}

func runTLS13HandshakeWithFragment(t *testing.T, cfg *fragment.Config, chunkSizes []int) (initialWrites [][]byte, fragConn *fragment.Conn) {
	t.Helper()
	serverCfg := newTestTLSServerConfig(t, "example.com")
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	wire := &recordWireConn{Conn: clientRaw}
	wrapped := cfg.WrapConn(wire)
	fragConn = wrapped.(*fragment.Conn)

	var clientInput net.Conn = fragConn
	if len(chunkSizes) > 0 {
		clientInput = &chunkingConn{Conn: fragConn, chunkSizes: chunkSizes}
	}

	serverErrCh := make(chan error, 1)
	var serverSNI string
	go func() {
		srv := tls.Server(serverRaw, serverCfg)
		if err := srv.Handshake(); err != nil {
			serverErrCh <- err
			return
		}
		serverSNI = srv.ConnectionState().ServerName
		buf := make([]byte, 4)
		if _, err := io.ReadFull(srv, buf); err != nil {
			serverErrCh <- err
			return
		}
		if _, err := srv.Write(buf); err != nil {
			serverErrCh <- err
			return
		}
		serverErrCh <- nil
	}()

	cli := tls.Client(clientInput, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         "example.com",
		InsecureSkipVerify: true,
	})

	require.NoError(t, cli.Handshake())
	_, err := cli.Write([]byte("ping"))
	require.NoError(t, err)

	echo := make([]byte, 4)
	_, err = io.ReadFull(cli, echo)
	require.NoError(t, err)
	require.Equal(t, []byte("ping"), echo)
	require.NoError(t, <-serverErrCh)
	require.Equal(t, "example.com", serverSNI)

	return wire.initialWrites(), fragConn
}

func TestTLSHelloRealHandshakeAndSplits(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets:  "tlshello",
		Lengths:  []string{"3-5", "6-8", "10-20"},
		Delays:   []string{"1-2"},
		MaxSplit: "3-6",
	})
	require.NoError(t, err)

	writes, fragConn := runTLS13HandshakeWithFragment(t, cfg, nil)
	require.GreaterOrEqual(t, len(writes), 3)
	require.LessOrEqual(t, len(writes), 6)

	payloads := parseTLSRecordsPerWrite(t, writes)

	bounds := [][2]int{{3, 5}, {6, 8}, {10, 20}}
	for i := 0; i < len(payloads)-1; i++ {
		idx := i
		if idx >= len(bounds) {
			idx = len(bounds) - 1
		}
		b := bounds[idx]
		require.GreaterOrEqual(t, len(payloads[i]), b[0], "chunk %d too short", i)
		require.LessOrEqual(t, len(payloads[i]), b[1], "chunk %d too long", i)
	}

	var reassembled []byte
	for _, p := range payloads {
		reassembled = append(reassembled, p...)
	}
	require.Equal(t, byte(0x01), reassembled[0])
	helloLen := int(reassembled[1])<<16 | int(reassembled[2])<<8 | int(reassembled[3])
	require.Equal(t, 4+helloLen, len(reassembled))
	require.Contains(t, string(reassembled), "example.com")

	require.True(t, fragConn.WriterReplaceable())
	require.False(t, fragConn.WriterPossiblyReplaceable())
	require.True(t, fragConn.ReaderReplaceable())
}

func TestTLSHelloStreamingMaxSplitAcrossWrites(t *testing.T) {
	t.Run("maxSplit 1 across 2 writes yields single TLS record", func(t *testing.T) {
		cfg, err := fragment.NewConfig(fragment.Option{
			Packets:  "tlshello",
			Lengths:  []string{"5"},
			MaxSplit: "1",
		})
		require.NoError(t, err)

		writes, fragConn := runTLS13HandshakeWithFragment(t, cfg, []int{60})
		require.GreaterOrEqual(t, len(writes), 2)

		var stream []byte
		for _, w := range writes {
			stream = append(stream, w...)
		}
		payloads, trailing := parseTLSRecordStream(t, stream)
		require.Empty(t, trailing)
		require.Len(t, payloads, 1)
		require.True(t, fragConn.WriterReplaceable())
	})

	t.Run("maxSplit 3 across 2 writes yields 3 TLS records", func(t *testing.T) {
		cfg, err := fragment.NewConfig(fragment.Option{
			Packets:  "tlshello",
			Lengths:  []string{"5"},
			MaxSplit: "3",
		})
		require.NoError(t, err)

		writes, fragConn := runTLS13HandshakeWithFragment(t, cfg, []int{40})
		require.GreaterOrEqual(t, len(writes), 4)

		var stream []byte
		for _, w := range writes {
			stream = append(stream, w...)
		}
		payloads, trailing := parseTLSRecordStream(t, stream)
		require.Empty(t, trailing)
		require.Len(t, payloads, 3)
		require.Equal(t, 5, len(payloads[0]))
		require.Equal(t, 5, len(payloads[1]))
		require.True(t, fragConn.WriterReplaceable())
	})

	t.Run("maxSplit 1 deterministic streaming payload plus trailing", func(t *testing.T) {
		cfg, err := fragment.NewConfig(fragment.Option{
			Packets:  "tlshello",
			Lengths:  []string{"4"},
			MaxSplit: "1",
		})
		require.NoError(t, err)

		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		wire := &recordWireConn{Conn: clientRaw}
		wrapped := cfg.WrapConn(wire).(*fragment.Conn)

		go func() {
			_, _ = io.Copy(io.Discard, serverRaw)
		}()

		helloPayload := make([]byte, 30)
		helloPayload[0] = 0x01
		helloPayload[3] = 26
		for i := 4; i < len(helloPayload); i++ {
			helloPayload[i] = byte('a' + (i % 26))
		}
		hdr := []byte{0x16, 0x03, 0x01, 0x00, 30}
		part1 := append(bytes.Clone(hdr), helloPayload[:15]...)
		part2 := append(bytes.Clone(helloPayload[15:]), []byte("TAIL")...)

		n, err := wrapped.Write(part1)
		require.NoError(t, err)
		require.Equal(t, len(part1), n)
		require.True(t, wrapped.WriterReplaceable())

		n, err = wrapped.Write(part2)
		require.NoError(t, err)
		require.Equal(t, len(part2), n)

		var stream []byte
		for _, w := range wire.allWrites() {
			stream = append(stream, w...)
		}
		payloads, trailing := parseTLSRecordStream(t, stream)
		require.Len(t, payloads, 1)
		require.Equal(t, helloPayload, payloads[0])
		require.Equal(t, []byte("TAIL"), trailing)
	})
}

func TestTLSHelloDelayTiming(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets:  "tlshello",
		Lengths:  []string{"5"},
		Delays:   []string{"15-20"},
		MaxSplit: "3",
	})
	require.NoError(t, err)

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	go func() {
		_, _ = io.Copy(io.Discard, serverRaw)
	}()

	wrapped := cfg.WrapConn(clientRaw)
	record := make([]byte, 5+30)
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x01
	binary.BigEndian.PutUint16(record[3:5], 30)
	record[5] = 0x01

	start := time.Now()
	n, err := wrapped.Write(record)
	elapsed := time.Since(start)

	require.NoError(t, err)
	require.Equal(t, len(record), n)
	// 3 chunks -> exactly 2 inter-chunk delays of >= 15ms each, no sleep after last chunk.
	require.GreaterOrEqual(t, elapsed, 30*time.Millisecond)
}

func TestTLSHelloCoalescedTrailingBytesAndExactReassembly(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets: "tlshello",
		Lengths: []string{"4"},
	})
	require.NoError(t, err)

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	wire := &recordWireConn{Conn: clientRaw}
	wrapped := cfg.WrapConn(wire).(*fragment.Conn)

	go func() {
		_, _ = io.Copy(io.Discard, serverRaw)
	}()

	helloPayload := []byte{0x01, 0x00, 0x00, 0x06, 'a', 'b', 'c', 'd', 'e', 'f'}
	trailing := []byte("TRAILING-APP-DATA")

	pkt := make([]byte, 5+len(helloPayload)+len(trailing))
	pkt[0] = 0x16
	pkt[1] = 0x03
	pkt[2] = 0x01
	binary.BigEndian.PutUint16(pkt[3:5], uint16(len(helloPayload)))
	copy(pkt[5:], helloPayload)
	copy(pkt[5+len(helloPayload):], trailing)

	n, err := wrapped.Write(pkt)
	require.NoError(t, err)
	require.Equal(t, len(pkt), n)
	require.True(t, wrapped.WriterReplaceable())

	writes := wire.allWrites()
	require.Len(t, writes, 4) // 4 + 4 + 2 byte TLS records, plus 1 trailing write
	payloads := parseTLSRecordsPerWrite(t, writes[:3])
	var reassembled []byte
	for _, p := range payloads {
		reassembled = append(reassembled, p...)
	}
	require.Equal(t, helloPayload, reassembled)
	require.Equal(t, trailing, writes[3])
}

func TestTLSHelloShortNonTLSNoDeadlock(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets: "tlshello",
		Lengths: []string{"3"},
	})
	require.NoError(t, err)

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	wrapped := cfg.WrapConn(clientRaw).(*fragment.Conn)

	serverErr := make(chan error, 1)
	go func() {
		b := make([]byte, 1)
		if _, rErr := io.ReadFull(serverRaw, b); rErr != nil {
			serverErr <- rErr
			return
		}
		if b[0] != 0x16 {
			serverErr <- os.ErrInvalid
			return
		}
		_, wErr := serverRaw.Write([]byte("ACK"))
		serverErr <- wErr
	}()

	require.NoError(t, wrapped.SetDeadline(time.Now().Add(time.Second)))
	n, err := wrapped.Write([]byte{0x16})
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.True(t, wrapped.WriterReplaceable())

	reply := make([]byte, 3)
	_, err = io.ReadFull(wrapped, reply)
	require.NoError(t, err)
	require.Equal(t, []byte("ACK"), reply)
	require.NoError(t, <-serverErr)
}

func TestTLSHelloNonTLSTrafficPassthrough(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets: "tlshello",
		Lengths: []string{"3"},
	})
	require.NoError(t, err)

	cases := []struct {
		name   string
		chunks [][]byte
	}{
		{
			name:   "HTTP GET",
			chunks: [][]byte{[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")},
		},
		{
			name:   "short 2-byte non-TLS",
			chunks: [][]byte{[]byte("HI")},
		},
		{
			name:   "ServerHello not ClientHello",
			chunks: [][]byte{{0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0xaa, 0xbb}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()

			wire := &recordWireConn{Conn: clientRaw}
			wrapped := cfg.WrapConn(wire).(*fragment.Conn)

			received := make(chan []byte, 1)
			go func() {
				b, _ := io.ReadAll(serverRaw)
				received <- b
			}()

			var expected []byte
			for _, c := range tc.chunks {
				expected = append(expected, c...)
				n, err := wrapped.Write(c)
				require.NoError(t, err)
				require.Equal(t, len(c), n)
			}
			require.NoError(t, wrapped.Close())

			got := <-received
			require.Equal(t, expected, got)
			require.True(t, wrapped.WriterReplaceable())
			require.False(t, wrapped.WriterPossiblyReplaceable())
		})
	}
}

type scriptWriteAction struct {
	n   int
	err error
}

type scriptedConn struct {
	net.Conn
	mu      sync.Mutex
	writes  [][]byte
	actions []scriptWriteAction
	idx     int
}

func (s *scriptedConn) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var act scriptWriteAction
	if s.idx < len(s.actions) {
		act = s.actions[s.idx]
	} else {
		act = scriptWriteAction{n: len(b), err: nil}
	}
	s.idx++

	if act.n > len(b) {
		act.n = len(b)
	}
	if act.n > 0 {
		s.writes = append(s.writes, bytes.Clone(b[:act.n]))
	}
	return act.n, act.err
}

func (s *scriptedConn) writeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.writes)
}

func (s *scriptedConn) streamBytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []byte
	for _, w := range s.writes {
		out = append(out, w...)
	}
	return out
}

func TestTLSHelloPartialRecordWritePoisonsStream(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets: "tlshello",
		Lengths: []string{"5"},
	})
	require.NoError(t, err)

	helloPayload := []byte{0x01, 0x00, 0x00, 0x08, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'}
	pkt := make([]byte, 5+len(helloPayload))
	pkt[0] = 0x16
	pkt[1] = 0x03
	pkt[2] = 0x01
	binary.BigEndian.PutUint16(pkt[3:5], uint16(len(helloPayload)))
	copy(pkt[5:], helloPayload)

	t.Run("partial write poisons conn and blocks retry", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		// Record 1 succeeds (5+5=10 bytes), Record 2 fails mid-record after writing 3 wire bytes.
		sc := &scriptedConn{
			Conn: clientRaw,
			actions: []scriptWriteAction{
				{n: 10, err: nil},
				{n: 3, err: os.ErrDeadlineExceeded},
			},
		}
		wrapped := cfg.WrapConn(sc).(*fragment.Conn)

		n, wErr := wrapped.Write(pkt)
		require.ErrorIs(t, wErr, os.ErrDeadlineExceeded)
		require.Equal(t, 10, n)
		require.False(t, wrapped.WriterReplaceable())
		require.False(t, wrapped.WriterPossiblyReplaceable())
		writesBeforeRetry := sc.writeCount()

		// Retry must fail immediately and never emit a second TLS record header onto the wire.
		n2, rErr := wrapped.Write(pkt[n:])
		require.ErrorIs(t, rErr, os.ErrDeadlineExceeded)
		require.Equal(t, 0, n2)
		require.Equal(t, writesBeforeRetry, sc.writeCount())
	})

	t.Run("clean zero-byte failure on first record allows retry", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		sc := &scriptedConn{
			Conn: clientRaw,
			actions: []scriptWriteAction{
				{n: 0, err: os.ErrDeadlineExceeded},
			},
		}
		wrapped := cfg.WrapConn(sc).(*fragment.Conn)

		n, wErr := wrapped.Write(pkt)
		require.ErrorIs(t, wErr, os.ErrDeadlineExceeded)
		require.Equal(t, 0, n)

		n2, rErr := wrapped.Write(pkt)
		require.NoError(t, rErr)
		require.Equal(t, len(pkt), n2)
		require.True(t, wrapped.WriterReplaceable())

		payloads, trailing := parseTLSRecordStream(t, sc.streamBytes())
		require.Empty(t, trailing)
		var reassembled []byte
		for _, p := range payloads {
			reassembled = append(reassembled, p...)
		}
		require.Equal(t, helloPayload, reassembled)
	})

	t.Run("clean zero-byte failure on second record allows retrying remaining bytes", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		sc := &scriptedConn{
			Conn: clientRaw,
			actions: []scriptWriteAction{
				{n: 10, err: nil}, // Record 1 (5 header + 5 payload) succeeds
				{n: 0, err: os.ErrDeadlineExceeded},
			},
		}
		wrapped := cfg.WrapConn(sc).(*fragment.Conn)

		n, wErr := wrapped.Write(pkt)
		require.ErrorIs(t, wErr, os.ErrDeadlineExceeded)
		require.Equal(t, 10, n)

		n2, rErr := wrapped.Write(pkt[n:])
		require.NoError(t, rErr)
		require.Equal(t, len(pkt)-n, n2)
		require.True(t, wrapped.WriterReplaceable())

		payloads, trailing := parseTLSRecordStream(t, sc.streamBytes())
		require.Empty(t, trailing)
		var reassembled []byte
		for _, p := range payloads {
			reassembled = append(reassembled, p...)
		}
		require.Equal(t, helloPayload, reassembled)
	})
}

func TestOmittedPacketsSplitsAllWrites(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Lengths: []string{"3"},
	})
	require.NoError(t, err)

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	wire := &recordWireConn{Conn: clientRaw}
	wrapped := cfg.WrapConn(wire).(*fragment.Conn)

	go func() {
		_, _ = io.Copy(io.Discard, serverRaw)
	}()

	for _, msg := range [][]byte{[]byte("ABCDEF"), []byte("12345")} {
		n, wErr := wrapped.Write(msg)
		require.NoError(t, wErr)
		require.Equal(t, len(msg), n)
		require.False(t, wrapped.WriterReplaceable())
		require.True(t, wrapped.WriterPossiblyReplaceable())
	}

	require.Equal(t, [][]byte{
		[]byte("ABC"), []byte("DEF"),
		[]byte("123"), []byte("45"),
	}, wire.allWrites())
}

func TestSingularLengthAndDelayFallback(t *testing.T) {
	t.Run("singular fallback applied", func(t *testing.T) {
		cfg, err := fragment.NewConfig(fragment.Option{
			Packets: "1",
			Length:  "3",
			Delay:   "12",
		})
		require.NoError(t, err)

		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		wire := &recordWireConn{Conn: clientRaw}
		wrapped := cfg.WrapConn(wire)

		go func() {
			_, _ = io.Copy(io.Discard, serverRaw)
		}()

		start := time.Now()
		n, wErr := wrapped.Write([]byte("ABCDEF"))
		elapsed := time.Since(start)
		require.NoError(t, wErr)
		require.Equal(t, 6, n)
		require.GreaterOrEqual(t, elapsed, 12*time.Millisecond)
		require.Equal(t, [][]byte{[]byte("ABC"), []byte("DEF")}, wire.allWrites())
	})

	t.Run("plural takes precedence over singular", func(t *testing.T) {
		cfg, err := fragment.NewConfig(fragment.Option{
			Packets: "1",
			Length:  "2",
			Lengths: []string{"5"},
			Delay:   "5000",
			Delays:  []string{"0"},
		})
		require.NoError(t, err)

		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		wire := &recordWireConn{Conn: clientRaw}
		wrapped := cfg.WrapConn(wire)

		go func() {
			_, _ = io.Copy(io.Discard, serverRaw)
		}()

		start := time.Now()
		n, wErr := wrapped.Write([]byte("ABCDEFG"))
		elapsed := time.Since(start)
		require.NoError(t, wErr)
		require.Equal(t, 7, n)
		require.Less(t, elapsed, 200*time.Millisecond)
		require.Equal(t, [][]byte{[]byte("ABCDE"), []byte("FG")}, wire.allWrites())
	})
}

func TestNumericPacketsMode(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets:  "2-3",
		Lengths:  []string{"3", "4"},
		Delays:   []string{"5"},
		MaxSplit: "3",
	})
	require.NoError(t, err)

	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	wire := &recordWireConn{Conn: clientRaw}
	wrapped := cfg.WrapConn(wire).(*fragment.Conn)

	go func() {
		_, _ = io.Copy(io.Discard, serverRaw)
	}()

	// Packet 1 (< packetsFrom=2): passed through untouched
	p1 := []byte("PACKET-ONE")
	n, err := wrapped.Write(p1)
	require.NoError(t, err)
	require.Equal(t, len(p1), n)
	require.False(t, wrapped.WriterReplaceable())

	// Packet 2 (within [2,3]): split into raw TCP chunks [3, 4, remainder]
	p2 := []byte("ABCDEFGHIJKL") // 12 bytes -> 3 + 4 + 5
	start := time.Now()
	n, err = wrapped.Write(p2)
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.Equal(t, len(p2), n)
	require.GreaterOrEqual(t, elapsed, 10*time.Millisecond)
	require.False(t, wrapped.WriterReplaceable())

	// Packet 3 (== packetsTo=3): split and then mark done
	p3 := []byte("0123456789") // 10 bytes -> 3 + 4 + 3
	n, err = wrapped.Write(p3)
	require.NoError(t, err)
	require.Equal(t, len(p3), n)
	require.True(t, wrapped.WriterReplaceable())
	require.False(t, wrapped.WriterPossiblyReplaceable())

	// Packet 4 (> packetsTo): passthrough
	p4 := []byte("AFTER-DONE")
	n, err = wrapped.Write(p4)
	require.NoError(t, err)
	require.Equal(t, len(p4), n)

	writes := wire.allWrites()
	require.Equal(t, [][]byte{
		p1,
		[]byte("ABC"), []byte("DEFG"), []byte("HIJKL"),
		[]byte("012"), []byte("3456"), []byte("789"),
		p4,
	}, writes)
}

func TestSetWriteDeadlineInterruptsDelay(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets: "1",
		Lengths: []string{"2"},
		Delays:  []string{"5000"},
	})
	require.NoError(t, err)

	t.Run("SetWriteDeadline before Write", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		go func() {
			_, _ = io.Copy(io.Discard, serverRaw)
		}()

		wrapped := cfg.WrapConn(clientRaw)
		require.NoError(t, wrapped.SetWriteDeadline(time.Now().Add(30*time.Millisecond)))

		start := time.Now()
		n, wErr := wrapped.Write([]byte("ABCDEF"))
		require.ErrorIs(t, wErr, os.ErrDeadlineExceeded)
		require.Equal(t, 2, n)
		require.Less(t, time.Since(start), 200*time.Millisecond)
	})

	t.Run("SetWriteDeadline shortened mid-delay", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		go func() {
			_, _ = io.Copy(io.Discard, serverRaw)
		}()

		wrapped := cfg.WrapConn(clientRaw)
		require.NoError(t, wrapped.SetWriteDeadline(time.Now().Add(10*time.Second)))

		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			_, wErr := wrapped.Write([]byte("ABCDEF"))
			errCh <- wErr
		}()

		time.Sleep(20 * time.Millisecond)
		require.NoError(t, wrapped.SetWriteDeadline(time.Now().Add(30*time.Millisecond)))

		wErr := <-errCh
		require.ErrorIs(t, wErr, os.ErrDeadlineExceeded)
		require.Less(t, time.Since(start), 250*time.Millisecond)
	})

	t.Run("SetDeadline mid-delay", func(t *testing.T) {
		clientRaw, serverRaw := net.Pipe()
		defer clientRaw.Close()
		defer serverRaw.Close()

		go func() {
			_, _ = io.Copy(io.Discard, serverRaw)
		}()

		wrapped := cfg.WrapConn(clientRaw)
		errCh := make(chan error, 1)
		start := time.Now()
		go func() {
			_, wErr := wrapped.Write([]byte("ABCDEF"))
			errCh <- wErr
		}()

		time.Sleep(20 * time.Millisecond)
		require.NoError(t, wrapped.SetDeadline(time.Now().Add(30*time.Millisecond)))

		wErr := <-errCh
		require.ErrorIs(t, wErr, os.ErrDeadlineExceeded)
		require.Less(t, time.Since(start), 250*time.Millisecond)
	})
}

func TestCloseUnblocksDelayImmediately(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets: "1",
		Lengths: []string{"2"},
		Delays:  []string{"5000"},
	})
	require.NoError(t, err)

	clientRaw, serverRaw := net.Pipe()
	defer serverRaw.Close()

	go func() {
		_, _ = io.Copy(io.Discard, serverRaw)
	}()

	wrapped := cfg.WrapConn(clientRaw)

	errCh := make(chan error, 1)
	start := time.Now()
	go func() {
		_, writeErr := wrapped.Write([]byte("ABCDEF"))
		errCh <- writeErr
	}()

	time.Sleep(20 * time.Millisecond)
	require.NoError(t, wrapped.Close())

	writeErr := <-errCh
	require.ErrorIs(t, writeErr, net.ErrClosed)
	require.Less(t, time.Since(start), 200*time.Millisecond)
}

type closeWriteSpyConn struct {
	net.Conn
	closeWriteCalled atomic.Bool
}

func (c *closeWriteSpyConn) CloseWrite() error {
	c.closeWriteCalled.Store(true)
	return c.Conn.Close()
}

func TestCloseWriteDelegatesToUnderlyingConn(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets: "tlshello",
		Lengths: []string{"3"},
	})
	require.NoError(t, err)

	clientRaw, serverRaw := net.Pipe()
	defer serverRaw.Close()

	spy := &closeWriteSpyConn{Conn: clientRaw}
	wrapped := cfg.WrapConn(spy).(*fragment.Conn)

	require.NoError(t, wrapped.CloseWrite())
	require.True(t, spy.closeWriteCalled.Load())
	require.True(t, wrapped.WriterReplaceable())
}

type blockingTailConn struct {
	net.Conn
	mu            sync.Mutex
	writes        [][]byte
	tailEntered   chan struct{}
	releaseTail   chan struct{}
	tailEnterOnce sync.Once
}

func (b *blockingTailConn) Write(p []byte) (int, error) {
	if bytes.Equal(p, []byte("TAIL")) {
		b.tailEnterOnce.Do(func() {
			close(b.tailEntered)
		})
		<-b.releaseTail
	}
	b.mu.Lock()
	b.writes = append(b.writes, bytes.Clone(p))
	b.mu.Unlock()
	return b.Conn.Write(p)
}

func (b *blockingTailConn) snapshotWrites() [][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([][]byte, len(b.writes))
	copy(out, b.writes)
	return out
}

func TestTLSHelloTrailingWriteOrderingUnderConcurrentWrite(t *testing.T) {
	cases := []struct {
		name            string
		maxSplit        string
		wantRecordCount int
	}{
		{
			name:            "maxSplit 1",
			maxSplit:        "1",
			wantRecordCount: 1,
		},
		{
			name:            "unlimited maxSplit",
			maxSplit:        "",
			wantRecordCount: 3, // 10-byte payload split as 4 + 4 + 2
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := fragment.NewConfig(fragment.Option{
				Packets:  "tlshello",
				Lengths:  []string{"4"},
				MaxSplit: tc.maxSplit,
			})
			require.NoError(t, err)

			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()

			go func() {
				_, _ = io.Copy(io.Discard, serverRaw)
			}()

			bc := &blockingTailConn{
				Conn:        clientRaw,
				tailEntered: make(chan struct{}),
				releaseTail: make(chan struct{}),
			}
			wrapped := cfg.WrapConn(bc).(*fragment.Conn)

			helloPayload := []byte{0x01, 0x00, 0x00, 0x06, 'a', 'b', 'c', 'd', 'e', 'f'}
			tail := []byte("TAIL")
			concurrentB := []byte("CONCURRENT-B")

			pkt := make([]byte, 5+len(helloPayload)+len(tail))
			pkt[0] = 0x16
			pkt[1] = 0x03
			pkt[2] = 0x01
			binary.BigEndian.PutUint16(pkt[3:5], uint16(len(helloPayload)))
			copy(pkt[5:], helloPayload)
			copy(pkt[5+len(helloPayload):], tail)

			errA := make(chan error, 1)
			go func() {
				_, wErr := wrapped.Write(pkt)
				errA <- wErr
			}()

			<-bc.tailEntered
			// done must NOT be published before trailing TAIL is written.
			require.False(t, wrapped.WriterReplaceable())
			require.True(t, wrapped.WriterPossiblyReplaceable())
			writesBeforeB := len(bc.snapshotWrites())

			errB := make(chan error, 1)
			go func() {
				_, wErr := wrapped.Write(concurrentB)
				errB <- wErr
			}()

			time.Sleep(20 * time.Millisecond)
			require.Equal(t, writesBeforeB, len(bc.snapshotWrites()), "concurrent Write overtook trailing bytes")

			close(bc.releaseTail)
			require.NoError(t, <-errA)
			require.NoError(t, <-errB)
			require.True(t, wrapped.WriterReplaceable())

			writes := bc.snapshotWrites()
			require.Len(t, writes, tc.wantRecordCount+2)
			require.Equal(t, tail, writes[len(writes)-2])
			require.Equal(t, concurrentB, writes[len(writes)-1])

			payloads := parseTLSRecordsPerWrite(t, writes[:len(writes)-2])
			require.Len(t, payloads, tc.wantRecordCount)
			var reassembled []byte
			for _, p := range payloads {
				reassembled = append(reassembled, p...)
			}
			require.Equal(t, helloPayload, reassembled)
		})
	}
}

type deadlineSpyConn struct {
	net.Conn
	mu                sync.Mutex
	lastWriteDeadline time.Time
}

func (d *deadlineSpyConn) SetWriteDeadline(t time.Time) error {
	runtime.Gosched()
	d.mu.Lock()
	d.lastWriteDeadline = t
	d.mu.Unlock()
	return d.Conn.SetWriteDeadline(t)
}

func (d *deadlineSpyConn) SetDeadline(t time.Time) error {
	runtime.Gosched()
	d.mu.Lock()
	d.lastWriteDeadline = t
	d.mu.Unlock()
	return d.Conn.SetDeadline(t)
}

func (d *deadlineSpyConn) deadline() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastWriteDeadline
}

func TestConcurrentSetWriteDeadlineStaysConsistent(t *testing.T) {
	cfg, err := fragment.NewConfig(fragment.Option{
		Packets: "1",
		Lengths: []string{"2"},
		Delays:  []string{"15"},
	})
	require.NoError(t, err)

	past := time.Now().Add(-time.Second)

	for round := 0; round < 12; round++ {
		clientRaw, serverRaw := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, serverRaw)
		}()

		spy := &deadlineSpyConn{Conn: clientRaw}
		wrapped := cfg.WrapConn(spy)

		var wg sync.WaitGroup
		startGate := make(chan struct{})
		for g := 0; g < 6; g++ {
			g := g
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startGate
				if (g+round)%2 == 0 {
					_ = wrapped.SetWriteDeadline(past)
				} else {
					_ = wrapped.SetDeadline(time.Time{})
				}
			}()
		}
		close(startGate)
		wg.Wait()

		finalDeadline := spy.deadline()
		start := time.Now()
		n, wErr := wrapped.Write([]byte("ABCDEF"))
		elapsed := time.Since(start)

		if finalDeadline.IsZero() {
			require.NoError(t, wErr, "round %d: underlying deadline was cleared so Write must succeed", round)
			require.Equal(t, 6, n)
			require.GreaterOrEqual(t, elapsed, 30*time.Millisecond)
		} else {
			require.ErrorIs(t, wErr, os.ErrDeadlineExceeded, "round %d: underlying deadline was expired so Write must time out", round)
			require.Less(t, elapsed, 200*time.Millisecond)
		}

		_ = wrapped.Close()
		_ = serverRaw.Close()
	}
}
