package adapter_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/fragment"
	"github.com/stretchr/testify/require"
)

func TestParseDirectWithFragmentOpts(t *testing.T) {
	t.Run("user yaml config with maxSplit", func(t *testing.T) {
		proxy, err := adapter.ParseProxy(map[string]any{
			"name":           "direct",
			"type":           "direct",
			"udp":            true,
			"ip-version":     "ipv4",
			"interface-name": "eth0",
			"routing-mark":   1234,
			"fragment-opts": map[string]any{
				"packets":  "tlshello",
				"lengths":  []any{"3-5", "6-8", "10-20"},
				"delays":   []any{"10-20"},
				"maxSplit": "3-6",
			},
		})
		require.NoError(t, err)
		require.NotNil(t, proxy)
		require.Equal(t, "direct", proxy.Name())
	})

	t.Run("kebab-case max-split", func(t *testing.T) {
		proxy, err := adapter.ParseProxy(map[string]any{
			"name": "direct-kebab",
			"type": "direct",
			"fragment-opts": map[string]any{
				"packets":   "tlshello",
				"lengths":   []string{"3-5", "6-8", "10-20"},
				"delays":    []string{"10-20"},
				"max-split": "3-6",
			},
		})
		require.NoError(t, err)
		require.NotNil(t, proxy)
	})

	t.Run("reject both max-split and maxSplit", func(t *testing.T) {
		_, err := adapter.ParseProxy(map[string]any{
			"name": "direct-both",
			"type": "direct",
			"fragment-opts": map[string]any{
				"packets":   "tlshello",
				"lengths":   []string{"3-5"},
				"max-split": "3",
				"maxSplit":  "4",
			},
		})
		require.Error(t, err)
	})

	t.Run("reject missing lengths", func(t *testing.T) {
		_, err := adapter.ParseProxy(map[string]any{
			"name": "direct-invalid",
			"type": "direct",
			"fragment-opts": map[string]any{
				"packets": "tlshello",
			},
		})
		require.Error(t, err)
	})

	t.Run("singular length and delay with omitted packets", func(t *testing.T) {
		proxy, err := adapter.ParseProxy(map[string]any{
			"name": "direct-singular",
			"type": "direct",
			"fragment-opts": map[string]any{
				"length": "5-10",
				"delay":  "10-20",
			},
		})
		require.NoError(t, err)
		require.NotNil(t, proxy)
	})

	t.Run("plain direct without fragment-opts", func(t *testing.T) {
		proxy, err := adapter.ParseProxy(map[string]any{
			"name": "direct-plain",
			"type": "direct",
		})
		require.NoError(t, err)
		require.NotNil(t, proxy)
	})
}

type spyWireConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (s *spyWireConn) Write(b []byte) (int, error) {
	cp := bytes.Clone(b)
	s.mu.Lock()
	s.writes = append(s.writes, cp)
	s.mu.Unlock()
	return s.Conn.Write(b)
}

func (s *spyWireConn) snapshotWrites() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.writes))
	copy(out, s.writes)
	return out
}

func TestRelayHonorsFragmentConnBeforeZeroCopy(t *testing.T) {
	fragCfg, err := fragment.NewConfig(fragment.Option{
		Packets:  "tlshello",
		Lengths:  []string{"3-5", "6-8", "10-20"},
		Delays:   []string{"1"},
		MaxSplit: "3-6",
	})
	require.NoError(t, err)

	inboundClient, inboundServer := net.Pipe()
	outboundClient, outboundServer := net.Pipe()

	spy := &spyWireConn{Conn: outboundClient}
	wrappedOut := outbound.NewConn(fragCfg.WrapConn(spy), outbound.NewDirect())

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		N.Relay(inboundServer, wrappedOut)
	}()

	// Construct a valid TLS ClientHello record (48-byte handshake payload).
	helloPayload := make([]byte, 48)
	helloPayload[0] = 0x01
	helloPayload[1] = 0x00
	helloPayload[2] = 0x00
	helloPayload[3] = 44
	for i := 4; i < len(helloPayload); i++ {
		helloPayload[i] = byte('a' + (i % 26))
	}
	clientHelloRecord := make([]byte, 5+len(helloPayload))
	clientHelloRecord[0] = 0x16
	clientHelloRecord[1] = 0x03
	clientHelloRecord[2] = 0x01
	binary.BigEndian.PutUint16(clientHelloRecord[3:5], uint16(len(helloPayload)))
	copy(clientHelloRecord[5:], helloPayload)

	postData := []byte("POST-HANDSHAKE-DATA")

	serverDone := make(chan error, 1)
	var serverReceived []byte
	go func() {
		// Read all split TLS records until we have the full 48-byte ClientHello payload.
		var assembled []byte
		hdr := make([]byte, 5)
		for len(assembled) < len(helloPayload) {
			if _, rErr := io.ReadFull(outboundServer, hdr); rErr != nil {
				serverDone <- rErr
				return
			}
			recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
			body := make([]byte, recLen)
			if _, rErr := io.ReadFull(outboundServer, body); rErr != nil {
				serverDone <- rErr
				return
			}
			assembled = append(assembled, body...)
		}
		serverReceived = assembled

		if _, wErr := outboundServer.Write([]byte("OK")); wErr != nil {
			serverDone <- wErr
			return
		}

		tail := make([]byte, len(postData))
		if _, rErr := io.ReadFull(outboundServer, tail); rErr != nil {
			serverDone <- rErr
			return
		}
		serverReceived = append(serverReceived, tail...)
		_ = outboundServer.Close()
		serverDone <- nil
	}()

	_, err = inboundClient.Write(clientHelloRecord)
	require.NoError(t, err)

	ack := make([]byte, 2)
	_, err = io.ReadFull(inboundClient, ack)
	require.NoError(t, err)
	require.Equal(t, []byte("OK"), ack)

	_, err = inboundClient.Write(postData)
	require.NoError(t, err)
	_ = inboundClient.Close()

	require.NoError(t, <-serverDone)
	<-relayDone

	require.Equal(t, append(bytes.Clone(helloPayload), postData...), serverReceived)

	writes := spy.snapshotWrites()
	// Last write is postData; preceding writes are the split ClientHello TLS records.
	require.GreaterOrEqual(t, len(writes), 4)
	helloWrites := writes[:len(writes)-1]
	require.GreaterOrEqual(t, len(helloWrites), 3)
	require.LessOrEqual(t, len(helloWrites), 6)

	var reassembled []byte
	for _, rec := range helloWrites {
		require.GreaterOrEqual(t, len(rec), 6)
		require.Equal(t, byte(0x16), rec[0])
		require.Equal(t, byte(0x03), rec[1])
		require.Equal(t, byte(0x01), rec[2])
		recLen := int(binary.BigEndian.Uint16(rec[3:5]))
		require.Equal(t, len(rec)-5, recLen)
		reassembled = append(reassembled, rec[5:]...)
	}
	require.Equal(t, helloPayload, reassembled)
	require.Equal(t, postData, writes[len(writes)-1])
}
