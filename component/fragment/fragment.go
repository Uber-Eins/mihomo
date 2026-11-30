package fragment

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/randv2"
)

const (
	tlsRecordHeaderLen          = 5
	tlsRecordTypeHandshake      = 0x16
	tlsVersionMajor             = 0x03
	tlsMaxMinorVersion          = 0x03
	tlsHandshakeTypeClientHello = 0x01
	tlsMaxPlaintext             = 1 << 14
)

const (
	tlsStateInitial uint8 = iota
	tlsStateStreaming
	tlsStateDone
)

var maxDelayMilliseconds = uint64(math.MaxInt64 / int64(time.Millisecond))

// Option configures TCP/TLS packet fragmentation inspired by Xray FinalMask fragment settings.
//
// Notes on intentional behavior:
//   - Omitting Packets splits every outgoing TCP write; set Packets to "tlshello" for TLS ClientHello
//     record splitting, or a 1-indexed range such as "1-3".
//   - Singular Length / Delay are used as fallbacks when Lengths / Delays are empty.
//   - Each TLS record fragment is written in its own underlying Write even when delay is 0, and
//     delays are only applied between consecutive fragments (not after the final fragment).
type Option struct {
	Packets  string
	Length   string
	Lengths  []string
	Delay    string
	Delays   []string
	MaxSplit string
}

type uint64Range struct {
	min uint64
	max uint64
}

func parseUint64Range(s string) (uint64Range, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return uint64Range{}, errors.New("empty range")
	}

	parts := strings.Split(s, "-")
	switch len(parts) {
	case 1:
		v, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 64)
		if err != nil {
			return uint64Range{}, fmt.Errorf("invalid range %q: %w", s, err)
		}
		return uint64Range{min: v, max: v}, nil
	case 2:
		minVal, err := strconv.ParseUint(strings.TrimSpace(parts[0]), 10, 64)
		if err != nil {
			return uint64Range{}, fmt.Errorf("invalid range %q: %w", s, err)
		}
		maxVal, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 64)
		if err != nil {
			return uint64Range{}, fmt.Errorf("invalid range %q: %w", s, err)
		}
		if minVal > maxVal {
			minVal, maxVal = maxVal, minVal
		}
		return uint64Range{min: minVal, max: maxVal}, nil
	default:
		return uint64Range{}, fmt.Errorf("invalid range %q", s)
	}
}

func (r uint64Range) roll() uint64 {
	if r.min >= r.max {
		return r.min
	}
	diff := r.max - r.min
	if diff == math.MaxUint64 {
		return randv2.Uint64()
	}
	return r.min + randv2.Uint64N(diff+1)
}

// Config is a validated fragmentation policy that can wrap outbound TCP connections.
type Config struct {
	modeTLS     bool
	packetsFrom uint64
	packetsTo   uint64
	lengths     []uint64Range
	delays      []uint64Range
	maxSplit    uint64Range
	hasMaxSplit bool
}

// NewConfig parses and validates fragmentation options.
func NewConfig(opt Option) (*Config, error) {
	cfg := &Config{}

	packets := strings.TrimSpace(opt.Packets)
	switch {
	case packets == "":
		// Match Xray FinalMask: omitted packets fragments every outgoing TCP write.
	case strings.EqualFold(packets, "tlshello"):
		cfg.modeTLS = true
	default:
		r, err := parseUint64Range(packets)
		if err != nil {
			return nil, fmt.Errorf("invalid packets %q: %w", opt.Packets, err)
		}
		if r.min < 1 {
			return nil, fmt.Errorf("invalid packets %q: must be >= 1", opt.Packets)
		}
		cfg.packetsFrom = r.min
		cfg.packetsTo = r.max
	}

	rawLengths := opt.Lengths
	if len(rawLengths) == 0 && strings.TrimSpace(opt.Length) != "" {
		rawLengths = []string{opt.Length}
	}
	if len(rawLengths) == 0 {
		return nil, errors.New("lengths is required")
	}
	cfg.lengths = make([]uint64Range, 0, len(rawLengths))
	for _, raw := range rawLengths {
		r, err := parseUint64Range(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid length %q: %w", raw, err)
		}
		if r.min < 1 {
			return nil, fmt.Errorf("invalid length %q: must be >= 1", raw)
		}
		cfg.lengths = append(cfg.lengths, r)
	}

	rawDelays := opt.Delays
	if len(rawDelays) == 0 && strings.TrimSpace(opt.Delay) != "" {
		rawDelays = []string{opt.Delay}
	}
	if len(rawDelays) > 0 {
		cfg.delays = make([]uint64Range, 0, len(rawDelays))
		for _, raw := range rawDelays {
			r, err := parseUint64Range(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid delay %q: %w", raw, err)
			}
			if r.max > maxDelayMilliseconds {
				return nil, fmt.Errorf("invalid delay %q: exceeds maximum duration", raw)
			}
			cfg.delays = append(cfg.delays, r)
		}
	}

	if maxSplit := strings.TrimSpace(opt.MaxSplit); maxSplit != "" {
		r, err := parseUint64Range(maxSplit)
		if err != nil {
			return nil, fmt.Errorf("invalid maxSplit %q: %w", opt.MaxSplit, err)
		}
		cfg.maxSplit = r
		cfg.hasMaxSplit = true
	}

	return cfg, nil
}

func (c *Config) rollLength(idx int) uint64 {
	if idx >= len(c.lengths) {
		idx = len(c.lengths) - 1
	}
	return c.lengths[idx].roll()
}

func (c *Config) rollDelay(idx int) time.Duration {
	if len(c.delays) == 0 {
		return 0
	}
	if idx >= len(c.delays) {
		idx = len(c.delays) - 1
	}
	return time.Duration(c.delays[idx].roll()) * time.Millisecond
}

func (c *Config) rollMaxSplit() uint64 {
	if !c.hasMaxSplit {
		return 0
	}
	return c.maxSplit.roll()
}

// WrapConn wraps conn with fragmentation behavior if cfg is non-nil.
func (c *Config) WrapConn(conn net.Conn) net.Conn {
	if c == nil || conn == nil {
		return conn
	}
	return &Conn{
		Conn:          conn,
		cfg:           c,
		closed:        make(chan struct{}),
		writeDeadline: makeWriteDeadline(),
	}
}

type writeDeadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel chan struct{}
}

func makeWriteDeadline() writeDeadline {
	return writeDeadline{cancel: make(chan struct{})}
}

func isClosedChan(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func (d *writeDeadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.timer != nil && !d.timer.Stop() {
		<-d.cancel
	}
	d.timer = nil

	closed := isClosedChan(d.cancel)
	if t.IsZero() {
		if closed {
			d.cancel = make(chan struct{})
		}
		return
	}

	if dur := time.Until(t); dur > 0 {
		if closed {
			d.cancel = make(chan struct{})
		}
		ch := d.cancel
		d.timer = time.AfterFunc(dur, func() {
			close(ch)
		})
		return
	}

	if !closed {
		close(d.cancel)
	}
}

func (d *writeDeadline) Wait() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cancel
}

// Conn intercepts initial writes to fragment TLS ClientHello records or raw TCP writes,
// then becomes transparent and replaceable for zero-copy relaying once complete.
type Conn struct {
	net.Conn
	cfg *Config

	mu             sync.Mutex
	done           atomic.Bool
	broken         atomic.Bool
	writeErr       error
	closeOnce      sync.Once
	closed         chan struct{}
	deadlineMu     sync.Mutex
	deadlineClosed bool
	writeDeadline  writeDeadline

	packetCount uint64

	tlsState     uint8
	tlsHeader    [3]byte
	tlsRemaining int
	tlsMaxSplit  uint64
	tlsSplits    uint64
	tlsChunkIdx  int
}

func (c *Conn) Upstream() any {
	return c.Conn
}

func (c *Conn) NetConn() net.Conn {
	return c.Conn
}

func (c *Conn) ReaderReplaceable() bool {
	return true
}

func (c *Conn) WriterReplaceable() bool {
	return c.done.Load() && !c.broken.Load()
}

func (c *Conn) WriterPossiblyReplaceable() bool {
	return !c.done.Load() && !c.broken.Load()
}

func (c *Conn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if !c.deadlineClosed {
		c.writeDeadline.Set(t)
	}
	return c.Conn.SetDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if !c.deadlineClosed {
		c.writeDeadline.Set(t)
	}
	return c.Conn.SetWriteDeadline(t)
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})
	c.deadlineMu.Lock()
	c.deadlineClosed = true
	c.writeDeadline.Set(time.Time{})
	c.deadlineMu.Unlock()
	return c.Conn.Close()
}

func (c *Conn) CloseWrite() error {
	c.mu.Lock()
	if !c.broken.Load() {
		c.tlsState = tlsStateDone
		c.done.Store(true)
	}
	c.mu.Unlock()

	var cur any = c.Conn
	for cur != nil {
		if cw, ok := cur.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
		switch w := cur.(type) {
		case interface{ Upstream() any }:
			cur = w.Upstream()
		case interface{ NetConn() net.Conn }:
			cur = w.NetConn()
		default:
			cur = nil
		}
	}
	return c.Close()
}

func (c *Conn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.done.Load() {
		return c.Conn.Write(b)
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.broken.Load() {
		return 0, c.writeErr
	}
	if c.done.Load() {
		return c.Conn.Write(b)
	}

	if c.cfg.modeTLS {
		return c.writeTLSHello(b)
	}
	return c.writePackets(b)
}

func (c *Conn) writeTLSHello(b []byte) (int, error) {
	switch c.tlsState {
	case tlsStateInitial:
		return c.writeTLSInitial(b)
	case tlsStateStreaming:
		return c.writeTLSStreaming(b)
	default:
		return c.Conn.Write(b)
	}
}

func (c *Conn) writeTLSInitial(b []byte) (int, error) {
	if len(b) < 6 {
		n, err := c.Conn.Write(b)
		c.tlsState = tlsStateDone
		c.done.Store(true)
		return n, err
	}
	recordLen := int(binary.BigEndian.Uint16(b[3:5]))
	if !isClientHelloHeader(b[0], b[1], b[2], recordLen, b[5]) {
		n, err := c.Conn.Write(b)
		c.tlsState = tlsStateDone
		c.done.Store(true)
		return n, err
	}

	c.startTLSStream(b[0], b[1], b[2], recordLen)

	payload := b[tlsRecordHeaderLen:]
	take := len(payload)
	if take > c.tlsRemaining {
		take = c.tlsRemaining
	}

	writtenPayload, err := c.writeTLSFragments(payload[:take])
	if err != nil {
		if writtenPayload == 0 {
			if !c.broken.Load() {
				c.tlsState = tlsStateInitial
			}
			return 0, err
		}
		n := tlsRecordHeaderLen + writtenPayload
		if n > len(b) {
			n = len(b)
		}
		return n, err
	}

	if c.tlsRemaining == 0 {
		if err := c.finishTLSRecord(b[tlsRecordHeaderLen+take:]); err != nil {
			return tlsRecordHeaderLen + take + err.written, err.err
		}
	} else if c.tlsState == tlsStateDone {
		c.done.Store(true)
	}
	return len(b), nil
}

func (c *Conn) writeTLSStreaming(b []byte) (int, error) {
	take := len(b)
	if take > c.tlsRemaining {
		take = c.tlsRemaining
	}

	writtenPayload, err := c.writeTLSFragments(b[:take])
	if err != nil {
		return writtenPayload, err
	}

	if c.tlsRemaining == 0 {
		if err := c.finishTLSRecord(b[take:]); err != nil {
			return take + err.written, err.err
		}
	} else if c.tlsState == tlsStateDone {
		c.done.Store(true)
	}
	return len(b), nil
}

type writeError struct {
	written int
	err     error
}

func (c *Conn) finishTLSRecord(trailing []byte) *writeError {
	defer func() {
		c.tlsState = tlsStateDone
		c.done.Store(true)
	}()
	if len(trailing) == 0 {
		return nil
	}
	tw, err := writeFull(c.Conn, trailing)
	if err != nil {
		return &writeError{written: tw, err: err}
	}
	return nil
}

func (c *Conn) startTLSStream(contentType, major, minor byte, recordLen int) {
	c.tlsHeader = [3]byte{contentType, major, minor}
	c.tlsRemaining = recordLen
	c.tlsMaxSplit = c.cfg.rollMaxSplit()
	c.tlsSplits = 0
	c.tlsChunkIdx = 0
	c.tlsState = tlsStateStreaming
}

func (c *Conn) nextChunkEnd(from, total int, splitCount, maxSplit uint64, chunkIdx int) int {
	if maxSplit > 0 && splitCount >= maxSplit {
		return total
	}
	chunkLen := c.cfg.rollLength(chunkIdx)
	rem := total - from
	if chunkLen >= uint64(rem) {
		return total
	}
	return from + int(chunkLen)
}

func (c *Conn) writeTLSFragments(payload []byte) (int, error) {
	for from := 0; from < len(payload); {
		nextSplit := c.tlsSplits + 1
		isFinalRecord := c.tlsMaxSplit > 0 && nextSplit >= c.tlsMaxSplit

		var to int
		var recordHeaderLen int
		if isFinalRecord {
			// Cap the entire remaining ClientHello into one final TLS record, even if
			// subsequent bytes arrive in later Write calls.
			to = len(payload)
			recordHeaderLen = c.tlsRemaining
		} else {
			to = c.nextChunkEnd(from, len(payload), nextSplit, c.tlsMaxSplit, c.tlsChunkIdx)
			recordHeaderLen = to - from
		}

		chunk := payload[from:to]
		rec := make([]byte, tlsRecordHeaderLen+len(chunk))
		rec[0] = c.tlsHeader[0]
		rec[1] = c.tlsHeader[1]
		rec[2] = c.tlsHeader[2]
		binary.BigEndian.PutUint16(rec[3:5], uint16(recordHeaderLen))
		copy(rec[tlsRecordHeaderLen:], chunk)

		nw, err := writeFull(c.Conn, rec)
		if err != nil {
			if nw > 0 {
				c.writeErr = fmt.Errorf("fragment: partial TLS record write: %w", err)
				c.broken.Store(true)
			}
			return from, err
		}

		c.tlsSplits = nextSplit
		c.tlsRemaining -= len(chunk)
		c.tlsChunkIdx++
		from = to

		if isFinalRecord {
			c.tlsState = tlsStateDone
			break
		}

		if c.tlsRemaining > 0 {
			if err := c.sleepDelay(c.tlsChunkIdx - 1); err != nil {
				return from, err
			}
		}
	}
	return len(payload), nil
}

func (c *Conn) writePackets(b []byte) (int, error) {
	nextCount := c.packetCount + 1
	if c.cfg.packetsFrom > 0 && nextCount < c.cfg.packetsFrom {
		n, err := c.Conn.Write(b)
		if n > 0 || err == nil {
			c.packetCount = nextCount
		}
		return n, err
	}

	maxSplit := c.cfg.rollMaxSplit()
	from := 0
	splitCount := uint64(0)
	chunkIdx := 0

	for from < len(b) {
		splitCount++
		to := c.nextChunkEnd(from, len(b), splitCount, maxSplit, chunkIdx)

		nw, err := writeFull(c.Conn, b[from:to])
		from += nw
		if err != nil {
			if from > 0 {
				c.packetCount = nextCount
				if c.cfg.packetsTo > 0 && c.packetCount >= c.cfg.packetsTo {
					c.done.Store(true)
				}
			}
			return from, err
		}

		chunkIdx++
		if from >= len(b) {
			break
		}
		if err := c.sleepDelay(chunkIdx - 1); err != nil {
			c.packetCount = nextCount
			if c.cfg.packetsTo > 0 && c.packetCount >= c.cfg.packetsTo {
				c.done.Store(true)
			}
			return from, err
		}
	}

	c.packetCount = nextCount
	if c.cfg.packetsTo > 0 && c.packetCount >= c.cfg.packetsTo {
		c.done.Store(true)
	}
	return len(b), nil
}

func (c *Conn) sleepDelay(idx int) error {
	d := c.cfg.rollDelay(idx)
	if d <= 0 {
		return nil
	}
	deadlineCh := c.writeDeadline.Wait()
	select {
	case <-c.closed:
		return net.ErrClosed
	case <-deadlineCh:
		return os.ErrDeadlineExceeded
	default:
	}

	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-c.closed:
		return net.ErrClosed
	case <-deadlineCh:
		return os.ErrDeadlineExceeded
	}
}

func isClientHelloHeader(contentType, major, minor byte, recordLen int, handshakeType byte) bool {
	return contentType == tlsRecordTypeHandshake &&
		major == tlsVersionMajor &&
		minor <= tlsMaxMinorVersion &&
		handshakeType == tlsHandshakeTypeClientHello &&
		recordLen > 0 &&
		recordLen <= tlsMaxPlaintext
}

func writeFull(w io.Writer, b []byte) (int, error) {
	written := 0
	for written < len(b) {
		n, err := w.Write(b[written:])
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}
