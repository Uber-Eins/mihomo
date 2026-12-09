//go:build !no_tor

package outbound

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/textproto"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/cmd"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/cretz/bine/control"
)

const (
	torDefaultDataDir = "tor"
	torStartTimeout   = 30 * time.Second
	torStopTimeout    = 5 * time.Second
)

var errTorClosed = errors.New("Tor outbound closed")

// torDataDirOwners tracks the process and any startup reserving each directory.
var torDataDirOwners = struct {
	sync.Mutex
	m map[string]*torDataDirOwner
}{m: make(map[string]*torDataDirOwner)}

type torDataDirOwner struct {
	starting chan struct{}
	process  *torProcess
}

// Tor runs a tor child process on first use and dials through its SOCKS port.
// Tor's own connections to relays come back through a loopback SOCKS bridge
// and leave via this outbound's dialer, so dialer-proxy, interface-name and
// routing-mark apply to them and they are not captured by TUN.
type Tor struct {
	*Base
	option  TorOption
	exePath string
	dataDir string
	torrc   []*control.KeyVal

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	closed   bool
	process  *torProcess
	bridge   *torBridge
	starting *torStart
}

type torStart struct {
	done      chan struct{}
	socksAddr string
	err       error
}

type torProcess struct {
	cmd       *exec.Cmd
	dataDir   string
	socksAddr string
	done      chan struct{}
	waitErr   error
	stopOnce  sync.Once

	mu      sync.Mutex
	conn    net.Conn // the owning control connection
	stopped bool
}

func NewTor(option TorOption) (*Tor, error) {
	if option.ProviderName != "" {
		return nil, errors.New("Tor outbound is not allowed in proxy providers")
	}
	if option.UDP {
		return nil, errors.New("Tor does not support UDP")
	}
	torrc, err := parseTorrc(option.Torrc)
	if err != nil {
		return nil, err
	}
	exePath := option.ExecutablePath
	switch {
	case exePath == "":
		exePath = "tor"
	case filepath.Base(exePath) != exePath:
		exePath = C.Path.Resolve(exePath)
	}
	dataDir := option.DataDirectory
	if dataDir == "" {
		sum := sha256.Sum256([]byte(option.ProviderName + "\x00" + option.Name))
		dataDir = filepath.Join(torDefaultDataDir, hex.EncodeToString(sum[:6]))
	}
	dataDir = filepath.Clean(C.Path.Resolve(dataDir))
	if !C.Path.IsSafePath(dataDir) {
		return nil, C.Path.ErrNotSafePath(dataDir)
	}
	ctx, cancel := context.WithCancel(context.Background())
	outbound := &Tor{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Type:         C.Tor,
			ProviderName: option.ProviderName,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:  option,
		exePath: exePath,
		dataDir: dataDir,
		torrc:   torrc,
		ctx:     ctx,
		cancel:  cancel,
	}
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	return outbound, nil
}

// parseTorrc turns the torrc mapping into SETCONF entries. A list value sets
// the option once per item, as needed for repeated options such as Bridge.
func parseTorrc(options map[string]any) ([]*control.KeyVal, error) {
	keys := make([]string, 0, len(options))
	for key := range options {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var entries []*control.KeyVal
	for _, key := range keys {
		values, ok := options[key].([]any)
		if !ok {
			values = []any{options[key]}
		}
		for _, value := range values {
			switch v := value.(type) {
			case string, int, int64, uint64, float64:
				entries = append(entries, control.NewKeyVal(key, fmt.Sprint(v)))
			case bool:
				flag := "0"
				if v {
					flag = "1"
				}
				entries = append(entries, control.NewKeyVal(key, flag))
			default:
				return nil, fmt.Errorf("unsupported value for torrc option %s: %v", key, value)
			}
		}
	}
	return entries, nil
}

func (t *Tor) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	socksAddr, err := t.ensureStarted(ctx)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to tor SOCKS port: %w", err)
	}
	defer func() {
		safeConnClose(c, err)
	}()
	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, c)
		defer done(&err)
	}
	// Domains are passed to tor as-is, so they are resolved by the exit relay.
	if _, err = socks5.ClientHandshake(c, serializesSocksAddr(metadata), socks5.CmdConnect, nil); err != nil {
		return nil, err
	}
	return NewConn(c, t), nil
}

func (t *Tor) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Tor) ensureStarted(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return "", errTorClosed
	}
	p := t.process
	if p != nil {
		select {
		case <-p.done:
			t.process = nil
		default:
			t.mu.Unlock()
			return p.socksAddr, nil
		}
	}
	start := t.starting
	if start == nil {
		start = &torStart{done: make(chan struct{})}
		t.starting = start
		go t.start(start, t.bridge, p)
	}
	t.mu.Unlock()

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-t.ctx.Done():
		return "", errTorClosed
	case <-start.done:
		return start.socksAddr, start.err
	}
}

func (t *Tor) start(start *torStart, bridge *torBridge, previous *torProcess) {
	ctx, cancel := context.WithTimeout(t.ctx, torStartTimeout)
	defer cancel()
	if previous != nil {
		log.Warnln("[Tor](%s) tor exited (%v), restarting", t.Name(), previous.waitErr)
	}
	p, err := t.startProcess(ctx, bridge)
	t.mu.Lock()
	if t.closed {
		start.err = errTorClosed
	} else if err != nil {
		start.err = err
	} else {
		t.process = p
		start.socksAddr = p.socksAddr
		p = nil
	}
	t.starting = nil
	close(start.done)
	t.mu.Unlock()
	if p != nil {
		p.release()
	}
}

func reserveTorDataDir(ctx context.Context, dataDir string) (*torDataDirOwner, *torProcess, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		torDataDirOwners.Lock()
		owner := torDataDirOwners.m[dataDir]
		if owner == nil {
			owner = &torDataDirOwner{}
			torDataDirOwners.m[dataDir] = owner
		}
		wait := owner.starting
		if wait == nil {
			owner.starting = make(chan struct{})
			previous := owner.process
			torDataDirOwners.Unlock()
			return owner, previous, nil
		}
		torDataDirOwners.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
}

func (t *Tor) startProcess(ctx context.Context, bridge *torBridge) (*torProcess, error) {
	if bridge == nil {
		var err error
		bridge, err = newTorBridge(t.Name(), t.dialer)
		if err != nil {
			return nil, err
		}
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			_ = bridge.listener.Close()
			return nil, errTorClosed
		}
		t.bridge = bridge
		t.mu.Unlock()
	}

	owner, previous, err := reserveTorDataDir(ctx, t.dataDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		torDataDirOwners.Lock()
		close(owner.starting)
		owner.starting = nil
		if owner.process == nil {
			delete(torDataDirOwners.m, t.dataDir)
		}
		torDataDirOwners.Unlock()
	}()
	if previous != nil {
		log.Infoln("[Tor](%s) stopping the previous tor process using %s", t.Name(), t.dataDir)
		previous.release()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(t.dataDir, 0o700); err != nil {
		return nil, err
	}
	// Always pass a torrc so the system-wide one is not loaded. Users may
	// edit this file, e.g. for options that are awkward to write in YAML.
	torrcFile := filepath.Join(t.dataDir, "torrc")
	if _, err := os.Stat(torrcFile); errors.Is(err, os.ErrNotExist) {
		if err = os.WriteFile(torrcFile, nil, 0o600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	controlPortFile := filepath.Join(t.dataDir, "control-port")
	_ = os.Remove(controlPortFile)

	command := exec.Command(t.exePath,
		"-f", torrcFile,
		"--DataDirectory", t.dataDir,
		"--DisableNetwork", "1",
		"--SocksPort", "auto",
		"--ControlPort", "auto",
		"--ControlPortWriteToFile", controlPortFile,
		"--CookieAuthentication", "1",
		"--__OwningControllerProcess", strconv.Itoa(os.Getpid()),
	)
	logWriter := &torLogWriter{name: t.Name()}
	command.Stdout = logWriter
	command.Stderr = logWriter
	cmd.PrepareBackgroundCommand(command)
	log.Infoln("[Tor](%s) starting %s with data directory %s", t.Name(), t.exePath, t.dataDir)
	if err := command.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, fmt.Errorf("start tor: %w (install tor or set executable-path)", err)
		}
		return nil, fmt.Errorf("start tor: %w", err)
	}
	p := &torProcess{cmd: command, dataDir: t.dataDir, done: make(chan struct{})}
	go func() {
		p.waitErr = command.Wait()
		close(p.done)
	}()
	torDataDirOwners.Lock()
	owner.process = p
	torDataDirOwners.Unlock()

	if err := p.configure(ctx, controlPortFile, bridge, t.torrc); err != nil {
		_ = command.Process.Kill()
		p.release()
		return nil, err
	}
	log.Infoln("[Tor](%s) tor is running, SOCKS port %s", t.Name(), p.socksAddr)
	return p, nil
}

func (p *torProcess) configure(ctx context.Context, controlPortFile string, bridge *torBridge, torrc []*control.KeyVal) (err error) {
	controlAddr, err := p.waitControlPort(ctx, controlPortFile)
	if err != nil {
		return err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", controlAddr)
	if err != nil {
		return fmt.Errorf("connect to tor control port: %w", err)
	}
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		_ = conn.Close()
		return errTorClosed
	}
	p.conn = conn
	p.mu.Unlock()
	// Control commands take no context, so interrupt I/O on cancellation.
	done := N.SetupContextForConn(ctx, conn)
	defer done(&err)
	controller := control.NewConn(textproto.NewConn(conn))
	if err = controller.Authenticate(""); err != nil {
		return fmt.Errorf("authenticate to tor: %w", err)
	}
	// Tor exits as soon as this control connection closes, so it never
	// outlives mihomo, even after a crash.
	if err = controller.TakeOwnership(); err != nil {
		return fmt.Errorf("take ownership of tor: %w", err)
	}
	err = controller.SetConf(
		control.NewKeyVal("Socks5Proxy", bridge.listener.Addr().String()),
		control.NewKeyVal("Socks5ProxyUsername", bridge.user),
		control.NewKeyVal("Socks5ProxyPassword", bridge.pass),
	)
	if err != nil {
		return fmt.Errorf("set tor upstream proxy: %w", err)
	}
	if len(torrc) != 0 {
		if err = controller.SetConf(torrc...); err != nil {
			return fmt.Errorf("apply torrc: %w", err)
		}
	}
	if err = controller.SetConf(control.NewKeyVal("DisableNetwork", "0")); err != nil {
		return fmt.Errorf("enable tor network: %w", err)
	}
	info, err := controller.GetInfo("net/listeners/socks")
	if err != nil {
		return fmt.Errorf("get tor SOCKS port: %w", err)
	}
	if len(info) == 1 {
		if fields := strings.Fields(info[0].Val); len(fields) != 0 {
			p.socksAddr = strings.Trim(fields[0], `"`)
		}
	}
	if p.socksAddr == "" {
		return errors.New("tor reported no SOCKS port")
	}
	return ctx.Err()
}

func (p *torProcess) waitControlPort(ctx context.Context, file string) (string, error) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if content, err := os.ReadFile(file); err == nil {
			if line, _, ok := strings.Cut(string(content), "\n"); ok {
				if addr, ok := strings.CutPrefix(strings.TrimSpace(line), "PORT="); ok {
					return addr, nil
				}
			}
		}
		select {
		case <-p.done:
			return "", fmt.Errorf("tor exited during startup: %v", p.waitErr)
		case <-ctx.Done():
			return "", fmt.Errorf("wait for tor control port: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// release stops the process and frees its data directory.
func (p *torProcess) release() {
	p.stopOnce.Do(func() {
		p.mu.Lock()
		p.stopped = true
		conn := p.conn
		p.conn = nil
		p.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		} else {
			_ = p.cmd.Process.Kill()
		}
		select {
		case <-p.done:
		case <-time.After(torStopTimeout):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
		torDataDirOwners.Lock()
		if owner := torDataDirOwners.m[p.dataDir]; owner != nil && owner.process == p {
			owner.process = nil
			if owner.starting == nil {
				delete(torDataDirOwners.m, p.dataDir)
			}
		}
		torDataDirOwners.Unlock()
	})
}

func (t *Tor) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	p, bridge := t.process, t.bridge
	t.process, t.bridge = nil, nil
	t.mu.Unlock()

	t.cancel()
	if bridge != nil {
		_ = bridge.listener.Close()
	}
	if p != nil {
		// Close may run as a finalizer, so do not wait for tor to exit here.
		go p.release()
	}
	return nil
}

// torBridge is the loopback SOCKS5 server tor uses as Socks5Proxy.
type torBridge struct {
	listener net.Listener
	user     string
	pass     string
}

func newTorBridge(name string, dialer C.Dialer) (*torBridge, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen tor bridge: %w", err)
	}
	b := &torBridge{listener: listener, user: torRandomHex(), pass: torRandomHex()}
	authenticator := auth.NewAuthenticator([]auth.AuthUser{{User: b.user, Pass: b.pass}})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go torBridgeHandle(name, conn, authenticator, dialer)
		}
	}()
	return b, nil
}

func torBridgeHandle(name string, conn net.Conn, authenticator auth.Authenticator, dialer C.Dialer) {
	addr, command, _, err := socks5.ServerHandshake(conn, authenticator)
	if err != nil || command != socks5.CmdConnect {
		_ = conn.Close()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
	remote, err := dialer.DialContext(ctx, "tcp", addr.String())
	cancel()
	if err != nil {
		log.Debugln("[Tor](%s) relay connection to %s failed: %v", name, addr, err)
		_ = conn.Close()
		return
	}
	N.Relay(conn, remote)
}

func torRandomHex() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// torLogWriter forwards tor's console log lines, which look like
// "Dec 08 19:01:00.000 [notice] Bootstrapped 5% ...", to the mihomo log.
type torLogWriter struct {
	name string
	buf  []byte
}

func (w *torLogWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		w.logLine(strings.TrimSpace(string(w.buf[:i])))
		w.buf = w.buf[i+1:]
	}
	return len(p), nil
}

func (w *torLogWriter) logLine(line string) {
	if line == "" {
		return
	}
	level, message := "notice", line
	if start := strings.Index(line, " ["); start >= 0 {
		if end := strings.Index(line[start:], "] "); end >= 0 {
			level = line[start+2 : start+end]
			message = line[start+end+2:]
		}
	}
	switch level {
	case "err":
		log.Errorln("[Tor](%s) %s", w.name, message)
	case "warn":
		log.Warnln("[Tor](%s) %s", w.name, message)
	case "notice":
		log.Infoln("[Tor](%s) %s", w.name, message)
	default:
		log.Debugln("[Tor](%s) %s", w.name, message)
	}
}
