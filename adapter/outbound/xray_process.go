//go:build !no_xray

package outbound

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/cmd"
	"github.com/metacubex/mihomo/log"
)

const (
	xrayInbound      = "mihomo-in"
	xrayStartTimeout = 10 * time.Second
	xrayAPITimeout   = 10 * time.Second
)

var sharedXray = xrayManager{nodes: make(map[string]*xrayNode)}

type xrayManager struct {
	sync.Mutex
	updates    sync.Mutex // serializes batches and process shutdown, not dials
	nodes      map[string]*xrayNode
	process    *xrayProcess
	configured bool
	executable string
	pending    []*xrayNode
	draining   bool
}

type xrayNode struct {
	id         string
	key        string
	name       string
	refs       int
	generation uint64
	selected   uint64

	desired      *xraySpec
	registration xrayRegistration
	request      *xrayRequest
}

type xrayRegistration struct {
	spec   *xraySpec // nil until a complete registration has been published
	bridge *socksBridge
}

type xrayRequest struct {
	done chan struct{}
	err  error
}

type xrayChange struct {
	node  *xrayNode
	spec  *xraySpec // nil for removal
	state xrayRegistration
	err   error
}

type xrayProcess struct {
	executable string
	command    *exec.Cmd
	closed     chan struct{}
	waitErr    error
	api        string
	ss         netip.AddrPort
}

// ConfigureXraySideload applies the configuration only after a successful parse.
func ConfigureXraySideload(executable string) {
	executable = xrayExecutable(executable)
	m := &sharedXray
	// Hold updates first so a concurrent call cannot return before the old child is stopped.
	m.updates.Lock()
	defer m.updates.Unlock()
	var stop *xrayProcess
	m.Lock()
	m.configured, m.executable = true, executable
	if m.process != nil && m.process.executable != executable {
		stop = m.detach()
	}
	m.Unlock()
	stop.stop()
}

func (m *xrayManager) retain(id, key, name string) (*xrayNode, uint64) {
	m.Lock()
	defer m.Unlock()
	node := m.nodes[id]
	if node == nil {
		node = &xrayNode{id: id, key: key, name: name}
		m.nodes[id] = node
	}
	node.refs++
	node.generation++
	return node, node.generation
}

func (m *xrayManager) endpoint(ctx context.Context, v *xrayVless) (netip.AddrPort, error) {
	for {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
		m.Lock()
		node := v.node
		executable := v.spec.executable
		if v.closed || (m.configured && m.executable != executable) {
			m.Unlock()
			return netip.AddrPort{}, v.processUnavailable(errors.New("outbound was closed or superseded"))
		}
		// Parsing only retains a reference. Only a dial can select its
		// configuration, and a stale adapter cannot undo a newer selection.
		if v.generation > node.selected {
			if node.desired == nil {
				node.desired = v.spec
			} else if !node.desired.matches(v.spec) {
				log.Warnln("[Xray](%s) replacing registration with a different configuration", node.name)
				node.desired = v.spec
			}
			node.selected = v.generation
		}
		if node.desired.executable != executable {
			m.Unlock()
			return netip.AddrPort{}, v.processUnavailable(errors.New("outbound was superseded"))
		}
		p := m.process
		if p != nil && !p.exited() && node.request == nil && node.registration.spec == node.desired {
			m.Unlock()
			return p.ss, nil
		}
		request := m.enqueue(node)
		m.Unlock()
		select {
		case <-ctx.Done():
			return netip.AddrPort{}, ctx.Err()
		case <-request.done:
			if request.err != nil {
				return netip.AddrPort{}, v.processUnavailable(request.err)
			}
		}
	}
}

func (m *xrayManager) release(v *xrayVless) {
	m.Lock()
	defer m.Unlock()
	if v.closed {
		return
	}
	v.closed = true
	node := v.node
	node.refs--
	if node.refs != 0 || node.request != nil {
		return
	}
	if node.registration.spec == nil && (m.process == nil || len(m.nodes) > 1) {
		delete(m.nodes, node.id)
		return
	}
	// Adapter finalizers run serially; don't hold them up on each CLI removal.
	m.enqueue(node)
}

// enqueue is called with the state mutex held. One drainer takes all queued
// nodes at once; requests arriving during CLI calls go into the next batch.
func (m *xrayManager) enqueue(node *xrayNode) *xrayRequest {
	if node.request == nil {
		node.request = &xrayRequest{done: make(chan struct{})}
		m.pending = append(m.pending, node)
		if !m.draining {
			m.draining = true
			go m.drain()
		}
	}
	return node.request
}

func (m *xrayManager) drain() {
	for {
		m.updates.Lock()
		m.Lock()
		if len(m.pending) == 0 {
			m.draining = false
			m.Unlock()
			m.updates.Unlock()
			return
		}
		m.batch()
		m.updates.Unlock()
	}
}

// batch snapshots state with the mutex held, then runs all CLI calls unlocked.
func (m *xrayManager) batch() {
	executable := m.executable
	if !m.configured {
		if m.process != nil {
			executable = m.process.executable
		}
		for _, node := range m.pending {
			if node.refs != 0 && node.desired != nil {
				executable = node.desired.executable
				break
			}
		}
	}
	idle := true
	for _, node := range m.nodes {
		if node.refs != 0 {
			idle = false
			break
		}
	}
	if p := m.process; p != nil {
		if p.exited() {
			log.Warnln("[Xray] %s exited (%v)", p.executable, p.waitErr)
		} else if !idle && p.executable == executable {
			m.update(p)
			return
		}
	}
	stop := m.detach()
	m.Unlock()
	stop.stop()
	m.start(executable)
}

// update is entered under the state mutex. Keep installed nodes available
// until a CLI failure makes the process's registration state unknown.
func (m *xrayManager) update(p *xrayProcess) {
	changes := make([]*xrayChange, 0, len(m.pending))
	for _, node := range m.pending {
		changes = append(changes, node.change(p.executable))
	}
	m.pending = nil
	m.Unlock()

	if err := p.apply(changes); err != nil {
		log.Errorln("[Xray] update failed, restarting: %v", err)
		m.Lock()
		for _, change := range changes {
			if change.state.bridge != change.node.registration.bridge {
				change.state.clear()
			}
		}
		stop := m.detach()
		m.Unlock()
		stop.stop()
		m.start(p.executable)
		return
	}
	m.finish(p, changes)
}

func (n *xrayNode) change(executable string) *xrayChange {
	change := &xrayChange{node: n, state: n.registration}
	if n.refs != 0 && n.desired != nil {
		change.spec = n.desired
		if change.spec.executable != executable {
			change.err = errors.New("outbound was superseded")
		}
	}
	return change
}

// start takes a fresh snapshot: it restores every still-selected node and
// completes both the interrupted batch and any requests that have since queued.
func (m *xrayManager) start(executable string) {
	m.Lock()
	if m.configured {
		executable = m.executable
	}
	m.pending = nil
	var changes, selected []*xrayChange
	for _, node := range m.nodes {
		change := node.change(executable)
		if change.spec != nil && change.err == nil {
			selected = append(selected, change)
			if node.request == nil {
				node.request = &xrayRequest{done: make(chan struct{})}
			}
		}
		if node.request != nil {
			changes = append(changes, change)
		}
	}
	m.Unlock()

	var p *xrayProcess
	if len(selected) != 0 {
		var err error
		p, err = startXray(executable)
		if err == nil {
			err = p.apply(selected)
		}
		if err != nil {
			p.stop()
			p = nil
			err = fmt.Errorf("start %s: %w", executable, err)
			log.Errorln("[Xray] %v", err)
			for _, change := range selected {
				change.state.clear()
				change.err = err
			}
		}
	}
	m.finish(p, changes)
}

func (m *xrayManager) finish(p *xrayProcess, changes []*xrayChange) {
	m.Lock()
	m.process = p
	for _, change := range changes {
		node := change.node
		if node.registration.bridge != change.state.bridge {
			node.registration.clear()
		}
		node.registration = change.state
		if change.err != nil {
			log.Errorln("[Xray](%s) %v", node.name, change.err)
		}
		node.request.err = change.err
		close(node.request.done)
		node.request = nil
		if node.refs == 0 {
			if change.state.spec == nil {
				delete(m.nodes, node.id)
			} else if change.spec != nil {
				// The last reference closed while this install was running.
				m.enqueue(node)
			}
		}
	}
	m.Unlock()
}

func (m *xrayManager) detach() *xrayProcess {
	p := m.process
	m.process = nil
	for _, node := range m.nodes {
		node.registration.clear()
	}
	return p
}

func (p *xrayProcess) exited() bool {
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

func (p *xrayProcess) stop() {
	if p != nil {
		_ = p.command.Process.Kill()
		<-p.closed
	}
}

func startXray(executable string) (*xrayProcess, error) {
	ss, api, err := xrayPorts()
	if err != nil {
		return nil, err
	}
	// Without an initial client Xray starts SS2022 in single-user mode.
	bootstrap := xrayJSON{"email": "bootstrap", "password": xraySSKey}
	config := xrayJSON{
		"log":       xrayJSON{"loglevel": "warning", "access": "none"},
		"api":       xrayJSON{"tag": "mihomo-api", "listen": api, "services": []string{"HandlerService", "RoutingService"}},
		"inbounds":  []xrayJSON{xraySSInbound(ss.Port(), []xrayJSON{bootstrap})},
		"outbounds": []xrayJSON{{"tag": "mihomo-reject", "protocol": "blackhole"}},
		"routing":   xrayRouting([]xrayJSON{}),
	}
	data, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	command := exec.Command(executable, "run", "-config", "stdin:")
	command.Stdin = bytes.NewReader(data)
	output := new(xrayLogWriter)
	command.Stdout, command.Stderr = output, output
	cmd.PrepareBackgroundCommand(command)
	log.Infoln("[Xray] starting %s", executable)
	if err := command.Start(); err != nil {
		return nil, err
	}
	process := &xrayProcess{executable: executable, command: command, closed: make(chan struct{}), api: api, ss: ss}
	go func() {
		process.waitErr = command.Wait()
		close(process.closed)
	}()
	// Wait for the API listener first: the CLI's gRPC client backs off for a
	// second if it connects too early.
	for deadline := time.Now().Add(xrayStartTimeout); ; {
		c, err := net.DialTimeout("tcp", api, time.Second)
		if err == nil {
			_ = c.Close()
			break
		}
		if process.exited() || time.Now().After(deadline) {
			process.stop()
			return nil, fmt.Errorf("API listener not ready: %w", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := process.changeUsers("rmu", "Removed", 1, nil, "-tag="+xrayInbound, "bootstrap"); err != nil {
		process.stop()
		return nil, err
	}
	return process, nil
}

func xrayPorts() (netip.AddrPort, string, error) {
	ss, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return netip.AddrPort{}, "", err
	}
	defer ss.Close()
	addr := ss.Addr().(*net.TCPAddr).AddrPort()
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return netip.AddrPort{}, "", err
	}
	defer udp.Close()
	api, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return netip.AddrPort{}, "", err
	}
	defer api.Close()
	return addr, api.Addr().String(), nil
}

func (p *xrayProcess) apply(changes []*xrayChange) error {
	var remove, add []*xrayChange
	for _, change := range changes {
		if change.err != nil || change.state.spec == change.spec {
			continue
		}
		installed := change.state.spec != nil
		if change.spec == nil {
			change.state = xrayRegistration{}
		} else {
			if change.err = change.openBridge(); change.err != nil {
				continue
			}
			add = append(add, change)
		}
		if installed {
			remove = append(remove, change)
		}
	}
	if len(remove) != 0 {
		if err := p.remove(remove); err != nil {
			return err
		}
	}
	if len(add) != 0 {
		return p.install(add)
	}
	return nil
}

func (p *xrayProcess) install(changes []*xrayChange) error {
	var outbounds []xrayJSON
	for _, change := range changes {
		outbounds = append(outbounds, change.bridgeOutbound(), change.spec.outbound)
	}
	if _, err := p.call("ado", xrayJSON{"outbounds": outbounds}); err != nil {
		// ado may have installed a prefix. Undo it before isolating the bad node.
		if cleanupErr := p.removeOutbounds(changes); cleanupErr != nil {
			return cleanupErr
		}
		if len(changes) == 1 {
			changes[0].err = err
			changes[0].state.clear()
			return nil
		}
		mid := len(changes) / 2
		if err := p.install(changes[:mid]); err != nil {
			return err
		}
		return p.install(changes[mid:])
	}
	var rules, users []xrayJSON
	for _, change := range changes {
		rules = append(rules, change.node.rule())
		users = append(users, change.node.user())
	}
	if _, err := p.call("adrules", xrayJSON{"routing": xrayRouting(rules)}, "-append"); err != nil {
		return err
	}
	return p.changeUsers("adu", "Added", len(users), xrayJSON{"inbounds": []xrayJSON{xraySSInbound(p.ss.Port(), users)}})
}

func (p *xrayProcess) remove(changes []*xrayChange) error {
	users := []string{"-tag=" + xrayInbound}
	var rules []string
	for _, change := range changes {
		n := change.node
		users = append(users, n.id)
		rules = append(rules, "r-"+n.id)
	}
	if err := p.changeUsers("rmu", "Removed", len(changes), nil, users...); err != nil {
		return err
	}
	if _, err := p.call("rmrules", nil, rules...); err != nil {
		return err
	}
	return p.removeOutbounds(changes)
}

func (p *xrayProcess) removeOutbounds(changes []*xrayChange) error {
	var outbounds []string
	for _, change := range changes {
		id := change.node.id
		outbounds = append(outbounds, "vless-"+id, "bridge-"+id)
	}
	_, err := p.call("rmo", nil, outbounds...)
	return err
}

// adu and rmu may exit zero without changing every requested user.
func (p *xrayProcess) changeUsers(action, verb string, count int, config xrayJSON, args ...string) error {
	out, err := p.call(action, config, args...)
	if err != nil {
		return err
	}
	out = bytes.TrimSpace(out)
	if last := out[bytes.LastIndexByte(out, '\n')+1:]; string(last) != fmt.Sprintf("%s %d user(s) in total.", verb, count) {
		return fmt.Errorf("xray api %s: %s", action, out)
	}
	return nil
}

func (p *xrayProcess) call(action string, config xrayJSON, args ...string) ([]byte, error) {
	if config != nil {
		args = append(args, "stdin:")
	}
	ctx, cancel := context.WithTimeout(context.Background(), xrayAPITimeout)
	defer cancel()
	command := exec.CommandContext(ctx, p.executable, append([]string{"api", action, "-s=" + p.api}, args...)...)
	if config != nil {
		data, err := json.Marshal(config)
		if err != nil {
			return nil, err
		}
		command.Stdin = bytes.NewReader(data)
	}
	cmd.PrepareBackgroundCommand(command)
	out, err := command.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("xray api %s: %w: %s", action, err, bytes.TrimSpace(out))
	}
	return out, nil
}

func (c *xrayChange) openBridge() error {
	bridge, err := newSocksBridge("Xray", c.node.name, c.spec.dialer, c.spec.basic.IPVersion)
	if err != nil {
		return err
	}
	c.state.spec, c.state.bridge = c.spec, bridge
	return nil
}

func (r *xrayRegistration) clear() {
	if r.bridge != nil {
		_ = r.bridge.listener.Close()
	}
	*r = xrayRegistration{}
}

func (n *xrayNode) user() xrayJSON {
	return xrayJSON{"email": n.id, "password": n.key}
}

func (n *xrayNode) rule() xrayJSON {
	return xrayJSON{
		"type": "field", "inboundTag": []string{xrayInbound}, "user": []string{n.id},
		"outboundTag": "vless-" + n.id, "ruleTag": "r-" + n.id,
	}
}

func (c *xrayChange) bridgeOutbound() xrayJSON {
	bridge := c.state.bridge
	addr := bridge.listener.Addr().(*net.TCPAddr)
	return xrayJSON{
		"tag": "bridge-" + c.node.id, "protocol": "socks", "targetStrategy": "AsIs",
		"settings": xrayJSON{"servers": []xrayJSON{{
			"address": addr.IP.String(), "port": addr.Port,
			"users": []xrayJSON{{"user": bridge.user, "pass": bridge.pass}},
		}}},
	}
}

func xraySSInbound(port uint16, users []xrayJSON) xrayJSON {
	return xrayJSON{
		"tag": xrayInbound, "listen": "127.0.0.1", "port": port, "protocol": "shadowsocks",
		"settings": xrayJSON{"method": xraySSMethod, "password": xraySSKey, "network": "tcp,udp", "clients": users},
	}
}

func xrayRouting(rules []xrayJSON) xrayJSON {
	return xrayJSON{"domainStrategy": "AsIs", "rules": rules}
}

type xrayLogWriter struct{ buf []byte }

func (w *xrayLogWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := strings.TrimSpace(string(w.buf[:i]))
		if line != "" {
			switch {
			case strings.Contains(line, "[Error]"), strings.HasPrefix(line, "Failed to"):
				log.Errorln("[Xray] %s", line)
			case strings.Contains(line, "[Warning]"):
				log.Warnln("[Xray] %s", line)
			default:
				log.Infoln("[Xray] %s", line)
			}
		}
		w.buf = w.buf[i+1:]
	}
	return len(p), nil
}
