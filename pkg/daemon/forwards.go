package daemon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/rurreac/slider/pkg/operator"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/instance"
	"github.com/rurreac/slider/pkg/instance/socks"
	"github.com/rurreac/slider/pkg/sio"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"

	"github.com/armon/go-socks5"
	"golang.org/x/crypto/ssh"
)

// Forward is one active endpoint relayed through a hub to an agent: a SOCKS5
// proxy, a local TCP forward, or a reverse forward.
type Forward struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // "socks" | "local" | "reverse"
	Hub       string `json:"hub"`
	SessionID int64  `json:"session_id"`
	LocalAddr string `json:"local_addr"`
	Remote    string `json:"remote,omitempty"`
	// CertID is the cert-jar entry an SSH endpoint requires from its clients
	// (0 = no client auth). Only set for Kind "ssh".
	CertID int64 `json:"cert_id,omitempty"`

	stop func() error
}

// Forwarder manages the set of active forwards.
type Forwarder struct {
	mu       sync.Mutex
	items    map[string]*Forward
	resolve  func(handle string) (*operator.Client, error)
	ssh      *SSHManager
	onChange func()
	logger   *slog.Logger
	sshKey   ssh.Signer                     // host key for local SSH endpoints (generated once)
	onEvent  func(started bool, f *Forward) // optional: a forward started or stopped (the activity feed)
}

// SetSSH attaches the Direct SSH manager so forwards work on Direct SSH hosts.
func (f *Forwarder) SetSSH(m *SSHManager) { f.ssh = m }

// NewForwarder builds a Forwarder.
func NewForwarder(resolve func(handle string) (*operator.Client, error), onChange func()) *Forwarder {
	return &Forwarder{
		items:    make(map[string]*Forward),
		resolve:  resolve,
		onChange: onChange,
		logger:   slog.NewLogger("forward"),
	}
}

func newForwardID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// StartSocks opens a local SOCKS5 proxy relayed through the agent.
func (f *Forwarder) StartSocks(hub string, sessionID int64, localAddr string) (*Forward, error) {
	if hub == sshHubHandle && f.ssh != nil {
		cli, _, err := f.ssh.Client(sessionID)
		if err != nil {
			return nil, err
		}
		if localAddr == "" {
			localAddr = "127.0.0.1:0"
		}
		ln, lErr := net.Listen(conf.ForwardingProtocolTCP, localAddr)
		if lErr != nil {
			return nil, fmt.Errorf("failed to listen on %s: %w", localAddr, lErr)
		}
		srv, sErr := socks5.New(&socks5.Config{
			Dial:   sshDialContext(cli),
			Logger: log.New(io.Discard, "", 0),
		})
		if sErr != nil {
			_ = ln.Close()
			return nil, sErr
		}
		fwd := &Forward{
			ID: newForwardID(), Kind: "socks", Hub: hub, SessionID: sessionID,
			LocalAddr: ln.Addr().String(), stop: ln.Close,
		}
		f.add(fwd)
		go func() { _ = srv.Serve(ln) }()
		return fwd, nil
	}
	client, err := f.resolve(hub)
	if err != nil {
		return nil, err
	}
	if localAddr == "" {
		localAddr = "127.0.0.1:0"
	}
	ln, lErr := net.Listen(conf.ForwardingProtocolTCP, localAddr)
	if lErr != nil {
		return nil, fmt.Errorf("failed to listen on %s: %w", localAddr, lErr)
	}
	sc := socks.NewClient(f.logger, sessionID, client.RelayOpener(sessionID))
	fwd := &Forward{
		ID: newForwardID(), Kind: "socks", Hub: hub, SessionID: sessionID,
		LocalAddr: ln.Addr().String(), stop: ln.Close,
	}
	f.add(fwd)
	go acceptLoop(ln, func(c net.Conn) { _ = sc.Start(c) })
	return fwd, nil
}

// StartLocal opens a local TCP forward (ssh -L): localAddr -> agent dials remote.
func (f *Forwarder) StartLocal(hub string, sessionID int64, localAddr, remoteHost string, remotePort uint32) (*Forward, error) {
	if hub == sshHubHandle && f.ssh != nil {
		if remoteHost == "" || remotePort == 0 {
			return nil, fmt.Errorf("a remote host and port are required")
		}
		cli, _, err := f.ssh.Client(sessionID)
		if err != nil {
			return nil, err
		}
		if localAddr == "" {
			localAddr = "127.0.0.1:0"
		}
		ln, lErr := net.Listen(conf.ForwardingProtocolTCP, localAddr)
		if lErr != nil {
			return nil, fmt.Errorf("failed to listen on %s: %w", localAddr, lErr)
		}
		remoteAddr := net.JoinHostPort(remoteHost, strconv.Itoa(int(remotePort)))
		fwd := &Forward{
			ID: newForwardID(), Kind: "local", Hub: hub, SessionID: sessionID,
			LocalAddr: ln.Addr().String(), Remote: remoteAddr, stop: ln.Close,
		}
		f.add(fwd)
		go acceptLoop(ln, func(conn net.Conn) {
			defer func() { _ = conn.Close() }()
			rConn, dErr := cli.Dial("tcp", remoteAddr)
			if dErr != nil {
				return
			}
			defer func() { _ = rConn.Close() }()
			_, _ = sio.PipeWithCancel(conn, rConn)
		})
		return fwd, nil
	}
	client, err := f.resolve(hub)
	if err != nil {
		return nil, err
	}
	if remoteHost == "" || remotePort == 0 {
		return nil, fmt.Errorf("a remote host and port are required")
	}
	if localAddr == "" {
		localAddr = "127.0.0.1:0"
	}
	ln, lErr := net.Listen(conf.ForwardingProtocolTCP, localAddr)
	if lErr != nil {
		return nil, fmt.Errorf("failed to listen on %s: %w", localAddr, lErr)
	}
	srcHost, srcPortStr, _ := net.SplitHostPort(ln.Addr().String())
	srcPort, _ := strconv.Atoi(srcPortStr)
	msg := types.TcpIpChannelMsg{DstHost: remoteHost, DstPort: remotePort, SrcHost: srcHost, SrcPort: uint32(srcPort)}
	ro := client.RelayOpener(sessionID)

	fwd := &Forward{
		ID: newForwardID(), Kind: "local", Hub: hub, SessionID: sessionID,
		LocalAddr: ln.Addr().String(), Remote: net.JoinHostPort(remoteHost, strconv.Itoa(int(remotePort))),
		stop: ln.Close,
	}
	f.add(fwd)
	go acceptLoop(ln, func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		ch, reqs, oErr := ro.OpenChannel(conf.SSHChannelDirectTCPIP, ssh.Marshal(msg))
		if oErr != nil {
			return
		}
		defer func() { _ = ch.Close() }()
		go ssh.DiscardRequests(reqs)
		_, _ = sio.PipeWithCancel(conn, ch)
	})
	return fwd, nil
}

// StartReverse sets up a reverse forward (ssh -R): the agent listens on
// bindHost:bindPort and relays connections back to this machine, which dials
// fwdHost:fwdPort. Returning channels are handled by the operator client.
func (f *Forwarder) StartReverse(hub string, sessionID int64, bindHost string, bindPort uint32, fwdHost string, fwdPort uint32) (*Forward, error) {
	if hub == sshHubHandle && f.ssh != nil {
		if fwdHost == "" || fwdPort == 0 {
			return nil, fmt.Errorf("a forward target host and port are required")
		}
		cli, _, err := f.ssh.Client(sessionID)
		if err != nil {
			return nil, err
		}
		if bindHost == "" {
			bindHost = "127.0.0.1"
		}
		ln, lErr := cli.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(int(bindPort))))
		if lErr != nil {
			return nil, fmt.Errorf("remote listen failed: %w", lErr)
		}
		localTarget := net.JoinHostPort(fwdHost, strconv.Itoa(int(fwdPort)))
		fwd := &Forward{
			ID: newForwardID(), Kind: "reverse", Hub: hub, SessionID: sessionID,
			LocalAddr: localTarget, Remote: ln.Addr().String(), stop: ln.Close,
		}
		f.add(fwd)
		go acceptLoop(ln, func(rConn net.Conn) {
			defer func() { _ = rConn.Close() }()
			lConn, dErr := net.DialTimeout("tcp", localTarget, 5*time.Second)
			if dErr != nil {
				return
			}
			defer func() { _ = lConn.Close() }()
			_, _ = sio.PipeWithCancel(rConn, lConn)
		})
		return fwd, nil
	}
	client, err := f.resolve(hub)
	if err != nil {
		return nil, err
	}
	if fwdHost == "" || fwdPort == 0 {
		return nil, fmt.Errorf("a forward target host and port are required")
	}
	ro := client.RelayOpener(sessionID)
	req := types.CustomTcpIpFwdRequest{
		Protocol:        conf.ForwardingProtocolTCP,
		TcpIpFwdRequest: &types.TcpIpFwdRequest{BindAddress: bindHost, BindPort: bindPort},
		FwdHost:         fwdHost,
		FwdPort:         fwdPort,
	}
	payload, _ := json.Marshal(req)
	ok, reply, sErr := ro.SendRequest(conf.SSHRequestTcpIpForward, true, payload)
	if sErr != nil || !ok {
		return nil, fmt.Errorf("agent rejected reverse forward (port in use?): %v", sErr)
	}
	bound := bindPort
	if len(reply) > 0 {
		var r types.TcpIpReqSuccess
		if ssh.Unmarshal(reply, &r) == nil && r.BoundPort != 0 {
			bound = r.BoundPort
		}
	}

	fwd := &Forward{
		ID: newForwardID(), Kind: "reverse", Hub: hub, SessionID: sessionID,
		LocalAddr: net.JoinHostPort(fwdHost, strconv.Itoa(int(fwdPort))),
		Remote:    net.JoinHostPort(bindHost, strconv.Itoa(int(bound))),
	}
	fwd.stop = func() error {
		cancel, _ := json.Marshal(types.CustomTcpIpFwdRequest{
			Protocol:        conf.ForwardingProtocolTCP,
			TcpIpFwdRequest: &types.TcpIpFwdRequest{BindAddress: bindHost, BindPort: bound},
		})
		_, _, _ = ro.SendRequest(conf.SSHRequestCancelTcpIpForward, true, cancel)
		return nil
	}
	f.add(fwd)
	return fwd, nil
}

// sshHostKey returns (generating once) the host key for local SSH endpoints.
func (f *Forwarder) sshHostKey() (ssh.Signer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sshKey != nil {
		return f.sshKey, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, sErr := ssh.NewSignerFromKey(priv)
	if sErr != nil {
		return nil, sErr
	}
	f.sshKey = signer
	return signer, nil
}

// StartSSH runs a local SSH server bridged to the agent through the relay, so a
// real `ssh` client can reach the agent. It reuses Slider's instance SSH
// endpoint (local SSH server + session/exec/direct-tcpip proxying) with the
// relay opener as its channel source.
func (f *Forwarder) StartSSH(hub string, sessionID int64, port int, expose bool, certID int64) (*Forward, error) {
	client, err := f.resolve(hub)
	if err != nil {
		return nil, err
	}
	key, kErr := f.sshHostKey()
	if kErr != nil {
		return nil, kErr
	}

	// Optionally require the SSH client to present a specific cert-jar keypair
	// (matched by its fingerprint). certID == 0 means no client auth.
	authOn := false
	fingerprint := ""
	if certID > 0 {
		certs, cErr := client.ListCerts()
		if cErr != nil {
			return nil, fmt.Errorf("failed to list certs: %w", cErr)
		}
		for _, it := range certs {
			if it.ID == certID {
				fingerprint = it.FingerPrint
				break
			}
		}
		if fingerprint == "" {
			return nil, fmt.Errorf("certificate %d not found in the hub's jar", certID)
		}
		authOn = true
	}

	inst := instance.New(&instance.Config{
		Logger:       f.logger,
		SessionID:    sessionID,
		ServerKey:    key,
		AuthOn:       authOn,
		EndpointType: instance.SshEndpoint,
	})
	inst.SetSSHConn(client.OpenerFor(sessionID))
	if authOn {
		inst.SetAllowedFingerprint(fingerprint)
	}
	inst.SetPtyOn(true)
	inst.SetExpose(expose)
	go func() { _ = inst.StartEndpoint(port) }()

	// Wait for the listener to bind and report its port.
	var bound int
	deadline := time.Now().Add(conf.Timeout)
	for time.Now().Before(deadline) {
		if p, e := inst.GetEndpointPort(); e == nil && p != 0 {
			bound = p
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if bound == 0 {
		_ = inst.Stop()
		return nil, fmt.Errorf("ssh endpoint failed to start")
	}

	host := "127.0.0.1"
	if expose {
		host = "0.0.0.0"
	}
	remote := "no client auth"
	if authOn {
		remote = fmt.Sprintf("cert %d required", certID)
	}
	fwd := &Forward{
		ID: newForwardID(), Kind: "ssh", Hub: hub, SessionID: sessionID,
		LocalAddr: net.JoinHostPort(host, strconv.Itoa(bound)),
		Remote:    remote,
		CertID:    certID,
		stop:      func() error { return inst.Stop() },
	}
	f.add(fwd)
	return fwd, nil
}

// Stop closes one forward by ID.
func (f *Forwarder) Stop(id string) error {
	f.mu.Lock()
	fwd, ok := f.items[id]
	if ok {
		delete(f.items, id)
	}
	f.mu.Unlock()
	if !ok {
		return fmt.Errorf("no forward with id %q", id)
	}
	if fwd.stop != nil {
		_ = fwd.stop()
	}
	if f.onChange != nil {
		f.onChange()
	}
	if f.onEvent != nil {
		f.onEvent(false, fwd)
	}
	return nil
}

// List returns a snapshot of active forwards.
func (f *Forwarder) List() []*Forward {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*Forward, 0, len(f.items))
	for _, v := range f.items {
		out = append(out, v)
	}
	return out
}

// StopByHub closes every forward belonging to a hub (on detach/disconnect).
func (f *Forwarder) StopByHub(handle string) {
	f.mu.Lock()
	var closed []*Forward
	for id, v := range f.items {
		if v.Hub == handle {
			closed = append(closed, v)
			delete(f.items, id)
		}
	}
	f.mu.Unlock()
	for _, v := range closed {
		if v.stop != nil {
			_ = v.stop()
		}
	}
	if len(closed) > 0 && f.onChange != nil {
		f.onChange()
	}
	if f.onEvent != nil {
		for _, v := range closed {
			f.onEvent(false, v)
		}
	}
}

// StopAll closes every forward (on quit).
func (f *Forwarder) StopAll() {
	f.mu.Lock()
	items := f.items
	f.items = make(map[string]*Forward)
	f.mu.Unlock()
	for _, v := range items {
		if v.stop != nil {
			_ = v.stop()
		}
	}
}

func (f *Forwarder) add(fwd *Forward) {
	f.mu.Lock()
	f.items[fwd.ID] = fwd
	f.mu.Unlock()
	if f.onChange != nil {
		f.onChange()
	}
	if f.onEvent != nil {
		f.onEvent(true, fwd)
	}
}

// acceptLoop runs handler for each accepted connection until the listener closes.
func acceptLoop(ln net.Listener, handler func(net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handler(conn)
	}
}
