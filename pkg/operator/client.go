// Package operator is a standalone Slider operator client.
//
// It speaks Slider's existing operator protocol (JSON over SSH, carried on a
// WebSocket to a hub's /operator/ws admin endpoint) without modifying Slider.
// It deliberately reuses only Slider's stable, public helper packages
// (pkg/conf, pkg/listener, pkg/sconn, pkg/scrypt, pkg/types) so the wire format
// can never drift from the server. Nothing in Slider's core is touched.
//
// This mirrors the reference implementation in slider/server/operator_client.go
// (type hubConn), which is unexported and therefore cannot be imported directly.
package operator

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/listener"
	"github.com/rurreac/slider/pkg/sconn"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// HostInfo is the hub's own host identity, decoded from the operator-host-info
// reply. It mirrors the JSON shape of slider/pkg/interpreter.Info without
// importing that package (which pulls in platform PTY code we do not need).
type HostInfo struct {
	Arch     string `json:"Arch"`
	System   string `json:"System"`
	User     string `json:"User"`
	Hostname string `json:"Hostname"`
	HomeDir  string `json:"HomeDir"`
}

// DialConfig describes how to reach and authenticate to a hub. The JSON tags
// are the local API contract used by the frontend.
type DialConfig struct {
	// URL is the hub admin endpoint, e.g. "https://hub.lan:8080" or "wss://...".
	URL string `json:"url"`
	// Key is the hub key value (base64 of its Ed25519 private key) the operator
	// presents to authenticate, matching the "attach --key" flag.
	Key string `json:"key"`
	// DNS, when set, resolves the hub hostname through this DNS server.
	DNS string `json:"dns"`
	// CAPath is an optional CA PEM used to verify the hub's TLS certificate.
	CAPath string `json:"ca_path"`
	// CertPath/KeyPath present a client certificate to a hub that enforces mTLS.
	CertPath string `json:"cert_path"`
	KeyPath  string `json:"key_path"`
	// Insecure skips TLS verification (lab convenience; mutually exclusive with CAPath).
	Insecure bool `json:"insecure"`
}

// Client is a live operator connection to a single hub.
type Client struct {
	handle  string
	rawURL  string
	sshConn ssh.Conn
	host    HostInfo

	eventMu sync.RWMutex
	onEvent func(types.OperatorEvent)

	closeFn   func()
	closeOnce sync.Once
}

// SetEventHandler registers a callback invoked for hub-to-operator push events
// (operator-event global requests). Passing nil clears the handler.
func (c *Client) SetEventHandler(fn func(types.OperatorEvent)) {
	c.eventMu.Lock()
	c.onEvent = fn
	c.eventMu.Unlock()
}

func (c *Client) handleRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.Type == conf.SSHRequestOperatorEvent {
			var ev types.OperatorEvent
			if err := json.Unmarshal(req.Payload, &ev); err == nil {
				c.eventMu.RLock()
				fn := c.onEvent
				c.eventMu.RUnlock()
				if fn != nil {
					fn(ev)
				}
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			continue
		}
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}

// Handle returns the hub's stable short identifier (sha256(url) truncated),
// matching the handle Slider itself uses.
func (c *Client) Handle() string { return c.handle }

// URL returns the normalized hub URL.
func (c *Client) URL() string { return c.rawURL }

// Host returns the hub's own host identity.
func (c *Client) Host() HostInfo { return c.host }

// Signer builds an ssh.Signer from a hub key value.
func Signer(key string) (ssh.Signer, error) {
	return scrypt.SignerFromKey(key)
}

// Dial opens an operator connection to a hub and performs the initial
// host-info handshake.
func Dial(cfg DialConfig) (*Client, error) {
	if cfg.Key == "" {
		return nil, fmt.Errorf("a hub key is required to authenticate as operator")
	}
	signer, sErr := scrypt.SignerFromKey(cfg.Key)
	if sErr != nil {
		return nil, fmt.Errorf("invalid hub key: %w", sErr)
	}

	tlsConfig, tErr := buildTLSConfig(cfg)
	if tErr != nil {
		return nil, tErr
	}

	u, err := listener.ResolveURL(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("invalid hub URL: %w", err)
	}
	wsURL, err := listener.FormatToWS(u)
	if err != nil {
		return nil, err
	}
	wsURL.Path = listener.OperatorWsPath

	dialURL := wsURL.String()
	if cfg.DNS != "" {
		ip, rErr := conf.CustomResolver(cfg.DNS, u.Hostname())
		if rErr != nil {
			return nil, fmt.Errorf("failed to resolve hub host %q: %w", u.Hostname(), rErr)
		}
		dialURL = strings.Replace(wsURL.String(), u.Hostname(), ip, 1)
	}

	dialer := *listener.DefaultWebSocketDialer
	if wsURL.Scheme == "wss" {
		if tlsConfig != nil {
			if tlsConfig.ServerName == "" {
				tlsConfig.ServerName = u.Hostname()
			}
			dialer.TLSClientConfig = tlsConfig
		} else {
			dialer.TLSClientConfig = &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true, //nolint:gosec // lab default; opt into CA via CAPath
			}
		}
	}

	wsConn, _, dErr := dialer.Dial(dialURL, nil)
	if dErr != nil {
		return nil, fmt.Errorf("failed to connect to hub: %w", dErr)
	}

	netConn := sconn.WsConnToNetConn(wsConn)
	clientConf := &ssh.ClientConfig{
		Config:          scrypt.DefaultSliderSSHConfig(),
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // hub is verified by TLS/mTLS, not SSH host key
		Timeout:         conf.Timeout,
	}
	sshConn, chans, reqs, cErr := ssh.NewClientConn(netConn, wsURL.String(), clientConf)
	if cErr != nil {
		_ = wsConn.Close()
		return nil, fmt.Errorf("hub handshake failed: %w", cErr)
	}
	c := &Client{
		handle:  hubHandle(u.String()),
		rawURL:  u.String(),
		sshConn: sshConn,
		closeFn: func() {
			_ = sshConn.Close()
			_ = wsConn.Close()
		},
	}

	go c.handleRequests(reqs)
	go func() {
		for nc := range chans {
			// Hub-initiated channels for reverse forwards are relayed back here.
			if nc.ChannelType() == conf.SSHChannelOperatorForwarded {
				go handleForwardedChannel(nc)
				continue
			}
			_ = nc.Reject(ssh.Prohibited, "operator does not accept hub-initiated channels")
		}
	}()

	host, hErr := c.hostInfo()
	if hErr != nil {
		c.Close()
		return nil, hErr
	}
	c.host = host

	return c, nil
}

// Wait blocks until the connection closes, returning its error.
func (c *Client) Wait() error {
	if c.sshConn == nil {
		return nil
	}
	return c.sshConn.Wait()
}

// Close tears down the connection.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		if c.closeFn != nil {
			c.closeFn()
		}
	})
}

func (c *Client) hostInfo() (HostInfo, error) {
	ok, reply, err := c.sshConn.SendRequest(conf.SSHRequestOperatorHostInfo, true, nil)
	if err != nil || !ok {
		return HostInfo{}, fmt.Errorf("host-info request failed (ok=%v): %v", ok, err)
	}
	var info HostInfo
	if uErr := json.Unmarshal(reply, &info); uErr != nil {
		return HostInfo{}, fmt.Errorf("failed to decode host info: %w", uErr)
	}
	return info, nil
}

// SessionCount asks the hub how many sessions it currently holds.
func (c *Client) SessionCount() (int, error) {
	ok, reply, err := c.sshConn.SendRequest(conf.SSHRequestOperatorSessionCount, true, nil)
	if err != nil || !ok {
		return 0, fmt.Errorf("session-count request failed (ok=%v): %v", ok, err)
	}
	var count types.OperatorSessionCount
	if uErr := json.Unmarshal(reply, &count); uErr != nil {
		return 0, fmt.Errorf("failed to decode session count: %w", uErr)
	}
	return count.Count, nil
}

// ListSessions pulls the hub's current session inventory.
func (c *Client) ListSessions() ([]types.OperatorSessionInfo, error) {
	ok, reply, err := c.sshConn.SendRequest(conf.SSHRequestOperatorSessionList, true, nil)
	if err != nil || !ok {
		return nil, fmt.Errorf("session-list request failed (ok=%v): %v", ok, err)
	}
	var list types.OperatorSessionList
	if uErr := json.Unmarshal(reply, &list); uErr != nil {
		return nil, fmt.Errorf("failed to decode session list: %w", uErr)
	}
	return list.Sessions, nil
}

// ListHosts pulls the hub's host registry.
func (c *Client) ListHosts() (types.OperatorRegistryList, error) {
	ok, reply, err := c.sshConn.SendRequest(conf.SSHRequestOperatorRegistryList, true, nil)
	if err != nil || !ok {
		return types.OperatorRegistryList{}, fmt.Errorf("registry-list request failed (ok=%v): %v", ok, err)
	}
	var list types.OperatorRegistryList
	if uErr := json.Unmarshal(reply, &list); uErr != nil {
		return types.OperatorRegistryList{}, fmt.Errorf("failed to decode registry list: %w", uErr)
	}
	return list, nil
}

// ListCerts pulls the hub's client-certificate jar.
func (c *Client) ListCerts() ([]types.OperatorCertItem, error) {
	ok, reply, err := c.sshConn.SendRequest(conf.SSHRequestOperatorCertList, true, nil)
	if err != nil || !ok {
		return nil, fmt.Errorf("cert-list request failed (ok=%v): %v", ok, err)
	}
	var list types.OperatorCertList
	if uErr := json.Unmarshal(reply, &list); uErr != nil {
		return nil, fmt.Errorf("failed to decode cert list: %w", uErr)
	}
	return list.Certs, nil
}

// NewCert asks the hub to mint a new jar entry and returns it.
func (c *Client) NewCert() (types.OperatorCertItem, error) {
	ok, reply, err := c.sshConn.SendRequest(conf.SSHRequestOperatorCertNew, true, nil)
	if err != nil || !ok {
		return types.OperatorCertItem{}, fmt.Errorf("cert-new request failed (ok=%v): %v", ok, err)
	}
	var item types.OperatorCertItem
	if uErr := json.Unmarshal(reply, &item); uErr != nil {
		return types.OperatorCertItem{}, fmt.Errorf("failed to decode new cert: %w", uErr)
	}
	return item, nil
}

// DumpCA pulls the hub CA certificate and private key in PEM.
func (c *Client) DumpCA() (types.OperatorCAResp, error) {
	ok, reply, err := c.sshConn.SendRequest(conf.SSHRequestOperatorCADump, true, nil)
	if err != nil || !ok {
		return types.OperatorCAResp{}, fmt.Errorf("ca-dump request failed (ok=%v): %v", ok, err)
	}
	var resp types.OperatorCAResp
	if uErr := json.Unmarshal(reply, &resp); uErr != nil {
		return types.OperatorCAResp{}, fmt.Errorf("failed to decode CA response: %w", uErr)
	}
	return resp, nil
}

// ConnectListener asks this hub to dial a listening client and adopt it as an
// agent session (the operator-side counterpart of the hub console's "connect").
// It blocks until the hub reports the outcome (bounded hub-side by the connect
// timeout) and surfaces the hub's own error text on failure.
func (c *Client) ConnectListener(req types.OperatorConnectRequest) error {
	payload, mErr := json.Marshal(req)
	if mErr != nil {
		return mErr
	}
	ok, reply, err := c.sshConn.SendRequest(conf.SSHRequestOperatorConnect, true, payload)
	if err != nil || !ok {
		return fmt.Errorf("connect request failed (ok=%v): %v", ok, err)
	}
	var resp types.OperatorConnectResponse
	if uErr := json.Unmarshal(reply, &resp); uErr != nil {
		return fmt.Errorf("failed to decode connect response: %w", uErr)
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Error)
	}
	return nil
}

// RemoveCert asks the hub to drop the jar entry with the given ID.
func (c *Client) RemoveCert(id int64) error {
	payload, mErr := json.Marshal(types.OperatorCertRemoveReq{ID: id})
	if mErr != nil {
		return mErr
	}
	ok, _, err := c.sshConn.SendRequest(conf.SSHRequestOperatorCertRemove, true, payload)
	if err != nil || !ok {
		return fmt.Errorf("cert-remove request failed (ok=%v): %v", ok, err)
	}
	return nil
}

// buildTLSConfig turns the TLS-related DialConfig fields into a *tls.Config for
// the "wss" transport, mirroring Slider's buildOperatorTLSConfig.
func buildTLSConfig(cfg DialConfig) (*tls.Config, error) {
	if cfg.Insecure {
		return nil, nil // caller falls back to InsecureSkipVerify
	}
	if cfg.CertPath != "" && cfg.KeyPath == "" {
		return nil, fmt.Errorf("client cert requires a client key")
	}
	if cfg.KeyPath != "" && cfg.CertPath == "" {
		return nil, fmt.Errorf("client key requires a client cert")
	}
	if cfg.CAPath == "" && cfg.CertPath == "" {
		return nil, nil
	}

	var tlsConfig *tls.Config
	if cfg.CAPath != "" {
		caPem, rErr := os.ReadFile(cfg.CAPath)
		if rErr != nil {
			return nil, fmt.Errorf("failed to read CA file %q: %w", cfg.CAPath, rErr)
		}
		if len(caPem) == 0 {
			return nil, fmt.Errorf("CA file %q is empty", cfg.CAPath)
		}
		tlsConfig = scrypt.GetTLSServerVerifiedConfig(caPem)
	} else {
		pool, pErr := x509.SystemCertPool()
		if pErr != nil {
			pool = x509.NewCertPool()
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	}

	if cfg.CertPath != "" {
		cert, cErr := tls.LoadX509KeyPair(cfg.CertPath, cfg.KeyPath)
		if cErr != nil {
			return nil, fmt.Errorf("failed to load client certificate: %w", cErr)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	return tlsConfig, nil
}
