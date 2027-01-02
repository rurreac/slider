package server

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/listener"
	"github.com/rurreac/slider/pkg/sconn"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/types"

	"golang.org/x/crypto/ssh"
)

// hubHandle derives a short, stable identifier for a hub from
// its URL, mirroring the registry's per-host hash (sha256 truncated to 12 hex).
func hubHandle(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:])[:12]
}

// hubConn is the operator's administration connection to a hub.
// The operator is the SSH client; the hub is the SSH server.
type hubConn struct {
	handle string
	rawURL string
	// signer is the key the operator authenticated to the hub with. It is
	// retained for a future reconnect path; nothing reads it yet.
	signer    ssh.Signer
	sshConn   ssh.Conn
	closeFn   func()
	closeOnce sync.Once

	// hostInfo is the hub's own host identity. It is immutable for the life of
	// the connection, so it is fetched once in dialHub and only read afterwards.
	hostInfo interpreter.BaseInfo
}

// dialHub opens an operator connection to a hub's admin endpoint. The operator
// authenticates to the hub by presenting signer, whose key the hub matches
// against its own. The admin endpoint is a plain WebSocket upgrade (no slider
// proto negotiation).
//
// customDNS, when set, resolves the hub hostname through that DNS server and
// dials the resulting IP, mirroring the "connect" command.
//
// tlsConfig controls the "wss" transport: when non-nil it is used as-is,
// which lets the operator verify the hub certificate against a CA and, for a
// hub that enforces mTLS, present a client certificate. When nil, TLS
// verification is skipped. The operator does not authenticate the hub by SSH
// host key; use mTLS for that.
func dialHub(rawURL string, signer ssh.Signer, customDNS string, tlsConfig *tls.Config) (*hubConn, error) {
	u, err := listener.ResolveURL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid hub URL: %w", err)
	}
	wsURL, err := listener.FormatToWS(u)
	if err != nil {
		return nil, err
	}
	wsURL.Path = listener.OperatorWsPath

	if signer == nil {
		return nil, fmt.Errorf("a hub key is required to authenticate as operator")
	}

	// Resolve the hub host through a custom DNS server when requested, dialing
	// the IP directly while keeping the original hostname for TLS verification.
	dialURL := wsURL.String()
	if customDNS != "" {
		ip, rErr := conf.CustomResolver(customDNS, u.Hostname())
		if rErr != nil {
			return nil, fmt.Errorf("failed to resolve hub host %q: %w", u.Hostname(), rErr)
		}
		dialURL = strings.Replace(wsURL.String(), u.Hostname(), ip, 1)
	}

	dialer := *listener.DefaultWebSocketDialer
	if wsURL.Scheme == "wss" {
		if tlsConfig != nil {
			// Pin verification to the hostname so it still works when the host
			// was rewritten to an IP by the custom DNS resolver above.
			if tlsConfig.ServerName == "" {
				tlsConfig.ServerName = u.Hostname()
			}
			dialer.TLSClientConfig = tlsConfig
		} else {
			dialer.TLSClientConfig = &tls.Config{
				MinVersion:         tls.VersionTLS13,
				InsecureSkipVerify: true,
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
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         conf.Timeout,
	}
	sshConn, chans, reqs, cErr := ssh.NewClientConn(netConn, wsURL.String(), clientConf)
	if cErr != nil {
		_ = wsConn.Close()
		return nil, fmt.Errorf("hub handshake failed: %w", cErr)
	}
	go ssh.DiscardRequests(reqs)
	go func() {
		for nc := range chans {
			if nc.ChannelType() == conf.SSHChannelOperatorForwarded {
				go handleOperatorForwardedChannel(nc)
				continue
			}
			_ = nc.Reject(ssh.Prohibited, "operator does not accept hub-initiated channels")
		}
	}()

	ok, reply, err := sshConn.SendRequest(conf.SSHRequestOperatorHostInfo, true, nil)
	if err != nil || !ok {
		return nil, fmt.Errorf("host-info request failed (ok=%v): %v", ok, err)
	}
	var info interpreter.Info
	if uErr := json.Unmarshal(reply, &info); uErr != nil {
		return nil, fmt.Errorf("failed to decode host info: %w", uErr)
	}

	hub := &hubConn{
		handle:  hubHandle(u.String()),
		rawURL:  u.String(),
		signer:  signer,
		sshConn: sshConn,
		closeFn: func() {
			_ = sshConn.Close()
			_ = wsConn.Close()
		},
		hostInfo: info.BaseInfo,
	}

	return hub, nil
}

// sessionCount asks the hub how many sessions it currently holds.
func (c *hubConn) sessionCount() (int, error) {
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

// listSessions pulls the hub's current session inventory.
func (c *hubConn) listSessions() ([]types.OperatorSessionInfo, error) {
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

// listCerts pulls the hub's client-certificate jar.
func (c *hubConn) listCerts() ([]types.OperatorCertItem, error) {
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

// newCert asks the hub to mint a new jar entry and returns it.
func (c *hubConn) newCert() (types.OperatorCertItem, error) {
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

// removeCert asks the hub to drop the jar entry with the given ID.
func (c *hubConn) removeCert(id int64) error {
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

// dumpCA pulls the hub CA certificate and private key in PEM.
func (c *hubConn) dumpCA() (types.OperatorCAResp, error) {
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

// listHosts pulls the hub's host registry.
func (c *hubConn) listHosts() (types.OperatorRegistryList, error) {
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

// connectListener asks the hub to dial a listening client and adopt it as an
// agent session. It blocks until the hub reports the outcome (bounded hub-side
// by the connect timeout).
func (c *hubConn) connectListener(r types.OperatorConnectRequest) error {
	payload, mErr := json.Marshal(r)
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

func (c *hubConn) close() {
	c.closeOnce.Do(func() {
		if c.closeFn != nil {
			c.closeFn()
		}
	})
}

// addHub stores (or replaces) an attached hub by handle and monitors its connection.
func (s *server) addHub(c *hubConn) {
	s.operatorConnsMutex.Lock()
	defer s.operatorConnsMutex.Unlock()
	if s.operatorConns == nil {
		s.operatorConns = make(map[string]*hubConn)
	}
	if existing, ok := s.operatorConns[c.handle]; ok {
		existing.close()
	}
	s.operatorConns[c.handle] = c
	go func() {
		if c.sshConn != nil {
			_ = c.sshConn.Wait()
		}
		s.removeHubConn(c)
	}()
}

// getHub returns an attached hub by handle.
func (s *server) getHub(handle string) (*hubConn, bool) {
	s.operatorConnsMutex.Lock()
	defer s.operatorConnsMutex.Unlock()
	c, ok := s.operatorConns[handle]
	return c, ok
}

// removeHubConn closes and removes a specific attached hub connection.
func (s *server) removeHubConn(c *hubConn) bool {
	if c == nil {
		return false
	}
	s.operatorConnsMutex.Lock()
	defer s.operatorConnsMutex.Unlock()
	current, ok := s.operatorConns[c.handle]
	if !ok || current != c {
		return false
	}
	s.dropHubRelaySessions(c.handle)
	c.close()
	delete(s.operatorConns, c.handle)
	return true
}

// removeHub closes and removes an attached hub by handle.
func (s *server) removeHub(handle string) bool {
	s.operatorConnsMutex.Lock()
	defer s.operatorConnsMutex.Unlock()
	c, ok := s.operatorConns[handle]
	if !ok {
		return false
	}
	s.dropHubRelaySessions(handle)
	c.close()
	delete(s.operatorConns, handle)
	return true
}

// listHubs returns attached hubs sorted by handle.
func (s *server) listHubs() []*hubConn {
	s.operatorConnsMutex.Lock()
	defer s.operatorConnsMutex.Unlock()
	out := make([]*hubConn, 0, len(s.operatorConns))
	for _, c := range s.operatorConns {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].handle < out[j].handle })
	return out
}
