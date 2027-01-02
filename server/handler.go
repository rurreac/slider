package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/listener"
	"github.com/rurreac/slider/pkg/scrypt"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/slog"
	"strings"
)

// buildRouter creates the HTTP router with all configured endpoints
func (s *server) buildRouter() http.Handler {
	// Get base router with common endpoints
	mux := listener.NewRouter(&listener.RouterConfig{
		TemplatePath: s.templatePath,
		ServerHeader: s.serverHeader,
		StatusCode:   s.statusCode,
		UrlRedirect:  s.urlRedirect,
		HealthOn:     s.httpHealth,
		VersionOn:    s.httpVersion,
	})

	// Add server-specific routes

	// Operator (administration) endpoint: only exposed when the server is a
	// hub (headless mode). Operators reach it on a dedicated URL.
	if s.headless {
		mux.HandleFunc(listener.OperatorWsPath, func(w http.ResponseWriter, r *http.Request) {
			if strings.ToLower(r.Header.Get("Upgrade")) == "websocket" {
				s.handleOperatorWebSocket(w, r)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("This endpoint requires a WebSocket connection."))
		})
	}

	// Set accepted operations
	acceptedOps := []string{conf.OperationAgent}

	// Wrap with WebSocket upgrade check for client connections
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if listener.IsSliderWebSocket(r, s.customProto, acceptedOps) {
			s.handleWebSocket(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	upgrader := listener.DefaultWebSocketUpgrader

	wsConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.ErrorWith("Failed to upgrade client", slog.F("host", r.Host), slog.F("err", err))
		return
	}
	defer func() { _ = wsConn.Close() }()

	s.DebugWith(
		"Upgraded client HTTP connection to WebSocket.",
		slog.F("remote_addr", r.RemoteAddr),
	)

	// Create server session for incoming client connection
	remoteAddr := wsConn.RemoteAddr().String()
	opts := &session.ServerSessionOptions{
		CertificateAuthority: s.CertificateAuthority,
		ServerKey:            s.serverKey,
		AuthOn:               s.authOn,
	}

	biSession := session.NewServerFromClientSession(
		s.Logger,
		wsConn,
		nil,                 // sshServerConn will be set by NewSSHServer
		s.sshConf,           // SSH server config
		s.serverInterpreter, // Use server's local interpreter
		remoteAddr,          // hostIP
		opts,
	)

	// Agent connecting to us: we control it
	biSession.SetRole(session.OperatorListener)
	biSession.SetPeerRole(session.AgentConnector)

	// Add to server's session track
	s.registerSession(biSession)

	defer s.dropWebSocketSession(biSession)

	// We act as the SSH Server for agents/clients
	s.NewSSHServer(biSession)
}

func (s *server) newConnector(targetUrl *url.URL, notifier chan error, certID int64, customDNS string, customProto string, tlsCertPath string, tlsKeyPath string, operation string) {
	// Check for self-connection attempts
	targetHost := targetUrl.Hostname()
	targetPort := targetUrl.Port()

	// Resolve custom DNS first if specified (for accurate self-connection detection)
	resolvedHost := targetHost
	if customDNS != "" {
		ip, dErr := conf.CustomResolver(customDNS, targetHost)
		if dErr != nil {
			s.ErrorWith("Failed to resolve host:", slog.F("host", targetHost), slog.F("err", dErr))
			notifier <- dErr
			return
		}
		resolvedHost = ip
	}

	// Check if we're trying to connect to ourselves
	if s.isSelfConnection(resolvedHost, targetPort) {
		err := fmt.Errorf("cannot connect to self (target=%s:%s, server=%s:%d)", targetHost, targetPort, s.host, s.port)
		s.WarnWith("Self-connection attempt blocked",
			slog.F("target", targetUrl.String()),
			slog.F("server_host", s.host),
			slog.F("server_port", s.port))
		notifier <- err
		return
	}

	wsURL, wErr := listener.FormatToWS(targetUrl)
	if wErr != nil {
		s.ErrorWith("Failed to convert client URL to WebSocket URL", slog.F("err", wErr))
		notifier <- wErr
		return
	}

	wsURLStr := wsURL.String()
	if customDNS != "" {
		ip, dErr := conf.CustomResolver(customDNS, targetUrl.Hostname())
		if dErr != nil {
			s.ErrorWith("Failed to resolve host:", slog.F("host", targetUrl.Hostname()), slog.F("err", dErr))
			notifier <- dErr
			return
		}
		wsURLStr = strings.Replace(wsURL.String(), targetUrl.Hostname(), ip, 1)
		s.DebugWith("Connecting to client", slog.F("url", wsURL), slog.F("resolved_ip", ip))
	}

	wsConfig := listener.DefaultWebSocketDialer
	if wsURL.Scheme == "wss" {
		wsConfig.TLSClientConfig.InsecureSkipVerify = true
		if tlsCertPath != "" && tlsKeyPath != "" {
			cert, lErr := tls.LoadX509KeyPair(tlsCertPath, tlsKeyPath)
			if lErr != nil {
				s.ErrorWith("Failed to load TLS certificate", slog.F("err", lErr))
				notifier <- lErr
				return
			}
			wsConfig.TLSClientConfig.Certificates = []tls.Certificate{cert}
		}

	}

	wsConn, _, err := wsConfig.DialContext(context.Background(), wsURLStr, http.Header{
		"Sec-WebSocket-Protocol":  {customProto},
		"Sec-WebSocket-Operation": {operation},
	})
	if err != nil {
		s.ErrorWith("Failed to open WebSocket connection", slog.F("url", wsURL), slog.F("err", err))
		notifier <- err
		return
	}
	defer func() { _ = wsConn.Close() }()

	// Create a new ssh configuration for this connection
	sshConf := *s.sshConf
	if certID != 0 {
		keyPair, kErr := s.getCert(certID)
		if kErr != nil {
			s.ErrorWith("Can't find certificate", slog.F("id", certID), slog.F("err", kErr))
			notifier <- kErr
			return
		}

		signerKey, sErr := scrypt.SignerFromKey(keyPair.PrivateKey)
		if sErr != nil {
			s.ErrorWith("Failed to create client ssh signer", slog.F("certID", certID), slog.F("err", sErr))
			notifier <- sErr
			return
		}
		sshConf.AddHostKey(signerKey)
	}

	// Create session with the appropriate role based on connection mode
	remoteAddr := wsConn.RemoteAddr().String()
	opts := &session.ServerSessionOptions{
		CertificateAuthority: s.CertificateAuthority,
		ServerKey:            s.serverKey,
		AuthOn:               s.authOn,
	}

	// Listener mode: we're a server connecting TO a client acting as a server (we control them)
	biSession := session.NewServerToListenerSession(
		s.Logger,
		wsConn,
		nil,                 // sshServerConn will be set by NewSSHServer
		&sshConf,            // SSH server config
		s.serverInterpreter, // Use server's local interpreter
		remoteAddr,
		opts,
	)
	biSession.SetRole(session.OperatorConnector)
	biSession.SetPeerRole(session.AgentListener)

	// Set certificate info if we have one
	if certID != 0 {
		keyPair, _ := s.getCert(certID)
		biSession.SetCertInfo(certID, keyPair.FingerPrint)
	}

	// Add to server's session track
	s.registerSession(biSession)

	defer s.dropWebSocketSession(biSession)

	biSession.AddNotifier(notifier)
	biSession.SetSSHConfig(&sshConf)

	// Standard listener connection: we act as SSH server
	s.NewSSHServer(biSession)
}
