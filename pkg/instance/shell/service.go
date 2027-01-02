package shell

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/slog"
	"github.com/rurreac/slider/pkg/types"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// Service represents a Shell service that handles shell connections
type Service struct {
	logger        *slog.Logger
	sessionID     int64
	opener        ChannelOpener
	envVarList    []struct{ Key, Value string }
	interactiveOn bool
	initTermSize  *types.TermDimensions
	initCwd       string
	winChannels   map[net.Conn]chan []byte
	mutex            sync.Mutex
	useAltShell      bool
	useAdvShell      bool
	shellIntegration bool
	// exitStatus is the code the remote shell reported with its exit-status
	// request, once it has; a shell channel that closes without one did not
	// end on its own (the session or its hub went away).
	exitStatus *uint32
}

// ExitStatus returns the exit code the shell reported, and whether it
// reported one. It is set before Start returns, and reset by the next Start.
func (s *Service) ExitStatus() (uint32, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.exitStatus == nil {
		return 0, false
	}
	return *s.exitStatus, true
}

// parseExitStatus decodes an exit-status request payload (RFC 4254 6.10: one uint32).
func parseExitStatus(payload []byte) (uint32, bool) {
	if len(payload) < 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(payload[:4]), true
}

// ChannelOpener defines the interface for opening SSH channels and sending requests
type ChannelOpener interface {
	OpenChannel(name string, payload []byte) (ssh.Channel, <-chan *ssh.Request, error)
	SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error)
}

// NewService creates a new Shell service
func NewService(logger *slog.Logger, sessionID int64, opener ChannelOpener) *Service {
	return &Service{
		logger:        logger,
		sessionID:     sessionID,
		opener:        opener,
		envVarList:    make([]struct{ Key, Value string }, 0),
		interactiveOn: false,
		winChannels:   make(map[net.Conn]chan []byte),
	}
}

// SetInitTermSize sets the initial terminal size for next shell connection
func (s *Service) SetInitTermSize(size types.TermDimensions) {
	s.initTermSize = &size
}

// Resize all active shell connections
func (s *Service) Resize(cols, rows uint32) {
	s.logger.DebugWith("Propagating resize to shell service",
		slog.F("session_id", s.sessionID),
		slog.F("cols", cols),
		slog.F("rows", rows))

	// RFC 4254 6.7 window-change: cols, rows, width px, height px
	payload := ssh.Marshal(struct{ Cols, Rows, Wpx, Hpx uint32 }{cols, rows, 0, 0})

	s.mutex.Lock()
	defer s.mutex.Unlock()
	for _, ch := range s.winChannels {
		select {
		case ch <- payload:
		default:
			// Full channel, skip
		}
	}
}

// Type returns the service type identifier
func (s *Service) Type() string {
	return "shell"
}

// Start implements the Service interface - handles a shell connection
func (s *Service) Start(conn net.Conn) error {
	defer func() { _ = conn.Close() }()

	var cols, rows uint32

	// Use configured initial size if available (e.g. from web console)
	if s.initTermSize != nil && s.initTermSize.Width > 0 && s.initTermSize.Height > 0 {
		cols = s.initTermSize.Width
		rows = s.initTermSize.Height
		s.logger.DebugWith("Using pre-configured terminal size",
			slog.F("session_id", s.sessionID),
			slog.F("width", cols),
			slog.F("height", rows))
	} else {
		// Fallback to os.Stdout size if available
		w, h, tErr := term.GetSize(int(os.Stdout.Fd()))
		if tErr != nil {
			s.logger.DebugWith("Failed to get terminal size from stdout, using defaults",
				slog.F("session_id", s.sessionID),
				slog.F("err", tErr))
			cols = 80
			rows = 24
		} else {
			cols = uint32(w)
			rows = uint32(h)
		}
	}

	initSize, uErr := json.Marshal(
		&types.TermDimensions{
			Width:  cols,
			Height: rows,
		},
	)
	if uErr != nil {
		s.logger.ErrorWith("Failed to marshal init terminal size",
			slog.F("session_id", s.sessionID),
			slog.F("err", uErr))
		return uErr
	}

	// Send message with initial size
	initChan, reqs, oErr := s.opener.OpenChannel(conf.SSHChannelInitSize, initSize)
	if oErr != nil {
		s.logger.ErrorWith("Failed to open channel",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", conf.SSHChannelInitSize),
			slog.F("err", oErr))
		return oErr
	}
	go ssh.DiscardRequests(reqs)
	_ = initChan.Close()

	winChange := make(chan []byte, 10)
	s.mutex.Lock()
	s.winChannels[conn] = winChange
	s.exitStatus = nil
	s.mutex.Unlock()

	defer func() {
		s.mutex.Lock()
		delete(s.winChannels, conn)
		s.mutex.Unlock()
		close(winChange)
	}()

	s.mutex.Lock()
	envVars := make([]struct{ Key, Value string }, 0, len(s.envVarList)+5)
	envVars = append(envVars, s.envVarList...)
	initCwd := s.initCwd
	useAltShell := s.useAltShell
	useAdvShell := s.useAdvShell
	shellIntegration := s.shellIntegration
	s.mutex.Unlock()

	if initCwd != "" {
		envVars = append(envVars, struct{ Key, Value string }{
			Key:   conf.SliderCwdEnvVar,
			Value: initCwd,
		})
	}

	// Request alternate shell if enabled
	if useAltShell {
		envVars = append(envVars, struct{ Key, Value string }{
			Key:   conf.SliderAltShellEnvVar,
			Value: "true",
		})
	}

	// Request advanced interactive shell if enabled
	if useAdvShell {
		envVars = append(envVars, struct{ Key, Value string }{
			Key:   conf.SliderAdvShellEnvVar,
			Value: "true",
		})
	}

	// Request shell integration (OSC 133 / OSC 7) if enabled
	if shellIntegration {
		envVars = append(envVars, struct{ Key, Value string }{
			Key:   conf.SliderShellIntegrationEnvVar,
			Value: "true",
		})
	}

	// Finalize environment variables
	envVars = append(envVars, struct{ Key, Value string }{
		Key:   conf.SliderCloserEnvVar,
		Value: "true",
	})

	envChange := make(chan []byte, max(10, len(envVars)))
	defer close(envChange)

	for _, ev := range envVars {
		envChange <- ssh.Marshal(ev)
	}

	return s.interactiveConnPipe(conn, conf.SSHRequestShell, nil, winChange, envChange)
}

// Stop implements the Service interface
func (s *Service) Stop() error {
	// Shell service doesn't maintain persistent state that needs cleanup
	return nil
}

// SetEnvVarList sets the environment variable list for the service
func (s *Service) SetEnvVarList(evl []struct{ Key, Value string }) {
	s.envVarList = evl
}

// SetInteractiveOn sets whether interactive mode is enabled
func (s *Service) SetInteractiveOn(interactiveOn bool) {
	s.interactiveOn = interactiveOn
}

// SetUseAltShell sets whether to use the alternate shell
func (s *Service) SetUseAltShell(useAlt bool) {
	s.mutex.Lock()
	s.useAltShell = useAlt
	s.mutex.Unlock()
}

// SetUseAdvShell sets whether to request the agent's advanced interactive shell
func (s *Service) SetUseAdvShell(useAdv bool) {
	s.mutex.Lock()
	s.useAdvShell = useAdv
	s.mutex.Unlock()
}

// SetInitCwd sets the initial working directory for the next shell connection
func (s *Service) SetInitCwd(cwd string) {
	s.mutex.Lock()
	s.initCwd = cwd
	s.mutex.Unlock()
}

// SetShellIntegration sets whether to request opt-in OSC 133 / OSC 7 shell integration
func (s *Service) SetShellIntegration(enable bool) {
	s.mutex.Lock()
	s.shellIntegration = enable
	s.mutex.Unlock()
}

// interactiveConnPipe is extracted from instance.go to handle shell connection piping
func (s *Service) interactiveConnPipe(conn net.Conn, channelType string, payload []byte, winChange chan []byte, envChange chan []byte) error {
	sliderClientChannel, shellRequests, oErr := s.opener.OpenChannel(channelType, payload)
	if oErr != nil {
		s.logger.ErrorWith("Failed to open SSH channel",
			slog.F("session_id", s.sessionID),
			slog.F("channel_type", channelType),
			slog.F("err", oErr))
		return oErr
	}
	defer func() { _ = sliderClientChannel.Close() }()

	// Handle window-change events
	go func() {
		for sizeBytes := range winChange {
			_, wErr := sliderClientChannel.SendRequest(conf.SSHRequestWindowChange, true, sizeBytes)
			if wErr != nil {
				s.logger.ErrorWith("Failed to send request",
					slog.F("session_id", s.sessionID),
					slog.F("request_type", conf.SSHRequestWindowChange),
					slog.F("err", wErr))
			}
		}
	}()

	// Handle environment variable events
	go func() {
		for envVarBytes := range envChange {
			_, eErr := sliderClientChannel.SendRequest(conf.SSHRequestEnv, true, envVarBytes)
			if eErr != nil {
				s.logger.ErrorWith("Failed to send request",
					slog.F("session_id", s.sessionID),
					slog.F("request_type", conf.SSHRequestEnv),
					slog.F("err", eErr))
			}
		}
	}()

	// Handle requests from the SSH channel: the exit-status the shell sends
	// when it ends is kept, everything else is declined as before.
	reqsDone := make(chan struct{})
	go func() {
		defer close(reqsDone)
		for req := range shellRequests {
			if req.Type == conf.SSHRequestExitStatus {
				if code, ok := parseExitStatus(req.Payload); ok {
					s.mutex.Lock()
					s.exitStatus = &code
					s.mutex.Unlock()
				}
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	// Pipe the connection with the channel. A shell that ends sends EOF,
	// then its exit-status, then the channel's close, in that order on the
	// wire. Closing our side the moment the EOF is read races the status
	// through the hub (a close that lands first cuts the request off), so
	// the shell's end is waited out instead: the channel stays open until
	// the peer's close ends the request stream, with a bound for a peer
	// that never completes it. The connection's end (the terminal went
	// away) tears the channel down at once.
	output := make(chan struct{})
	go func() { _, _ = io.Copy(conn, sliderClientChannel); close(output) }()
	input := make(chan struct{})
	go func() { _, _ = io.Copy(sliderClientChannel, conn); close(input) }()
	select {
	case <-output:
		select {
		case <-reqsDone:
		case <-time.After(time.Second):
		}
	case <-input:
	}
	_ = sliderClientChannel.Close()
	_ = conn.Close()
	<-output
	<-input
	return nil
}
