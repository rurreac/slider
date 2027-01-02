package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rurreac/slider/pkg/conf"
)

const (
	defaultFleetTimeoutSec     = 30
	maxFleetTimeoutSec         = 300
	defaultFleetMaxConcurrency = 16
	maxFleetMaxConcurrency     = 32
	defaultFleetMaxOutputBytes = 1 << 20 // 1 MiB per stream
	minFleetMaxOutputBytes     = 1024
	maxFleetMaxOutputBytes     = 4 << 20 // 4 MiB per stream
)

// FleetTarget identifies a single connected Slider session or saved Direct SSH
// host by its (hub, id) pair.
type FleetTarget struct {
	Hub string `json:"hub"`
	ID  int64  `json:"id"`
}

// FleetExecRequest describes a parallel non-interactive exec batch across a
// selection of Slider agents and/or Direct SSH hosts.
type FleetExecRequest struct {
	Command        string            `json:"command"`
	Query          string            `json:"query,omitempty"`
	Targets        []FleetTarget     `json:"targets,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	AltShell       bool              `json:"alt_shell,omitempty"`
	TimeoutSec     int               `json:"timeout_sec,omitempty"`
	MaxConcurrency int               `json:"max_concurrency,omitempty"`
	MaxOutputBytes int               `json:"max_output_bytes,omitempty"`
}

// FleetHostResult is the structured execution result for a single target host.
type FleetHostResult struct {
	Hub        string   `json:"hub"`
	ID         int64    `json:"id"`
	Hostname   string   `json:"hostname"`
	User       string   `json:"user,omitempty"`
	System     string   `json:"system,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	ExitCode   int      `json:"exit_code"`
	Stdout     string   `json:"stdout"`
	Stderr     string   `json:"stderr"`
	Truncated  bool     `json:"truncated,omitempty"`
	TimedOut   bool     `json:"timed_out,omitempty"`
	Error      string   `json:"error,omitempty"`
	DurationMs int64    `json:"duration_ms"`
	Hash       string   `json:"hash"`
}

// FleetGroup aggregates hosts that produced an identical (exit_code, error,
// stdout, stderr) result so consensus vs. anomalous hosts stand out immediately.
type FleetGroup struct {
	Hash        string            `json:"hash"`
	ExitCode    int               `json:"exit_code"`
	Error       string            `json:"error,omitempty"`
	Stdout      string            `json:"stdout"`
	Stderr      string            `json:"stderr"`
	Truncated   bool              `json:"truncated,omitempty"`
	Count       int               `json:"count"`
	IsConsensus bool              `json:"is_consensus"`
	IsAnomaly   bool              `json:"is_anomaly"`
	Hosts       []FleetHostResult `json:"hosts"`
}

// FleetExecResponse is the structured output of POST /api/fleet/exec.
type FleetExecResponse struct {
	Command    string            `json:"command"`
	Total      int               `json:"total"`
	Succeeded  int               `json:"succeeded"`
	Failed     int               `json:"failed"`
	DurationMs int64             `json:"duration_ms"`
	Groups     []FleetGroup      `json:"groups"`
	Results    []FleetHostResult `json:"results"`
}

// fleetExecFunc runs a command on a single resolved SessionRow. Overridden in
// unit tests to simulate arbitrary host behavior without live SSH servers.
type fleetExecFunc func(ctx context.Context, row SessionRow, req FleetExecRequest, maxBytes int) FleetHostResult

// FleetExec executes req.Command in parallel across all resolved Slider agents
// and Direct SSH hosts, returning both per-host results and SHA-256 grouped
// consensus/anomaly buckets.
func (c *Controller) FleetExec(ctx context.Context, req FleetExecRequest) (FleetExecResponse, error) {
	sessions, err := c.Sessions()
	if err != nil && len(sessions) == 0 {
		return FleetExecResponse{}, err
	}
	return runFleetExec(ctx, req, sessions, c.execFleetTarget)
}

func runFleetExec(
	ctx context.Context,
	req FleetExecRequest,
	sessions []SessionRow,
	execFn fleetExecFunc,
) (FleetExecResponse, error) {
	if strings.TrimSpace(req.Command) == "" {
		return FleetExecResponse{}, errors.New("command is required")
	}
	targets, err := resolveFleetTargets(req, sessions)
	if err != nil {
		return FleetExecResponse{}, err
	}

	timeout := clampInt(req.TimeoutSec, defaultFleetTimeoutSec, 1, maxFleetTimeoutSec)
	concurrency := clampInt(req.MaxConcurrency, defaultFleetMaxConcurrency, 1, maxFleetMaxConcurrency)
	maxBytes := clampInt(req.MaxOutputBytes, defaultFleetMaxOutputBytes, minFleetMaxOutputBytes, maxFleetMaxOutputBytes)

	started := time.Now()
	results := make([]FleetHostResult, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, row := range targets {
		wg.Add(1)
		go func(idx int, target SessionRow) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				r := baseFleetResult(target)
				r.ExitCode = -1
				r.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
				r.Error = ctx.Err().Error()
				r.Hash = fleetResultHash(r)
				results[idx] = r
				return
			}

			hostCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
			defer cancel()

			hStart := time.Now()
			r := execFn(hostCtx, target, req, maxBytes)
			if r.DurationMs == 0 {
				r.DurationMs = time.Since(hStart).Milliseconds()
			}
			r.Hash = fleetResultHash(r)
			results[idx] = r
		}(i, row)
	}
	wg.Wait()

	succeeded := 0
	for _, r := range results {
		if r.ExitCode == 0 && r.Error == "" {
			succeeded++
		}
	}

	return FleetExecResponse{
		Command:    req.Command,
		Total:      len(results),
		Succeeded:  succeeded,
		Failed:     len(results) - succeeded,
		DurationMs: time.Since(started).Milliseconds(),
		Groups:     groupFleetResults(results),
		Results:    results,
	}, nil
}

// resolveFleetTargets merges explicit req.Targets and req.Query matches against
// the current session inventory, deduplicating and sorting by (hub, id).
func resolveFleetTargets(req FleetExecRequest, sessions []SessionRow) ([]SessionRow, error) {
	query := strings.TrimSpace(req.Query)
	if len(req.Targets) == 0 && query == "" {
		return nil, errors.New("at least one target or query is required")
	}

	byKey := make(map[FleetTarget]SessionRow, len(sessions))
	for _, s := range sessions {
		byKey[FleetTarget{Hub: s.Hub, ID: s.ID}] = s
	}

	seen := make(map[FleetTarget]struct{})
	var out []SessionRow
	add := func(row SessionRow) {
		key := FleetTarget{Hub: row.Hub, ID: row.ID}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, row)
	}

	for _, t := range req.Targets {
		hub := strings.TrimSpace(t.Hub)
		if hub == "" || t.ID <= 0 {
			continue
		}
		key := FleetTarget{Hub: hub, ID: t.ID}
		if row, ok := byKey[key]; ok {
			add(row)
		} else {
			// Keep explicit unknown targets so the response reports a clear
			// per-host error rather than silently dropping them.
			var missing SessionRow
			missing.Hub = hub
			missing.ID = t.ID
			add(missing)
		}
	}

	if query != "" {
		for _, s := range sessions {
			if matchFleetQuery(s, query) {
				add(s)
			}
		}
	}

	if len(out) == 0 {
		return nil, errors.New("no targets matched")
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Hub != out[j].Hub {
			return out[i].Hub < out[j].Hub
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// matchFleetQuery evaluates space-separated AND tokens against a SessionRow:
//   - "*" or "all": matches any session
//   - "@<tag>": exact case-insensitive tag match
//   - "hub:<handle>": exact case-insensitive hub handle match
//   - "os:<sys>" / "system:<sys>": substring match on system
//   - "role:<role>": exact case-insensitive role match
//   - bare token: substring match on hostname, host_id, remote_addr, hub, or tags
func matchFleetQuery(row SessionRow, query string) bool {
	tokens := strings.Fields(query)
	if len(tokens) == 0 {
		return false
	}
	for _, raw := range tokens {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "" || tok == "*" || tok == "all" {
			continue
		}
		switch {
		case strings.HasPrefix(tok, "@"):
			want := strings.TrimPrefix(tok, "@")
			if want == "" || !hasTag(row.Tags, want) {
				return false
			}
		case strings.HasPrefix(tok, "hub:"):
			want := strings.TrimPrefix(tok, "hub:")
			if !strings.EqualFold(row.Hub, want) {
				return false
			}
		case strings.HasPrefix(tok, "os:"):
			want := strings.TrimPrefix(tok, "os:")
			if !strings.Contains(strings.ToLower(row.System), want) {
				return false
			}
		case strings.HasPrefix(tok, "system:"):
			want := strings.TrimPrefix(tok, "system:")
			if !strings.Contains(strings.ToLower(row.System), want) {
				return false
			}
		case strings.HasPrefix(tok, "role:"):
			want := strings.TrimPrefix(tok, "role:")
			if !strings.EqualFold(row.Role, want) {
				return false
			}
		default:
			if !matchesBareToken(row, tok) {
				return false
			}
		}
	}
	return true
}

func hasTag(tags []string, wantLower string) bool {
	for _, t := range tags {
		if strings.ToLower(strings.TrimSpace(t)) == wantLower {
			return true
		}
	}
	return false
}

func matchesBareToken(row SessionRow, tokLower string) bool {
	if strings.Contains(strings.ToLower(row.Hostname), tokLower) ||
		strings.Contains(strings.ToLower(row.HostID), tokLower) ||
		strings.Contains(strings.ToLower(row.RemoteAddr), tokLower) ||
		strings.Contains(strings.ToLower(row.Hub), tokLower) {
		return true
	}
	for _, t := range row.Tags {
		if strings.Contains(strings.ToLower(t), tokLower) {
			return true
		}
	}
	return false
}

func baseFleetResult(row SessionRow) FleetHostResult {
	var tags []string
	if len(row.Tags) > 0 {
		tags = append([]string(nil), row.Tags...)
	}
	return FleetHostResult{
		Hub:      row.Hub,
		ID:       row.ID,
		Hostname: row.Hostname,
		User:     row.User,
		System:   row.System,
		Tags:     tags,
	}
}

func (c *Controller) execFleetTarget(ctx context.Context, row SessionRow, req FleetExecRequest, maxBytes int) FleetHostResult {
	if row.Hub == sshHubHandle {
		return c.execFleetDirectSSH(ctx, row, req, maxBytes)
	}
	return c.execFleetSlider(ctx, row, req, maxBytes)
}

func (c *Controller) execFleetDirectSSH(ctx context.Context, row SessionRow, req FleetExecRequest, maxBytes int) FleetHostResult {
	res := baseFleetResult(row)
	if c.ssh == nil {
		res.ExitCode = -1
		res.Error = "direct SSH manager unavailable"
		return res
	}
	cli, host, err := c.ssh.Client(row.ID)
	if err != nil {
		res.ExitCode = -1
		res.Error = err.Error()
		return res
	}
	if res.Hostname == "" {
		res.Hostname = host.Name
	}
	if res.User == "" {
		res.User = host.effectiveUser()
	}

	sess, err := cli.NewSession()
	if err != nil {
		res.ExitCode = -1
		res.Error = fmt.Sprintf("open ssh session: %v", err)
		return res
	}
	defer func() { _ = sess.Close() }()

	stdout := newLimitedBuffer(maxBytes)
	stderr := newLimitedBuffer(maxBytes)
	sess.Stdout = stdout
	sess.Stderr = stderr

	// Send the command string directly over the SSH exec channel; never
	// interpolate through a local shell.
	if err := sess.Start(req.Command); err != nil {
		res.ExitCode = -1
		res.Error = fmt.Sprintf("start exec: %v", err)
		return res
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- sess.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		waitErr = <-waitCh
		res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		res.ExitCode = -1
		if res.TimedOut {
			res.Error = "command timed out"
		} else {
			res.Error = ctx.Err().Error()
		}
		res.Stdout = stdout.String()
		res.Stderr = stderr.String()
		res.Truncated = stdout.Truncated() || stderr.Truncated()
		return res
	}

	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	res.Truncated = stdout.Truncated() || stderr.Truncated()

	if waitErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitStatus()
		} else {
			res.ExitCode = -1
			res.Error = waitErr.Error()
		}
	}
	return res
}

// channelOpener is the minimal subset of operator.ChannelOpener needed for
// Slider exec channels, kept as an interface for unit testing.
type channelOpener interface {
	OpenChannel(channelType string, extraData []byte) (ssh.Channel, <-chan *ssh.Request, error)
}

func (c *Controller) execFleetSlider(ctx context.Context, row SessionRow, req FleetExecRequest, maxBytes int) FleetHostResult {
	res := baseFleetResult(row)
	cli, err := c.client(row.Hub)
	if err != nil {
		res.ExitCode = -1
		res.Error = err.Error()
		return res
	}
	return execSliderChannel(ctx, cli.OpenerFor(row.ID), res, req, maxBytes)
}

func execSliderChannel(
	ctx context.Context,
	opener channelOpener,
	res FleetHostResult,
	req FleetExecRequest,
	maxBytes int,
) FleetHostResult {
	payload := ssh.Marshal(struct{ Cmd string }{req.Command})
	ch, reqs, err := opener.OpenChannel(conf.SSHRequestExec, payload)
	if err != nil {
		res.ExitCode = -1
		res.Error = fmt.Sprintf("open exec channel: %v", err)
		return res
	}
	defer func() { _ = ch.Close() }()

	// Forward user-supplied env vars (excluding internal Slider control keys),
	// optional alt-shell toggle, and the mandatory SliderCloserEnvVar sentinel.
	if len(req.Env) > 0 {
		keys := make([]string, 0, len(req.Env))
		for k := range req.Env {
			if isReservedSliderEnv(k) || strings.TrimSpace(k) == "" {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ev := struct{ Key, Value string }{k, req.Env[k]}
			if _, rErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(ev)); rErr != nil {
				res.ExitCode = -1
				res.Error = fmt.Sprintf("send env %s: %v", k, rErr)
				return res
			}
		}
	}
	if req.AltShell {
		ev := struct{ Key, Value string }{conf.SliderAltShellEnvVar, "true"}
		if _, rErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(ev)); rErr != nil {
			res.ExitCode = -1
			res.Error = fmt.Sprintf("send alt-shell env: %v", rErr)
			return res
		}
	}
	closer := struct{ Key, Value string }{conf.SliderCloserEnvVar, "true"}
	if _, rErr := ch.SendRequest(conf.SSHRequestEnv, true, ssh.Marshal(closer)); rErr != nil {
		res.ExitCode = -1
		res.Error = fmt.Sprintf("send env closer: %v", rErr)
		return res
	}

	stdout := newLimitedBuffer(maxBytes)
	stderr := newLimitedBuffer(maxBytes)

	var exitCode uint32
	var gotExit bool
	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(stdout, ch)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stderr, ch.Stderr())
	}()
	go func() {
		defer wg.Done()
		for r := range reqs {
			if r.Type == conf.SSHRequestExitStatus && len(r.Payload) >= 4 {
				exitCode = binary.BigEndian.Uint32(r.Payload[:4])
				gotExit = true
			}
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		_ = ch.Close()
		<-done
		res.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		res.ExitCode = -1
		if res.TimedOut {
			res.Error = "command timed out"
		} else {
			res.Error = ctx.Err().Error()
		}
		res.Stdout = stdout.String()
		res.Stderr = stderr.String()
		res.Truncated = stdout.Truncated() || stderr.Truncated()
		return res
	}

	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	res.Truncated = stdout.Truncated() || stderr.Truncated()
	if gotExit {
		res.ExitCode = int(exitCode)
	}
	return res
}

func isReservedSliderEnv(key string) bool {
	return key == conf.SliderCloserEnvVar ||
		key == conf.SliderAltShellEnvVar ||
		key == conf.SliderExecPtyEnvVar
}

func fleetResultHash(r FleetHostResult) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "exit=%d\x00err=%s\x00out=%s\x00stderr=%s", r.ExitCode, r.Error, r.Stdout, r.Stderr)
	return hex.EncodeToString(h.Sum(nil))
}

func groupFleetResults(results []FleetHostResult) []FleetGroup {
	if len(results) == 0 {
		return nil
	}
	byHash := make(map[string]*FleetGroup)
	for _, r := range results {
		g, ok := byHash[r.Hash]
		if !ok {
			g = &FleetGroup{
				Hash:      r.Hash,
				ExitCode:  r.ExitCode,
				Error:     r.Error,
				Stdout:    r.Stdout,
				Stderr:    r.Stderr,
				Truncated: r.Truncated,
			}
			byHash[r.Hash] = g
		}
		g.Count++
		g.Truncated = g.Truncated || r.Truncated
		g.Hosts = append(g.Hosts, r)
	}

	groups := make([]FleetGroup, 0, len(byHash))
	for _, g := range byHash {
		groups = append(groups, *g)
	}

	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Count != groups[j].Count {
			return groups[i].Count > groups[j].Count
		}
		iOK := groups[i].ExitCode == 0 && groups[i].Error == ""
		jOK := groups[j].ExitCode == 0 && groups[j].Error == ""
		if iOK != jOK {
			return iOK
		}
		return groups[i].Hash < groups[j].Hash
	})

	if len(groups) == 1 {
		groups[0].IsConsensus = true
		groups[0].IsAnomaly = false
	} else if len(groups) > 1 {
		if groups[0].Count > groups[1].Count {
			groups[0].IsConsensus = true
			for i := 1; i < len(groups); i++ {
				groups[i].IsAnomaly = true
			}
		} else {
			// Tied largest groups: no single consensus, all groups diverged.
			for i := range groups {
				groups[i].IsAnomaly = true
			}
		}
	}
	return groups
}

// limitedBuffer captures up to limit bytes and discards any overflow while
// still returning len(p), nil so upstream io.Copy drains remote pipes cleanly.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

func clampInt(v, def, minVal, maxVal int) int {
	if v <= 0 {
		return def
	}
	if v < minVal {
		return minVal
	}
	if v > maxVal {
		return maxVal
	}
	return v
}
