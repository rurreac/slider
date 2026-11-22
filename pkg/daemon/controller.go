package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"slider/pkg/operator"
	"slider/pkg/supervisor"

	"slider/pkg/conf"
	"slider/pkg/types"
)

// hubEntry is one attached hub plus GUI-side bookkeeping.
type hubEntry struct {
	client      *operator.Client
	url         string // resolved hub URL (display, local detection)
	rawURL      string // URL as given to Connect (matches saved hubs)
	connectedAt time.Time
}

// HubSummary is the JSON projection of an attached hub for the frontend.
type HubSummary struct {
	Handle       string                      `json:"handle"`
	URL          string                      `json:"url"`
	Host         operator.HostInfo           `json:"host"`
	SessionCount int                         `json:"session_count"`
	ConnectedAt  string                      `json:"connected_at"`
	Local        bool                        `json:"local"`
	Saved        bool                        `json:"saved"`
	Sessions     []types.OperatorSessionInfo `json:"-"`
}

// SessionRow is a session tagged with the hub it belongs to.
type SessionRow struct {
	types.OperatorSessionInfo
	Hub string `json:"hub"`
}

// Controller is the GUI's core: it owns the operator connections, the local
// Slider supervisor, and an event bus that pushes state changes to the UI.
type Controller struct {
	mu   sync.RWMutex
	hubs map[string]*hubEntry

	sup *supervisor.Supervisor
	bus *eventBus

	fwd    *Forwarder
	shells *Shells
	sftp   *Sftp
	ssh    *SSHManager
	watch  *FileWatcher // local copies of remote files opened with an app

	browseMu sync.RWMutex
	browse   func(title string, dir bool, startDir string) (string, error)
	save     func(title, defaultName string) (string, error)
	openWin  func(path, title string, fitMain bool) (func(), error)

	winMu        sync.Mutex
	detachedWins map[string]func() // shell sid -> window close func

	// openShells/openTransfers mirror the workspace's open shell panes and
	// in-progress transfers, reported by the frontend, so the quit guard
	// knows whether to ask for confirmation before exiting. Files tabs on
	// their own do not count: closing one loses nothing.
	openMu        sync.Mutex
	openShells    int
	openTransfers int

	settingsMu sync.Mutex
	settings   Settings

	attemptMu sync.Mutex
	attempts  map[string]hubAttempt // hubKey -> last failed attach

	countsMu     sync.Mutex
	lastSessions sessionSnapshot // hub handle -> sessions at the last poll
	lastCounts   map[string]int  // hub handle -> session count at the last poll
	currentToast *Notification

	uiMu sync.Mutex
	ui   UIHooks

	activity activityLog // the Overview's feed

	ctlMu sync.RWMutex
	ctl   *ctlServer

	workspaces *WorkspaceStore
}

// NewController wires the supervisor's callbacks into the event bus.
func NewController() *Controller {
	c := &Controller{
		hubs:     make(map[string]*hubEntry),
		bus:      newEventBus(),
		attempts: make(map[string]hubAttempt),
	}
	c.sup = supervisor.New(
		func(l supervisor.LogLine) { c.bus.publish("log", l) },
		func(err error) { c.bus.publish("supervisor", c.sup.State()) },
	)
	c.detachedWins = make(map[string]func())
	c.fwd = NewForwarder(c.client, func() { c.bus.publish("forwards", c.fwd.List()) })
	c.fwd.onEvent = c.noteForward
	c.shells = NewShells(c.client, c.onShellClosed)
	c.sftp = NewSftp(c.client, func(p TransferProgress) { c.bus.publish("transfer", p) })
	// Copies of remote files opened locally never outlive a run: sweep what a
	// crash or force quit may have left behind.
	_ = os.RemoveAll(openedFilesDir())
	c.watch = NewFileWatcher(time.Second, func(f WatchedFile) { c.bus.publish("filechange", f) })
	c.settings = loadSettings()
	c.workspaces = newWorkspaceStore()
	c.ssh = newSSHManager(c.SSHAgentConfig)
	c.fwd.SetSSH(c.ssh)
	c.shells.SetSSH(c.ssh)
	c.sftp.SetSSH(c.ssh)
	c.startPolling(3 * time.Second)
	return c
}

// SSH returns the Direct SSH host manager.
func (c *Controller) SSH() *SSHManager { return c.ssh }

// Workspaces returns the server-side Sessions & Layout Blueprints store.
func (c *Controller) Workspaces() *WorkspaceStore { return c.workspaces }

// SSHAgentConfig returns the persisted SSH agent mode and custom socket path.
func (c *Controller) SSHAgentConfig() (string, string) {
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	mode := c.settings.SSHAgentMode
	if mode == "" {
		mode = "auto"
	}
	return mode, c.settings.SSHAgentSocket
}

// SetSSHAgent updates the persisted SSH agent selection and resets pooled SSH
// connections so new dials use the updated agent.
func (c *Controller) SetSSHAgent(mode, socket string) error {
	c.settingsMu.Lock()
	c.settings.SSHAgentMode = mode
	c.settings.SSHAgentSocket = socket
	err := saveSettings(c.settings)
	c.settingsMu.Unlock()
	if err == nil && c.ssh != nil {
		c.ssh.CloseAll()
	}
	return err
}

// Appearance returns the resolved theme, pane style, chrome density,
// interface style, and tinted-glass flag.
func (c *Controller) Appearance() (theme, paneStyle, density, ifaceStyle string, tintGlass bool) {
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	theme = c.settings.Theme
	switch theme {
	case "obsidian", "tokyo", "catppuccin", "paper", "system":
	case "dark":
		theme = "obsidian"
	case "light":
		theme = "paper"
	default:
		theme = "system"
	}
	paneStyle = c.settings.PaneStyle
	if paneStyle != "hairline" {
		paneStyle = "comfortable"
	}
	density = c.settings.ChromeDensity
	if density != "zen" {
		density = "balanced"
	}
	ifaceStyle = c.settings.InterfaceStyle
	if ifaceStyle != "classic" {
		ifaceStyle = "glass"
	}
	tintGlass = c.settings.TintGlass == nil || *c.settings.TintGlass
	return theme, paneStyle, density, ifaceStyle, tintGlass
}

// SetAppearance updates any non-empty appearance fields and persists them.
func (c *Controller) SetAppearance(theme, paneStyle, density, ifaceStyle string, tintGlass *bool) error {
	if theme != "" {
		switch theme {
		case "system", "obsidian", "tokyo", "catppuccin", "paper", "dark", "light":
		default:
			return fmt.Errorf("unknown theme %q", theme)
		}
	}
	if paneStyle != "" && paneStyle != "comfortable" && paneStyle != "hairline" {
		return fmt.Errorf("unknown pane style %q", paneStyle)
	}
	if density != "" && density != "balanced" && density != "zen" {
		return fmt.Errorf("unknown chrome density %q", density)
	}
	if ifaceStyle != "" && ifaceStyle != "glass" && ifaceStyle != "classic" {
		return fmt.Errorf("unknown interface style %q", ifaceStyle)
	}
	c.settingsMu.Lock()
	if theme != "" {
		if theme == "dark" {
			theme = "obsidian"
		} else if theme == "light" {
			theme = "paper"
		}
		c.settings.Theme = theme
	}
	if paneStyle != "" {
		c.settings.PaneStyle = paneStyle
	}
	if density != "" {
		c.settings.ChromeDensity = density
	}
	if ifaceStyle != "" {
		c.settings.InterfaceStyle = ifaceStyle
	}
	if tintGlass != nil {
		v := *tintGlass
		c.settings.TintGlass = &v
	}
	err := saveSettings(c.settings)
	c.settingsMu.Unlock()
	return err
}

// PublishSSHChanged pushes updated hub and session snapshots after adding or
// removing a saved Direct SSH host.
func (c *Controller) PublishSSHChanged() {
	c.bus.publish("hubs", c.Hubs())
	if sess, err := c.Sessions(); err == nil {
		c.bus.publish("sessions", sess)
	}
}

// Settings returns the persisted settings.
// SetOpenTabs records how many shell panes are open and how many transfers
// are in progress. The frontend posts this when they change.
func (c *Controller) SetOpenTabs(shells, transfers int) {
	c.openMu.Lock()
	c.openShells, c.openTransfers = shells, transfers
	c.openMu.Unlock()
}

// OpenTabs returns the last reported open shell panes and in-progress
// transfers.
func (c *Controller) OpenTabs() (shells, transfers int) {
	c.openMu.Lock()
	defer c.openMu.Unlock()
	return c.openShells, c.openTransfers
}

func (c *Controller) Settings() Settings {
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	return c.settings
}

// SetLocalAutostart persists whether the local hub starts with the app.
func (c *Controller) SetLocalAutostart(enabled bool) error {
	c.settingsMu.Lock()
	c.settings.Local.Autostart = enabled
	s := c.settings
	c.settingsMu.Unlock()
	return saveSettings(s)
}

// rememberConfig persists the full local-hub config from the latest successful
// run, preserving the independently-toggled autostart flag.
func (c *Controller) rememberConfig(cfg LocalHubConfig) {
	c.settingsMu.Lock()
	cfg.Autostart = c.settings.Local.Autostart
	c.settings.Local = cfg
	s := c.settings
	c.settingsMu.Unlock()
	_ = saveSettings(s)
}

// MaybeAutostart launches the local hub at app start when autostart is enabled.
func (c *Controller) MaybeAutostart() {
	cfg := c.Settings().Local
	if !cfg.Autostart || cfg.Bin == "" {
		return
	}
	if err := c.StartLocalHub(cfg); err != nil {
		c.logGUI("Autostart failed: " + err.Error())
	}
}

// client resolves a hub handle to its operator client.
func (c *Controller) client(handle string) (*operator.Client, error) {
	e, err := c.get(handle)
	if err != nil {
		return nil, err
	}
	return e.client, nil
}

// Forwarder and Shells expose the session-command managers to the API layer.
func (c *Controller) Forwarder() *Forwarder { return c.fwd }
func (c *Controller) Shells() *Shells       { return c.shells }

// startPolling periodically refreshes live data for attached hubs and pushes it
// to the UI, so values like each hub's session count stay current without the
// user clicking refresh.
func (c *Controller) startPolling(interval time.Duration) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			c.mu.RLock()
			n := len(c.hubs)
			c.mu.RUnlock()
			if n == 0 {
				continue
			}
			snap, counts := c.pollSessions()
			c.bus.publish("hubcounts", counts)
			c.noteSessions(snap, counts)
			// Signal the sessions view to reload if it is open.
			c.bus.publish("sessions", nil)
		}
	}()
}

// Bus exposes the event bus for the SSE endpoint.
func (c *Controller) Bus() *eventBus { return c.bus }

// SetBrowser installs the native file-dialog function. It is wired in main once
// the application and window exist, since the dialog must attach to the window.
func (c *Controller) SetBrowser(fn func(title string, dir bool, startDir string) (string, error)) {
	c.browseMu.Lock()
	c.browse = fn
	c.browseMu.Unlock()
}

// Home returns the user's home directory (the default SFTP local working dir).
func (c *Controller) Home() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return "."
}

// SetSaver installs the native save-file dialog function.
func (c *Controller) SetSaver(fn func(title, defaultName string) (string, error)) {
	c.browseMu.Lock()
	c.save = fn
	c.browseMu.Unlock()
}

// SetWindowOpener installs the function that opens a new app window at a path.
// It returns a function that closes that window.
func (c *Controller) SetWindowOpener(fn func(path, title string, fitMain bool) (func(), error)) {
	c.browseMu.Lock()
	c.openWin = fn
	c.browseMu.Unlock()
}

// DetachShell opens the given shell session in its own window. The backend shell
// is unchanged — the new window simply attaches to the same stream — so no shell
// is recreated. The window is closed automatically when the shell exits.
func (c *Controller) DetachShell(sid string) error {
	if !c.shells.Exists(sid) {
		return fmt.Errorf("no shell with id %q", sid)
	}
	c.browseMu.RLock()
	fn := c.openWin
	c.browseMu.RUnlock()
	if fn == nil {
		return fmt.Errorf("window opener not available")
	}
	closeWin, err := fn("/shell.html?sid="+sid, "Slider shell", false)
	if err != nil {
		return err
	}
	c.winMu.Lock()
	c.detachedWins[sid] = closeWin
	c.winMu.Unlock()
	return nil
}

// onShellClosed closes a detached shell's window when its shell ends, and
// notes in the activity feed a shell that exited on its own.
func (c *Controller) onShellClosed(sid string, ss *shellSession, exited bool) {
	c.winMu.Lock()
	closeWin := c.detachedWins[sid]
	delete(c.detachedWins, sid)
	c.winMu.Unlock()
	if closeWin != nil {
		closeWin()
	}
	if exited {
		c.noteShellExit(ss)
	}
}

// Browse opens a native file (or directory) picker, optionally starting in
// startDir, and returns the chosen path. Empty path with nil error = cancelled.
func (c *Controller) Browse(title string, dir bool, startDir string) (string, error) {
	c.browseMu.RLock()
	fn := c.browse
	c.browseMu.RUnlock()
	if fn == nil {
		return "", fmt.Errorf("file dialog is not available")
	}
	return fn(title, dir, startDir)
}

// Save opens a native save-file dialog and returns the chosen path (empty if cancelled).
func (c *Controller) saveDialog(title, defaultName string) (string, error) {
	c.browseMu.RLock()
	fn := c.save
	c.browseMu.RUnlock()
	if fn == nil {
		return "", fmt.Errorf("save dialog is not available")
	}
	return fn(title, defaultName)
}

// SFTP operations -----------------------------------------------------------

// DetachFiles opens the SFTP browser for a session in its own window. SFTP
// operations are stateless per request, so the new window just reconnects.
func (c *Controller) DetachFiles(hub string, id int64) error {
	c.browseMu.RLock()
	fn := c.openWin
	c.browseMu.RUnlock()
	if fn == nil {
		return fmt.Errorf("window opener not available")
	}
	// The browser gets a window the size of the in-app Files modal.
	_, err := fn(fmt.Sprintf("/files.html?hub=%s&id=%d", url.QueryEscape(hub), id), "Slider files", true)
	return err
}

// SftpList returns a directory listing for a session (empty dir = home).
func (c *Controller) SftpList(hub string, id int64, dir string) (SftpListing, error) {
	return c.sftp.List(hub, id, dir)
}

// SftpMkdir creates a remote directory.
func (c *Controller) SftpMkdir(hub string, id int64, dir string) error {
	return c.sftp.Mkdir(hub, id, dir)
}

// SftpRemove deletes a remote file or empty directory.
func (c *Controller) SftpRemove(hub string, id int64, p string) error {
	return c.sftp.Remove(hub, id, p)
}

// SftpDownload downloads a remote file or directory into the local working
// directory (keeping its name). Returns the saved local path. xfer is the
// frontend's transfer id for progress events; empty means no progress.
func (c *Controller) SftpDownload(hub string, id int64, remote, localDir, xfer string) (string, error) {
	if localDir == "" {
		localDir = c.Home()
	}
	return c.sftp.Download(hub, id, remote, localDir, xfer)
}

// SftpUpload prompts for a local file (starting in localDir), uploads it into a
// remote directory, and returns the uploaded name plus the directory the file
// came from (so the UI can remember it). Empty name = cancelled.
func (c *Controller) SftpUpload(hub string, id int64, remoteDir, localDir string) (name, fromDir string, err error) {
	if localDir == "" {
		localDir = c.Home()
	}
	local, bErr := c.Browse("Upload a file", false, localDir)
	if bErr != nil {
		return "", "", bErr
	}
	if local == "" {
		return "", "", nil // cancelled
	}
	n, uErr := c.sftp.Put(hub, id, local, remoteDir, "")
	if uErr != nil {
		return "", "", uErr
	}
	return n, filepath.Dir(local), nil
}

// SftpTree lists everything under a remote directory.
func (c *Controller) SftpTree(hub string, id int64, dir string) (TreeListing, error) {
	return c.sftp.Tree(hub, id, dir)
}

// LocalTree lists everything under a local directory.
func (c *Controller) LocalTree(dir string) (TreeListing, error) {
	return localTree(dir)
}

// SftpConflicts lists what a transfer would overwrite (see Sftp.Conflicts).
func (c *Controller) SftpConflicts(hub string, id int64, dir, src, dstDir string) ([]string, error) {
	return c.sftp.Conflicts(hub, id, dir, src, dstDir)
}

// SftpCopy streams a path from one host into a directory on another (see
// Sftp.Copy). Returns the copied base name.
func (c *Controller) SftpCopy(src Host, srcPath string, dst Host, dstDir, xfer string) (string, error) {
	return c.sftp.Copy(src, srcPath, dst, dstDir, xfer)
}

// SftpCancel stops a running transfer by its id; false when none is running
// under that id (it already finished, or never reported progress).
func (c *Controller) SftpCancel(xfer string) bool {
	return c.sftp.Cancel(xfer)
}

// SftpCopyConflicts lists what a host-to-host copy would overwrite.
func (c *Controller) SftpCopyConflicts(src Host, srcPath string, dst Host, dstDir string) ([]string, error) {
	return c.sftp.CopyConflicts(src, srcPath, dst, dstDir)
}

// SftpRename moves/renames a remote path (same-side drag within the hub).
func (c *Controller) SftpRename(hub string, id int64, from, to string) error {
	return c.sftp.Rename(hub, id, from, to)
}

// LocalMove moves/renames a local path (same-side drag within the local pane).
func (c *Controller) LocalMove(from, to string) error {
	return os.Rename(from, to)
}

// LocalMkdir creates a local directory.
func (c *Controller) LocalMkdir(dir string) error {
	return os.Mkdir(dir, 0o755)
}

// LocalRemove deletes a local file, or a directory and everything inside it
// (same semantics as the remote SftpRemove). The UI confirms first.
func (c *Controller) LocalRemove(p string) error {
	if p == "" || filepath.Clean(p) == string(filepath.Separator) || filepath.Clean(p) == c.Home() {
		return fmt.Errorf("refusing to delete %q", p)
	}
	return os.RemoveAll(p)
}

// LocalOpen opens a local path with the OS default application.
func (c *Controller) LocalOpen(p string) error {
	if _, err := os.Stat(p); err != nil {
		return err
	}
	return openWithOS(p)
}

// OpenURL opens a web or mail link in the system browser (a link clicked in
// a terminal). Only http, https and mailto are accepted: anything else that
// looks like a URL in a shell's output stays text.
func (c *Controller) OpenURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "mailto":
	default:
		return fmt.Errorf("not a web link: %q", raw)
	}
	return openWithOS(u.String())
}

// openWithOS hands a path or URL to the desktop's default handler.
func openWithOS(target string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	return cmd.Start()
}

// openedFilesDir is where remote files opened locally are cached.
func openedFilesDir() string { return filepath.Join(os.TempDir(), "slider-files") }

// SftpOpen downloads a remote file into a per-session temp folder and opens it
// with the OS default application. With edit set, the copy is writable and
// watched so saves can be uploaded back; otherwise it is made read-only so the
// application can't give the impression that a save reached the remote.
// Returns the watch entry (with the local copy's path), unwatched when !edit.
func (c *Controller) SftpOpen(hub string, id int64, remote string, edit bool) (WatchedFile, error) {
	dir := filepath.Join(openedFilesDir(), fmt.Sprintf("%s-%d", sanitizeHandle(hub), id))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return WatchedFile{}, err
	}
	var remoteMtime time.Time
	if fi, sErr := c.sftp.Stat(hub, id, remote); sErr == nil {
		remoteMtime = fi.ModTime()
	}
	// A previous read-only copy must be writable again before overwriting it.
	_ = os.Chmod(filepath.Join(dir, path.Base(remote)), 0o600)
	saved, err := c.sftp.Download(hub, id, remote, dir, "")
	if err != nil {
		return WatchedFile{}, err
	}
	if !edit {
		// Forget any earlier watch on this file: edits are not wanted now.
		for _, f := range c.watch.List(hub, id) {
			if f.Remote == remote {
				c.watch.Forget(f.ID)
			}
		}
		if err := os.Chmod(saved, 0o444); err != nil {
			return WatchedFile{}, err
		}
		if err := c.LocalOpen(saved); err != nil {
			return WatchedFile{}, err
		}
		return WatchedFile{Hub: hub, SessionID: id, Remote: remote, Local: saved, Name: path.Base(remote)}, nil
	}
	if err := os.Chmod(saved, 0o600); err != nil {
		return WatchedFile{}, err
	}
	if err := c.LocalOpen(saved); err != nil {
		return WatchedFile{}, err
	}
	return c.watch.Add(hub, id, remote, saved, remoteMtime), nil
}

// WatchedFiles lists the opened remote files for a session (pending first).
func (c *Controller) WatchedFiles(hub string, id int64) []WatchedFile {
	return c.watch.List(hub, id)
}

// ErrRemoteChanged reports that the server copy moved since the file was opened.
var ErrRemoteChanged = fmt.Errorf("the remote file changed since you opened it")

// WatchedUpload puts the edited local copy back over the remote file. Unless
// force is set, it refuses when the remote mtime moved since open/last upload.
func (c *Controller) WatchedUpload(id string, force bool, xfer string) (WatchedFile, error) {
	f, ok := c.watch.Get(id)
	if !ok {
		return WatchedFile{}, fmt.Errorf("unknown file")
	}
	base := c.watch.RemoteMtime(id)
	if !force && !base.IsZero() {
		if fi, sErr := c.sftp.Stat(f.Hub, f.SessionID, f.Remote); sErr == nil && fi.ModTime().After(base) {
			return f, ErrRemoteChanged
		}
	}
	if _, err := c.sftp.Put(f.Hub, f.SessionID, f.Local, path.Dir(f.Remote), xfer); err != nil {
		return f, err
	}
	var now time.Time
	if fi, sErr := c.sftp.Stat(f.Hub, f.SessionID, f.Remote); sErr == nil {
		now = fi.ModTime()
	}
	c.watch.Synced(id, now)
	f, _ = c.watch.Get(id)
	return f, nil
}

// WatchedDismiss ignores the current local change but keeps watching.
func (c *Controller) WatchedDismiss(id string) { c.watch.Dismiss(id) }

// WatchedForget stops watching an opened file and deletes its local copy.
func (c *Controller) WatchedForget(id string) {
	f, ok := c.watch.Get(id)
	c.watch.Forget(id)
	if ok && f.Local != "" && strings.HasPrefix(f.Local, openedFilesDir()) {
		_ = os.Chmod(f.Local, 0o600) // read-only copies must be writable to remove on Windows
		_ = os.Remove(f.Local)
	}
}

// sanitizeHandle keeps a hub handle safe for use as a path component.
func sanitizeHandle(h string) string {
	out := make([]rune, 0, len(h))
	for _, r := range h {
		if r == '/' || r == '\\' || r == ':' || r == ' ' {
			r = '_'
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return "hub"
	}
	return string(out)
}

// SftpPut uploads an explicit local path (file or directory) into a remote
// directory — used by the dual-pane view's drag-drop and transfer buttons.
func (c *Controller) SftpPut(hub string, id int64, local, remoteDir, xfer string) (string, error) {
	return c.sftp.Put(hub, id, local, remoteDir, xfer)
}

// LocalEntry is one local-filesystem entry for the dual-pane view.
type LocalEntry struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Mode     string `json:"mode"`
	IsDir    bool   `json:"is_dir"`
	Modified string `json:"modified"`
}

// LocalListing is a local directory listing at a resolved absolute path.
type LocalListing struct {
	Path    string       `json:"path"`
	Entries []LocalEntry `json:"entries"`
}

// LocalList lists a local directory (empty path = home).
func (c *Controller) LocalList(dir string) (LocalListing, error) {
	if dir == "" {
		dir = c.Home()
	}
	abs, aErr := filepath.Abs(dir)
	if aErr == nil {
		dir = abs
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		return LocalListing{}, err
	}
	out := LocalListing{Path: dir}
	for _, de := range des {
		e := LocalEntry{Name: de.Name(), IsDir: de.IsDir()}
		if fi, iErr := de.Info(); iErr == nil {
			e.Size = fi.Size()
			e.Mode = fi.Mode().String()
			e.Modified = fi.ModTime().Format(time.RFC3339)
		}
		out.Entries = append(out.Entries, e)
	}
	sort.Slice(out.Entries, func(i, j int) bool {
		if out.Entries[i].IsDir != out.Entries[j].IsDir {
			return out.Entries[i].IsDir
		}
		return out.Entries[i].Name < out.Entries[j].Name
	})
	return out, nil
}

// Connect attaches to a hub and begins watching its connection.
func (c *Controller) Connect(cfg operator.DialConfig) (HubSummary, error) {
	return c.connectInternal(cfg, true)
}

func (c *Controller) connectInternal(cfg operator.DialConfig, logActivityOnErr bool) (HubSummary, error) {
	client, err := operator.Dial(cfg)
	c.recordAttempt(cfg.URL, err)
	if err != nil {
		if logActivityOnErr {
			c.LogActivity(Activity{Kind: "hub_failed", HubName: hubDisplay(cfg.URL), URL: cfg.URL, Detail: err.Error(), Text: hubDisplay(cfg.URL) + ": attach failed, " + err.Error()})
		}
		return HubSummary{}, err
	}

	entry := &hubEntry{client: client, url: client.URL(), rawURL: cfg.URL, connectedAt: time.Now()}
	name := client.Host().Hostname
	if name == "" {
		name = client.Handle()
	}

	c.mu.Lock()
	if old, ok := c.hubs[client.Handle()]; ok {
		old.client.Close()
	}
	c.hubs[client.Handle()] = entry
	c.mu.Unlock()

	client.SetEventHandler(func(ev types.OperatorEvent) {
		c.handleOperatorEvent(client.Handle(), ev)
	})

	// Watch for disconnect and drop the hub when the link closes.
	go func() {
		_ = client.Wait()
		c.mu.Lock()
		if cur, ok := c.hubs[client.Handle()]; ok && cur == entry {
			delete(c.hubs, client.Handle())
		}
		c.mu.Unlock()
		c.fwd.StopByHub(client.Handle())
		c.bus.publish("hubs", c.hubsLocked())
		c.bus.publish("savedhubs", c.SavedHubs())
		c.LogActivity(Activity{Kind: "hub_detached", Hub: client.Handle(), HubName: name, URL: cfg.URL, Text: name + " detached: connection lost"})
	}()

	c.bus.publish("hubs", c.Hubs())
	c.LogActivity(Activity{Kind: "hub_attached", Hub: client.Handle(), HubName: name, URL: cfg.URL, Text: name + " attached"})
	return c.summaryFor(entry), nil
}

// Disconnect detaches from a hub by handle.
func (c *Controller) Disconnect(handle string) error {
	c.mu.Lock()
	entry, ok := c.hubs[handle]
	if ok {
		delete(c.hubs, handle)
	}
	c.mu.Unlock()
	if !ok {
		return fmt.Errorf("no attached hub with handle %q", handle)
	}
	name := entry.client.Host().Hostname
	if name == "" {
		name = handle
	}
	c.fwd.StopByHub(handle)
	entry.client.Close()
	had := c.forgetSessions(handle)
	c.bus.publish("hubs", c.Hubs())
	c.bus.publish("savedhubs", c.SavedHubs())
	n := detachNotification(handle, name, entry.url, c.isSavedHub(entry.rawURL), had)
	c.countsMu.Lock()
	n.Hubs, n.Sessions = c.totalsLocked()
	c.countsMu.Unlock()
	c.notify(n)
	c.LogActivity(Activity{Kind: "hub_detached", Hub: handle, HubName: name, URL: entry.rawURL, Text: name + " detached"})
	return nil
}

// Hubs returns summaries for all attached hubs, pulling a fresh session count.
func (c *Controller) Hubs() []HubSummary {
	c.mu.RLock()
	entries := make([]*hubEntry, 0, len(c.hubs))
	for _, e := range c.hubs {
		entries = append(entries, e)
	}
	c.mu.RUnlock()

	out := make([]HubSummary, 0, len(entries)+1)
	for _, e := range entries {
		out = append(out, c.summaryFor(e))
	}
	if c.ssh != nil {
		if sshHosts := c.ssh.List(); len(sshHosts) > 0 {
			out = append(out, HubSummary{
				Handle:       sshHubHandle,
				URL:          "ssh",
				Host:         operator.HostInfo{Hostname: "Direct SSH"},
				SessionCount: len(sshHosts),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Handle < out[j].Handle })
	return out
}

func (c *Controller) hubsLocked() []HubSummary { return c.Hubs() }

func (c *Controller) summaryFor(e *hubEntry) HubSummary {
	s := HubSummary{
		Handle:      e.client.Handle(),
		URL:         e.url,
		Host:        e.client.Host(),
		ConnectedAt: e.connectedAt.Format(time.RFC3339),
		Local:       c.isLocalHub(e.url),
		Saved:       c.isSavedHub(e.rawURL),
	}
	if n, err := e.client.SessionCount(); err == nil {
		s.SessionCount = n
	}
	return s
}

// hubLabel returns "local" for the locally launched hub, else the handle.
func (c *Controller) hubLabel(handle string) string {
	if e, err := c.get(handle); err == nil && c.isLocalHub(e.url) {
		return "local"
	}
	return handle
}

// isLocalHub reports whether a hub URL points at the Slider hub this app
// launched and supervises: a loopback host on the supervised port.
func (c *Controller) isLocalHub(raw string) bool {
	st := c.sup.State()
	if !st.Running {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
	default:
		return false
	}
	return u.Port() == supervisedPort(st.Args)
}

// supervisedPort extracts the --port value from launch args (default 8080).
func supervisedPort(args []string) string {
	for i, a := range args {
		if a == "--port" && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, "--port=") {
			return strings.TrimPrefix(a, "--port=")
		}
	}
	return "8080"
}

// Sessions pulls a fresh, merged session list across every attached hub.
func (c *Controller) Sessions() ([]SessionRow, error) {
	c.mu.RLock()
	entries := make([]*hubEntry, 0, len(c.hubs))
	for _, e := range c.hubs {
		entries = append(entries, e)
	}
	c.mu.RUnlock()

	var rows []SessionRow
	var firstErr error
	for _, e := range entries {
		list, err := e.client.ListSessions()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, s := range list {
			rows = append(rows, SessionRow{OperatorSessionInfo: s, Hub: e.client.Handle()})
		}
	}
	if c.ssh != nil {
		for _, h := range c.ssh.List() {
			sys := h.System
			if sys == "" {
				sys = "linux"
			}
			rows = append(rows, SessionRow{
				OperatorSessionInfo: types.OperatorSessionInfo{
					ID:         h.ID,
					HostID:     "ssh:" + h.Name,
					Role:       "ssh",
					Hostname:   h.Name,
					User:       h.effectiveUser(),
					System:     sys,
					RemoteAddr: h.addr(),
					Tags:       append([]string(nil), h.Tags...),
					PtyOn:      true,
				},
				Hub: sshHubHandle,
			})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Hub != rows[j].Hub {
			return rows[i].Hub < rows[j].Hub
		}
		return rows[i].ID < rows[j].ID
	})
	if rows == nil && firstErr != nil {
		return nil, firstErr
	}
	return rows, nil
}

// HostRow is a registry entry tagged with the hub it belongs to.
type HostRow struct {
	types.OperatorHostInfo
	Hub string `json:"hub"`
}

// AllHosts merges the host registries of every attached hub. Hubs whose
// registry is disabled contribute nothing; a hub that fails to answer is
// reported in errs (keyed by handle) without hiding the others.
func (c *Controller) AllHosts() (rows []HostRow, errs map[string]string) {
	c.mu.RLock()
	entries := make([]*hubEntry, 0, len(c.hubs))
	for _, e := range c.hubs {
		entries = append(entries, e)
	}
	c.mu.RUnlock()

	rows = []HostRow{}
	errs = map[string]string{}
	for _, e := range entries {
		list, err := e.client.ListHosts()
		if err != nil {
			errs[e.client.Handle()] = err.Error()
			continue
		}
		if !list.Enabled {
			continue
		}
		for _, h := range list.Hosts {
			rows = append(rows, HostRow{OperatorHostInfo: h, Hub: e.client.Handle()})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Hub != rows[j].Hub {
			return rows[i].Hub < rows[j].Hub
		}
		return rows[i].HostID < rows[j].HostID
	})
	return rows, errs
}

// Hosts returns a hub's host registry.
func (c *Controller) Hosts(handle string) (types.OperatorRegistryList, error) {
	e, err := c.get(handle)
	if err != nil {
		return types.OperatorRegistryList{}, err
	}
	return e.client.ListHosts()
}

// Certs returns a hub's client-certificate jar.
func (c *Controller) Certs(handle string) ([]types.OperatorCertItem, error) {
	e, err := c.get(handle)
	if err != nil {
		return nil, err
	}
	return e.client.ListCerts()
}

// NewCert mints a new jar entry on a hub.
func (c *Controller) NewCert(handle string) (types.OperatorCertItem, error) {
	e, err := c.get(handle)
	if err != nil {
		return types.OperatorCertItem{}, err
	}
	return e.client.NewCert()
}

// certItem finds a jar entry by id on a hub.
func (c *Controller) certItem(handle string, id int64) (types.OperatorCertItem, error) {
	certs, err := c.Certs(handle)
	if err != nil {
		return types.OperatorCertItem{}, err
	}
	for _, it := range certs {
		if it.ID == id {
			return it, nil
		}
	}
	return types.OperatorCertItem{}, fmt.Errorf("no certificate with id %d", id)
}

// CertKeys returns a jar entry's key material in all forms (base64, SSH pub/priv).
func (c *Controller) CertKeys(handle string, id int64) (certKeys, error) {
	it, err := c.certItem(handle, id)
	if err != nil {
		return certKeys{}, err
	}
	return deriveCertKeys(it.PrivateKey, it.FingerPrint)
}

// CertSave writes one form of a jar entry's key to a user-chosen file.
// kind is "key" (base64), "ssh_public", or "ssh_private". Empty return = cancelled.
func (c *Controller) CertSave(handle string, id int64, kind string) (string, error) {
	ks, err := c.CertKeys(handle, id)
	if err != nil {
		return "", err
	}
	label := c.hubLabel(handle)
	var content, defName string
	switch kind {
	case "key":
		content, defName = ks.PrivateKey, fmt.Sprintf("cert-%s-%d.b64", label, id)
	case "ssh_public":
		content, defName = ks.SSHPublic, fmt.Sprintf("cert-%s-%d.pub", label, id)
	case "ssh_private":
		content, defName = ks.SSHPrivate, fmt.Sprintf("cert-%s-%d", label, id)
	default:
		return "", fmt.Errorf("unknown key kind %q", kind)
	}
	local, err := c.saveDialog("Save "+defName, defName)
	if err != nil {
		return "", err
	}
	if local == "" {
		return "", nil
	}
	if wErr := os.WriteFile(local, []byte(content), 0o600); wErr != nil {
		return "", wErr
	}
	return local, nil
}

// caKeys is the hub CA material in PEM form for the frontend.
type caKeys struct {
	CertPEM string `json:"cert"`
	KeyPEM  string `json:"key"`
}

// CAKeys pulls the hub's CA certificate and key (PEM).
func (c *Controller) CAKeys(handle string) (caKeys, error) {
	e, err := c.get(handle)
	if err != nil {
		return caKeys{}, err
	}
	resp, dErr := e.client.DumpCA()
	if dErr != nil {
		return caKeys{}, dErr
	}
	return caKeys{CertPEM: string(resp.CertPEM), KeyPEM: string(resp.KeyPEM)}, nil
}

// CASave writes the hub CA certificate or key to a user-chosen file.
// kind is "cert" or "key". Empty return = cancelled.
func (c *Controller) CASave(handle, kind string) (string, error) {
	ks, err := c.CAKeys(handle)
	if err != nil {
		return "", err
	}
	label := c.hubLabel(handle)
	var content, defName string
	switch kind {
	case "cert":
		content, defName = ks.CertPEM, fmt.Sprintf("ca-%s.pem", label)
	case "key":
		content, defName = ks.KeyPEM, fmt.Sprintf("ca-%s-key.pem", label)
	default:
		return "", fmt.Errorf("unknown CA kind %q", kind)
	}
	if content == "" {
		return "", fmt.Errorf("the hub did not return a CA %s", kind)
	}
	local, sErr := c.saveDialog("Save "+defName, defName)
	if sErr != nil {
		return "", sErr
	}
	if local == "" {
		return "", nil
	}
	if wErr := os.WriteFile(local, []byte(content), 0o600); wErr != nil {
		return "", wErr
	}
	return local, nil
}

// RemoveCert drops a jar entry on a hub.
func (c *Controller) RemoveCert(handle string, id int64) error {
	e, err := c.get(handle)
	if err != nil {
		return err
	}
	return e.client.RemoveCert(id)
}

// ConnectListener tells a hub to dial a listening client and adopt it as an
// agent session. The cert/key paths in req are resolved on that hub (it runs
// the connector), not on this machine.
func (c *Controller) ConnectListener(handle string, req types.OperatorConnectRequest) error {
	e, err := c.get(handle)
	if err != nil {
		return err
	}
	if err := e.client.ConnectListener(req); err != nil {
		return err
	}
	// A new agent/l session landed on the hub; refresh now so the UI shows it
	// without waiting for the next poll tick.
	snap, counts := c.pollSessions()
	c.bus.publish("hubcounts", counts)
	c.noteSessions(snap, counts)
	c.bus.publish("sessions", nil)
	return nil
}

func (c *Controller) get(handle string) (*hubEntry, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.hubs[handle]
	if !ok {
		return nil, fmt.Errorf("no attached hub with handle %q", handle)
	}
	return e, nil
}

// LocalDefaults reports autodetected inputs for the Local hub launcher: the
// slider binary on PATH, and any previously generated TLS material in the
// slider home. Missing items come back empty so the UI leaves them blank.
type LocalDefaults struct {
	Bin  string `json:"bin"`
	Home string `json:"home"` // Slider's default home (S_HOME fallback)
	Cert string `json:"cert"`
	Key  string `json:"key"`
	CA   string `json:"ca"`
	// OperatorCert/OperatorKey are the client certificate this app issued for
	// itself against the local CA (see ensureOperatorClientCert), offered as
	// the default when a hub connection enables mTLS.
	OperatorCert string `json:"operator_cert"`
	OperatorKey  string `json:"operator_key"`
}

// LocalDefaults returns autodetected Local-hub inputs. rememberedBin is the
// binary path the UI last saved: it is used only if it still exists, otherwise
// the field is left blank. With no remembered path, the binary is detected on
// PATH instead.
func (c *Controller) LocalDefaults(rememberedBin string) LocalDefaults {
	home := conf.GetSliderHome()
	d := LocalDefaults{Home: home}
	if rememberedBin != "" {
		if fileExists(rememberedBin) {
			d.Bin = rememberedBin
		}
		// Remembered but missing: leave blank (no PATH fallback).
	} else if p, err := exec.LookPath("slider"); err == nil {
		d.Bin = p
	}
	if p := home + "localhost.crt"; fileExists(p) {
		d.Cert = p
	}
	if p := home + "localhost.key"; fileExists(p) {
		d.Key = p
	}
	if p := home + "ca_cert.pem"; fileExists(p) {
		d.CA = p
	}
	if p := home + "operator.crt"; fileExists(p) {
		d.OperatorCert = p
	}
	if p := home + "operator.key"; fileExists(p) {
		d.OperatorKey = p
	}
	return d
}

// buildHubArgs builds the `slider hub` argument list from a config. The hub
// preset forces auth/TLS/headless/CA-store/registry, so only the listener TLS
// material, health endpoint, and the optional port/address/verbosity are passed.
func buildHubArgs(cfg LocalHubConfig) []string {
	args := []string{"hub", "--http-health", "--listener-cert", cfg.Cert, "--listener-key", cfg.Key}
	if cfg.CAEnable && cfg.CA != "" {
		args = append(args, "--listener-ca", cfg.CA)
	}
	if cfg.Port != "" && cfg.Port != "8080" {
		args = append(args, "--port", cfg.Port)
	}
	if cfg.Address != "" && cfg.Address != "0.0.0.0" {
		args = append(args, "--address", cfg.Address)
	}
	if cfg.Verbose != "" && cfg.Verbose != "info" {
		args = append(args, "--verbose", cfg.Verbose)
	}
	return args
}

// localHubMissing returns the human names of any mandatory fields not set.
func localHubMissing(cfg LocalHubConfig) []string {
	var miss []string
	if cfg.Bin == "" {
		miss = append(miss, "binary path")
	}
	if cfg.Cert == "" {
		miss = append(miss, "TLS listener certificate")
	}
	if cfg.Key == "" {
		miss = append(miss, "TLS listener key")
	}
	if cfg.CAEnable && cfg.CA == "" {
		miss = append(miss, "client-certificate CA")
	}
	return miss
}

// useLocalhostCert returns the home's localhost certificate, key and CA, using
// the existing files if present and creating them (via GenerateCerts) otherwise.
func (c *Controller) useLocalhostCert(home string) (localHubTLS, error) {
	if home == "" {
		home = conf.GetSliderHome()
	}
	cert := filepath.Join(home, "localhost.crt")
	key := filepath.Join(home, "localhost.key")
	ca := filepath.Join(home, "ca_cert.pem")
	if fileExists(cert) && fileExists(key) && fileExists(ca) {
		return localHubTLS{Cert: cert, Key: key, CA: ca}, nil
	}
	return GenerateCerts([]string{"localhost"}, home, false)
}

// StartLocalHub validates a local-hub config, provisions the localhost cert when
// chosen, starts the process (with S_HOME in its environment when set), remembers
// the user's config on success, and auto-attaches.
func (c *Controller) StartLocalHub(cfg LocalHubConfig) error {
	if cfg.Bin == "" {
		return fmt.Errorf("cannot start: missing binary path")
	}
	home := cfg.Home
	if home == "" {
		home = conf.GetSliderHome()
	}

	// Resolve the material to launch with; keep cfg (what the user chose) for
	// persistence so toggling localhost off later restores their own selection.
	launch := cfg
	if cfg.UseLocalhost {
		tls, err := c.useLocalhostCert(home)
		if err != nil {
			return fmt.Errorf("localhost certificate: %w", err)
		}
		launch.Cert, launch.Key = tls.Cert, tls.Key
		if cfg.CAEnable {
			launch.CA = tls.CA
		}
	}
	if miss := localHubMissing(launch); len(miss) > 0 {
		return fmt.Errorf("cannot start: missing %s", strings.Join(miss, ", "))
	}

	var env []string
	if cfg.Home != "" {
		env = append(env, conf.SliderHomeEnvVar+"="+cfg.Home)
	}
	if err := c.sup.StartEnv(launch.Bin, env, buildHubArgs(launch)...); err != nil {
		return err
	}
	c.bus.publish("supervisor", c.sup.State())
	c.rememberConfig(cfg)

	port := cfg.Port
	if port == "" {
		port = "8080"
	}
	listenerCA := ""
	if launch.CAEnable {
		listenerCA = launch.CA
	}
	go c.autoAttachLocalHub(port, home+conf.ServerCertFile, listenerCA)
	return nil
}

// checkLocalHubHealth checks whether the local hub's health endpoint is up and OK.
func (c *Controller) checkLocalHubHealth(hubURL, listenerCA string) error {
	client, err := c.localHubHTTPClient(hubURL, listenerCA)
	if err != nil {
		return err
	}
	return checkHealthURL(client, hubURL)
}

func (c *Controller) localHubHTTPClient(hubURL, listenerCA string) (*http.Client, error) {
	u, err := url.Parse(hubURL)
	if err != nil {
		return nil, err
	}

	tlsConfig := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // loopback local hub verification
	if listenerCA != "" {
		opCert, opKey, oErr := ensureOperatorClientCert()
		if oErr != nil {
			return nil, fmt.Errorf("operator client cert: %w", oErr)
		}
		cert, cErr := tls.LoadX509KeyPair(opCert, opKey)
		if cErr != nil {
			return nil, fmt.Errorf("load operator cert: %w", cErr)
		}
		caPem, rErr := os.ReadFile(listenerCA)
		if rErr != nil {
			return nil, fmt.Errorf("read CA: %w", rErr)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(caPem)
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			ServerName:   u.Hostname(),
		}
	}

	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
		Timeout: 1 * time.Second,
	}, nil
}

func checkHealthURL(client *http.Client, hubURL string) error {
	healthURL := strings.TrimRight(hubURL, "/") + "/health"
	resp, err := client.Get(healthURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check returned HTTP %d", resp.StatusCode)
	}
	if strings.TrimSpace(string(body)) != "OK" {
		return fmt.Errorf("health check returned unexpected body: %q", string(body))
	}
	return nil
}

// autoAttachLocalHub waits for the just-launched local hub to show its health page
// and be OK, then attaches to it as an operator using the key the hub wrote to its
// ca-store. If after a certain amount of time / tries it cannot connect, it stops
// trying and throws the error.
func (c *Controller) autoAttachLocalHub(port, caPath, listenerCA string) {
	hubURL := "https://127.0.0.1:" + port
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error

	// Wait until the local hub serves its health page and responds OK.
	healthOK := false
	for time.Now().Before(deadline) {
		if !c.sup.State().Running {
			c.logGUI("Local hub exited before it could be attached; check the output above.")
			return
		}
		if err := c.checkLocalHubHealth(hubURL, listenerCA); err == nil {
			healthOK = true
			break
		} else {
			lastErr = err
		}
		time.Sleep(200 * time.Millisecond)
	}

	if !healthOK {
		if lastErr != nil {
			c.logGUI("Could not auto-attach to local hub " + hubURL + ": " + lastErr.Error())
			c.LogActivity(Activity{
				Kind:    "hub_failed",
				HubName: hubDisplay(hubURL),
				URL:     hubURL,
				Detail:  lastErr.Error(),
				Text:    hubDisplay(hubURL) + ": attach failed, " + lastErr.Error(),
			})
		} else {
			c.logGUI("Could not auto-attach to local hub " + hubURL + " (timed out)")
		}
		return
	}

	// Health check is OK. Attempt to connect.
	for time.Now().Before(deadline) {
		if !c.sup.State().Running {
			c.logGUI("Local hub exited before it could be attached; check the output above.")
			return
		}
		key, kErr := readHubKey(caPath)
		switch {
		case kErr != nil:
			lastErr = fmt.Errorf("reading hub key %s: %w", caPath, kErr)
		case key == "":
			lastErr = fmt.Errorf("hub key file %s has no PrivateKey", caPath)
		default:
			cfg := operator.DialConfig{URL: hubURL, Key: key, Insecure: true}
			if listenerCA != "" {
				opCert, opKey, oErr := ensureOperatorClientCert()
				if oErr != nil {
					lastErr = fmt.Errorf("operator client cert: %w", oErr)
					break
				}
				cfg.Insecure = false
				cfg.CAPath = listenerCA
				cfg.CertPath = opCert
				cfg.KeyPath = opKey
			}
			if _, cErr := c.connectInternal(cfg, false); cErr != nil {
				lastErr = cErr
			} else {
				c.logGUI("Auto-attached to local hub " + hubURL)
				return
			}
		}
		time.Sleep(300 * time.Millisecond)
	}

	// Exhausted retries without connecting: stop trying and throw the error.
	if lastErr != nil {
		c.recordAttempt(hubURL, lastErr)
		c.logGUI("Could not auto-attach to local hub " + hubURL + ": " + lastErr.Error())
		c.LogActivity(Activity{
			Kind:    "hub_failed",
			HubName: hubDisplay(hubURL),
			URL:     hubURL,
			Detail:  lastErr.Error(),
			Text:    hubDisplay(hubURL) + ": attach failed, " + lastErr.Error(),
		})
	} else {
		c.logGUI("Could not auto-attach to local hub " + hubURL + " (timed out)")
	}
}

// logGUI pushes an informational line onto the supervisor log stream.
// LogGUI writes a GUI lifecycle message to the supervisor log stream.
func (c *Controller) LogGUI(text string) { c.logGUI(text) }

func (c *Controller) logGUI(text string) {
	c.bus.publish("log", supervisor.LogLine{Time: time.Now(), Stream: "gui", Text: text})
}

// readHubKey reads the operator key (base64 private key) from a hub ca-store
// file. The key lives under "KeyPair" (ServerKeyPair embeds *KeyPair), matching
// what Slider itself loads as the server signer.
func readHubKey(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var kp struct {
		KeyPair struct {
			PrivateKey string `json:"PrivateKey"`
		} `json:"KeyPair"`
	}
	if err := json.Unmarshal(b, &kp); err != nil {
		return "", err
	}
	return kp.KeyPair.PrivateKey, nil
}

// argValue returns the value following a flag (or its --flag=value form).
func argValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, name+"=") {
			return strings.TrimPrefix(a, name+"=")
		}
	}
	return ""
}

// StopSlider stops the local Slider process.
func (c *Controller) StopSlider() error {
	err := c.sup.Stop(5 * time.Second)
	c.bus.publish("supervisor", c.sup.State())
	return err
}

// SupervisorState returns the local Slider process state.
func (c *Controller) SupervisorState() supervisor.State { return c.sup.State() }

// SetCtl attaches the local slider-ctl control server to the controller.
func (c *Controller) SetCtl(s *ctlServer) {
	c.ctlMu.Lock()
	c.ctl = s
	c.ctlMu.Unlock()
}

// Ctl returns the local slider-ctl server, or nil when not running.
func (c *Controller) Ctl() *ctlServer {
	c.ctlMu.RLock()
	defer c.ctlMu.RUnlock()
	return c.ctl
}

// CtlEnv returns SLIDER_CTL_* environment variables for local shells.
func (c *Controller) CtlEnv() []string {
	return c.Ctl().Env()
}

// Shutdown closes every hub and stops the local Slider process. Called on quit.
func (c *Controller) Shutdown() {
	if s := c.Ctl(); s != nil {
		s.Close()
	}
	c.watch.Stop()
	_ = os.RemoveAll(openedFilesDir())
	c.shells.CloseAll()
	c.fwd.StopAll()
	if c.ssh != nil {
		c.ssh.CloseAll()
	}
	_ = c.sup.Stop(5 * time.Second)
	c.mu.Lock()
	for h, e := range c.hubs {
		e.client.Close()
		delete(c.hubs, h)
	}
	c.mu.Unlock()
}
