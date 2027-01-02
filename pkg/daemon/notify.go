package daemon

import (
	"fmt"
	"sort"

	"github.com/rurreac/slider/pkg/types"
)

// Tray styles. "menu" is the native status-item menu; "notch" replaces the
// left-click menu with a panel that drops from the top of the screen (macOS).
const (
	TrayStyleMenu  = "menu"
	TrayStyleNotch = "notch"

	// Main window layouts (Settings → General → Layout).
	LayoutCompact   = "compact"
	LayoutWorkspace = "workspace"

	// Workspace tab placement (Settings.TabsInTitle).
	TabsAlways     = "always"
	TabsFullscreen = "fullscreen"
	TabsNever      = "never"
)

// Notification is a user-facing event the shell surfaces as a notch toast (in
// notch mode) or a system notification (in menu mode). Besides the text, it
// carries what the toast needs to act: the session for Shell/Files, the hub
// URL for re-attaching, and the totals shown in the toast's wings.
type Notification struct {
	Kind  string `json:"kind"` // session_added | session_removed | hub_detached
	Hub   string `json:"hub"`  // hub handle
	Name  string `json:"name"` // hub display name (hostname or handle)
	URL   string `json:"url,omitempty"`
	Saved bool   `json:"saved"` // hub_detached: a saved hub can be re-attached in place
	Title string `json:"title"`
	Body  string `json:"body"`

	// The session that came or went (session_* kinds).
	SessionID   int64  `json:"session_id,omitempty"`
	SessionHost string `json:"session_host,omitempty"`
	SessionUser string `json:"session_user,omitempty"`
	SessionSys  string `json:"session_system,omitempty"`
	SessionArch string `json:"session_arch,omitempty"`

	// Totals after the event, for the toast's wings.
	HubSessions int `json:"hub_sessions"` // sessions on this hub (hub_detached: before it left)
	Hubs        int `json:"hubs"`
	Sessions    int `json:"sessions"`
	Delta       int `json:"delta"` // +1 session, -1 session, or -1 hub
}

// UIHooks are shell actions the API exposes to the notch pages. They are
// wired by main once the application and windows exist.
type UIHooks struct {
	ShowWindow    func(data map[string]string) // show the main window and route it (see core.js "navigate")
	HideNotch     func()
	Layout        func() NotchLayout
	HoldToast     func(hold bool) // pause (hover) / resume the toast's dismiss timer
	HideToast     func()
	Quit          func()
	ForceQuit     func()              // quit without asking (the page already confirmed)
	LayoutChanged func(layout string) // the main window switched layout (menu items follow it)
	// WindowInfo reports the main window's state the workspace page lays itself
	// out by: whether it is in full screen, and the macOS traffic-light
	// buttons' geometry (points: where they end from the left edge, and their
	// centre from the top edge; both 0 when none are drawn over the page), so
	// the title-bar tabs start after them, centred on the same line.
	WindowInfo func() (fullscreen bool, lights, lightsY float64)
	// FrameChanged applies a new window frame setting (see Controller.Frame)
	// where the platform can do it live.
	FrameChanged func(frame string)
	// Maximised reports whether the main window is maximised; WindowControl
	// runs one of "minimise", "maximise" (a toggle) or "close" on it. Both
	// serve the page's own window buttons.
	Maximised     func() bool
	WindowControl func(action string) error
}

// Window frame on Windows and Linux. FrameSlider (default) hides the system
// title bar: the page's tab row is the title bar and it draws the window
// buttons. FrameNative keeps the system title bar.
const (
	FrameSlider = "slider"
	FrameNative = "native"
)

// Frame returns the window frame setting (see FrameSlider).
func (c *Controller) Frame() string {
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	if c.settings.WindowFrame == FrameNative {
		return FrameNative
	}
	return FrameSlider
}

// SetFrame persists the window frame and applies it where that is possible.
func (c *Controller) SetFrame(frame string) error {
	if frame != FrameSlider && frame != FrameNative {
		return fmt.Errorf("unknown window frame %q", frame)
	}
	c.settingsMu.Lock()
	c.settings.WindowFrame = frame
	s := c.settings
	c.settingsMu.Unlock()
	if err := saveSettings(s); err != nil {
		return err
	}
	if h := c.uiHooks(); h.FrameChanged != nil {
		h.FrameChanged(frame)
	}
	return nil
}

// Maximised is the main window's maximised state for GET /api/window.
func (c *Controller) Maximised() bool {
	if h := c.uiHooks(); h.Maximised != nil {
		return h.Maximised()
	}
	return false
}

// WindowControl runs a window button's action (see UIHooks.WindowControl).
func (c *Controller) WindowControl(action string) error {
	h := c.uiHooks()
	if h.WindowControl == nil {
		return fmt.Errorf("no window")
	}
	return h.WindowControl(action)
}

// NotchLayout tells the notch pages how much of their top edge the camera
// housing (and menu bar) covers, so content starts below it. On a display
// without a notch the window already sits under the menu bar and Top is 0.
type NotchLayout struct {
	Top   int  `json:"top"`
	Notch bool `json:"notch"`
}

// TrayStyle returns the persisted tray style, defaulting to the native menu.
func (c *Controller) TrayStyle() string {
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	if c.settings.TrayStyle == TrayStyleNotch {
		return TrayStyleNotch
	}
	return TrayStyleMenu
}

// SetTrayStyle persists the tray style and tells the UI about the change.
func (c *Controller) SetTrayStyle(style string) error {
	if style != TrayStyleMenu && style != TrayStyleNotch {
		return fmt.Errorf("unknown tray style %q", style)
	}
	c.settingsMu.Lock()
	c.settings.TrayStyle = style
	s := c.settings
	c.settingsMu.Unlock()
	if err := saveSettings(s); err != nil {
		return err
	}
	c.bus.publish("traystyle", style)
	return nil
}

// Layout returns the persisted main-window layout, defaulting to compact.
func (c *Controller) Layout() string {
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	if c.settings.Layout == LayoutWorkspace {
		return LayoutWorkspace
	}
	return LayoutCompact
}

// SetLayout persists the main-window layout. The page applies it itself (it
// reloads into the other layout), so no event is published.
func (c *Controller) SetLayout(layout string) error {
	if layout != LayoutCompact && layout != LayoutWorkspace {
		return fmt.Errorf("unknown layout %q", layout)
	}
	c.settingsMu.Lock()
	c.settings.Layout = layout
	s := c.settings
	c.settingsMu.Unlock()
	if err := saveSettings(s); err != nil {
		return err
	}
	if h := c.uiHooks(); h.LayoutChanged != nil {
		h.LayoutChanged(layout)
	}
	return nil
}

// TabsInTitle returns where the workspace layout keeps its tabs, defaulting
// to the title bar.
func (c *Controller) TabsInTitle() string {
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	switch c.settings.TabsInTitle {
	case TabsFullscreen, TabsNever:
		return c.settings.TabsInTitle
	}
	return TabsAlways
}

// SetTabsInTitle persists the workspace tab placement. The page applies it
// itself, so no event is published.
func (c *Controller) SetTabsInTitle(mode string) error {
	if mode != TabsAlways && mode != TabsFullscreen && mode != TabsNever {
		return fmt.Errorf("unknown tab placement %q", mode)
	}
	c.settingsMu.Lock()
	c.settings.TabsInTitle = mode
	s := c.settings
	c.settingsMu.Unlock()
	return saveSettings(s)
}

// WindowInfo is the main window state for GET /api/window (see UIHooks).
func (c *Controller) WindowInfo() (fullscreen bool, lights, lightsY float64) {
	if h := c.uiHooks(); h.WindowInfo != nil {
		return h.WindowInfo()
	}
	return false, 0, 0
}

// SetUIHooks installs the shell actions (see UIHooks).
func (c *Controller) SetUIHooks(h UIHooks) {
	c.uiMu.Lock()
	c.ui = h
	c.uiMu.Unlock()
}

func (c *Controller) uiHooks() UIHooks {
	c.uiMu.Lock()
	defer c.uiMu.Unlock()
	return c.ui
}

// SetCurrentToast remembers the toast being shown, so a toast page that loads
// after the event was published (the window is created on first use) can
// still render it. CurrentToast returns it, or nil.
func (c *Controller) SetCurrentToast(n Notification) {
	c.countsMu.Lock()
	c.currentToast = &n
	c.countsMu.Unlock()
}

func (c *Controller) CurrentToast() *Notification {
	c.countsMu.Lock()
	defer c.countsMu.Unlock()
	return c.currentToast
}

// hubName returns the hostname of an attached hub for display, else its handle.
func (c *Controller) hubName(handle string) string {
	if e, err := c.get(handle); err == nil {
		if h := e.client.Host().Hostname; h != "" {
			return h
		}
	}
	return handle
}

// NotificationsOn reports whether hub/session changes are surfaced as
// system notifications or notch toasts (on by default).
func (c *Controller) NotificationsOn() bool {
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	return !c.settings.NotificationsOff
}

// SetNotifications persists the notifications switch.
func (c *Controller) SetNotifications(on bool) error {
	c.settingsMu.Lock()
	c.settings.NotificationsOff = !on
	s := c.settings
	c.settingsMu.Unlock()
	return saveSettings(s)
}

// notify publishes a Notification on the bus for the shell to surface,
// unless notifications are switched off.
func (c *Controller) notify(n Notification) {
	if !c.NotificationsOn() {
		return
	}
	c.bus.publish("notify", n)
}

// sessionSnapshot is each attached hub's sessions by id, for hubs whose list
// could be fetched; a hub that failed is absent and is neither diffed nor
// re-baselined, so a transient error never reads as "every session left".
type sessionSnapshot map[string]map[int64]types.OperatorSessionInfo

// pollSessions lists every attached hub's sessions and derives the per-hub
// counts the UI shows.
func (c *Controller) pollSessions() (sessionSnapshot, map[string]int) {
	c.mu.RLock()
	entries := make([]*hubEntry, 0, len(c.hubs))
	for _, e := range c.hubs {
		entries = append(entries, e)
	}
	c.mu.RUnlock()

	snap := make(sessionSnapshot, len(entries))
	counts := make(map[string]int, len(entries))
	for _, e := range entries {
		list, err := e.client.ListSessions()
		if err != nil {
			continue
		}
		byID := make(map[int64]types.OperatorSessionInfo, len(list))
		for _, s := range list {
			byID[s.ID] = s
		}
		snap[e.client.Handle()] = byID
		counts[e.client.Handle()] = len(list)
	}
	return snap, counts
}

// noteSessions compares a fresh snapshot with the previous poll and emits one
// notification per session that appeared or disappeared. A hub seen for the
// first time sets its baseline silently.
func (c *Controller) noteSessions(snap sessionSnapshot, counts map[string]int) {
	c.countsMu.Lock()
	if c.lastSessions == nil {
		c.lastSessions = make(sessionSnapshot)
	}
	if c.lastCounts == nil {
		c.lastCounts = make(map[string]int)
	}
	var changes []sessionChange
	for hub, cur := range snap {
		if prev, ok := c.lastSessions[hub]; ok {
			changes = append(changes, diffSessions(hub, prev, cur)...)
		}
		c.lastSessions[hub] = cur
	}
	for hub, n := range counts {
		c.lastCounts[hub] = n
	}
	hubs, total := c.totalsLocked()
	c.countsMu.Unlock()

	for _, ch := range changes {
		n := sessionNotification(ch, c.hubName(ch.hub))
		n.HubSessions = counts[ch.hub]
		n.Hubs, n.Sessions = hubs, total
		c.notify(n)
		a := Activity{Hub: ch.hub, HubName: n.Name, SessionID: ch.session.ID, Host: n.SessionHost}
		if ch.added {
			a.Kind, a.Text = "session_added", n.SessionHost+" joined "+n.Name+" as #"+itoa(int(ch.session.ID))
		} else {
			a.Kind, a.Text = "session_removed", n.SessionHost+" left "+n.Name
		}
		c.LogActivity(a)
	}
}

// handleOperatorEvent applies a live hub-to-operator push event immediately,
// updating the session baseline so the periodic safety-net poll will not
// duplicate notifications, and publishing live UI updates without waiting.
func (c *Controller) handleOperatorEvent(handle string, ev types.OperatorEvent) {
	c.countsMu.Lock()
	if c.lastSessions == nil {
		c.lastSessions = make(sessionSnapshot)
	}
	if c.lastCounts == nil {
		c.lastCounts = make(map[string]int)
	}
	cur, hasBaseline := c.lastSessions[handle]
	if cur == nil {
		cur = make(map[int64]types.OperatorSessionInfo)
		c.lastSessions[handle] = cur
	}

	var ch *sessionChange
	switch ev.Kind {
	case types.OperatorEventSessionAdded:
		if ev.Session != nil {
			_, existed := cur[ev.Session.ID]
			cur[ev.Session.ID] = *ev.Session
			if !existed {
				ch = &sessionChange{hub: handle, added: true, session: *ev.Session}
			}
		}
	case types.OperatorEventSessionRemoved:
		if prev, existed := cur[ev.SessionID]; existed {
			delete(cur, ev.SessionID)
			ch = &sessionChange{hub: handle, added: false, session: prev}
		} else if hasBaseline && ev.SessionID != 0 {
			ch = &sessionChange{hub: handle, added: false, session: types.OperatorSessionInfo{ID: ev.SessionID}}
		}
	default:
		c.countsMu.Unlock()
		return
	}

	c.lastCounts[handle] = ev.Count
	countsCopy := make(map[string]int, len(c.lastCounts))
	for k, v := range c.lastCounts {
		countsCopy[k] = v
	}
	hubs, total := c.totalsLocked()
	c.countsMu.Unlock()

	c.bus.publish("hubcounts", countsCopy)
	c.bus.publish("sessions", nil)

	if ch != nil {
		n := sessionNotification(*ch, c.hubName(handle))
		n.HubSessions = ev.Count
		n.Hubs, n.Sessions = hubs, total
		c.notify(n)
		a := Activity{Hub: handle, HubName: n.Name, SessionID: ch.session.ID, Host: n.SessionHost}
		if ch.added {
			a.Kind, a.Text = "session_added", n.SessionHost+" joined "+n.Name+" as #"+itoa(int(ch.session.ID))
		} else {
			a.Kind, a.Text = "session_removed", n.SessionHost+" left "+n.Name
		}
		c.LogActivity(a)
	}
}

// forgetSessions drops a hub's baseline so a later re-attach starts fresh,
// and returns how many sessions it last had.
func (c *Controller) forgetSessions(handle string) int {
	c.countsMu.Lock()
	defer c.countsMu.Unlock()
	had := c.lastCounts[handle]
	delete(c.lastSessions, handle)
	delete(c.lastCounts, handle)
	return had
}

// totalsLocked sums the latest known counts; countsMu must be held.
func (c *Controller) totalsLocked() (hubs, sessions int) {
	for _, n := range c.lastCounts {
		hubs++
		sessions += n
	}
	return hubs, sessions
}

type sessionChange struct {
	hub     string
	added   bool
	session types.OperatorSessionInfo
}

// diffSessions lists sessions present in one map but not the other, added
// first, each group by id, so a burst produces notifications in a stable order.
func diffSessions(hub string, prev, cur map[int64]types.OperatorSessionInfo) []sessionChange {
	var out []sessionChange
	for id, s := range cur {
		if _, ok := prev[id]; !ok {
			out = append(out, sessionChange{hub: hub, added: true, session: s})
		}
	}
	for id, s := range prev {
		if _, ok := cur[id]; !ok {
			out = append(out, sessionChange{hub: hub, added: false, session: s})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].added != out[j].added {
			return out[i].added
		}
		return out[i].session.ID < out[j].session.ID
	})
	return out
}

func sessionNotification(ch sessionChange, hubName string) Notification {
	s := ch.session
	host := s.Hostname
	if host == "" {
		host = "session " + itoa(int(s.ID))
	}
	n := Notification{
		Hub:         ch.hub,
		Name:        hubName,
		SessionID:   s.ID,
		SessionHost: host,
		SessionUser: s.User,
		SessionSys:  s.System,
		SessionArch: s.Arch,
	}
	if ch.added {
		n.Kind, n.Delta = "session_added", 1
		n.Title = host + " connected"
	} else {
		n.Kind, n.Delta = "session_removed", -1
		n.Title = host + " disconnected"
	}
	body := ""
	if s.User != "" {
		body += s.User + " · "
	}
	if s.System != "" {
		body += s.System
		if s.Arch != "" {
			body += "/" + s.Arch
		}
		body += " · "
	}
	n.Body = body + hubName + " · session " + itoa(int(s.ID))
	return n
}

func detachNotification(hub, name, url string, saved bool, had int) Notification {
	return Notification{
		Kind:        "hub_detached",
		Hub:         hub,
		Name:        name,
		URL:         url,
		Saved:       saved,
		Title:       name + " detached",
		Body:        url + " · " + pluralSessions(had) + " were on it",
		HubSessions: had,
		Delta:       -1,
	}
}

func pluralSessions(n int) string {
	if n == 1 {
		return "1 session"
	}
	return itoa(n) + " sessions"
}
