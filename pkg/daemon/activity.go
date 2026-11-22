package daemon

import (
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

func itoa(n int) string { return strconv.Itoa(n) }

// Activity is one line of the Overview's feed: something that happened in
// the app that is worth a glance later, with enough about its subject for the
// line to link back to it (a hub, a session, a forward).
type Activity struct {
	ID   int64  `json:"id"`
	At   string `json:"at"`   // RFC3339
	Kind string `json:"kind"` // hub_attached | hub_detached | hub_failed | session_added | session_removed | forward_started | forward_stopped | shell_exited
	Text string `json:"text"`

	Hub       string `json:"hub,omitempty"`      // hub handle
	HubName   string `json:"hub_name,omitempty"` // hub display name
	URL       string `json:"url,omitempty"`      // hub URL (hub_failed: what Retry dials)
	SessionID int64  `json:"session_id,omitempty"`
	Host      string `json:"host,omitempty"`   // the session's hostname
	Detail    string `json:"detail,omitempty"` // an error, a forward's address
}

// activityCap is how many lines the feed keeps; older ones fall off.
const activityCap = 50

// activityLog is the feed's ring buffer, oldest first.
type activityLog struct {
	mu    sync.Mutex
	items []Activity
	seq   int64
}

func (l *activityLog) add(a Activity) Activity {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	a.ID = l.seq
	if a.At == "" {
		a.At = time.Now().Format(time.RFC3339)
	}
	l.items = append(l.items, a)
	if len(l.items) > activityCap {
		l.items = append([]Activity(nil), l.items[len(l.items)-activityCap:]...)
	}
	return a
}

// list returns the lines newest first.
func (l *activityLog) list() []Activity {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Activity, 0, len(l.items))
	for i := len(l.items) - 1; i >= 0; i-- {
		out = append(out, l.items[i])
	}
	return out
}

func (l *activityLog) clear() {
	l.mu.Lock()
	l.items = nil
	l.mu.Unlock()
}

// LogActivity appends a line to the feed and pushes it on the event stream.
func (c *Controller) LogActivity(a Activity) {
	a = c.activity.add(a)
	c.bus.publish("activity", a)
}

// Activity returns the feed, newest first.
func (c *Controller) Activity() []Activity { return c.activity.list() }

// ClearActivity empties the feed and tells every page so.
func (c *Controller) ClearActivity() {
	c.activity.clear()
	c.bus.publish("activity_clear", nil)
}

// hubDisplay is a saved hub's display name before it is attached: the host
// of its URL, as the pages print it.
func hubDisplay(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
		return u.Host
	}
	return strings.TrimSpace(raw)
}

// sessionHostname is the hostname of a session as of the last poll, else a
// generic "session N".
func (c *Controller) sessionHostname(hub string, id int64) string {
	if id == 0 {
		return c.hubName(hub) + " host"
	}
	c.countsMu.Lock()
	defer c.countsMu.Unlock()
	if m, ok := c.lastSessions[hub]; ok {
		if s, ok := m[id]; ok && s.Hostname != "" {
			return s.Hostname
		}
	}
	return "session " + itoa(int(id))
}

var forwardKindLabel = map[string]string{"socks": "SOCKS proxy", "local": "Local forward", "reverse": "Reverse forward", "ssh": "SSH endpoint"}

// noteForward logs a forward starting or stopping.
func (c *Controller) noteForward(started bool, f *Forward) {
	kind := forwardKindLabel[f.Kind]
	if kind == "" {
		kind = f.Kind
	}
	host := c.sessionHostname(f.Hub, f.SessionID)
	a := Activity{Hub: f.Hub, HubName: c.hubName(f.Hub), SessionID: f.SessionID, Host: host, Detail: f.LocalAddr}
	if started {
		a.Kind, a.Text = "forward_started", kind+" on "+f.LocalAddr+" → "+host
	} else {
		a.Kind, a.Text = "forward_stopped", kind+" on "+f.LocalAddr+" stopped"
	}
	c.LogActivity(a)
}

// noteShellExit logs a shell that ended on its own (not one the user closed).
func (c *Controller) noteShellExit(ss *shellSession) {
	a := Activity{Kind: "shell_exited"}
	if ss.local {
		a.Text = "shell on this machine exited"
	} else {
		a.Hub, a.HubName, a.SessionID = ss.hub, c.hubName(ss.hub), ss.session
		a.Host = c.sessionHostname(ss.hub, ss.session)
		a.Text = "shell on " + a.Host
		if ss.session != 0 {
			a.Text += " #" + itoa(int(ss.session))
		}
		a.Text += " exited"
	}
	c.LogActivity(a)
}
