package daemon

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/rurreac/slider/pkg/operator"
)

// hubAttempt records the outcome of the latest attach to a saved hub so the
// Hubs view can explain why a hub is not connected.
type hubAttempt struct {
	Err string
	At  time.Time
}

// SavedHubSummary is the JSON projection of a remembered hub for the frontend:
// its dial options (key omitted), whether it is currently attached and, if the
// last attach failed, the error.
type SavedHubSummary struct {
	URL         string `json:"url"`
	DNS         string `json:"dns,omitempty"`
	CAPath      string `json:"ca_path,omitempty"`
	CertPath    string `json:"cert_path,omitempty"`
	KeyPath     string `json:"key_path,omitempty"`
	Insecure    bool   `json:"insecure"`
	AutoAttach  bool   `json:"auto_attach"`
	SavedAt     string `json:"saved_at"`
	Connected   bool   `json:"connected"`
	Handle      string `json:"handle,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	LastErrorAt string `json:"last_error_at,omitempty"`
}

// hubKey normalizes a hub URL so the same hub typed with different casing or a
// trailing slash still matches its saved entry.
func hubKey(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.TrimRight(strings.ToLower(raw), "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

// SavedHubs lists remembered hubs, sorted by URL, with their live state.
func (c *Controller) SavedHubs() []SavedHubSummary {
	c.settingsMu.Lock()
	saved := append([]SavedHub(nil), c.settings.Hubs...)
	c.settingsMu.Unlock()

	attached := map[string]string{} // hubKey -> handle
	c.mu.RLock()
	for handle, e := range c.hubs {
		attached[hubKey(e.rawURL)] = handle
	}
	c.mu.RUnlock()

	c.attemptMu.Lock()
	defer c.attemptMu.Unlock()

	out := make([]SavedHubSummary, 0, len(saved))
	for _, h := range saved {
		s := SavedHubSummary{
			URL: h.URL, DNS: h.DNS, CAPath: h.CAPath, CertPath: h.CertPath, KeyPath: h.KeyPath,
			Insecure: h.Insecure, AutoAttach: h.AutoAttach, SavedAt: h.SavedAt,
		}
		if handle, ok := attached[hubKey(h.URL)]; ok {
			s.Connected = true
			s.Handle = handle
		} else if a, ok := c.attempts[hubKey(h.URL)]; ok {
			s.LastError = a.Err
			s.LastErrorAt = a.At.Format(time.RFC3339)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

// isSavedHub reports whether a hub URL has a remembered entry.
func (c *Controller) isSavedHub(raw string) bool {
	k := hubKey(raw)
	c.settingsMu.Lock()
	defer c.settingsMu.Unlock()
	for _, h := range c.settings.Hubs {
		if hubKey(h.URL) == k {
			return true
		}
	}
	return false
}

// SaveHub remembers a connection, replacing any entry for the same hub URL.
func (c *Controller) SaveHub(cfg operator.DialConfig, autoAttach bool) error {
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.URL == "" {
		return fmt.Errorf("a hub URL is required")
	}
	return c.replaceSaved(hubKey(cfg.URL), SavedHub{DialConfig: cfg, AutoAttach: autoAttach})
}

// UpdateHub edits the saved entry identified by its current URL. The URL and
// every option may change; an empty key keeps the stored one. An attached hub
// is left as is: the new options apply to the next attach.
func (c *Controller) UpdateHub(current string, cfg operator.DialConfig, autoAttach bool) error {
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.URL == "" {
		return fmt.Errorf("a hub URL is required")
	}
	k := hubKey(current)
	c.settingsMu.Lock()
	var old *SavedHub
	for i := range c.settings.Hubs {
		if hubKey(c.settings.Hubs[i].URL) == k {
			old = &c.settings.Hubs[i]
			break
		}
	}
	if old != nil && cfg.Key == "" {
		cfg.Key = old.Key
	}
	c.settingsMu.Unlock()
	if old == nil {
		return fmt.Errorf("no saved hub with URL %q", current)
	}
	if cfg.Key == "" {
		return fmt.Errorf("a hub key is required")
	}
	if nk := hubKey(cfg.URL); nk != k && c.isSavedHub(cfg.URL) {
		return fmt.Errorf("a hub with URL %q is already saved", cfg.URL)
	}
	if err := c.replaceSaved(k, SavedHub{DialConfig: cfg, AutoAttach: autoAttach}); err != nil {
		return err
	}
	if nk := hubKey(cfg.URL); nk != k {
		c.attemptMu.Lock()
		delete(c.attempts, k)
		c.attemptMu.Unlock()
	}
	return nil
}

// replaceSaved drops the entry keyed k (if any), appends h and persists.
func (c *Controller) replaceSaved(k string, h SavedHub) error {
	h.SavedAt = time.Now().Format(time.RFC3339)
	c.settingsMu.Lock()
	kept := c.settings.Hubs[:0]
	for _, e := range c.settings.Hubs {
		if hubKey(e.URL) != k {
			kept = append(kept, e)
		}
	}
	c.settings.Hubs = append(kept, h)
	s := c.settings
	c.settingsMu.Unlock()
	if err := saveSettings(s); err != nil {
		return err
	}
	c.bus.publish("savedhubs", c.SavedHubs())
	return nil
}

// AutoAttachSaved attaches, in the background, every saved hub flagged for
// auto-attach. Failures are recorded on the hub (see recordAttempt) and logged.
func (c *Controller) AutoAttachSaved() {
	c.settingsMu.Lock()
	var todo []operator.DialConfig
	for _, h := range c.settings.Hubs {
		if h.AutoAttach {
			todo = append(todo, h.DialConfig)
		}
	}
	c.settingsMu.Unlock()
	for _, cfg := range todo {
		go func(cfg operator.DialConfig) {
			if _, err := c.Connect(cfg); err != nil {
				c.logGUI("Auto-attach to " + cfg.URL + " failed: " + err.Error())
			} else {
				c.logGUI("Auto-attached to saved hub " + cfg.URL)
			}
		}(cfg)
	}
}

// ForgetHub removes a remembered connection. An attached hub stays attached.
func (c *Controller) ForgetHub(raw string) error {
	k := hubKey(raw)
	c.settingsMu.Lock()
	kept := c.settings.Hubs[:0]
	found := false
	for _, h := range c.settings.Hubs {
		if hubKey(h.URL) == k {
			found = true
			continue
		}
		kept = append(kept, h)
	}
	c.settings.Hubs = kept
	s := c.settings
	c.settingsMu.Unlock()
	if !found {
		return fmt.Errorf("no saved hub with URL %q", raw)
	}
	c.attemptMu.Lock()
	delete(c.attempts, k)
	c.attemptMu.Unlock()
	if err := saveSettings(s); err != nil {
		return err
	}
	c.bus.publish("savedhubs", c.SavedHubs())
	return nil
}

// AttachSaved connects to a remembered hub using its stored options.
func (c *Controller) AttachSaved(raw string) (HubSummary, error) {
	k := hubKey(raw)
	c.settingsMu.Lock()
	var cfg *operator.DialConfig
	for _, h := range c.settings.Hubs {
		if hubKey(h.URL) == k {
			d := h.DialConfig
			cfg = &d
			break
		}
	}
	c.settingsMu.Unlock()
	if cfg == nil {
		return HubSummary{}, fmt.Errorf("no saved hub with URL %q", raw)
	}
	return c.Connect(*cfg)
}

// recordAttempt stores the outcome of an attach for the Hubs view. A success
// clears any previous failure; a failure is kept until the next attempt or
// until the hub is forgotten.
func (c *Controller) recordAttempt(raw string, err error) {
	k := hubKey(raw)
	c.attemptMu.Lock()
	if err == nil {
		delete(c.attempts, k)
	} else {
		c.attempts[k] = hubAttempt{Err: err.Error(), At: time.Now()}
	}
	c.attemptMu.Unlock()
	if c.isSavedHub(raw) {
		c.bus.publish("savedhubs", c.SavedHubs())
	}
}
