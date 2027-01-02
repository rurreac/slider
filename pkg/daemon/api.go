package daemon

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/rurreac/slider/pkg/operator"

	"github.com/rurreac/slider/pkg/types"
)

// APIOptions configures optional UI-specific values exposed over the local API.
type APIOptions struct {
	Shortcuts     any
	ToastDuration time.Duration
}

// NewAPIHandler builds the http.Handler serving the local JSON/SSE control API
// under /api/ and falling through to assets (if non-nil) for static frontend
// files. Both Wails Desktop (in-process) and the headless sliderd daemon serve
// this exact handler.
func NewAPIHandler(ctrl *Controller, assets http.Handler, opts ...APIOptions) http.Handler {
	var opt APIOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	if opt.ToastDuration <= 0 {
		opt.ToastDuration = 5 * time.Second
	}
	if opt.Shortcuts == nil {
		opt.Shortcuts = []any{}
	}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"hubs":       ctrl.Hubs(),
			"supervisor": ctrl.SupervisorState(),
		})
	})

	mux.HandleFunc("GET /api/hubs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.Hubs())
	})

	mux.HandleFunc("POST /api/connect", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			operator.DialConfig
			Save       bool `json:"save"`        // remember this connection on success
			AutoAttach bool `json:"auto_attach"` // and attach it when the app launches
		}
		if !decode(w, r, &body) {
			return
		}
		summary, err := ctrl.Connect(body.DialConfig)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		if body.Save {
			if sErr := ctrl.SaveHub(body.DialConfig, body.AutoAttach); sErr != nil {
				// Connected but not remembered: report it without failing the attach.
				summary.Saved = false
				writeJSON(w, http.StatusOK, map[string]any{"hub": summary, "save_error": sErr.Error()})
				return
			}
			summary.Saved = true
		}
		writeJSON(w, http.StatusOK, map[string]any{"hub": summary})
	})

	// Saved hubs: remembered connections that can be re-attached in one click.
	mux.HandleFunc("GET /api/hubs/saved", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.SavedHubs())
	})
	mux.HandleFunc("POST /api/hubs/attach", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			URL string `json:"url"`
		}
		if !decode(w, r, &body) {
			return
		}
		summary, err := ctrl.AttachSaved(body.URL)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, summary)
	})
	// Edit a saved hub. "current" is the URL it is saved under; the body carries
	// the new options (an empty key keeps the stored key).
	mux.HandleFunc("POST /api/hubs/update", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			operator.DialConfig
			Current    string `json:"current"`
			AutoAttach bool   `json:"auto_attach"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.UpdateHub(body.Current, body.DialConfig, body.AutoAttach); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/hubs/forget", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			URL string `json:"url"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.ForgetHub(body.URL); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Handle string `json:"handle"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.Disconnect(body.Handle); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/sessions", func(w http.ResponseWriter, r *http.Request) {
		rows, err := ctrl.Sessions()
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, rows)
	})

	// Without ?hub= the registries of all attached hubs are merged, each row
	// carrying its hub handle; per-hub failures come back in "errors".
	mux.HandleFunc("GET /api/hosts", func(w http.ResponseWriter, r *http.Request) {
		if handle := r.URL.Query().Get("hub"); handle != "" {
			list, err := ctrl.Hosts(handle)
			if err != nil {
				writeErr(w, http.StatusBadGateway, err)
				return
			}
			writeJSON(w, http.StatusOK, list)
			return
		}
		rows, errs := ctrl.AllHosts()
		writeJSON(w, http.StatusOK, map[string]any{"hosts": rows, "errors": errs})
	})

	mux.HandleFunc("GET /api/certs", func(w http.ResponseWriter, r *http.Request) {
		certs, err := ctrl.Certs(r.URL.Query().Get("hub"))
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, certs)
	})

	mux.HandleFunc("POST /api/certs", func(w http.ResponseWriter, r *http.Request) {
		item, err := ctrl.NewCert(r.URL.Query().Get("hub"))
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, item)
	})

	// Tell a hub to dial a listening client; it joins the hub as an agent/l
	// session. The tls-cert/tls-key paths are resolved on that hub.
	mux.HandleFunc("POST /api/connect-listener", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Hub string `json:"hub"`
			types.OperatorConnectRequest
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Hub == "" || body.URL == "" {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("hub and url are required"))
			return
		}
		if err := ctrl.ConnectListener(body.Hub, body.OperatorConnectRequest); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/cert/keys", func(w http.ResponseWriter, r *http.Request) {
		id, pErr := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if pErr != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid id"))
			return
		}
		keys, err := ctrl.CertKeys(r.URL.Query().Get("hub"), id)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, keys)
	})

	mux.HandleFunc("POST /api/cert/save", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub  string `json:"hub"`
			ID   int64  `json:"id"`
			Kind string `json:"kind"`
		}
		if !decode(w, r, &b) {
			return
		}
		saved, err := ctrl.CertSave(b.Hub, b.ID, b.Kind)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"saved": saved})
	})

	mux.HandleFunc("GET /api/ca/keys", func(w http.ResponseWriter, r *http.Request) {
		keys, err := ctrl.CAKeys(r.URL.Query().Get("hub"))
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, keys)
	})

	mux.HandleFunc("POST /api/ca/save", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub  string `json:"hub"`
			Kind string `json:"kind"`
		}
		if !decode(w, r, &b) {
			return
		}
		saved, err := ctrl.CASave(b.Hub, b.Kind)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"saved": saved})
	})

	mux.HandleFunc("DELETE /api/certs", func(w http.ResponseWriter, r *http.Request) {
		id, pErr := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if pErr != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid id"))
			return
		}
		if err := ctrl.RemoveCert(r.URL.Query().Get("hub"), id); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/slider", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.SupervisorState())
	})

	mux.HandleFunc("POST /api/slider/start", func(w http.ResponseWriter, r *http.Request) {
		var cfg LocalHubConfig
		if !decode(w, r, &cfg) {
			return
		}
		if err := ctrl.StartLocalHub(cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, ctrl.SupervisorState())
	})

	mux.HandleFunc("POST /api/slider/stop", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.StopSlider(); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, ctrl.SupervisorState())
	})

	// --- Session commands: SOCKS proxy and local port forward ---

	mux.HandleFunc("POST /api/socks/start", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Hub       string `json:"hub"`
			ID        int64  `json:"id"`
			LocalAddr string `json:"local_addr"`
		}
		if !decode(w, r, &body) {
			return
		}
		fwd, err := ctrl.Forwarder().StartSocks(body.Hub, body.ID, body.LocalAddr)
		if err != nil {
			writeSSHErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, fwd)
	})

	mux.HandleFunc("POST /api/forward/start", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Hub        string `json:"hub"`
			ID         int64  `json:"id"`
			LocalAddr  string `json:"local_addr"`
			RemoteHost string `json:"remote_host"`
			RemotePort uint32 `json:"remote_port"`
		}
		if !decode(w, r, &body) {
			return
		}
		fwd, err := ctrl.Forwarder().StartLocal(body.Hub, body.ID, body.LocalAddr, body.RemoteHost, body.RemotePort)
		if err != nil {
			writeSSHErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, fwd)
	})

	mux.HandleFunc("POST /api/reverse/start", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Hub      string `json:"hub"`
			ID       int64  `json:"id"`
			BindHost string `json:"bind_host"`
			BindPort uint32 `json:"bind_port"`
			FwdHost  string `json:"fwd_host"`
			FwdPort  uint32 `json:"fwd_port"`
		}
		if !decode(w, r, &body) {
			return
		}
		fwd, err := ctrl.Forwarder().StartReverse(body.Hub, body.ID, body.BindHost, body.BindPort, body.FwdHost, body.FwdPort)
		if err != nil {
			writeSSHErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, fwd)
	})

	mux.HandleFunc("POST /api/ssh/start", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Hub    string `json:"hub"`
			ID     int64  `json:"id"`
			Port   int    `json:"port"`
			Expose bool   `json:"expose"`
			CertID int64  `json:"cert_id"`
		}
		if !decode(w, r, &body) {
			return
		}
		fwd, err := ctrl.Forwarder().StartSSH(body.Hub, body.ID, body.Port, body.Expose, body.CertID)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, fwd)
	})

	mux.HandleFunc("GET /api/forwards", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.Forwarder().List())
	})

	mux.HandleFunc("GET /api/localdefaults", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.LocalDefaults(r.URL.Query().Get("bin")))
	})

	// Settings plus what the UI needs to show platform-specific options.
	mux.HandleFunc("GET /api/settings", func(w http.ResponseWriter, r *http.Request) {
		theme, paneStyle, density, ifaceStyle, tintGlass := ctrl.Appearance()
		writeJSON(w, http.StatusOK, struct {
			Settings
			Platform       string `json:"platform"`
			TrayStyle      string `json:"tray_style"`
			Layout         string `json:"layout"`
			TabsInTitle    string `json:"tabs_in_title"`
			Notifications  bool   `json:"notifications"`
			WindowFrame    string `json:"window_frame"`
			Theme          string `json:"theme"`
			PaneStyle      string `json:"pane_style"`
			ChromeDensity  string `json:"chrome_density"`
			InterfaceStyle string `json:"interface_style"`
			TintGlass      bool   `json:"tint_glass"`
		}{ctrl.Settings(), runtime.GOOS, ctrl.TrayStyle(), ctrl.Layout(), ctrl.TabsInTitle(), ctrl.NotificationsOn(), ctrl.Frame(), theme, paneStyle, density, ifaceStyle, tintGlass})
	})

	mux.HandleFunc("POST /api/settings/appearance", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Theme          string `json:"theme"`
			PaneStyle      string `json:"pane_style"`
			ChromeDensity  string `json:"chrome_density"`
			InterfaceStyle string `json:"interface_style"`
			TintGlass      *bool  `json:"tint_glass"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SetAppearance(b.Theme, b.PaneStyle, b.ChromeDensity, b.InterfaceStyle, b.TintGlass); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		theme, paneStyle, density, ifaceStyle, tintGlass := ctrl.Appearance()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":              true,
			"theme":           theme,
			"pane_style":      paneStyle,
			"chrome_density":  density,
			"interface_style": ifaceStyle,
			"tint_glass":      tintGlass,
		})
	})

	mux.HandleFunc("POST /api/settings/frame", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Frame string `json:"frame"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SetFrame(b.Frame); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/settings/notifications", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Enabled bool `json:"enabled"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SetNotifications(b.Enabled); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/uistate", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Shells    int `json:"shells"`
			Transfers int `json:"transfers"`
		}
		if !decode(w, r, &b) {
			return
		}
		ctrl.SetOpenTabs(b.Shells, b.Transfers)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/settings/tabs", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Mode string `json:"mode"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SetTabsInTitle(b.Mode); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// The main window's state the workspace lays itself out by (full screen, and
	// where the traffic lights end); changes arrive as "window" events.
	// The Overview's activity feed: the last lines, newest first; and "clear".
	mux.HandleFunc("GET /api/activity", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.Activity())
	})
	mux.HandleFunc("POST /api/activity/clear", func(w http.ResponseWriter, r *http.Request) {
		ctrl.ClearActivity()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/window", func(w http.ResponseWriter, r *http.Request) {
		fs, lights, lightsY := ctrl.WindowInfo()
		writeJSON(w, http.StatusOK, map[string]any{"fullscreen": fs, "lights": lights, "lights_y": lightsY,
			"platform": runtime.GOOS, "frame": ctrl.Frame(), "maximised": ctrl.Maximised()})
	})

	// The page's own window buttons (Slider frame on Windows and Linux).
	mux.HandleFunc("POST /api/window/{action}", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.WindowControl(r.PathValue("action")); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// The workspace's commands and accelerators (the Shell menu table), for the
	// ⌘? cheat sheet and control tooltips.
	mux.HandleFunc("GET /api/shortcuts", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, opt.Shortcuts)
	})

	mux.HandleFunc("POST /api/settings/layout", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Layout string `json:"layout"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SetLayout(b.Layout); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/settings/tray", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Style string `json:"style"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SetTrayStyle(b.Style); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Shell actions for the notch panel: it has no window chrome of its own, so
	// showing the main window, resizing or hiding itself, and quitting go through
	// the API (each hook is wired by main; a missing hook is a no-op).
	// The body is the routing payload the main window's "navigate" handler
	// understands: view, hub (sessions filter), edit (saved URL), connect,
	// section ("local-hub" scrolls Settings to the local hub group).
	mux.HandleFunc("POST /api/window/show", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		if !decode(w, r, &b) {
			return
		}
		if fn := ctrl.uiHooks().ShowWindow; fn != nil {
			fn(b)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/notch/hide", func(w http.ResponseWriter, r *http.Request) {
		if fn := ctrl.uiHooks().HideNotch; fn != nil {
			fn()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	// Toast: the page pauses the dismiss timer while hovered, hides itself
	// after an action, and fetches the current event when it loads late.
	mux.HandleFunc("POST /api/toast/hold", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hold bool `json:"hold"`
		}
		if !decode(w, r, &b) {
			return
		}
		if fn := ctrl.uiHooks().HoldToast; fn != nil {
			fn(b.Hold)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /api/toast/hide", func(w http.ResponseWriter, r *http.Request) {
		if fn := ctrl.uiHooks().HideToast; fn != nil {
			fn()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /api/toast/current", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"toast": ctrl.CurrentToast(), "duration_ms": opt.ToastDuration.Milliseconds()})
	})
	mux.HandleFunc("GET /api/notch/layout", func(w http.ResponseWriter, r *http.Request) {
		var l NotchLayout
		if fn := ctrl.uiHooks().Layout; fn != nil {
			l = fn()
		}
		writeJSON(w, http.StatusOK, l)
	})
	mux.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		if fn := ctrl.uiHooks().Quit; fn != nil {
			go fn()
		}
	})
	mux.HandleFunc("POST /api/quit/confirm", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		if fn := ctrl.uiHooks().ForceQuit; fn != nil {
			go fn()
		}
	})

	mux.HandleFunc("POST /api/settings/autostart", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Enabled bool `json:"enabled"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SetLocalAutostart(b.Enabled); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/localcert", func(w http.ResponseWriter, r *http.Request) {
		tls, err := ensureLocalHubTLS()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, tls)
	})

	mux.HandleFunc("POST /api/cert/generate", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			ServerNames []string `json:"servernames"`
			Out         string   `json:"out"`
			CAKey       bool     `json:"ca_key"`
		}
		if !decode(w, r, &b) {
			return
		}
		tls, err := GenerateCerts(b.ServerNames, b.Out, b.CAKey)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, tls)
	})

	mux.HandleFunc("POST /api/forward/stop", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ID string `json:"id"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.Forwarder().Stop(body.ID); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// --- Interactive shell (SSE output + POST input) ---

	mux.HandleFunc("POST /api/shell/open", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Hub              string `json:"hub"`
			ID               int64  `json:"id"`
			Local            bool   `json:"local"` // a shell on this machine instead of an agent
			Cols             uint32 `json:"cols"`
			Rows             uint32 `json:"rows"`
			Cwd              string `json:"cwd"`
			AltShell         bool   `json:"alt_shell"`
			AdvShell         bool   `json:"adv_shell"`
			ShellIntegration bool   `json:"shell_integration"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Local {
			sid, err := ctrl.Shells().OpenLocal(body.Cols, body.Rows, body.Cwd, ctrl.CtlEnv()...)
			if err != nil {
				writeErr(w, http.StatusBadGateway, err)
				return
			}
			writeJSON(w, http.StatusOK, struct {
				Sid string `json:"sid"`
				LocalShellInfo
			}{sid, localShellInfo()})
			return
		}
		sid, err := ctrl.Shells().OpenWithOpts(body.Hub, body.ID, body.Cols, body.Rows, ShellOpts{
			Cwd:              body.Cwd,
			AltShell:         body.AltShell,
			AdvShell:         body.AdvShell,
			ShellIntegration: body.ShellIntegration,
		})
		if err != nil {
			writeSSHErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sid": sid})
	})

	mux.HandleFunc("GET /api/shell/stream", func(w http.ResponseWriter, r *http.Request) {
		snapshot, cols, rows, ch, unsub, ok := ctrl.Shells().Stream(r.URL.Query().Get("sid"))
		if !ok {
			http.Error(w, "no such shell", http.StatusNotFound)
			return
		}
		defer unsub()
		serveShellStream(w, r, snapshot, cols, rows, ch)
	})

	mux.HandleFunc("GET /api/shell/ws", func(w http.ResponseWriter, r *http.Request) {
		serveShellWS(ctrl, w, r)
	})

	mux.HandleFunc("POST /api/shell/detach", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Sid string `json:"sid"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.DetachShell(body.Sid); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/shell/input", func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err := ctrl.Shells().Input(r.URL.Query().Get("sid"), data); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// Broadcast input: one write fanned out to several shells (a workspace with
	// broadcast on). The data is base64 so control bytes survive JSON. Shells
	// that are gone are reported, not fatal: the page drops their panes.
	mux.HandleFunc("POST /api/shell/broadcast", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Sids []string `json:"sids"`
			Data string   `json:"data"`
		}
		if !decode(w, r, &body) {
			return
		}
		data, err := base64.StdEncoding.DecodeString(body.Data)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("data is not base64"))
			return
		}
		failed := []string{}
		for _, sid := range body.Sids {
			if err := ctrl.Shells().Input(sid, data); err != nil {
				failed = append(failed, sid)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"failed": failed})
	})

	mux.HandleFunc("POST /api/shell/resize", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Cols uint32 `json:"cols"`
			Rows uint32 `json:"rows"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.Shells().Resize(r.URL.Query().Get("sid"), body.Cols, body.Rows); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// A link in a terminal's output, opened in the system browser (the page
	// never opens URLs itself: the web view would show them in place).
	mux.HandleFunc("POST /api/open-url", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			URL string `json:"url"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.OpenURL(body.URL); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /api/shell/close", func(w http.ResponseWriter, r *http.Request) {
		_ = ctrl.Shells().Close(r.URL.Query().Get("sid"))
		w.WriteHeader(http.StatusNoContent)
	})

	// --- SFTP file operations ---

	mux.HandleFunc("GET /api/sftp/list", func(w http.ResponseWriter, r *http.Request) {
		id, pErr := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if pErr != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid id"))
			return
		}
		listing, err := ctrl.SftpList(r.URL.Query().Get("hub"), id, r.URL.Query().Get("path"))
		if err != nil {
			writeSSHErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, listing)
	})

	mux.HandleFunc("GET /api/sftp/tree", func(w http.ResponseWriter, r *http.Request) {
		id, pErr := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if pErr != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid id"))
			return
		}
		listing, err := ctrl.SftpTree(r.URL.Query().Get("hub"), id, r.URL.Query().Get("path"))
		if err != nil {
			writeSSHErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, listing)
	})

	mux.HandleFunc("GET /api/local/tree", func(w http.ResponseWriter, r *http.Request) {
		listing, err := ctrl.LocalTree(r.URL.Query().Get("path"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, listing)
	})

	// What a transfer would overwrite, so the UI can confirm before queuing
	// the actual download or put.
	mux.HandleFunc("POST /api/sftp/conflicts", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub string `json:"hub"`
			ID  int64  `json:"id"`
			Dir string `json:"dir"`
			Src string `json:"src"`
			Dst string `json:"dst"`
		}
		if !decode(w, r, &b) {
			return
		}
		files, err := ctrl.SftpConflicts(b.Hub, b.ID, b.Dir, b.Src, b.Dst)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"files": files})
	})

	// Host-to-host copy: src and dst name a hub and session each (id 0 is
	// the hub host). The body mirrors /api/sftp/download, with xfer tagging
	// the progress events.
	mux.HandleFunc("POST /api/sftp/copy", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Src    Host   `json:"src"`
			Path   string `json:"path"`
			Dst    Host   `json:"dst"`
			DstDir string `json:"dst_dir"`
			Xfer   string `json:"xfer"`
		}
		if !decode(w, r, &b) {
			return
		}
		name, err := ctrl.SftpCopy(b.Src, b.Path, b.Dst, b.DstDir, b.Xfer)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"name": name})
	})

	// Cancel a running transfer by the xfer id it was started with. The
	// transfer's own request then fails with "transfer cancelled".
	mux.HandleFunc("POST /api/sftp/cancel", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Xfer string `json:"xfer"`
		}
		if !decode(w, r, &b) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"found": ctrl.SftpCancel(b.Xfer)})
	})

	mux.HandleFunc("POST /api/sftp/copy/conflicts", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Src    Host   `json:"src"`
			Path   string `json:"path"`
			Dst    Host   `json:"dst"`
			DstDir string `json:"dst_dir"`
		}
		if !decode(w, r, &b) {
			return
		}
		files, err := ctrl.SftpCopyConflicts(b.Src, b.Path, b.Dst, b.DstDir)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"files": files})
	})

	mux.HandleFunc("POST /api/sftp/mkdir", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub  string `json:"hub"`
			ID   int64  `json:"id"`
			Path string `json:"path"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SftpMkdir(b.Hub, b.ID, b.Path); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/sftp/remove", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub  string `json:"hub"`
			ID   int64  `json:"id"`
			Path string `json:"path"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SftpRemove(b.Hub, b.ID, b.Path); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/sftp/download", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub      string `json:"hub"`
			ID       int64  `json:"id"`
			Path     string `json:"path"`
			LocalDir string `json:"local_dir"`
			Xfer     string `json:"xfer"`
		}
		if !decode(w, r, &b) {
			return
		}
		saved, err := ctrl.SftpDownload(b.Hub, b.ID, b.Path, b.LocalDir, b.Xfer)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"saved": saved})
	})

	mux.HandleFunc("POST /api/sftp/upload", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub      string `json:"hub"`
			ID       int64  `json:"id"`
			Dir      string `json:"dir"`
			LocalDir string `json:"local_dir"`
		}
		if !decode(w, r, &b) {
			return
		}
		name, fromDir, err := ctrl.SftpUpload(b.Hub, b.ID, b.Dir, b.LocalDir)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"name": name, "local_dir": fromDir})
	})

	mux.HandleFunc("GET /api/home", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"home": ctrl.Home()})
	})

	mux.HandleFunc("POST /api/sftp/rename", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub  string `json:"hub"`
			ID   int64  `json:"id"`
			From string `json:"from"`
			To   string `json:"to"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.SftpRename(b.Hub, b.ID, b.From, b.To); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/local/move", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			From string `json:"from"`
			To   string `json:"to"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.LocalMove(b.From, b.To); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/local/mkdir", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Path string `json:"path"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.LocalMkdir(b.Path); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/local/remove", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Path string `json:"path"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.LocalRemove(b.Path); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/local/open", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Path string `json:"path"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.LocalOpen(b.Path); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/sftp/open", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub  string `json:"hub"`
			ID   int64  `json:"id"`
			Path string `json:"path"`
			Edit bool   `json:"edit"` // writable + watched copy, else read-only
		}
		if !decode(w, r, &b) {
			return
		}
		f, err := ctrl.SftpOpen(b.Hub, b.ID, b.Path, b.Edit)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		out := map[string]any{"saved": f.Local, "edit": b.Edit}
		if b.Edit {
			out["watch"] = f
		}
		writeJSON(w, http.StatusOK, out)
	})

	// Remote files opened with a local app: list, upload back, dismiss, forget.
	mux.HandleFunc("GET /api/sftp/watched", func(w http.ResponseWriter, r *http.Request) {
		id, pErr := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if pErr != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid id"))
			return
		}
		writeJSON(w, http.StatusOK, ctrl.WatchedFiles(r.URL.Query().Get("hub"), id))
	})

	mux.HandleFunc("POST /api/sftp/watched/upload", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			ID    string `json:"id"`
			Force bool   `json:"force"`
			Xfer  string `json:"xfer"`
		}
		if !decode(w, r, &b) {
			return
		}
		f, err := ctrl.WatchedUpload(b.ID, b.Force, b.Xfer)
		if errors.Is(err, ErrRemoteChanged) {
			writeErr(w, http.StatusConflict, err)
			return
		}
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, f)
	})

	mux.HandleFunc("POST /api/sftp/watched/dismiss", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			ID string `json:"id"`
		}
		if !decode(w, r, &b) {
			return
		}
		ctrl.WatchedDismiss(b.ID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/sftp/watched/forget", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			ID string `json:"id"`
		}
		if !decode(w, r, &b) {
			return
		}
		ctrl.WatchedForget(b.ID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/local/list", func(w http.ResponseWriter, r *http.Request) {
		listing, err := ctrl.LocalList(r.URL.Query().Get("path"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, listing)
	})

	mux.HandleFunc("POST /api/sftp/put", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub   string `json:"hub"`
			ID    int64  `json:"id"`
			Local string `json:"local"`
			Dir   string `json:"dir"`
			Xfer  string `json:"xfer"`
		}
		if !decode(w, r, &b) {
			return
		}
		name, err := ctrl.SftpPut(b.Hub, b.ID, b.Local, b.Dir, b.Xfer)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"name": name})
	})

	mux.HandleFunc("POST /api/files/detach", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Hub string `json:"hub"`
			ID  int64  `json:"id"`
		}
		if !decode(w, r, &b) {
			return
		}
		if err := ctrl.DetachFiles(b.Hub, b.ID); err != nil {
			writeErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/browse", func(w http.ResponseWriter, r *http.Request) {
		dir := r.URL.Query().Get("dir") == "1"
		path, err := ctrl.Browse(r.URL.Query().Get("title"), dir, r.URL.Query().Get("start"))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": path})
	})

	// --- Direct SSH targets & selectable SSH agent ---

	mux.HandleFunc("GET /api/ssh/hosts", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.SSH().List())
	})

	mux.HandleFunc("POST /api/ssh/hosts", func(w http.ResponseWriter, r *http.Request) {
		var body SSHHost
		if !decode(w, r, &body) {
			return
		}
		saved, err := ctrl.SSH().Upsert(body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		ctrl.PublishSSHChanged()
		writeJSON(w, http.StatusOK, saved)
	})

	mux.HandleFunc("DELETE /api/ssh/hosts", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, errors.New("valid id is required"))
			return
		}
		if err := ctrl.SSH().Delete(id); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		ctrl.PublishSSHChanged()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/ssh/agents", func(w http.ResponseWriter, r *http.Request) {
		mode, sock := ctrl.SSHAgentConfig()
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":    mode,
			"socket":  sock,
			"options": detectSSHAgents(mode, sock),
		})
	})

	mux.HandleFunc("POST /api/ssh/agent", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Mode   string `json:"mode"`
			Socket string `json:"socket"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.SetSSHAgent(body.Mode, body.Socket); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/ssh/agent/keys", func(w http.ResponseWriter, r *http.Request) {
		mode, sock := ctrl.SSHAgentConfig()
		if qm := r.URL.Query().Get("mode"); qm != "" {
			mode = qm
		}
		if qs := r.URL.Query().Get("socket"); qs != "" {
			sock = qs
		}
		keys, resolved, err := ctrl.SSH().ListAgentKeys(mode, sock)
		resp := map[string]any{
			"mode":   mode,
			"socket": resolved,
			"keys":   keys,
		}
		if err != nil {
			resp["keys"] = []SSHAgentKeyInfo{}
			resp["error"] = err.Error()
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("POST /api/ssh/hosts/test", func(w http.ResponseWriter, r *http.Request) {
		var body SSHHost
		if !decode(w, r, &body) {
			return
		}
		ms, err := ctrl.SSH().TestHost(body)
		if err != nil {
			writeSSHErr(w, http.StatusBadGateway, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "latency_ms": ms})
	})

	mux.HandleFunc("GET /api/ssh/key/status", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Query().Get("path")
		encrypted, unlocked, err := ctrl.SSH().CheckKeyStatus(path)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"path":      path,
			"encrypted": encrypted,
			"unlocked":  unlocked,
		})
	})

	mux.HandleFunc("POST /api/ssh/key/unlock", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Path       string `json:"path"`
			Passphrase string `json:"passphrase"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.SSH().UnlockKey(body.Path, body.Passphrase); err != nil {
			writeErr(w, http.StatusUnauthorized, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/ssh/key/lock", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Path string `json:"path"`
		}
		if !decode(w, r, &body) {
			return
		}
		ctrl.SSH().LockKey(body.Path)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/ssh/config-candidates", func(w http.ResponseWriter, r *http.Request) {
		home, err := os.UserHomeDir()
		if err != nil {
			writeJSON(w, http.StatusOK, []SSHHost{})
			return
		}
		all, err := parseSSHConfigFile(filepath.Join(home, ".ssh", "config"))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		existing := make(map[string]struct{})
		for _, h := range ctrl.SSH().List() {
			existing[strings.ToLower(h.Name)] = struct{}{}
		}
		out := make([]SSHHost, 0, len(all))
		for _, h := range all {
			if _, ok := existing[strings.ToLower(h.Name)]; !ok {
				out = append(out, h)
			}
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /api/ssh/trust", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Addr          string `json:"addr"`
			AuthorizedKey string `json:"authorized_key"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.SSH().TrustHostKey(body.Addr, body.AuthorizedKey); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("POST /api/ctl/reply", func(w http.ResponseWriter, r *http.Request) {
		var reply ctlReply
		if !decode(w, r, &reply) {
			return
		}
		if s := ctrl.Ctl(); s != nil {
			s.DeliverReply(reply)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/workspaces", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.Workspaces().State())
	})

	mux.HandleFunc("PUT /api/workspaces/sessions", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ActiveSession string             `json:"active_session"`
			Sessions      []WorkspaceSession `json:"sessions"`
		}
		if !decode(w, r, &body) {
			return
		}
		if err := ctrl.Workspaces().SaveSessions(body.ActiveSession, body.Sessions); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		st := ctrl.Workspaces().State()
		ctrl.Bus().publish("workspaces", st)
		writeJSON(w, http.StatusOK, st)
	})

	mux.HandleFunc("POST /api/workspaces/sessions", func(w http.ResponseWriter, r *http.Request) {
		var body WorkspaceSession
		if !decode(w, r, &body) {
			return
		}
		saved, err := ctrl.Workspaces().UpsertSession(body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		ctrl.Bus().publish("workspaces", ctrl.Workspaces().State())
		writeJSON(w, http.StatusOK, saved)
	})

	mux.HandleFunc("DELETE /api/workspaces/sessions", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.Workspaces().DeleteSession(r.URL.Query().Get("id")); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		ctrl.Bus().publish("workspaces", ctrl.Workspaces().State())
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("GET /api/workspaces/blueprints", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, ctrl.Workspaces().Blueprints())
	})

	mux.HandleFunc("POST /api/workspaces/blueprints", func(w http.ResponseWriter, r *http.Request) {
		var body LayoutBlueprint
		if !decode(w, r, &body) {
			return
		}
		saved, err := ctrl.Workspaces().UpsertBlueprint(body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		ctrl.Bus().publish("workspaces", ctrl.Workspaces().State())
		writeJSON(w, http.StatusOK, saved)
	})

	mux.HandleFunc("DELETE /api/workspaces/blueprints", func(w http.ResponseWriter, r *http.Request) {
		if err := ctrl.Workspaces().DeleteBlueprint(r.URL.Query().Get("id")); err != nil {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		ctrl.Bus().publish("workspaces", ctrl.Workspaces().State())
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Fleet Runner: parallel non-interactive exec across mixed Slider agents
	// and Direct SSH hosts, returning per-host results and SHA-256 grouped
	// consensus/anomaly buckets.
	mux.HandleFunc("POST /api/fleet/exec", func(w http.ResponseWriter, r *http.Request) {
		var body FleetExecRequest
		if !decode(w, r, &body) {
			return
		}
		resp, err := ctrl.FleetExec(r.Context(), body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		serveEvents(w, r, ctrl.Bus())
	})

	// Fall through to the embedded static frontend.
	if assets != nil {
		mux.Handle("/", assets)
	} else {
		mux.Handle("/", http.NotFoundHandler())
	}

	return mux
}

// serveEvents streams controller events to the browser as Server-Sent Events.
func serveEvents(w http.ResponseWriter, r *http.Request, bus *eventBus) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, unsub := bus.subscribe()
	defer unsub()

	// Prime the stream so proxies flush headers immediately.
	fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	keep := time.NewTicker(sseKeepalive)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keep.C:
			fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			payload, _ := json.Marshal(ev)
			fmt.Fprintf(w, "data: %s\n\n", payload)
			flusher.Flush()
		}
	}
}

// sseKeepalive is how often an idle event stream sends a comment, so that
// nothing between the handler and the page mistakes quiet for dead.
const sseKeepalive = 20 * time.Second

// serveShellStream first tells the client the shell's source size, then replays
// the scrollback snapshot (so it renders at that size), then a "ready" marker,
// then streams live shell events.
func serveShellStream(w http.ResponseWriter, r *http.Request, snapshot string, cols, rows uint32, ch chan event) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	fmt.Fprintf(w, ": connected\n\n")

	send := func(ev event) { payload, _ := json.Marshal(ev); fmt.Fprintf(w, "data: %s\n\n", payload) }
	sizeRaw, _ := json.Marshal(map[string]uint32{"cols": cols, "rows": rows})
	send(event{Type: "size", Data: sizeRaw})
	if snapshot != "" {
		raw, _ := json.Marshal(snapshot)
		send(event{Type: "data", Data: raw})
	}
	send(event{Type: "ready"})
	flusher.Flush()

	keep := time.NewTicker(sseKeepalive)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keep.C:
			fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			payload, _ := json.Marshal(ev)
			fmt.Fprintf(w, "data: %s\n\n", payload)
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]any{"error": err.Error()})
}

func writeSSHErr(w http.ResponseWriter, code int, err error) {
	var unk *UnknownHostKeyError
	if errors.As(err, &unk) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": unk.Error(), "unknown_host_key": unk})
		return
	}
	var pass *PassphraseRequiredError
	if errors.As(err, &pass) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": pass.Error(), "passphrase_required": pass})
		return
	}
	writeErr(w, code, err)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid request body: %w", err))
		return false
	}
	return true
}
