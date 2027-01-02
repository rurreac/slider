package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/rurreac/slider/pkg/operator"
)

// LocalHubConfig is the full set of options for the local `slider hub` process.
// It is remembered from the latest successful run so the Settings view restores
// every field, and it drives autostart.
type LocalHubConfig struct {
	Bin          string `json:"bin"`           // path to the slider binary
	Home         string `json:"home"`          // S_HOME for the child ("" = Slider's default)
	UseLocalhost bool   `json:"use_localhost"` // use/create the home's localhost cert
	Cert         string `json:"cert"`          // --listener-cert (required unless UseLocalhost)
	Key          string `json:"key"`           // --listener-key (required unless UseLocalhost)
	CA           string `json:"ca"`            // --listener-ca (required when CAEnable)
	CAEnable     bool   `json:"ca_enable"`
	Port         string `json:"port"`    // --port ("" / "8080" = default)
	Address      string `json:"address"` // --address ("" / "0.0.0.0" = default)
	Verbose      string `json:"verbose"` // --verbose ("" / "info" = default)
	Autostart    bool   `json:"autostart"`
}

// SavedHub is a remembered hub connection: the full dial configuration the
// user chose to keep so the hub can be re-attached with one click. The hub key
// is stored too (the settings file is user-only, 0600), as it is what makes a
// later attach possible without re-typing it.
type SavedHub struct {
	operator.DialConfig
	AutoAttach bool   `json:"auto_attach"` // attach when the app launches
	SavedAt    string `json:"saved_at"`
}

// Settings persists across app restarts in the user config dir.
type Settings struct {
	Local     LocalHubConfig `json:"local"`
	Hubs      []SavedHub     `json:"hubs,omitempty"`
	TrayStyle string         `json:"tray_style,omitempty"` // "menu" (default) or "notch"
	Layout    string         `json:"layout,omitempty"`     // "compact" (default) or "workspace"
	// Workspace only: where the workspace tabs live. "always" (default) puts
	// them in the title bar, "fullscreen" only while the window is in native
	// full screen, "never" keeps a tab row under the title bar.
	TabsInTitle string `json:"tabs_in_title,omitempty"`
	// NotificationsOff silences hub/session change notifications (system
	// notifications or notch toasts); the Activity feed still records them.
	NotificationsOff bool `json:"notifications_off,omitempty"`
	// WindowFrame (Windows and Linux): "slider" (default) hides the system
	// title bar and the page draws the window buttons next to its tabs;
	// "native" keeps the system title bar. See Controller.Frame.
	WindowFrame string `json:"window_frame,omitempty"`
	// Direct SSH agent selection: "auto" (default, SSH_AUTH_SOCK),
	// "1password", "secretive", "custom", or "none".
	SSHAgentMode   string `json:"ssh_agent_mode,omitempty"`
	SSHAgentSocket string `json:"ssh_agent_socket,omitempty"`
	// Appearance (Studio):
	// Theme: "system" (default), "obsidian", "tokyo", "catppuccin", or "paper"
	// (legacy "dark"/"light" also accepted).
	// PaneStyle: "comfortable" (default, rounded macOS cards) or "hairline" (edge-to-edge).
	// ChromeDensity: "balanced" (default) or "zen".
	// InterfaceStyle: "glass" (default, tinted Liquid Glass chrome) or "classic" (matte).
	// TintGlass: nil/true (default) tints glass surfaces with the active theme.
	Theme          string `json:"theme,omitempty"`
	PaneStyle      string `json:"pane_style,omitempty"`
	ChromeDensity  string `json:"chrome_density,omitempty"`
	InterfaceStyle string `json:"interface_style,omitempty"`
	TintGlass      *bool  `json:"tint_glass,omitempty"`
}

// settingsPathOverride, when set, replaces the user config location (tests).
var settingsPathOverride string

// configDirOverride, when set via SetConfigDir (e.g. sliderd --dir), redirects
// all daemon state files (settings, saved hubs, ssh hosts, workspaces) into dir.
var configDirOverride string

// SetConfigDir overrides the base directory for all daemon state files. Call
// before NewController. Passing "" restores the default directory.
func SetConfigDir(dir string) {
	configDirOverride = dir
}

func settingsFile() string {
	if settingsPathOverride != "" {
		return settingsPathOverride
	}
	if configDirOverride != "" {
		return filepath.Join(configDirOverride, "settings.json")
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "slider-desktop", "settings.json")
}

func loadSettings() Settings {
	var s Settings
	if b, err := os.ReadFile(settingsFile()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveSettings(s Settings) error {
	p := settingsFile()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o600)
}
