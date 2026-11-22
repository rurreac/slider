package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadHubKey verifies the key is read from the nested KeyPair object, which
// is how Slider's ServerKeyPair (embedding *KeyPair) serializes it.
func TestReadHubKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server-cert.json")
	content := `{"CertificateAuthority":{"x":1},"KeyPair":{"PrivateKey":"QUJDREVG","SSHPrivateKey":"pem"}}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := readHubKey(path)
	if err != nil {
		t.Fatalf("readHubKey: %v", err)
	}
	if key != "QUJDREVG" {
		t.Fatalf("got %q, want the nested KeyPair.PrivateKey", key)
	}
}

func TestControllerAppearance(t *testing.T) {
	prev := settingsPathOverride
	settingsPathOverride = filepath.Join(t.TempDir(), "settings.json")
	t.Cleanup(func() { settingsPathOverride = prev })

	c := &Controller{settings: loadSettings()}
	theme, pane, dens, iface, tint := c.Appearance()
	if theme != "system" || pane != "comfortable" || dens != "balanced" || iface != "glass" || !tint {
		t.Fatalf("defaults = (%q, %q, %q, %q, %v)", theme, pane, dens, iface, tint)
	}
	f := false
	if err := c.SetAppearance("tokyo", "hairline", "zen", "classic", &f); err != nil {
		t.Fatalf("SetAppearance: %v", err)
	}
	c2 := &Controller{settings: loadSettings()}
	theme, pane, dens, iface, tint = c2.Appearance()
	if theme != "tokyo" || pane != "hairline" || dens != "zen" || iface != "classic" || tint {
		t.Fatalf("persisted = (%q, %q, %q, %q, %v)", theme, pane, dens, iface, tint)
	}
	if err := c2.SetAppearance("bogus", "", "", "", nil); err == nil {
		t.Fatal("expected error for invalid theme")
	}
	if err := c2.SetAppearance("", "bogus", "", "", nil); err == nil {
		t.Fatal("expected error for invalid pane style")
	}
	if err := c2.SetAppearance("", "", "bogus", "", nil); err == nil {
		t.Fatal("expected error for invalid chrome density")
	}
	if err := c2.SetAppearance("", "", "", "bogus", nil); err == nil {
		t.Fatal("expected error for invalid interface style")
	}
}
