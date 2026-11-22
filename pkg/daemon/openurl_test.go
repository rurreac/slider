package daemon

import "testing"

// Only web and mail links may leave the app for the system browser: a path
// or a javascript: URL in a shell's output must stay text.
func TestOpenURLRejectsOtherSchemes(t *testing.T) {
	c := &Controller{}
	for _, raw := range []string{"file:///etc/hosts", "javascript:alert(1)", "ftp://host/x", "/usr/local/bin", "", "ssh://host"} {
		if err := c.OpenURL(raw); err == nil {
			t.Errorf("OpenURL(%q) accepted", raw)
		}
	}
}
