package operator

import (
	"crypto/sha256"
	"encoding/hex"
)

// hubHandle derives a short, stable identifier for a hub from its URL,
// mirroring the registry's per-host hash (sha256 truncated to 12 hex), so a
// handle shown in the GUI matches the one Slider prints.
func hubHandle(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:])[:12]
}
