//go:build linux

package client

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

const sigResetHelperEnv = "SLIDER_SIGRESET_HELPER"

// TestSigResetHelper is not a test on its own: it is the subprocess body run
// by TestResetIgnoredSignals, reporting the SigIgn mask of a spawned child.
func TestSigResetHelper(t *testing.T) {
	mode := os.Getenv(sigResetHelperEnv)
	if mode == "" {
		t.Skip("helper process only")
	}
	if !signal.Ignored(syscall.SIGINT) {
		fmt.Println("SIGINT-NOT-IGNORED")
		os.Exit(2)
	}
	if mode == "reset" {
		resetIgnoredSignals()
	}
	out, err := exec.Command("/bin/sh", "-c", "grep SigIgn /proc/self/status").Output()
	if err != nil {
		fmt.Println("EXEC-ERROR", err)
		os.Exit(2)
	}
	fmt.Print(string(out))
	os.Exit(0)
}

// childSigIgn runs the helper with SIGINT ignored and returns the SigIgn
// mask reported by the process it spawns.
func childSigIgn(t *testing.T, mode string) uint64 {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", `trap "" INT; exec "$0" -test.run='^TestSigResetHelper$'`, os.Args[0])
	cmd.Env = append(os.Environ(), sigResetHelperEnv+"="+mode)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper (%s) failed: %v: %s", mode, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "SigIgn:"); ok {
			mask, pErr := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if pErr != nil {
				t.Fatalf("bad SigIgn %q: %v", v, pErr)
			}
			return mask
		}
	}
	t.Fatalf("helper (%s) printed no SigIgn line: %q", mode, out)
	return 0
}

func TestResetIgnoredSignals(t *testing.T) {
	sigintBit := uint64(1) << (uint(syscall.SIGINT) - 1)

	if mask := childSigIgn(t, "none"); mask&sigintBit == 0 {
		t.Fatalf("without reset, child SigIgn=%016x: expected SIGINT ignored", mask)
	}
	if mask := childSigIgn(t, "reset"); mask&sigintBit != 0 {
		t.Fatalf("with reset, child SigIgn=%016x: expected SIGINT not ignored", mask)
	}
}
