package interpreter

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDetectShellKind(t *testing.T) {
	cases := []struct {
		path string
		want shellKind
	}{
		{"/bin/zsh", shellKindZsh},
		{"/usr/local/bin/bash", shellKindBash},
		{"/opt/homebrew/bin/fish", shellKindFish},
		{`C:\Program Files\PowerShell\7\pwsh.exe`, shellKindPowerShell},
		{`C:\Windows\System32\WindowsPowershell\v1.0\powershell.exe`, shellKindPowerShell},
		{"/usr/bin/pwsh", shellKindPowerShell},
		{"/bin/sh", shellKindUnknown},
		{"/bin/dash", shellKindUnknown},
		{`C:\Windows\system32\cmd.exe`, shellKindUnknown},
		{"", shellKindUnknown},
	}
	for _, tc := range cases {
		if got := detectShellKind(tc.path); got != tc.want {
			t.Errorf("detectShellKind(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestApplyShellIntegration_UnsupportedShell(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-i")
	cmd.Env = []string{"HOME=/tmp"}
	cleanup, applied, err := ApplyShellIntegration(cmd, "/bin/sh")
	if err != nil || applied || cleanup != nil {
		t.Fatalf("got (cleanup=%v, applied=%v, err=%v), want (nil, false, nil)", cleanup != nil, applied, err)
	}
	if len(cmd.Args) != 2 || cmd.Args[1] != "-i" {
		t.Fatalf("cmd.Args modified: %v", cmd.Args)
	}
}

func TestApplyShellIntegration_Zsh(t *testing.T) {
	cmd := exec.Command("/bin/zsh", "-i")
	cmd.Env = []string{"HOME=/home/alice", "ZDOTDIR=/home/alice/.config/zsh"}

	cleanup, applied, err := ApplyShellIntegration(cmd, "/bin/zsh")
	if err != nil || !applied || cleanup == nil {
		t.Fatalf("ApplyShellIntegration(zsh) = (cleanup=%v, applied=%v, err=%v)", cleanup != nil, applied, err)
	}

	zdotdir, ok := getEnvValue(cmd.Env, "ZDOTDIR")
	if !ok || zdotdir == "/home/alice/.config/zsh" {
		t.Fatalf("ZDOTDIR not redirected: %q", zdotdir)
	}
	if orig, ok := getEnvValue(cmd.Env, "_SLIDER_ORIG_ZDOTDIR"); !ok || orig != "/home/alice/.config/zsh" {
		t.Fatalf("_SLIDER_ORIG_ZDOTDIR = (%q, %v), want /home/alice/.config/zsh", orig, ok)
	}
	if hasOrig, ok := getEnvValue(cmd.Env, "_SLIDER_HAS_ORIG_ZDOTDIR"); !ok || hasOrig != "1" {
		t.Fatalf("_SLIDER_HAS_ORIG_ZDOTDIR = (%q, %v), want 1", hasOrig, ok)
	}
	for _, f := range []string{".zshenv", ".zprofile", ".zlogin", ".zshrc"} {
		if _, err := os.Stat(filepath.Join(zdotdir, f)); err != nil {
			t.Errorf("expected %s in %s: %v", f, zdotdir, err)
		}
	}

	cleanup()
	if _, err := os.Stat(zdotdir); !os.IsNotExist(err) {
		t.Fatalf("expected cleanup to remove %s, err=%v", zdotdir, err)
	}
}

func TestApplyShellIntegration_Bash(t *testing.T) {
	cmd := exec.Command("/bin/bash", "-i")
	cmd.Env = []string{"HOME=/home/alice"}

	cleanup, applied, err := ApplyShellIntegration(cmd, "/bin/bash")
	if err != nil || !applied || cleanup == nil {
		t.Fatalf("ApplyShellIntegration(bash) = (cleanup=%v, applied=%v, err=%v)", cleanup != nil, applied, err)
	}
	defer cleanup()

	if len(cmd.Args) != 4 || cmd.Args[1] != "--rcfile" || cmd.Args[3] != "-i" {
		t.Fatalf("unexpected bash Args: %v", cmd.Args)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat("/dev/fd"); err == nil && info.IsDir() {
			if cmd.Args[2] != "/dev/fd/3" || len(cmd.ExtraFiles) != 1 {
				t.Fatalf("expected in-memory /dev/fd/3 pipe, got args=%v extraFiles=%d", cmd.Args, len(cmd.ExtraFiles))
			}
			data, err := io.ReadAll(cmd.ExtraFiles[0])
			if err != nil {
				t.Fatalf("read pipe: %v", err)
			}
			if !strings.Contains(string(data), "133;D") || !strings.Contains(string(data), "PROMPT_COMMAND") {
				t.Fatalf("pipe bashrc missing expected integration markers")
			}
			return
		}
	}
	data, err := os.ReadFile(cmd.Args[2])
	if err != nil {
		t.Fatalf("read bashrc: %v", err)
	}
	if !strings.Contains(string(data), "133;D") || !strings.Contains(string(data), "PROMPT_COMMAND") {
		t.Fatalf("bashrc missing expected integration markers")
	}
}

func TestApplyShellIntegration_BashLoginFlag(t *testing.T) {
	cmd := exec.Command("/bin/bash", "-l")
	cmd.Env = []string{"HOME=/home/alice"}

	cleanup, applied, err := ApplyShellIntegration(cmd, "/bin/bash")
	if err != nil || !applied || cleanup == nil {
		t.Fatalf("ApplyShellIntegration(bash -l) = (cleanup=%v, applied=%v, err=%v)", cleanup != nil, applied, err)
	}
	defer cleanup()

	// -l must be replaced with -i + _SLIDER_LOGIN=1 so bash honors --rcfile.
	for _, a := range cmd.Args {
		if a == "-l" || a == "--login" {
			t.Fatalf("did not expect login flag in bash args: %v", cmd.Args)
		}
	}
	if got, ok := getEnvValue(cmd.Env, "_SLIDER_LOGIN"); !ok || got != "1" {
		t.Fatalf("_SLIDER_LOGIN = (%q, %v), want 1", got, ok)
	}
}

func TestApplyShellIntegration_Fish(t *testing.T) {
	cmd := exec.Command("/usr/bin/fish", "-l")
	cmd.Env = []string{"HOME=/home/alice"}

	cleanup, applied, err := ApplyShellIntegration(cmd, "/usr/bin/fish")
	if err != nil || !applied || cleanup != nil {
		t.Fatalf("ApplyShellIntegration(fish) = (cleanup=%v, applied=%v, err=%v), want (nil, true, nil)", cleanup != nil, applied, err)
	}
	if len(cmd.Args) != 4 || cmd.Args[1] != "-l" || cmd.Args[2] != "--init-command" || !strings.Contains(cmd.Args[3], "fish_prompt") {
		t.Fatalf("unexpected fish Args: %v", cmd.Args)
	}
}

func TestApplyShellIntegration_PowerShell(t *testing.T) {
	cmd := exec.Command(`C:\Program Files\PowerShell\7\pwsh.exe`, "-NoLogo")
	cmd.Env = []string{"USERPROFILE=C:\\Users\\alice"}

	cleanup, applied, err := ApplyShellIntegration(cmd, `C:\Program Files\PowerShell\7\pwsh.exe`)
	if err != nil || !applied || cleanup != nil {
		t.Fatalf("ApplyShellIntegration(pwsh) = (cleanup=%v, applied=%v, err=%v), want (nil, true, nil)", cleanup != nil, applied, err)
	}
	if len(cmd.Args) != 5 || cmd.Args[1] != "-NoLogo" || cmd.Args[2] != "-NoExit" || cmd.Args[3] != "-EncodedCommand" {
		t.Fatalf("unexpected pwsh Args: %v", cmd.Args)
	}
	if cmd.Args[4] != encodePowerShellCommand(powerShellInitScript) {
		t.Fatalf("unexpected encoded command payload")
	}
}
