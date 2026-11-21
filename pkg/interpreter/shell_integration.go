package interpreter

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf16"
)

type shellKind string

const (
	shellKindUnknown    shellKind = ""
	shellKindZsh        shellKind = "zsh"
	shellKindBash       shellKind = "bash"
	shellKindFish       shellKind = "fish"
	shellKindPowerShell shellKind = "powershell"
)

// detectShellKind maps a shell path (POSIX or Windows) to a supported
// shell-integration dialect. Unsupported shells (sh, dash, cmd.exe, etc.)
// return shellKindUnknown.
func detectShellKind(shellPath string) shellKind {
	// Normalize Windows backslashes so this works identically in cross-OS tests.
	normalized := strings.ReplaceAll(shellPath, `\`, `/`)
	base := normalized
	if idx := strings.LastIndex(normalized, "/"); idx >= 0 {
		base = normalized[idx+1:]
	}
	base = strings.ToLower(strings.TrimSuffix(strings.ToLower(base), ".exe"))
	switch base {
	case "zsh":
		return shellKindZsh
	case "bash":
		return shellKindBash
	case "fish":
		return shellKindFish
	case "pwsh", "powershell":
		return shellKindPowerShell
	default:
		return shellKindUnknown
	}
}

// ApplyShellIntegration injects a non-invasive shell hook into cmd so the
// interactive PTY shell emits OSC 133 (prompt/command/exit boundaries) and
// OSC 7 (live working directory).
//
// Fish, PowerShell, and Bash (when /dev/fd is available) run 100% in-memory
// with zero temporary files. Zsh requires a ZDOTDIR directory (preferring
// RAM-backed /dev/shm on Linux) which is removed by the returned cleanup func.
//
// Unsupported shells return (nil, false, nil) without modifying cmd.
func ApplyShellIntegration(cmd *exec.Cmd, shellPath string) (func(), bool, error) {
	switch detectShellKind(shellPath) {
	case shellKindZsh:
		cleanup, err := setupZshIntegration(cmd)
		if err != nil {
			return nil, false, err
		}
		return cleanup, true, nil
	case shellKindBash:
		cleanup, err := setupBashIntegration(cmd)
		if err != nil {
			return nil, false, err
		}
		return cleanup, true, nil
	case shellKindFish:
		setupFishIntegration(cmd)
		return nil, true, nil
	case shellKindPowerShell:
		setupPowerShellIntegration(cmd)
		return nil, true, nil
	default:
		return nil, false, nil
	}
}

func makeShellIntegrationTempDir() (string, error) {
	if runtime.GOOS == "linux" {
		if dir, err := os.MkdirTemp("/dev/shm", "slider-si-*"); err == nil {
			return dir, nil
		}
	}
	return os.MkdirTemp("", "slider-si-*")
}

func setupZshIntegration(cmd *exec.Cmd) (func(), error) {
	tmpDir, err := makeShellIntegrationTempDir()
	if err != nil {
		return nil, err
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}

	files := map[string]string{
		".zshenv":   zshProxySnippet(".zshenv"),
		".zprofile": zshProxySnippet(".zprofile"),
		".zlogin":   zshProxySnippet(".zlogin"),
		".zshrc":    zshInitScript,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(tmpDir, name), []byte(content), 0600); err != nil {
			cleanup()
			return nil, err
		}
	}

	if orig, ok := getEnvValue(cmd.Env, "ZDOTDIR"); ok {
		cmd.Env = setEnvValue(cmd.Env, "_SLIDER_ORIG_ZDOTDIR", orig)
		cmd.Env = setEnvValue(cmd.Env, "_SLIDER_HAS_ORIG_ZDOTDIR", "1")
	} else {
		cmd.Env = unsetEnvKey(cmd.Env, "_SLIDER_ORIG_ZDOTDIR")
		cmd.Env = unsetEnvKey(cmd.Env, "_SLIDER_HAS_ORIG_ZDOTDIR")
	}
	cmd.Env = setEnvValue(cmd.Env, "ZDOTDIR", tmpDir)
	return cleanup, nil
}

func setupBashIntegration(cmd *exec.Cmd) (func(), error) {
	// Prefer an in-memory kernel pipe passed via ExtraFiles (/dev/fd/<N>) on Unix
	// so bash integration leaves zero files on disk and works on read-only /tmp.
	if runtime.GOOS != "windows" {
		if info, err := os.Stat("/dev/fd"); err == nil && info.IsDir() {
			r, w, err := os.Pipe()
			if err == nil {
				_, wErr := w.WriteString(bashInitScript)
				_ = w.Close()
				if wErr == nil {
					fd := 3 + len(cmd.ExtraFiles)
					cmd.ExtraFiles = append(cmd.ExtraFiles, r)
					insertBashRCFile(cmd, fmt.Sprintf("/dev/fd/%d", fd))
					return func() { _ = r.Close() }, nil
				}
				_ = r.Close()
			}
		}
	}

	// Fallback if /dev/fd is unavailable.
	tmpDir, err := makeShellIntegrationTempDir()
	if err != nil {
		return nil, err
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}
	rcPath := filepath.Join(tmpDir, "bashrc")
	if err := os.WriteFile(rcPath, []byte(bashInitScript), 0600); err != nil {
		cleanup()
		return nil, err
	}
	insertBashRCFile(cmd, rcPath)
	return cleanup, nil
}

// insertBashRCFile injects --rcfile <rcPath> into cmd.Args. Because bash
// ignores --rcfile when invoked as a login shell (-l / --login), login flags
// are converted into -i plus _SLIDER_LOGIN=1 so bashInitScript sources the
// user's login profiles before installing the hooks.
func insertBashRCFile(cmd *exec.Cmd, rcPath string) {
	origArgs := cmd.Args
	newArgs := make([]string, 0, len(origArgs)+3)
	if len(origArgs) > 0 {
		newArgs = append(newArgs, origArgs[0])
	}
	newArgs = append(newArgs, "--rcfile", rcPath)
	isLogin := false
	hasInteractive := false
	if len(origArgs) > 1 {
		for _, a := range origArgs[1:] {
			if a == "-l" || a == "--login" {
				isLogin = true
				continue
			}
			if a == "-i" {
				hasInteractive = true
			}
			newArgs = append(newArgs, a)
		}
	}
	if isLogin {
		if !hasInteractive {
			newArgs = append(newArgs, "-i")
		}
		cmd.Env = setEnvValue(cmd.Env, "_SLIDER_LOGIN", "1")
	}
	cmd.Args = newArgs
}

func setupFishIntegration(cmd *exec.Cmd) {
	cmd.Args = append(cmd.Args, "--init-command", fishInitScript)
}

func setupPowerShellIntegration(cmd *exec.Cmd) {
	cmd.Args = append(cmd.Args, "-NoExit", "-EncodedCommand", encodePowerShellCommand(powerShellInitScript))
}

func encodePowerShellCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, len(u16)*2)
	for i, r := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:], r)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func getEnvValue(env []string, key string) (string, bool) {
	prefix := key + "="
	val := ""
	found := false
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			val = entry[len(prefix):]
			found = true
		}
	}
	return val, found
}

func setEnvValue(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return append(out, prefix+value)
}

func unsetEnvKey(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return out
}

func zshProxySnippet(filename string) string {
	return `if [[ -n "${_SLIDER_HAS_ORIG_ZDOTDIR:-}" ]]; then
  [[ -r "${_SLIDER_ORIG_ZDOTDIR}/` + filename + `" ]] && source "${_SLIDER_ORIG_ZDOTDIR}/` + filename + `"
else
  [[ -r "${HOME}/` + filename + `" ]] && source "${HOME}/` + filename + `"
fi
`
}

const zshInitScript = `if [[ -n "${_SLIDER_HAS_ORIG_ZDOTDIR:-}" ]]; then
  export ZDOTDIR="$_SLIDER_ORIG_ZDOTDIR"
else
  unset ZDOTDIR
fi
unset _SLIDER_ORIG_ZDOTDIR _SLIDER_HAS_ORIG_ZDOTDIR

if [[ -r "${ZDOTDIR:-$HOME}/.zshrc" ]]; then
  source "${ZDOTDIR:-$HOME}/.zshrc"
fi

if [[ -z "${__SLIDER_SI_INSTALLED:-}" ]]; then
  __SLIDER_SI_INSTALLED=1
  __SLIDER_SI_CMD_RAN=0

  __slider_si_precmd() {
    local __s=$?
    if [[ "$__SLIDER_SI_CMD_RAN" == "1" ]]; then
      printf '\e]133;D;%d\a' "$__s"
      __SLIDER_SI_CMD_RAN=0
    fi
    local __p="${PWD//\%/%25}"
    __p="${__p// /%20}"
    printf '\e]7;file://%s%s\a' "${HOST:-$(hostname)}" "$__p"
    printf '\e]133;A\a'
  }

  __slider_si_preexec() {
    __SLIDER_SI_CMD_RAN=1
    printf '\e]133;C\a'
  }

  autoload -Uz add-zsh-hook
  add-zsh-hook precmd __slider_si_precmd
  add-zsh-hook preexec __slider_si_preexec
fi
`

const bashInitScript = `if [ "${_SLIDER_LOGIN:-}" = "1" ]; then
  unset _SLIDER_LOGIN
  [ -r /etc/profile ] && . /etc/profile
  if [ -r "${HOME}/.bash_profile" ]; then
    . "${HOME}/.bash_profile"
  elif [ -r "${HOME}/.bash_login" ]; then
    . "${HOME}/.bash_login"
  elif [ -r "${HOME}/.profile" ]; then
    . "${HOME}/.profile"
  fi
else
  [ -r /etc/bash.bashrc ] && . /etc/bash.bashrc
  [ -r "${HOME}/.bashrc" ] && . "${HOME}/.bashrc"
fi

if [ -z "${__SLIDER_SI_INSTALLED:-}" ]; then
  __SLIDER_SI_INSTALLED=1
  __SLIDER_SI_CMD_RAN=0
  __SLIDER_SI_IN_PROMPT=1
  __slider_si_orig_pc=""
  __slider_si_orig_pc_arr=()

  if declare -p PROMPT_COMMAND 2>/dev/null | grep -q 'declare -a'; then
    __slider_si_orig_pc_arr=("${PROMPT_COMMAND[@]}")
  elif [ -n "${PROMPT_COMMAND:-}" ]; then
    __slider_si_orig_pc="${PROMPT_COMMAND}"
  fi

  __slider_si_preexec() {
    if [ "${__SLIDER_SI_IN_PROMPT:-0}" = "1" ]; then
      return
    fi
    if [ "${__SLIDER_SI_CMD_RAN:-0}" = "0" ]; then
      __SLIDER_SI_CMD_RAN=1
      printf '\033]133;C\007'
    fi
  }

  __slider_si_prompt_wrapper() {
    local __s=$?
    __SLIDER_SI_IN_PROMPT=1
    if [ "${__SLIDER_SI_CMD_RAN:-0}" = "1" ]; then
      printf '\033]133;D;%d\007' "$__s"
      __SLIDER_SI_CMD_RAN=0
    fi
    if [ "${#__slider_si_orig_pc_arr[@]}" -gt 0 ]; then
      local __pc
      for __pc in "${__slider_si_orig_pc_arr[@]}"; do
        (exit "$__s")
        eval "$__pc"
      done
    elif [ -n "${__slider_si_orig_pc:-}" ]; then
      local __saved_pc="$PROMPT_COMMAND"
      (exit "$__s")
      eval "$__slider_si_orig_pc"
      if [ "$PROMPT_COMMAND" != "$__saved_pc" ]; then
        __slider_si_orig_pc="$PROMPT_COMMAND"
        PROMPT_COMMAND="$__saved_pc"
      fi
    fi
    local __p="${PWD//\%/%25}"
    __p="${__p// /%20}"
    printf '\033]7;file://%s%s\007' "${HOSTNAME:-$(hostname)}" "$__p"
    printf '\033]133;A\007'
    __SLIDER_SI_IN_PROMPT=0
  }

  trap '__slider_si_preexec' DEBUG
  PROMPT_COMMAND='__slider_si_prompt_wrapper'
fi
`

const fishInitScript = `if status is-interactive; and not set -q __slider_si_installed
    set -g __slider_si_installed 1
    set -g __slider_si_cmd_ran 0

    function __slider_si_preexec --on-event fish_preexec
        set -g __slider_si_cmd_ran 1
        printf '\033]133;C\007'
    end

    function __slider_si_prompt --on-event fish_prompt
        set -l __s $status
        if test "$__slider_si_cmd_ran" = "1"
            printf '\033]133;D;%d\007' $__s
            set -g __slider_si_cmd_ran 0
        end
        set -l __p (string replace -a '%' '%25' -- "$PWD" | string replace -a ' ' '%20')
        printf '\033]7;file://%s%s\007' (hostname) "$__p"
        printf '\033]133;A\007'
    end
end`

const powerShellInitScript = `if (-not $Global:__sliderSiInstalled) {
    $Global:__sliderSiInstalled = $true
    $Global:__sliderSiCmdRan = $false
    $Global:__sliderOrigPrompt = $function:prompt

    function Global:prompt {
        $lastOk = $?
        $lastCode = $Global:LASTEXITCODE
        $esc = [char]27
        $bel = [char]7
        if ($Global:__sliderSiCmdRan) {
            $code = 0
            if (-not $lastOk) {
                if ($null -ne $lastCode -and $lastCode -ne 0) { $code = $lastCode } else { $code = 1 }
            }
            [Console]::Write("${esc}]133;D;${code}${bel}")
        }
        $Global:__sliderSiCmdRan = $true
        $loc = $executionContext.SessionState.Path.CurrentLocation
        if ($loc.Provider.Name -eq 'FileSystem') {
            $p = $loc.ProviderPath -replace '\\', '/'
            $p = [System.Uri]::EscapeUriString($p)
            if (-not $p.StartsWith('/')) { $p = '/' + $p }
            [Console]::Write("${esc}]7;file://${env:COMPUTERNAME}${p}${bel}")
        }
        [Console]::Write("${esc}]133;A${bel}")
        $out = if ($Global:__sliderOrigPrompt) { & $Global:__sliderOrigPrompt } else { "PS $($executionContext.SessionState.Path.CurrentLocation)> " }
        return "${out}${esc}]133;B${bel}"
    }
}`
