//go:build !windows

package interpreter

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNewInterpreter_Metadata(t *testing.T) {
	t.Setenv("SHELL", "/bin/sh")

	interp, err := NewInterpreter()
	if err != nil {
		t.Fatalf("NewInterpreter() error: %v", err)
	}
	if interp.Shell != "/bin/sh" {
		t.Fatalf("Interpreter.Shell = %q, want %q", interp.Shell, "/bin/sh")
	}
	if interp.BaseInfo.Shell != "sh" {
		t.Fatalf("BaseInfo.Shell = %q, want %q", interp.BaseInfo.Shell, "sh")
	}
	if runtime.GOOS != "linux" && interp.Distro != "" {
		t.Fatalf("expected empty Distro on %s, got %q", runtime.GOOS, interp.Distro)
	}
	if interp.Tags != nil {
		t.Fatalf("expected nil Tags by default, got %v", interp.Tags)
	}
}

func TestNewInterpreter_ShellBaseMatchesExecutable(t *testing.T) {
	interp, err := NewInterpreter()
	if err != nil {
		t.Fatalf("NewInterpreter() error: %v", err)
	}
	want := filepath.Base(interp.Shell)
	if interp.BaseInfo.Shell != want {
		t.Fatalf("BaseInfo.Shell = %q, want filepath.Base(%q) = %q", interp.BaseInfo.Shell, interp.Shell, want)
	}
	if strings.Contains(interp.BaseInfo.Shell, "/") {
		t.Fatalf("BaseInfo.Shell %q should not contain path separators", interp.BaseInfo.Shell)
	}
}
