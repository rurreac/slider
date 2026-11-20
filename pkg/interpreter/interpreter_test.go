package interpreter

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestParseOSReleaseID(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "quoted lowercase",
			input: "NAME=\"Ubuntu\"\nID=\"ubuntu\"\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n",
			want:  "ubuntu",
		},
		{
			name:  "unquoted mixed case",
			input: "PRETTY_NAME=\"Arch Linux\"\nID=Arch\nVARIANT_ID=server\n",
			want:  "arch",
		},
		{
			name:  "single quoted with comments and whitespace",
			input: "# /etc/os-release\n\n  ID = 'Fedora' \r\nID_LIKE='rhel'\r\n",
			want:  "fedora",
		},
		{
			name:  "ignores ID_LIKE and VARIANT_ID when ID missing",
			input: "ID_LIKE=debian\nVARIANT_ID=core\n",
			want:  "",
		},
		{
			name:  "empty ID",
			input: "NAME=\"Custom\"\nID=\"\"\n",
			want:  "",
		},
		{
			name:  "empty input",
			input: "",
			want:  "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseOSReleaseID(strings.NewReader(tc.input))
			if got != tc.want {
				t.Fatalf("parseOSReleaseID() = %q, want %q", got, tc.want)
			}
		})
	}

	if got := parseOSReleaseID(nil); got != "" {
		t.Fatalf("parseOSReleaseID(nil) = %q, want empty", got)
	}
}

func TestStripExeSuffix(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "cmd.exe", want: "cmd"},
		{in: "POWERSHELL.EXE", want: "POWERSHELL"},
		{in: "pwsh.Exe", want: "pwsh"},
		{in: "bash", want: "bash"},
		{in: ".exe", want: ".exe"},
		{in: "", want: ""},
	}

	for _, tc := range tests {
		if got := stripExeSuffix(tc.in); got != tc.want {
			t.Errorf("stripExeSuffix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBaseInfoMetadataJSON(t *testing.T) {
	empty := BaseInfo{Arch: "amd64", System: "linux"}
	rawEmpty, err := json.Marshal(empty)
	if err != nil {
		t.Fatalf("marshal empty: %v", err)
	}
	for _, omitted := range []string{`"Distro"`, `"Shell"`, `"Tags"`} {
		if strings.Contains(string(rawEmpty), omitted) {
			t.Errorf("expected %s to be omitted when empty, got %s", omitted, rawEmpty)
		}
	}

	full := BaseInfo{
		Arch:   "arm64",
		System: "linux",
		Distro: "debian",
		Shell:  "zsh",
		Tags:   []string{"prod", "edge"},
	}
	rawFull, err := json.Marshal(full)
	if err != nil {
		t.Fatalf("marshal full: %v", err)
	}
	var decoded BaseInfo
	if err := json.Unmarshal(rawFull, &decoded); err != nil {
		t.Fatalf("unmarshal full: %v", err)
	}
	if decoded.Distro != "debian" || decoded.Shell != "zsh" || !slices.Equal(decoded.Tags, []string{"prod", "edge"}) {
		t.Fatalf("round-trip mismatch: %+v", decoded)
	}
}
