package server

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/escseq"
	"github.com/rurreac/slider/pkg/interpreter"
	"strings"
	"testing"

	"github.com/pkg/sftp"
)

type captureUI struct {
	buf bytes.Buffer
}

func (u *captureUI) PrintInfo(format string, args ...any)    { _, _ = fmt.Fprintf(&u.buf, format, args...) }
func (u *captureUI) PrintWarn(format string, args ...any)    { _, _ = fmt.Fprintf(&u.buf, format, args...) }
func (u *captureUI) PrintError(format string, args ...any)   { _, _ = fmt.Fprintf(&u.buf, format, args...) }
func (u *captureUI) PrintSuccess(format string, args ...any) { _, _ = fmt.Fprintf(&u.buf, format, args...) }
func (u *captureUI) PrintDebug(format string, args ...any)   { _, _ = fmt.Fprintf(&u.buf, format, args...) }
func (u *captureUI) PrintlnGreyOut(format string, args ...any) {
	_, _ = fmt.Fprintf(&u.buf, format, args...)
}
func (u *captureUI) Printf(format string, args ...any)     { _, _ = fmt.Fprintf(&u.buf, format, args...) }
func (u *captureUI) FlatPrintf(format string, args ...any) { _, _ = fmt.Fprintf(&u.buf, format, args...) }
func (u *captureUI) clearScreen()                          {}
func (u *captureUI) ScreenAlignment(enabled bool)          {}
func (u *captureUI) Reset()                                {}
func (u *captureUI) Writer() io.Writer                     { return &u.buf }

func newPipeSftpClient(t *testing.T) *sftp.Client {
	t.Helper()
	srvR, cliW := io.Pipe()
	cliR, srvW := io.Pipe()

	srv, err := sftp.NewServer(struct {
		io.Reader
		io.WriteCloser
	}{srvR, srvW})
	if err != nil {
		t.Fatalf("sftp.NewServer: %v", err)
	}
	go func() {
		_ = srv.Serve()
		_ = srvW.Close()
	}()

	cli, err := sftp.NewClientPipe(
		cliR,
		cliW,
		sftp.UseConcurrentReads(true),
		sftp.UseConcurrentWrites(true),
		sftp.MaxConcurrentRequestsPerFile(conf.SFTPMaxConcurrentRequests),
	)
	if err != nil {
		_ = srv.Close()
		t.Fatalf("sftp.NewClientPipe: %v", err)
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
		_ = srvR.Close()
		_ = cliR.Close()
	})
	return cli
}

func TestFieldsWithQuotes(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "plain arguments",
			input: "ls -la /tmp",
			want:  []string{"ls", "-la", "/tmp"},
		},
		{
			name:  "single quoted argument followed by unquoted",
			input: `get "my file.txt" dest.txt`,
			want:  []string{"get", "my file.txt", "dest.txt"},
		},
		{
			name:  "multiple quoted arguments",
			input: `get "file one.txt" "file two.txt"`,
			want:  []string{"get", "file one.txt", "file two.txt"},
		},
		{
			name:  "quoted paths with spaces and flags",
			input: `put -r "dir one/sub dir" "/remote/target dir"`,
			want:  []string{"put", "-r", "dir one/sub dir", "/remote/target dir"},
		},
		{
			name:  "unclosed quote preserved",
			input: `get "unclosed file`,
			want:  []string{"get", `"unclosed file`},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := fieldsWithQuotes(tc.input)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("fieldsWithQuotes(%q) = %#v, want %#v", tc.input, got, tc.want)
			}
		})
	}
}

func TestCopyFileWithProgressZeroByte(t *testing.T) {
	ctx := &SftpCommandContext{}

	t.Run("zero byte file", func(t *testing.T) {
		ui := &captureUI{}
		var dst bytes.Buffer
		n, err := ctx.copyFileWithProgress(bytes.NewReader(nil), &dst, 0, "Download", ui)
		if err != nil {
			t.Fatalf("copyFileWithProgress error: %v", err)
		}
		if n != 0 {
			t.Fatalf("written = %d, want 0", n)
		}
		out := ui.buf.String()
		if strings.Contains(out, "NaN") || strings.Contains(out, "Inf") {
			t.Fatalf("unexpected NaN/Inf in progress output: %q", out)
		}
		if !strings.Contains(out, "100.0%") {
			t.Fatalf("expected 100.0%% in progress output, got: %q", out)
		}
	})

	t.Run("non-empty reader with zero totalSize", func(t *testing.T) {
		ui := &captureUI{}
		var dst bytes.Buffer
		n, err := ctx.copyFileWithProgress(strings.NewReader("hello"), &dst, 0, "Upload", ui)
		if err != nil {
			t.Fatalf("copyFileWithProgress error: %v", err)
		}
		if n != 5 || dst.String() != "hello" {
			t.Fatalf("copied (%d, %q), want (5, %q)", n, dst.String(), "hello")
		}
		out := ui.buf.String()
		if strings.Contains(out, "NaN") || strings.Contains(out, "Inf") {
			t.Fatalf("unexpected NaN/Inf in progress output: %q", out)
		}
	})

	t.Run("normal transfer", func(t *testing.T) {
		ui := &captureUI{}
		var dst bytes.Buffer
		payload := "slider sftp transfer test"
		n, err := ctx.copyFileWithProgress(strings.NewReader(payload), &dst, int64(len(payload)), "Download", ui)
		if err != nil {
			t.Fatalf("copyFileWithProgress error: %v", err)
		}
		if n != int64(len(payload)) || dst.String() != payload {
			t.Fatalf("copied (%d, %q), want (%d, %q)", n, dst.String(), len(payload), payload)
		}
		if !strings.Contains(ui.buf.String(), "100.0%") {
			t.Fatalf("expected 100.0%% in output, got %q", ui.buf.String())
		}
	})
}

func TestSftpRmUsesLstat(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require elevated privileges on Windows")
	}

	root := t.TempDir()
	realDir := filepath.Join(root, "realdir")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	keepFile := filepath.Join(realDir, "keep.txt")
	if err := os.WriteFile(keepFile, []byte("preserve me"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	linkToDir := filepath.Join(root, "linkdir")
	if err := os.Symlink(realDir, linkToDir); err != nil {
		t.Fatalf("Symlink dir: %v", err)
	}
	brokenLink := filepath.Join(root, "broken")
	if err := os.Symlink(filepath.Join(root, "does-not-exist"), brokenLink); err != nil {
		t.Fatalf("Symlink broken: %v", err)
	}

	cli := newPipeSftpClient(t)
	cwd := root
	sftpCtx := &SftpCommandContext{
		sftpCli:    cli,
		remoteCwd:  &cwd,
		remoteInfo: interpreter.BaseInfo{System: runtime.GOOS},
	}
	ui := &captureUI{}
	execCtx := &ExecutionContext{ui: ui, sftpCtx: sftpCtx}

	rm := &SftpRmCommand{}

	// rm -r on a symlink to a directory must remove only the symlink, not realdir/keep.txt.
	if err := rm.Run(execCtx, []string{"-r", linkToDir}); err != nil {
		t.Fatalf("rm -r symlink failed: %v", err)
	}
	if _, err := os.Lstat(linkToDir); !os.IsNotExist(err) {
		t.Fatalf("expected symlink %s to be removed, err=%v", linkToDir, err)
	}
	if _, err := os.Stat(keepFile); err != nil {
		t.Fatalf("target directory contents were unexpectedly removed: %v", err)
	}

	// rm on a broken symlink must succeed via Lstat.
	if err := rm.Run(execCtx, []string{brokenLink}); err != nil {
		t.Fatalf("rm broken symlink failed: %v", err)
	}
	if _, err := os.Lstat(brokenLink); !os.IsNotExist(err) {
		t.Fatalf("expected broken symlink %s to be removed, err=%v", brokenLink, err)
	}
}

func TestSftpLsRelativeSymlinkResolution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require elevated privileges on Windows")
	}

	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatalf("Mkdir sub: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sub, "target.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Mkdir(filepath.Join(sub, "targetdir"), 0o755); err != nil {
		t.Fatalf("Mkdir targetdir: %v", err)
	}
	if err := os.Symlink("target.txt", filepath.Join(sub, "link-file")); err != nil {
		t.Fatalf("Symlink link-file: %v", err)
	}
	if err := os.Symlink("targetdir", filepath.Join(sub, "link-dir")); err != nil {
		t.Fatalf("Symlink link-dir: %v", err)
	}
	if err := os.Symlink("missing.txt", filepath.Join(sub, "link-broken")); err != nil {
		t.Fatalf("Symlink link-broken: %v", err)
	}

	cli := newPipeSftpClient(t)
	cwd := root
	ctx := &SftpCommandContext{
		sftpCli:          cli,
		localCwd:         &cwd,
		remoteCwd:        &cwd,
		localInterpreter: &interpreter.Interpreter{BaseInfo: interpreter.BaseInfo{System: runtime.GOOS}},
		remoteInfo:       interpreter.BaseInfo{System: runtime.GOOS},
	}

	for _, isRemote := range []bool{false, true} {
		mode := "local"
		if isRemote {
			mode = "remote"
		}
		t.Run(mode, func(t *testing.T) {
			ls := &SftpLsCommand{isRemote: isRemote}

			fileEntry, err := os.Lstat(filepath.Join(sub, "link-file"))
			if err != nil {
				t.Fatalf("Lstat link-file: %v", err)
			}
			gotFile := ls.formatFileName(ctx, fileEntry, sub)
			wantFile := fmt.Sprintf("%s -> target.txt", escseq.CyanBoldText("link-file"))
			if gotFile != wantFile {
				t.Fatalf("formatFileName(link-file) = %q, want %q", gotFile, wantFile)
			}

			dirEntry, err := os.Lstat(filepath.Join(sub, "link-dir"))
			if err != nil {
				t.Fatalf("Lstat link-dir: %v", err)
			}
			gotDir := ls.formatFileName(ctx, dirEntry, sub)
			wantDir := fmt.Sprintf("%s -> %s", escseq.CyanBoldText("link-dir"), escseq.BlueBrightBoldText("targetdir"))
			if gotDir != wantDir {
				t.Fatalf("formatFileName(link-dir) = %q, want %q", gotDir, wantDir)
			}

			brokenEntry, err := os.Lstat(filepath.Join(sub, "link-broken"))
			if err != nil {
				t.Fatalf("Lstat link-broken: %v", err)
			}
			gotBroken := ls.formatFileName(ctx, brokenEntry, sub)
			wantBroken := fmt.Sprintf("%s -> %s", escseq.CyanBoldText("link-broken"), escseq.BlinkText(escseq.RedBoldText("missing.txt")))
			if gotBroken != wantBroken {
				t.Fatalf("formatFileName(link-broken) = %q, want %q", gotBroken, wantBroken)
			}
		})
	}
}

func TestSftpStatCommand(t *testing.T) {
	root := t.TempDir()
	f := filepath.Join(root, "sample.txt")
	if err := os.WriteFile(f, []byte("hello"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cli := newPipeSftpClient(t)
	cwd := root
	sftpCtx := &SftpCommandContext{
		sftpCli:    cli,
		remoteCwd:  &cwd,
		remoteInfo: interpreter.BaseInfo{System: runtime.GOOS},
	}
	ui := &captureUI{}
	execCtx := &ExecutionContext{ui: ui, sftpCtx: sftpCtx}

	cmd := &SftpStatCommand{}
	if err := cmd.Run(execCtx, []string{"sample.txt"}); err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	out := ui.buf.String()
	if !strings.Contains(out, "Name:") || !strings.Contains(out, "sample.txt") {
		t.Fatalf("unexpected stat output: %q", out)
	}
}

func TestCopyFileWithProgressSftpPipelinedRoundTrip(t *testing.T) {
	cli := newPipeSftpClient(t)
	root := t.TempDir()
	remotePath := filepath.Join(root, "pipelined.bin")

	// Build a deterministic >1 MiB payload to exercise multi-packet concurrent SFTP ReadFrom/WriteTo.
	const payloadSize = 1500 * 1024
	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xff)
	}

	ctx := &SftpCommandContext{sftpCli: cli}

	// Upload via *sftp.File.ReadFrom with sizedProgressReader.
	rWrite, err := cli.Create(remotePath)
	if err != nil {
		t.Fatalf("cli.Create: %v", err)
	}
	upUI := &captureUI{}
	upBytes, err := ctx.copyFileWithProgress(bytes.NewReader(payload), rWrite, int64(len(payload)), "Upload", upUI)
	if err != nil {
		_ = rWrite.Close()
		t.Fatalf("pipelined upload failed: %v", err)
	}
	if err := rWrite.Close(); err != nil {
		t.Fatalf("rWrite.Close: %v", err)
	}
	if upBytes != payloadSize {
		t.Fatalf("uploaded %d bytes, want %d", upBytes, payloadSize)
	}
	if !strings.Contains(upUI.buf.String(), "100.0%") {
		t.Fatalf("expected 100.0%% in upload progress, got %q", upUI.buf.String())
	}

	// Download via *sftp.File.WriteTo with progressWriter.
	rRead, err := cli.Open(remotePath)
	if err != nil {
		t.Fatalf("cli.Open: %v", err)
	}
	defer func() { _ = rRead.Close() }()

	var downloaded bytes.Buffer
	downUI := &captureUI{}
	downBytes, err := ctx.copyFileWithProgress(rRead, &downloaded, int64(len(payload)), "Download", downUI)
	if err != nil {
		t.Fatalf("pipelined download failed: %v", err)
	}
	if downBytes != payloadSize {
		t.Fatalf("downloaded %d bytes, want %d", downBytes, payloadSize)
	}
	if !bytes.Equal(downloaded.Bytes(), payload) {
		t.Fatalf("downloaded payload mismatch")
	}
	if !strings.Contains(downUI.buf.String(), "100.0%") {
		t.Fatalf("expected 100.0%% in download progress, got %q", downUI.buf.String())
	}
}
