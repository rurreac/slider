package server

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/escseq"
	"github.com/rurreac/slider/pkg/interpreter"
	"github.com/rurreac/slider/pkg/session"
	"github.com/rurreac/slider/pkg/spath"
	"strings"
	"sync"

	"github.com/pkg/sftp"
)

// SftpCommandContext provides SFTP-specific context for commands
type SftpCommandContext struct {
	sftpCli          *sftp.Client
	session          *session.BidirectionalSession
	localCwd         *string
	remoteCwd        *string
	localInterpreter *interpreter.Interpreter // Reference to local interpreter
	remoteInfo       interpreter.BaseInfo     // Reference to remote interpreter info
	targetID         int64                    // The logical session ID (UnifiedID) for this context
	promptLabel      string                   // Overrides the "S<id>" prompt tag when set (e.g. a hub console)
}

// initSftpRegistry initializes the SFTP command registry and returns it
func (s *server) initSftpRegistry(sess *session.BidirectionalSession) *CommandRegistry {
	registry := NewCommandRegistry()

	// Register basic commands
	registry.Register(&SftpHelpCommand{})
	registry.Register(&SftpExitCommand{})

	// Register pwd commands
	registry.Register(&SftpPwdCommand{isRemote: true})
	registry.RegisterAlias("getwd", pwdCmd)
	registry.Register(&SftpPwdCommand{isRemote: false})
	registry.RegisterAlias("lgetwd", lPwdCmd)

	// Register cd commands
	registry.Register(&SftpCdCommand{isRemote: true})
	registry.RegisterAlias("chdir", cdCmd)
	registry.Register(&SftpCdCommand{isRemote: false})

	// Register ls commands
	registry.Register(&SftpLsCommand{isRemote: true})
	registry.RegisterAlias("dir", lsCmd)
	registry.RegisterAlias("list", lsCmd)
	registry.Register(&SftpLsCommand{isRemote: false})
	registry.RegisterAlias("ldir", lLsCmd)
	registry.RegisterAlias("llist", lLsCmd)

	// Register mkdir commands
	registry.Register(&SftpMkdirCommand{isRemote: true})
	registry.Register(&SftpMkdirCommand{isRemote: false})

	// Register rm command (remote only)
	registry.Register(&SftpRmCommand{})
	registry.RegisterAlias("del", rmCmd)
	registry.RegisterAlias("delete", rmCmd)

	// Register stat command (remote only)
	registry.Register(&SftpStatCommand{})
	registry.RegisterAlias("info", statCmd)

	// Register sysinfo command
	registry.Register(&SftpSysInfoCommand{})

	// Register mv command (remote only)
	registry.Register(&SftpMvCommand{})
	registry.RegisterAlias("rename", mvCmd)
	registry.RegisterAlias("move", mvCmd)

	// Register chmod command (remote only, non-Windows)
	if sess.GetPeerInfo().System != "windows" {
		registry.Register(&SftpChmodCommand{})
	}

	// Register get command
	registry.Register(&SftpGetCommand{})
	registry.RegisterAlias("download", getCmd)

	// Register put command
	registry.Register(&SftpPutCommand{})
	registry.RegisterAlias("upload", putCmd)

	// Register execute command
	registry.Register(&SftpExecuteCommand{})

	return registry
}

func (ctx *SftpCommandContext) getCwd(isRemote bool) string {
	if isRemote {
		return *ctx.remoteCwd
	}
	return *ctx.localCwd
}

func (ctx *SftpCommandContext) GetRemoteCwd() string { return ctx.getCwd(true) }
func (ctx *SftpCommandContext) GetLocalCwd() string  { return ctx.getCwd(false) }
func (ctx *SftpCommandContext) GetTargetID() int64   { return ctx.targetID }

func (ctx *SftpCommandContext) setCwd(path string, isRemote bool) {
	if isRemote {
		*ctx.remoteCwd = path
		// Also persist the working directory to the session for tracking across runs
		if ctx.session != nil {
			ctx.session.SetSftpWorkingDir(path)
		}
	} else {
		*ctx.localCwd = path
	}
}

func (ctx *SftpCommandContext) readDir(entryName string, isRemote bool) ([]os.FileInfo, error) {
	if isRemote {
		de, err := ctx.sftpCli.ReadDir(entryName)
		if err != nil {
			return nil, fmt.Errorf("failed to read directory \"%s\": %v", entryName, err)
		}
		return de, nil
	}
	de, err := os.ReadDir(entryName)
	if err != nil {
		return nil, fmt.Errorf("failed to read directory \"%s\": %v", entryName, err)
	}
	var entries []os.FileInfo
	for _, e := range de {
		info, err := e.Info()
		if err != nil {
			return nil, fmt.Errorf("failed to get file info for \"%s\": %v", e.Name(), err)
		}
		entries = append(entries, info)
	}
	return entries, nil
}

func (ctx *SftpCommandContext) readLink(entryName string, isRemote bool) (string, error) {
	if isRemote {
		return ctx.sftpCli.ReadLink(entryName)
	}
	return os.Readlink(entryName)
}

func (ctx *SftpCommandContext) pathMkDir(path string, isRemote bool, parents bool) error {
	var err error
	if isRemote {
		if parents {
			err = ctx.sftpCli.MkdirAll(path)
		} else {
			err = ctx.sftpCli.Mkdir(path)
		}
	} else {
		if parents {
			err = os.MkdirAll(path, os.ModePerm)
		} else {
			err = os.Mkdir(path, os.ModePerm)
		}
	}
	return err
}

func (ctx *SftpCommandContext) pathStat(path string, isRemote bool) (os.FileInfo, error) {
	if isRemote {
		return ctx.sftpCli.Stat(path)
	}
	return os.Stat(path)
}

func (ctx *SftpCommandContext) getContextSystem(isRemote bool) string {
	if isRemote {
		return strings.ToLower(ctx.remoteInfo.System)
	}
	return strings.ToLower(ctx.localInterpreter.System)
}

// getContextHomeDir returns the home directory for the given context (remote or local)
func (ctx *SftpCommandContext) getContextHomeDir(isRemote bool) string {
	if isRemote {
		return ctx.remoteInfo.HomeDir
	}
	return ctx.localInterpreter.HomeDir
}

func (ctx *SftpCommandContext) RemoteSystem() string { return ctx.getContextSystem(true) }
func (ctx *SftpCommandContext) LocalSystem() string  { return ctx.getContextSystem(false) }
func (ctx *SftpCommandContext) RemoteHome() string   { return ctx.getContextHomeDir(true) }
func (ctx *SftpCommandContext) LocalHome() string    { return ctx.getContextHomeDir(false) }

// getFileIdInfo returns the UID and GID of a file or 0 0 if not available
func (ctx *SftpCommandContext) getFileIdInfo(entry os.FileInfo, isRemote bool) (int, int) {
	if isRemote {
		// For remote SFTP files
		if sftpStat, ok := entry.Sys().(*sftp.FileStat); ok {
			return int(sftpStat.UID), int(sftpStat.GID)
		}
	}
	// For local files - this syscall doesn't exist on Windows
	uid, _ := spath.GetFileInfoUid(entry)
	gid, _ := spath.GetFileInfoGid(entry)
	return uid, gid
}

// walkRemoteDir walks a remote directory recursively and calls the callback for each entry
func (ctx *SftpCommandContext) walkRemoteDir(remotePath, relPath string, callback func(remotePath, relPath string, isDir bool) error) error {
	// Call callback for the directory itself if relPath is not empty
	if relPath != "" {
		if err := callback(remotePath, relPath, true); err != nil {
			return err
		}
	}

	// Read directory entries
	entries, err := ctx.sftpCli.ReadDir(remotePath)
	if err != nil {
		return fmt.Errorf("failed to read directory: %w", err)
	}

	for _, entry := range entries {
		remoteSystem := ctx.RemoteSystem()
		entryPath := spath.Join(remoteSystem, []string{remotePath, entry.Name()})
		entryRelPath := entry.Name()
		if relPath != "" {
			entryRelPath = spath.Join(remoteSystem, []string{relPath, entry.Name()})
		}

		if entry.IsDir() {
			// Recursively walk subdirectory
			if err := ctx.walkRemoteDir(entryPath, entryRelPath, callback); err != nil {
				return err
			}
		} else {
			// Call callback for file
			if err := callback(entryPath, entryRelPath, false); err != nil {
				return err
			}
		}
	}

	return nil
}

type transferProgress struct {
	mu             sync.Mutex
	operation      string
	totalSize      int64
	ui             UserInterface
	written        int64
	lastReportedMB int64
}

func newTransferProgress(operation string, totalSize int64, ui UserInterface) *transferProgress {
	return &transferProgress{
		operation:      operation,
		totalSize:      totalSize,
		ui:             ui,
		lastReportedMB: -1,
	}
}

func (tp *transferProgress) add(n int) {
	if n <= 0 {
		return
	}
	tp.mu.Lock()
	defer tp.mu.Unlock()

	tp.written += int64(n)
	var eraseLine string
	if tp.lastReportedMB != -1 {
		eraseLine = escseq.CursorEraseLine()
	}

	// Report progress every 1MB or at completion
	currentMB := tp.written / conf.BytesPerMB
	if currentMB != tp.lastReportedMB || tp.written == tp.totalSize {
		tp.lastReportedMB = currentMB
		progress := 100.0
		if tp.totalSize > 0 {
			progress = float64(tp.written) / float64(tp.totalSize) * 100
		}
		tp.ui.Printf("%s%s: %.1f%% (%.2f MB / %.2f MB)", eraseLine, tp.operation, progress, float64(tp.written)/conf.BytesPerMB, float64(tp.totalSize)/conf.BytesPerMB)
	}
}

func (tp *transferProgress) finishIfEmpty() {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	if tp.totalSize == 0 && tp.lastReportedMB == -1 {
		tp.ui.Printf("%s: 100.0%% (0.00 MB / 0.00 MB)", tp.operation)
	}
}

type progressWriter struct {
	dst io.Writer
	tp  *transferProgress
}

func (pw *progressWriter) Write(p []byte) (int, error) {
	nw, err := pw.dst.Write(p)
	if nw > 0 {
		pw.tp.add(nw)
	}
	return nw, err
}

type progressReader struct {
	src io.Reader
	tp  *transferProgress
}

func (pr *progressReader) Read(p []byte) (int, error) {
	nr, err := pr.src.Read(p)
	if nr > 0 {
		pr.tp.add(nr)
	}
	return nr, err
}

// sizedProgressReader exposes Size() so pkg/sftp's File.ReadFrom enables
// concurrent write pipelining when totalSize is known.
type sizedProgressReader struct {
	*progressReader
	size int64
}

func (spr *sizedProgressReader) Size() int64 { return spr.size }

// copyFileWithProgress copies a file from src to dst with progress reporting.
// When either endpoint is an *sftp.File, it delegates to WriteTo / ReadFrom so
// pkg/sftp can pipeline concurrent SFTP requests over high-latency links.
func (ctx *SftpCommandContext) copyFileWithProgress(src io.Reader, dst io.Writer, totalSize int64, operation string, ui UserInterface) (int64, error) {
	tp := newTransferProgress(operation, totalSize, ui)

	var (
		written int64
		err     error
	)
	switch {
	case isSftpFile(src):
		written, err = src.(*sftp.File).WriteTo(&progressWriter{dst: dst, tp: tp})
	case isSftpFile(dst):
		pr := &progressReader{src: src, tp: tp}
		if totalSize > 0 {
			written, err = dst.(*sftp.File).ReadFrom(&sizedProgressReader{progressReader: pr, size: totalSize})
		} else {
			written, err = dst.(*sftp.File).ReadFrom(pr)
		}
	default:
		buf := make([]byte, conf.SFTPBufferSize)
		written, err = io.CopyBuffer(&progressWriter{dst: dst, tp: tp}, src, buf)
	}
	if err != nil {
		return written, err
	}
	tp.finishIfEmpty()
	return written, nil
}

func isSftpFile(v any) bool {
	_, ok := v.(*sftp.File)
	return ok
}

// walkLocalDir walks a local directory recursively and calls the callback for each entry
func (ctx *SftpCommandContext) walkLocalDir(localPath, relPath string, callback func(localPath, relPath string, isDir bool) error) error {
	// Call callback for the directory itself if relPath is not empty
	if relPath != "" {
		if err := callback(localPath, relPath, true); err != nil {
			return err
		}
	}

	// Read directory entries
	entries, err := os.ReadDir(localPath)
	if err != nil {
		return fmt.Errorf("failed to read directory: %w", err)
	}

	for _, entry := range entries {
		entryPath := filepath.Join(localPath, entry.Name())
		entryRelPath := entry.Name()
		if relPath != "" {
			entryRelPath = filepath.Join(relPath, entry.Name())
		}

		if entry.IsDir() {
			// Recursively walk subdirectory
			if err := ctx.walkLocalDir(entryPath, entryRelPath, callback); err != nil {
				return err
			}
		} else {
			// Call callback for file
			if err := callback(entryPath, entryRelPath, false); err != nil {
				return err
			}
		}
	}

	return nil
}

// ensureLocalDir ensures a local directory exists for download operations
func ensureLocalDir(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return os.MkdirAll(path, 0755)
	}
	return nil
}

// ensureRemoteDir ensures a remote directory exists via SFTP for upload operations
func ensureRemoteDir(sftpClient *sftp.Client, path string) error {
	if _, err := sftpClient.Stat(path); err != nil {
		// Try to create the directory
		return sftpClient.MkdirAll(path)
	}
	return nil
}
