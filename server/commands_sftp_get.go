package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"github.com/rurreac/slider/pkg/conf"
	"github.com/rurreac/slider/pkg/escseq"
	"github.com/rurreac/slider/pkg/spath"

	"github.com/spf13/pflag"
)

const (
	getCmd   = "get"
	getDesc  = "Download file or directory from remote"
	getUsage = "get [-r] <remote_path>"
)

// SftpGetCommand implements the 'get' command for downloading files
type SftpGetCommand struct{}

func (c *SftpGetCommand) Name() string             { return getCmd }
func (c *SftpGetCommand) Description() string      { return getDesc }
func (c *SftpGetCommand) Usage() string            { return getUsage }
func (c *SftpGetCommand) IsRemote() bool           { return true }
func (c *SftpGetCommand) IsRemoteCompletion() bool { return true }

func (c *SftpGetCommand) Run(execCtx *ExecutionContext, args []string) error {
	sftpCtx := execCtx.sftpCtx
	if sftpCtx == nil {
		return fmt.Errorf("SFTP context not initialized")
	}
	ui := execCtx.UI()

	getFlags := pflag.NewFlagSet(getCmd, pflag.ContinueOnError)
	getFlags.SetOutput(ui.Writer())

	recursive := getFlags.BoolP("recursive", "r", false, "Download directories recursively")

	getFlags.Usage = func() {
		_, _ = fmt.Fprintf(ui.Writer(), "%s\n", getDesc)
		_, _ = fmt.Fprintf(ui.Writer(), "Usage: %s\n\n", getUsage)
		getFlags.PrintDefaults()
		_, _ = fmt.Fprintf(ui.Writer(), "\n")
	}

	if pErr := getFlags.Parse(args); pErr != nil {
		if errors.Is(pErr, pflag.ErrHelp) {
			return nil
		}
		return pErr
	}

	// Validate exact args
	if getFlags.NArg() != 1 {
		return fmt.Errorf("exactly 1 argument required, got %d", getFlags.NArg())
	}

	remotePath := getFlags.Args()[0]
	localPath := sftpCtx.GetLocalCwd()

	if !spath.IsAbs(sftpCtx.RemoteSystem(), remotePath) {
		remotePath = spath.Join(sftpCtx.RemoteSystem(), []string{sftpCtx.GetRemoteCwd(), remotePath})
	}

	// Get file info to check if it exists
	rpFi, sErr := sftpCtx.sftpCli.Stat(remotePath)
	if sErr != nil {
		return fmt.Errorf("failed to access remote path: %w", sErr)
	}

	// Handle differently based on whether it's a directory or file
	if rpFi.IsDir() {
		if !*recursive {
			return fmt.Errorf("cannot download a directory without \"-r\" flag")
		}

		// Recursive directory download
		ui.Printf("Downloading directory %s to %s\n", remotePath, localPath)

		// Count files for progress reporting
		fileCount := 0
		totalSize := int64(0)

		// First pass: count files and total size
		wsErr := sftpCtx.walkRemoteDir(remotePath, "", func(rPath, localRelPath string, isDir bool) error {
			if !isDir {
				fileCount++
				fi, err := sftpCtx.sftpCli.Stat(rPath)
				if err != nil {
					return err
				}
				totalSize += fi.Size()
			}
			return nil
		})

		if wsErr != nil {
			return fmt.Errorf("failed to scan directory: %w", wsErr)
		}

		ui.Printf("Found %d files totaling %.2f MB\n", fileCount, float64(totalSize)/(1024*1024))

		// Second pass: download files
		currentFile := 0
		downloadedSize := int64(0)

		// Create the target directory for the download
		targetDir := spath.Join(sftpCtx.LocalSystem(), []string{localPath, spath.Base(sftpCtx.RemoteSystem(), remotePath)})
		if err := ensureLocalDir(targetDir); err != nil {
			return fmt.Errorf("failed to create target directory: %w", err)
		}

		wrdErr := sftpCtx.walkRemoteDir(remotePath, "", func(rPath, localRelPath string, isDir bool) error {
			var localFullPath string
			if localRelPath == "" {
				localFullPath = targetDir
			} else {
				localRelPath = spath.FromToSlash(sftpCtx.LocalSystem(), localRelPath)
				localFullPath = filepath.Join(targetDir, localRelPath)
			}

			if isDir {
				// Create directory
				return ensureLocalDir(localFullPath)
			}

			// Download file
			currentFile++
			ui.Printf("Downloading file %d/%d: %s\n", currentFile, fileCount, rPath)

			// Open remote file
			rFile, err := sftpCtx.sftpCli.Open(rPath)
			if err != nil {
				return fmt.Errorf("failed to open remote file: %w", err)
			}
			defer func() { _ = rFile.Close() }()

			// Get file size
			fi, sErr := sftpCtx.sftpCli.Stat(rPath)
			if sErr != nil {
				return fmt.Errorf("failed to get remote file info: %w", sErr)
			}
			fileSize := fi.Size()

			// Create local file
			lFile, lErr := os.Create(localFullPath)
			if lErr != nil {
				return fmt.Errorf("failed to create local file: %w", lErr)
			}
			defer func() { _ = lFile.Close() }()

			// Copy file with progress
			bytesWritten, cErr := sftpCtx.copyFileWithProgress(rFile, lFile, fileSize, fmt.Sprintf("Download (%d/%d)", currentFile, fileCount), ui)
			if cErr != nil {
				return fmt.Errorf("failed to copy file: %w", cErr)
			}
			downloadedSize += bytesWritten
			clearStatus := escseq.CursorUp() + escseq.CursorClear()
			ui.Printf("%sDownloaded file %d/%d: %s\n", clearStatus, currentFile, fileCount, rPath)

			return nil
		})

		if wrdErr != nil {
			return fmt.Errorf("error during download: %w", wrdErr)
		}

		ui.Printf("Downloaded directory %s to %s (%d files, %.2f MB)\n",
			remotePath,
			localPath,
			fileCount,
			float64(downloadedSize)/(1024*1024))
	} else {
		// Single file download
		localFilePath := filepath.Join(
			localPath,
			// Format path to local format
			spath.FromToSlash(
				sftpCtx.LocalSystem(),
				// Basedir from remote format
				spath.Base(sftpCtx.RemoteSystem(), remotePath)))

		ui.Printf("Downloading file %s to %s (%.2f KB)\n", remotePath, localFilePath, float64(rpFi.Size())/1024.0)

		// Open remote file
		rFile, rErr := sftpCtx.sftpCli.Open(remotePath)
		if rErr != nil {
			return fmt.Errorf("failed to open remote file: %w", rErr)
		}
		defer func() { _ = rFile.Close() }()

		// Create local file
		lFile, cErr := os.Create(localFilePath)
		if cErr != nil {
			return fmt.Errorf("failed to create local file: %w", cErr)
		}
		defer func() { _ = lFile.Close() }()

		// Copy file with progress
		bytesWritten, cpErr := sftpCtx.copyFileWithProgress(rFile, lFile, rpFi.Size(), "Download", ui)
		if cpErr != nil {
			return fmt.Errorf("failed to download file: %w", cpErr)
		}

		clearStatus := escseq.CursorUp() + escseq.CursorClear()
		ui.Printf("%sDownloaded file: %s (%.2f MB)\n", clearStatus, remotePath, float64(bytesWritten)/conf.BytesPerMB)
	}

	return nil
}
