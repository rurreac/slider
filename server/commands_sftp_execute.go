package server

import (
	"encoding/json"
	"fmt"
	"github.com/rurreac/slider/pkg/spath"
	"github.com/rurreac/slider/pkg/types"
	"strings"
)

// SftpExecuteCommand allows running the 'execute' command from within the SFTP console
// It automatically handles the current working directory.
type SftpExecuteCommand struct{}

func (c *SftpExecuteCommand) Name() string { return "execute" }
func (c *SftpExecuteCommand) Description() string {
	return "Runs a command remotely from the current directory"
}
func (c *SftpExecuteCommand) Usage() string            { return "Usage: execute [command]" }
func (c *SftpExecuteCommand) IsRemoteCompletion() bool { return true }

func (c *SftpExecuteCommand) Run(execCtx *ExecutionContext, args []string) error {
	ui := execCtx.UI()

	if len(args) < 1 {
		ui.PrintWarn("Nothing to execute\n")
		return nil
	}

	// Use SFTP Context directly from execution context
	sftpCtx := execCtx.sftpCtx
	if sftpCtx == nil {
		return fmt.Errorf("failed to retrieve SFTP context")
	}

	// Get Remote Working Directory
	remoteCwd := sftpCtx.GetRemoteCwd()

	// Command in Session format
	cmdBytes, err := json.Marshal(types.CustomCmd{
		Path:    spath.NormalizeToSystemPath(remoteCwd, sftpCtx.RemoteSystem()),
		Command: strings.Join(args, " "),
	})
	if err != nil {
		return fmt.Errorf("failed to marshal command: %v", err)
	}

	// Cast UI to *Console
	console, ok := ui.(*Console)
	if !ok {
		return fmt.Errorf("UI is not a Console")
	}

	// Drive the session in context directly
	bidirSession := sftpCtx.session
	if bidirSession == nil {
		return fmt.Errorf("no active session for execute")
	}

	var envVarList []struct{ Key, Value string }
	instanceConfig := bidirSession.NewExecInstance(envVarList)

	if err := instanceConfig.ExecuteCommand(cmdBytes, console.ReadWriter); err != nil {
		ui.PrintError("%v", err)
	}

	// Reset Console to ensure clean state
	ui.Reset()
	ui.Printf("\n")
	return nil
}
