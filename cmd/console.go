package cmd

import (
	"github.com/rurreac/slider/server"
)

func init() {
	rootCmd.AddCommand(server.NewConsoleCommand())
}
