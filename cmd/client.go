package cmd

import (
	"github.com/rurreac/slider/client"
)

func init() {
	rootCmd.AddCommand(client.NewCommand())
}
