package cmd

import (
	"net"

	"github.com/spf13/cobra"

	"example.com/svc/server"
)

var rootCmd = &cobra.Command{
	Use: "svc",
	RunE: func(cmd *cobra.Command, args []string) error {
		lis, _ := net.Listen("tcp", ":50051")
		return server.Serve(lis)
	},
}

var migrateCmd = &cobra.Command{
	Use: "migrate",
	Run: runMigrate,
}

func runMigrate(cmd *cobra.Command, args []string) {}

func init() {
	rootCmd.AddCommand(migrateCmd)
}

func Execute() error { return rootCmd.Execute() }
