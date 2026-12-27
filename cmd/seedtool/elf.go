package main

import (
	"fmt"

	"github.com/go-hamadryad/hamadryad/cobra"

	"github.com/go-zpkg/seed/internal/seed"
)

// elfCmd groups the checks on ELF files.
func elfCmd() *cobra.Command {
	m := &cobra.Command{Use: "elf", Short: "ELF file commands"}
	var dir, machine string
	var minFiles int
	c := &cobra.Command{
		Use:   "check",
		Short: "exit non-zero unless every ELF file of a tree is for one machine, and there are enough",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			n, err := seed.CheckELF(dir, machine, minFiles)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d ELF files and %d ELF archive members, all %s\n", n.Files, n.Members, machine)
			return nil
		},
	}
	c.Flags().StringVar(&dir, "dir", "", "tree to check")
	c.Flags().StringVar(&machine, "machine", "", "aarch64 or x86_64")
	c.Flags().IntVar(&minFiles, "min-files", 0, "fail when fewer ELF files (archive members not counted) are found")
	for _, n := range []string{"dir", "machine", "min-files"} {
		_ = c.MarkFlagRequired(n)
	}
	m.AddCommand(c)
	return m
}
