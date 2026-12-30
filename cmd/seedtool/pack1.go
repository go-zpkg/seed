package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/go-hamadryad/hamadryad/cobra"

	"github.com/go-zpkg/seed/internal/seed"
)

// pack1Cmd splits a published seed1 image into one tarball per project. The
// image is read as a verified stream and never extracted.
func pack1Cmd(getenv func(string) string, pin string) *cobra.Command {
	var ref, expect, table, out, unclaimedOut string
	c := &cobra.Command{
		Use:   "pack1",
		Short: "split a signed seed1 image into <project>/v<version>.tar.gz artifacts",
		Long: "Streams the layer of the image under --ref (signature verified under the pinned key,\n" +
			"manifest digest equal to --expect-digest) and writes one tarball per project into\n" +
			"--out. Every entry is under <project>/v<version>/, where the artifact installer looks,\n" +
			"and links, linker scripts, pkg-config files and script interpreters no longer name\n" +
			"/usr. A path that no rule of the ownership table owns refuses the run.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// An empty or malformed digest would turn the pin into "whatever the
			// tag names today": the flag is required AND must be a digest.
			hexd, ok := strings.CutPrefix(expect, "sha256:")
			if _, derr := hex.DecodeString(hexd); !ok || len(hexd) != 64 || derr != nil {
				return fmt.Errorf("--expect-digest %q is not sha256:<64 hex digits>", expect)
			}
			rules, err := seed.RulesNamed(table)
			if err != nil {
				return fmt.Errorf("--table: %w", err)
			}
			p, err := seed.OpenPublished(ref, pin, expect, seed.DefaultAuth(getenv))
			if err != nil {
				return err
			}
			defer p.Close()
			// The layer digest is checked when the stream is read to its end
			// (Drain). The tarballs are staged and land in --out only when the
			// split AND that check both succeeded.
			drain := func() error {
				if err := p.Drain(); err != nil {
					return err
				}
				return nil
			}
			rep, err := seed.Pack1Staged(p.R, rules, out, drain)
			if err != nil {
				if rep != nil && unclaimedOut != "" {
					// One quoted name per line: the names are not yet verified
					// and may hold newlines.
					var body []byte
					for _, u := range rep.Unclaimed {
						body = append(strconv.AppendQuote(body, u), '\n')
					}
					err = errors.Join(err, os.WriteFile(unclaimedOut, body, 0o644))
				}
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "split %s@%s\n", p.Repo, p.Digest)
			keys := make([]string, 0, len(rep.Files))
			for k := range rep.Files {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(w, "  %s: %d files, %d bytes\n", k, rep.Files[k], rep.Bytes[k])
			}
			for _, r := range rep.Relocate {
				fmt.Fprintf(w, "  relocated %q\n", r)
			}
			fmt.Fprintf(w, "  %d entries left out (the table's Drop rules, the image layout)\n", rep.Dropped)
			return nil
		},
	}
	fl := c.Flags()
	fl.StringVar(&ref, "ref", "", "registry/repo:tag of the published seed1 image")
	fl.StringVar(&expect, "expect-digest", "", "sha256:<hex> the tag must resolve to (refuse otherwise)")
	fl.StringVar(&table, "table", "seed1", "ownership table of the image: seed1, or tools (seed1 and the base build tools)")
	fl.StringVar(&out, "out", "", "directory to write the tarballs into")
	fl.StringVar(&unclaimedOut, "unclaimed-out", "", "on a table gap, write every unclaimed path to this file")
	_ = c.MarkFlagRequired("ref")
	_ = c.MarkFlagRequired("expect-digest")
	_ = c.MarkFlagRequired("out")
	return c
}
