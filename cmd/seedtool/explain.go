package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/go-hamadryad/hamadryad/cobra"

	"github.com/go-zpkg/seed/internal/seed"
)

// explainDiffCmd classifies every difference between two rootfs trees, so a
// fixed point that is not byte-identical is proven to differ only by the
// leak of the previous stage's paths.
func explainDiffCmd(getenv func(string) string, pin string) *cobra.Command {
	var ref, expect, layerTar, dir, tarFile, oldPrefix, newPrefix string
	var maxShown int
	c := &cobra.Command{
		Use:   "explain-diff",
		Short: "classify every difference between two rootfs trees; fail on any unexplained one",
		Long: "Compares the first tree (a published --ref, signature verified, or a --layer-tar)\n" +
			"with the second (a --dir or a --tar), as verify-repro does, then reads every file\n" +
			"that differs. A difference is explained only if the file holds the same sections,\n" +
			"segments, debug entries and line tables once --old-prefix is mapped to --new-prefix,\n" +
			"the old prefix was really embedded in the first tree's strings, and the build-id is\n" +
			"the sha1 of the file (so it is derived, not free). A text file is explained when it\n" +
			"is equal once the arguments embedding the old prefix are dropped. Every other\n" +
			"difference is named and the exit status is non-zero. Unreferenced bytes of the\n" +
			"debug string pools are not compared: the linker keeps only referenced strings.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (ref == "") == (layerTar == "") {
				return errors.New("give exactly one of --ref and --layer-tar")
			}
			if (dir == "") == (tarFile == "") {
				return errors.New("give exactly one of --dir and --tar")
			}
			out := cmd.OutOrStdout()
			la, err := listPublished(ref, pin, expect, layerTar, getenv, out)
			if err != nil {
				return err
			}
			lb, err := listLocal(dir, tarFile)
			if err != nil {
				return err
			}
			openA := func() (io.ReadCloser, error) {
				if layerTar != "" {
					return os.Open(layerTar)
				}
				p, err := seed.OpenPublished(ref, pin, expect, seed.DefaultAuth(getenv))
				if err != nil {
					return nil, err
				}
				return &publishedStream{p}, nil
			}
			openB := func() (io.ReadCloser, error) {
				if tarFile != "" {
					return os.Open(tarFile)
				}
				pr, pw := io.Pipe()
				go func() { pw.CloseWithError(seed.TarDir(pw, dir)) }()
				return pr, nil
			}
			ex, err := seed.ExplainDiff(la, lb, openA, openB, seed.ExplainOpts{OldPrefix: oldPrefix, NewPrefix: newPrefix})
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "first:  %s  %d entries\nsecond: %s  %d entries\n", la.DiffID, la.Count, lb.DiffID, lb.Count)
			fmt.Fprintf(out, "%d entries differ\n", ex.Differing)
			classes := make([]string, 0, len(ex.Classes))
			for k := range ex.Classes {
				classes = append(classes, k)
			}
			sort.Strings(classes)
			for _, k := range classes {
				fmt.Fprintf(out, "  explained  %-16s %d\n", k, ex.Classes[k])
			}
			for i, u := range ex.Unexplained {
				if i == maxShown {
					fmt.Fprintf(out, "... and %d more\n", len(ex.Unexplained)-maxShown)
					break
				}
				fmt.Fprintf(out, "  UNEXPLAINED %s: %s\n", u.Path, u.Reason)
			}
			if len(ex.Unexplained) > 0 {
				fmt.Fprintf(out, "verdict: UNEXPLAINED (%d of %d differing entries)\n", len(ex.Unexplained), ex.Differing)
				return errors.New("a difference is not explained by the old prefix")
			}
			fmt.Fprintf(out, "verdict: EXPLAINED (all %d differing entries differ only through %s)\n", ex.Differing, oldPrefix)
			return nil
		},
	}
	fl := c.Flags()
	fl.StringVar(&ref, "ref", "", "registry/repo:tag of the published first tree")
	fl.StringVar(&expect, "expect-digest", "", "sha256:<hex> the tag must resolve to")
	fl.StringVar(&layerTar, "layer-tar", "", "a local tar as the first tree instead of a published image")
	fl.StringVar(&dir, "dir", "", "second tree directory")
	fl.StringVar(&tarFile, "tar", "", "second tree as a tar")
	fl.StringVar(&oldPrefix, "old-prefix", "/seed1/", "the previous stage's path prefix, found in the first tree")
	fl.StringVar(&newPrefix, "new-prefix", "/rebuild/", "the prefix that replaces it in the second tree")
	fl.IntVar(&maxShown, "max-diffs", 50, "unexplained entries to print")
	return c
}

// publishedStream adapts a published layer to an io.ReadCloser.
type publishedStream struct{ p *seed.PublishedLayer }

func (s *publishedStream) Read(b []byte) (int, error) { return s.p.R.Read(b) }
func (s *publishedStream) Close() error               { return s.p.Close() }
