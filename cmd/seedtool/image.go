package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/go-hamadryad/hamadryad/cobra"

	"github.com/go-zpkg/seed/internal/seed"
)

// imageCmd groups the commands on a published seed image.
func imageCmd(getenv func(string) string, pin string) *cobra.Command {
	m := &cobra.Command{Use: "image", Short: "published seed image commands"}
	var ref, expect, dir, refOut, statusOut, fixedPass string
	var absentOK bool
	pull := &cobra.Command{
		Use:   "pull",
		Short: "pull a signed seed image and extract its rootfs (the input of the next pass)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// An empty name (an unset variable) must not turn the check off.
			if cmd.Flags().Changed("require-fixed-point") && fixedPass == "" {
				return errors.New("--require-fixed-point needs the name of the pass that made the image")
			}
			fixedPoint := fixedPass != ""
			if fixedPoint {
				// Before anything is extracted. PullImage then requires the tag
				// to resolve to the digest judged here.
				if expect == "" {
					return errors.New("--require-fixed-point needs --expect-digest")
				}
				pass, err := seed.CheckFixedPoint(ref, pin, expect, fixedPass, seed.DefaultAuth(getenv))
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "fixed point %s: pass %s was built from it and produced it\n", expect, pass)
			}
			res, err := seed.PullImage(ref, pin, expect, dir, seed.DefaultAuth(getenv))
			if errors.Is(err, seed.ErrTagAbsent) && absentOK {
				// Only a definitive "no such tag" gets here; a bad signature, a
				// wrong digest or an unreachable registry stay errors.
				fmt.Fprintf(cmd.OutOrStdout(), "absent %s\n", ref)
				return appendKV(statusOut, "image", "absent")
			}
			if err != nil {
				return err
			}
			if refOut != "" {
				if err := os.WriteFile(refOut, []byte(res.Repo+"@"+res.Digest+"\n"), 0o644); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "pulled %s@%s into %s\n", res.Repo, res.Digest, dir)
			return appendKV(statusOut, "image", "pulled")
		},
	}
	fl := pull.Flags()
	fl.BoolVar(&absentOK, "absent-ok", false, "report an absent tag (exit 0, nothing written) instead of failing; any other failure still fails")
	fl.StringVar(&statusOut, "status-out", "", "append `image=pulled` or `image=absent` to this file (GITHUB_OUTPUT)")
	fl.StringVar(&ref, "ref", "", "registry/repo:tag of the published image")
	fl.StringVar(&expect, "expect-digest", "", "sha256:<hex> the tag must resolve to (refuse otherwise)")
	fl.StringVar(&dir, "dir", "", "directory to fill (absent or empty)")
	fl.StringVar(&fixedPass, "require-fixed-point", "", "`pass`: refuse unless a signed attestation shows that this pass built --expect-digest from itself (seed3, for seed2 == seed3)")
	fl.StringVar(&refOut, "ref-out", "", "write <repo>@<digest> of the pulled image to this file")
	_ = pull.MarkFlagRequired("ref")
	_ = pull.MarkFlagRequired("dir")
	m.AddCommand(pull, explainDiffCmd(getenv, pin), pack1Cmd(getenv, pin), packsPublishCmd(getenv, pin))
	return m
}

// verifyReproCmd compares a local rootfs (or tar) with a published layer, entry
// by entry, and prints a verdict. It exits non-zero unless they are identical.
func verifyReproCmd(getenv func(string) string, pin string) *cobra.Command {
	var ref, expect, layerTar, dir, tarFile string
	var maxShown int
	c := &cobra.Command{
		Use:   "verify-repro",
		Short: "compare a replayed rootfs with a published layer, per entry",
		Long: "Compares the layer published under --ref (signature verified under the pinned key)\n" +
			"or a local --layer-tar with a replayed --dir (archived by the same TarDir that\n" +
			"published it) or --tar. Every path is compared on type, size, sha256, link,\n" +
			"uid, gid, mtime and mode. Prints IDENTICAL or DIFFERS and exits non-zero on DIFFERS.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if (ref == "") == (layerTar == "") {
				return errors.New("give exactly one of --ref and --layer-tar")
			}
			if (dir == "") == (tarFile == "") {
				return errors.New("give exactly one of --dir and --tar")
			}
			out := cmd.OutOrStdout()
			pub, err := listPublished(ref, pin, expect, layerTar, getenv, out)
			if err != nil {
				return err
			}
			mine, err := listLocal(dir, tarFile)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "published: %s  %d entries\nreplay:    %s  %d entries\n", pub.DiffID, pub.Count, mine.DiffID, mine.Count)
			ds := seed.Compare(pub, mine)
			for i, d := range ds {
				if i == maxShown {
					fmt.Fprintf(out, "... and %d more\n", len(ds)-maxShown)
					break
				}
				fmt.Fprintf(out, "  %s: %s\n", d.Path, d.Detail)
			}
			if len(ds) == 0 && pub.DiffID == mine.DiffID {
				fmt.Fprintln(out, "verdict: IDENTICAL (every entry and the layer diffID agree)")
				return nil
			}
			fmt.Fprintf(out, "verdict: DIFFERS (%d entries differ)\n", len(ds))
			return errors.New("replay differs from the published layer")
		},
	}
	fl := c.Flags()
	fl.StringVar(&ref, "ref", "", "registry/repo:tag of the published image")
	fl.StringVar(&expect, "expect-digest", "", "sha256:<hex> the tag must resolve to")
	fl.StringVar(&layerTar, "layer-tar", "", "a local tar to compare against instead of a published image")
	fl.StringVar(&dir, "dir", "", "replayed rootfs directory")
	fl.StringVar(&tarFile, "tar", "", "replayed rootfs as a tar")
	fl.IntVar(&maxShown, "max-diffs", 50, "differences to print")
	return c
}

func listPublished(ref, pin, expect, layerTar string, getenv func(string) string, out io.Writer) (*seed.Listing, error) {
	if layerTar != "" {
		return listFile(layerTar)
	}
	p, err := seed.OpenPublished(ref, pin, expect, seed.DefaultAuth(getenv))
	if err != nil {
		return nil, err
	}
	defer p.Close()
	fmt.Fprintf(out, "image: %s@%s (signature verified)\n", p.Repo, p.Digest)
	l, err := seed.ListTar(p.R)
	if err != nil {
		return nil, err
	}
	// ListTar drained the stream to its end, so the registry digest was checked.
	return l, nil
}

func listFile(path string) (*seed.Listing, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return seed.ListTar(f)
}

// listLocal lists a tar, or archives dir with seed.TarDir (through a pipe: no
// temporary file) and lists that.
func listLocal(dir, tarFile string) (*seed.Listing, error) {
	if tarFile != "" {
		return listFile(tarFile)
	}
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(seed.TarDir(pw, dir)) }()
	l, err := seed.ListTar(pr)
	pr.CloseWithError(err)
	return l, err
}
