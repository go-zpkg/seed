package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/go-hamadryad/hamadryad/cobra"
	"github.com/go-zpkg/seed/internal/seed"
)

// sources1Cmd groups the seed1-sources artifact commands.
func sources1Cmd(getenv func(string) string, pin string) *cobra.Command {
	s := &cobra.Command{Use: "sources1", Short: "the seed1-sources artifact: signed upstream tarballs for seed1"}
	var pins, keys, dir, mirror string

	load := func() (*seed.Pins, error) {
		f, err := os.Open(pins)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return seed.ParsePins(f)
	}
	common := func(c *cobra.Command) {
		c.Flags().StringVar(&pins, "pins", "seed1/sources.txt", "pin list")
	}
	withKeys := func(c *cobra.Command) {
		common(c)
		c.Flags().StringVar(&keys, "keys", "seed1/keys", "directory of signers' public keys (*.asc)")
		c.Flags().StringVar(&mirror, "mirror-dir", "", "seed0-sources mirror, for the mirror-held tarballs")
	}

	k := &cobra.Command{
		Use:   "keys",
		Short: "fetch each pinned signer key from its two hosts and write <fpr>.asc into --out",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := load()
			if err != nil {
				return err
			}
			if err := seed.WriteKeys(p, keys, seed.NewClient()); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d keys written to %s\n", len(p.Keys), keys)
			return nil
		},
	}
	common(k)
	k.Flags().StringVar(&keys, "out", "seed1/keys", "directory to write")

	f := &cobra.Command{
		Use:   "fetch",
		Short: "download the upstream tarballs and signatures into --dir, verifying every one",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, ring, err := loadBoth(load, keys)
			if err != nil {
				return err
			}
			if err := seed.FetchSources(p, ring, dir, mirror, seed.NewClient()); err != nil {
				return errors.Join(err, os.RemoveAll(dir))
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d sources verified into %s\n", len(p.Srcs), dir)
			return nil
		},
	}
	withKeys(f)
	f.Flags().StringVar(&dir, "dir", "", "directory to fill (absent or empty)")
	_ = f.MarkFlagRequired("dir")

	v := &cobra.Command{
		Use:   "verify",
		Short: "re-verify a seed1-sources directory against the pins and keys",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, ring, err := loadBoth(load, keys)
			if err != nil {
				return err
			}
			if err := seed.VerifySources(p, ring, dir, mirror); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d sources verified in %s\n", len(p.Srcs), dir)
			return nil
		},
	}
	withKeys(v)
	v.Flags().StringVar(&dir, "dir", "", "directory to check")
	_ = v.MarkFlagRequired("dir")

	var ref, refOut, statusOut string
	pl := &cobra.Command{
		Use:   "pull",
		Short: "pull the signed seed1-sources image, then verify it; `absent` when the tag does not exist",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, ring, err := loadBoth(load, keys)
			if err != nil {
				return err
			}
			res, err := seed.PullMirror(ref, pin, dir, seed.DefaultAuth(getenv))
			if errors.Is(err, seed.ErrTagAbsent) {
				fmt.Fprintf(cmd.OutOrStdout(), "absent %s\n", ref)
				return appendKV(statusOut, "sources", "absent")
			}
			if err != nil {
				return err
			}
			if err := seed.VerifySources(p, ring, dir, mirror); err != nil {
				return errors.Join(fmt.Errorf("pulled %s@%s refused: %w", res.Repo, res.Digest, err), os.RemoveAll(dir))
			}
			if refOut != "" {
				if err := os.WriteFile(refOut, []byte(res.Repo+"@"+res.Digest+"\n"), 0o644); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "pulled %s@%s  %d sources\n", res.Repo, res.Digest, len(p.Srcs))
			return appendKV(statusOut, "sources", "pulled")
		},
	}
	withKeys(pl)
	fl := pl.Flags()
	fl.StringVar(&ref, "ref", "", "registry/repo:tag of the published artifact")
	fl.StringVar(&dir, "dir", "", "directory to fill (absent or empty)")
	fl.StringVar(&refOut, "ref-out", "", "write <repo>@<digest> of the pulled image to this file")
	fl.StringVar(&statusOut, "status-out", "", "append `sources=pulled|absent` to this file (GITHUB_OUTPUT)")
	_ = pl.MarkFlagRequired("ref")
	_ = pl.MarkFlagRequired("dir")

	s.AddCommand(k, f, v, pl)
	return s
}

func loadBoth(load func() (*seed.Pins, error), keysDir string) (*seed.Pins, openpgp.EntityList, error) {
	p, err := load()
	if err != nil {
		return nil, nil, err
	}
	ring, err := seed.LoadKeys(keysDir)
	if err != nil {
		return nil, nil, err
	}
	return p, ring, nil
}
