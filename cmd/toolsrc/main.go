// Command toolsrc fetches and verifies the sources of the tools added to seed1
// (perl, texinfo, autoconf, automake, libtool, help2man, pkg-config).
//
// It is apart from seedtool because one of them, perl, is signed with Sigstore
// only: checking that links sigstore-go, which the program holding the signing
// key must not. toolsrc never signs and never pushes.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/go-hamadryad/hamadryad/cobra"

	"github.com/go-zpkg/seed/internal/keyless"
	"github.com/go-zpkg/seed/internal/seed"
)

// rootName is the Sigstore trusted root, committed beside the OpenPGP keys.
const rootName = "sigstore-trusted-root.json"

// maxRootBytes bounds the trusted root; the public one is under 8 KiB.
const maxRootBytes = 1 << 20

var osExit = os.Exit

func main() {
	if err := RootCmd().Execute(); err != nil {
		osExit(1)
	}
}

// RootCmd builds the command tree. getenv is os.Getenv; tests replace it.
func RootCmd() *cobra.Command { return rootCmd(os.Getenv, seed.TrustedPublicKey) }

// rootCmd builds the tree; a pulled artifact must be signed by pin.
func rootCmd(getenv func(string) string, pin string) *cobra.Command {
	s := &sources{}
	root := &cobra.Command{
		Use:          "toolsrc",
		Short:        "fetch and verify the sources of the tools added to seed1",
		SilenceUsage: true,
	}
	root.PersistentFlags().StringVar(&s.pins, "pins", "seed1/tools-sources.txt", "the pin list")
	root.PersistentFlags().StringVar(&s.keys, "keys", "seed1/tools-keys", "the committed OpenPGP keys and "+rootName)
	root.AddCommand(keysCmd(s), fetchCmd(s), verifyCmd(s), pullCmd(s, getenv, pin))
	return root
}

// sources names the committed files every subcommand starts from.
type sources struct{ pins, keys string }

func (s *sources) load() (*seed.Pins, error) {
	f, err := os.Open(s.pins)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p, err := seed.ParsePins(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.pins, err)
	}
	return p, nil
}

// loadAll reads the pins and everything that vouches for them.
func (s *sources) loadAll() (*seed.Pins, openpgp.EntityList, error) {
	p, err := s.load()
	if err != nil {
		return nil, nil, err
	}
	keys, err := seed.LoadKeys(s.keys)
	if err != nil {
		return nil, nil, err
	}
	trusted, err := readRoot(filepath.Join(s.keys, rootName))
	if err != nil {
		return nil, nil, err
	}
	p.UseKeyless(keylessWith(trusted))
	return p, keys, nil
}

// keylessWith checks bundles against one trusted root.
func keylessWith(trusted []byte) seed.KeylessFunc {
	return func(bundle []byte, digest, issuer, identity string) error {
		return keyless.VerifyKeyless(trusted, bundle, digest, issuer, identity)
	}
}

// readRoot reads the trusted root, refusing one over maxRootBytes.
func readRoot(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRootBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRootBytes {
		return nil, fmt.Errorf("%s is over %d bytes", path, maxRootBytes)
	}
	return b, nil
}

// verify checks dir against the pins, naming the pin list it was given.
func (s *sources) verify(p *seed.Pins, keys openpgp.EntityList, dir, mirrorDir string) error {
	if err := seed.VerifySources(p, keys, dir, mirrorDir); err != nil {
		return fmt.Errorf("against %s: %w", s.pins, err)
	}
	return nil
}

func keysCmd(s *sources) *cobra.Command {
	var out string
	c := &cobra.Command{
		Use:   "keys",
		Short: "fetch each signer key from both of its hosts and write the ones that agree",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := s.load()
			if err != nil {
				return err
			}
			if err := seed.WriteKeys(p, out, seed.NewClient()); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d keys written to %s\n", len(p.Keys), out)
			return nil
		},
	}
	c.Flags().StringVar(&out, "out", "seed1/tools-keys", "where to write the keys")
	return c
}

func fetchCmd(s *sources) *cobra.Command {
	var dir, mirrorDir string
	c := &cobra.Command{
		Use:   "fetch",
		Short: "fetch the sources from their upstreams, verified, into a new directory",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, keys, err := s.loadAll()
			if err != nil {
				return err
			}
			if err := seed.FetchSources(p, keys, dir, mirrorDir, seed.NewClient()); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d sources verified into %s\n", len(p.Srcs), dir)
			return nil
		},
	}
	dirFlags(c, &dir, &mirrorDir)
	return c
}

func verifyCmd(s *sources) *cobra.Command {
	var dir, mirrorDir string
	c := &cobra.Command{
		Use:   "verify",
		Short: "verify a directory of sources against the pins, offline",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, keys, err := s.loadAll()
			if err != nil {
				return err
			}
			if err := s.verify(p, keys, dir, mirrorDir); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%d sources verified in %s\n", len(p.Srcs), dir)
			return nil
		},
	}
	dirFlags(c, &dir, &mirrorDir)
	return c
}

func dirFlags(c *cobra.Command, dir, mirrorDir *string) {
	c.Flags().StringVar(dir, "dir", "", "the directory of sources (required)")
	c.Flags().StringVar(mirrorDir, "mirror-dir", "", "the seed0 distfile mirror, for the sources pinned as mirror")
	_ = c.MarkFlagRequired("dir")
}

func pullCmd(s *sources, getenv func(string) string, pin string) *cobra.Command {
	var ref, dir, mirrorDir, refOut, statusOut string
	c := &cobra.Command{
		Use:   "pull",
		Short: "pull the published sources and verify them again; an absent tag is not an error",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The pins and keys come first: without them nothing can be
			// verified, so nothing is worth asking the registry for.
			p, keys, err := s.loadAll()
			if err != nil {
				return err
			}
			res, err := seed.PullMirror(ref, pin, dir, seed.DefaultAuth(getenv))
			if errors.Is(err, seed.ErrTagAbsent) {
				fmt.Fprintf(cmd.OutOrStdout(), "absent %s\n", ref)
				return appendStatus(statusOut, "absent")
			}
			if err != nil {
				return err
			}
			at := res.Repo + "@" + res.Digest
			if err := s.verify(p, keys, dir, mirrorDir); err != nil {
				return errors.Join(fmt.Errorf("pulled %s refused: %w", at, err), os.RemoveAll(dir))
			}
			if refOut != "" {
				if err := os.WriteFile(refOut, []byte(at+"\n"), 0o644); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "pulled %s  %d sources\n", at, len(p.Srcs))
			return appendStatus(statusOut, "pulled")
		},
	}
	c.Flags().StringVar(&ref, "ref", "", "the artifact reference (required)")
	dirFlags(c, &dir, &mirrorDir)
	c.Flags().StringVar(&refOut, "ref-out", "", "write the pulled repo@digest to this file")
	c.Flags().StringVar(&statusOut, "status-out", "", "append sources=pulled or sources=absent to this file")
	_ = c.MarkFlagRequired("ref")
	return c
}

// appendStatus appends "sources=<state>" to path; with no path it does nothing.
func appendStatus(path, state string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "sources=%s\n", state)
	return errors.Join(err, f.Close())
}
