package main

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/go-hamadryad/hamadryad/cobra"

	"github.com/go-zpkg/seed/internal/seed"
)

// packsPublishCmd publishes the tarballs of `image pack1` as signed zpkg
// artifacts and writes the seed.lock that names them.
func packsPublishCmd(getenv func(string) string, pin string) *cobra.Command {
	var dir, to, platform, signKey, zpkb, source, lockOut string
	c := &cobra.Command{
		Use:   "publish-packs",
		Short: "publish the pack1 tarballs with zpkb and write seed.lock",
		Long: "Runs `zpkb publish --sign` on every <project>/v<version>.tar.gz under --dir, then\n" +
			"writes --lock-out: the registry, the public key and, for every artifact, its sha256\n" +
			"and the projects it requires at run time, measured from the files it holds.\n" +
			"The signing key is read from the file --sign-key, never from the environment. The lock\n" +
			"is written only when every publish succeeded and the registry serves, for each\n" +
			"artifact, the digest the lock names.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			run := func(p seed.PackFile, recipe string) error {
				x := exec.Command(zpkb, "publish", "--to", to, "--project", p.Project,
					"--version", p.Version, "--platform", platform, "--sign", signKey,
					"--spec-recipe-from", recipe, p.Path)
				x.Stdout, x.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
				if err := x.Run(); err != nil {
					return err
				}
				return seed.CheckPublished(to, platform, p, seed.DefaultAuth(getenv)...)
			}
			// The lock names the pinned key: the artifacts must be signed with it.
			b, err := os.ReadFile(signKey)
			if err != nil {
				return err
			}
			if _, err := seed.LoadPinnedKey(string(b), pin); err != nil {
				return fmt.Errorf("--sign-key: %w", err)
			}
			lock, err := seed.PublishPacks(dir, platform, to, pin, source, run)
			if err != nil {
				return err
			}
			if err := seed.WriteLock(lockOut, lock); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "wrote %s (%d artifacts)\n", lockOut, len(lock.Artifacts))
			return nil
		},
	}
	fl := c.Flags()
	fl.StringVar(&dir, "dir", "", "directory written by `image pack1`")
	fl.StringVar(&to, "to", "", "oci:// registry to publish into")
	fl.StringVar(&platform, "platform", "linux/x86-64", "os/arch of the artifacts")
	fl.StringVar(&signKey, "sign-key", "", "go-attest/sign secret key file")
	fl.StringVar(&zpkb, "zpkb", "zpkb", "the zpkb binary")
	fl.StringVar(&source, "source", "", "repo@sha256:<hex> of the seed1 image the tarballs were cut from")
	fl.StringVar(&lockOut, "lock-out", "seed.lock", "where to write the lock file")
	for _, n := range []string{"dir", "to", "sign-key", "source"} {
		_ = c.MarkFlagRequired(n)
	}
	return c
}
