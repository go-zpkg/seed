// Command seedtool verifies the live-bootstrap distfile mirror, records the
// provenance of a seed build and publishes the result, signed, to an OCI
// registry. Publishing is fail-closed: without a signing key nothing is pushed.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-hamadryad/hamadryad/cobra"

	"github.com/go-zpkg/seed/internal/seed"
)

var osExit = os.Exit

func main() {
	if err := RootCmd().Execute(); err != nil {
		osExit(1)
	}
}

// RootCmd builds the command tree. getenv is os.Getenv; tests replace it.
func RootCmd() *cobra.Command { return rootCmd(os.Getenv, seed.TrustedPublicKey) }

// rootCmd builds the tree; the signing key must have the public half pin
// (tests pass their own, an empty pin accepts any well-formed key).
func rootCmd(getenv func(string) string, pin string) *cobra.Command {
	root := &cobra.Command{
		Use:           "seedtool",
		Short:         "verify, attest and publish the go-zpkg seed build",
		SilenceUsage:  true,
		SilenceErrors: false,
	}
	root.AddCommand(mirrorCmd(getenv, pin), provenanceCmd(), publishCmd(getenv, pin), checkKeyCmd(getenv, pin),
		imageCmd(getenv, pin), verifyReproCmd(getenv, pin), treeCmd(), sources1Cmd(getenv, pin), elfCmd())
	return root
}

// treeCmd groups the checks on the live-bootstrap working tree.
func treeCmd() *cobra.Command {
	t := &cobra.Command{Use: "tree", Short: "live-bootstrap working tree commands"}
	var dir, commit string
	var clean bool
	c := &cobra.Command{
		Use:   "check",
		Short: "exit non-zero unless the tree is checked out at exactly the pinned commit",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := seed.CheckTreeHead(dir, commit); err != nil {
				return err
			}
			if clean {
				if err := seed.CheckTreeClean(dir); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "tree at %s\n", commit)
			return nil
		},
	}
	c.Flags().BoolVar(&clean, "clean", false, "also require no change against HEAD and every submodule at its recorded commit (runs git)")
	c.Flags().StringVar(&dir, "lb-dir", "", "live-bootstrap checkout")
	c.Flags().StringVar(&commit, "lb-commit", "", "pinned live-bootstrap commit (40 hex)")
	_ = c.MarkFlagRequired("lb-dir")
	_ = c.MarkFlagRequired("lb-commit")
	t.AddCommand(c)
	return t
}

// checkKeyCmd lets a workflow fail before a long build when the signing secret
// is absent or unusable. It prints nothing of the key.
func checkKeyCmd(getenv func(string) string, pin string) *cobra.Command {
	var keyEnv string
	c := &cobra.Command{
		Use:   "check-key",
		Short: "exit non-zero unless the signing key is present and parses",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := seed.LoadPinnedKey(getenv(keyEnv), pin); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "signing key present")
			return nil
		},
	}
	c.Flags().StringVar(&keyEnv, "key-env", "SIGNING_KEY", "environment variable holding the signing key")
	return c
}

func mirrorCmd(getenv func(string) string, pin string) *cobra.Command {
	m := &cobra.Command{Use: "mirror", Short: "distfile mirror commands"}
	var lb, dir, out string
	v := &cobra.Command{
		Use:   "verify",
		Short: "check the mirror against every checksum live-bootstrap declares",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			want, err := seed.ReadSteps(lb)
			if err != nil {
				return err
			}
			got, err := seed.MeasureMirror(dir)
			if err != nil {
				return err
			}
			if err := seed.VerifyMirror(got, want); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s  %d files\n", got.Digest, len(got.Files))
			if out != "" {
				return writeJSONFile(out, got)
			}
			return nil
		},
	}
	v.Flags().StringVar(&lb, "lb-dir", "", "live-bootstrap checkout")
	v.Flags().StringVar(&dir, "mirror-dir", "", "flat distfile mirror directory")
	v.Flags().StringVar(&out, "out", "", "write the measured manifest (JSON) here")
	_ = v.MarkFlagRequired("lb-dir")
	_ = v.MarkFlagRequired("mirror-dir")
	m.AddCommand(v, pullCmd(getenv, pin))
	return m
}

// pullCmd takes the distfile mirror from the registry when it is there: the
// signature is verified under the pinned key, then every file against the
// checksums live-bootstrap declares. Only a definitive "tag absent" is a
// result the workflow may act on (by fetching upstream); a bad signature, a
// checksum mismatch or an unreachable registry fails the run.
func pullCmd(getenv func(string) string, pin string) *cobra.Command {
	var ref, lb, dir, refOut, statusOut string
	var require bool
	c := &cobra.Command{
		Use:   "pull",
		Short: "pull the signed mirror image and verify it; report `absent` when the tag does not exist",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			want, err := seed.ReadSteps(lb)
			if err != nil {
				return err
			}
			res, err := seed.PullMirror(ref, pin, dir, seed.DefaultAuth(getenv))
			if errors.Is(err, seed.ErrTagAbsent) && require {
				return fmt.Errorf("%w (--require: a later pass never goes upstream)", err)
			}
			if errors.Is(err, seed.ErrTagAbsent) {
				fmt.Fprintf(cmd.OutOrStdout(), "absent %s\n", ref)
				return appendStatus(statusOut, "absent")
			}
			if err != nil {
				return err
			}
			got, err := seed.MeasureMirror(dir)
			if err == nil {
				err = seed.VerifyMirror(got, want)
			}
			if err != nil {
				os.RemoveAll(dir)
				return fmt.Errorf("pulled mirror %s@%s refused: %w", res.Repo, res.Digest, err)
			}
			if refOut != "" {
				if err := os.WriteFile(refOut, []byte(res.Repo+"@"+res.Digest+"\n"), 0o644); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "pulled %s@%s  %s  %d files\n", res.Repo, res.Digest, got.Digest, len(got.Files))
			return appendStatus(statusOut, "pulled")
		},
	}
	fl := c.Flags()
	fl.StringVar(&ref, "ref", "", "registry/repo:tag of the published mirror")
	fl.StringVar(&lb, "lb-dir", "", "live-bootstrap checkout")
	fl.StringVar(&dir, "mirror-dir", "", "directory to fill (absent or empty)")
	fl.StringVar(&refOut, "ref-out", "", "write <repo>@<digest> of the pulled image to this file")
	fl.BoolVar(&require, "require", false, "treat an absent tag as an error (passes after the first never fetch upstream)")
	fl.StringVar(&statusOut, "status-out", "", "append `mirror=pulled` or `mirror=absent` to this file (GITHUB_OUTPUT)")
	for _, n := range []string{"ref", "lb-dir", "mirror-dir"} {
		_ = c.MarkFlagRequired(n)
	}
	return c
}

// appendStatus appends "mirror=<state>" to path; with no path it does nothing.
func appendStatus(path, state string) error { return appendKV(path, "mirror", state) }

// appendKV appends "key=value" to path; with no path it does nothing.
func appendKV(path, key, state string) error {
	if path == "" {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s=%s\n", key, state)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func provenanceCmd() *cobra.Command {
	var in seed.Inputs
	var lb, subFile, mirrorDir, mirrorRefFile, baseRefFile, s1RefFile, out string
	c := &cobra.Command{
		Use:   "provenance",
		Short: "write the SLSA provenance predicate of one build",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			head, err := seed.HeadCommit(lb)
			if err != nil {
				return err
			}
			if head != in.LBCommit {
				return fmt.Errorf("checkout is at %s, not the pinned %s", head, in.LBCommit)
			}
			f, err := os.Open(subFile)
			if err != nil {
				return err
			}
			defer f.Close()
			if in.Submodules, err = seed.ParseSubmoduleStatus(f); err != nil {
				return err
			}
			if in.Seeds, err = seed.SeedFiles(lb, in.Submodules); err != nil {
				return err
			}
			// The mirror is measured and checked again here, never read back from a
			// manifest file: the predicate must not rest on an unchecked claim.
			want, err := seed.ReadSteps(lb)
			if err != nil {
				return err
			}
			mm, err := seed.MeasureMirror(mirrorDir)
			if err != nil {
				return err
			}
			if err := seed.VerifyMirror(mm, want); err != nil {
				return err
			}
			in.Mirror = &mm
			if mirrorRefFile != "" {
				rb, err := os.ReadFile(mirrorRefFile)
				if err != nil {
					return err
				}
				in.MirrorRef = strings.TrimSpace(string(rb))
			}
			if baseRefFile != "" {
				bb, err := os.ReadFile(baseRefFile)
				if err != nil {
					return err
				}
				in.BaseRef = strings.TrimSpace(string(bb))
			}
			if s1RefFile != "" {
				sb, err := os.ReadFile(s1RefFile)
				if err != nil {
					return err
				}
				in.Sources1Ref = strings.TrimSpace(string(sb))
			}
			p, err := seed.Predicate(in)
			if err != nil {
				return err
			}
			return writeJSONFile(out, p)
		},
	}
	fl := c.Flags()
	fl.StringVar(&lb, "lb-dir", "", "live-bootstrap checkout")
	fl.StringVar(&in.LBCommit, "lb-commit", "", "pinned live-bootstrap commit (40 hex)")
	fl.StringVar(&subFile, "submodule-status", "", "file holding `git submodule status --recursive`")
	fl.StringVar(&mirrorDir, "mirror-dir", "", "flat distfile mirror directory (re-measured and re-verified)")
	fl.StringVar(&mirrorRefFile, "mirror-ref-file", "", "file written by `publish --ref-out` for the mirror image")
	fl.StringVar(&baseRefFile, "base-ref-file", "", "file written by `image pull --ref-out`: the previous pass's image this build started from")
	fl.StringVar(&s1RefFile, "sources1-ref-file", "", "file written by `sources1 pull --ref-out`: the seed1-sources image the build read")
	fl.StringVar(&in.Command, "command", "", "the command the build ran (required for a pass other than pass1..pass3)")
	fl.StringVar(&in.WorkflowCommit, "workflow-commit", "", "go-zpkg/seed commit whose scripts ran (40 hex)")
	fl.StringVar(&in.Pass, "pass", "", "build name: pass1, pass2, pass3, or a seed1 stage such as cross")
	fl.StringVar(&in.Cores, "cores", "", "cores given to the build")
	fl.StringVar(&in.RunURL, "run-url", "", "URL of the workflow run")
	fl.StringVar(&in.WorkflowRef, "workflow-ref", "", "workflow ref that ran")
	fl.StringVar(&in.RunnerImage, "runner-image", "", "runner image name and version")
	fl.StringVar(&out, "out", "", "predicate output file")
	for _, n := range []string{"lb-dir", "lb-commit", "submodule-status", "mirror-dir", "pass", "run-url", "workflow-ref", "runner-image", "out"} {
		_ = c.MarkFlagRequired(n)
	}
	return c
}

func publishCmd(getenv func(string) string, pin string) *cobra.Command {
	var ref, dir, file, predicate, keyEnv, source, refOut, digestOut, platform string
	var noOverwrite, noReplace bool
	c := &cobra.Command{
		Use:   "publish",
		Short: "push a directory or tar as a signed OCI image (fail-closed without a key)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The key first: nothing is built or pushed without it.
			key := getenv(keyEnv)
			if _, err := seed.LoadPinnedKey(key, pin); err != nil {
				return err
			}
			if (dir == "") == (file == "") {
				return errors.New("give exactly one of --dir and --file")
			}
			var pred map[string]any
			if predicate != "" {
				b, err := os.ReadFile(predicate)
				if err != nil {
					return err
				}
				if err := json.Unmarshal(b, &pred); err != nil {
					return fmt.Errorf("predicate: %w", err)
				}
			}
			payload := file
			if dir != "" {
				// O_EXCL: never write through a name someone else made.
				name := filepath.Join(filepath.Dir(filepath.Clean(dir)), fmt.Sprintf(".seed-layer-%d-%d.tar", os.Getpid(), time.Now().UnixNano()))
				tmp, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
				if err != nil {
					return err
				}
				defer os.Remove(name)
				// Close is joined, not checked apart: a failed close is a failed archive.
				if err := errors.Join(seed.TarDir(tmp, dir), tmp.Close()); err != nil {
					return err
				}
				payload = name
			}
			res, err := seed.Publish(seed.Target{PublicKey: pin, Ref: ref, Source: source, NoOverwrite: noOverwrite, NoReplace: noReplace, Platform: platform, Remote: seed.DefaultAuth(getenv)}, payload, pred, key)
			if err != nil {
				return err
			}
			if refOut != "" {
				repo := ref
				if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
					repo = ref[:i]
				}
				if err := os.WriteFile(refOut, []byte(repo+"@"+res.Digest+"\n"), 0o644); err != nil {
					return err
				}
			}
			if err := appendKV(digestOut, "digest", res.Digest); err != nil {
				return err
			}
			return printPublished(cmd.OutOrStdout(), res)
		},
	}
	c.Flags().StringVar(&refOut, "ref-out", "", "write <repo>@<digest> of the pushed image to this file")
	c.Flags().StringVar(&digestOut, "digest-out", "", "append `digest=sha256:<hex>` to this file (GITHUB_OUTPUT)")
	fl := c.Flags()
	fl.BoolVar(&noOverwrite, "no-overwrite", false, "refuse when the tag already exists (immutable tags)")
	fl.BoolVar(&noReplace, "no-replace", false, "refuse when the tag already names another digest (the same digest passes)")
	fl.StringVar(&ref, "ref", "", "registry/repo:tag to push")
	fl.StringVar(&platform, "platform", "", "linux/amd64 or linux/arm64, written in the image config (default: none)")
	fl.StringVar(&dir, "dir", "", "directory to archive and push")
	fl.StringVar(&file, "file", "", "tar file to push as is")
	fl.StringVar(&predicate, "predicate", "", "provenance predicate (JSON) to attest")
	fl.StringVar(&keyEnv, "key-env", "SIGNING_KEY", "environment variable holding the signing key")
	fl.StringVar(&source, "source", "https://github.com/go-zpkg/seed", "org.opencontainers.image.source annotation")
	_ = c.MarkFlagRequired("ref")
	return c
}

func printPublished(w io.Writer, p seed.Published) error {
	_, err := fmt.Fprintf(w, "digest %s\nsignature %s\nattestation %s\n", p.Digest, p.SignatureRef, p.AttestRef)
	return err
}

func writeJSONFile(path string, v any) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if err := seed.WriteJSON(f, v); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
