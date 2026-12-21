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
	root.AddCommand(mirrorCmd(), provenanceCmd(), publishCmd(getenv, pin), checkKeyCmd(getenv, pin))
	return root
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

func mirrorCmd() *cobra.Command {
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
	m.AddCommand(v)
	return m
}

func provenanceCmd() *cobra.Command {
	var in seed.Inputs
	var lb, subFile, mirrorDir, mirrorRefFile, out string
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
	fl.StringVar(&in.Pass, "pass", "", "live-bootstrap pass (pass1)")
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
	var ref, dir, file, predicate, keyEnv, source, refOut string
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
			res, err := seed.Publish(seed.Target{PublicKey: pin, Ref: ref, Source: source, Remote: seed.DefaultAuth(getenv)}, payload, pred, key)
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
			return printPublished(cmd.OutOrStdout(), res)
		},
	}
	c.Flags().StringVar(&refOut, "ref-out", "", "write <repo>@<digest> of the pushed image to this file")
	fl := c.Flags()
	fl.StringVar(&ref, "ref", "", "registry/repo:tag to push")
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
