package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func TestPublishNoReplaceFlag(t *testing.T) {
	p := publishTree(t)
	args := []string{"publish", "--ref", p.ref, "--dir", p.tree, "--no-replace"}
	if _, err := runPinned(t, p.env, p.pin, args...); err != nil {
		t.Fatalf("identical rerun: %v", err)
	}
	put(t, filepath.Join(p.tree, "g"), "changed")
	if _, err := runPinned(t, p.env, p.pin, args...); err == nil || !strings.Contains(err.Error(), "tag already names another digest") {
		t.Errorf("changed tree: %v", err)
	}
}

func TestPublishPlatformFlag(t *testing.T) {
	p := publishTree(t)
	args := []string{"publish", "--ref", p.host + "/o/r:arm", "--dir", p.tree}
	out, err := runPinned(t, p.env, p.pin, append(args, "--platform", "linux/arm64")...)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := name.ParseReference(p.host + "/o/r:arm")
	if err != nil {
		t.Fatal(err)
	}
	img, err := remote.Image(ref)
	if err != nil {
		t.Fatal(err)
	}
	cf, err := img.ConfigFile()
	if err != nil || cf.OS != "linux" || cf.Architecture != "arm64" {
		t.Errorf("config %+v %v after %q", cf, err, out)
	}
	if _, err := runPinned(t, p.env, p.pin, append(args, "--platform", "windows/arm64")...); err == nil || !strings.Contains(err.Error(), "platform must be empty") {
		t.Errorf("foreign platform: %v", err)
	}
}

func TestImagePullRequireFixedPoint(t *testing.T) {
	p := publishTree(t)
	p.ref = p.host + "/o/r:lb-" + strings.Repeat("c", 40) + "-seed2"
	if _, err := runPinned(t, p.env, p.pin, "publish", "--ref", p.ref, "--dir", p.tree); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "rootfs")
	args := []string{"image", "pull", "--ref", p.ref, "--dir", dst, "--require-fixed-point", "seed3"}
	// An empty pass name does not switch the check off.
	empty := []string{"image", "pull", "--ref", p.ref, "--dir", dst, "--require-fixed-point", ""}
	if _, err := runPinned(t, noEnv, p.pin, empty...); err == nil || !strings.Contains(err.Error(), "needs the name of the pass") {
		t.Errorf("empty pass name: %v", err)
	}
	joined := []string{"image", "pull", "--ref", p.ref, "--dir", dst, "--require-fixed-point="}
	if _, err := runPinned(t, noEnv, p.pin, joined...); err == nil || !strings.Contains(err.Error(), "needs the name of the pass") {
		t.Errorf("empty pass name after =: %v", err)
	}
	if _, err := runPinned(t, noEnv, p.pin, args...); err == nil || !strings.Contains(err.Error(), "needs --expect-digest") {
		t.Errorf("without a digest: %v", err)
	}
	// A signed image that did not build itself is not the fixed point.
	if _, err := runPinned(t, noEnv, p.pin, append(args, "--expect-digest", p.digest)...); err == nil || !strings.Contains(err.Error(), "not the fixed point") {
		t.Errorf("signed image: %v", err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Errorf("extracted before the check: %v", err)
	}
}

func TestELFCheckCommand(t *testing.T) {
	dir := t.TempDir()
	elf := make([]byte, 64)
	copy(elf, "\x7fELF\x02\x01\x01")
	elf[16], elf[18], elf[20], elf[52] = 1, 183, 1, 64
	put(t, filepath.Join(dir, "a"), string(elf))
	out, err := run(t, noEnv, "elf", "check", "--dir", dir, "--machine", "aarch64", "--min-files", "1")
	if err != nil || !strings.Contains(out, "1 ELF files and 0 ELF archive members, all aarch64") {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := run(t, noEnv, "elf", "check", "--dir", dir, "--machine", "aarch64", "--min-files", "2"); err == nil {
		t.Error("below the minimum accepted")
	}
	if _, err := run(t, noEnv, "elf", "check", "--dir", dir, "--machine", "aarch64"); err == nil {
		t.Error("no --min-files accepted")
	}
}
