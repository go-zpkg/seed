# seed

Open, reproducible gen0 trust root for go-zpkg: [live-bootstrap](https://github.com/fosslinux/live-bootstrap)
built from a hex0 seed on GitHub-hosted runners, published on ghcr.io/go-zpkg.
No go-pkgx, no private runner, no private store: anyone can replay the chain.
The design is in [DESIGN.md](DESIGN.md); the tracking issue is go-zpkg/seed#1.

## Status

Milestones M1 to M5 are published: the live-bootstrap passes, the x86_64
toolchain up to its fixed point (seed2 == seed3), and the aarch64 toolchain
cross-built from that fixed point, with gcc then rebuilt natively on arm.
aarch64 has no fixed point of its own yet. The first part of M6 is published
too: the x86_64 seed1 as 26 signed zpkg packages (see "Package visibility").
The base tools that seed1 lacks and package recipes expect (autoconf, automake,
libtool, help2man, pkg-config, newer perl and texinfo) are built here too (see
"seed1-tools" below); their second revision is published, as an image and as 31
packages with a `seed.lock` that says what each one requires. What remains of M6:
building the go-zpkg packages from this seed (those distributed today are not),
removing the go-pkgx staging, and a gate that refuses go-pkgx as a source.

The `seed` workflow chains `pass1`, `pass2` and `pass3` as
live-bootstrap's own `bwrap.yml` does. Each pass is its own job, starts from the
previous pass's published image (pulled by digest, signature verified) and
publishes its own signed image with provenance. The workflow is dispatched by
hand and publishes only from `main`, in the `seed-publish` environment.
Measured on 4 pinned cores (not on a hosted runner): pass1 31 min, pass2 3 h 21,
pass3 1 h 56. If a pass ever exceeds its job timeout it is split (pass2 at
guile, pass3 at gcc-15.2.0) rather than given a longer cap.
A pass3 that fails for a transient reason (the first hosted run lost its
submodule checkout to an unreachable git.savannah.nongnu.org; that class of
failure is now removed, see the `seed0-lb` tree below) is resumed with
`start-at=pass3` and `pass2-digest=<the digest the earlier pass2 published>`,
without repeating the 3 h 17 pass2; pass3 still pulls that image by digest and
verifies its signature.

## What is published

| Image | Content |
| --- | --- |
| `ghcr.io/go-zpkg/seed0-sources:lb-<commit>` | the flat distfile mirror, one layer, a reproducible tar |
| `ghcr.io/go-zpkg/seed0-lb:lb-<commit>` | the live-bootstrap working tree at that commit, `.git` and every submodule included, one layer |
| `ghcr.io/go-zpkg/seed0:lb-<commit>` | live-bootstrap `pass1` rootfs: stops at gcc-4.0.4 + musl-1.2.5 (gcc-4.7.4 is built in pass2) |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-pass2` | `pass2` rootfs, from the pass1 image by digest (through guile) |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-pass3` | `pass3` rootfs, from the pass2 image by digest: gcc-15.2.0 and musl-1.2.5 (the final seed0) |
| `ghcr.io/go-zpkg/seed1-sources:<tag>` | M3: glibc-2.41 and linux-6.12.x tarballs, the upstream `.sig` of every tarball seed1 builds from (including the mirror-held gcc, binutils, gmp, mpfr, mpc), the signers' keys and the pin list (`PINS`) |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-cross` | M3: pass3 plus a cross gcc 15.2.0 and a glibc 2.41 sysroot for x86_64 |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-stage2` | M3: the same, after the stage that makes the sysroot self-hosting |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-seed1-<rev>` | M3: the x86_64 tree with gcc rebuilt natively, as the root of the image |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-seed2-<rev>`, `-seed3-<rev>` | M4: the same toolchain and userland, each rebuilt inside the image before it; both tags name one digest, the fixed point |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-cross-aarch64-<rev>` | M5: x86_64 root with a cross-built aarch64 sysroot in `/seed1/sysroot` |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-stage2-aarch64-<rev>` | M5: the same, after the stage that makes the sysroot self-hosting |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-seed1-aarch64-<rev>` | M5: the aarch64 tree with gcc and the build tools rebuilt natively on an arm runner, as the root of the image (`linux/arm64`); glibc, binutils and the base userland are the cross-built ones |
| `ghcr.io/go-zpkg/seed1-tools-sources:<tag>` | M6: the seven upstream tarballs of the build tools added to seed1, with their signatures, keys and pin list |
| `ghcr.io/go-zpkg/seed0:lb-<commit>-tools-<rev>` | M6: the x86_64 seed1 image plus those tools, as the root of the image |

`<rev>` is `SEED1_REV` in the workflows (`r2`), and `TOOLS_REV` (`r2`) for the
`-tools-` image: a change to `seed1/*.sh` that changes an image bumps its
revision, because a published tag is never moved nor deleted.
The images of the first revision have tags without it (`lb-<commit>-seed1`, ...)
and stay published; the digests in this file and in DESIGN.md are theirs unless
a revision is named.

### seed1-sources (M3)

`seed1/sources.txt` pins each upstream tarball by sha256 and each signer by
primary fingerprint; each signer key is fetched from two independent hosts
(`seedtool sources1 keys`) and committed in `seed1/keys`. `seedtool sources1
fetch` downloads, bounds the size, checks the sha256 and the OpenPGP detached
signature (a kernel `.tar.sign` signs the uncompressed tar, so it is checked on
the decompressed stream, with a decompression bound). Key expiry is judged at the
date of the signature: a key that has expired since is accepted, one that had
already expired when it signed is refused. The one exception is a `mirror`
tarball, whose sha256 live-bootstrap records independently: `mpc-1.2.1` was
signed in 2020 with a key that expired in 2015. A revoked key, a signature with
its own lifetime and any unpinned signer are always refused. Builds never fetch: they run
`sources1 pull`, which verifies the signed image and re-verifies every file.
The workflow is `.github/workflows/seed1.yml` (manual, `main` only); a change to
the pin list needs a new `SEED1_SOURCES_TAG`. The job that contacts upstream,
`fetch-sources`, has no environment, no signing key and no package write; the
`seed1-sources` job (`seed-publish` environment) verifies what it was handed again,
from the committed pins and keys, before it signs. `seed1-tools.yml` does the same.

The mirror of a given live-bootstrap commit is published **once** and its tag
is immutable: the workflow runs `seedtool mirror pull`, which takes
`seed0-sources:lb-<commit>` from the registry, verifies its signature under the
pinned public key, then checks every file against the checksums live-bootstrap
declares, and does not contact upstream. Only when the registry reports that the
tag does not exist (a new `LB_COMMIT`) does the run fetch the distfiles and
publish them, with `publish --no-overwrite`, which refuses an existing tag. A bad
signature, a checksum mismatch or a registry that cannot answer stops the run: it
never falls back to upstream.

### cross (M3)

The `cross` job of `seed1.yml` (manual, `main` only, input `pass3-digest`)
pulls pass3 by digest, the mirror and seed1-sources (both signature-verified),
and runs `seed1/cross.sh` as root under bwrap with the pass3 rootfs as `/` and
no network: Linux 6.12 UAPI headers, binutils 2.41 and gcc 15.2.0 (pass1) for
`x86_64-seed-linux-gnu`, then glibc 2.41 (`--enable-kernel=5.4`, loader
`/lib64/ld-linux-x86-64.so.2`). The result, `/seed1/tools` and `/seed1/sysroot`
on top of pass3, is published as `ghcr.io/go-zpkg/seed0:lb-<commit>-cross`.

### stage2 (M3)

The `stage2` job pulls the cross image by the digest the `cross` job published
and runs `seed1/stage2.sh` the same way (bwrap, no network): libstdc++, the base
userland cross-built into `/seed1/sysroot` (m4, bash, coreutils 9.4, diffutils,
file, findutils 4.10.0, gawk, grep, gzip, make, patch, sed, tar), then binutils
2.41 and gcc 15.2.0 pass 2 installed under `/seed1/sysroot/usr` (libraries in
`usr/lib`, never `lib64`). Every bwrap runs with `--clearenv` (only `HOME` and
`JOBS` are set; the scripts export their own `PATH`, `LC_ALL` and
`SOURCE_DATE_EPOCH`), and the pass-1 `/tools` headers are removed from the
sysroot once the sanity step has passed. The result is published as
`ghcr.io/go-zpkg/seed0:lb-<commit>-stage2`. coreutils 9.4 and findutils 4.10.0
are pinned in `seed1/sources.txt` (the mirror's versions do not build against
glibc 2.41), so `SEED1_SOURCES_TAG` is `s3`. `s3` also moves the second host of
the glibc signer's key (35b17df5) from keyserver.ubuntu.com, whose copy predates
the extension of its expiry to 2028-11-14, to keys.gentoo.org.

### native (M3)

The `native` job pulls the stage2 image by digest and runs `seed1/native.sh`
under bwrap with the stage2 sysroot (`/seed1/sysroot`) as `/`: only the
toolchain this repository built is visible, none of the pass3 userland. It
first builds bzip2 and xz with the stage2 compiler, only to unpack the gcc
tarballs, then rebuilds gcc 15.2.0 natively (pass 3, `seed1/toolchain.sh`).
With that gcc it builds, against glibc 2.41, bzip2 1.0.8, xz 5.6.4, zlib 1.3.1,
perl 5.42.0, Python 3.11.1, bison 3.8.2, gettext 0.26 (msgfmt, msgmerge,
xgettext only, no NLS) and texinfo 7.2, all from the mirror, and rebuilds file
5.44. It then checks that each runs, and that perl, bison, file and makeinfo
still find their data when copied out of `/usr`, as they are when installed from
a package (DESIGN.md, M4). The sysroot, a merged-usr x86_64 root with
`/lib64/ld-linux-x86-64.so.2`, is published as
`ghcr.io/go-zpkg/seed0:lb-<commit>-seed1-<rev>`. perl's Configure pins the build host
identity (user, host, domain, uname); what is left of `Config.pm` that may vary
by runner is what the repro job measures. Python is built without
the optional modules that need libraries seed1 does not have yet (`_ssl`,
`_hashlib`, `readline`, `_curses`, `_dbm`, `_gdbm`, `_uuid`, `_crypt`, `_tkinter`);
zlib, bz2 and lzma are in.

### seed1-repro (M3)

Three jobs, `repro-cross`, `repro-stage2` and `repro-native`, run after
`native`, side by side, each on a fresh runner with `packages: read` and no
signing key. Each starts from the PUBLISHED image of the stage before it (the
pass3 digest given to the dispatch, the cross digest, the stage2 digest), runs
the same script offline under bwrap, prepares the tree as the publishing job
does, and runs `seedtool verify-repro` against the published tag of its own
stage: the published layer is pulled (signature verified), both directories are
listed the same way, and the job fails unless the two diffIDs are identical,
printing the first 50 differences and the count of the rest otherwise
(`--max-diffs`). A difference is therefore attributed to the stage that made it.

The live-bootstrap tree is published the same way, for the same reason: a
`git clone --recursive` reaches git.savannah.nongnu.org (the `mescc-tools`
submodule) and GitHub at run time, and a build whose inputs depend on those
hosts being up is not reproducible on demand (the first hosted pass3 failed on
exactly that). Every pass runs `seedtool image pull --absent-ok` on
`seed0-lb:lb-<commit>`: when the tag exists its signature is verified under the
pinned key and upstream is not contacted; only a registry that reports the tag
absent (a new `LB_COMMIT`) sends the run to `actions/checkout` with
`submodules: recursive`, after which `seedtool tree check --clean` requires
`.git/HEAD` to be exactly the pinned commit, no modified or untracked file
(submodules included) and every submodule at its recorded commit (it runs
`git status` and `git submodule status`); only then is the tree published with
`--no-overwrite`.
The first pass of the first run with a new commit publishes it (the job holds the
signing key either way), so a resumed `start-at=pass3` run needs no upstream
either once that tag exists. The submodule status is then read from the pulled
tree, and provenance refuses a submodule that is not at its recorded commit.

The rootfs tags are not replaced: every rootfs publish uses
`publish --no-replace`, which passes when the tag already names the same digest
and refuses when it names another one. A re-run that does not rebuild the same
image therefore fails, and publishing a changed build needs the old tag deleted
by hand. Anything that needs a fixed input still pins the manifest digest, which
is what pass2 and pass3 do with their base image.

What is compared is the manifest digest. It covers the compressed layer, so it
may change with the compressor, that of Go or of go-containerregistry (ggcr),
even when the tree is the same; `--no-replace` then refuses. `verify-repro`
compares entries and the diffID, which the compressor does not change.

Differences from live-bootstrap's own `bwrap.yml`, on purpose: the passes run
without `--build-kernels` (the published rootfs has no kernel or bootloader, only
the userland), the distfiles come from the published mirror and never from
upstream, and the mescc-tools savannah-to-GitHub `insteadOf` rewrite of
`bwrap.yml` is not applied. The build itself is offline; the rewrite would only
matter to the `submodules: recursive` checkout, and since the tree comes from the
signed artifact that checkout (and so git.savannah.nongnu.org) is reached only
when `LB_COMMIT` changes and the tag is absent. That one checkout does not apply
the rewrite either, so it can still fail on savannah; rerun it, or add the
rewrite, if that happens.

Each image has a cosign-style signature at tag `sha256-<digest>.sig` and a DSSE
envelope holding an in-toto statement with a SLSA provenance v1 predicate at
tag `sha256-<digest>.att`. The predicate records the live-bootstrap commit, the
commit of every submodule, the hash of every `bootstrap-seeds` file, the
distfile-mirror digest, the run URL and the runner image.

One digest can carry several attestations, one layer of the `.att` manifest
each, because two passes may publish the same image (the fixed point,
seed2 == seed3): a publish appends its statement and keeps those already there
(at most 64).

### seed1-packages (M6)

The seed1 image is one layer, which a package builder cannot use as a root: zpkb
takes signed zpkg artifacts. The manual workflow `seed1-packages.yml` (inputs
`image`, `seed1` or `tools`, and `image-digest`, the manifest digest of that
image; environment `seed-publish`, main only) therefore repackages it. `tools` is
the seed1 image plus the build tools it lacks (next section):

- `seedtool image pack1` pulls the image (signature verified under the pinned key,
  manifest digest checked against `--expect-digest`), streams the layer and cuts it
  into one tarball per project (`<project>/v<version>.tar.gz`, 26 projects: gcc,
  binutils, glibc, linux-headers, coreutils, perl, python, ...; 31 with
  `--table tools`, the rules for the `tools` image). Every file must
  belong to a rule; a file no rule claims fails the run (`--unclaimed-out` lists
  them). Inside the tarball every path starts with `<project>/v<version>/`, the
  layout the zpkg installer extracts. The image's `/usr` prefix is removed where
  the format allows it: the linker scripts of glibc (`libc.so`, `libm.so`,
  `libm.a`) name their neighbours without a path, the `.pc` files of
  `lib/pkgconfig` and `share/pkgconfig` use `${pcfiledir}/../..`, an interpreter
  line such as `#!/usr/bin/perl` becomes `#!/usr/bin/env perl` (`/bin/sh` stays;
  one with arguments is refused), and a symlink to `/usr/...` (bzip2's) is made
  relative. A path **inside** a script or compiled into a program is not
  rewritten: `ldd`, `yacc`, `updatedb`, `texi2any`, `zgrep`, `bzdiff`,
  `python3.11-config` and a few others still name `/usr`. Directories come from
  the files below them, so an empty directory and directory modes are not kept.
  The run is bounded (entry count, per-entry and
  total bytes; only the rewritten texts are buffered, the rest is streamed) and
  refuses other absolute or escaping symlink targets, setuid or
  setgid modes, duplicate names, any entry below a symlink, a `..` after a name
  in a symlink target, and a project rule that claims nothing; the bounds count
  every entry, dropped ones and entry names included. Extended attributes
  (file capabilities) are not carried into a pack. `--expect-digest` must be
  `sha256:<64 hex digits>` (an empty value would disable the pin); a symlink
  that declares a body, a name or target over 4096 bytes, a file below a
  regular file, and a non-empty `--out` are refused; names in errors are
  quoted. Output is staged in a hidden
  directory inside `--out` and moved in only on success; `image publish-packs`
  refuses a hidden leftover of a killed run, so nothing unverified is signed.
- Documentation and translations (`share/doc`, `share/info`, `share/man`,
  `share/locale`, `man`) are dropped on purpose: a build root needs the tools,
  not their manuals. So are `etc/rpc` and `var/db`, glibc's run-time
  configuration outside the `/usr` prefix the artifacts are relocated to, and
  the libtool archives directly in `lib/` (`lib/*.la`), which name `/usr/lib` and
  which no linker needs. The run prints how many entries it left out.
- `seedtool image publish-packs` publishes each tarball with `zpkb publish`,
  signed with the go-zpkg key, into `oci://ghcr.io/go-zpkg/seed1-packages`, and
  writes `seed.lock`: the registry, the trusted public key, the digest of the
  image the tarballs were cut from, and, for every artifact, its digest and the
  projects it requires at run time (`requires`), measured from its files. The
  image is part of each artifact's build identity, so a package cut from another
  image gets a tag of its own, even with the same bytes, and consumers find it by
  its digest. Publishing the same image again reuses the tags: the same bytes are
  accepted, different bytes are refused. The lock
  is validated before anything is published. After each publish the digest is read
  back from the registry and compared with the tarball's; a difference stops the
  run and no lock is written. The lock is uploaded as a workflow artifact.

The consuming repository commits `seed.lock` after review. Its digests are those
of the local tarballs, not values taken from the registry. The lock is made for a
consumer that accepts a seed artifact only if its project, version, platform and
digest are in the lock and its signature verifies under the locked key, so a
mirror may serve the same artifacts from another registry. A third party may run the workflow on its own
seed1 and commit its own lock (own digests); signing with its own key also means
building `seedtool` with that key pinned, since `publish-packs` refuses any other.

### seed1-tools (M6)

zpkb gives every recipe a base set of build tools, and seed1 does not have all of
it. `seed1/tools.sh` builds the missing ones on top of the x86_64 seed1 image,
with seed1's own gcc, under `/usr`:

| Tool | Version | In seed1 | Source verified by |
| --- | --- | --- | --- |
| autoconf | 2.73 | absent | OpenPGP signature |
| automake | 1.20 | absent | OpenPGP signature |
| libtool | 2.6.2 | absent | OpenPGP signature |
| help2man | 1.49.3 | absent | OpenPGP signature |
| pkg-config | 0.29.2 | absent | OpenPGP signature |
| texinfo | 7.3 | 7.2, replaced | OpenPGP signature |
| perl | 5.44.0 | 5.42.0, replaced | Sigstore bundle |

perl is replaced because zpkb requires 5.44: the go-zpkg packages of texinfo,
help2man and gettext carry compiled perl modules, which load only in the perl
series they were built for. Both Sigstore bundles of this perl release sign the
`.tar.gz`, even the one named after the `.tar.xz`, so the `.tar.gz` is used.

`seed1/tools-sources.txt` pins each tarball by sha256 and each signer by
fingerprint, or for perl by Sigstore issuer and identity; `seed1/tools-keys`
holds the keys and the Sigstore trusted root. The list, the keys and the source
image are separate from seed1's, so the published seed1 images stay as they are.
`toolsrc` handles them and never signs or pushes:

    go run ./cmd/toolsrc fetch --dir <new directory>
    go run ./cmd/toolsrc verify --dir <directory>

`fetch` downloads from the upstreams and verifies; `verify` does the same checks
offline; `keys` fetches each signer key again from two hosts; `pull` takes the
published sources and verifies them again.

The manual workflow `seed1-tools.yml` (input `seed1-digest`, main only) publishes
the sources if their tag is absent, builds the tools with no network, publishes
the signed image with its provenance, then builds it a second time in the `repro`
job and compares. Run 52840096850 published revision `r1`, and its `repro` job
rebuilt the image identically. A build on another machine differed in one line of
`bin/libtool`, a length its configure derives from the host's stack limit; `r2`
fixes that value.

### seed2, seed3 and the fixed point (M4)

`.github/workflows/seed2.yml` (manual, `seed1-digest` input) rebuilds seed1's
toolchain and userland natively, offline, from the same pinned sources, inside
the published image of the stage before:

- `seed2` runs `seed1/seed2.sh` inside the seed1 image and publishes
  `ghcr.io/go-zpkg/seed0:lb-<commit>-seed2-<rev>` (signed, with provenance). A step
  prints seed1 against seed2: they differ (another compiler built them), and
  the report names the paths.
- `seed3` runs the same script inside seed2 and publishes `...-seed3-<rev>`.
  The job is red unless seed3 is bit-identical to seed2 (layer digest, then a
  per-file diff naming the paths; `seedtool image explain-diff` stays as the
  diagnostic for trees built under different prefixes).
- `fixpoint` runs it once more inside seed3 (seed4, not published) and fails
  unless seed4 is bit-identical to seed3: an extra check.

The fixed point is seed2 == seed3. It holds because seed1 ends with a native
gcc 15.2.0 pass 3 (`seed1/native.sh`, recipe `seed1/toolchain.sh`, shared with
`seed1/seed2.sh`) and seed2.sh builds under seed1's own paths (`/seed1`). See
DESIGN.md (M4) for the measures.

### aarch64 (M5)

`.github/workflows/aarch64.yml` (manual, `seed2-digest` input) builds, offline,
an aarch64 glibc 2.41 sysroot with a base userland, binutils 2.41 and gcc
15.2.0 from inside the published x86_64 fixed point. It runs `seed1/cross.sh`
and `seed1/stage2.sh` with `SEED_ARCH=aarch64` and publishes
`ghcr.io/go-zpkg/seed0:lb-<commit>-cross-aarch64-<rev>` and `-stage2-aarch64-<rev>` (signed,
with provenance). Nothing built for aarch64 runs in these two jobs.

`native-aarch64` then runs the seed1 native stage on an arm runner
(`seed1/native.sh` with `SEED_ARCH=aarch64`, the stage2 sysroot as `/`),
compiles and runs a C and a C++ program in a container made of the result alone
with no network, and publishes it as `-seed1-aarch64-<rev>` (`linux/arm64`);
`repro-native-aarch64` rebuilds it without the key. On a branch, the
`stage2-digest` input runs the same build and checks and publishes nothing:

```sh
# ghrun: go-fleettools/fleettools
ghrun go-zpkg/seed dispatch aarch64.yml --ref <branch> \
  --input seed2-digest=sha256:<hex> --input stage2-digest=sha256:<hex>
```

One such run took 22 minutes on a hosted 4-core arm runner and produced a 2.4 GB
tree that compiled and ran the C and C++ programs alone.

The three aarch64 images are published, and each was replayed bit for bit
(every entry and the layer diffID agree). The current ones are the second
revision, built and replayed on 2026-12-27:

| tag suffix | image digest | replayed in run |
| --- | --- | --- |
| `-cross-aarch64-r2` | `sha256:b4de0baef68f1af2bb65dc7e898d3772fb997c0b1ba27b4d42f16f4e7637ffa5` | 52135380849 |
| `-stage2-aarch64-r2` | `sha256:b2299665703051d0ec2c990a4b3043d9a8d1ab9b362aeaff9ae284fbcb6e8897` | 52135380849 |
| `-seed1-aarch64-r2` | `sha256:0cbcedbdd7ce091971e3a34a04279433f16340117ba82f8ce06b38339fb20304` | 52135380849 |

The first revision, superseded and still published, was replayed on 2026-12-26:

| tag suffix | image digest | replayed in run |
| --- | --- | --- |
| `-cross-aarch64` | `sha256:02bcf144c7d774890190ef6e5f558962e05696b25bf2b7ead35db83993e20c0c` | 52003179635, 52013626586 |
| `-stage2-aarch64` | `sha256:193cb03b4e5b5c2dd52bc61347c12fc6c93c68045d43797ecc4d4d07d7d6e3c3` | 52003179635, 52013626586 |
| `-seed1-aarch64` | `sha256:1a6b6e7c3b5d598459984150a8d620ba3e73d542c02d6464796f0c0c6570fc73` | 52013626586 |

The replays ran on the same kind of runner as the builds, the runner image is
not fixed, and the x86_64 base is trusted from M4. Layer digests and entry
counts are in DESIGN.md (M5).

The workflow refuses a base that is not the fixed point
(`image pull --require-fixed-point seed3`: a signed attestation must say that
pass seed3, at the live-bootstrap commit the tag names, built the image from
itself; the statement must also claim the build type
`https://github.com/go-zpkg/seed/buildtypes/live-bootstrap/v1` and a
`builder.id` of the form
`go-zpkg/seed/.github/workflows/<name>.yml@refs/heads/main`, and hold no
external parameter the publisher does not write), checks every ELF file of the
sysroot
(`seedtool elf check --dir <root>/seed1/sysroot --machine aarch64 --min-files 500`),
and three replay jobs without the signing key rebuild the three images and compare
each with what was published. See DESIGN.md (M5).

Every job that uses `.github/actions/lb-setup` installs bubblewrap at one pinned
version. When Ubuntu supersedes it, all those jobs fail until the pin is bumped.

## Replay it yourself

You need a Linux x86-64 machine with `bubblewrap` and unprivileged user
namespaces (Ubuntu 24.04 needs the AppArmor profile live-bootstrap ships), and Go.

```sh
git clone https://github.com/go-zpkg/seed && cd seed
go build -o seedtool ./cmd/seedtool

# 1. live-bootstrap at the pinned commit (the LB_COMMIT of .github/workflows/seed.yml)
git clone https://github.com/fosslinux/live-bootstrap
git -C live-bootstrap checkout 390b0f2633f1fbcf0da8120fae580df6ab81e178
git -C live-bootstrap submodule update --init --recursive
git -C live-bootstrap submodule status --recursive > submodules.txt

# 2. every distfile, then check each one against steps/*/sources
mkdir mirror mirror-state
(cd live-bootstrap && ./mirror.sh ../mirror ../mirror-state)
./seedtool mirror verify --lb-dir live-bootstrap --mirror-dir mirror

# 3. the mirror digest, computable without seedtool
(cd mirror && LC_ALL=C sha256sum * | sha256sum)

# 4. pass1, offline, from the mirror
(cd live-bootstrap && ./rootfs.py --bwrap --external-sources --cores 4 \
    --internal-ci pass1 --mirror "file://$PWD/../mirror")
```

The mirror digest of step 3 must equal the `digest.sha256` of the
`distfile-mirror` resolved dependency in the attestation of `seed0` (whose `uri`
names the `seed0-sources` image; that image carries a signature only, no
attestation). `mirror verify`
refuses a missing file, a file whose SHA-256 is not the declared one, and a
file nothing declares.

### Replaying a pass and checking it

pass1 was measured to reproduce the published `seed0` layer file for file on a
second machine (live-bootstrap 390b0f26, 4 cores; diffID
`sha256:4dbb5186c1e7b3874bc714a47d1a647624f0b81dd4e9b2ca35a3b963c8ea6abf`).
Archiving normalises the mode: the group-write bit is cleared on every entry
(so umask 002 and 022 give the same layer) and symlinks are 0777. The same
clearing applies to what the next pass starts from: a 1777 directory such as
`/tmp` is published as 1757, and pass2 and pass3 see that mode.

```sh
# pass2 and pass3 start from the previous image: pull it, signature verified,
# into live-bootstrap/target (an empty directory), then run the pass
./seedtool image pull --ref ghcr.io/go-zpkg/seed0:lb-<commit> \
    --dir live-bootstrap/target
(cd live-bootstrap && ./rootfs.py --bwrap --external-sources --cores 4 \
    --internal-ci pass2 --mirror "file://$PWD/../mirror")

# compare the result with the published image, entry by entry
./seedtool verify-repro --ref ghcr.io/go-zpkg/seed0:lb-<commit>-pass2 \
    --dir live-bootstrap/target
```

`verify-repro` pulls the published layer (signature verified), lists the
entries of your directory the same way, prints both layer diffIDs and every
difference (type, size, sha256, link, uid, gid, mtime, mode), and exits non-zero
unless they are identical. Use `--tar` for a tar you already have, `--layer-tar`
to compare two local tars, `--expect-digest` to pin the image. Extract on Linux
or on a case-sensitive volume: a case-insensitive filesystem cannot hold the
tree (the linux headers have `xt_connmark.h` and `xt_CONNMARK.h`).

Reproducibility of pass2 and pass3 is reported only once a second run has been
compared; until then only the pass1 measurement above is claimed. A replay also
establishes that the published mirror matches the checksums live-bootstrap
declares, and that every input of the build is named in the predicate.

## Verify what is published

Signatures are made with the Ed25519 key whose public half is

```
RWThxRI20GKw0BWqZHXpqJ/Wo2nX8ntSLIrXIFwK/FKm9F/vSE6Bl+mU
```

`seedtool` refuses to publish with a secret whose public half is any other
(`seed.TrustedPublicKey`). The signature artifact is cosign's simple-signing
layout: the Ed25519 signature is in the `dev.cosignproject.cosign/signature`
annotation of the `sha256-<digest>.sig` image, over the payload layer. The
attestation (`.att`, on every stage tagged in the `seed0` package; the
`seed0-sources`, `seed0-lb`, `seed1-sources` and `seed1-tools-sources` images
carry a signature only)
holds one DSSE envelope per layer, each
signed over `DSSEv1 <len(type)> <type> <len(body)> <body>`. Verify each layer on
its own and ignore one that fails: publishing carries existing layers over
without checking them, so only a verified signature makes a statement ours.
Pull the image manifests by digest, never by tag, and check the digest you
pulled against the `subject` of the statement. A `seedtool verify` command is
not shipped yet; until it is, the check is the layout above (Refs #1).

The SLSA record is **self-attested**: the workflow holds `id-token: none`, so
there is no Sigstore or GitHub-issued identity behind `builder.id` or the runner
image; they are what the workflow reported, signed by the key above. Trust
rests on that key and on the replay, not on a third-party builder.

An image is tagged only after its signature, and for a `seed0` stage its
attestation, are pushed (it is pushed by digest first), so a tag that resolves
always has them.

## Signing, and what stops without the key

`publish` and `check-key` read the secret from `SIGNING_KEY` in the environment
of that one step. With no key, or one that does not parse, `seedtool` fails
**before any network call**; nothing is ever pushed unsigned. The workflow's
`preflight` job runs `check-key` first, so a missing secret fails in seconds,
not after the build. The `seed1-packages` workflow instead runs `check-key`
(key against the pin of the lock) in its own step, writes the key to a mode-0600
file in `$RUNNER_TEMP`, passes `--sign-key <file>` to `publish-packs` (no
`SIGNING_KEY` in the environment of any child process) and removes the file in an
`always()` step.

The workflow reads `secrets.ZPKG_SIGNING_KEY` and both jobs run in the
`seed-publish` environment, only on `main`. The secret lives **only** in the
`seed-publish` environment (there is no repository-level copy), and that
environment's deployment branch policy allows only `main`, because a workflow
file edited on another branch can drop the in-file ref test, and only that
GitHub setting stops it. It is set up with `ghrepo` (go-fleettools/fleettools):

    ghrepo go-zpkg/seed environment seed-publish --branch main
    ghrepo go-zpkg/seed secret-set ZPKG_SIGNING_KEY --env seed-publish --value-file <key file>
    ghrepo go-zpkg/seed secret-delete ZPKG_SIGNING_KEY --confirm go-zpkg/seed

(the last one is needed once, only while a repository-level copy still exists;
it fails when there is none). The secret reaches only the `check-key` and `publish` steps,
through `env:`, and the checkouts do not persist credentials.

## Package visibility

`seed0`, `seed0-sources`, `seed0-lb` and `seed1-sources` are public: on
2026-12-27 their tags, and the manifest of `-seed1-aarch64`, were read with no
credential. The 26 packages of `seed1-packages` (published by run 52146395232)
were installed the same day with no credential, each digest equal to the one in
`seed.lock`. The `tools` image adds `seed1-tools-sources` and five projects to
`seed1-packages`, 31 in all: on 2026-12-31 GitHub's package listing gave every one
of them as public. The current `seed.lock` is the artifact of run 53096128681.
ghcr.io has no REST endpoint to make a package public. A package created by a
first push may start private; setting it public is a one-time action in the
organisation's package settings, to check again for each new package.

## Corresponding source

The mirror image holds the exact source archives (GPL and others) the rootfs was
built from; its digest is part of the provenance, so binary and source travel
together.

## Licence

Not chosen yet. The repository has no `LICENSE` file; the owner decides.
Until then, no licence is granted on the code in this repository.

## Bumping live-bootstrap

Change `LB_COMMIT` in `.github/workflows/seed.yml` and the replay commands in
this README in one pull request, and replay the chain: the pull request is not
merged until a `seed` run on it has built `pass1` from the new pin.
