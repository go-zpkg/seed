# gen0 trust root for go-zpkg: live-bootstrap, no go-pkgx

Refs: go-zpkg/packages#431, #440, #525, #607, go-zpkg/zpkb#521.
live-bootstrap is pinned at `390b0f2633f1fbcf0da8120fae580df6ab81e178`
(master on 2026-12-21). Bumps go through a PR that replays the chain.

## Decisions (owner, 2026-12-21)

1. This repository, `go-zpkg/seed`, is the public root of the process.
2. aarch64 is cross-built from the x86 seed, then rebuilt natively on an arm
   runner. A native hex0-aarch64 chain is an optional cross-check (M7).
   (As delivered in M5: gcc and the build tools are rebuilt natively; glibc,
   binutils and the base userland stay cross-built.)
3. GitHub-hosted runners only, so anyone can replay. No GARM, no LAN zot as an
   origin.
4. The i686 musl stage stays internal in `ghcr.io/go-zpkg/seed0`. packages
   reads only `seed1`.
5. glibc 2.41 (the floor) for M3.
6. live-bootstrap is pinned by commit, as above.

## The chain (verified in live-bootstrap `steps/manifest`, `rootfs.py`)

hex0 seed, stage0-posix (M2-Planet, mescc-tools), mes-0.28, tcc-0.9.26,
tcc-0.9.27, gcc-4.0.4 + binutils-2.30, gcc-4.7.4 + binutils-2.41, gcc-10.5.0,
gcc-15.2.0, with musl-1.1.24 then musl-1.2.5. The manifest's
`INTERNAL_CI==pass1` break (line 131) comes after gcc-4.0.4 + musl-1.2.5:
**pass1 does not reach gcc-4.7.4**, which is built in pass2; pass3 builds
gcc-10.5.0 and gcc-15.2.0 and ends after libarchive-3.5.2 (measured on 4
cores: pass1 31 min, pass2 3 h 21 with guile alone 4468 s, pass3 1 h 56). The target triple is
i686-unknown-linux-musl; there is no glibc. `rootfs.py` supports x86 only.

What packages needs (glibc, linux-headers, binutils, gcc, llvm, go) is not
built upstream. One step is added: from the i686 gcc-15, cross-build
x86_64-linux-gnu binutils, gcc and glibc (<= 2.41), then rebuild them natively.

aarch64: stage0-posix reaches M2-Planet on AArch64, but live-bootstrap has no
path after that. Writing one is upstream research, so aarch64 is a cross
target of the x86 seed.

## Mapping onto go-zpkg

- Run live-bootstrap as-is for the root (its checksums, its `--bwrap` mode).
  zpkb recipes start at the glibc step.
- Inputs: the distfile mirror (`mirror.sh`) is published as OCI
  `ghcr.io/go-zpkg/seed0-sources`, pinned by digest; the build runs offline
  from it. It is also the corresponding source for the GPL. The tag
  `lb-<LB_COMMIT>` is immutable: CI pulls and verifies it (signature, then
  live-bootstrap's checksums) and contacts upstream only when the tag is absent;
  a verification failure never falls back to upstream.
- The live-bootstrap tree itself (`.git` and submodules, which reach
  git.savannah.nongnu.org) follows the same rule: published once as
  `ghcr.io/go-zpkg/seed0-lb:lb-<LB_COMMIT>`, immutable, signature-verified on
  every pull, upstream contacted only when the tag is absent.
- Outputs: `ghcr.io/go-zpkg/seed0` (i686 musl gcc-15), `ghcr.io/go-zpkg/seed1`
  (x86_64 and aarch64 glibc toolchains). Signed with `ZPKG_SIGNING_KEY`.
- Provenance (in-toto/SLSA) records: live-bootstrap commit, bootstrap-seeds
  submodule commit and the sha256 of each seed, the sha256 of every distfile
  and the mirror digest, the run URL, the runner image.
- Reproducibility test: two independent runs compared with live-bootstrap's
  own package checksums.
- Later workflow changes: sovereign.yml accepts seed0/seed1 as destinations;
  packages build.yml stages from seed1, not go-pkgx.

## Runner constraints

live-bootstrap's own `bwrap.yml` splits the run into pass1/pass2/pass3 jobs on
ubuntu-24.04 with `--cores 4`, with an AppArmor workaround for bwrap. We keep
the split; the checkpoint goes to ghcr (one layer per pass, by digest). Tags:
`seed0:lb-<commit>` is pass1, `seed0:lb-<commit>-pass2` and
`seed0:lb-<commit>-pass3` the next ones; each pass pulls the previous image by
the digest the previous job published, verifies its signature, and records it
as the `base-image` dependency of its provenance. The final seed0 is the
`-pass3` tag.
Measured 2026-12-26 (CI job `arm64-runner`, run 51935752785):
`ubuntu-24.04-arm` takes jobs for this public repository (the job started within
seconds), with 4 cores and 106 GB free of 145 GB on `/`, which also holds
`$RUNNER_TEMP`.

## Milestones (one PR each)

1. M1: sources mirror + pass1 workflow, published to seed0 with provenance.
2. M2: pass2 and pass3 to gcc-15.2; a second clean run, digests compared.
3. M3: linux-headers, glibc 2.41, cross binutils/gcc to x86_64-gnu -> seed1.
4. M4: native x86_64 rebuild of seed1 (fixpoint compare).
5. M5: aarch64 cross from the x86_64 fixed point, then gcc and the build tools
   rebuilt natively on arm.
6. M6: seed1 published as zpkg packages, which packages reads; go-pkgx staging
   removed; a gate refuses any go-pkgx reference.
7. M7 (optional): native stage0-posix aarch64 to M2-Planet.

### M3 plan (owner decisions, 2026-12-22)

PR 1 is `seed1-sources`: a signed OCI artifact of the upstream tarballs seed0
does not hold (glibc-2.41, linux-6.12 LTS) plus the upstream signature of every
tarball seed1 builds from, checked against signer keys pinned by fingerprint
and fetched from two hosts. Later PRs: a `cross` job (linux UAPI headers,
binutils 2.41 cross, gcc 15.2.0 pass1, glibc 2.41 with `--enable-kernel=5.4`),
a `seed1` job (libstdc++, gcc pass2, userland, then the native perl, Python,
bison, gettext, texinfo under bwrap) and an independent `seed1-repro` job
compared with `seedtool verify-repro`. seed1 is merged-usr, prefix /usr, loader
`/lib64/ld-linux-x86-64.so.2`, native x86_64 only. make-4.2.1 and findutils-4.2.33
are tried against glibc 2.41 first and upgraded only if they fail.

PR 2 is the `cross` job (`seed1/cross.sh`), run under bwrap with the pass3 image
as `/`, no network, sources read-only from the verified mirror and
seed1-sources. It builds into `/seed1/tools` and `/seed1/sysroot`. Measured on a
32-core offload host (JOBS=4): headers 8 s, binutils 95 s, gcc pass1 870 s,
glibc 419 s, 1417 s in all, 1.6 GB output, about 7.5 GB peak. pass3's make 4.2.1,
findutils 4.2.33, perl 5.42, Python 3.11.1 and bison 3.8.2 sufficed: no upgrade
for these steps. rsync is absent in pass3, so the kernel headers use `make
headers` plus a copy of the `.h` files instead of `headers_install`. The image
is published as `seed0:lb-<commit>-cross`; the seed1-sources ref is recorded in
`/seed1/sources.ref` and in the signed provenance predicate, together with the
command that ran and the go-zpkg/seed commit whose scripts ran.

PR 3 is the `stage2` job (`seed1/stage2.sh`), run on the cross image the same
way. The cross gcc gets the LFS `t-linux64` edit so that x86_64 libraries go in
`usr/lib` (gcc pass 2 got it too); without it libgcc_s and libstdc++ landed in
`usr/lib64`. Measured: the cross job on a GitHub 4-core runner took 45 min in
one run (build 35m19s: gcc pass1 1353 s, glibc 614 s, binutils 91 s) and 27 min
in another (build 19m41s), so runner speed varies by 1.8x; the runner had 97 GB
free after the build (on the offload host `/seed1` is 3.3 GB after stage2). On the 32-core offload
host: cross 660 s, stage2 1203 s (JOBS=16, gcc pass 2 about 500 s). Pins that
changed: coreutils 9.4 and findutils 4.10.0 (the mirror's 9.4 tarball is a git
snapshot with no configure script and its 6.10 fails in gnulib on glibc 2.41;
findutils 4.2.33 fails in gnulib too), make-4.2.1 needs `CPPFLAGS=-D__alloca=alloca
-D__stat=stat`, and gcc 15's C23 defaults need `-std=gnu17` and four
`-Wno-error` flags for the old bash and for the cross-built userland.

PR 4 is the `native` job (`seed1/native.sh`). It runs with the stage2 sysroot as
the root of the bwrap, so a tool that is not in seed1 cannot be used by accident
(the pass3 userland is gone). The sysroot, not the whole image, is what is
published as `-seed1`. On the 32-core offload host at JOBS=16: 534 s (perl 97 s,
Python 65 s, bison 31 s, xz 14 s); 2.2 GB. The stage2 `/seed1/tools` (the cross
toolchain) stays out of that image because only the sysroot is kept; the sysroot
holds an empty `/tools` and the `x86_64-seed-linux-gnu` directory from the cross build.

PR 5 is `seed1-repro`: `repro-cross`, `repro-stage2` and `repro-native`, one
independent rebuild per stage, each from the published image of the stage before
it and each compared with its own published layer by `seedtool verify-repro`.
Per stage, not only for the final image, so that a difference names its stage.
The jobs hold no key and no write scope; the verdict is the job conclusion and
the log (both diffIDs and the first differing entries, 50 by default).

PR 6 (M6) is `seed1-packages` (`.github/workflows/seed1-packages.yml`, manual).
`seedtool image pack1` verifies the `-seed1` image (cosign signature under the
compiled-in key, digest equal to the `--expect-digest` input), streams its single
layer and splits every file into one tarball per project by the reviewed rules in
`internal/seed/pack1rules.go` (26 projects, each with the version the image holds).
A file no rule claims, a special entry, an escaping symlink target or an absolute
one outside `/usr` (one inside it is made relative), a
setuid/setgid mode, a duplicate name, an entry below a symlink, a `..` after a
name in a symlink target, a bound exceeded (entries, names, per-entry and
total bytes, for every entry), or a rule that claims nothing is a refusal, not a
skip. Extended attributes are dropped. Output is staged and promoted only on
success; `ListPacks` refuses a hidden leftover of a killed run and anything that
is not a regular file.

A tarball holds `<project>/v<version>/<path>`, the layout the zpkg installer
extracts, under headers written anew: only the name, type, mode, size, date and
link target of the image's entry are carried. An artifact is installed away from
`/usr`, so the texts that name that prefix are rewritten where the format has a
relative form: glibc's three linker scripts (`lib/libc.so`, `lib/libm.so`,
`lib/libm.a`), the `.pc` files (`${pcfiledir}/../..`) and interpreter lines
(`#!/usr/bin/env X`). A path in the body of a script, or compiled into a program,
is not rewritten. Documentation, man, info and locale trees and `lib/*.la` are
dropped on purpose: they are not build inputs. `seedtool image publish-packs` then
signs and publishes each tarball with `zpkb publish` to
`oci://ghcr.io/go-zpkg/seed1-packages`, reads the published digest back and
compares it with the local tarball's, and writes `seed.lock`:

    {"version":1,"registry":"oci://...","key":"<public key>","source":"<image@digest>",
     "artifacts":[{"project":"gnu.org/gcc","version":"15.2.0","platform":"linux/x86-64","digest":"sha256:...",
                   "requires":["gnu.org/binutils","gnu.org/gcc/libstdcxx","gnu.org/glibc"]}]}

`requires` names the projects an artifact needs at run time, and is always
present, `[]` included. The recipes cannot answer that for the seed: they describe
other builds (the bison recipe requires gettext `^1`, and the seed has 0.26), so
under a lock the lock is the whole dependency graph. `internal/seed/packrequires.go`
measures it from the packed files before anything is published: the libraries and
the loader an ELF file names, wherever it is, and the interpreter of a script in
`bin`, `sbin` or `libexec`. A need that no package of the set provides stops the
run. Libraries are read as the loader reads them, from the segments of the file and
not from its sections, and a name counts as a library only if it leads to one.

The measure has limits, and a consumer has nothing else to go by. A library opened
with `dlopen` is not seen. Programs run by name cannot be read from a file, so
`ranByName` lists by hand those we know of (autoconf runs m4, gcc runs as and ld);
one that is missing from that table is missing from the lock. libtool's compiler and
linker are not in it: they are the caller's choice.

Cycles are allowed: glibc's scripts need bash, and bash needs glibc. A project that
another one requires is listed in one version per platform.

The lock names no registry that is trusted by itself: a consumer is to accept an
artifact only if its (project, version, platform, digest) is in the lock and its
signature verifies under the lock's key, whichever registry serves it. The
repository that builds from the artifacts commits the lock.
The lock is written only if every publish succeeded and was read back unchanged.

**The base build tools.** zpkb adds a fixed set of tools to every recipe
(`BaseToolchain` in its `build/build.go`). seed1 lacks autoconf, automake,
libtool, help2man and pkg-config, and its perl (5.42.0) is outside the `~5.44`
that zpkb requires. A lock cut from seed1 alone therefore refuses every build
with "the seed.lock does not list this artifact". `seed1/tools.sh` builds the
missing tools, perl 5.44.0 and texinfo 7.3 on a copy of the seed1 image, and
`seed1-tools.yml` publishes the result as its own image, `-tools-r2`.
The first one, `-tools-r1`, was rebuilt identically by its own `repro` job, yet its
libtool package differs from a build on another machine: libtool's configure derives
`max_cmd_len` from the stack limit of the host and writes it into the script. Since
r2 `tools.sh` gives that value; two builds, under 8 MiB and 16 MiB stacks, are equal.

- One image, one lock: a lock has one `source`. The `tools` image contains all of
  seed1, so its lock covers everything and no consumer has to merge two.
- perl and texinfo are replaced, not added beside the old ones: two versions
  under `/usr` would own the same files.
- `internal/seed/pack1rules_tools.go` derives the `tools` table from the seed1
  one: two versions replaced, five projects added, 31 in all. bison's claim on
  `share/aclocal` narrows to its own file, because automake, libtool and
  pkg-config install there too. `seedtool image pack1 --table` selects the table;
  an unknown name is refused before any network call.
- `tools.sh` leaves the other files of the image alone, so the 24 other packages
  come out with the digests already published. Measured on a local build of the
  `tools` root over seed1 r2: 31 packages, 24 identical to the published ones,
  7 new. The image is part of the build identity, so all 31 get tags of their
  own; a lock names a digest, and either tag of an identical package serves it.
- Six sources are verified by OpenPGP signature, perl by its Sigstore bundle,
  offline, against a committed trusted root and a pinned issuer and identity
  (`internal/keyless`). This is in a command of its own, `cmd/toolsrc`, because
  the Sigstore libraries would double the size of `seedtool`.
- Still not covered by any seed lock: clang/LLVM and Go.

### M4: seed2, seed3 and the fixed point

`seed1/seed2.sh` rebuilds the toolchain (glibc 2.41, binutils 2.41, gcc 15.2.0)
and the whole userland from the same pinned sources, natively
(`--build=--host=x86_64-seed-linux-gnu`), INSIDE a published image (it is `/`
under bwrap, offline, `--clearenv`). Decisions:

- Install with `DESTDIR=/out` into an EMPTY tree. A file the rebuild does not
  write is not in the result, so nothing leaks from the image it ran in. Two
  traps found that way and fixed: perl's `make install` writes about 1700
  `Foo::Bar.0` man pages (seed1 has none: `install.perl` only), and glibc's
  install runs `ldconfig` into DESTDIR (`etc/ld.so.cache` is removed; seed1
  has none).
- gcc is built with `--disable-bootstrap`. The three-stage bootstrap would
  compare gcc against itself; here the comparison is of the WHOLE image, one
  rebuild at a time, which covers gcc and costs one gcc build per stage, not
  three.
- `REBUILD_FROM=<step>` resumes at a step (iteration only; CI never sets it).
- Steps are the M3 steps run natively; the duplication with `native.sh` and
  `stage2.sh` is deliberate for now (those steps gate M3; only native.sh gains pass 3).

Chain: seed2 = seed1 rebuilt inside seed1 (published, `...-seed2`); seed3 = the
same script inside seed2 (published, `...-seed3`); seed4 = the same script inside
seed3, compared with seed3 and never published (job `fixpoint`, red on any
difference, layer digest then a per-file diff).

**Decision (owner, 2026-12-24): the fixed point is seed2 == seed3, bit for bit.**
The first measure (below, seed1 `sha256:63c7560f83824d7ce2d039bb70a1fd79fd790e644be8efb967027dfc5cd2ca9e`,
now SUPERSEDED, kept for the record) found seed2 != seed3 in 393 entries, so
the fixed point was first defined as seed3 == seed4. `explain-diff` then split
the 393: 354 from seed1's build paths (`/seed1/...` against `/rebuild/...`), and
39 from seed1's static libgcc/libstdc++ objects, which stage2 had compiled with
the stage1 CROSS compiler (other headers, no default-pie/ssp, build dir
`gcc2`). The fix:

- `seed1/native.sh` rebuilds gcc 15.2.0 natively ("pass 3") with the stage2
  compiler, before the userland (only the bzip2 and xz that unpack it come
  first). In a native build the runtime libraries are built by the
  compiler being bootstrapped (GCC install docs, build.html; host = target =
  build by default, configure.html), so libgcc and libstdc++ now come from a
  native build, as LFS ch. 8 does for the final gcc.
- The recipe is ONE script, `seed1/toolchain.sh`, sourced by `native.sh` and by
  `seed2.sh`, so seed1's pass 3 and every later stage run the same commands.
- `seed2.sh` builds under `/seed1` (was `/rebuild`), the paths seed1 was built
  in, so no stage embeds a path the next does not.
- `seedtool image explain-diff` stays as the diagnostic (it refuses equal
  prefixes, so the gate itself is `verify-repro`, which names the paths);
  seed3 == seed4 stays as an extra check.

The first CI run of that order failed at `gcc-pass3`: the stage2 root has tar
and gzip but no bzip2 or xz, and the gcc, gmp and mpfr tarballs are `.xz`
(xz's own is `.bz2`). `native.sh` therefore builds bzip2 then xz once with the
stage2 compiler, only to unpack, removes the trees, and builds both again with
the pass-3 compiler in the userland loop (live-bootstrap also has bzip2 and xz
before the later gcc, `steps/manifest`).

Measure in the CI order (offload host, 32 cores shared with other sessions,
JOBS=24, so the times are not measurements): `native.sh` from the published
stage2 image `sha256:ac47eccdd8e9961217c1dbff0a34608a7bc3f7fe55f952116e142353873c7da3`
1067 s (gcc pass 3 378 s); `seed2.sh` inside it 1846 s; `seed2.sh` inside that
result 1918 s. seed2 against seed3: IDENTICAL, 16734 entries (`verify-repro`
of two GNU tars with `--hard-dereference --mtime=@0`). This was a local run of
unpublished trees; the published images are below.

First revision, published from main `39f6081d883488e41d94e74969ec931e0fa92c22`
(PR #24), digests read from the job logs. Its seed1, seed2 and seed3 are
SUPERSEDED by the second revision, below, and stay published:

| image | digest | workflow run, job |
|---|---|---|
| cross (`seed0`) | `sha256:805ebba7d0a6b1dec0fee254389e3965e6b1de883cf59153202c30e9b655dc89` | seed1.yml 51678636386, job 159750024705 |
| stage2 | `sha256:ac47eccdd8e9961217c1dbff0a34608a7bc3f7fe55f952116e142353873c7da3` | seed1.yml 51678636386, job 159763717174 |
| seed1 | `sha256:75dffb5f52c1dd745eebe4bc649d2ac0cdf27948e3f8d5eb05e81cb9e1744078` | seed1.yml 51678636386, job 159780652611 |
| seed2 | `sha256:5a975a68edbe8e597dfbb77ff043b357bc6d45ccb91b2fcad3832c6bb3b8bbf3` | seed2.yml 51754625701, job 159995276988 |
| seed3 | `sha256:5a975a68edbe8e597dfbb77ff043b357bc6d45ccb91b2fcad3832c6bb3b8bbf3` (the same image as seed2) | seed2.yml 51754625701, job 160009609774 |

**The fixed point is reached on the published images.** seed3 against seed2:
IDENTICAL, every entry and the layer diffID, 16733 entries, layer
`sha256:2c5e58b1c0e1f850b2b2345e316293152009c47f21a1a81e478c895f8741bf9c`.
The extra check agrees: seed4 (job `fixpoint`, 160029674208, not published)
against seed3 is IDENTICAL, same layer and count. All three jobs of the run
concluded `success`.

Because seed2 and seed3 are one manifest, they share the `.sig` and `.att`
tags, and in that run the seed3 publish replaced seed2's attestation. The
attestation reachable for that digest is the seed3 one, whose base is the digest
itself, not seed1; the link from seed1 is recorded in the run above
(`SEED1_DIGEST` in the seed2 job log).

Since go-zpkg/seed#26, several attestations coexist on one digest, because a
fixed point is by definition two passes publishing one image: `Publish` appends
its statement as a new layer of `sha256-<digest>.att` and keeps the others
(an identical envelope is kept once; an unreadable manifest fails the publish).
A registry has no compare-and-swap, so passes that publish one digest must run
in turn, as the seed2.yml jobs do. seed2's lost statement is not restored until
that pass is published again.

**Tools that must work outside `/usr`.** seed1 is cut into zpkg packages, each
installed in a directory of its own. Three tools looked for their data only in
`/usr`. They are fixed where they are built, in `native.sh` and in `seed2.sh`:

- perl: `-Duserelocatableinc` makes `@INC` follow the binary. perl's `INSTALL`
  says it excludes `useshrplib`, so libperl is linked into perl and there is no
  `libperl.so`. `-Dvendorprefix` is gone too: with it, perl kept two absolute
  `/usr/lib/perl5/vendor_perl` directories in `@INC`, and seed1 never had
  anything there. **It needs `/proc`**: perl finds itself through
  `/proc/self/exe`. Without that link, a perl started by its bare name searches
  its modules relative to the working directory, so do not run it that way in a
  root with no `/proc`.
- scripts: `makeinfo` (a link to `texi2any`), `perldoc`, `corelist` and the
  other perl scripts still start with `#!/usr/bin/perl` in the image, where that
  is right. The step that cuts the image into packages must rewrite the line to
  `#!/usr/bin/env perl`; the packaged scripts then need perl in `PATH`.
- bison: `--enable-relocatable`, with `ac_cv_path_M4=m4`. An absolute m4 path
  would be moved into bison's own directory, where there is no m4; the bare name
  is looked up in `PATH`.
- file: upstream has no such option on Unix. A patch to `src/magic.c` looks for
  the database beside the library (`dladdr`), then at the compiled path. The
  library itself has no run path: outside `/usr`, `LD_LIBRARY_PATH` must name its
  directory, as for every shared library of seed1 (zpkb sets it). Without it,
  `file` does not start, or uses the libmagic and the database of `/usr`.
  `native.sh` rebuilds file with the patch (`toolchain_file`), replacing the
  cross-built one from stage2, so the stage2 image does not change.

`relocated_check` (`seed1/toolchain.sh`), the last step of both scripts, copies
these tools to another directory and runs them there. The same tools are still in
`/usr` at that point, so it checks which directory each one reads, not only that
it runs. perl is also run by its bare name from another directory, and makeinfo by
its first line, rewritten as the packages have it. makeinfo looks beside itself only
when `/usr/share/texi2any` is missing, so the check moves that directory away while
makeinfo runs. On a system with its own texinfo in `/usr`, makeinfo reads that
one's modules.

The three repro jobs of the seed1 run passed. The seed1 digest
`sha256:63c7560f83824d7ce2d039bb70a1fd79fd790e644be8efb967027dfc5cd2ca9e` is
SUPERSEDED by `75dffb5f...` (never deleted). seed1 against seed2 as published:
653 entries differ, 16728 against 16733 entries (informative: another compiler
built seed1).

**Second revision (`r2`)**, the current one: the tools above work outside
`/usr`. Published from main `1fc9282839cb55249632b2528bfc1bf62a1aea5f`, digests
read from the job logs:

| image | digest | workflow run, job |
|---|---|---|
| cross (`-cross`) | `sha256:805ebba7d0a6b1dec0fee254389e3965e6b1de883cf59153202c30e9b655dc89` (unchanged) | seed1.yml 52104802921, job 161116185360 |
| stage2 (`-stage2`) | `sha256:ac47eccdd8e9961217c1dbff0a34608a7bc3f7fe55f952116e142353873c7da3` (unchanged) | seed1.yml 52104802921, job 161130023216 |
| seed1 (`-seed1-r2`) | `sha256:033b339b49f7f8f7ea62a7f83a547c8ea7de12b07229807499a238dfa9368a48` | seed1.yml 52104802921, job 161140107435 |
| seed2 (`-seed2-r2`) | `sha256:297c93beed0792e98f59798b96cf524e3648408ab1f13c7f3565848a080b8070` | seed2.yml 52120013033, job 161162460550 |
| seed3 (`-seed3-r2`) | `sha256:297c93beed0792e98f59798b96cf524e3648408ab1f13c7f3565848a080b8070` (the same image as seed2) | seed2.yml 52120013033, job 161175923631 |

The fixed point holds again: seed3 against seed2 is IDENTICAL, 16733 entries,
layer `sha256:0b72f836beeb46207124b6e0583dc5386e464d231b8bc57d372b77d5141ef6b5`,
and so is seed4 (job `fixpoint`, 161188934768, not published) against seed3. The
three repro jobs of the seed1 run are IDENTICAL too. seed1 against seed2: 650
entries differ (informative, as above).

Superseded first measure (offload VM, 32 cores, JOBS=24):

- seed2 != seed3: 393 entries differ (usr/bin/nl, nm, msgmerge, mv, ... by a
  few bytes). Cause found with `readelf -wi`: seed2's binaries carry
  `DW_AT_comp_dir: /seed1/src/glibc-2.41/csu`, from the static glibc objects
  (crt1.o...) its gcc links FROM SEED1's glibc; in seed3 the same objects come
  from seed2's glibc and the path is `/rebuild/src/glibc-2.41/csu`, which moves
  the debug strings. I did not check that all 393 entries have only that cause.
- seed3 == seed4: IDENTICAL, 16734 entries (the count of the local GNU-tar
  comparison, which adds the `.` entry; `seedtool` counts 16733 for seed2,
  16721 for seed1), same layer diffID
  (`sha256:16222b4e1c9a763dd86d8625872b0252d948b52032c2e580614526fa0860e745`
  on the VM). So the fixed point is reached at seed3, as in a GCC bootstrap
  where stage2 == stage3 and stage1 is excluded. The brief said seed2 ==
  seed3; the measure said otherwise, hence this definition (seed2 is still the
  published first rebuild).
- seed1 vs seed2: 805 of 16721/16733 entries differ (binaries built by another
  compiler); 12 files exist only in seed2: `usr/lib/libcc1.*` and
  `usr/lib/gcc/x86_64-seed-linux-gnu/15.2.0/plugin/libc{c,p}1plugin.*` (a native
  gcc builds libcc1, the cross one did not). None exists only in seed1. Reported
  in the seed2 job log, not hidden.
- Wall time: seed2 1605 s, seed3 1717 s, seed4 1708 s (32 cores, JOBS=24,
  1-min load 3 to 5 at the start and end of runs, about 17 during gcc of the
  first seed2 run). Build tree about 2.2 GB, each image tar about 2.3 GB. A
  4-core runner is expected to be 2 to 3 times slower; the jobs have a 300 min
  timeout.

### M5: aarch64 (PR 1, the cross toolchain)

`.github/workflows/aarch64.yml` (manual, `seed2-digest` input) cross-builds an
`aarch64-seed-linux-gnu` toolchain and userland from the x86_64 side. It runs
the two seed1 jobs that make a self-hosting sysroot, `cross.sh` then
`stage2.sh`, with `SEED_ARCH=aarch64`, and publishes
`seed0:lb-<commit>-cross-aarch64-<rev>` and `-stage2-aarch64-<rev>` (signed, with
provenance). Both images are an x86_64 root carrying an aarch64 sysroot in
`/seed1/sysroot`, and their configs name no platform.

The base image is the M4 fixed point (seed2 == seed3;
`sha256:297c93beed0792e98f59798b96cf524e3648408ab1f13c7f3565848a080b8070` for
`r2`, `sha256:5a975a68edbe8e597dfbb77ff043b357bc6d45ccb91b2fcad3832c6bb3b8bbf3`
for the first revision), not seed1: it is the one image that reproduces itself from its own compilers.

What `SEED_ARCH` changes:

- the kernel headers are built with `ARCH=arm64`;
- the 64-bit multilib line set to `lib` is `mabi.lp64=` in
  `gcc/config/aarch64/t-aarch64-linux` (x86_64: `m64=` in
  `i386/t-linux64`), and each script asserts that the edit took;
- the loader is `/lib/ld-linux-aarch64.so.1` and the sysroot has no `lib64`.

The scripts run nothing built for the target. They check that every ELF file of
the final sysroot is AArch64, that `bash`, `gcc`, `g++`, `ld`, `make` and a
freshly linked program ask for the loader above, and that the cross `g++` links
that C++ program against the new libstdc++. That a native compiler in the sysroot actually runs is checked by the
next step, the rebuild on an arm runner. (A one-off run of the sysroot under
qemu user emulation, on an x86_64 build machine, compiled and ran a C++
program with its own `g++`; it is not part of the workflow.)

#### The native rebuild on an arm runner (PR 2)

`native-aarch64` runs on `ubuntu-24.04-arm`. It pulls the stage2 image by
digest and runs `seed1/native.sh`, the script of the x86_64 seed1, with
`SEED_ARCH=aarch64`, in bwrap with `/seed1/sysroot` as `/`, no network: gcc
pass 3 built natively by the recipe `toolchain.sh` (the multilib edit is the
aarch64 one; `seed2.sh` sets no `SEED_ARCH` and runs the x86_64 command), then
perl, Python, bison, gettext and texinfo. The tree is published as
`seed0:lb-<commit>-seed1-aarch64-<rev>`, as the root of the image, signed, with
provenance and `--no-replace`. `repro-native-aarch64` rebuilds it without the
signing key and compares.

**Platform.** `seedtool publish` writes no platform in the image config unless
`--platform` is given (`linux/amd64` or `linux/arm64`), so the digests of the
images already published do not move. The new image is published as
`linux/arm64`, which says what its root is. It does not make the published
reference runnable: the layer has the seed's own media type
(`application/vnd.go-zpkg.seed.layer.v1.tar`), and in containerd v2.4.4
`images.IsLayerType` (`core/images/mediatypes.go`) rejects that type first: the
unpacker does not take the blob for a layer unless one of its configured
platforms lists the type in `LayerTypes` (`core/unpack/unpacker.go`), and
`Image.Unpack`, which asks `IsLayerType` alone, fails with "mismatched image
rootfs and manifest layers" (`client/image.go`). Past that,
`images.DiffCompression` refuses a type it does
not know, so `diff.GetProcessor` (`core/diff/stream.go`) finds no processor
unless one is configured (all read in the source, not run). What was run is
`docker import` of a tar of the tree (below), not a pull of the image.

**Alone.** Before anything is published, the tree is imported as a container
image of its own (`docker import`, nothing under it) and run with
`--network none`: `seed1/scratch.sh` compiles and runs a C program and a C++
program (a thread, an exception) there, and asserts that the loader they ask for
is `/lib/ld-linux-aarch64.so.1` and that there is no `lib64`.

**From a branch.** `measure-native-aarch64` runs the same steps
(`.github/actions/native-aarch64-build`) on a branch when the `stage2-digest`
input is given. It has no environment, no signing key and no package write.

Measured once on a hosted `ubuntu-24.04-arm` runner (4 cores), branch run
52009284403, from stage2 `sha256:193cb03b4e5b5c2dd52bc61347c12fc6c93c68045d43797ecc4d4d07d7d6e3c3`:

| | |
| --- | --- |
| job, start to end | 22 min 06 s |
| `native.sh` (its own count) | 1201 s |
| result tree (`du -sh`) | 2.4 GB |
| disk free after the build | 105 GB of 145 GB |
| `elf check` | 695 ELF files, 3674 archive members, all aarch64 |
| `scratch.sh`, no network | ok |

This run published nothing. The published images and their replays are under
"Replays" below. The table is the first revision; `elf check` on the published
`-seed1-aarch64-r2` tree counts 694 ELF files and 3721 archive members, all
aarch64 (run 52135380849, job 161238930209).

#### Checks around the three images (go-zpkg/seed#31)

**Replays.** `repro-cross-aarch64` and `repro-stage2-aarch64`, like the replay
jobs of `seed1.yml`, and `repro-native-aarch64` rebuild each image from the
inputs the publishing job used and fail when `verify-repro` finds another layer.
They hold no signing key, have no environment and can only read packages.

The current images are the second revision (`r2`), built and replayed on
2026-12-27 in run 52135380849, from `main` commit
`1fc9282839cb55249632b2528bfc1bf62a1aea5f` and the r2 fixed point
`sha256:297c93beed0792e98f59798b96cf524e3648408ab1f13c7f3565848a080b8070`. Each
replay printed `verdict: IDENTICAL (every entry and the layer diffID agree)`:

| image | image digest, layer (sha256) | entries | build job, replay job |
| --- | --- | --- | --- |
| `-cross-aarch64-r2` | `b4de0baef68f1af2bb65dc7e898d3772fb997c0b1ba27b4d42f16f4e7637ffa5`, layer `4ad9d062a3655038b9ef5e9a347ff147c806ae60246e44a827b51865e02a02eb` | 20358 | 161211639048, 161224439482 |
| `-stage2-aarch64-r2` | `b2299665703051d0ec2c990a4b3043d9a8d1ab9b362aeaff9ae284fbcb6e8897`, layer `402a6af9c4bb41203ece6bdab76472c78ea9e9c4d2a97f618c55a54eece3d9e3` | 23272 | 161224439373, 161238930213 |
| `-seed1-aarch64-r2` | `0cbcedbdd7ce091971e3a34a04279433f16340117ba82f8ce06b38339fb20304`, layer `aecdac89a4fe170f06e780fc2d6fccbc53ea3c5f49eb0a2e2d41e26b1f7d3a01` | 16744 | 161238930209, 161248546790 |

The first revision is SUPERSEDED by them and stays published. Its three replays
printed the same verdict on 2026-12-26, on branch `main`:

| image | image digest, layer (sha256) | entries | replayed in run (`main` commit) |
| --- | --- | --- | --- |
| `-cross-aarch64` | `02bcf144c7d774890190ef6e5f558962e05696b25bf2b7ead35db83993e20c0c`, layer `ab6363ceecba427f6a70d165b85a9254eeac4fa6cf5a251afd467b5822c8d251` | 20358 | 52003179635 (`e1699a6`) and 52013626586 (`749c9cd`) |
| `-stage2-aarch64` | `193cb03b4e5b5c2dd52bc61347c12fc6c93c68045d43797ecc4d4d07d7d6e3c3`, layer `d889802bda78942e99f057c330b2494f4d856736751e1aee4415d1495557a1b7` | 23272 | 52003179635 (`e1699a6`) and 52013626586 (`749c9cd`) |
| `-seed1-aarch64` | `1a6b6e7c3b5d598459984150a8d620ba3e73d542c02d6464796f0c0c6570fc73`, layer `634dbe96358c0e6ef55e33997fc7a630e17f8f2faf6dd05e4947e0bfbe5a6b4f` | 16744 | 52013626586 (`749c9cd`) |

The limits of this result: each replay ran on the same kind of hosted runner as
its build, the runner image is not fixed, and the x86_64 base of the cross build
is trusted from M4, not rebuilt by these jobs.

**The base is the fixed point.** `image pull --require-fixed-point <pass>` reads
the signed attestations of the given digest and requires one that says the image
was built from that same digest (its one `base-image` entry equals the subject),
by the pass the caller names (`seed3` in the workflow), at the live-bootstrap
commit the pulled tag names. The statement must also be an in-toto v1
statement (`_type`), claim this publisher's build type, a `builder.id` that is a
workflow of `go-zpkg/seed` on `refs/heads/main` (any plain `<name>.yml`, so a
second architecture's fixed point passes), and no `externalParameters` but the
ones this publisher writes (`command`, `cores`, `liveBootstrapCommit`, `pass`).
The statement is decoded twice, by `encoding/json`, which matches a key whatever
its case, and by `encoding/json/v2`, which matches case exactly. It is refused
when it has a duplicate key, when either decoder cannot decode it, or when the
two end with different values for the fields the check reads. Outside the exact
`externalParameters`, nothing else about a case-variant key is checked:
`"ExternalParameters":{"evil":1}` beside the exact `externalParameters` passes and `evil` is not reported, although a reader
that ignores case could see it. Writing one takes the signing key. The commit of
the build scripts
(the `workflow-scripts` dependency) is recorded and not checked. That is what
the fixed point is, observed: a pass whose input and output are one image. It
needs no digest, pass name or registry written in Go code, and it follows the chain when
`LB_COMMIT` or a script changes. A digest committed in the repository was the
other choice; it would have to be bumped by hand after each new fixed point.
Checked on 2026-12-26 on the published images: `sha256:5a975a68...` (the
first-revision fixed point) passes with the seed3 statement, the stage2 image
`sha256:ac47eccd...` is refused. The r2 fixed point `sha256:297c93be...` passed
the same check in run 52135380849. The check trusts what the signing key signed; it does not rebuild anything.
`cosign verify-attestation` verifies the DSSE signature and predicate type and
can apply a CUE or Rego policy (docs.sigstore.dev, "Verifying attestations");
its documentation does not describe comparing the subject with a dependency,
so the rule is in `seedtool`.

**The sysroot's ELF files.** `seed1/stage2.sh` sweeps them with `readelf`
inside the sandbox, where there is no Go. `seedtool elf check`, run by the
workflow before the provenance step, adds the strict half: a file that starts
as ELF and cannot be parsed is an error, so are an ELF object that is not 64-bit
little-endian or not for the machine, and a damaged, thin or nested `ar` archive
or one with BSD long names; at least `--min-files` ELF files must be present.
It recognises content by its magic: an object in another format, or inside a
compressed or other container, is not looked at. The published x86_64 stage2 image has 550 in `seed1/sysroot` (253 of
them gconv modules) and 20 `ar` archives; the minimum is 500, to leave room for
what differs by architecture. Archive members do not count toward it.

**Tags.** Every `publish` of a rootfs, x86_64 and aarch64, has `--no-replace`:
a tag naming the same digest passes, a tag naming another digest refuses, and
so does a registry that cannot say. The mirror and seed1-sources keep
`--no-overwrite`, which refuses any existing tag. Published tags are never moved
and never deleted. So the images `seed1/*.sh` changes carry a revision at the end
of the tag, `SEED1_REV` in the workflows: `-seed1-r2`, `-seed2-r2`, `-seed3-r2`,
`-cross-aarch64-r2`, `-stage2-aarch64-r2`, `-seed1-aarch64-r2`. The `-tools-r2`
image has its own, `TOOLS_REV`. A change that
changes one of them bumps the revision in the same PR, in every workflow that
names it (`TestWorkflowTagsCarryTheRevision` refuses a disagreement or a tag left
without it). The tags with no revision are the first one and stay as they are;
their digests are among those marked SUPERSEDED above. The x86_64 `-cross` and
`-stage2` images have had one revision only and carry none. Consequences: a rerun
whose output is not bit-identical is refused; and the check and the tag write
are two requests, so two concurrent publishers are not excluded by it (the
workflows' concurrency groups are what keep them apart). The digest compared is
the manifest's, which covers the compressed layer: it may change with the Go or
ggcr compressor for the same tree, and `--no-replace` then refuses.

**bubblewrap** is installed at a pinned version
(`0.9.0-1ubuntu0.3`, noble-updates) by `.github/actions/lb-setup`, so in every
job that uses it, those holding the signing key included. Each fails when the
archive drops that version; the pin must be bumped, by a reviewed change, when
Ubuntu supersedes it. The package's dependencies are not pinned.

A replay shows that the same source, environment and instructions give the
same bits (reproducible-builds.org, "Definition"); here the runner image is not
fixed, and the replay runs on the same kind of runner as the build.

## Not verified by the design review

Guix comparison, Mes aarch64/TinyCC status, hex0 seed size, build times.
