# seed

Open, reproducible gen0 trust root for go-zpkg: [live-bootstrap](https://github.com/fosslinux/live-bootstrap)
built from a hex0 seed on GitHub-hosted runners, published on ghcr.io/go-zpkg.
No go-pkgx, no private runner, no private store: anyone can replay the chain.
The design is in [DESIGN.md](DESIGN.md); the tracking issue is go-zpkg/seed#1.

## Status

Milestone M1 (this repository's first change): the mirror tool, the provenance
tool and the `seed` workflow exist. **No package has been published yet.** The
publish run needs the signing secret (see below) and is dispatched by hand.
Unmeasured until the first run: pass1 duration and disk use on a hosted runner.

## What is published (once the workflow has run)

| Image | Content |
| --- | --- |
| `ghcr.io/go-zpkg/seed0-sources:lb-<commit>` | the flat distfile mirror, one layer, a reproducible tar |
| `ghcr.io/go-zpkg/seed0:lb-<commit>` | live-bootstrap `pass1` rootfs (internal i686 stage) |

The mirror of a given live-bootstrap commit is published **once** and its tag
is immutable: the workflow runs `seedtool mirror pull`, which takes
`seed0-sources:lb-<commit>` from the registry, verifies its signature under the
pinned public key, then checks every file against the checksums live-bootstrap
declares, and does not contact upstream. Only when the registry reports that the
tag does not exist (a new `LB_COMMIT`) does the run fetch the distfiles and
publish them, with `publish --no-overwrite`, which refuses an existing tag. A bad
signature, a checksum mismatch or a registry that cannot answer stops the run: it
never falls back to upstream.

Each image has a cosign-style signature at tag `sha256-<digest>.sig` and a DSSE
envelope holding an in-toto statement with a SLSA provenance v1 predicate at
tag `sha256-<digest>.att`. The predicate records the live-bootstrap commit, the
commit of every submodule, the hash of every `bootstrap-seeds` file, the
distfile-mirror digest, the run URL and the runner image.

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

Comparing the pass1 rootfs you built with the published `seed0` is **not** a
claim this repository makes yet: whether pass1 is bit-for-bit reproducible on
two machines has not been measured. What a replay does establish is that the
published mirror matches the checksums live-bootstrap declares, and that every
input of the build is named in the predicate.

## Verify what is published

Signatures are made with the Ed25519 key whose public half is

```
RWThxRI20GKw0BWqZHXpqJ/Wo2nX8ntSLIrXIFwK/FKm9F/vSE6Bl+mU
```

`seedtool` refuses to publish with a secret whose public half is any other
(`seed.TrustedPublicKey`). The signature artifact is cosign's simple-signing
layout: the Ed25519 signature is in the `dev.cosignproject.cosign/signature`
annotation of the `sha256-<digest>.sig` image, over the payload layer. The
attestation (`.att`, `seed0` only) is a DSSE envelope over
`DSSEv1 <len(type)> <type> <len(body)> <body>`. Pull the manifests by digest,
never by tag, and check the digest you pulled against the `subject` of the
statement. A `seedtool verify` command is not shipped yet; until it is, the
check is the layout above (Refs #1).

The SLSA record is **self-attested**: the workflow holds `id-token: none`, so
there is no Sigstore or GitHub-issued identity behind `builder.id` or the runner
image; they are what the workflow reported, signed by the key above. Trust
rests on that key and on the replay, not on a third-party builder.

An image is tagged only after its signature and attestation are pushed (it is
pushed by digest first), so a tag that resolves always has them.

## Signing, and what stops without the key

`publish` and `check-key` read the secret from `SIGNING_KEY` in the environment
of that one step. With no key, or one that does not parse, `seedtool` fails
**before any network call**; nothing is ever pushed unsigned. The workflow's
`preflight` job runs `check-key` first, so a missing secret fails in seconds,
not after the build.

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

ghcr.io has no REST endpoint to make a package public. A package created by a
first push may start private; setting it public is a one-time action in the
organisation's package settings. Anonymous pulls are **not** claimed to work
until that has been checked after the first publish.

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
