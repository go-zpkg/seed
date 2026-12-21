# seed

Open, reproducible gen0 trust root for go-zpkg: [live-bootstrap](https://github.com/fosslinux/live-bootstrap)
built from a hex0 seed on GitHub-hosted runners, published on ghcr.io/go-zpkg.
No go-pkgx, no private runner, no private store: anyone can replay the chain.
The design is in [DESIGN.md](DESIGN.md); the tracking issue is go-zpkg/seed#1.

## Status

Milestone M1 (this repository's first change): the mirror tool, the provenance
tool and the `seed` workflow exist. **No package has been published yet.** The
publish run needs the signing secret (see below) and is dispatched by hand.

## What is published (once the workflow has run)

| Image | Content |
| --- | --- |
| `ghcr.io/go-zpkg/seed0-sources:lb-<commit>` | the flat distfile mirror, one layer, a reproducible tar |
| `ghcr.io/go-zpkg/seed0:lb-<commit>` | live-bootstrap `pass1` rootfs (internal i686 stage) |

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

The mirror digest of step 3 must equal the one in the attestation of
`seed0-sources`. `mirror verify` refuses a missing file, a file whose SHA-256
is not the declared one, and a file nothing declares.

## Verify what is published

The signature artifact is cosign's simple-signing layout, signed with
the Ed25519 key held in the signing secret (which key is an open decision, see
below). The
attestation is a DSSE envelope over `DSSEv1 <len(type)> <type> <len(body)> <body>`.
Pull the manifests by digest, never by tag, and check the digest you pulled
against the `subject` of the statement.

## Signing, and what stops without the key

`publish` and `check-key` read the secret from `SIGNING_KEY` in the environment
of that one step. With no key, or one that does not parse, `seedtool` fails
**before any network call**; nothing is ever pushed unsigned. The workflow's
`preflight` job runs `check-key` first, so a missing secret fails in seconds,
not after the build.

The workflow reads `secrets.ZPKG_SIGNING_KEY`. That secret is not yet set on
this repository; which key signs the seed is the owner's decision (tracked in
#1). Until it is set, the publish run fails at `preflight`, by design.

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
