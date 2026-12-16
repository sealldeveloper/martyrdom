# Pinned TSK and libbde build inputs

This directory produces a private native dependency prefix for the Martyrdom
TSK bridge. Third-party source and binaries are deliberately not committed.
Every network object is locked by URL, immutable version/commit, and SHA-256 in
[`sources.lock`](sources.lock).

The installed runtime must use the resulting private prefix and must never fetch
code or data from the network. These scripts are build-time tooling only.

## Inputs

- Sleuth Kit 4.15.0, configured for raw and split-raw images only.
- libbde commit `e43dece172e6bb509d6368e3f9f82f76d7622fd6`.
- The exact 16 libyal local-library commits required by that libbde snapshot.
- nlohmann/json 3.11.3 single-header distribution.

The lockfile is also the source and license inventory. The build copies upstream
license files and the complete inventory into
`prefix/share/doc/martyrdom-tsk-bridge/`.

## Reproducible workflow

```bash
cd native/tsk-bridge/vendor
./vendor.py fetch          # the only networked step
./vendor.py verify
./vendor.py prepare --offline
JOBS=2 ./build.sh          # offline after preparation
```

`MARTYRDOM_VENDOR_PREFIX=/absolute/path` can select a different output prefix.
The default is the ignored `vendor/prefix/` directory.

For an offline builder, populate `cache/` on a connected build host, transfer it
without renaming files, then run:

```bash
./vendor.py fetch --offline
./vendor.py prepare --offline
./build.sh
```

## Deterministic libyal preparation

The libbde archive intentionally does not contain populated local dependency
sources. Upstream's `synclibs.sh` clones repositories and chooses the latest tag,
so it is unsuitable for a reproducible or offline production build.

`vendor.py prepare` instead:

1. verifies and extracts every locked libyal archive;
2. derives a temporary local-only synchronization script from the **verified,
   pinned libbde source**;
3. removes all git, tag-selection, and network acquisition logic;
4. supplies only the already verified dependency trees; and
5. deletes the generated script after creating the post-sync libbde tree.

The moving upstream `synclibs.sh` is never executed. Preparation fails if its
reviewed structure changes or if acquisition commands remain in the generated
script.

## Capability boundary

A successful native build does not by itself enable BitLocker in Martyrdom. The
bridge must independently validate its random-access adapter and known-answer
fixtures before advertising unlock support. The vendored TSK configuration must
not advertise EWF, AFF, VMDK, VHD, or VHDX support.

## Generated paths

The following are ignored and may be deleted at any time:

- `cache/` — verified downloaded archives/header
- `work/` — prepared source and build trees
- `prefix/` — private installed headers and shared libraries

No generated third-party content should be committed.
