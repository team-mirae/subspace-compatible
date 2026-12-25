<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 10. Signed releases and client self-update

Release: **v0.6.0** (upstream commit `3724ec6`, tag `v0.6.0`, branch `main`). Citations are `path:LINE`
relative to commit `3724ec6` (tag `v0.6.0`).

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). The manifest, the keys, the
verification rules, the version order, the freshness rules, the endpoints' answers, the deltas and what a client checks
are those of v0.5.22; `core/release` did not change. A client built from the v0.5.22 version of this chapter needs no change.

- **Whole files are counted for each owner too** (§4, §4.2): 200 at once for all of an owner's nodes, then one every ten
  minutes, with the 429 of the node's own limit. A delta isn't counted.
- **The binary to go back to is kept** when an update that was cut short is run again (§6.2 step 4).
- **What a release is built from** (§7.3, informative): the check that a commit is on `main` goes by the commits alone.
- **No signed manifest of v0.6.0 was at hand when this contract was written.** The worked example and test vector (§1.2,
  §3) are v0.5.22's, the newest there was. The hashes in §7.2 are those of binaries built for this contract from the tag.
  What a node is offered (§4.3, §6.3) is worked out from the rules, for a master on which a signed v0.6.0 is published.

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). The manifest, the
keys, the verification rules, the version order, the freshness rules, the endpoints and their answers, the deltas
and what a client does to update are those of v0.5.21; `core/release` and `master/coord/release.go` did not
change. A client built from the v0.5.21 version of this chapter needs no change.

- **What a release is built from (§7.3, §7.4, informative).** `scripts/publish.sh` builds only a commit that is on
  the public `main` branch and that a signed, pushed tag of the version names; before, it warned. `deploy-next.sh
  build` asks the same of what the hosts run.
- **Every release is built twice (§7.1, §7.3, informative):** `publish.sh` requires the second build on the
  machine itself, which it made only where it could.
- **The upstream client** follows no redirect on a coordinator call (§6.1), and on Linux the restart of an update
  sends nothing past the exit node in use (§6.2 step 6).
- v0.5.22 is a signed release (signed 2026-12-23): the worked example and test vector (§1.2, §3), the
  order table (§3.1), what a node is offered (§4.3, §6.3), the sizes of the deltas (§5.4) and the client hashes
  (§7.2) are its. A node of an earlier version updates to it with the code it runs.

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). The fields of a
manifest, the keys, the version order, the freshness rules, the endpoints and their answers, the deltas and the
scripts are those of v0.5.20.

- **A manifest that has only one of `expires` and `sequence` is malformed** (§1.1, §3 rule 7, §3.2). Every
  party that verifies one MUST refuse it. No upstream tool has ever written one.
- **What is installed is checked as it is written** (§6.2 step 4): the copy that becomes the client's binary is
  itself compared with the signed manifest, and the old binary stays in place unless they agree. The rule binds
  every client that installs updates.
- **The remembered sequence** (§3.2, §6.1 step 5): the upstream daemon says in `warnings` when it could not
  read or write its record of it, and syncs the file. A client SHOULD tell its user the same.
- **Downloads** (§6.1 steps 9 and 10): each is written to a file of its own, what an interrupted one left behind
  is removed later, and the staged file is readable by its owner only.
- v0.5.21 is a signed release (signed 2026-12-23). A node of an earlier version updated to it with the code it
  ran, so the new steps of §6 apply from the first update that v0.5.21 itself runs.

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). The manifest, the
keys, the verification rules, the version order, the endpoints, the deltas, the update flow and the scripts were
those of v0.5.19. v0.5.20 is a signed release (2026-12-22, seven hours after v0.5.19).

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`; README §4). The manifest, the keys,
the verification rules, the version order and the freshness rules are those of v0.5.18; §1.1 now says what
happens to a manifest that has only one of `commit` and `go`.

- **A release binary can be downloaded as a delta** from the binary the node runs: a request header
  `Subspace-Delta-From`, a new kind of answer of the file endpoint (§4.2), the format and its rules (§4.4),
  what the coordinator keeps and when it makes deltas (§5.1, §5.4), and what the upstream client does (§6.1
  step 9, a new field `delta` in `ReleaseInfo`, a new line of the CLI, §6.2). Both sides work with one
  that knows no deltas. The coordinator keeps **four** published releases, not three (§5.1).
- **The client downloads less often:** nothing if the binary is there already or is the one it runs, and
  the whole file once at most per attempt (§6.1).
- **Build and publishing (§7, informative).** Releases are built in a container image pinned by hash
  (`scripts/release-docker.sh`), and compared with a second build on the machine itself where that has the
  toolchain (§7.1); `scripts/publish.sh` checks the text of the manifest against what it expects before the
  release keys sign it, and hands the keys that text (§7.3). None of this changes the bytes of a manifest
  or of a binary.
- v0.5.19 is a signed release (2026-12-22).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). The manifest has two new optional, signed fields, `commit` and `go` (§1.1), whose form `Verify` checks (§3 rule 8). A manifest with a lower `sequence` than one the node was offered before, or with none once the node has seen one, is **refused** (`ErrOlder`), where v0.5.17 warned (§3.2). `ReleaseInfo` has a new field `sequence`, which the CLI's own check uses (§6.1, §6.2), and `subspace update` prints the commit and toolchain of the release it installs (§6.2 step 3). `scripts/release.sh` builds everything twice and refuses a toolchain older than `go.mod`'s `go` line, now `go 1.27.5`; `releasetool manifest` takes the commit (§7.1, §7.3). v0.5.18 is a signed release (2026-12-21).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). v0.5.17 is a signed release (2026-12-17); `release.Since` is new and used by the version gates outside the update decision, which still uses `Order` (§3.1); what the live network serves and what a node is offered (§4.3, §6.3); client hashes (§7.2).

Changes since v0.6.0-next in this chapter, as written for v0.5.16 (what v0.5.17 to v0.6.0
changed since is in the paragraphs above). At v0.5.16 `core/release`, `master/coord/release.go`, `scripts/releasetool`
and the update code of the client (`client/daemon/update.go`, `client/cmd/subspace/update.go`) were
byte-identical to the v0.6.0-next commit: the manifest format, the keys, the verification rules, the
version order, the two node endpoints and the update flow did not change. What changed is around them:

- **This line is released (§3.1, §4.3, §7.2).** The commit is tagged `v0.5.16` (the tag before it is
  `v0.5.15` = `519639f`), and v0.5.16 was built, signed and published as a release on 2026-12-12, for
  `subspace` on `darwin/arm64`, `linux/amd64` and `linux/arm64`. Its signed manifest is in
  [`../v0.5.16/vectors/release/`](../v0.5.16/vectors/release/). A release build reports the **release version** `v0.5.16`
  as its `core.Version`; builds of the v0.6.0-next commit reported the build version
  `v0.5.14-16-gfded081`.
- **What a node is offered (§4.3, §6.3).** A master on which v0.5.16 was published answers the
  release endpoint with it, where a master with nothing published answers `404 no release
  published`. §6.3 (new) says what a client does when it is offered v0.5.16, by the version it
  runs, a client of the old network (v0.5.14 or older) included.
- **Build (§7.1, §7.4).** `scripts/release.sh` can build into a directory under `dist`
  (`SUBSPACE_RELEASE_DIST`), and `scripts/deploy-next.sh build` builds through it: host and device
  builds are made the way releases are. The host install scripts are started with the hashes of
  the build they are to install.
- **Publishing (§7.3).** `scripts/publish.sh` uploads through the deployment's bucket and AWS Systems
  Manager by default (`--mesh` and `--instance-connect` are the earlier deployment's paths), has no
  built-in region (`RELEASE_REGION`, else the AWS CLI's), and reads the release role, the bucket and
  the master instance from three stacks (`RELEASE_STACK`, `BASE_STACK`, `MASTER_STACK`). None of
  this changes the bytes of a manifest or of a binary.

The compiled-in release keys, the signature schemes, the version ordering and the manifest endpoint
(§4.1) are **unchanged from v0.5.12**; the manifest format and the verification rules were too up to
v0.5.17, and v0.5.18 adds two optional fields and one refusal to them; the file endpoint (§4.2) was up
to v0.5.18, and v0.5.19 adds a request header and the answer to it (above). At v0.5.16 `core/release` differed from v0.5.12 only in a comment in
`keys.go` (it no longer names the KMS key ids), and `master/coord/release.go` is `server/coord/release.go`
of v0.5.12 renamed. What changed between v0.5.12 and v0.6.0-next:

- **Names.** The coordinator binary is `master` (`master release publish|offer|list`, data under
  `/var/lib/master`); the gate is `midway`. Nothing in the manifest or on the wire names either.
- **The live next network (§4.3, §7.4).** At v0.6.0-next its binaries were built by
  `scripts/deploy-next.sh build`, unsigned, with a `git describe` version (`v0.5.14-16-gfded081`), and
  installed by hand. Nothing in the deployment published a signed release, so a node on it got
  `404 no release published` from the release endpoint. That is still what a master answers until
  an operator publishes a release; v0.5.16 is the first one published on this network (above).
- **Client (§6.1, §6.2).** The control client's sockets (release fetch and download included) are bound
  to the physical interface when an exit node is in use ([05 §12](05-datapath.md)); `subspace update`
  warns when the binary it replaces, or a directory above it, can be written by someone other than
  root.
- **Build and publishing (§7.1, §7.3).** `scripts/release.sh` builds with a fresh build cache, a
  root-owned Go toolchain (`SUBSPACE_RELEASE_GO`, default `/usr/local/go/bin/go`), `GOPROXY=off` and
  tools from the system directories only, and refuses exported shell functions; `releasetool` runs
  through it. `scripts/publish.sh` takes tools from the system directories too, renames its settings
  to `MASTER_*`, and keeps no instance id (it reads the stack's `InstanceId` output). None of this
  changes the bytes of a manifest or of a binary built from the same tree and toolchain.

**No compatibility with the old network (v0.5.14 and older).** The releases of the old network end
at v0.5.14; the releases of this one begin at v0.5.15. Both are numbered `v0.5.x`, signed by the same
keys and carried in the same manifest format: the number is all that tells them apart. A client of
v0.5.14 or older can't reach a v0.5.16 master at all (new mesh
root, TLS name `master.<mesh_domain>`, a 2727-byte sx1 coordinator key in place of Ed25519, see
[01](01-pki.md), [03](03-node-api.md)), so a v0.5.16 master never offers it a release; and a v0.5.16
node must not install a binary of v0.5.14 or older (it could not talk to the network).
Since the release keys are the same, a release manifest of the old network still **verifies** on a
v0.5.16 node: only the version order (§3.1) keeps a build of this line from installing one (§4.3).
The order does not protect the other direction: to a client of v0.5.14 or older, v0.5.16 is an
upgrade. What happens when its own coordinator offers it v0.5.16 is in §6.3.

A release is a **manifest** listing, per platform, the `subspace` client binary's SHA-256 and size. The manifest is
signed twice over its exact bytes:

- **Ed25519**, and
- **ML-DSA-65** (FIPS 204).

Both public keys are compiled into the client. The coordinator stores and serves releases but **cannot sign**
them. Clients, the coordinator and the release tool all require **both** signatures. Source: `core/release/release.go:1-9`.

---

## 1. Manifest (normative)

### 1.1 JSON schema

`release.Manifest` (`core/release/release.go:29-132`):

| JSON | Type | Meaning |
|---|---|---|
| `version` | string | `vX.Y.Z`, matching `^v(\d+)\.(\d+)\.(\d+)$` (ASCII digits) |
| `created` | time | RFC 3339. The tool writes UTC truncated to whole seconds, e.g. `2026-11-20T03:04:05Z`. |
| `expires` | time | Omitted when zero (`omitzero`). RFC 3339. When the manifest stops counting as the current release (§3.2). The tool writes `created` + 180 days (`DefaultManifestLife`, `core/release/release.go:82-84`). If present it MUST be after `created` (§3 rule 7). |
| `sequence` | uint64 | Omitted when 0 (`omitempty`). Grows with every manifest signed; the tool writes `created` as Unix seconds. A client compares it with the highest it was offered before (§3.2). |
| `commit` | string | Omitted when empty (`omitempty`). **New in v0.5.18.** The full git object name of the commit the binaries of `files` were built from: 40 or 64 lowercase hex digits (§3 rule 8). |
| `go` | string | Omitted when empty (`omitempty`). **New in v0.5.18.** The Go toolchain that built them, as it names itself (`go1.27.5`): at most 32 characters, beginning `go1.`, of `0-9`, `a-z`, `.`, `-` and `+` only (§3 rule 8). |
| `files` | array of File | one entry per platform binary |

`release.File`:

| JSON | Type | Meaning |
|---|---|---|
| `os` | string | Go `GOOS` (`darwin`, `linux`; also whatever an externally built client was added as, e.g. `windows`, §7.3) |
| `arch` | string | Go `GOARCH` (`amd64`, `arm64`) |
| `name` | string | binary name; always `subspace`, on every platform (an externally built `subspace.exe` is listed and served as `subspace`, §7.3) |
| `sha256` | string | 64 **lowercase** hex digits |
| `size` | int64 | size in bytes, > 0 |

Unknown fields are ignored when the manifest is parsed (`encoding/json`, no `DisallowUnknownFields`).

**`commit` and `go` (new in v0.5.18; `core/release/release.go:43-81`).** They are signed with the
rest and say what to build in order to check a release: the build gives the same bytes every time
(§7.1), so anyone can build that commit with that toolchain and compare the result with the hashes
in `files`. They do not cover a client added from another build (`EXTRA_BINARIES`, §7.3). Nothing
acts on them: the upstream client checks their form (§3 rule 8) and prints them (§6.2 step 3; so
does `releasetool show`, §7.3). Every manifest signed before v0.5.18 has neither, and a manifest
without them stays valid: a verifier MUST NOT require them. A verifier older than v0.5.18 ignores
them as unknown fields; since the signatures cover the exact bytes, it accepts a manifest that
carries them (checked: the v0.5.18 manifest passes `release.Verify` of tag `v0.5.17`).

**One of the two alone.** The upstream tool writes both or neither (§1.2), but a manifest that names a
`commit` and no `go`, or a `go` and no `commit`, is valid: `Verify` checks the form of each on its own (§3
rule 8), and a verifier MUST NOT refuse one for the lack of the other. The upstream CLI goes by `commit`:
with `commit` alone it prints `release <v>: built from commit <commit> with `, ending there, and with `go`
alone it prints nothing (`client/cmd/subspace/update.go:113-116`). A client SHOULD show what is there and
leave out the rest.

A manifest without `expires` and without `sequence` (zero) is an **old-format** manifest: every
manifest signed before v0.5.11 (an old-network release) is one. The two were added together, and a manifest that
has one and not the other is malformed (since v0.5.21; §3 rule 7). Both fields are signed with the rest; neither
is checked against the clock by `Verify`, only by the client's freshness check (§3.2).

### 1.2 Bytes that are signed

- The signatures cover the **exact bytes** of `manifest.json`. There is no canonicalization: verifiers MUST
  verify over the received bytes and parse only after both signatures pass.
- The manifest MUST be 1–4096 bytes (`MaxManifest = 4096`, the AWS KMS `RAW` message limit;
  `core/release/release.go:148-149`).

`releasetool manifest <version> <dir> [<commit>]` writes the manifest as follows (`scripts/releasetool/main.go:169-221`; the third argument is new in v0.5.18, the rest unchanged since v0.5.11, and nothing of it changed since):

- Encoding is Go `json.Marshal` output: compact, no whitespace, no trailing newline. Field order is as in the tables
  above.
- `files` are in directory-name order (`os.ReadDir` sorts). Only directories named `<os>-<arch>` that contain a
  `subspace` file are included.
- `expires` and `sequence` are set from one reading of the clock: `created` = now (UTC, whole seconds),
  `expires` = `created` + 180 days, `sequence` = `created` in Unix seconds. A manifest signed again
  (for example to add a platform, §7.3) gets a new `created`, `expires` and `sequence`.
- (v0.5.18) `commit` is the tool's third argument, when there is one: `scripts/publish.sh` passes
  the commit `HEAD` named when the script started (§7.3). It MUST be a full commit id (§3 rule 8), else the tool stops with
  `"<argument>" is not a full commit id (git rev-parse HEAD)`. `go` is then the version of the
  toolchain the tool itself runs under (`runtime.Version()`), which is the one that built the
  binaries, since the tool runs where the build does: in the build image, or through
  `scripts/release.sh --releasetool` for a native build (§7.1); a toolchain
  whose name is not of the form of §3 rule 8 (a development build of Go) is refused with
  `this toolchain calls itself "<name>", which is no Go release: a release is built with one`.
  Without the third argument neither field is written.
- The tool refuses to write a manifest larger than `MaxManifest` (the manifest below uses 606 bytes for
  three platforms).

An example: the signed manifest of **v0.5.22**, the release before the one this contract describes (no signed manifest
of v0.6.0 was at hand; exact bytes, 606 of
them, no trailing newline, with both signatures, in [`vectors/release/`](vectors/release/)); its `sequence`
1798057910 is 2026-12-23T20:31:50Z, its `created`, and its `expires` is 180 days after that. Its
`commit` is the commit of tag `v0.5.22` and its `go` the toolchain of §7.2, too. It lists the
three client binaries built from that tag; `Verify` at `3724ec6` accepts it with the keys of §2 (§3, test vector),
and so does that of v0.5.22 and v0.5.21, which is the same code, and that of v0.5.18 to v0.5.20, which lacks only the second
half of §3 rule 7. The v0.5.21, v0.5.20, v0.5.19 and v0.5.18 manifests, of the same form, are in
[`../v0.5.21/vectors/release/`](../v0.5.21/vectors/release/),
[`../v0.5.20/vectors/release/`](../v0.5.20/vectors/release/),
[`../v0.5.19/vectors/release/`](../v0.5.19/vectors/release/) and
[`../v0.5.18/vectors/release/`](../v0.5.18/vectors/release/); the v0.5.17 and v0.5.16 manifests, signed under
the same keys and without `commit` and `go`, are in
[`../v0.5.17/vectors/release/`](../v0.5.17/vectors/release/) and [`../v0.5.16/vectors/release/`](../v0.5.16/vectors/release/).

```json
{"version":"v0.5.22","created":"2026-12-23T20:31:50Z","expires":"2027-06-21T20:31:50Z","sequence":1798057910,"commit":"3447d0738a5564b1d7dbab4da0453a5848b52c67","go":"go1.27.5","files":[{"os":"darwin","arch":"arm64","name":"subspace","sha256":"b62797e398588d978edb4df5020a9a6fb7a897c50bd6afbfe7d46c36c0a83126","size":9492978},{"os":"linux","arch":"amd64","name":"subspace","sha256":"e401c28221eb9f6b07c2b1e1ea24b0363e9f939497a81e08886489b3e3178d78","size":10530976},{"os":"linux","arch":"arm64","name":"subspace","sha256":"4afd79eb5e8d388048ebba80dd97372df202b252057b0c62b9933712779e6886","size":9633952}]}
```

### 1.3 Signed bundle

`release.Signed` (`core/release/release.go:134-139`) is how a manifest and its signatures travel together. Each field
is a JSON string holding standard base64 with padding (`[]byte`):

| JSON | Content |
|---|---|
| `manifest` | the manifest bytes |
| `sig_ed25519` | 64-byte Ed25519 signature |
| `sig_mldsa65` | 3309-byte ML-DSA-65 signature |

On disk (in the release directory and on the coordinator), the same data is stored as three raw binary files:

- `manifest.json`
- `manifest.sig.ed25519`
- `manifest.sig.mldsa65`

---

## 2. Signature algorithms and compiled-in keys (normative)

| Scheme | Mode | KMS signing algorithm (`MessageType=RAW`) |
|---|---|---|
| Ed25519 | pure Ed25519 (RFC 8032), no prehash | `ED25519_SHA_512` |
| ML-DSA-65 | pure ML-DSA (FIPS 204), **empty context string**, no prehash | `ML_DSA_SHAKE_256` |

Source: `scripts/publish.sh:264-267,672-673`, `core/release/release_test.go:333-366`.

The production keys are compiled in as SubjectPublicKeyInfo DER, in base64 (`core/release/keys.go:16-19`). Each was
generated in, and is held by, AWS KMS, under the key aliases `alias/subspace-release-ed25519` and
`alias/subspace-release-mldsa65`. The keys are the same as in every release since v0.2.0, and v0.6.0 keeps them:
`core/release/keys.go` is byte-identical at `fded081`, `2b5e305`, `8b04653`, `3819414`, `531a0a2`, `90cb22d`, `6e1fb4a`,
`70205de`, `3447d07` and `3724ec6`, and the manifests of
v0.5.16 to v0.5.22 are signed with them (the KMS keys
live in the old deployment's stack, `deploy/aws/hyperspace.yaml`, which `scripts/publish.sh` names with
`RELEASE_STACK`, §7.3; the next deployment of §7.4 has none). Only
the MFA-gated release role may ask KMS to sign with them (§7.3).

**Ed25519**: SPKI is 44 bytes; SHA-256(SPKI) = `536662d2ff94803cbb794d772a334aa28c4a6729caac465839a173c12b9bb45d`.

```
MCowBQYDK2VwAyEAUv0hweEH7e+QkQSNk8b7ZR5haLiRCEv3GfI4WA4tV0o=
```

The raw 32-byte key is `52fd21c1e107edef9091048d93c6fb651e6168b891084bf719f238580e2d574a`.

**ML-DSA-65**: SPKI is 1974 bytes, algorithm OID 2.16.840.1.101.3.4.3.18, 1952-byte public key;
SHA-256(SPKI) = `969bfb3ac35b9d726cfe1d2ff8ad433fc9d7f6fb6776451c22f984ee5841d50d`.

```
MIIHsjALBglghkgBZQMEAxIDggehAM7oURtObslZ2UNLmPU+Ci+BIyo2/zA0VthOWgvtclE/WPygu+MKZDPlliNWLft2dl3x7XX+yeq35iNwjxb2KVSYZ0IRf7WzbqcZqEJVprX2087jI3Wy8ccRl+q70LXIqcpfHxGP3wBd324TzRUwHNUw2PNhEY5Nza6Sfb/Rgj7+Kxwf0W3FZ1dTLQu0Z/PaCOKungxX/O+PGxVKaXSZhYCVzTaPk6UPhmQvg9ZwlPY0C3yGW27XPtsi3W6LZETucjSGQpylieG+LrT8nrXM4Pi5uqcK4lbbRqKrYIoWGhhdUCnIy96E3lVVYHV98We+iodZxNohbbbMa0bobVWZ1SjuqHpb7q7wg2AhCN8y9pnK5pvWH7bFgmA6L4c0GVdWiMskRzLs+9sdhNNk0JPoLhBqXtmguqQNHGwC89VRZ16k1FULq4Jwj8Lwq4gIoSo6StGfEGjeaNogLxPhTDc6Bqn2TEH0ciR+eYnrUAqOZY2HK7A22oFlykSexZesUy9HNFR9LpUevcR4TR7HQqxL9waW80YMAV0LzFkbTV7Pi5AauXpUyafx490Q+QNuInXvOFqViuammML6BS9z+6es+5W4Mgw1dxIZnxXuFgDhK6AZWPEbibAMJBmwwKf73/uXzDM5J1yvcFUgZDH0xyKJ6mE+4L2IdX8wT39MxVn56xdt8ZtmMLk3zMvoKa9LVmrv6rp8NhBSamUsNbgPjXiDkbd90tn+MZQJxT1z8STm0kMfXWrJujPdiHl6gZiHVpFy1pws3bUmXmANzXX8HktlpQBDDCqk2Ix+h17EAfXbXqo+Crett8dOUePR6fM9r7apJBDGyRm7Qpek6C4ZbUXp3A5ALBUSbN7pJ4GWIEsm9vy1+aYeQ4cdNffVdx8PfjzY31aRKV5HFTzIPD/NzoHqUjaKQvDea8bQmikfI93MEa9dp9nD+jxIoP2bDOXRkDCMXooFVIbZ326mnajOhM03oDl1HeBgfX4Wn3ESH+qsfMMAzzuOgT2YXhJnnk/U2ckQK/k+BbwaKD7Hc4zWlF9QgMeN0uSP6R5iaV+R2x/qDduKkBRxg4yl/Cm6hBhJihYI2UVRClZp/Nl9/b34Iclzv4dWxRGjtZOjBZBs6O2nvJHFCmaFfBFKeUlBRZqq3yOcJyWJo2t0Hh1LGtIu0gOFc7iZonUKiVFU/H65CkCsddWHlHWT8DF4v+Iv7uURWaScX0i9s8/H4Ax6h72oR07rGaKJD6IGW02UVRpdpnvl9cHLUJH6Ytzaldx5WtM22i6Hz9iFbk7a2IcaVhafx48EJv0HK4ieujwjLmmIrbFOKh2wKgsR/TI2vZvOXS1yrTlGYzIAQtdMWyhtidNaq/4RLR6ZFnSmVNQspKVzSfSG/N6ASf2Mcsdxi6U88mDa4XT/tJ7bQGmogHccDcSW+VICferC0MKRc5Ay4og42twhXUcBhsmgIQpx2RUhj7x9NlNJPdn0rfbChxwZupT/vbfd7cUzwEWLOr6MuJ4SlBciv3FGL8kzEythPMOGVxD6ZX5OnHfMZXX/SPQHBzKVnGMgJbsQ62pArKtt7ohL218EiA/+CHyrguDSsvOGsoZ/WH6v0vqdJNX5kVMpF32ylQKYIKJMmp2DLiESbi5MOGLp+5SnQcy885/CcNfWnl2GctH3lYc8qn8L2Ndx3XhWmQrJLryVNboUWuW0cn9ZEk9pmC2BOzYlJ1y9sZaDfMfIvNGOR53jRHDqnGuyUmtxCw2UGUSybyVPC2ApVd1Bmf+WoaBT6ZAgVhPRiau5bySgSRbRs+p0ZXDxR2N09xSOl+DGg0UC81DUqMXnIzSeclRqjmm+sz/ChhlfUETl411F8E6Yt1ch0t3EUsUgzWbYaSISg3Ghivi1r3XR6UkH6WiXP0b1+yo8QnfRQjoiHLD739baOZj9w7nYhH9M3A3p/EXmSHVy4d2VM1P9VJqsdDRtHo+laDP3TqEiWbAmv9uDFvIEG/Bh3dgoWTJNir99ssJMrCvYdZGDzscw2LClhwr1jMTYh0qUifT6YcTM/gfjgG9QtLVamqtbbZWWtPcmnNVXG7E5WPo8gzzr8jDP1CMqaLjEomoBJbtWEnXjz8vjIxUAqkEFvmVZHV8EWMGv/uM42H3Ek+jGoe1gHwbKGHFgrpcL5NsI1euWIO1+SksWYZF1quCnrIh4Q1rlZ2UTao4QqfcKfVPT5UftHxdbGEl5k6S8ycZVPqvq77BrdgioJq4zVC7spNj9ZpQ8S4yfhue633zH9o1osSoHH45p29OJcS7wQLVnfS4jmbymFN62yzu+uZ583wYsN68xyPRkNYVDuhH1uMKoQQL8WTnJjIOn4F88H9mSWuH113oHHaddH8s8ulFHEYkOLZmkohXhKNQTiOcA0msvto2NMgpRB4EM6ITKQJFdxn4Y5RXjl3TH4iD1QJA4QyXQN58h73yFQqhk+Q/lXl67kQH5Lv1qdrJcQRuA6YUjB9AIYztPjgsTm9m9flOHGhktYUKBWtyZOJI7x1DjvNH8m+6NgwZna+Hif2nLWi+emNr5341rhGfhcgyOARC5sx3yi5Fj/PawfUEVlFIGrD1ZetJC4zyDNfOLE+Jj
```

**Interop vector:** `core/release/testdata/kms_interop.json` holds a message plus Ed25519 and ML-DSA signatures
produced by the production KMS keys. The message is the 46-byte JSON `{"version":"v0.0.0","note":"kms interop test"}`.
Both signatures MUST verify with the keys above; a verifier that rejects them is not compatible.

**Test keys (informative):** a test build may replace the keys with
`-ldflags "-X github.com/team-mirae/subspace/core/release.testKeys=<base64 of JSON {"ed25519":<b64 SPKI>,"mldsa65":<b64 SPKI>}>"`
(`core/release/release.go:157-174`). Production binaries leave `testKeys` empty.

---

## 3. Verification rules (normative)

`release.Verify(signed, keys)` (`core/release/release.go:176-221`). Every party that accepts a release (client
daemon, client CLI, coordinator publish/offer/serve, `releasetool verify`) MUST apply all of the following:

1. If `len(manifest)` is 0 or > 4096, reject (`release: malformed manifest`).
2. Parse both keys as SPKI DER. The Ed25519 key MUST be Ed25519, and the ML-DSA key MUST be ML-DSA-65.
3. Compute **both** verifications, with no short-circuit. If either fails, reject (`release: signature verification
   failed`). Ed25519 and ML-DSA-65 MUST both pass; one alone is never sufficient.
4. Parse the JSON. On error, reject.
5. `version` MUST match `^v\d+\.\d+\.\d+$`.
6. Every file MUST have all of the following, else reject:
   - non-empty `os`, `arch` and `name`,
   - `len(sha256) == 64`,
   - `size > 0`,
   - no `/`, `\` or `.` in `os+arch+name`.
7. If `expires` is present (non-zero), it MUST be after `created`, and (new in v0.5.21) `expires` and
   `sequence` MUST be both present (non-zero) or both absent; else reject
   (`release: malformed manifest`; `core/release/release.go:204-211`). A manifest with neither passes
   `Verify`; what a client does with it is §3.2. A verifier built from an earlier contract takes a manifest
   with one of the two for an old-format one.

8. (new in v0.5.18) `commit`, if present, MUST be 40 or 64 characters long, each of them `0-9` or
   `a-f`; `go`, if present, MUST be at most 32 characters long, begin with `go1.` and hold only
   `0-9`, `a-z`, `.`, `-` and `+`; else reject (`release: malformed manifest`;
   `ValidProvenance`, `core/release/release.go:54-81,212-214`). Either may be absent. Both are
   shown to the user, so nothing else is taken. (Upstream applies rule 7 and this rule before
   rule 6; all three give the same error.) A verifier built from an earlier contract applies no
   such rule and ignores both fields (§1.1).

   An empty `files` list passes `Verify`, but the coordinator refuses to publish it (§5).

**Binary check** (`File.Check`, `core/release/release.go:233-262`): read at most `size+1` bytes. The byte count MUST
equal `size`, and the lowercase hex SHA-256 MUST equal `sha256` (exact string compare). (Upstream has the same
check as a reader, `File.Checked`, new in v0.5.21: it passes the bytes on and ends with an error instead of the
end of the file unless they were exactly that file, for copying and checking in one go, §6.2 step 4.)

**Interop note:** the hash comparison is a case-sensitive string compare. A manifest with uppercase hex passes
`Verify` (length 64) but never matches any binary.

**Test vector:** [`vectors/release/`](vectors/release/) holds the signed manifest of **v0.5.22** (`manifest.json`)
and both raw signatures (`manifest.sig.ed25519`, 64 bytes; `manifest.sig.mldsa65`, 3309 bytes), byte for byte
as `scripts/publish.sh v0.5.22` signed them on 2026-12-23 (the same files are upstream's own test vector,
`test/contract/release/` at `3724ec6`; the live coordinator was not asked for this contract). With the
compiled-in keys of §2 both signatures MUST verify, and a verifier MUST reject the bundle after
any single bit of either signature or of the manifest is flipped. (Checked for this contract
with upstream `release.Verify` and the compiled-in keys (`release.Trusted()`) at tag `v0.6.0`: the bundle
verifies; `Freshness` on 2026-12-25 gives
no warning with `lastSeq` 0 or 1798057910 and `ErrOlder` with `lastSeq` 1798057911 (§3.2); each of the
31,832 single-bit flips (4,848 in the manifest, 512 and 26,472 in the two
signatures) is rejected, either signature without the
other is rejected, the manifest with a newline appended is rejected, and `File.Check` passes for the
three binaries rebuilt from tag `v0.5.22`.)

SHA-256 of the three files:

| File | Bytes | SHA-256 |
|---|---|---|
| `manifest.json` | 606 | `22ed8432236f7694d670d02538e4d746a815644ed8f958daf410d424468ea4aa` |
| `manifest.sig.ed25519` | 64 | `8c584101bb1d079d23489cafedd9096bbb7e1a83aa73dd51ba73187e82f313d3` |
| `manifest.sig.mldsa65` | 3309 | `f45d1208ed170af05f8c0063ffff7454b0eea37e793ce2d843384ef5e661ff82` |

Rule 8 on its own (`release.ValidProvenance(commit, go)` at the tag): `("", "")`,
`("3724ec6513ab46196726028d9ed13b5080776076", "go1.27.5")`, the same commit with `""`, `("", "go1.27.5")`
and `("", "go1.27.5+experiment")` are
valid; `("3724ec6", "go1.27.5")` (a short id), the 40 digits in upper case, `go1.27.5-X:foo` (a
colon), `devel go1.28` and `go2.0` are not.

The signed v0.5.12 manifest (old network), the vector of the v0.6.0-next contract, still verifies with
the same keys; it is in [`../v0.6.0-next/vectors/release/`](../v0.6.0-next/vectors/release/).

**Platform lookup** (`Manifest.Find`): first entry with `name == "subspace"`, `os == runtime.GOOS` and
`arch == runtime.GOARCH`.

### 3.1 Version comparison

`core/release/release.go:266-379`. There are two kinds of version string:

- A **release version** is `vX.Y.Z` and nothing else (`ParseVersion`, `^v(\d+)\.(\d+)\.(\d+)$`, ASCII digits).
  It is the only thing a manifest's `version`, the `current` file and the `{version}` path segment may hold.
- A **build version** is what `git describe --tags --dirty` prints (`ParseBuild`):
  `^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-(\d{1,9})-g[0-9a-f]{4,40})?(-dirty)?$`, i.e. a release, or a build `N`
  commits after one, either from a modified tree. Every release version of at most 9 digits per component is
  also a build version. It is what a running binary may report as its own version (`core.Version`).

`release.Order(a, b)` compares two build versions by the tuple (X, Y, Z, N, dirty), numerically, with N = 0 for a
release and dirty = 1 after 0. So a build made after a release sorts after that release and before the next
one, and a build from a modified tree sorts after the same build from a clean one. If either string is not a
build version (`dev`, a bare commit hash, `v1.2.3-rc1`, an empty string, leading or trailing whitespace), `Order`
returns the error `ErrUnordered` and no result.

`release.Compare(a, b)` is `Order` for callers that can't handle the error: a string that can't be ordered sorts
**below** every one that can, and two such strings compare equal. A client MUST NOT use this fallback to decide
whether to install a release (§6): a build that didn't know its own version would take every signed release,
the oldest too, for an upgrade.

Vectors (`core/release/release_test.go:256-279`); where `Order` gives a result it is the same:

| a | b | Compare | Order |
|---|---|---|---|
| v0.1.4 | v0.1.5 | −1 | −1 |
| v0.1.10 | v0.1.9 | 1 | 1 |
| v1.0.0 | v1.0.0 | 0 | 0 |
| v2.0.0 | v10.0.0 | −1 | −1 |
| v0.1.4-57-g8f16cec | v0.1.4 | 1 | 1 |
| v0.1.4-57-g8f16cec | v0.1.5 | −1 | −1 |
| v0.1.4-57-g8f16cec | v0.1.4-58-g0123abc | −1 | −1 |
| v0.1.4-dirty | v0.1.4 | 1 | 1 |
| v0.1.4-1-gabcdef0 | v0.1.4-dirty | 1 | 1 |
| v0.1.4-3-gabcdef0-dirty | v0.1.4-3-gabcdef0 | 1 | 1 |
| v0.5.7 | v0.5.7-3-gabc1234 | −1 | −1 |
| dev | v0.0.1 | −1 | `ErrUnordered` |
| 8f16cec | v0.0.1 | −1 | `ErrUnordered` |
| dev | 8f16cec | 0 | `ErrUnordered` |
| (empty) | v0.0.1 | −1 | `ErrUnordered` |

`Order` also returns `ErrUnordered` for each of: `v1.2`, `1.2.3`, `V1.2.3`, `v1.2.3-rc1`, `v1.2.3-4`,
`v1.2.3-4-gXYZ`, `v1.2.3-4-g12`, `v1.2.3+meta`, `v1.2.3-dirty-dirty`, `v1.2.3--dirty`, `v99999999999.0.0`,
`v1.2.3-99999999999-gabcdef0`, and `v1.2.3` with a leading space or a trailing newline
(`core/release/release_test.go:286-297`).

**Builds of this line.** Every build script links its version into `core.Version` with the same `-X`
flag (§7.1) and, where it is given none, takes what `git describe --tags --always --dirty` prints
(`scripts/release.sh:171`, `scripts/deploy-next.sh:89`):

- `scripts/publish.sh vX.Y.Z` passes its argument on, so a signed release reports the **release
  version** itself, as the clients of §7.2 report `v0.6.0`. From v0.5.22 on the script refuses to build when
  `HEAD` is not the commit that the signed tag of that name names (§7.3); before, it warned, and the version of a
  signed binary was what its publisher typed.
- `scripts/release.sh` without an argument and `scripts/deploy-next.sh build` without `VERSION` report
  what `git describe` prints. At the tagged commit `3724ec6` with an unmodified tree that is `v0.6.0`
  too, the string a release reports. `N` commits after the tag it is `v0.6.0-N-g<hash>` (before the
  tag was made, the same commit described itself as `v0.5.22-10-g3724ec6`), and from a
  modified tree it ends in `-dirty` (`deploy-next.sh build` refuses such a version unless
  `ALLOW_DIRTY=1`, §7.4). Before the tags it was `v0.5.14-N-g<hash>`: `v0.5.14-16-gfded081` at the
  commit of the v0.6.0-next contract, `v0.5.14-38-g83679e0` at `83679e0` (an untagged commit of
  the hardening round that came before the tag `v0.5.15`).
- `v0.5.15` and `v0.5.16` are lightweight tags; `v0.5.17` (tagged 2026-12-17T11:40:08Z),
  `v0.5.18` (tagged 2026-12-21T14:40:18Z), `v0.5.19` (tagged 2026-12-22T10:24:13Z), `v0.5.20` (tagged
  2026-12-22T17:54:36Z), `v0.5.21` (tagged 2026-12-23T02:13:45Z), `v0.5.22` (tagged 2026-12-23T20:21:17Z), `v0.6.0` (tagged 2026-12-25T14:29:25Z) and
  `v0.5.14` and older are annotated. Without `--tags`, `git describe` at `8b04653` prints
  `v0.5.14-41-g8b04653`, which orders below `v0.5.15`; at `3724ec6` it prints `v0.6.0`.
- A build from a tree with no tag reachable reports a bare commit hash (`--always`); one built
  without the `-X` flag, or where `git describe` fails, reports `dev`. Neither can be ordered.

How the release `v0.6.0` compares with what a node may be running (`release.Order("v0.6.0", running)`
and `release.Compare`; recomputed with the tag's code):

| running | `Order` | `Compare` | v0.6.0 is, for `subspace update` (§6) |
|---|---|---|---|
| `v0.5.12`, `v0.5.14` (releases of the old network) | 1 | 1 | an upgrade by the order (§6.3) |
| `v0.5.14-16-gfded081`, `v0.5.14-38-g83679e0`, `v0.5.15`, `v0.5.16`, `v0.5.17`, `v0.5.18`, `v0.5.19`, `v0.5.20`, `v0.5.21`, `v0.5.22` | 1 | 1 | an upgrade |
| `v0.5.22-10-g3724ec6`, `v0.5.22-dirty`, and a `v0.5.23` if there were one | 1 | 1 | an upgrade |
| `v0.6.0` | 0 | 0 | the running version |
| `v0.6.0-dirty`, `v0.6.0-1-gabcdef0` | −1 | −1 | older than the running build: refused |
| `v0.6.1` | −1 | −1 | older: refused |
| `dev`, `3724ec6`, `v0.6.0-next` (the name of a contract, of no build), (empty) | `ErrUnordered` | 1 | not comparable: refused unless `-allow-dev-update` |

So `v0.5.14` and every older release are downgrades for every build of this line (§4.3), and
`v0.6.0` is an upgrade for every build of this line made before its tag.

**Release or build, elsewhere (changed in v0.5.17).** Other code asks whether a reported version
is "a release from `vX.Y.Z` on". From v0.5.17 the test is `release.Since(v, since)`, i.e.
`Order(v, since) ≥ 0` without an error (`core/release/release.go:350-359`; used by
`versionSince`, `master/coord/netmap.go:418-422`, and `peerSince`,
`client/daemon/apply.go:95-103`): a release at or after `since`, or a **build made after one**
(`v0.5.16-1-g<hash>`, `v0.5.16-dirty`), passes; `dev`, an empty string and anything else `Order`
can't place does not. Up to v0.5.16 the test was `ParseVersion` first, then `Compare`, which only
a release passed, so a build made after a tag passed none of these tests although it orders
above the tag: a node running an untagged build was sent neither punch calls nor the v0.5.8
forms by its peers, and was given neither cap by the coordinator (peer capabilities:
[00 §9.2](00-overview.md), [04](04-netmap-and-policy.md); see 07, punch calls). The update
decision (§6) did not change: it still uses `Order`. A client not built from upstream that
reports `v0.6.0`, or a build version placed at or after a release, is taken to do what that
release does ([00 §9.2 and §9.4](00-overview.md)). One that reports a string of neither form is left without a
`client_version` in its peers' maps from v0.5.22 on ([04 §5](04-netmap-and-policy.md)). Vectors (`core/release/release_test.go:310-323`),
each against `since` = `v0.5.16`:

| v | `Since` |
|---|---|
| `v0.5.16`, `v0.5.16-dirty`, `v0.5.16-1-g766e6c3`, `v0.6.0-2-gabcd-dirty` | true |
| `v0.5.15`, `v0.5.15-9-gabcdef0`, `v0.5.15-9-gabcdef0-dirty` | false |
| `dev`, (empty), `8f16cec`, `v1.2.3-rc1`, `v0.5.16-4-g12` (a hash of fewer than 4 digits) | false |

### 3.2 Freshness: expiry and sequence

A signed manifest proves who made it, not that it is the newest one: whoever answers for the
coordinator can keep offering an old signed release and so withhold a newer one. A
client checks a verified manifest's freshness with `Manifest.Freshness(now, lastSeq)`
(`core/release/release.go:90-123`), where `lastSeq` is the highest `sequence` this node was
offered before (0: none known):

1. **Old format** (no `expires` and no `sequence`; a manifest with one of them doesn't get here, §3 rule 7):
   - (new in v0.5.18) `lastSeq` ≠ 0: **refused** with the error `release: an older release than
     this node was offered before: the offered <v> has no sequence (signed before v0.5.11), and
     this node was offered sequence <last>; not installing` (`ErrOlder`,
     `core/release/release.go:90-92,104-109`). Every manifest with a sequence was signed after
     every one without.
   - otherwise, before `LegacyManifestCutoff` = **2027-06-01T00:00:00Z** (`core/release/release.go:86-88`):
     accepted, with the warning `the manifest of <v> has no expiry or sequence (signed before
     v0.5.11); accepted until 2027-06-01`. Nothing else is checked.
   - from then on: **refused** with the error `release: the manifest of <v> has no expiry or
     sequence, and such manifests are not accepted after 2027-06-01`.
2. Otherwise:
   - `lastSeq` ≠ 0 and `sequence` < `lastSeq`: **refused** (changed in v0.5.18) with the error
     `release: an older release than this node was offered before: the offered <v> has sequence
     <s>, and this node was offered sequence <last>; not installing (whoever serves releases may
     be rolling nodes back)` (`ErrOlder`, `core/release/release.go:119-121`). An equal
     `sequence` passes. Up to v0.5.17 this case was only the warning `the offered release <v> is
     older (sequence <s>) than one offered to this node before (sequence <last>): updates may be
     withheld`, and the version order alone decided;
   - `now` is not before `expires`: accepted, with the warning `the offered release <v> expired
     on <YYYY-MM-DD>: no newer signed release has been offered since, so updates may be
     withheld`. An expired manifest still installs, so that a node that was off for long can
     update.

The warnings are for the user (`subspace update` and `subspace doctor` print them, §6.2; 12
§12.1.8). The refusal holds whatever the version: every manifest is signed, the one the node saw as
much as the one it is offered now, so whoever offers the older one is taking the node back to a
release that was replaced. A lower-sequence manifest of a *newer* version, which v0.5.17 took for an
upgrade, is refused as well. The version order of §3.1 still decides among the manifests that pass
(§6.1).

Requirements:

- A client MUST refuse an old-format manifest from 2027-06-01 on. It MUST keep the highest
  `sequence` it was offered across restarts, and MUST refuse a manifest with a lower one, and a
  manifest without one once it remembers one (v0.5.18; a client built from an earlier contract
  only warned, and interoperates). It SHOULD warn on an
  expired manifest. The upstream client keeps the sequence in `<StateDir>/release-sequence`
  (§6.1).
- (v0.5.21) A client that can't read or can't write its record of that `sequence` MAY install all the same,
  and SHOULD tell its user: without the record nothing would show that an older release is being offered. A
  record that was never written (a new node) is no such case.
- A publisher MUST set both `expires` and `sequence`, MUST make `sequence` grow with every manifest it signs,
  and SHOULD choose `expires`
  so that a new manifest (for the same release if need be) is signed before it passes; past it
  every client that is offered the manifest warns.
- The coordinator checks neither field (it publishes and offers whatever passes §3), so it will
  offer an old-format or expired manifest; clients judge it.

**Interop note:** a release published with an old-format manifest (re-publishing v0.5.10 or
earlier) can't be installed or even checked (`subspace update --check` fails) from 2027-06-01,
and from v0.5.18 on by no node that has been offered a manifest with a sequence.

**Interop note (an offer taken back; v0.5.18).** `master release offer <older version>` (§5.3)
and publishing an older release again without signing it anew put a manifest with a lower
`sequence` on offer. Every node of v0.5.18 or later that was offered the newer manifest, by `subspace update
--check` as much as by an update, then fails both `update` and `update --check` with the
`ErrOlder` text, until a manifest with a sequence at least as high is on offer again. A release
is taken back by signing a new manifest (a new `sequence`), not by pointing at an old one. The
remembered sequence is the node's, not the coordinator's: a node that was once offered a later
manifest by another coordinator (a test deployment) refuses the lower ones of its own until
`<StateDir>/release-sequence` is removed (§9).

---

## 4. Node endpoints (normative)

Both are registered with node mTLS auth (`master/coord/nodeapi.go:46,49`). Unlike most node endpoints, **neither
checks `strict` identity**: any node whose certificate is current may fetch, including one that is quarantined or whose owner or tranche changed, and
including relay nodes. A certificate that is good for renewing only gets **409** here as on every node call (03 §2.3): the client renews and repeats the
call. (Upstream does so for the manifest; the file request, which follows it at once with the same certificate, is not repeated: `client/daemon/update.go:183-187`.)

Both are rate limited per node id (`master/coord/limits.go:104-105`, `master/coord/nodeapi.go:183-189`,
`master/coord/limits.go:398-418`), with a token bucket of `burst` calls and one more per `every`, kept in
memory:

| Endpoint | Burst | One more per |
|---|---|---|
| `POST /api/v1/node/release` | 10 | 1 min |
| `GET /api/v1/node/release/…` | 6 | 30 min (each range request counts) |
| the same, answered with the whole file, plain or gzip, for all nodes of one owner together (**new in v0.6.0**) | 200 | 10 min |

The owner's limit (`master/coord/limits.go:106-111`, `master/coord/release.go:434-446`) is asked after the node's own, and only
once it is clear that no delta will be sent; a request for a file that isn't there counts too. A relay's owner is the built-in account of all relays.

Over a limit the answer is 429 with `Retry-After: <seconds>` and `{"error":"too many requests; try again in <n>s"}`;
the request is not processed. A client MUST NOT make more than two file requests per update attempt: one, and a second one
only for the whole file after a delta that failed (v0.5.19, §4.4.3). A download that broke off is not
continued with `Range` in the same attempt: that would be one more request, and upstream makes none. The limit counts both, and doesn't
know a delta from a whole file. Upstream makes two manifest requests per update, one for the check and one
for the staging (§6.2). A client MUST NOT retry a 429 before `Retry-After`.

### 4.1 `POST /api/v1/node/release`

- **Request body:** ignored. The client sends `{}`.
- **Processing:** the coordinator reads `<ReleaseDir>/current` and answers with that version's three files
  (`master/coord/release.go:326-360`, `master/coord/release.go:409-422`). It runs `release.Verify`
  once per published manifest rather than on every request: the verified bundle is cached in memory, keyed by
  the version and the size and modification time of its `manifest.json`, and a request whose `current` version
  and manifest file match the cache is answered from it. A failed verification is not cached. A coordinator
  MUST NOT serve a manifest it has not verified with the compiled-in keys.

| Status | Body |
|---|---|
| 200 | `{"signed":{"manifest":"<b64>","sig_ed25519":"<b64>","sig_mldsa65":"<b64>"}}` (`api.ReleaseResponse`, `core/api/api.go:954-958`) |
| 401 | node auth errors |
| 409 | the certificate is good for renewing only (03 §2.3) |
| 421 | only with `-node-api-mesh-only`, when not reached under the mesh TLS name ([01 §5.1](01-pki.md)) |
| 429 | rate limited (above) |
| 404 | `{"error":"no release published"}`: no `current` file |
| 500 | `{"error":"the published release doesn't verify"}`: any other failure (bad `current`, missing files, verification failure) |

### 4.2 `GET /api/v1/node/release/{version}/{platform}/{name}`

Source: `master/coord/release.go:424-473`.

The path segments:

- `version` MUST match `vX.Y.Z`.
- `platform` MUST match `^[a-z0-9]+-[a-z0-9]+$` and has the form `<os>-<arch>`.
- `name` MUST be exactly `subspace`.

The coordinator serves `<ReleaseDir>/<version>/<platform>/subspace` for **any** published version still on disk
(§5.1; old versions are removed), not only the current one. `platform` is not limited to the
platforms upstream builds: an externally built client is fetched as, for example,
`…/release/<version>/windows-amd64/subspace` (§7.3). The releases since v0.5.16 hold `darwin-arm64`,
`linux-amd64` and `linux-arm64` only (§1.2).

Every answer that reaches the file lookup, a 404 of it included, carries
`Vary: Accept-Encoding, Subspace-Delta-From`, one header with both names (changed in v0.5.19;
`Accept-Encoding` alone before).

**What is sent (order changed in v0.5.19).** The coordinator takes the first of these that applies
(`master/coord/release.go:434-472`):

| | When | Body | Marked by |
|---|---|---|---|
| 1 | `Subspace-Delta-From` is not empty, there is no `Range`, and the coordinator holds a delta from that binary to this one | the delta | the same `Subspace-Delta-From` in the answer |
| 2 | `Accept-Encoding` takes gzip, there is no `Range`, and there is a gzip copy | the gzip copy | `Content-Encoding: gzip` |
| 3 | otherwise | the file, or the part of it that `Range` names | neither |

A request with `Range` is therefore always about the file itself: `Subspace-Delta-From` and
`Accept-Encoding` are ignored in it, and the answer (206; 416 for a range outside the file; 200 with the
whole file where `http.ServeContent` passes over the `Range`, as for an `If-Range` that doesn't match) carries
neither `Subspace-Delta-From` nor `Content-Encoding`. A client MUST NOT join a part it got this way to the body of an answer of kind 1 or 2.

**A delta (new in v0.5.19).** 200 with `Content-Type: application/octet-stream`, `Content-Length` = the size
of the delta and `Subspace-Delta-From` = the value of the request. It carries no `Content-Encoding` even when
the request accepts gzip, no `Last-Modified`, and ignores conditional headers. (`HEAD` with the header is answered in the same way, without the body.) The header, the format and
what a client does with it are in §4.4. A request header the coordinator can't use (another form than 64
lower-case hexadecimal digits, a binary it has no delta from) is no error: the request is answered as one
without it.

**Compressed.** If no delta is sent and the request's `Accept-Encoding` lists `gzip` (compared without case; not with a
q-value written `0`, `0.0`, `0.00` or `0.000`), the request has **no `Range` header**, and the release was
published with its gzip copy (a regular file `<platform>/subspace.gz` exists beside the binary, §5.2), the coordinator
answers 200 with `Content-Type: application/octet-stream`, `Content-Encoding: gzip`, `Content-Length` = the size
of the gzip copy, and the gzip copy as the body. This answer carries no `Last-Modified` and ignores conditional
headers. The body decodes to exactly the bytes the manifest signs; `size` and `sha256` in the manifest are those
of the **decoded** file.

- A client MAY ask for gzip. A client that sends `Accept-Encoding: gzip` (or whose HTTP library adds it) MUST
  decode the body before the binary check of §3, and MUST bound the decoded size (upstream: one byte more than
  the manifest's `size`, and 256 MiB at most, §6.1), not only the bytes received.
- A client that does not ask, or sends `Range`, gets the plain file as before.

**Plain.** Otherwise the file is served with Go `http.ServeContent`, so these work:

- `Range`,
- `If-Modified-Since` and `Last-Modified` (there is no `ETag`, so an `If-None-Match` other than `*` never matches),
- `Content-Length`,
- `HEAD`, because Go's `GET` pattern also matches HEAD.

| Status | Body |
|---|---|
| 200 / 206 | `Content-Type: application/octet-stream`: the binary (gzip-encoded as above when asked for), or, with `Subspace-Delta-From` in the answer, a delta (200 only) |
| 304 / 416 | plain file only: not modified since `If-Modified-Since`; a `Range` outside the file |
| 401 | node auth errors (JSON) |
| 409 | the certificate is good for renewing only (03 §2.3) |
| 421 | as in §4.1 |
| 429 | rate limited (above) |
| 404 | `{"error":"no such release file"}`: bad segment, missing file, or not a regular file |

**Interop note:** the upstream client asks for gzip without saying so: Go's HTTP transport adds
`Accept-Encoding: gzip` and decodes transparently when the caller sets no such header, so where it is not
sent a delta it downloads the compressed copy.

### 4.3 What the live next network serves

**Before a release is published.** Nothing in the deployment scripts publishes a release:
`scripts/deploy-next.sh` and
`deploy/next/install-master.sh` build, copy and install binaries but never run `master release publish`
(§7.4), and a new network's store starts with no `<ReleaseDir>` at all. A node on a network whose
operator has published nothing (the live next network up to 2026-12-12, and any new network) therefore gets:

- `POST /api/v1/node/release`: **404** `{"error":"no release published"}`, and `subspace update` /
  `update --check` fail with the daemon's error `coordinator: coordinator: no release published (HTTP 404)`
  (sic: `FetchRelease` prefixes `coordinator: ` to the control client's `HTTPError`, whose text starts with
  it too; `client/daemon/update.go:146-152`);
- `GET /api/v1/node/release/…`: **404** `{"error":"no such release file"}` for every path.

**Since v0.5.16.** v0.5.16 is the first release published on the live next network (2026-12-12);
v0.5.17 replaced it as the current release on 2026-12-17, v0.5.18 was signed on 2026-12-21, v0.5.19 on
2026-12-22 at 10:37:46Z, v0.5.20 the same day at 17:58:02Z, v0.5.21 on 2026-12-23 at 02:40:34Z and v0.5.22 the same day at
20:31:50Z (`created` of each manifest), each
the same way: `scripts/publish.sh vX.Y.Z` builds and signs it and has the master host run
`master release publish` (§5.2, §7.3). For this contract neither endpoint of the live network was
asked, and whether v0.6.0 has been signed and published there is not known (its tag was made on 2026-12-25). A master on which v0.6.0 is published behaves as in
§4.1–§4.2 with this content:

- `POST /api/v1/node/release`: **200** with the signed bundle of v0.6.0 in the form of §1.3:
  `manifest` is the standard base64 of the manifest's bytes, `sig_ed25519` and `sig_mldsa65` those of
  the two signature files;
- `GET /api/v1/node/release/v0.6.0/<platform>/subspace` for `darwin-arm64`, `linux-amd64` and
  `linux-arm64`: **200** (or 206) with the binary of §7.2, gzip-encoded for a client that accepts it
  (§4.2), or with a delta to it for a client that names a binary of the same platform from an earlier
  release this master keeps (§4.4, §5.4); **404** `{"error":"no such release file"}` for every other platform, and for every version
  that was not published on that master or was removed since (§5.1).

Then:

- the release keys are the old network's (§2), so whatever the release role signed verifies, the
  manifests of v0.5.14 and older too;
- a node of this line runs a release (`v0.5.15` … `v0.6.0`) or a build version such as
  `v0.5.14-38-g83679e0` (§3.1), so a release of `v0.5.14` or lower is refused as a downgrade
  (`running v0.5.14-38-g83679e0 is newer than the offered v0.5.14; not downgrading`, §6.2 step 1),
  `v0.6.0` is an upgrade for every build made before its tag, and a node that runs `v0.6.0` is
  told `already up to date: v0.6.0` (§6.3). From v0.5.18 on a node also refuses any manifest
  signed before one it was offered already, whatever its version (§3.2), which keeps out every
  old-network manifest once the node has seen a release of this line. **No release holds a Windows build** (`windows-amd64`):
  a client for Windows is told it is offered `v0.6.0` by `update --check`, and `update` fails with
  `release v0.6.0 has no build for windows/amd64` (§6.1 step 8).
  A client of this contract MUST NOT rely on the version order alone to keep out old-network binaries:
  nothing in the manifest says which network a binary is for (§9), and a release of the old network
  numbered above the node's own version would be an upgrade by the order;
- `scripts/publish.sh` delivers to a master installed by `scripts/deploy-next.sh` by its default path,
  through the deployment's bucket and AWS Systems Manager (§7.3). Its `--mesh` and
  `--instance-connect` paths (mesh SSH to a coordinator that is a mesh node, EC2 Instance Connect on
  port 22) don't exist for next hosts, which take shells through SSM only and whose master is not
  enrolled as a node (§8).

### 4.4 Release deltas: `Subspace-Delta-From` and `SSDELTA1` (new in v0.5.19)

A node that updates has the binary of an earlier release, and most of the new one is in it. A client
MAY say which binary it has; a coordinator that holds a delta from that one to the one asked for
then sends the delta in place of the file. Source: `core/release/delta.go`,
`client/daemon/update.go:195-281`, `client/control/control.go:658-700`,
`master/coord/release.go:434-443`, `master/coord/releasedelta.go`.

**Optional, for both sides,** and there is no capability to announce: the header is the offer, the
same header in the answer is the acceptance. A client that never sends the header gets whole files
as before; a coordinator that doesn't know it (v0.5.18 and older) answers with the whole file and
without the header.

A delta is **not signed and proves nothing**: what it makes is checked against the signed manifest
exactly as a whole download is (§3), and decides nothing but how many bytes are sent.

#### 4.4.1 Request and answer

- Request: the `GET` of §4.2 with `Subspace-Delta-From: <hash>`, the SHA-256 of a binary the node
  has, 64 **lower-case** hexadecimal digits, and without `Range`. With `Range`, or with a value of
  any other form, the header is ignored.
- Answer with a delta: 200, `Subspace-Delta-From: <the same hash>`, `Content-Type:
  application/octet-stream`, `Content-Length`, the delta as the body, no `Content-Encoding`.
- Any answer **without** the header is the file itself, by the rules of §4.2 (gzip-encoded if the
  request accepts it). A client MUST look at the header, not at the bytes, and MUST treat an answer
  whose header names another hash as the file itself, as upstream does
  (`client/control/control.go:691-699`).
- The coordinator makes deltas only **to the release on offer**, from the same platform's binary of
  each older release it keeps (four are kept, §5.1); those it made for an earlier offer stay beside
  that release's binaries and are served as long as it is kept (§5.4). They are made in the
  background after a release is published or offered; until then, and for any other hash, the answer
  is the whole file. It keeps no delta that is no smaller than the gzip copy of the binary.
- Both requests, the one answered with a delta and the one for the whole file after a delta that
  failed, count against the limit of six (§4).

#### 4.4.2 The format

Integers are **uvarint** (unsigned LEB128: seven bits per byte, least significant group first, the
high bit set in every byte but the last, at most 10 bytes) and **varint** (a signed number `x`,
written as the uvarint of its zigzag form: `2x` for `x ≥ 0`, `−2x − 1` for `x < 0`). A number
written longer than it needs to be is valid.

```
"SSDELTA1"              8 ASCII bytes
uvarint size            size of the new file
uvarint L1 L2 L3 L4     lengths in bytes of the four sections as they are here (compressed)
section 1 (L1 bytes)    steps
section 2 (L2 bytes)    gaps
section 3 (L3 bytes)    diffs
section 4 (L4 bytes)    fresh
```

Each section is a **raw DEFLATE** stream (RFC 1951: no zlib or gzip header); one without content is
a complete stream of no bytes (`03 00`, for example), not zero bytes. The four are read side by
side:

| Section | Content, once decompressed |
|---|---|
| steps | `varint seek, uvarint copy, uvarint insert`, again and again until the new file is complete |
| gaps | one uvarint for each copied byte that differs from the old file's: how many copied bytes before it, since the last one that differed (or since the start), do **not** differ. All copies count end to end, across steps |
| diffs | one byte for each of the same bytes: what to add to the old byte, modulo 256 |
| fresh | the inserted bytes, end to end |

**Applying** it to the old file `old`, with `pos = 0` and `left = size`:

```
while left > 0:
    read seek, copy, insert from steps
    pos += seek                                   refuse if pos would be < 0 or > len(old)
    refuse if copy + insert == 0, copy > left, insert > left − copy, or copy > len(old) − pos
    take copy bytes from old at pos; add to each byte that differs its diff (below); append them; pos += copy
    append insert bytes from fresh
    left −= copy + insert
```

**Which copied bytes differ:** read `gap` from gaps once at the start. Going through the copied
bytes of all steps in order, let `gap` of them pass unchanged; the next one gets the next byte of
diffs added; then read the next `gap`, and so on. When gaps has ended (a clean end of the stream
where a uvarint would begin), no further copied byte differs. A `gap` may reach over the end of one
copy into the next.

Bytes after the fourth section, and anything left in a section after the last read these rules call
for, are ignored. The read of the next `gap` that follows each diff is one of them, after the last
copied byte too: gaps that break off there make the delta malformed.

**A reader MUST refuse** (`core/release/delta.go:60-160`): another magic; a `size` that is not the
`size` the signed manifest gives for the file; a section length larger than what is left of the
delta; a number cut short or longer than 64 bits; every "refuse" above; a stream that ends or breaks
where more is needed (steps, diffs and fresh; gaps other than at a clean end). So a gaps section of
zero bytes is refused, since it is no complete DEFLATE stream; an empty diffs or fresh section from
which nothing is read does no harm. The sections MUST be decompressed as they are read, or with a
bound on what they give: a few bytes of DEFLATE can stand for gigabytes. No more than `size` steps
can be needed, since each makes at least one byte. It MUST NOT write more than `size` bytes,
whatever the delta says, and MUST NOT read outside the old file.

#### 4.4.3 What a client does

A client that uses deltas MUST (`client/daemon/update.go:195-281`):

1. compute the hash over **the very file** it then applies the delta to, and keep that file open and
   unchanged in between (upstream opens its own binary once, and hashes and reads through that
   handle);
2. bound the delta it reads: upstream takes at most `min(size + 1, 256 MiB)` bytes, `size` being the
   manifest's;
3. write the result to a temporary file, check **size and SHA-256** against the signed manifest
   (§3), and only then move it into place;
4. when anything about the delta fails once the answer's header has shown it to be one (too long,
   cut short by a lost connection, malformed, a result that doesn't check), discard the result and
   download **the whole file once**, without the header. When a whole file fails, whether it was the
   first answer or the fallback, the update fails: it is not asked for again in the same update. An
   answer other than 200 to the first request (429 included) is no failed delta: the update fails. The
   one exception is a 409, which is answered as on every node call: renew, and make the same request
   once more (§4; upstream fails there too). A request that was refused with a 409 is not one of the two.

The time limit of the update (upstream 5 minutes, §6.1) covers both downloads. Upstream keeps no
memory of a delta that failed: the next update asks for one again. A client MAY remember the pair of
hashes and leave the header out.

A client on a platform for which the coordinator holds no earlier binary (every platform upstream
doesn't build, unless its publisher's releases carry it) gains nothing from the header and can leave
it out.

Test vectors: [`vectors/reldelta/`](vectors/reldelta/): two small files, a delta with every field
spelled out, one made by upstream, and deltas that must be refused.

---

## 5. Coordinator release store and `release publish`

Source: `master/coord/release.go:24-407`, `master/coord/releasedelta.go:18-178`, `master/hostctl/commands.go:830-867`.

### 5.1 Layout

`ReleaseDir = <data>/releases` (`master/cmd/master/main.go:274`):

```
<ReleaseDir>/current                      "vX.Y.Z\n" (whitespace-trimmed when read)
<ReleaseDir>/<vX.Y.Z>/manifest.json
<ReleaseDir>/<vX.Y.Z>/manifest.sig.ed25519
<ReleaseDir>/<vX.Y.Z>/manifest.sig.mldsa65
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace.gz   gzip copy, served to clients that accept it (§4.2)
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace.<sha256>.delta   delta to this binary from the one with that SHA-256 (§5.4, new in v0.5.19)
```

**Retention (`master/coord/release.go:223-246`).** After each successful `release publish` the
coordinator removes published versions beyond the newest **four** (`releasesKept = 4`, in version order;
three up to v0.5.18), never the current one: enough to take the offer back, and to have deltas from the
three releases before the current one. A removed version can no longer be offered or downloaded, and its
deltas go with it. A version directory without the `.gz` copy is served plain.

### 5.2 `master release publish <dir>`

The coordinator MUST NOT offer a release that fails any of these steps:

1. Read the three manifest files from `<dir>` and run `release.Verify` with the compiled-in keys.
   Every file is read through an `os.Root` opened on `<dir>`, so nothing is read
   through a link that leads out of it.
2. Reject if `files` is empty (`release lists no files`); reject a `version` that is not
   a release version (§3.1).
3. Check every `<dir>/<os>-<arch>/<name>` with `File.Check`.
4. Create `<ReleaseDir>` if it doesn't exist (mode 0755; the first release creates it), and make a new directory `<ReleaseDir>/.<version>.tmp-<random>` (`MkdirTemp`, then mode 0755). Write the
   manifest and both signatures into it **from the bytes verified in step 1**, not read from
   `<dir>` again, and copy the listed binaries only, each with `O_EXCL`, mode 0644.
5. **Re-check every copied binary.** For each file named `subspace`, also write `<file>.gz`
   (gzip, best compression, `O_EXCL`, mode 0644) and check that it decodes to a file that passes `File.Check`
   (`master/coord/release.go:163-221,251-284`).
6. Replace `<ReleaseDir>/<version>` by renaming. Deltas that were made to the binaries of an earlier
   publication of the same version go away with its directory.
7. Write `current` atomically (through a `CreateTemp` file `.current.tmp-<random>`,
   mode 0644, then rename).
8. Remove old versions (§5.1).
9. (new in v0.5.19) Have the deltas to the new release made, in the background (§5.4). The command
   doesn't wait for them, and the release is on offer without them.

Steps 6 to 8 and the putting in place of a delta exclude each other (`relFiles`,
`master/coord/release.go:145-158`, `master/coord/releasedelta.go:170-177`).

Source: `master/coord/release.go:75-158,299-324`. The coordinator does not look at `expires` or
`sequence` (§3.2).

Publishing a version that is already published replaces it (step 6), manifest included: this is how a platform
is added to a release (§7.3). Nodes already running that version are not offered it again (§6.2 step 1).

On success it prints `published <version> (<os>/<arch>, …); nodes are now offered it`.

### 5.3 Other commands

- `master release offer <version>`: re-verifies the stored manifest and points `current` at it. This can
  "roll back" the offer, but clients never install a lower version (§6), and from v0.5.18 a node
  that was offered the newer manifest refuses the older one altogether, for `update --check` too
  (§3.2). Only versions still on disk can be
  offered (§5.1). The deltas to it that are missing are then made (§5.4). It prints
  `nodes are now offered <version>` (`master/coord/release.go:386-405`).
- `master release list`: prints the versions newest first and marks the current one.

### 5.4 Release deltas on the coordinator (new in v0.5.19)

Source: `master/coord/releasedelta.go:18-178`. What a node sends and gets is in §4.4; this is what the
coordinator keeps, and when.

- **When.** `master serve` runs one goroutine for them (`master/cmd/master/main.go:387`). It looks at the
  release on offer when the master starts, after every `release publish` and after every `release offer`,
  and makes the deltas that are missing, one after the other. Nothing waits for it. A node that asks before
  its delta is there gets the whole file.
- **Which.** Only deltas **to the release on offer**, for each of its `subspace` files, **from** the file of
  the same platform in every release on disk with a lower version (§5.1), newest first. An earlier release is
  used only if its manifest verifies with the release keys (§3). There is none from a build that was never
  published there, and none between two platforms. Deltas made while another release was on offer stay in
  that release's directory and are still served for it.
- **How one is made** (`makeDelta`): both binaries are read and checked against their own signed manifests
  (`File.Check`), the delta is made, applied, and what comes out is checked against the manifest of the release
  on offer. Only then is it written, to a temporary file `.delta.tmp-<random>` beside the binary, mode 0644,
  and renamed to `subspace.<sha256 of the old binary>.delta`, if the release on offer is still the one it was
  made for. The binaries, the gzip copies and the manifest are not touched.
- **None worth sending.** If the delta is no smaller than the gzip copy (or than the binary), an **empty** file
  is put in its place: it says that this was tried, and the node gets the whole file (`readDelta`).
- **Log:** `release delta made` with `from`, `to`, `platform`, `bytes` and `took`; the warnings `release delta
  not made`, `no release deltas: the release on offer can't be read` and `no deltas from a release that
  doesn't verify`. A delta that failed is tried again the next time the goroutine looks.

A coordinator MUST NOT send a delta it hasn't checked like this: a node recovers from a wrong one (§4.4.3), but
each costs it two of its six file requests (§4).

*(informative)* The size of the deltas to v0.6.0, made for this contract with
`release.MakeDelta` of the tag from the binaries of §7.2: from v0.5.22, 443,317 bytes for `darwin/arm64`, 374,994 for
`linux/amd64` and 400,640 for `linux/arm64`; from v0.5.21, 602,435, 587,225 and 552,289; where gzip copies are about 4.0, 4.4 and
4.0 MB. The bytes of a delta are not specified: any delta that makes the signed file will do.

---

## 6. Client update flow

There is **no automatic update** in v0.6.0. Updates happen only when a user runs `subspace update`.

### 6.1 Daemon side: socket command `release`

The CLI sends `{"cmd":"release","name":"check"}` (manifest only) or `{"cmd":"release"}` (manifest plus staged
binary). The daemon extends its socket deadline to `LongCallTimeout = 6 min` for this command
(`client/daemon/socket.go:280`, `client/daemon/commands.go:116-124`, `client/daemon/socket.go:178-180`).

**Authorization** (`client/daemon/commands.go:116-125,179-197`, `client/daemon/socket.go:63-81`): the daemon reads the caller's uid from the socket's
peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS). `release` with `name` `check` is allowed to
any caller that can open the CLI socket (root and the `subspace` / `admin` group); `release` without it (staging a
binary) and `reexec` need a caller whose uid is 0 or the daemon's own effective uid. Others get the response
`{"error":"this command needs root (run it with sudo)"}`. The gate-only socket answers neither. (The rules are
those of v0.5.21; they are part of one table of commands now, 12 §12.2.4.)

`FetchRelease` (`client/daemon/update.go:131-281`):

1. Needs the tunnel session. If there is none, the error is `the tunnel is down (subspace up)`.
2. Loads the keys with `release.Trusted()`.
3. Uses a 5-min context.
4. Fetches with `POST /api/v1/node/release` over the session's coordinator client, which authenticates
   the coordinator by the pinned mesh root under the name `master.<mesh_domain>` ([01 §5.1](01-pki.md)).
   The client's sockets are made with `bypass.Control` (`client/control/control.go:143`): while an exit
   node is in use they are bound to the physical interface, so the fetch and the download (step 9) don't
   go through the exit ([05 §12](05-datapath.md)).
5. Runs `release.Verify`. Then checks freshness (§3.2; `client/daemon/update.go:48-110,158-161`): reads `lastSeq` from
   `<StateDir>/release-sequence` (decimal text; 0 if there is no such file, or if it can't be read), runs
   `Freshness(now, lastSeq)`, `now` being the system clock's time, and fails the call with its error, for `check`
   too: an old-format
   manifest from 2027-06-01, and (v0.5.18) a manifest with a lower sequence than `lastSeq`, or with
   none when `lastSeq` is not 0 (`ErrOlder`). A refused manifest leaves the remembered sequence as
   it is. If the manifest's `sequence` is higher than `lastSeq` it writes the
   new value (decimal + `\n`, mode 0644, through `release-sequence.tmp`, synced (v0.5.21), and a rename). This
   happens for `check` too and before any version comparison, so a
   manifest that is then refused as a downgrade still raises the remembered sequence. Calls that come at the
   same time take turns, so the value only grows.
   (New in v0.5.21) Where the record fails, the call goes on, with a warning after those of `Freshness`:
   - the file is there and can't be read, or holds no number: `the record of the releases this node was offered
     before can't be read, so this one is not compared with them: <error>`. If the manifest has a
     `sequence`, the file is then written anew;
   - the new value can't be written: `this node can't remember that it was offered <v>, and won't notice when it
     is offered an older release: <error>`.
6. If `check`, returns `{"running":<core.Version>,"offered":<m.version>,"signed":{…}}`, with
   `"dev_update":true` if the daemon was started with `-allow-dev-update`, `"warnings":[…]`
   when step 5 gave any, and (v0.5.18) `"sequence":<n>`, the higher of `lastSeq` and this
   manifest's `sequence` (left out when 0). No version comparison is made here; the CLI makes it (§6.2 step 1).
7. Otherwise refuses a manifest that is not an upgrade (`CheckUpgrade` with `allowSame` = true, so the same
   version may be staged for `--force`; `client/daemon/update.go:166-171,283-323`). This compares the manifest
   actually being staged, which may differ from the one an earlier `check` returned. The rule
   (`UpgradeOrder(running, offered, devUpdate)`):
   - `offered` MUST be a release version (§3.1), else
     `the offered version "<offered>" is not a release (vX.Y.Z): not updating`.
   - If `release.Order(offered, running)` gives a result: lower is refused with
     `release <offered> is older than the running <running>; not downgrading`; equal is the same version;
     higher is an upgrade. A client running `v0.5.16`, or any other build of this line
     (`v0.5.14-16-gfded081`, `v0.5.14-38-g83679e0`, §3.1), therefore refuses v0.5.14.
   - If it gives `ErrUnordered` (the running version is not a build version): with `devUpdate` the offered
     release counts as an upgrade; without it the update is refused with
     `this build's version is "<running>", which can't be placed among the releases, so there is no telling whether <offered> is an upgrade: not updating. Install a release by hand, or start the daemon with -allow-dev-update to let a release replace this build (release: version can't be ordered)`.
8. Finds the file for `runtime.GOOS/GOARCH` (error `release <v> has no build for <os>/<arch>`).
9. (changed in v0.5.19; `stageBinary`, `client/daemon/update.go:176-281`) Puts the binary at
   `<StateDir>/update/subspace-<v>` (directory mode 0700, file mode 0600: it is copied from there, not run),
   with as little downloaded as it
   can. It takes the first of these that works:
   1. **It is there already** (an earlier update that wasn't finished) and passes `File.Check`: nothing is
      downloaded.
   2. **It is the binary this daemon runs from** (its SHA-256 is the manifest's: a reinstall with
      `--force`): it is copied, and nothing is downloaded.
   3. **One download**, `GET …/release/<v>/<os>-<arch>/subspace` with `Subspace-Delta-From` = the SHA-256 of
      the daemon's own binary. If the coordinator answers with a delta (§4.4.1), the file is made from it and
      the daemon's own binary (§4.4.2); any other 200 is the whole file, gzip decoded on the way (§4.2). If
      the daemon can't open or read its own binary, it asks without the header.
   4. **The whole file, after a delta that failed:** cut short, too long, malformed, or making something
      else than the signed file. The daemon logs the warning `the delta didn't make the release binary;
      downloading the whole file` and asks once more, without the header.

   The whole file is asked for **once at most** in a call. When it fails, or when the coordinator answers either
   request with anything but 200 (a 429 to the first one too), the call fails, and nothing is asked again
   by itself. Up to v0.5.18 every call was one download of the whole file.

   "The daemon's own binary" is the file at `os.Executable()` (without the suffix `" (deleted)"` of Linux;
   `client/daemon/update.go:325-335`), opened once and hashed and read through the same handle. If the file
   at that path was replaced since the daemon started, it is the new file that is hashed and named, which
   is as good.
10. What is downloaded, copied or made is first written to a new file `<StateDir>/update/subspace-<v>.part-<random>`,
    one for each try (v0.5.21), passes
    `File.Check` there, and is then renamed; after any error that file is removed. Of a whole file at most
    `min(size + 1, 256 MiB)` bytes of decoded content are written, `size` being the manifest's (v0.5.19; 256
    MiB flat before): a longer one fails the check. A delta of more bytes than that is refused.
    Before it, every staging call removes the files `*.part*` in that directory that were last written more than
    10 minutes ago: what a daemon that was stopped in the middle left there (`client/daemon/update.go:120-129`).
    A download goes on to its end, or to the 5 minutes of step 3, when the CLI that asked for it is gone; the
    file is then there for the next update.
11. Returns `staged` = that path, and `delta` = the size of the delta if the file was made with one.

A client MUST make the check of step 10 however the file came to be there, and MUST NOT ask for the
whole file more than once per update (§4).

`-allow-dev-update` is a flag of the daemon (`subspace daemon`, default off; `client/cmd/subspace/main.go:149`,
`client/daemon/daemon.go:68-74`), set by whoever starts the daemon, not by the caller of `update`.

`ReleaseInfo` JSON (`client/daemon/update.go:25-46`):

| JSON | Type | Encoding |
|---|---|---|
| `running` | string | |
| `offered` | string | |
| `signed` | Signed | omitempty |
| `staged` | string | omitempty |
| `dev_update` | bool | omitempty: the daemon runs with `-allow-dev-update` |
| `warnings` | array of string | omitempty: the freshness warnings of §3.2 and, from v0.5.21, those about the record of step 5, English text for the user, set for `check` and for staging alike |
| `sequence` | uint64 | omitempty. **New in v0.5.18.** The highest manifest `sequence` this node has been offered, this manifest's included; set for `check` and for staging alike. The CLI passes it to its own freshness check (§6.2 step 3). A daemon older than v0.5.18 sends none, and a CLI older than v0.5.18 ignores it |
| `delta` | int64 | omitempty. **New in v0.5.19.** The size in bytes of the delta that `staged` was made with; left out (0) when the whole file was downloaded, when nothing was, and for `check`. For the CLI's line only (§6.2 step 3); a CLI older than v0.5.19 ignores it |

**Download time.** The control HTTP client has a whole-request timeout of `DefaultLongPoll + 20 s = 75 s`,
which would cut off a binary that took longer, so downloads use a second HTTP client on the same transport
with no whole-request timeout
(`client/control/control.go:149-150,658-700`); they are bounded by the 5-min context of step 3, one for the whole call, second download included (and by 30 min,
`downloadTimeout`, for a caller that sets no deadline; `client/control/control.go:65-67`). The transport's
`ResponseHeaderTimeout` (`DefaultLongPoll + 15 s`) still bounds the wait for the response headers.

**Redirects** (new in v0.5.22). Neither of the two HTTP clients follows one: a 3xx answer is an error like any other
status that isn't the one expected (`client/control/control.go:149-160`). The coordinator sends none on these
calls; a client SHOULD NOT follow one (03).

### 6.2 CLI side: `subspace update [--check] [--force] [--timeout 30s] [--socket PATH]`

Source: `client/cmd/subspace/update.go:22-296`.

Every string that came from the daemon or the coordinator (versions, error texts) is printed through an
escaping function (`client/cmd/subspace/clean.go:22-63`): control characters, bidirectional and other
format characters and invalid UTF-8 are shown as visible escapes.

1. Call `release check`. Print each entry of `warnings` on stderr as `warning: <text>`
   (escaped). Then compute `cmp = UpgradeOrder(running, offered, dev_update)` (§6.1 step 7). If it returns an error (the offered version is not a release, or
   the running version can't be ordered and `dev_update` is false), fail with that error; this applies to
   `--check` too.
   - `--check`:
     - If `cmp > 0`, print `update available: <running> -> <offered> (sudo subspace update)`.
     - Otherwise print `up to date: <running> (coordinator offers <offered>)`.
     - Exit 0 in both cases.
   - If `cmp < 0`, fail: `running <r> is newer than the offered <o>; not downgrading`. A client MUST NOT
     downgrade.
   - If `cmp == 0` without `--force`, print `already up to date: <r>` and exit 0.
2. Require root (`installing needs root: sudo subspace update`). Get the daemon's binary path from `status.executable`.
   It must be absolute.
3. Print `downloading <offered> for <os>/<arch>...` and call `release` (stage). (v0.5.19) If the answer has a
   `delta` above 0, print `downloaded what changed since <running>: <n> kB`, `n` being `delta / 1000`
   rounded up; without one there is no further line, whether the whole file was downloaded or nothing
   (`client/cmd/subspace/update.go:79-89`).
   **Re-verify independently** in the CLI: run `release.Verify` on the returned `signed`;
   then `Freshness(now, sequence)` with the `sequence` of the returned `ReleaseInfo` (v0.5.18;
   `Freshness(now, 0)` before, and still in effect when the daemon sends none), which refuses an
   old-format manifest from 2027-06-01 and a manifest signed before the newest the daemon says the
   node was offered (deleting the staged file; reading and keeping `release-sequence` is the
   daemon's, §6.1 step 5);
   then `CheckUpgrade(running, m.version, --force, dev_update)`, which refuses a lower version
   (`release <v> is older than the running <r>; not downgrading`), a version that can't be ordered against
   the running one (§6.1 step 7) and, without `--force`, the same version
   (`release <v> is the running version`), deleting the staged file in each case; then `Find`; then
   (v0.5.18), if the manifest has a `commit`, print `release <v>: built from commit <commit> with
   <go>` on stdout (the two signed fields of §1.1: what to build to check this release;
   `client/cmd/subspace/update.go:113-116`); then
   `File.Check` on the staged file. The CLI does not trust the daemon or the staged file. (`running` and
   `dev_update` are the daemon's word: a root caller that distrusts its daemon has other problems.)
4. Install (`client/cmd/subspace/update.go:117-136,185-213`, `client/cmd/subspace/tools.go:124-159`):
   - If the target, or any directory above it, is not root's or is writable by others (a group
     other than gid 0, or everyone; `writableBy`, `client/cmd/subspace/install.go:100-145`), print
     `warning: <why>: whoever can write there can replace <target>, which runs as root` on stderr and
     go on. `<why>` is e.g. `/usr/local/bin belongs to uid 501, not root`.
   - Remove any `<target>.prev`, then hard-link the current binary to `<target>.prev`. **(v0.6.0)** Not so if the target is the
     offered file already and `.prev` is another one: then an earlier run was cut short before the daemon restarted, and
     `.prev` is what the daemon still runs and a rollback needs. It stays (`client/cmd/subspace/update.go:185-226`). Before,
     the second run replaced it with the new binary, and there was nothing to go back to. The install scripts do the same.
     (With `--force` over the running version `.prev` is replaced as ever.)
   - Copy the staged file to a temp file `.<basename>.new-*` in the target's directory, set mode 0755, and
     sync it to disk before closing it. The bytes are compared with the signed manifest's entry as they are
     copied (`File.Checked`, §3; new in v0.5.21): if they are not exactly that file, the temp file is removed, the
     target stays as it is and the command fails with `release: <os>/<arch>/subspace does not match the signed
     manifest`.
   - Rename the temp file onto `<target>`. This is atomic, and the running daemon keeps its inode. Then
     sync the directory, best effort.
   - Delete the staged file.

   A client MUST compare the file that is to take the place of its binary with the signed manifest, as it
   writes that file or afterwards, and before the rename (new in v0.5.21). A check of the file it copies from is
   not enough by itself: that one can change between the check and the copy.

   Without the sync a crash or power loss could leave an empty binary; a compatible client SHOULD sync
   the file before the rename.

   **If the update is interrupted** *(informative)*: up to the rename the installed binary is the old one; a
   `<target>.prev` and a `.<basename>.new-*` file may stay behind, of which the next update replaces the first, except as said above.
   After the rename the next start of the daemon runs the new one, and there is no rollback (step 8).
5. Note whether this command runs in an SSH session that came in over the mesh: the sshd
   processes that are ancestors of this process and hold an established connection to one of the node's mesh
   addresses on an sshd port (`client/cmd/subspace/evict.go:180-194`; [09](09-ssh.md), [12](12-local-interfaces.md)).
   Then run `<target> install --refresh-unit`. If its stdout contains `refreshed`, restart with `systemctl restart
   subspace`. Otherwise send socket command `{"cmd":"reexec"}`.
6. **Re-exec** (`client/daemon/update.go:337-368`): the daemon first looks at its own binary, and refuses with
   `the daemon's binary is missing or not executable` if there is none it could run. Else it replies and waits 200 ms. It then:
   - stops the tunnel (keeping `Up` in the saved state); on Linux, what holds the node's internet traffic to the
     exit node in use stays for up to 60 s, and the new process takes it over (new in v0.5.22;
     [04 §12.9](04-netmap-and-policy.md)),
   - removes the CLI socket,
   - calls `execve(<own executable path>, os.Args, os.Environ())`. The PID stays the same.

   On Linux, the `" (deleted)"` suffix is removed from the executable path. If exec fails, the daemon re-listens
   on the CLI socket and restarts the tunnel. Only the daemon's own path is ever executed.
7. Wait up to `--timeout` (polling `status` every 500 ms) until `status.version == <new version>`. If the tunnel
   was up before, also wait until `running` is true.
8. If the wait fails: print `the new version didn't come up (<reason>); rolling back to <old>` on stderr, rename
   `.prev` back to the target and re-exec again. The command then fails with
   `update to <v> failed; still running <old>`.
9. On success, print `updated <old> -> <new>; tunnel up, N peers (M live)` (or `tunnel down`).
10. If step 5 found the command's own mesh SSH session: after the outcome of step 8 or 9 is
    printed, print `ending this ssh session: it came in over the mesh and doesn't survive the daemon restart`,
    wait 300 ms and send SIGTERM to those sshd processes (`client/cmd/subspace/evict.go:207-218`). After a
    failed update the exit status is 1. Restarting the daemon cuts inbound mesh connections without closing
    them; without this the session would hang.

The version check of step 1 alone compares the manifest from the first fetch; the manifest
being installed is checked too (§6.1 step 7 and step 3 here), because whoever answers for the coordinator could offer a newer
release to the check and an older signed one to the stage.

**Interop note (success without the coordinator):** the success test of step 7 only needs the new daemon to
report the new version and a running tunnel, and a daemon reports both as soon as its tunnel session starts,
without having reached the coordinator. A signed binary that starts its tunnel from the node's state but
can't talk to the coordinator that offered it is therefore reported as a successful update, after which the
node can neither sync (it fails
closed when its map lease expires) nor fetch another release to roll back. Steps 1–8 are run by the CLI and
daemon that are being replaced, so the new binary's own checks play no part in its installation.
A binary of the other network generation is not always such a binary: a v0.5.16 daemon started on the
state of a client of v0.5.14 or older discards that state and starts no tunnel, so that update is rolled back
(and the state is lost all the same, §6.3).

**macOS (informative):** v0.6.0 verifies macOS updates with the release keys only. There is no Developer ID
check (spec §1a "macOS release signing (planned)": not built).

### 6.3 Being offered v0.6.0, by running version

The rules of §6.1–§6.2 applied to a signed manifest of v0.6.0, with the order of §3.1. "Offered" means
that the coordinator the client is enrolled with has v0.6.0 as its current release (§4.1). The
coordinator makes no choice by client: every node that authenticates gets the same manifest and files,
whatever version it reports. (Whether the file comes whole or as a delta goes by the header of the
request, §4.2, not by the version.) (`master serve -withhold-from-old-clients` concerns the peer entries of
the network map, [04](04-netmap-and-policy.md); no flag or setting withholds or selects a release by
client version.)

| Running (`core.Version`) | `subspace update --check` | `sudo subspace update` |
|---|---|---|
| a build or release of this line from before the tag `v0.6.0`: `v0.5.14-38-g83679e0`, `v0.5.15` … `v0.5.22`, `v0.5.22-N-g<hash>`, `v0.5.22-dirty` | `update available: <running> -> v0.6.0 (sudo subspace update)` | installs v0.6.0 and restarts the daemon (§6.2). The daemon and CLI that run the update are the old ones, with the steps of their own version: v0.5.19 to v0.5.22 ask for a delta and get one where the master has it (§5.4); v0.5.18 and older ask for none and download the whole (gzip) file; the CLI of v0.5.18 to v0.5.22 prints `release v0.6.0: built from commit 3724ec6513ab46196726028d9ed13b5080776076 with go1.27.5` (or the Go version the manifest names), older ones don't. The daemon that stops is the old one too, so from v0.5.21 or older the exit's hold of §6.2 step 6 comes with the next restart |
| `v0.6.0` | `up to date: v0.6.0 (coordinator offers v0.6.0)` | `already up to date: v0.6.0`, exit 0; with `--force` it prints the `downloading` line and the `built from commit` line and installs it again. Nothing is downloaded where the daemon's own binary is the signed one (§6.1 step 9) |
| a build after the tag or from a modified tree: `v0.6.0-N-g<hash>`, `v0.6.0-dirty` | `up to date: <running> (coordinator offers v0.6.0)` | fails: `running <running> is newer than the offered v0.6.0; not downgrading` |
| `dev`, a bare commit hash, anything else that is not a build version | fails with the error of §6.1 step 7 (`this build's version is "<running>", which can't be placed among the releases, …`); if the daemon runs with `-allow-dev-update`: `update available: <running> -> v0.6.0 (sudo subspace update)` | fails with the same error; with `-allow-dev-update` it installs v0.6.0 |
| a node of v0.5.18 or later (or a client built from this contract) that was offered a manifest with a higher `sequence` than v0.6.0's, `<s>`, before | fails: `release: an older release than this node was offered before: the offered v0.6.0 has sequence <s>, and this node was offered sequence <n>; not installing (whoever serves releases may be rolling nodes back)` | fails with the same error (§3.2) |
| `v0.5.14` or older (a client of the old network) | below | below |

A client on a platform the manifest does not list (Windows) gets the `--check` answers above and
fails at §6.1 step 8 on `update`.

A node that installs v0.6.0 over an earlier build of this line keeps its state and enrollment: over
v0.5.18 to v0.5.22 the state file stays as it is, over an older one it gains fields (`pins`, `exit_node_id`,
[12 §12.5.1](12-local-interfaces.md)) and loses none. Its peers' keys are pinned from the first map the new daemon takes
([04 §10.2](04-netmap-and-policy.md)), and an exit node chosen before the update is taken to be the
node the map shows under that name ([05 §12.1](05-datapath.md)). The new daemon keeps one more file in the
state directory, `meshtime` ([12 §12.5.1](12-local-interfaces.md)), which an earlier binary leaves alone. What a
v0.6.0 client and a coordinator, relay or gate of an earlier build of this line do with each other is
in the README (mixed deployments) and [00 §9.3 and §9.4](00-overview.md). A node that goes back from v0.6.0
to an earlier binary by hand keeps a state file the earlier binary reads (it ignores the new
fields and drops them at its next save).

The paragraphs below were written for v0.5.16 and hold for v0.6.0 with its number in place of
v0.5.16's: an old-network client ignores the manifest's new fields (§1.1) and sends no
`Subspace-Delta-From`; what a coordinator does with a release directory and with a client's requests is,
for such a client, the same at every tag since (§4.2, §5.2); the changes to the update code (§3.2, §6.1,
§6.2) touch none of these steps; and `state.Load` of v0.6.0 still resets a state file without `kem_key`
(`client/state/state.go:120-128`). They were not derived again step by step for v0.6.0.

**A client of the old network (v0.5.14 or older).** No code in either line tells the two networks'
releases apart, so what happens follows from the rules above. This was derived from the code of
`v0.5.11`–`v0.5.14` and `v0.5.16` and from running `state.Load` and `Save` of `v0.5.16` on a state file
without `kem_key`; such an update was not run end to end.

1. **A v0.5.16 master does not offer it anything.** The client can't complete a connection to one
   ([01](01-pki.md), [03](03-node-api.md)), and both release endpoints need node mTLS (§4).
2. **Its own coordinator can offer it v0.5.16.** `core/release` is unchanged since v0.5.12 but for
   comments, and `server/coord/release.go` of v0.5.14 is `master/coord/release.go` of v0.5.16 byte for
   byte, so `server release publish` on an old-network coordinator accepts the v0.5.16 release
   directory (§5.2) and offers it. On the client both signatures verify, `expires` and `sequence` are
   present (§3.2), and `v0.5.16` orders above every version of the old network (§3.1):
   `subspace update --check` prints `update available: v0.5.14 -> v0.5.16 (sudo subspace update)`.
3. **`sudo subspace update` installs it, rolls it back, and the node's enrollment is lost.** The old
   CLI and daemon run §6.2 steps 1–5; their update code is this chapter's (`client/daemon/update.go`
   and `client/cmd/subspace/update.go` are byte-identical at `v0.5.14` and `v0.5.16`; `v0.5.11`–`v0.5.13`
   lack only the warning of step 4). Then:
   - The v0.5.16 daemon that starts finds a state file without `kem_key` and resets it in memory: fresh
     keys, not enrolled, `server` cleared (`client/state/state.go:120-128`;
     [12 §12.1.2](12-local-interfaces.md) step 3). It answers `status` with `version` = `v0.5.16`, but it
     has no enrollment to start a tunnel from, so `running` stays false.
   - The tunnel was up before the update (staging a release needs the tunnel session, §6.1 step 1),
     so step 7 waits for `running` until `--timeout` (30 s by default) and step 8 prints
     `the new version didn't come up (tunnel not up yet); rolling back to v0.5.14` (after a
     `reexec` restart the daemon's error text follows `tunnel not up yet: ` if it reports one),
     renames `.prev` back onto the target and sends `reexec`. On Linux, a service unit that the new
     binary's `install --refresh-unit` rewrote in step 5 is not restored.
   - Before it re-executes, the v0.5.16 daemon saves its state (§6.2 step 6;
     `client/daemon/update.go:349-356`). That writes the reset state over the old network's
     `state.json`: the saved file has `kem_key`, new `wg_private` and `identity_key`, `enrolled` and
     `up` false, an empty `server`, and none of the old fields (`mlkem_seed`, the certificate chain,
     the map).
   - The restored old binary starts on that file ([12 §12.2.7](12-local-interfaces.md)). The command
     ends with `update to v0.5.16 failed; still running v0.5.14` when that daemon answers `status` with
     its version within `--timeout`, and with `rolled back the binary, but the daemon isn't answering: …`
     otherwise; it fails either way.

   The node ends on its old binary but without its keys and its enrollment on the old network; it
   has to enroll there again, with new keys, to come back.

**Interop note:** nothing in the code keeps an operator from publishing a release of this line
(v0.5.15 or later) on an old-network coordinator, or a release of the old network under a higher number
on a master of this line (§9). A node of the old network moves to this one by installing the client by
hand and enrolling with the new master (§7.4, [02](02-enrollment-and-web.md)), not by `subspace update`.

---

## 7. Building and publishing

### 7.1 Reproducible build

`scripts/release.sh [version]` (`scripts/release.sh:1-213`, unchanged since v0.5.18; upstream now runs it in a
container, below):

```sh
CGO_ENABLED=0 GOOS=$os GOARCH=$arch "$GO" build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$version" \
  -o $dist/${os}_${arch}/subspace ./client/cmd/subspace
```

- **Twice, and the same (new in v0.5.18; `scripts/release.sh:180-212`).** The script builds
  everything into the output directory, then builds everything again into a second directory with a
  second empty build cache, and compares the two `SHA256SUMS` files. If they differ it prints the
  difference, removes the output directory and stops with `two builds of the same tree gave
  different binaries (above); nothing is left in <dist>`; otherwise it prints `built <version>, twice
  with the same result:` and the hashes. This is what lets the manifest's `commit` and `go` (§1.1)
  stand for the binaries: a third build of that commit with that toolchain gives the same bytes
  (§7.2).
- **Oldest toolchain (new in v0.5.18; `scripts/release.sh:155-159`).** `go.mod` says `go 1.27.5`
  (`go 1.27` up to v0.5.17). With `GOTOOLCHAIN=local` an older toolchain is not replaced by a
  download: the script, in `--check-env` already, stops with `<go> is <its version>, and go.mod asks
  for at least go 1.27.5; install that release from go.dev (none is downloaded:
  GOTOOLCHAIN=local)`. Any other build of the module (a client's own packaging, the vectors of this
  contract) needs Go 1.27.5 or later as well.

- The script first re-executes itself through `/usr/bin/env -i` with `PATH=/usr/bin:/bin:/usr/sbin:/sbin`,
  `HOME`, `TMPDIR`, `SUBSPACE_RELEASE_GO`, `SUBSPACE_RELEASE_GO_OWNER`, `SUBSPACE_RELEASE_DIST` (only when it
  is set), `GOFLAGS=` (empty), `GOENV=off`,
  `GOWORK=off`, `GOTOOLCHAIN=local`, `GOPROXY=off` and `CGO_ENABLED=0`, and the restarted script refuses an
  environment holding any other variable (exported shell functions, `BASH_FUNC_…`, included)
  (`scripts/release.sh:49-97`). Every tool it runs comes from those system directories, never from the
  caller's `$PATH`.
- **Toolchain** (`scripts/release.sh:101-130`): `$GO` is `SUBSPACE_RELEASE_GO` (default `/usr/local/go/bin/go`),
  which MUST be an absolute path to `GOROOT/bin/go` of a Go installation and not a symbolic link. With
  `SUBSPACE_RELEASE_GO_OWNER=root` (default) every file of that GOROOT and every directory above it must
  belong to root and be writable by no group and no one else (a sticky directory may be world-writable);
  `self` accepts a toolchain the user owns, with a warning. A Homebrew Go is refused by default.
- **Cache** (`scripts/release.sh:132-140`): `GOCACHE`, `GOMODCACHE` and `GOPATH` are inside a new private
  `mktemp -d` directory, checked to be empty and the user's own, and removed afterwards, so no cached compile
  from earlier runs reaches the binary.
- It then checks with `go env` that `GOFLAGS` is empty, `GOENV`, `GOWORK` and `GOPROXY` are `off`,
  `GOTOOLCHAIN` is `local`, `CGO_ENABLED` is `0`, and `GOCACHE` and `GOROOT` are the ones chosen
  (`scripts/release.sh:142-154`). `--check-env` stops after these checks; `--releasetool ARGS…` runs
  `go run ./scripts/releasetool ARGS…` in the same environment (`scripts/release.sh:160-170`).
- None of this changes the bytes built for the same tree and toolchain.
- **Output directory** (new; `scripts/release.sh:171-179`): `$dist` is `dist`, or the directory that
  `SUBSPACE_RELEASE_DIST` names, which MUST be `dist` or a path under it without an empty, `.` or `..`
  component (`scripts/deploy-next.sh build` passes `dist/next/<version>/.build`, §7.4). The directory is
  removed and made again before the build: a run without the variable empties `dist`, earlier
  `dist/release/<v>` and `dist/next/<v>` directories included. Where the binary is written does not
  change its bytes.
- The script builds for `linux/amd64`, `linux/arm64` and `darwin/arm64`. For Linux it also builds `master`,
  `relay` and `midway`.
- It writes `SHA256SUMS` in the output directory (`dist/SHA256SUMS`).
- macOS binaries are **not** code-signed by this script.

Run without a version argument, the script uses `git describe --tags --always --dirty` (a build version, §3.1, when
a tag is reachable; at a tagged commit with an unmodified tree the tag itself, e.g. `v0.6.0` at `3724ec6`), and
`dev` when `git describe` fails. A binary built without the `-X` flag has `core.Version` = `dev` (`core/core.go:12`), which
can't be ordered (§3.1).

**The same build in a container (new in v0.5.19, informative).** `scripts/release-docker.sh [-r COMMIT] [-o DIR]
[-c SHA256SUMS] [version]` (`scripts/release-docker.sh:1-439`) runs the `scripts/release.sh` of one commit in an
image that holds nothing but busybox and the Go toolchain, so the result doesn't depend on the Go of the machine.
`scripts/publish.sh` and `scripts/deploy-next.sh build` build this way unless `SUBSPACE_RELEASE_BUILD=native`
(the other value is `docker`, the default), which runs `scripts/release.sh` on the machine itself as before. The
two give the same bytes.

- **The image** (`deploy/build/Dockerfile`): the base is `busybox:1.36.1-musl` named by its **digest** (`:28`); the
  Go 1.27.5 archives for linux/amd64 and linux/arm64 come from go.dev and are taken only with the **SHA-256** written
  in the file (`ADD --checksum`, `:31-36`); the build of the image fails unless every file of the toolchain is
  root's and writable by no one else (`:42-46`); it runs as uid 65534 (`:60`).
- **Which image is run.** The one this script built from this very Dockerfile, by its **id** (the hash of what it
  holds), which it keeps in the repository's git directory (`subspace-build-image`); the name
  `subspace-build:<first 12 digits of the Dockerfile's git hash>` is for people to read. If it isn't there it is
  built, without Docker's build cache (`scripts/release-docker.sh:231,256-278`; Docker 25 or later). Only this step uses the
  network.
- **What goes in:** the commit's tree, exported with `git archive` from an empty repository the commit was copied
  into, so neither uncommitted files nor this repository's attributes and replacement refs reach the build
  (`scripts/release-docker.sh:287-298`). It goes in as a tar stream; no directory is mounted, and the container has no network, no
  capabilities and no root (`scripts/release-docker.sh:279-280,370-386`).
- **What comes out** is checked against the `SHA256SUMS` of the build (`scripts/release-docker.sh:388-398`), then
  **cross-checked**: the same export is built a second time on the machine itself, with its own toolchain, and any
  difference stops the script with nothing written (`scripts/release-docker.sh:400-429`).
  `SUBSPACE_RELEASE_CROSSCHECK` = `auto` (the script's default, and that of `deploy-next.sh`) leaves that out, saying `NOT cross-checked, the image's word
  alone: <why>`, when the machine has no toolchain `scripts/release.sh` takes, when it is another Go version than the image's, or
  when the commit's `scripts/release.sh` is not the checkout's; `require` (from v0.5.22 on the default of
  `scripts/publish.sh`, §7.3) then refuses instead; `no` never makes it.
- **The result** goes to a new directory under `dist` (default `dist/docker/<version>`); one that is there and not
  empty is refused (`scripts/release-docker.sh:242-247,431-439`). `-c` compares it with a `SHA256SUMS` made
  elsewhere, and `--compare A B` two such files.

Whoever wants to check a release needs none of this: `scripts/release.sh` with the Go version the manifest names
gives the signed bytes (§7.2).

### 7.2 v0.6.0 client hashes (informative)

v0.6.0 is the release this contract describes; `v0.5.22` (`3447d07`) is the tag before it. The
binaries were built **for this contract** from the tree of tag `v0.6.0` (`3724ec6`), with the command, flags and Go
environment of §7.1, `core.Version=v0.6.0` and Go 1.27.5 on darwin/arm64, cross-compiling the Linux targets, without the build
image. **They were not compared with a signed manifest of v0.6.0**, since none was at hand:

| Platform | SHA-256 | Size (bytes) |
|---|---|---|
| darwin/arm64 | `dc20762784b5f0accaffc78ab36d4a9c0aa4bf06430ec965f8226b4052ae93ae` | 9526642 |
| linux/amd64 | `36d7b2502dd79f172e30c703a4c80052803e4dc5555f7357c106414caf62e7a7` | 10588320 |
| linux/arm64 | `440000784ff26ff7c69dc96c05562cfbb40e08748a86c321fb1e1d343d6eb722` | 9765024 |

A signed manifest of v0.6.0 made with the same Go version should list these values, because the build is reproducible: the
same commands on the same machine, run on the trees of `v0.5.22` and `v0.5.21`, gave the three files of each signed manifest
to the byte. If a signed manifest says otherwise, it is right and this table is not. The hashes of the six binaries that a
manifest does not list (`master`, `relay`, `midway` for
linux/amd64 and linux/arm64), built in the same way, are in the README (§1). **Interop note (informative):** on a Windows
checkout with `core.autocrlf=true`, `git archive` converts the sources' line endings and the
binaries differ; archive with `git -c core.autocrlf=false archive`. The manifest is not
reproducible, because `created` is the signing time. The hashes of v0.5.22 to v0.5.16 are in §7.2 of
[`../v0.5.22/10-release-and-update.md`](../v0.5.22/10-release-and-update.md),
[`../v0.5.21/10-release-and-update.md`](../v0.5.21/10-release-and-update.md),
[`../v0.5.20/10-release-and-update.md`](../v0.5.20/10-release-and-update.md),
[`../v0.5.19/10-release-and-update.md`](../v0.5.19/10-release-and-update.md),
[`../v0.5.18/10-release-and-update.md`](../v0.5.18/10-release-and-update.md),
[`../v0.5.17/10-release-and-update.md`](../v0.5.17/10-release-and-update.md) and
[`../v0.5.16/10-release-and-update.md`](../v0.5.16/10-release-and-update.md).

The hashes of the v0.5.12 clients (old network), which the v0.6.0-next contract listed here, are in
[`../v0.6.0-next/10-release-and-update.md`](../v0.6.0-next/10-release-and-update.md) §7.2 with their manifest.

### 7.3 Publishing (informative)

`scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed] [--mesh | --instance-connect]`
(`scripts/publish.sh:1-685`). The version MUST be `vX.Y.Z`; the script refuses anything else, because the
version becomes a directory name and part of a command run on the coordinator.

**What is signed (changed in v0.5.19).** One commit, the one `HEAD` names when the script starts
(`scripts/publish.sh:149-151`), is what is built, what `releasetool` is built from and what the manifest
names. The manifest is read **once**: that text is checked (step 4), and that text, not the file, goes to the
release keys (step 6). What step 5 shows is read from the file again.

0. Refuses an environment holding exported shell functions (`BASH_FUNC_…`), then sets
   `PATH=/usr/bin:/bin:/usr/sbin:/sbin` and calls `aws`, `ykman`, `subspace` and (v0.5.19) `docker` by the
   absolute paths found once on the caller's `$PATH` (`scripts/publish.sh:109-147`). Settings
   (`scripts/publish.sh:174-203`):
   - The region is `RELEASE_REGION`, else `AWS_REGION`, else `AWS_DEFAULT_REGION`, else the region the AWS
     CLI is configured with, else the one saved in the release profile (`RELEASE_YUBIKEY_PROFILE`, default
     `subspace-release`). (changed) No region is built into the script: without one it stops with
     `publish: no AWS region: set RELEASE_REGION (or AWS_REGION) to the region of the master's stack`
     (exit status 2). `scripts/release-mfa.sh` finds its region the same way.
   - (changed) Three stacks are named: `RELEASE_STACK` (default `hyperspace`), the stack with the release
     keys and the `ReleaseRoleArn` output; `BASE_STACK` (default `subspace-base`), whose `BucketName` output
     is the artifact bucket; `MASTER_STACK` (default `subspace-master`), whose `InstanceId` output is the
     master host.
   - `MASTER_INSTANCE` has no built-in default: the default upload and `--instance-connect` read the
     `MASTER_STACK` stack's `InstanceId` output when it is unset (`scripts/publish.sh:561-565`).
   - For `--mesh`: `MASTER_NODE` (default `coordinator`) and `MASTER_SSH_USER` (default `ec2-user`, also
     the login of `--instance-connect`).
   - (v0.5.19) `SUBSPACE_RELEASE_BUILD` (`docker` or `native`) and `SUBSPACE_RELEASE_CROSSCHECK` (§7.1). (changed in
     v0.5.22) Unset, the second is `require` here (`scripts/publish.sh:196-199`): what is built in the image is
     built again with the machine's own toolchain, which must be of the image's Go version, or nothing is signed.
     `auto` and `no` let it go, and the release then rests on the word of the image and of the Docker that ran it.
     A native build has no second one.

   What the chosen upload needs (the bucket name and the instance id, or the `subspace` CLI) is looked
   up and checked before anything is built (`scripts/publish.sh:542-569`): a bucket name may hold
   `a-z`, `0-9`, `.` and `-` only, an instance id is `i-` and hex digits. Before
   building it also makes sure of the build image and, where the second build is required, of the machine's own
   toolchain (`scripts/release.sh --check-env`, which a native build runs too; `scripts/publish.sh:570-582`), so a
   missing Docker or a toolchain §7.1 refuses stops it early.
1. Refuses to run with uncommitted changes in `core`, `client`, `go.mod`, `go.sum`,
   `scripts/release.sh`, `scripts/release-docker.sh`, `scripts/releasetool` or `deploy/build`
   (`git status --porcelain` on those paths, `scripts/publish.sh:589-593`; `master`, `relay` and
   `midway` are not checked, which doesn't matter for the client
   binary, the only one signed), and when a `go.work` or `go.work.sum` exists.
   (changed in v0.5.22) It then refuses, before anything is built, a commit that is not part of the public history
   (`scripts/publish.sh:596-599`; `scripts/release-commit.sh COMMIT [vX.Y.Z]`, new): the version is all a node
   knows of what it runs, so it has to name a commit that others can read. `publish: <v> is not a release of the
   public history (above); nothing was built or signed` follows the reasons, each a line `release-commit: REFUSED:
   …`, unless
   - the commit is on the `main` branch of the remote `origin`, which is fetched first
     (`scripts/release-commit.sh:48-60`), and
   - `vX.Y.Z` is an **annotated and signed** tag, is that commit's, names itself so, and is the tag `origin` has
     (`:89-116`).

   Without a network the script says so and goes by the `main` it fetched last, and by its own copy of the tag. That
   the tag carries a signature is always checked; whose it is, only where git has a list of the keys to take
   (`gpg.ssh.allowedSignersFile`; then `git verify-tag` must pass), and elsewhere it says that nobody checked it
   (`:62-87`). `SUBSPACE_RELEASE_ANY_COMMIT=1` turns every refusal into a warning (`:118-124`). (v0.6.0) What is an ancestor of
   what is read from the commits themselves, not from the caches or grafts a local repository may have. `--signed` builds
   nothing and doesn't ask. (Up to v0.5.21 the script warned when `HEAD` was not the tagged commit, and went on.)
2. Decides who signs, before building (below).
3. Builds that commit (`scripts/publish.sh:602-625`): in the build image, into a directory of its own under
   `dist/release` (nothing else under `dist` is emptied for it); or natively with `scripts/release.sh <v>`, which empties
   `dist` first (§7.1), and after which the checkout must still be that commit without changes, else
   `publish: the checkout changed during the build; nothing was signed`. Lays out
   `dist/release/<v>/<os>-<arch>/subspace`.
4. Adds each entry of `EXTRA_BINARIES` with `releasetool add` (below), then runs `releasetool manifest
   <v> <dir> <commit>` (`scripts/publish.sh:636`; §1.2).
   Every `releasetool` run is made where the build was: in the image, from the same commit
   (`scripts/release-docker.sh --releasetool`, `scripts/release-docker.sh:300-364`), or through
   `scripts/release.sh --releasetool`, with the build's toolchain, environment and fresh cache (§7.1;
   `scripts/publish.sh:205-217`). The commit written is the one that was built, also
   where step 1 was overridden and the tag names another commit.

   (v0.5.19) **The text of the manifest is then checked on the machine itself**, with the system's own tools
   (`take_manifest`, `scripts/publish.sh:219-262`):
   - It must be, **byte for byte**, the text the script makes itself of the version, the commit, and the name, SHA-256 and
     size of every `<os>-<arch>/subspace` in the directory, in the form of §1.2; else `publish:
     <file> is not the manifest of what is in <dir>; nothing was signed`, with both texts. Two values are taken from
     the manifest: `sequence`, which must be ten digits and from which `created` and `expires` (180 days later) are
     made, and `go`, whose form alone is checked (`go1.` and then `0-9`, `a-z` and `.` only, narrower than §3
     rule 8).
   - `sequence` must lie between **15 minutes before and 1 minute after** the machine's own clock; else nothing is
     signed. It is what nodes compare (§3.2): one from a clock that is ahead would make them refuse the releases after it.

   A publisher with tools of its own SHOULD make the same two checks before it signs.
5. Runs `releasetool show` (`scripts/publish.sh:640-644`): checks every file against the manifest and prints the version
   (with the sequence and the `expires` day: `release <v> (manifest of <created>, sequence <n>,
   current until <YYYY-MM-DD>, <n> bytes)`) and each platform's SHA-256 and size, then (v0.5.18;
   `scripts/releasetool/main.go:158-165`) `built from commit <commit> with <go> (clients added from
   other builds are not)`, or `the manifest names no commit`; a manifest whose `commit` or `go`
   fails §3 rule 8 stops it with `the manifest's commit or Go version is not one`. This is what is about to be signed; nothing is signed before it is shown.
6. Runs `aws kms sign --message-type RAW` with both key aliases (`ED25519_SHA_512`, `ML_DSA_SHAKE_256`),
   base64-decoding the output into the `.sig` files. (changed in v0.5.19) The message is the text checked in
   step 4, given to the AWS CLI on its standard input (`scripts/publish.sh:264-268,419-434`); up to v0.5.18 it was
   the file, read at the time of each signature.
7. Runs `releasetool verify` (on the files in the directory, so a `manifest.json` that is not the signed text fails here).
8. Unless `--no-upload`: packs the release directory into a tarball and hands it to the master host,
   which runs `master release publish` and `master release list` (as root; with `sudo` on the two SSH
   paths). (changed) Nothing is asked of the operator after the signing step, and there are three ways:
   - **Default: bucket and Systems Manager** (`scripts/publish.sh:454-515`). With the current AWS session
     the script copies the tarball to `s3://<bucket>/artifacts/releases/<v>.tgz` and sends the master
     instance one `AWS-RunShellScript` command (`executionTimeout` 600 s). As root on the host, that command
     fetches the tarball with the instance's own role into a private temporary file, checks it against
     the SHA-256 that the publishing machine computed and wrote into the command, makes
     `/var/lib/master/incoming` (owner and group `master`, mode 0750), unpacks the tarball as user `master`
     into a `mktemp -d` directory `publish.XXXXXXXX` under it, runs `master release publish <that
     directory>/<v>` and `master release list`, and removes the file and the directory. The script
     asks for the command's status every 3 s, for at most 12 minutes, prints its output, and if it did
     not succeed fails with `publish: the master host did not publish <v> (command <id>: <status>); the
     release is signed and in dist/release/<v>, and --signed uploads it again`. Neither the bucket nor
     the AWS session is trusted with the release: the tarball is pinned by its hash, and
     `master release publish` checks both signatures and every file again (§5.2).
   - `--mesh` (`scripts/publish.sh:440-452,517-520`): one
     `subspace ssh $MASTER_SSH_USER@$MASTER_NODE` login over the mesh (a security-key touch, [09](09-ssh.md)),
     unpacked as the `master` user into a `mktemp -d` directory under `/var/lib/master/incoming`. This was
     the default upload at v0.6.0-next; it is for a master that is a mesh node (the earlier deployment).
   - `--instance-connect` is that deployment's break-glass path through EC2 Instance Connect (SSH on port 22).

   A master installed by `scripts/deploy-next.sh` is reached by the default path only (§4.3).

**Who signs.** The KMS key policies let only the deployment's release role sign, and
that role can only be assumed with MFA (`deploy/aws/hyperspace.yaml:259-421,769-793`). The role is the
`ReleaseRoleArn` output of the `RELEASE_STACK` stack, or `RELEASE_ROLE_ARN`. The script uses, in this
order: an AWS CLI profile named by `RELEASE_PROFILE` (the CLI asks for the MFA code); a YubiKey, if
profile `subspace-release` names an MFA device and an inserted key holds the OATH account (the touch that
releases the code is the go-ahead; `scripts/release-mfa.sh` sets this up once: one TOTP device on the IAM user,
its secret loaded into each YubiKey with touch required; the code reaches `aws sts
assume-role` in a private temporary file rather than on its command line, and the script warns
when the IAM user has more than one MFA device, each of which can assume the role, and
`scripts/release-mfa.sh --replace` sets up a new device and deletes the old one); the current session, if it is MFA-authenticated; and
the current identity only for a stack that has no release role yet. `--manifest-only` stops after step 5 and
prints how to sign in the AWS console; `--signed` then shows, verifies and uploads a directory signed that way (without
the check of the text in step 4, which was made before the manifest left the machine).
None of this changes the keys, the signature formats or what a verifier does (§2, §3).

**Clients built elsewhere (`EXTRA_BINARIES`).** `EXTRA_BINARIES="<os>-<arch>=<file>@<sha256> …"`
(space-separated; `scripts/publish.sh:71-79,626-635`, `scripts/releasetool/main.go:70-119`) adds a client built
from this contract in another repository to the same manifest:

- `<os>-<arch>` MUST match `^[a-z0-9]+-[a-z0-9]+$`; what follows the last `@` MUST be a SHA-256 in hex (64
  digits, either case).
- The file is copied to `<dir>/<os>-<arch>/subspace` (whatever its own name, e.g. `subspace.exe`) and hashed
  while it is copied; it is added only if the hash is the one given. (v0.5.19) `scripts/publish.sh` then hashes the
  copy once more itself (`scripts/publish.sh:631-634`). The hash is the one the file's own build
  reported, so the release role signs those bytes and no others.
- A platform already in the directory (one upstream builds) can't be replaced.
- In the manifest the entry is like any other: `os`, `arch`, `name` = `subspace`, the file's SHA-256 and size.

A third-party client that updates itself from the coordinator therefore asks for
`/api/v1/node/release/<version>/<os>-<arch>/subspace` with the `<os>-<arch>` it was added under, looks up the
manifest entry with that `os` and `arch` and `name` = `subspace`, and applies §3 unchanged. Publishing a
version again to add a platform replaces that version's manifest on the coordinator (§5.2); `created`, `expires`, `sequence` and both
signatures change, the entries of the other platforms don't.

`releasetool` (`scripts/releasetool/main.go:46-65`): `add <dir> <os>-<arch>=<file>@<sha256>`,
`manifest <version> <dir> [<commit>]` (the commit is new in v0.5.18), `show <dir>`, `verify <dir>`; `testkeys` and `testsign` are for tests only.

### 7.4 Next builds (`scripts/deploy-next.sh build`, informative)

The binaries on the coordinator, relay and gate hosts of the live next network, and the client a device
is first given, come from `scripts/deploy-next.sh build` (`scripts/deploy-next.sh:305-356`), not from §7.3:

- (new in v0.5.19) Like `publish.sh` (§7.3), `deploy-next.sh` and `release-mfa.sh` refuse an environment that holds
  exported shell functions (`BASH_FUNC_…`), with exit status 1, and take their tools from the system directories only;
  `aws`, `docker` and `ykman` are looked up on `$PATH` once (`scripts/deploy-next.sh:30-64`,
  `scripts/release-mfa.sh:50-70`).
- `VERSION` defaults to `git describe --tags --always --dirty` (`scripts/deploy-next.sh:89`): `v0.6.0`
  at the tagged commit, otherwise a build version such as `v0.5.22-10-g3724ec6` (§3.1). It may hold
  letters, digits, `.`, `_`, `+` and `-` only and not start with `.` (`scripts/deploy-next.sh:101`).
  A version ending in `-dirty`, and (new in v0.5.22) a native build of any version while git shows a change in
  what is built or in the scripts, is refused unless `ALLOW_DIRTY=1`
  (`uncommitted changes (<version>): commit them, or set ALLOW_DIRTY=1 to build what is on disk`), and
  (v0.5.19) is built natively only, since the image is given a commit, never what is on disk
  (`scripts/deploy-next.sh:312-318`). A `VERSION` that is a tag on another commit than `HEAD` gets a warning.
- (new in v0.5.22) The commit must be on `origin/main`, and a `VERSION` of the form `vX.Y.Z` needs its signed and
  pushed tag, by the same check as in §7.3 step 1 and with the same override; else `<version> is not built: its
  commit is not part of the public history (above)`. A build of what is on disk (`ALLOW_DIRTY=1`) is of no commit,
  and gets a warning instead (`scripts/deploy-next.sh:324-332`).
- (changed in v0.5.19) The build is `scripts/release-docker.sh` of the commit `HEAD` names when the command starts, into
  `dist/next/<version>/.build` (`scripts/deploy-next.sh:319-320,333-339`); with `SUBSPACE_RELEASE_BUILD=native` it is
  `scripts/release.sh "$VERSION"` with `SUBSPACE_RELEASE_DIST` naming that directory. Either way it has the command,
  environment, toolchain and cache checks of §7.1, for `linux/arm64`, `linux/amd64` and `darwin/arm64`, building `master`, `relay`,
  `subspace` and `midway` (only `subspace` for darwin). The platform directories are then moved to
  `dist/next/<version>/<os>-<arch>/`. (At v0.6.0-next this command ran the caller's own `go` with the
  caller's environment, without `-buildvcs=false` and with none of §7.1's checks.) A next build of the
  tagged commit therefore has the inputs of the release build (same command, same version string);
  with the same toolchain its `subspace` is the signed client of §7.2.
- It puts the three `deploy/next/install-*.sh` scripts and `deploy/midway.service` beside them (v0.5.19: from the
  commit that was built; a native build takes them from disk; `scripts/deploy-next.sh:344-352`) and
  writes a `SHA256SUMS` file over everything.
- Nothing is signed and no manifest is made. `push` copies the directory to the deployment's S3 bucket
  under `artifacts/<version>/`; the host install scripts fetch their binary from there and check it
  against `SHA256SUMS`. (new) What a host runs is pinned on the operator's machine, not by the bucket:
  `deploy-next.sh install-*` writes two hashes of its own build into the command it sends through
  Systems Manager, that of the install script, which the host checks before running it, and that of
  `SHA256SUMS` (`SUMS_SHA256`), which the install script checks before it trusts the file
  (`scripts/deploy-next.sh:115-139`, `deploy/next/install-master.sh:94-101`).
- Devices get their first client by hand: the operator copies `dist/next/<version>/<os>-<arch>/subspace` and runs
  `sudo ./subspace install` (`docs/deploy-next.md`, "Devices"). Once a release is published on the master
  (§4.3), an enrolled device can take it with `sudo subspace update` (§6). A client implementation of this
  contract is installed by its own means; the master offers it an update only if its publisher had its
  binary added to the manifest (`EXTRA_BINARIES`, §7.3).

---

## 8. Docs vs. code

- spec §8 describes the manifest (version, per-platform hash and size, the 180-day expiry, the sequence, the two
  signatures), `master release publish|offer`, `subspace update` with rollback, the freshness warnings and the
  2027-06-01 cutoff for manifests without expiry and sequence as this chapter does (§1–§6); §10 adds that
  publishing keeps the newest four releases and the one on offer (§5.1) and how versions are ordered (§3.1).
- (v0.5.22) The docs were changed with the scripts and agree with them: spec §10 ("Releases and scripts") has what
  `scripts/release-commit.sh` asks of a commit and of a tag (§7.3 step 1), spec §8 that `publish.sh` "requires the
  second build unless told otherwise" (§7.1), and `docs/deploy-aws.md` §4 how to have the signer of a tag checked.
  `SECURITY.md` now says who can sign a release: "Whoever controls the AWS account that holds the two keys", and
  not root on the master's host.
- (v0.5.21) spec §8 was changed with the code and agrees with it: the copy `subspace update` puts in place "is
  itself checked against the signed manifest as it is written" (§6.2 step 4), a manifest with only one of the
  expiry and the sequence is refused as malformed (§3 rule 7), and an update says when the record of the
  releases offered before can't be read or written (§3.2, §6.1 step 5). It doesn't mention the files a
  download goes through (§6.1 step 10).
- (v0.5.20) Nothing in the docs about releases changed.
- (v0.5.19) The docs were changed with the code and agree with it. spec §8 has two new paragraphs: "The same
  build in a container" (§7.1) and "Updates download the difference" (§4.2, §4.4, §5.4, §6.1), which gives the
  deltas from v0.5.17 to v0.5.18 as 522 to 606 kB where the compressed binary is 3.8 to 4.2 MB; spec §10
  says "the newest four releases" and what `scripts/publish.sh` checks in the manifest before it is signed
  (§7.3). `docs/deploy-aws.md` describes the build in the container and its settings, `docs/deploy-next.md`
  that a build needs Docker 25 or later, `docs/operations.md` that an update downloads what changed and the
  log line `release delta made` (§5.4), `docs/cost-aws.md` what an update costs in traffic. The docs name the
  header `Subspace-Delta-From` and leave the format to the comment in `core/release/delta.go`; §4.4 has it.
  None of them says what a request with `Range` gets (§4.2).
- (v0.5.18) spec §8 was changed with the code and agrees with it: the manifest carries "the git
  commit and Go toolchain the binaries were built from" (§1.1); a node "refuses a manifest with a
  lower [sequence], or with none once it has seen one", and installs an expired one with a warning
  (§3.2); a new paragraph, "A release can be checked by building it", describes the double build,
  the two fields, their not covering `EXTRA_BINARIES`, and `go.mod`'s `go` line as the oldest
  toolchain (§7.1). spec §0a now says `go 1.27.5`. One difference in wording: the spec says
  `update`, `update --check` and `doctor` "say so" when a manifest is refused as older;
  `update` and `update --check` fail with the error, and `doctor` shows it as the warning
  `release check: <error>` (`client/cmd/subspace/tools.go:316-324`).
- spec §8 says `scripts/publish.sh` "hands a signed release to the master host through the base stack's
  bucket and Systems Manager" and calls `--mesh` and `--instance-connect` "the upload paths of the earlier
  deployment"; `docs/deploy-next.md` ("Not done yet") says client releases "are still signed with the KMS
  keys of the earlier AWS stack (`deploy/aws/`), not on the master", and its "Devices" section has operators
  give a device its client with `sudo ./subspace install`. All of this agrees with the code (§4.3, §7.3,
  §7.4). `docs/plan.md` lists signing on the master as not built.
- spec §8 lists `relay update` and `midway update` as planned. At `3724ec6` only the `subspace` client is in
  the manifest and the file endpoint serves no other name (`master/coord/release.go:249`);
  `scripts/release.sh` (and `scripts/deploy-next.sh build` through it) builds `relay` and `midway` for
  deployment by hand.
- `scripts/release.sh`'s header named a script `scripts/release-macos.sh` that doesn't exist; since v0.6.0 it says that
  signing and notarization are planned (`scripts/release.sh:7`). spec §1a ("macOS release
  signing (planned)") says there is no Developer ID or notarization pipeline.
- spec §8: "serves files only to enrolled nodes". This holds: node mTLS is required. Note, however, that
  non-strict nodes and relays are also served (§4).
- spec §1a (privileges) lists `update` as root-only and `update --check` as allowed to the CLI group; the daemon
  enforces exactly this split on the `release` socket command (§6.1).

## 9. Open questions

- Relays, midway and the master have no signed self-update path in v0.6.0. Whether a future manifest will list `relay`
  binaries is undecided; the file endpoint hard-codes `name == "subspace"`.
- The manifest has one entry per `os`/`arch` and one binary name, so two different clients for the same
  platform (for example two Windows builds) can't be in one release.
- Nothing in the release flow checks that the coordinator can serve the clients it offers a release to
  (§6.2 interop note); a manifest has no field for a minimum coordinator version, nor for the network
  generation. Releases of the old network (up to v0.5.14) and of this one (from v0.5.15) are signed by
  the same keys, share the `v0.5.x` numbering and differ only in their version numbers, so each side
  takes the other's release for an upgrade or a downgrade by its number alone: a master of this line that
  is given an old-network release with a higher number than its nodes' builds would hand it out as an
  upgrade (§4.3), and an old-network coordinator that is given v0.5.15 or later does the same (§6.3).
- How releases are published for the next network is settled since v0.5.16: a tag on `main` (required by the script since v0.5.22, §7.3 step 1), built with
  §7.1, signed with the KMS keys of the earlier stack and uploaded through the bucket and Systems Manager
  (§7.3). Still open: release keys of the next deployment's own (§2), and signing on the master (spec §8,
  planned).
- The freshness warnings and refusals (§3.2) are shown only when someone runs `subspace update` or `subspace
  doctor`; nothing checks them on a schedule, so a node nobody looks at does not notice withheld
  releases. Nothing re-signs a manifest before its `expires` either: keeping releases current is
  the publisher's job.
- The remembered sequence is per node and raised by `subspace update --check` too; a node that
  was once offered a manifest of a later sequence (another coordinator, a test deployment) refuses
  every later offer (v0.5.18; it warned before) until a manifest of a sequence at least as high
  arrives. Only removing `release-sequence` resets it, and nothing but the state directory's
  permissions protects that file: whoever can remove it can make the node take an older signed
  manifest again, within the version order of §3.1. A damaged file is reported (§6.1 step 5); a missing one
  can't be told from a node's first offer.
- `commit` and `go` (§1.1) are statements by the publisher, signed like the rest: nothing in a
  client checks them against the binary, and the rebuild that would is left to whoever wants to
  do it. They say nothing about a client added with `EXTRA_BINARIES`, and the manifest has no
  field that says which entries they cover.
