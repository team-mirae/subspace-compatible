<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 10. Signed releases and client self-update

Release: **v0.5.18** (upstream commit `531a0a2`, tag `v0.5.18`, branch `main`). Citations are `path:LINE`
relative to commit `531a0a2` (tag `v0.5.18`).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). The manifest has two new optional, signed fields, `commit` and `go` (§1.1), whose form `Verify` checks (§3 rule 8). A manifest with a lower `sequence` than one the node was offered before, or with none once the node has seen one, is **refused** (`ErrOlder`), where v0.5.17 warned (§3.2). `ReleaseInfo` has a new field `sequence`, which the CLI's own check uses (§6.1, §6.2), and `subspace update` prints the commit and toolchain of the release it installs (§6.2 step 3). `scripts/release.sh` builds everything twice and refuses a toolchain older than `go.mod`'s `go` line, now `go 1.27.5`; `releasetool manifest` takes the commit (§7.1, §7.3). v0.5.18 is a signed release (2026-12-21): the worked example and test vector (§1.2, §3), what a node is offered (§4.3, §6.3) and the client hashes (§7.2) are its.

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). v0.5.17 is a signed release (2026-12-17), the worked example and test vector here (§1.2, §3); `release.Since` is new and used by the version gates outside the update decision, which still uses `Order` (§3.1); what the live network serves and what a node is offered (§4.3, §6.3); client hashes (§7.2).

Changes since v0.6.0-next in this chapter, as written for v0.5.16 (what v0.5.17 and v0.5.18 changed
since is in the two paragraphs above). At v0.5.16 `core/release`, `master/coord/release.go`, `scripts/releasetool`
and the update code of the client (`client/daemon/update.go`, `client/cmd/subspace/update.go`) were
byte-identical to the v0.6.0-next commit: the manifest format, the keys, the verification rules, the
version order, the two node endpoints and the update flow did not change. What changed is around them:

- **This line is released (§3.1, §4.3, §7.2).** The commit is tagged `v0.5.16` (the tag before it is
  `v0.5.15` = `519639f`), and v0.5.16 was built, signed and published as a release on 2026-12-12, for
  `subspace` on `darwin/arm64`, `linux/amd64` and `linux/arm64`. Its signed manifest is the worked
  example of §1.2 and the test vector of §3. A release build reports the **release version** `v0.5.16`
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

The compiled-in release keys, the signature schemes, the version ordering and the two node endpoints
are **unchanged from v0.5.12**; the manifest format and the verification rules were too up to v0.5.17,
and v0.5.18 adds two optional fields and one refusal to them (above). At v0.5.16 `core/release` differed from v0.5.12 only in a comment in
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

`release.Manifest` (`core/release/release.go:28-131`):

| JSON | Type | Meaning |
|---|---|---|
| `version` | string | `vX.Y.Z`, matching `^v(\d+)\.(\d+)\.(\d+)$` (ASCII digits) |
| `created` | time | RFC 3339. The tool writes UTC truncated to whole seconds, e.g. `2026-11-20T03:04:05Z`. |
| `expires` | time | Omitted when zero (`omitzero`). RFC 3339. When the manifest stops counting as the current release (§3.2). The tool writes `created` + 180 days (`DefaultManifestLife`, `core/release/release.go:81-83`). If present it MUST be after `created` (§3 rule 7). |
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

**`commit` and `go` (new in v0.5.18; `core/release/release.go:42-80`).** They are signed with the
rest and say what to build in order to check a release: the build gives the same bytes every time
(§7.1), so anyone can build that commit with that toolchain and compare the result with the hashes
in `files`. They do not cover a client added from another build (`EXTRA_BINARIES`, §7.3). Nothing
acts on them: the upstream client checks their form (§3 rule 8) and prints them (§6.2 step 3; so
does `releasetool show`, §7.3). Every manifest signed before v0.5.18 has neither, and a manifest
without them stays valid: a verifier MUST NOT require them. A verifier older than v0.5.18 ignores
them as unknown fields; since the signatures cover the exact bytes, it accepts a manifest that
carries them (checked: the v0.5.18 manifest of §1.2 passes `release.Verify` of tag `v0.5.17`).

A manifest without `expires` or without `sequence` (zero) is an **old-format** manifest: every
manifest signed before v0.5.11 (an old-network release) is one. Both fields are signed with the rest; neither is checked
against the clock by `Verify`, only by the client's freshness check (§3.2).

### 1.2 Bytes that are signed

- The signatures cover the **exact bytes** of `manifest.json`. There is no canonicalization: verifiers MUST
  verify over the received bytes and parse only after both signatures pass.
- The manifest MUST be 1–4096 bytes (`MaxManifest = 4096`, the AWS KMS `RAW` message limit;
  `core/release/release.go:147-148`).

`releasetool manifest <version> <dir> [<commit>]` writes the manifest as follows (`scripts/releasetool/main.go:169-221`; the third argument is new in v0.5.18, the rest unchanged since v0.5.11):

- Encoding is Go `json.Marshal` output: compact, no whitespace, no trailing newline. Field order is as in the tables
  above.
- `files` are in directory-name order (`os.ReadDir` sorts). Only directories named `<os>-<arch>` that contain a
  `subspace` file are included.
- `expires` and `sequence` are set from one reading of the clock: `created` = now (UTC, whole seconds),
  `expires` = `created` + 180 days, `sequence` = `created` in Unix seconds. A manifest signed again
  (for example to add a platform, §7.3) gets a new `created`, `expires` and `sequence`.
- (v0.5.18) `commit` is the tool's third argument, when there is one: `scripts/publish.sh` passes
  `git rev-parse HEAD` (§7.3). It MUST be a full commit id (§3 rule 8), else the tool stops with
  `"<argument>" is not a full commit id (git rev-parse HEAD)`. `go` is then the version of the
  toolchain the tool itself runs under (`runtime.Version()`), which is the one that built the
  binaries, since the tool runs through `scripts/release.sh --releasetool` (§7.1); a toolchain
  whose name is not of the form of §3 rule 8 (a development build of Go) is refused with
  `this toolchain calls itself "<name>", which is no Go release: a release is built with one`.
  Without the third argument neither field is written.
- The tool refuses to write a manifest larger than `MaxManifest` (the v0.5.18 manifest below uses 606 bytes for
  three platforms).

An example: the signed v0.5.18 manifest, the release this contract describes (exact bytes, 606 of
them, no trailing newline, with both signatures, in [`vectors/release/`](vectors/release/)); its `sequence`
1797864636 is 2026-12-21T14:50:36Z, its `created`, and its `expires` is 180 days after that. Its
`commit` is the commit of tag `v0.5.18` and its `go` the toolchain of §7.2. It lists the
three client binaries built from tag `v0.5.18` (§7.2); `Verify` at `531a0a2` accepts it with the keys of §2 (§3, test vector).
The v0.5.17 and v0.5.16 manifests, signed under the same keys and without the two new fields, are in
[`../v0.5.17/vectors/release/`](../v0.5.17/vectors/release/) and [`../v0.5.16/vectors/release/`](../v0.5.16/vectors/release/).

```json
{"version":"v0.5.18","created":"2026-12-21T14:50:36Z","expires":"2027-06-19T14:50:36Z","sequence":1797864636,"commit":"531a0a23d8197ffaf2ec533e1a97e8ba36f1a7be","go":"go1.27.5","files":[{"os":"darwin","arch":"arm64","name":"subspace","sha256":"fe78be10f08076425f0d0739bb8e62159938b37bd324db4416ab401c5f489d36","size":9239202},{"os":"linux","arch":"amd64","name":"subspace","sha256":"2e3af289ded864324d7584d3d5db408c2413f78264118b125348271ad9f102a1","size":10158240},{"os":"linux","arch":"arm64","name":"subspace","sha256":"6bd7235b9f21ee6fb7f2be45a894b5afc347a83625c0d6a9463c607427ad7048","size":9371808}]}
```

### 1.3 Signed bundle

`release.Signed` (`core/release/release.go:133-138`) is how a manifest and its signatures travel together. Each field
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

Source: `scripts/publish.sh:171-174,565-566`, `core/release/release_test.go:259-292`.

The production keys are compiled in as SubjectPublicKeyInfo DER, in base64 (`core/release/keys.go:16-19`). Each was
generated in, and is held by, AWS KMS, under the key aliases `alias/subspace-release-ed25519` and
`alias/subspace-release-mldsa65`. The keys are the same as in every release since v0.2.0, and v0.5.18 keeps them:
`core/release/keys.go` is byte-identical at `fded081`, `2b5e305`, `8b04653`, `3819414` and `531a0a2`, and the v0.5.16, v0.5.17 and v0.5.18 manifests are signed
with them (the KMS keys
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
(`core/release/release.go:156-173`). Production binaries leave `testKeys` empty.

---

## 3. Verification rules (normative)

`release.Verify(signed, keys)` (`core/release/release.go:175-215`). Every party that accepts a release (client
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
7. If `expires` is present (non-zero), it MUST be after `created`, else reject
   (`release: malformed manifest`; `core/release/release.go:203-205`). An absent `expires` or a
   zero `sequence` passes `Verify`; what a client does with such a manifest is §3.2.

8. (new in v0.5.18) `commit`, if present, MUST be 40 or 64 characters long, each of them `0-9` or
   `a-f`; `go`, if present, MUST be at most 32 characters long, begin with `go1.` and hold only
   `0-9`, `a-z`, `.`, `-` and `+`; else reject (`release: malformed manifest`;
   `ValidProvenance`, `core/release/release.go:53-80,206-208`). Either may be absent. Both are
   shown to the user, so nothing else is taken. (Upstream applies rule 7 and this rule before
   rule 6; all three give the same error.) A verifier built from an earlier contract applies no
   such rule and ignores both fields (§1.1).

   An empty `files` list passes `Verify`, but the coordinator refuses to publish it (§5).

**Binary check** (`File.Check`, `core/release/release.go:227-238`): read at most `size+1` bytes. The byte count MUST
equal `size`, and the lowercase hex SHA-256 MUST equal `sha256` (exact string compare).

**Interop note:** the hash comparison is a case-sensitive string compare. A manifest with uppercase hex passes
`Verify` (length 64) but never matches any binary.

**Test vector:** [`vectors/release/`](vectors/release/) holds the signed v0.5.18 manifest (`manifest.json`,
606 bytes) and
both raw signatures (`manifest.sig.ed25519`, 64 bytes; `manifest.sig.mldsa65`, 3309 bytes), byte for byte
as `scripts/publish.sh v0.5.18` signed them on 2026-12-21 (the release directory of §7.3 step 3;
the live coordinator was not asked for this contract). With the
compiled-in keys of §2 both signatures MUST verify, and a verifier MUST reject the bundle after
any single bit of either signature or of the manifest is flipped. (Checked for this contract
with upstream `release.Verify` and the compiled-in keys (`release.Trusted()`) at tag `v0.5.18`: the bundle
verifies; `Freshness` on 2026-12-21 gives
no warning with `lastSeq` 0 or 1797864636 and `ErrOlder` with `lastSeq` 1797864637 (§3.2); each of the
31,832 single-bit flips (4,848 in the manifest, 512 and 26,472 in the two
signatures) is rejected, either signature without the
other is rejected, the manifest with a newline appended is rejected, and `File.Check` passes for the
three binaries rebuilt from the tag, §7.2. The v0.5.17 and v0.5.16 manifests verify too, and
`Freshness` refuses each of them with `ErrOlder` when `lastSeq` is 1797864636.)

SHA-256 of the three files:

| File | Bytes | SHA-256 |
|---|---|---|
| `manifest.json` | 606 | `5f161b95ca17854cd40fb981827f5f467eb0e4551d1ee9370996c418e1a32b4d` |
| `manifest.sig.ed25519` | 64 | `5caefc1293d2aa4b8beb8cbdc2f6b617a6ca13d1d10544692291e2ba45fc3c8b` |
| `manifest.sig.mldsa65` | 3309 | `85279c779ae1e496fabf5e7278155f29013ba52124757070b37a7f7154112829` |

Rule 8 on its own (`release.ValidProvenance(commit, go)` at the tag): `("", "")`,
`("531a0a23d8197ffaf2ec533e1a97e8ba36f1a7be", "go1.27.5")` and `("", "go1.27.5+experiment")` are
valid; `("531a0a2", "go1.27.5")` (a short id), the 40 digits in upper case, `go1.27.5-X:foo` (a
colon), `devel go1.28` and `go2.0` are not.

The signed v0.5.12 manifest (old network), the vector of the v0.6.0-next contract, still verifies with
the same keys; it is in [`../v0.6.0-next/vectors/release/`](../v0.6.0-next/vectors/release/).

**Platform lookup** (`Manifest.Find`): first entry with `name == "subspace"`, `os == runtime.GOOS` and
`arch == runtime.GOARCH`.

### 3.1 Version comparison

`core/release/release.go:242-355`. There are two kinds of version string:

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

Vectors (`core/release/release_test.go:182-205`); where `Order` gives a result it is the same:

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
(`core/release/release_test.go:212-223`).

**Builds of this line.** Every build script links its version into `core.Version` with the same `-X`
flag (§7.1) and, where it is given none, takes what `git describe --tags --always --dirty` prints
(`scripts/release.sh:171`, `scripts/deploy-next.sh:48`):

- `scripts/publish.sh vX.Y.Z` passes its argument on, so a signed release reports the **release
  version** itself: the v0.5.18 clients of §7.2 report `v0.5.18`. The script only warns when `HEAD`
  is not the commit the tag names (§7.3): the version of a signed binary is what its publisher typed.
- `scripts/release.sh` without an argument and `scripts/deploy-next.sh build` without `VERSION` report
  what `git describe` prints. At the tagged commit `531a0a2` with an unmodified tree that is `v0.5.18`
  too, the string a release reports. `N` commits after the tag it is `v0.5.18-N-g<hash>` (before the
  tag was made, the same commit described itself as `v0.5.17-65-g531a0a2`), and from a
  modified tree it ends in `-dirty` (`deploy-next.sh build` refuses such a version unless
  `ALLOW_DIRTY=1`, §7.4). Before the tags it was `v0.5.14-N-g<hash>`: `v0.5.14-16-gfded081` at the
  commit of the v0.6.0-next contract, `v0.5.14-38-g83679e0` at `83679e0` (an untagged commit of
  the hardening round that came before the tag `v0.5.15`).
- `v0.5.15` and `v0.5.16` are lightweight tags; `v0.5.17` (tagged 2026-12-17T11:40:08Z),
  `v0.5.18` (tagged 2026-12-21T14:40:18Z) and
  `v0.5.14` and older are annotated. Without `--tags`, `git describe` at `8b04653` prints
  `v0.5.14-41-g8b04653`, which orders below `v0.5.15`; at `531a0a2` it prints `v0.5.18`.
- A build from a tree with no tag reachable reports a bare commit hash (`--always`); one built
  without the `-X` flag, or where `git describe` fails, reports `dev`. Neither can be ordered.

How the release `v0.5.18` compares with what a node may be running (`release.Order("v0.5.18", running)`
and `release.Compare`; recomputed with the tag's code):

| running | `Order` | `Compare` | v0.5.18 is, for `subspace update` (§6) |
|---|---|---|---|
| `v0.5.12`, `v0.5.14` (releases of the old network) | 1 | 1 | an upgrade by the order (§6.3) |
| `v0.5.14-16-gfded081`, `v0.5.14-38-g83679e0`, `v0.5.15`, `v0.5.16`, `v0.5.17` | 1 | 1 | an upgrade |
| `v0.5.17-65-g531a0a2`, `v0.5.17-dirty` | 1 | 1 | an upgrade |
| `v0.5.18` | 0 | 0 | the running version |
| `v0.5.18-dirty`, `v0.5.18-1-gabcdef0` | −1 | −1 | older than the running build: refused |
| `v0.5.19`, `v0.6.0` | −1 | −1 | older: refused |
| `dev`, `531a0a2`, (empty) | `ErrUnordered` | 1 | not comparable: refused unless `-allow-dev-update` |

So `v0.5.14` and every older release are downgrades for every build of this line (§4.3), and
`v0.5.18` is an upgrade for every build of this line made before its tag.

**Release or build, elsewhere (changed in v0.5.17).** Other code asks whether a reported version
is "a release from `vX.Y.Z` on". From v0.5.17 the test is `release.Since(v, since)`, i.e.
`Order(v, since) ≥ 0` without an error (`core/release/release.go:326-335`; used by
`versionSince`, `master/coord/netmap.go:385-389`, and `peerSince`,
`client/daemon/apply.go:95-103`): a release at or after `since`, or a **build made after one**
(`v0.5.16-1-g<hash>`, `v0.5.16-dirty`), passes; `dev`, an empty string and anything else `Order`
can't place does not. Up to v0.5.16 the test was `ParseVersion` first, then `Compare`, which only
a release passed, so a build made after a tag passed none of these tests although it orders
above the tag: a node running an untagged build was sent neither punch calls nor the v0.5.8
forms by its peers, and was given neither cap by the coordinator (peer capabilities:
[00 §9.2](00-overview.md), [04](04-netmap-and-policy.md); see 07, punch calls). The update
decision (§6) did not change: it still uses `Order`. A client not built from upstream that
reports `v0.5.18`, or a build version placed at or after a release, is taken to do what that
release does ([00 §9.2](00-overview.md)). Vectors (`core/release/release_test.go:236-249`),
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
(`core/release/release.go:89-122`), where `lastSeq` is the highest `sequence` this node was
offered before (0: none known):

1. **Old format** (`expires` absent or `sequence` 0):
   - (new in v0.5.18) `lastSeq` ≠ 0: **refused** with the error `release: an older release than
     this node was offered before: the offered <v> has no sequence (signed before v0.5.11), and
     this node was offered sequence <last>; not installing` (`ErrOlder`,
     `core/release/release.go:89-91,103-108`). Every manifest with a sequence was signed after
     every one without.
   - otherwise, before `LegacyManifestCutoff` = **2027-06-01T00:00:00Z** (`core/release/release.go:85-87`):
     accepted, with the warning `the manifest of <v> has no expiry or sequence (signed before
     v0.5.11); accepted until 2027-06-01`. Nothing else is checked.
   - from then on: **refused** with the error `release: the manifest of <v> has no expiry or
     sequence, and such manifests are not accepted after 2027-06-01`.
2. Otherwise:
   - `lastSeq` ≠ 0 and `sequence` < `lastSeq`: **refused** (changed in v0.5.18) with the error
     `release: an older release than this node was offered before: the offered <v> has sequence
     <s>, and this node was offered sequence <last>; not installing (whoever serves releases may
     be rolling nodes back)` (`ErrOlder`, `core/release/release.go:118-120`). An equal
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
- A publisher MUST make `sequence` grow with every manifest it signs, and SHOULD set `expires`
  so that a new manifest (for the same release if need be) is signed before it passes; past it
  every client that is offered the manifest warns.
- The coordinator checks neither field (it publishes and offers whatever passes §3), so it will
  offer an old-format or expired manifest; clients judge it.

**Interop note:** a release published with an old-format manifest (re-publishing v0.5.10 or
earlier) can't be installed or even checked (`subspace update --check` fails) from 2027-06-01,
and from v0.5.18 on by no node that has been offered a manifest with a sequence.

**Interop note (an offer taken back; v0.5.18).** `master release offer <older version>` (§5.3)
and publishing an older release again without signing it anew put a manifest with a lower
`sequence` on offer. Every v0.5.18 node that was offered the newer manifest, by `subspace update
--check` as much as by an update, then fails both `update` and `update --check` with the
`ErrOlder` text, until a manifest with a sequence at least as high is on offer again. A release
is taken back by signing a new manifest (a new `sequence`), not by pointing at an old one. The
remembered sequence is the node's, not the coordinator's: a node that was once offered a later
manifest by another coordinator (a test deployment) refuses the lower ones of its own until
`<StateDir>/release-sequence` is removed (§9).

---

## 4. Node endpoints (normative)

Both are registered with node mTLS auth (`master/coord/nodeapi.go:42,45`). Unlike most node endpoints, **neither
checks `strict` identity**: any node whose certificate is current may fetch, including a node awaiting renewal, and
including relay nodes.

Both are rate limited per node id (`master/coord/limits.go:83-84`, `master/coord/nodeapi.go:165-171`,
`master/coord/limits.go:310-323`), with a token bucket of `burst` calls and one more per `every`, kept in
memory:

| Endpoint | Burst | One more per |
|---|---|---|
| `POST /api/v1/node/release` | 10 | 1 min |
| `GET /api/v1/node/release/…` | 6 | 30 min (each range request counts) |

Over the limit the answer is 429 with `Retry-After: <seconds>` and `{"error":"too many requests; try again in <n>s"}`;
the request is not processed. A client SHOULD make one manifest request and one file request per update
attempt and MUST NOT retry a 429 before `Retry-After`.

### 4.1 `POST /api/v1/node/release`

- **Request body:** ignored. The client sends `{}`.
- **Processing:** the coordinator reads `<ReleaseDir>/current` and answers with that version's three files
  (`master/coord/release.go:313-347`, `master/coord/release.go:392-405`). It runs `release.Verify`
  once per published manifest rather than on every request: the verified bundle is cached in memory, keyed by
  the version and the size and modification time of its `manifest.json`, and a request whose `current` version
  and manifest file match the cache is answered from it. A failed verification is not cached. A coordinator
  MUST NOT serve a manifest it has not verified with the compiled-in keys.

| Status | Body |
|---|---|
| 200 | `{"signed":{"manifest":"<b64>","sig_ed25519":"<b64>","sig_mldsa65":"<b64>"}}` (`api.ReleaseResponse`, `core/api/api.go:892-896`) |
| 401 | node auth errors |
| 421 | only with `-node-api-mesh-only`, when not reached under the mesh TLS name ([01 §5.1](01-pki.md)) |
| 429 | rate limited (above) |
| 404 | `{"error":"no release published"}`: no `current` file |
| 500 | `{"error":"the published release doesn't verify"}`: any other failure (bad `current`, missing files, verification failure) |

### 4.2 `GET /api/v1/node/release/{version}/{platform}/{name}`

Source: `master/coord/release.go:407-443`.

The path segments:

- `version` MUST match `vX.Y.Z`.
- `platform` MUST match `^[a-z0-9]+-[a-z0-9]+$` and has the form `<os>-<arch>`.
- `name` MUST be exactly `subspace`.

The coordinator serves `<ReleaseDir>/<version>/<platform>/subspace` for **any** published version still on disk
(§5.1; old versions are removed), not only the current one. `platform` is not limited to the
platforms upstream builds: an externally built client is fetched as, for example,
`…/release/<version>/windows-amd64/subspace` (§7.3). The v0.5.18 release, like v0.5.16 and v0.5.17, holds `darwin-arm64`,
`linux-amd64` and `linux-arm64` only (§1.2).

Every answer that reaches the file lookup carries `Vary: Accept-Encoding`.

**Compressed.** If the request's `Accept-Encoding` lists `gzip` (compared without case; not with a
q-value written `0`, `0.0`, `0.00` or `0.000`), the request has **no `Range` header**, and the release was
published with its gzip copy (a regular file `<platform>/subspace.gz` exists beside the binary, §5.2), the coordinator
answers 200 with `Content-Type: application/octet-stream`, `Content-Encoding: gzip`, `Content-Length` = the size
of the gzip copy, and the gzip copy as the body. This answer carries no `Last-Modified` and ignores conditional
headers. The body decodes to exactly the bytes the manifest signs; `size` and `sha256` in the manifest are those
of the **decoded** file.

- A client MAY ask for gzip. A client that sends `Accept-Encoding: gzip` (or whose HTTP library adds it) MUST
  decode the body before the binary check of §3, and MUST bound the decoded size (upstream: 256 MiB, §6.1), not
  only the bytes received.
- A client that does not ask, or sends `Range`, gets the plain file as before.

**Plain.** Otherwise the file is served with Go `http.ServeContent`, so these work:

- `Range`,
- `If-Modified-Since` and `Last-Modified`,
- `Content-Length`,
- `HEAD`, because Go's `GET` pattern also matches HEAD.

| Status | Body |
|---|---|
| 200 / 206 | `Content-Type: application/octet-stream`, the binary (gzip-encoded as above when asked for) |
| 401 | node auth errors (JSON) |
| 421 | as in §4.1 |
| 429 | rate limited (above) |
| 404 | `{"error":"no such release file"}`: bad segment, missing file, or not a regular file |

**Interop note:** the upstream client asks for gzip without saying so: Go's HTTP transport adds
`Accept-Encoding: gzip` and decodes transparently when the caller sets no such header, so it downloads the
compressed copy.

### 4.3 What the live next network serves

**Before a release is published.** Nothing in the deployment scripts publishes a release:
`scripts/deploy-next.sh` and
`deploy/next/install-master.sh` build, copy and install binaries but never run `master release publish`
(§7.4), and a new network's store starts with no `<ReleaseDir>` at all. A node on a network whose
operator has published nothing (the live next network up to 2026-12-12, and any new network) therefore gets:

- `POST /api/v1/node/release`: **404** `{"error":"no release published"}`, and `subspace update` /
  `update --check` fail with the daemon's error `coordinator: coordinator: no release published (HTTP 404)`
  (sic: `FetchRelease` prefixes `coordinator: ` to the control client's `HTTPError`, whose text starts with
  it too; `client/daemon/update.go:83-89`);
- `GET /api/v1/node/release/…`: **404** `{"error":"no such release file"}` for every path.

**Since v0.5.16.** v0.5.16 is the first release published on the live next network (2026-12-12);
v0.5.17 replaced it as the current release on 2026-12-17, and v0.5.18 was signed on 2026-12-21
(`created` of each manifest), published
the same way: `scripts/publish.sh v0.5.18` builds and signs it and has the master host run
`master release publish` (§5.2, §7.3). For this contract neither endpoint of the live network was
asked: the bundle of [`vectors/release/`](vectors/release/) is the publisher's signed release
directory (§3). A master on which v0.5.18 is published behaves as in
§4.1–§4.2 with this content:

- `POST /api/v1/node/release`: **200** with the bundle of [`vectors/release/`](vectors/release/):
  `manifest` is the standard base64 of the 606 bytes of §1.2, `sig_ed25519` and `sig_mldsa65` those of
  the two signature files (§1.3);
- `GET /api/v1/node/release/v0.5.18/<platform>/subspace` for `darwin-arm64`, `linux-amd64` and
  `linux-arm64`: **200** (or 206) with the binary of §7.2, gzip-encoded for a client that accepts it
  (§4.2); **404** `{"error":"no such release file"}` for every other platform, and for every version
  that was not published on that master or was removed since (§5.1).

Then:

- the release keys are the old network's (§2), so whatever the release role signed verifies, the
  manifests of v0.5.14 and older too;
- a node of this line runs a release (`v0.5.15` … `v0.5.18`) or a build version such as
  `v0.5.14-38-g83679e0` (§3.1), so a release of `v0.5.14` or lower is refused as a downgrade
  (`running v0.5.14-38-g83679e0 is newer than the offered v0.5.14; not downgrading`, §6.2 step 1),
  `v0.5.18` is an upgrade for every build made before its tag, and a node that runs `v0.5.18` is
  told `already up to date: v0.5.18` (§6.3). From v0.5.18 on a node also refuses any manifest
  signed before one it was offered already, whatever its version (§3.2), which keeps out every
  old-network manifest once the node has seen a release of this line. **No release holds a Windows build** (`windows-amd64`):
  a client for Windows is told it is offered `v0.5.18` by `update --check`, and `update` fails with
  `release v0.5.18 has no build for windows/amd64` (§6.1 step 8).
  A client of this contract MUST NOT rely on the version order alone to keep out old-network binaries:
  nothing in the manifest says which network a binary is for (§9), and a release of the old network
  numbered above the node's own version would be an upgrade by the order;
- `scripts/publish.sh` delivers to a master installed by `scripts/deploy-next.sh` by its default path,
  through the deployment's bucket and AWS Systems Manager (§7.3). Its `--mesh` and
  `--instance-connect` paths (mesh SSH to a coordinator that is a mesh node, EC2 Instance Connect on
  port 22) don't exist for next hosts, which take shells through SSM only and whose master is not
  enrolled as a node (§8).

---

## 5. Coordinator release store and `release publish`

Source: `master/coord/release.go:24-390`, `master/hostctl/commands.go:822-859`.

### 5.1 Layout

`ReleaseDir = <data>/releases` (`master/cmd/master/main.go:268`):

```
<ReleaseDir>/current                      "vX.Y.Z\n" (whitespace-trimmed when read)
<ReleaseDir>/<vX.Y.Z>/manifest.json
<ReleaseDir>/<vX.Y.Z>/manifest.sig.ed25519
<ReleaseDir>/<vX.Y.Z>/manifest.sig.mldsa65
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace.gz   gzip copy, served to clients that accept it (§4.2)
```

**Retention (`master/coord/release.go:211-233`).** After each successful `release publish` the
coordinator removes published versions beyond the newest three (`releasesKept = 3`, in version order), never
the current one. A removed version can no longer be offered or downloaded. A version directory without the
`.gz` copy is served plain.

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
   (`master/coord/release.go:151-209,238-271`).
6. Replace `<ReleaseDir>/<version>` by renaming.
7. Write `current` atomically (through a `CreateTemp` file `.current.tmp-<random>`,
   mode 0644, then rename).
8. Remove old versions (§5.1).

Source: `master/coord/release.go:73-147,286-311`. The coordinator does not look at `expires` or
`sequence` (§3.2).

Publishing a version that is already published replaces it (step 6), manifest included: this is how a platform
is added to a release (§7.3). Nodes already running that version are not offered it again (§6.2 step 1).

On success it prints `published <version> (<os>/<arch>, …); nodes are now offered it`.

### 5.3 Other commands

- `master release offer <version>`: re-verifies the stored manifest and points `current` at it. This can
  "roll back" the offer, but clients never install a lower version (§6), and from v0.5.18 a node
  that was offered the newer manifest refuses the older one altogether, for `update --check` too
  (§3.2). Only versions still on disk can be
  offered (§5.1). It prints `nodes are now offered <version>`.
- `master release list`: prints the versions newest first and marks the current one.

---

## 6. Client update flow

There is **no automatic update** in v0.5.18. Updates happen only when a user runs `subspace update`.

### 6.1 Daemon side: socket command `release`

The CLI sends `{"cmd":"release","name":"check"}` (manifest only) or `{"cmd":"release"}` (manifest plus staged
binary). The daemon extends its socket deadline to `LongCallTimeout = 6 min` for this command
(`client/daemon/socket.go:406`, `client/daemon/socket.go:248-249`).

**Authorization** (`client/daemon/socket.go:93-150`): the daemon reads the caller's uid from the socket's
peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS). `release` with `name` `check` is allowed to
any caller that can open the CLI socket (root and the `subspace` / `admin` group); `release` without it (staging a
binary) and `reexec` need a caller whose uid is 0 or the daemon's own effective uid. Others get the response
`{"error":"this command needs root (run it with sudo)"}`. The gate-only socket answers neither.

`FetchRelease` (`client/daemon/update.go:68-145`):

1. Needs the tunnel session. If there is none, the error is `the tunnel is down (subspace up)`.
2. Loads the keys with `release.Trusted()`.
3. Uses a 5-min context.
4. Fetches with `POST /api/v1/node/release` over the session's coordinator client, which authenticates
   the coordinator by the pinned mesh root under the name `master.<mesh_domain>` ([01 §5.1](01-pki.md)).
   The client's sockets are made with `bypass.Control` (`client/control/control.go:134`): while an exit
   node is in use they are bound to the physical interface, so the fetch and the download (step 9) don't
   go through the exit ([05 §12](05-datapath.md)).
5. Runs `release.Verify`. Then checks freshness (§3.2; `client/daemon/update.go:41-63,95-98`): reads `lastSeq` from
   `<StateDir>/release-sequence` (decimal text; missing or unreadable counts as 0), runs
   `Freshness(now, lastSeq)` and fails the call with its error, for `check` too: an old-format
   manifest from 2027-06-01, and (v0.5.18) a manifest with a lower sequence than `lastSeq`, or with
   none when `lastSeq` is not 0 (`ErrOlder`). A refused manifest leaves the remembered sequence as
   it is. If the manifest's `sequence` is higher than `lastSeq` it writes the
   new value (decimal + `\n`, mode 0644, through `release-sequence.tmp` and a rename; a write
   failure is ignored). This happens for `check` too and before any version comparison, so a
   manifest that is then refused as a downgrade still raises the remembered sequence.
6. If `check`, returns `{"running":<core.Version>,"offered":<m.version>,"signed":{…}}`, with
   `"dev_update":true` if the daemon was started with `-allow-dev-update`, `"warnings":[…]`
   when step 5 gave any, and (v0.5.18) `"sequence":<n>`, the higher of `lastSeq` and this
   manifest's `sequence` (left out when 0). No version comparison is made here; the CLI makes it (§6.2 step 1).
7. Otherwise refuses a manifest that is not an upgrade (`CheckUpgrade` with `allowSame` = true, so the same
   version may be staged for `--force`; `client/daemon/update.go:103-108,147-187`). This compares the manifest
   actually being staged, which may differ from the one an earlier `check` returned. The rule
   (`UpgradeOrder(running, offered, devUpdate)`):
   - `offered` MUST be a release version (§3.1), else
     `the offered version "<offered>" is not a release (vX.Y.Z): not updating`.
   - If `release.Order(offered, running)` gives a result: lower is refused with
     `release <offered> is older than the running <running>; not downgrading`; equal is the same version;
     higher is an upgrade. A client running `v0.5.16`, or any earlier build of this line
     (`v0.5.14-16-gfded081`, `v0.5.14-38-g83679e0`, §3.1), therefore refuses v0.5.14.
   - If it gives `ErrUnordered` (the running version is not a build version): with `devUpdate` the offered
     release counts as an upgrade; without it the update is refused with
     `this build's version is "<running>", which can't be placed among the releases, so there is no telling whether <offered> is an upgrade: not updating. Install a release by hand, or start the daemon with -allow-dev-update to let a release replace this build (release: version can't be ordered)`.
8. Finds the file for `runtime.GOOS/GOARCH` (error `release <v> has no build for <os>/<arch>`).
9. Downloads `GET …/release/<v>/<os>-<arch>/subspace` into `<StateDir>/update/subspace-<v>.part`:
   - directory mode 0700, file mode 0700,
   - at most `maxBinary = 256 MiB` of decoded content (anything beyond is not written, and the file then
     fails step 10),
   - a non-200 response is an error,
   - gzip is accepted and decoded on the way (§4.2).
10. Runs `File.Check`, then renames to `<StateDir>/update/subspace-<v>`.
11. Returns `staged` = that path.

`-allow-dev-update` is a flag of the daemon (`subspace daemon`, default off; `client/cmd/subspace/main.go:147`,
`client/daemon/daemon.go:67-73`), set by whoever starts the daemon, not by the caller of `update`.

`ReleaseInfo` JSON (`client/daemon/update.go:22-63`):

| JSON | Type | Encoding |
|---|---|---|
| `running` | string | |
| `offered` | string | |
| `signed` | Signed | omitempty |
| `staged` | string | omitempty |
| `dev_update` | bool | omitempty: the daemon runs with `-allow-dev-update` |
| `warnings` | array of string | omitempty: the freshness warnings of §3.2, English text for the user, set for `check` and for staging alike |
| `sequence` | uint64 | omitempty. **New in v0.5.18.** The highest manifest `sequence` this node has been offered, this manifest's included; set for `check` and for staging alike. The CLI passes it to its own freshness check (§6.2 step 3). A daemon older than v0.5.18 sends none, and a CLI older than v0.5.18 ignores it |

**Download time.** The control HTTP client has a whole-request timeout of `DefaultLongPoll + 20 s = 75 s`,
which would cut off a binary that took longer, so downloads use a second HTTP client on the same transport
with no whole-request timeout
(`client/control/control.go:140,546-570`); they are bounded by the 5-min context of step 3 (and by 30 min,
`downloadTimeout`, for a caller that sets no deadline; `client/control/control.go:61-63`). The transport's
`ResponseHeaderTimeout` (`DefaultLongPoll + 15 s`) still bounds the wait for the response headers.

### 6.2 CLI side: `subspace update [--check] [--force] [--timeout 30s] [--socket PATH]`

Source: `client/cmd/subspace/update.go:22-270`.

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
3. Call `release` (stage). **Re-verify independently** in the CLI: run `release.Verify` on the returned `signed`;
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
   `client/cmd/subspace/update.go:110-113`); then
   `File.Check` on the staged file. The CLI does not trust the daemon or the staged file. (`running` and
   `dev_update` are the daemon's word: a root caller that distrusts its daemon has other problems.)
4. Install (`client/cmd/subspace/update.go:126-128,190-200`, `client/cmd/subspace/tools.go:131-159`):
   - (new) If the target, or any directory above it, is not root's or is writable by others (a group
     other than gid 0, or everyone; `writableBy`, `client/cmd/subspace/install.go:100-145`), print
     `warning: <why>: whoever can write there can replace <target>, which runs as root` on stderr and
     go on. `<why>` is e.g. `/usr/local/bin belongs to uid 501, not root`.
   - Remove any `<target>.prev`, then hard-link the current binary to `<target>.prev`.
   - Copy the staged file to a temp file `.<basename>.new-*` in the target's directory, set mode 0755, and
     sync it to disk before closing it.
   - Rename the temp file onto `<target>`. This is atomic, and the running daemon keeps its inode. Then
     sync the directory, best effort.
   - Delete the staged file.

   Without the sync a crash or power loss could leave an empty binary; a compatible client SHOULD sync
   the file before the rename.
5. Note whether this command runs in an SSH session that came in over the mesh: the sshd
   processes that are ancestors of this process and hold an established connection to one of the node's mesh
   addresses on an sshd port (`client/cmd/subspace/evict.go:180-194`; [09](09-ssh.md), [12](12-local-interfaces.md)).
   Then run `<target> install --refresh-unit`. If its stdout contains `refreshed`, restart with `systemctl restart
   subspace`. Otherwise send socket command `{"cmd":"reexec"}`.
6. **Re-exec** (`client/daemon/update.go:201-232`): the daemon replies and waits 200 ms. It then:
   - stops the tunnel (keeping `Up` in the saved state),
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

**macOS (informative):** v0.5.18 verifies macOS updates with the release keys only. There is no Developer ID
check (spec §1a "macOS release signing (planned)": not built).

### 6.3 Being offered v0.5.18, by running version

The rules of §6.1–§6.2 applied to the v0.5.18 manifest of §1.2, with the order of §3.1. "Offered" means
that the coordinator the client is enrolled with has v0.5.18 as its current release (§4.1). The
coordinator makes no choice by client: every node that authenticates gets the same manifest and files,
whatever version it reports. (`master serve -withhold-from-old-clients` concerns the peer entries of
the network map, [04](04-netmap-and-policy.md); no flag or setting withholds or selects a release by
client version.)

| Running (`core.Version`) | `subspace update --check` | `sudo subspace update` |
|---|---|---|
| a build or release of this line from before the tag `v0.5.18`: `v0.5.14-38-g83679e0`, `v0.5.15`, `v0.5.16`, `v0.5.17`, `v0.5.17-N-g<hash>`, `v0.5.17-dirty` | `update available: <running> -> v0.5.18 (sudo subspace update)` | installs v0.5.18 and restarts the daemon (§6.2). The CLI that runs the update is the old one: it prints no `built from commit` line |
| `v0.5.18` | `up to date: v0.5.18 (coordinator offers v0.5.18)` | `already up to date: v0.5.18`, exit 0; with `--force` it prints `release v0.5.18: built from commit 531a0a23d8197ffaf2ec533e1a97e8ba36f1a7be with go1.27.5` and installs it again |
| a build after the tag or from a modified tree: `v0.5.18-N-g<hash>`, `v0.5.18-dirty` | `up to date: <running> (coordinator offers v0.5.18)` | fails: `running <running> is newer than the offered v0.5.18; not downgrading` |
| `dev`, a bare commit hash, anything else that is not a build version | fails with the error of §6.1 step 7 (`this build's version is "<running>", which can't be placed among the releases, …`); if the daemon runs with `-allow-dev-update`: `update available: <running> -> v0.5.18 (sudo subspace update)` | fails with the same error; with `-allow-dev-update` it installs v0.5.18 |
| a v0.5.18 node (or a client built from this contract) that was offered a manifest with a higher `sequence` than 1797864636 before | fails: `release: an older release than this node was offered before: the offered v0.5.18 has sequence 1797864636, and this node was offered sequence <n>; not installing (whoever serves releases may be rolling nodes back)` | fails with the same error (§3.2) |
| `v0.5.14` or older (a client of the old network) | below | below |

A client on a platform the manifest does not list (Windows) gets the `--check` answers above and
fails at §6.1 step 8 on `update`.

A node that installs v0.5.18 over an earlier build of this line keeps its state and enrollment: the
state file gains fields (`pins`, `exit_node_id`, [12 §12.5.1](12-local-interfaces.md)) and loses
none. Its peers' keys are pinned from the first map the new daemon takes
([04 §10.2](04-netmap-and-policy.md)), and an exit node chosen before the update is taken to be the
node the map shows under that name ([05 §12.1](05-datapath.md)). What a
v0.5.18 client and a coordinator, relay or gate of an earlier build of this line do with each other is
in the README (mixed deployments) and [00 §9.3](00-overview.md). A node that goes back from v0.5.18
to an earlier binary by hand keeps a state file the earlier binary reads (it ignores the new
fields and drops them at its next save).

The paragraphs below were written for v0.5.16 and hold for v0.5.18 with its number in place of
v0.5.16's: an old-network client ignores the manifest's new fields (§1.1), `master/coord/release.go`
is the same at the three tags, the changes to the update code (§3.2, §6.1, §6.2) touch none of
these steps, and `state.Load` of v0.5.18 still resets a state file without `kem_key`
(`client/state/state.go:120-128`). They were not derived again step by step for v0.5.18.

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
     `client/daemon/update.go:213-220`). That writes the reset state over the old network's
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

`scripts/release.sh [version]` (`scripts/release.sh:1-213`):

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
a tag is reachable; at a tagged commit with an unmodified tree the tag itself, e.g. `v0.5.18` at `531a0a2`), and
`dev` when `git describe` fails. A binary built without the `-X` flag has `core.Version` = `dev` (`core/core.go:12`), which
can't be ordered (§3.1).

### 7.2 v0.5.18 client hashes (informative)

v0.5.18 is the release this contract describes; `v0.5.17` (`3819414`) is the tag before it. The
binaries were built from tag `v0.5.18` (`531a0a2`) by `scripts/publish.sh v0.5.18`, that is with
`scripts/release.sh v0.5.18` and `core.Version=v0.5.18`, by Go 1.27.5, which the manifest now says
itself (`"commit":"531a0a23d8197ffaf2ec533e1a97e8ba36f1a7be","go":"go1.27.5"`). The values are those of the
signed v0.5.18 manifest in [`vectors/release/`](vectors/release/):

| Platform | SHA-256 | Size (bytes) |
|---|---|---|
| darwin/arm64 | `fe78be10f08076425f0d0739bb8e62159938b37bd324db4416ab401c5f489d36` | 9239202 |
| linux/amd64 | `2e3af289ded864324d7584d3d5db408c2413f78264118b125348271ad9f102a1` | 10158240 |
| linux/arm64 | `6bd7235b9f21ee6fb7f2be45a894b5afc347a83625c0d6a9463c607427ad7048` | 9371808 |

The binaries are reproducible: rebuilt for this contract from `git archive v0.5.18`, outside a
repository, with Go 1.27.5 and the command, flags and Go environment of §7.1 — on darwin/arm64,
cross-compiling the two Linux targets — all three matched the manifest, and `File.Check` passes
for each (§3). The six binaries the manifest does not list (`master`, `relay`, `midway` for
linux/amd64 and linux/arm64) matched the `SHA256SUMS` of the publisher's own build; their hashes
are in the README (§1). **Interop note (informative):** on a Windows
checkout with `core.autocrlf=true`, `git archive` converts the sources' line endings and the
binaries differ; archive with `git -c core.autocrlf=false archive`. The manifest is not
reproducible, because `created` is the signing time. The v0.5.17 and v0.5.16 hashes are in
[`../v0.5.17/10-release-and-update.md`](../v0.5.17/10-release-and-update.md) §7.2 and
[`../v0.5.16/10-release-and-update.md`](../v0.5.16/10-release-and-update.md) §7.2.

The hashes of the v0.5.12 clients (old network), which the v0.6.0-next contract listed here, are in
[`../v0.6.0-next/10-release-and-update.md`](../v0.6.0-next/10-release-and-update.md) §7.2 with their manifest.

### 7.3 Publishing (informative)

`scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed] [--mesh | --instance-connect]`
(`scripts/publish.sh:1-578`). The version MUST be `vX.Y.Z`; the script refuses anything else, because the
version becomes a directory name and part of a command run on the coordinator.

0. (new) Refuses an environment holding exported shell functions (`BASH_FUNC_…`), then sets
   `PATH=/usr/bin:/bin:/usr/sbin:/sbin` and calls `aws`, `ykman` and `subspace` by the absolute paths found
   once on the caller's `$PATH` (`scripts/publish.sh:87-123`). Settings (`scripts/publish.sh:147-161`):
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
     `MASTER_STACK` stack's `InstanceId` output when it is unset (`scripts/publish.sh:491-495`).
   - For `--mesh`: `MASTER_NODE` (default `coordinator`) and `MASTER_SSH_USER` (default `ec2-user`, also
     the login of `--instance-connect`).

   What the chosen upload needs (the bucket name and the instance id, or the `subspace` CLI) is looked
   up and checked before anything is built (`scripts/publish.sh:472-499`): a bucket name may hold
   `a-z`, `0-9`, `.` and `-` only, an instance id is `i-` and hex digits. Before
   building it also runs `scripts/release.sh --check-env` (`scripts/publish.sh:501`), so a toolchain §7.1
   refuses stops it early.
1. Refuses to run with uncommitted changes in `core`, `client`, `go.mod`, `go.sum`,
   `scripts/release.sh` or `scripts/releasetool` (`git status --porcelain` on those paths; `master`, `relay` and
   `midway` are not checked, which doesn't matter for the client
   binary, the only one signed), and when a `go.work` or `go.work.sum` exists;
   and prints a loud warning, but continues, when `HEAD` is not the commit tagged with the version.
2. Decides who signs, before building (below).
3. Builds (`scripts/release.sh <v>`, which empties `dist` first, §7.1) and lays out `dist/release/<v>/<os>-<arch>/subspace`.
4. Adds each entry of `EXTRA_BINARIES` with `releasetool add` (below), then runs `releasetool manifest
   <v> <dir> "$(git rev-parse HEAD)"` (`scripts/publish.sh:530`; the commit is new in v0.5.18, §1.2).
   Every `releasetool` run goes through `scripts/release.sh --releasetool`, with the build's toolchain,
   environment and fresh cache (§7.1). The commit written is `HEAD`, the tree that was built, also
   when the tag names another commit (step 1 only warns).
5. Runs `releasetool show`: checks every file against the manifest and prints the version
   (with the sequence and the `expires` day: `release <v> (manifest of <created>, sequence <n>,
   current until <YYYY-MM-DD>, <n> bytes)`) and each platform's SHA-256 and size, then (v0.5.18;
   `scripts/releasetool/main.go:158-165`) `built from commit <commit> with <go> (clients added from
   other builds are not)`, or `the manifest names no commit`; a manifest whose `commit` or `go`
   fails §3 rule 8 stops it with `the manifest's commit or Go version is not one`. This is what is about to be signed; nothing is signed before it is shown.
6. Runs `aws kms sign --message-type RAW` with both key aliases (`ED25519_SHA_512`, `ML_DSA_SHAKE_256`),
   base64-decoding the output into the `.sig` files.
7. Runs `releasetool verify`.
8. Unless `--no-upload`: packs the release directory into a tarball and hands it to the master host,
   which runs `master release publish` and `master release list` (as root; with `sudo` on the two SSH
   paths). (changed) Nothing is asked of the operator after the signing step, and there are three ways:
   - **Default: bucket and Systems Manager** (`scripts/publish.sh:386-445`). With the current AWS session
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
   - `--mesh` (`scripts/publish.sh:372-384,447-450`): one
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
prints how to sign in the AWS console; `--signed` then verifies and uploads a directory signed that way.
None of this changes the keys, the signature formats or what a verifier does (§2, §3).

**Clients built elsewhere (`EXTRA_BINARIES`).** `EXTRA_BINARIES="<os>-<arch>=<file>@<sha256> …"`
(space-separated; `scripts/publish.sh:67-75,524-529`, `scripts/releasetool/main.go:69-119`) adds a client built
from this contract in another repository to the same manifest:

- `<os>-<arch>` MUST match `^[a-z0-9]+-[a-z0-9]+$`; what follows the last `@` MUST be a SHA-256 in hex (64
  digits, either case).
- The file is copied to `<dir>/<os>-<arch>/subspace` (whatever its own name, e.g. `subspace.exe`) and hashed
  while it is copied; it is added only if the hash is the one given. The hash is the one the file's own build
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
is first given, come from `scripts/deploy-next.sh build` (`scripts/deploy-next.sh:140-156`), not from §7.3:

- `VERSION` defaults to `git describe --tags --always --dirty` (`scripts/deploy-next.sh:48`): `v0.5.18`
  at the tagged commit, otherwise a build version such as `v0.5.17-64-g2a17ee6` (§3.1). It may hold
  letters, digits, `.`, `_`, `+` and `-` only and not start with `.` (`scripts/deploy-next.sh:56`).
  (new) A version ending in `-dirty` is refused unless `ALLOW_DIRTY=1`
  (`uncommitted changes (<version>): commit them, or set ALLOW_DIRTY=1 to build what is on disk`).
- (changed) The build is `scripts/release.sh "$VERSION"` with
  `SUBSPACE_RELEASE_DIST=dist/next/<version>/.build`: the command, environment, toolchain and cache
  checks of §7.1, for `linux/arm64`, `linux/amd64` and `darwin/arm64`, building `master`, `relay`,
  `subspace` and `midway` (only `subspace` for darwin). The platform directories are then moved to
  `dist/next/<version>/<os>-<arch>/`. (At v0.6.0-next this command ran the caller's own `go` with the
  caller's environment, without `-buildvcs=false` and with none of §7.1's checks.) A next build of the
  tagged commit therefore has the inputs of the release build (same command, same version string);
  with the same toolchain its `subspace` is the signed client of §7.2.
- It copies the three `deploy/next/install-*.sh` scripts and `deploy/midway.service` beside them and
  writes a `SHA256SUMS` file over everything.
- Nothing is signed and no manifest is made. `push` copies the directory to the deployment's S3 bucket
  under `artifacts/<version>/`; the host install scripts fetch their binary from there and check it
  against `SHA256SUMS`. (new) What a host runs is pinned on the operator's machine, not by the bucket:
  `deploy-next.sh install-*` writes two hashes of its own build into the command it sends through
  Systems Manager, that of the install script, which the host checks before running it, and that of
  `SHA256SUMS` (`SUMS_SHA256`), which the install script checks before it trusts the file
  (`scripts/deploy-next.sh:58-82`, `deploy/next/install-master.sh:94-101`).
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
  publishing keeps the newest three releases and the one on offer (§5.1) and how versions are ordered (§3.1).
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
- spec §8 lists `relay update` and `midway update` as planned. At `531a0a2` only the `subspace` client is in
  the manifest and the file endpoint serves no other name (`master/coord/release.go:236`);
  `scripts/release.sh` (and `scripts/deploy-next.sh build` through it) builds `relay` and `midway` for
  deployment by hand.
- `scripts/release.sh`'s header still says signing and notarization of macOS binaries happen in
  `scripts/release-macos.sh` (`scripts/release.sh:7`); that script doesn't exist. spec §1a ("macOS release
  signing (planned)") says there is no Developer ID or notarization pipeline.
- spec §8: "serves files only to enrolled nodes". This holds: node mTLS is required. Note, however, that
  non-strict nodes and relays are also served (§4).
- spec §1a (privileges) lists `update` as root-only and `update --check` as allowed to the CLI group; the daemon
  enforces exactly this split on the `release` socket command (§6.1).

## 9. Open questions

- Relays, midway and the master have no signed self-update path in v0.5.18. Whether a future manifest will list `relay`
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
- How releases are published for the next network is settled since v0.5.16: a tag on `main`, built with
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
  manifest again, within the version order of §3.1.
- `commit` and `go` (§1.1) are statements by the publisher, signed like the rest: nothing in a
  client checks them against the binary, and the rebuild that would is left to whoever wants to
  do it. They say nothing about a client added with `EXTRA_BINARIES`, and the manifest has no
  field that says which entries they cover.
