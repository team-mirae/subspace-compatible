<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 10. Signed releases and client self-update

Release: **v0.6.0-next** (upstream commit `fded081`, branch `next`, no tag). Citations are `path:LINE`
relative to commit `fded081` (branch `next`).

The release format, the compiled-in release keys, the verification rules, the version ordering and the
two node endpoints are **unchanged from v0.5.12**: `core/release` differs from v0.5.12 only in a comment in
`keys.go` (it no longer names the KMS key ids), and `master/coord/release.go` is `server/coord/release.go`
of v0.5.12 renamed. What changed between v0.5.12 and `fded081`:

- **Names.** The coordinator binary is `master` (`master release publish|offer|list`, data under
  `/var/lib/master`); the gate is `midway`. Nothing in the manifest or on the wire names either.
- **The live next network (§4.3, §7.4).** Its binaries are built by `scripts/deploy-next.sh build`,
  unsigned, with a `git describe` version such as `v0.5.14-16-gfded081`, and installed by hand. Nothing
  in the deployment publishes a signed release, so a node on it gets `404 no release published` from
  the release endpoint until an operator publishes one.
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

**No compatibility with v0.5.x.** A v0.5.x client can't reach a v0.6.0-next master at all (new mesh
root, TLS name `master.<mesh_domain>`, a 2727-byte sx1 coordinator key in place of Ed25519, see
[01](01-pki.md), [03](03-node-api.md)), so it is never offered a v0.6.0-next release; and a v0.6.0-next
node must not install a v0.5.x binary (it could not talk to the network).
Since the release keys are the same, a v0.5.x release manifest still **verifies** on a v0.6.0-next
node: only the version order (§3.1) keeps a next build from installing one (§4.3).

A release is a **manifest** listing, per platform, the `subspace` client binary's SHA-256 and size. The manifest is
signed twice over its exact bytes:

- **Ed25519**, and
- **ML-DSA-65** (FIPS 204).

Both public keys are compiled into the client. The coordinator stores and serves releases but **cannot sign**
them. Clients, the coordinator and the release tool all require **both** signatures. Source: `core/release/release.go:1-9`.

---

## 1. Manifest (normative)

### 1.1 JSON schema

`release.Manifest` (`core/release/release.go:28-82`):

| JSON | Type | Meaning |
|---|---|---|
| `version` | string | `vX.Y.Z`, matching `^v(\d+)\.(\d+)\.(\d+)$` (ASCII digits) |
| `created` | time | RFC 3339. The tool writes UTC truncated to whole seconds, e.g. `2026-11-20T03:04:05Z`. |
| `expires` | time | Omitted when zero (`omitzero`). RFC 3339. When the manifest stops counting as the current release (§3.2). The tool writes `created` + 180 days (`DefaultManifestLife`, `core/release/release.go:45-47`). If present it MUST be after `created` (§3 rule 7). |
| `sequence` | uint64 | Omitted when 0 (`omitempty`). Grows with every manifest signed; the tool writes `created` as Unix seconds. A client compares it with the highest it was offered before (§3.2). |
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

A manifest without `expires` or without `sequence` (zero) is an **old-format** manifest: every
manifest signed before v0.5.11 (an old-network release) is one. Both fields are signed with the rest; neither is checked
against the clock by `Verify`, only by the client's freshness check (§3.2).

### 1.2 Bytes that are signed

- The signatures cover the **exact bytes** of `manifest.json`. There is no canonicalization: verifiers MUST
  verify over the received bytes and parse only after both signatures pass.
- The manifest MUST be 1–4096 bytes (`MaxManifest = 4096`, the AWS KMS `RAW` message limit;
  `core/release/release.go:98-99`).

`releasetool manifest` (unchanged since v0.5.11) writes the manifest as follows (`scripts/releasetool/main.go:156-197`):

- Encoding is Go `json.Marshal` output: compact, no whitespace, no trailing newline. Field order is as in the tables
  above.
- `files` are in directory-name order (`os.ReadDir` sorts). Only directories named `<os>-<arch>` that contain a
  `subspace` file are included.
- `expires` and `sequence` are set from one reading of the clock: `created` = now (UTC, whole seconds),
  `expires` = `created` + 180 days, `sequence` = `created` in Unix seconds. A manifest signed again
  (for example to add a platform, §7.3) gets a new `created`, `expires` and `sequence`.
- The tool refuses to write a manifest larger than `MaxManifest` (the v0.5.12 manifest below uses 537 bytes for
  three platforms).

An example: the signed v0.5.12 manifest, the newest signed manifest this contract holds (exact bytes, 537 of
them, no trailing newline, with both signatures, in [`vectors/release/`](vectors/release/)); its `sequence`
1796503062 is 2026-12-05T20:37:42Z, its `created`. It lists old-network binaries (they can't join a v0.6.0-next
network), but as a signed bundle it is valid at `fded081`: the keys and `Verify` are unchanged.

```json
{"version":"v0.5.12","created":"2026-12-05T20:37:42Z","expires":"2027-06-03T20:37:42Z","sequence":1796503062,"files":[{"os":"darwin","arch":"arm64","name":"subspace","sha256":"fccb8f774ae7092f89a11ed46902cf7e5b2eee448185af811e9d9a119c198b83","size":8783442},{"os":"linux","arch":"amd64","name":"subspace","sha256":"20f1101d0058594e6a3d7d23e4ee8fed7ac723f0144e6c1c8feb6abc00a7cfca","size":9543840},{"os":"linux","arch":"arm64","name":"subspace","sha256":"40265cdce480f7816e7a2ce7746a1fe29f9d445db55a6e0ed93d1e71cbb9b6b8","size":8781984}]}
```

### 1.3 Signed bundle

`release.Signed` (`core/release/release.go:84-89`) is how a manifest and its signatures travel together. Each field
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

Source: `scripts/publish.sh:145-148,472-473`, `core/release/release_test.go:213-246`.

The production keys are compiled in as SubjectPublicKeyInfo DER, in base64 (`core/release/keys.go:16-19`). Each was
generated in, and is held by, AWS KMS, under the key aliases `alias/subspace-release-ed25519` and
`alias/subspace-release-mldsa65`. The keys are the same as in every release since v0.2.0, and v0.6.0-next keeps them (the KMS keys
live in the old deployment's stack, `deploy/aws/hyperspace.yaml`; the next deployment of §7.4 has none). Only
the MFA-gated release role may ask KMS to sign with them (§7.3).

**Ed25519**: SPKI is 44 bytes; SHA-256(SPKI) = `536662d2ff94803cbb794d772a334aa28c4a6729caac465839a173c12b9bb45d`.

```
MCowBQYDK2VwAyEAUv0hweEH7e+QkQSNk8b7ZR5haLiRCEv3GfI4WA4tV0o=
```

The raw 32-byte key is `52fd21c1e107edef9091048d93c6fb651e6168b891084bf719f238580e2d574a`.

**ML-DSA-65**: SPKI is 1974 bytes, algorithm OID 2.16.840.1.101.3.4.3.18, 1952-byte public key;
SHA-256(SPKI) = `969bfb3ac35b9d726cfe1d2ff8ad433fc9d7f6fb6776451c22f984ee5841d50d`.

```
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
```

**Interop vector:** `core/release/testdata/kms_interop.json` holds a message plus Ed25519 and ML-DSA signatures
produced by the production KMS keys. The message is the 46-byte JSON `{"version":"v0.0.0","note":"kms interop test"}`.
Both signatures MUST verify with the keys above; a verifier that rejects them is not compatible.

**Test keys (informative):** a test build may replace the keys with
`-ldflags "-X github.com/team-mirae/subspace/core/release.testKeys=<base64 of JSON {"ed25519":<b64 SPKI>,"mldsa65":<b64 SPKI>}>"`
(`core/release/release.go:107-124`). Production binaries leave `testKeys` empty.

---

## 3. Verification rules (normative)

`release.Verify(signed, keys)` (`core/release/release.go:126-163`). Every party that accepts a release (client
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
   (`release: malformed manifest`; `core/release/release.go:154-156`). An absent `expires` or a
   zero `sequence` passes `Verify`; what a client does with such a manifest is §3.2.

   An empty `files` list passes `Verify`, but the coordinator refuses to publish it (§5).

**Binary check** (`File.Check`, `core/release/release.go:175-186`): read at most `size+1` bytes. The byte count MUST
equal `size`, and the lowercase hex SHA-256 MUST equal `sha256` (exact string compare).

**Interop note:** the hash comparison is a case-sensitive string compare. A manifest with uppercase hex passes
`Verify` (length 64) but never matches any binary.

**Test vector:** [`vectors/release/`](vectors/release/) holds the signed v0.5.12 manifest and
both raw signatures (`manifest.sig.ed25519`, 64 bytes; `manifest.sig.mldsa65`, 3309 bytes). With the
compiled-in keys of §2 both signatures MUST verify, and a verifier MUST reject the bundle after
any single bit of either signature or of the manifest is flipped. (Checked for the v0.5.12 contract
with upstream `release.Verify` at the v0.5.12 tag: the bundle verifies, `Freshness` on 2026-12-06 gives
no warning, and each of the 31,280 single-bit flips is rejected. `core/release/release.go` and the
key values in `core/release/keys.go` are byte-identical at `fded081`, so the result stands.)

**Platform lookup** (`Manifest.Find`): first entry with `name == "subspace"`, `os == runtime.GOOS` and
`arch == runtime.GOARCH`.

### 3.1 Version comparison

`core/release/release.go:190-292`. There are two kinds of version string:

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

Vectors (`core/release/release_test.go:151-174`); where `Order` gives a result it is the same:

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
(`core/release/release_test.go:181-192`).

**Next builds.** Every binary of the live next network reports a build version, not a release: `git
describe --tags --always --dirty` at build time, e.g. `v0.5.14-16-gfded081` (16 commits after the tag
`v0.5.14`; `scripts/deploy-next.sh:43`). It orders after `v0.5.14` and before `v0.5.15`, so `v0.5.14`
and every older release are downgrades for it (§4.3). A next build made from a tree with no tag
reachable would report a bare commit hash (`--always`), which can't be ordered.

### 3.2 Freshness: expiry and sequence

A signed manifest proves who made it, not that it is the newest one: whoever answers for the
coordinator can keep offering an old signed release and so withhold a newer one. A
client checks a verified manifest's freshness with `Manifest.Freshness(now, lastSeq)`
(`core/release/release.go:53-73`), where `lastSeq` is the highest `sequence` this node was
offered before (0: none known):

1. **Old format** (`expires` absent or `sequence` 0):
   - before `LegacyManifestCutoff` = **2027-06-01T00:00:00Z** (`core/release/release.go:49-51`):
     accepted, with the warning `the manifest of <v> has no expiry or sequence (signed before
     v0.5.11); accepted until 2027-06-01`. Nothing else is checked.
   - from then on: **refused** with the error `release: the manifest of <v> has no expiry or
     sequence, and such manifests are not accepted after 2027-06-01`.
2. Otherwise, each of these adds a warning (none refuses):
   - `now` is not before `expires`: `the offered release <v> expired on <YYYY-MM-DD>: no newer
     signed release has been offered since, so updates may be withheld`;
   - `lastSeq` ≠ 0 and `sequence` < `lastSeq`: `the offered release <v> is older (sequence <s>)
     than one offered to this node before (sequence <last>): updates may be withheld`.

The warnings are for the user (`subspace update` and `subspace doctor` print them, §6.2; 12
§12.1.8). An expired or lower-sequence manifest is still accepted: the version order of §3.1, not
the sequence, decides whether it may be installed, so a lower-sequence manifest of a newer version
is still an upgrade (§6.1).

Requirements:

- A client MUST refuse an old-format manifest from 2027-06-01 on, SHOULD keep the highest
  `sequence` it was offered across restarts and warn on a lower one, and SHOULD warn on an
  expired manifest. The upstream client keeps the sequence in `<StateDir>/release-sequence`
  (§6.1).
- A publisher MUST make `sequence` grow with every manifest it signs, and SHOULD set `expires`
  so that a new manifest (for the same release if need be) is signed before it passes; past it
  every client that is offered the manifest warns.
- The coordinator checks neither field (it publishes and offers whatever passes §3), so it will
  offer an old-format or expired manifest; clients judge it.

**Interop note:** a release published with an old-format manifest (re-publishing v0.5.10 or
earlier) can't be installed or even checked (`subspace update --check` fails) from 2027-06-01.

---

## 4. Node endpoints (normative)

Both are registered with node mTLS auth (`master/coord/nodeapi.go:42,44`). Unlike most node endpoints, **neither
checks `strict` identity**: any node whose certificate is current may fetch, including a node awaiting renewal, and
including relay nodes.

Both are rate limited per node id (`master/coord/limits.go:72-73`, `master/coord/nodeapi.go:154-160`,
`master/coord/limits.go:230-243`), with a token bucket of `burst` calls and one more per `every`, kept in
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
| 200 | `{"signed":{"manifest":"<b64>","sig_ed25519":"<b64>","sig_mldsa65":"<b64>"}}` (`api.ReleaseResponse`, `core/api/api.go:836-840`) |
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
`…/release/v0.5.15/windows-amd64/subspace` (§7.3).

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

Nothing in the next deployment publishes a release: `scripts/deploy-next.sh` and
`deploy/next/install-master.sh` build, copy and install binaries but never run `master release publish`
(§7.4), and a new network's store starts with no `<ReleaseDir>` at all. As far as the code at `fded081`
tells, a node on the live next network therefore gets:

- `POST /api/v1/node/release`: **404** `{"error":"no release published"}`, and `subspace update` /
  `update --check` fail with the daemon's error `coordinator: coordinator: no release published (HTTP 404)`
  (sic: `FetchRelease` prefixes `coordinator: ` to the control client's `HTTPError`, whose text starts with
  it too; `client/daemon/update.go:79-85`);
- `GET /api/v1/node/release/…`: **404** `{"error":"no such release file"}` for every path.

If an operator publishes one later (`master release publish` on the master host, §5.2), the endpoints
behave as in §4.1–§4.2. Then:

- the release keys are the old network's (§2), so whatever the release role signed verifies, the
  v0.5.x manifests too;
- a node runs a build version such as `v0.5.14-16-gfded081` (§3.1), so a release of `v0.5.14` or lower
  is refused as a downgrade (`release v0.5.14 is older than the running v0.5.14-16-gfded081; not
  downgrading`) and only `v0.5.15` or higher is an upgrade. A v0.6.0-next client MUST NOT rely on the
  version order alone to keep out old-network binaries if it reports a release version of its own:
  nothing in the manifest says which network a binary is for (§9);
- `scripts/publish.sh` can't deliver to the next master as written: its upload paths (mesh SSH to a
  coordinator that is a mesh node, or EC2 Instance Connect on port 22) don't exist for next hosts,
  which take shells through SSM only and whose master is not enrolled as a node (§7.3, §8).

---

## 5. Coordinator release store and `release publish`

Source: `master/coord/release.go:24-390`, `master/hostctl/commands.go:808-845`.

### 5.1 Layout

`ReleaseDir = <data>/releases` (`master/cmd/master/main.go:247`):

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
  "roll back" the offer, but clients never install a lower version (§6). Only versions still on disk can be
  offered (§5.1). It prints `nodes are now offered <version>`.
- `master release list`: prints the versions newest first and marks the current one.

---

## 6. Client update flow

There is **no automatic update** in v0.6.0-next. Updates happen only when a user runs `subspace update`.

### 6.1 Daemon side: socket command `release`

The CLI sends `{"cmd":"release","name":"check"}` (manifest only) or `{"cmd":"release"}` (manifest plus staged
binary). The daemon extends its socket deadline to `LongCallTimeout = 6 min` for this command
(`client/daemon/socket.go:391`, `client/daemon/socket.go:240-241`).

**Authorization** (`client/daemon/socket.go:85-142`): the daemon reads the caller's uid from the socket's
peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS). `release` with `name` `check` is allowed to
any caller that can open the CLI socket (root and the `subspace` / `admin` group); `release` without it (staging a
binary) and `reexec` need a caller whose uid is 0 or the daemon's own effective uid. Others get the response
`{"error":"this command needs root (run it with sudo)"}`. The gate-only socket answers neither.

`FetchRelease` (`client/daemon/update.go:64-141`):

1. Needs the tunnel session. If there is none, the error is `the tunnel is down (subspace up)`.
2. Loads the keys with `release.Trusted()`.
3. Uses a 5-min context.
4. Fetches with `POST /api/v1/node/release` over the session's coordinator client, which authenticates
   the coordinator by the pinned mesh root under the name `master.<mesh_domain>` ([01 §5.1](01-pki.md)).
   The client's sockets are made with `bypass.Control` (`client/control/control.go:134`): while an exit
   node is in use they are bound to the physical interface, so the fetch and the download (step 9) don't
   go through the exit ([05 §12](05-datapath.md)).
5. Runs `release.Verify`. Then checks freshness (§3.2; `client/daemon/update.go:37-59,91-94`): reads `lastSeq` from
   `<StateDir>/release-sequence` (decimal text; missing or unreadable counts as 0), runs
   `Freshness(now, lastSeq)` and fails the call with its error (an old-format manifest from
   2027-06-01, for `check` too). If the manifest's `sequence` is higher than `lastSeq` it writes the
   new value (decimal + `\n`, mode 0644, through `release-sequence.tmp` and a rename; a write
   failure is ignored). This happens for `check` too and before any version comparison, so a
   manifest that is then refused as a downgrade still raises the remembered sequence.
6. If `check`, returns `{"running":<core.Version>,"offered":<m.version>,"signed":{…}}`, with
   `"dev_update":true` if the daemon was started with `-allow-dev-update` and `"warnings":[…]`
   when step 5 gave any. No version comparison is made here; the CLI makes it (§6.2 step 1).
7. Otherwise refuses a manifest that is not an upgrade (`CheckUpgrade` with `allowSame` = true, so the same
   version may be staged for `--force`; `client/daemon/update.go:99-104,143-183`). This compares the manifest
   actually being staged, which may differ from the one an earlier `check` returned. The rule
   (`UpgradeOrder(running, offered, devUpdate)`):
   - `offered` MUST be a release version (§3.1), else
     `the offered version "<offered>" is not a release (vX.Y.Z): not updating`.
   - If `release.Order(offered, running)` gives a result: lower is refused with
     `release <offered> is older than the running <running>; not downgrading`; equal is the same version;
     higher is an upgrade. A client running `v0.5.14-16-gfded081` therefore refuses v0.5.14.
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

`-allow-dev-update` is a flag of the daemon (`subspace daemon`, default off; `client/cmd/subspace/main.go:138`,
`client/daemon/daemon.go:67-73`), set by whoever starts the daemon, not by the caller of `update`.

`ReleaseInfo` JSON (`client/daemon/update.go:22-59`):

| JSON | Type | Encoding |
|---|---|---|
| `running` | string | |
| `offered` | string | |
| `signed` | Signed | omitempty |
| `staged` | string | omitempty |
| `dev_update` | bool | omitempty: the daemon runs with `-allow-dev-update` |
| `warnings` | array of string | omitempty: the freshness warnings of §3.2, English text for the user, set for `check` and for staging alike |

**Download time.** The control HTTP client has a whole-request timeout of `DefaultLongPoll + 20 s = 75 s`,
which would cut off a binary that took longer, so downloads use a second HTTP client on the same transport
with no whole-request timeout
(`client/control/control.go:140,536-560`); they are bounded by the 5-min context of step 3 (and by 30 min,
`downloadTimeout`, for a caller that sets no deadline; `client/control/control.go:61-63`). The transport's
`ResponseHeaderTimeout` (`DefaultLongPoll + 15 s`) still bounds the wait for the response headers.

### 6.2 CLI side: `subspace update [--check] [--force] [--timeout 30s] [--socket PATH]`

Source: `client/cmd/subspace/update.go:22-266`.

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
   then `Freshness(now, 0)`, which refuses an old-format manifest from 2027-06-01 (deleting the
   staged file; the sequence comparison is the daemon's, §6.1 step 5);
   then `CheckUpgrade(running, m.version, --force, dev_update)`, which refuses a lower version
   (`release <v> is older than the running <r>; not downgrading`), a version that can't be ordered against
   the running one (§6.1 step 7) and, without `--force`, the same version
   (`release <v> is the running version`), deleting the staged file in each case; then `Find`, then
   `File.Check` on the staged file. The CLI does not trust the daemon or the staged file. (`running` and
   `dev_update` are the daemon's word: a root caller that distrusts its daemon has other problems.)
4. Install (`client/cmd/subspace/update.go:122-124,186-196`, `client/cmd/subspace/tools.go:128-156`):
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
6. **Re-exec** (`client/daemon/update.go:197-228`): the daemon replies and waits 200 ms. It then:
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
without having reached the coordinator. A signed binary that can't talk to the coordinator that offered it
(for example an old-network v0.5.x client published on a next master with a higher version number, or the
reverse) is therefore reported as a successful update, after which the node can neither sync (it fails
closed when its map lease expires) nor fetch another release to roll back. Steps 1–8 are run by the CLI and
daemon that are being replaced, so the new binary's own checks play no part in its installation.

**macOS (informative):** v0.6.0-next verifies macOS updates with the release keys only. There is no Developer ID
check (spec §8 "Deviation").

---

## 7. Building and publishing

### 7.1 Reproducible build

`scripts/release.sh [version]` (`scripts/release.sh:1-180`):

```sh
CGO_ENABLED=0 GOOS=$os GOARCH=$arch "$GO" build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$version" \
  -o dist/${os}_${arch}/subspace ./client/cmd/subspace
```

- The script first re-executes itself through `/usr/bin/env -i` with `PATH=/usr/bin:/bin:/usr/sbin:/sbin`,
  `HOME`, `TMPDIR`, `SUBSPACE_RELEASE_GO`, `SUBSPACE_RELEASE_GO_OWNER`, `GOFLAGS=` (empty), `GOENV=off`,
  `GOWORK=off`, `GOTOOLCHAIN=local`, `GOPROXY=off` and `CGO_ENABLED=0`, and the restarted script refuses an
  environment holding any other variable (exported shell functions, `BASH_FUNC_…`, included)
  (`scripts/release.sh:48-95`). Every tool it runs comes from those system directories, never from the
  caller's `$PATH`.
- **Toolchain** (`scripts/release.sh:99-128`): `$GO` is `SUBSPACE_RELEASE_GO` (default `/usr/local/go/bin/go`),
  which MUST be an absolute path to `GOROOT/bin/go` of a Go installation and not a symbolic link. With
  `SUBSPACE_RELEASE_GO_OWNER=root` (default) every file of that GOROOT and every directory above it must
  belong to root and be writable by no group and no one else (a sticky directory may be world-writable);
  `self` accepts a toolchain the user owns, with a warning. A Homebrew Go is refused by default.
- **Cache** (`scripts/release.sh:130-138`): `GOCACHE`, `GOMODCACHE` and `GOPATH` are inside a new private
  `mktemp -d` directory, checked to be empty and the user's own, and removed afterwards, so no cached compile
  from earlier runs reaches the binary.
- It then checks with `go env` that `GOFLAGS` is empty, `GOENV`, `GOWORK` and `GOPROXY` are `off`,
  `GOTOOLCHAIN` is `local`, `CGO_ENABLED` is `0`, and `GOCACHE` and `GOROOT` are the ones chosen
  (`scripts/release.sh:140-152`). `--check-env` stops after these checks; `--releasetool ARGS…` runs
  `go run ./scripts/releasetool ARGS…` in the same environment (`scripts/release.sh:153-163`).
- None of this changes the bytes built for the same tree and toolchain.
- The script builds for `linux/amd64`, `linux/arm64` and `darwin/arm64`. For Linux it also builds `master`,
  `relay` and `midway`.
- It writes `dist/SHA256SUMS`.
- macOS binaries are **not** code-signed by this script.

Run without a version argument, the script uses `git describe --tags --always --dirty` (a build version, §3.1, when
a tag is reachable). A binary built without the `-X` flag has `core.Version` = `dev` (`core/core.go:12`), which
can't be ordered (§3.1).

### 7.2 v0.5.12 client hashes (old network, informative)

No release has been tagged or signed from branch `next` (§7.4). The newest signed binaries are those of
v0.5.12, which run only on the old network; they are kept here because they belong to the manifest of §1.2.
Built from tag `v0.5.12` with `scripts/release.sh v0.5.12`, i.e. `core.Version=v0.5.12`. The values are
those of the signed v0.5.12 manifest in [`vectors/release/`](vectors/release/):

| Platform | SHA-256 | Size (bytes) |
|---|---|---|
| darwin/arm64 | `fccb8f774ae7092f89a11ed46902cf7e5b2eee448185af811e9d9a119c198b83` | 8783442 |
| linux/amd64 | `20f1101d0058594e6a3d7d23e4ee8fed7ac723f0144e6c1c8feb6abc00a7cfca` | 9543840 |
| linux/arm64 | `40265cdce480f7816e7a2ce7746a1fe29f9d445db55a6e0ed93d1e71cbb9b6b8` | 8781984 |

The binaries are reproducible (same toolchain and flags give the same bytes; rebuilt for the v0.5.12
contract with Go 1.27.4, all three matched); the manifest is not, because `created` is the signing time.

### 7.3 Publishing (informative)

`scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed] [--instance-connect]`
(`scripts/publish.sh:1-484`). The version MUST be `vX.Y.Z`; the script refuses anything else, because the
version becomes a directory name and part of a command run on the coordinator.

0. (new) Refuses an environment holding exported shell functions (`BASH_FUNC_…`), then sets
   `PATH=/usr/bin:/bin:/usr/sbin:/sbin` and calls `aws`, `ykman` and `subspace` by the absolute paths found
   once on the caller's `$PATH` (`scripts/publish.sh:71-107`). Settings are `MASTER_STACK` (default
   `master`), `MASTER_NODE` (default `coordinator`), `MASTER_SSH_USER` (default `ec2-user`) and
   `MASTER_INSTANCE`, which has no built-in default: `--instance-connect` reads the stack's `InstanceId`
   output when it is unset (`scripts/publish.sh:398-402`). The region is fixed in the script. Before
   building it runs `scripts/release.sh --check-env` (`scripts/publish.sh:408`), so a toolchain §7.1
   refuses stops it early.
1. Refuses to run with uncommitted changes in `core`, `client`, `server`, `go.mod`, `go.sum`,
   `scripts/release.sh` or `scripts/releasetool` (`git status --porcelain` on those paths; `server` no longer
   exists at `fded081` and `master`, `relay` and `midway` are not checked, which doesn't matter for the client
   binary, the only one signed), and when a `go.work` or `go.work.sum` exists;
   and prints a loud warning, but continues, when `HEAD` is not the commit tagged with the version.
2. Decides who signs, before building (below).
3. Builds (`scripts/release.sh`) and lays out `dist/release/<v>/<os>-<arch>/subspace`.
4. Adds each entry of `EXTRA_BINARIES` with `releasetool add` (below), then runs `releasetool manifest`.
   Every `releasetool` run goes through `scripts/release.sh --releasetool`, with the build's toolchain,
   environment and fresh cache (§7.1).
5. Runs `releasetool show`: checks every file against the manifest and prints the version
   (with the sequence and the `expires` day: `release <v> (manifest of <created>, sequence <n>,
   current until <YYYY-MM-DD>, <n> bytes)`) and each platform's SHA-256 and size. This is what is about to be signed; nothing is signed before it is shown.
6. Runs `aws kms sign --message-type RAW` with both key aliases (`ED25519_SHA_512`, `ML_DSA_SHAKE_256`),
   base64-decoding the output into the `.sig` files.
7. Runs `releasetool verify`.
8. Unless `--no-upload`: uploads a tarball of the release directory and runs `sudo master release publish` and
   `sudo master release list` on the coordinator host (`scripts/publish.sh:346-358`). The upload is one
   `subspace ssh $MASTER_SSH_USER@$MASTER_NODE` login over the mesh (a security-key touch, [09](09-ssh.md)),
   unpacked as the `master` user into a `mktemp -d` directory under `/var/lib/master/incoming`.
   `--instance-connect` is the break-glass path through EC2 Instance Connect (SSH on port 22). Neither path
   reaches a master installed by `scripts/deploy-next.sh` (§4.3).

**Who signs.** The KMS key policies let only the deployment's release role sign, and
that role can only be assumed with MFA (`deploy/aws/hyperspace.yaml:218-331,702-714`). The script uses, in this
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
(space-separated; `scripts/publish.sh:54-62,431-436`, `scripts/releasetool/main.go:64-114`) adds a client built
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

`releasetool` (`scripts/releasetool/main.go:45-60`): `add <dir> <os>-<arch>=<file>@<sha256>`,
`manifest <version> <dir>`, `show <dir>`, `verify <dir>`; `testkeys` and `testsign` are for tests only.

### 7.4 Next builds (`scripts/deploy-next.sh build`, informative)

The binaries of the live next network come from `scripts/deploy-next.sh build` (`scripts/deploy-next.sh:95-111`),
not from §7.1–§7.3:

- `VERSION` defaults to `git describe --tags --always --dirty` (`scripts/deploy-next.sh:43`), e.g.
  `v0.5.14-16-gfded081`: a build version (§3.1), never a release version.
- For `linux/arm64`, `linux/amd64` and `darwin/arm64` it runs
  `CGO_ENABLED=0 GOOS=… GOARCH=… go build -trimpath -ldflags "-s -w -X …/core.Version=$VERSION"` for `master`,
  `relay`, `subspace` and `midway` (only `subspace` for darwin), into `dist/next/<version>/<os>-<arch>/`, with
  the caller's own `go` and environment: no `-buildvcs=false`, none of §7.1's environment, toolchain or cache
  checks. It copies the three `deploy/next/install-*.sh` scripts beside them and writes a `SHA256SUMS` file
  over everything.
- Nothing is signed and no manifest is made. `push` copies the directory to the deployment's S3 bucket; the
  host install scripts fetch their binary from there and check it against `SHA256SUMS` only.
- Devices get the client by hand: the operator copies `dist/next/<version>/<os>-<arch>/subspace` and runs
  `sudo ./subspace install` (`docs/deploy-next.md`, "Devices"). A v0.6.0-next client implementation is
  likewise installed by its own means; nothing on the next network offers it an update (§4.3).

---

## 8. Docs vs. code

- spec §8: releases are verified by "`subspace` (and `zeropoint`)". The gate is `midway` at `fded081` and has no
  update path. Only the `subspace` client is in the manifest (`scripts/release.sh` builds `midway`, for
  deployment by hand).
- `docs/deploy-next.md` ("Not in the prototype yet"): "release signing still goes through `scripts/publish.sh`
  and the KMS keys". Signing does, but `publish.sh` has no way to upload to a next master (§4.3, §7.3), and
  nothing in the next deployment publishes a release.
- `scripts/release.sh`'s header still says signing and notarization of macOS binaries happen in
  `scripts/release-macos.sh`; that script doesn't exist (spec §1a says so too).
- spec §8: "serves files only to enrolled nodes". This holds: node mTLS is required. Note, however, that
  non-strict nodes and relays are also served (§4).
- spec §1a (privileges) lists `update` as root-only and `update --check` as allowed to the CLI group; the daemon
  enforces exactly this split on the `release` socket command (§6.1).

## 9. Open questions

- Relays, midway and the master have no signed self-update path in v0.6.0-next. Whether a future manifest will list `relay`
  binaries is undecided; the file endpoint hard-codes `name == "subspace"`.
- The manifest has one entry per `os`/`arch` and one binary name, so two different clients for the same
  platform (for example two Windows builds) can't be in one release.
- Nothing in the release flow checks that the coordinator can serve the clients it offers a release to
  (§6.2 interop note); a manifest has no field for a minimum coordinator version, nor for the network
  generation. Old-network (v0.5.x) and next releases are signed by the same keys and differ only in their
  version numbers, so a next master that is offered a v0.5.x release with a higher number than its nodes'
  builds would hand it out as an upgrade (§4.3).
- How releases will be published for the next network (a tagged `v0.6.0` built with §7.1, an upload path to
  a master that is not a mesh node) is not decided at `fded081`.
- The freshness warnings (§3.2) are shown only when someone runs `subspace update` or `subspace
  doctor`; nothing checks them on a schedule, so a node nobody looks at does not notice withheld
  releases. Nothing re-signs a manifest before its `expires` either: keeping releases current is
  the publisher's job.
- The remembered sequence is per node and raised by `subspace update --check` too; a node that
  was once offered a manifest of a later sequence (another coordinator, a test deployment) warns
  on every later offer until a manifest of a higher sequence arrives. Only removing
  `release-sequence` resets it.
