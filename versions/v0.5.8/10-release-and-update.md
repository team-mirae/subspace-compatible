<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 10. Signed releases and client self-update

Release: **v0.5.8** (snapshot `f90ed2f`, tag `v0.5.8`). Citations are `path:LINE` relative to the snapshot root.

The manifest format, signature schemes, compiled-in release keys, the verification rules, and the paths,
requests and rate limits of the coordinator's two release endpoints are unchanged from v0.5.7.

**v0.5.8 changes these things:**

- **Release binaries may come gzip-compressed.** `hyperspace release publish` also stores a gzip copy of every
  binary, and the file endpoint sends it, with `Content-Encoding: gzip`, to a request that accepts gzip and has
  no `Range`. The manifest's SHA-256 and size are those of the decoded bytes (§4.2, §5.2).
- **Old releases are pruned.** Publishing keeps the newest three published versions and always the one on
  offer, and deletes the rest from the coordinator's disk (§5.2).
- **Version ordering knows builds between releases.** `release.Order` places `vX.Y.Z-N-g<commit>[-dirty]`
  after `vX.Y.Z` and before the next release, and reports `ErrUnordered` for anything else that is not a
  release (`dev`, a bare commit hash). `subspace update` refuses to act when the running version cannot be
  ordered, unless the daemon was started with `-allow-dev-update`; up to v0.5.7 such a build sorted below
  every release and took any signed release, the oldest one too, as an upgrade (§3.1, §6).
- **The client's download has its own timeout.** It is bounded by the 5-minute context of the staging call,
  not by the 75-second whole-request timeout of other coordinator calls (§6.1).
- **409 for certificates good only for renewing.** Both endpoints answer it, like every node endpoint but
  `/node/renew` (§4); the daemon renews and retries once on 409 for the manifest call (§6.1), and the CLI syncs the new binary to disk
  before and after the rename that installs it (§6.2 step 4). CLI output escapes the version strings it prints.
- **Publishing (informative):** `scripts/publish.sh` uploads with `subspace ssh` to the coordinator, which is a
  mesh node, with Instance Connect as a break-glass path; clients built elsewhere can join the manifest through
  `EXTRA_BINARIES` entries that name their SHA-256; every platform's hash is printed and checked before signing;
  the script warns when HEAD is not the tagged commit. `scripts/release.sh` also builds `zeropoint`. `releasetool`
  gains `add` and `show` (§7).

Apart from the version ordering, the download timeout, the retry on 409 and the synced install above, the
client's side of an update is the one of v0.5.7. It has differed from v0.2.1 since v0.3.x:
the daemon fetches over
the pinned mesh TLS connection, both daemon and CLI refuse to install a manifest older than the
running version, and staging needs a root caller (§6). v0.5.3 added one thing: the CLI
ends the mesh SSH session it was started from once it has printed its result (§6.2 steps 5 and 10).
v0.5.4 itself changed no step of the update; what it changed is what the daemon restart of step 6
does to established connections on the userspace datapath (§6.2 step 6). v0.5.5 and v0.5.6 changed
nothing in this chapter but the manifest and the hashes. v0.5.7 rate-limited both release endpoints (§4.3),
cached the coordinator's verification of the current release (§4.1) and moved signing to an MFA-gated release
role (§7.3).

A release is a **manifest** listing, per platform, the `subspace` client binary's SHA-256 and size. The manifest is
signed twice over its exact bytes:

- **Ed25519**, and
- **ML-DSA-65** (FIPS 204).

Both public keys are compiled into the client. The coordinator stores and serves releases but **cannot sign**
them. Clients, the coordinator and the release tool all require **both** signatures. Source: `core/release/release.go:1-9`.

---

## 1. Manifest (normative)

### 1.1 JSON schema

`release.Manifest` (`core/release/release.go:28-42`):

| JSON | Type | Meaning |
|---|---|---|
| `version` | string | `vX.Y.Z`, matching `^v(\d+)\.(\d+)\.(\d+)$` (ASCII digits) |
| `created` | time | RFC 3339. v0.5.8's tool writes UTC truncated to whole seconds, e.g. `2026-11-26T16:33:53Z`. |
| `files` | array of File | one entry per platform binary |

`release.File`:

| JSON | Type | Meaning |
|---|---|---|
| `os` | string | Go `GOOS` (`darwin`, `linux`) |
| `arch` | string | Go `GOARCH` (`amd64`, `arm64`) |
| `name` | string | binary name; always `subspace` in v0.5.8 (a binary added with `EXTRA_BINARIES` is stored and listed as `subspace` too, §7.3) |
| `sha256` | string | 64 **lowercase** hex digits |
| `size` | int64 | size in bytes, > 0 |

Unknown fields are ignored when the manifest is parsed (`encoding/json`, no `DisallowUnknownFields`).

### 1.2 Bytes that are signed

- The signatures cover the **exact bytes** of `manifest.json`. There is no canonicalization: verifiers MUST
  verify over the received bytes and parse only after both signatures pass.
- The manifest MUST be 1–4096 bytes (`MaxManifest = 4096`, the AWS KMS `RAW` message limit;
  `core/release/release.go:58-59`).

v0.5.8's `releasetool manifest` writes the manifest as follows (`scripts/releasetool/main.go:156-194`):

- Encoding is Go `json.Marshal` output: compact, no whitespace, no trailing newline. Field order is as in the tables
  above.
- `files` are in directory-name order (`os.ReadDir` sorts). Only directories named `<os>-<arch>` that contain a
  `subspace` file are included. Since v0.5.8 such a directory may hold a client built elsewhere, added by
  `releasetool add` (§7.3); it is listed like the others.

The signed v0.5.8 manifest (exact bytes, with both signatures, in [`vectors/release/`](vectors/release/)):

```json
{"version":"v0.5.8","created":"2026-11-26T16:33:53Z","files":[{"os":"darwin","arch":"arm64","name":"subspace","sha256":"d681e6f74202f74f7388524bff3d0a65888c4a14fef78c6068405834c91c4189","size":8682098},{"os":"linux","arch":"amd64","name":"subspace","sha256":"49d36c733a273f700f3ac82eb5472a162f5a6d92100db32d144411fbb8e7e97c","size":9429152},{"os":"linux","arch":"arm64","name":"subspace","sha256":"c3f827541ca71cb9200f883dc8e74d05ae1cfbfe4ad9ceeae39819cb4fcb61d3","size":8650912}]}
```

It is 481 bytes long and lists three files: `darwin/arm64`, `linux/amd64` and `linux/arm64`,
the three targets `scripts/release.sh` builds (§7.1). There is **no `windows/amd64` and no
`android` file** in it: v0.5.8 was published without `EXTRA_BINARIES`, and the upstream tree at `f90ed2f` has
no client for either. A client on a platform the manifest does not list cannot update from it: staging fails
with `release v0.5.8 has no build for <os>/<arch>` (§6.1 step 8).

### 1.3 Signed bundle

`release.Signed` (`core/release/release.go:44-49`) is how a manifest and its signatures travel together. Each field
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

Source: `scripts/publish.sh:86-90,341-342`, `core/release/release_test.go:162-196`.

The production keys are compiled in as SubjectPublicKeyInfo DER, in base64 (`core/release/keys.go:16-19`). Each was
generated in, and is held by, AWS KMS, under the key aliases `alias/subspace-release-ed25519` and
`alias/subspace-release-mldsa65`.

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
(`core/release/release.go:67-84`). Production binaries leave `testKeys` empty.

---

## 3. Verification rules (normative)

`release.Verify(signed, keys)` (`core/release/release.go:86-120`). Every party that accepts a release (client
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

   An empty `files` list passes `Verify`, but the coordinator refuses to publish it (§5).

**Binary check** (`File.Check`, `core/release/release.go:132-143`): read at most `size+1` bytes. The byte count MUST
equal `size`, and the lowercase hex SHA-256 MUST equal `sha256` (exact string compare).

**Interop note:** the hash comparison is a case-sensitive string compare. A manifest with uppercase hex passes
`Verify` (length 64) but never matches any binary.

**Test vector:** [`vectors/release/`](vectors/release/) holds the signed v0.5.8 manifest and
both raw signatures (`manifest.sig.ed25519`, 64 bytes; `manifest.sig.mldsa65`, 3309 bytes). With the
compiled-in keys of §2 both signatures MUST verify, and a verifier MUST reject the bundle after
any single bit of either signature or of the manifest is flipped. (Upstream's `release.Verify` at `f90ed2f`
accepts the bundle with the compiled-in keys and rejects every one of a sample of single-bit flips across the
three files; the three binaries it lists are reproduced byte for byte by the build of §7.1, §7.2.)

**Platform lookup** (`Manifest.Find`): first entry with `name == "subspace"`, `os == runtime.GOOS` and
`arch == runtime.GOARCH`.

### 3.1 Version comparison

**Changed in v0.5.8** (`core/release/release.go:145-249`; upstream finding #71).

A manifest's `version` is still a **release**, `^v(\d+)\.(\d+)\.(\d+)$` (`ParseVersion`, §3 rule 5). What a
node *runs* may also be a **build** (`ParseBuild`): what `git describe --tags --dirty` prints, which
`scripts/release.sh` uses when given no version:

```
^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-(\d{1,9})-g[0-9a-f]{4,40})?(-dirty)?$
```

i.e. `vX.Y.Z`, `vX.Y.Z-N-g<commit>` (N commits after the release), either optionally followed by `-dirty`
(built from a modified tree). Each number has at most 9 digits; the commit is 4–40 lowercase hex digits.

`release.Order(a, b)` returns −1, 0 or 1, or an error wrapping `ErrUnordered` (`release: version can't be
ordered`) with result 0 when either string is not a build. Builds are ordered by the key
`(X, Y, Z, N, dirty)`, with N = 0 for a release and dirty = 1 for `-dirty`, compared component by component.
So a build made after a release is newer than it and older than the next release; the commit hash plays no
part (two builds with the same N and different commits compare equal).

`release.Compare(a, b)` is `Order` for callers that cannot report an error: when `Order` has an answer it is
that; otherwise a string that is not a build sorts **below** every build, and two such strings compare equal.
In v0.5.8 the client's update decisions use `Order` (§6), not `Compare`; the coordinator uses `Compare` only to
sort its published releases (§5.3).

**Up to v0.5.7** `Compare` parsed releases only: everything else, `vX.Y.Z-N-g<commit>` and `vX.Y.Z-dirty`
included, sorted below every release. A client built that way (or `dev`) therefore took any offered release for
an upgrade, the oldest signed one included, and a node running `v0.5.7-3-gabc1234` was offered `v0.5.7` as
newer.

Vectors (`core/release/release_test.go:100-160`):

| a | b | Order | Compare |
|---|---|---|---|
| v0.1.4 | v0.1.5 | −1 | −1 |
| v0.1.10 | v0.1.9 | 1 | 1 |
| v1.0.0 | v1.0.0 | 0 | 0 |
| v2.0.0 | v10.0.0 | −1 | −1 |
| v0.1.4-57-g8f16cec | v0.1.4 | 1 | 1 |
| v0.1.4-57-g8f16cec | v0.1.5 | −1 | −1 |
| v0.1.4-57-g8f16cec | v0.1.4-58-g0123abc | −1 | −1 |
| v0.1.4-dirty | v0.1.4 | 1 | 1 (−1 up to v0.5.7) |
| v0.1.4-1-gabcdef0 | v0.1.4-dirty | 1 | 1 |
| v0.1.4-3-gabcdef0-dirty | v0.1.4-3-gabcdef0 | 1 | 1 |
| v0.5.7 | v0.5.7-3-gabc1234 | −1 | −1 (1 up to v0.5.7) |
| dev | v0.0.1 | ErrUnordered | −1 |
| 8f16cec | v0.0.1 | ErrUnordered | −1 |
| dev | 8f16cec | ErrUnordered | 0 |
| "" | v0.0.1 | ErrUnordered | −1 |

Strings that are not builds (`ErrUnordered` against anything, themselves included): `dev`, `""`, `8f16cec`,
`8f16cec-dirty`, `v1.2`, `1.2.3`, `v1.2.3-rc1`, `v1.2.3-4`, `v1.2.3-4-gXYZ`, `v1.2.3-4-g12`, `v1.2.3+meta`,
`" v1.2.3"`, `"v1.2.3\n"`, `v1.2.3-dirty-dirty`, `v1.2.3--dirty`, `v99999999999.0.0`,
`v1.2.3-99999999999-gabcdef0`, `V1.2.3` (`core/release/release_test.go:131-143`).

---

## 4. Node endpoints (normative)

Both are registered with node mTLS auth and, since v0.5.7, a per-node rate limit (§4.3)
(`server/coord/nodeapi.go:43,45`). Unlike most node endpoints, **neither
checks `strict` identity**: any node whose certificate is current may fetch, including a node whose owner or
tranche changed and that has not renewed yet, and including relay nodes. Since v0.5.8 a certificate that the
coordinator accepts for renewing only (expired within 30 days, or superseded; 03) is answered 409 here as on every
node endpoint but `/node/renew`.

### 4.1 `POST /api/v1/node/release`

- **Request body:** ignored. The client sends `{}`.
- **Processing:** the coordinator reads `<ReleaseDir>/current` on every request and answers with that
  version's signed bundle, which it has verified with `release.Verify`
  (`server/coord/release.go:243-286`, `server/coord/release.go:322-334`).
- *(Informative; changed in v0.5.7.)* The verification is done once per published manifest, not on every
  request as up to v0.5.6. The coordinator keeps, in memory, the last bundle that verified, together with its
  version and the size and modification time of its `manifest.json`. A request for which `current` names that
  version and `<ReleaseDir>/<version>/manifest.json` still has that size and time is answered from memory;
  otherwise the three files are read and verified again, and kept if they verify. A failure is not kept: every
  request that meets one reads and verifies again and gets 500. Because only `manifest.json` is looked at, a
  change to a signature file alone is not seen until the manifest file changes or the coordinator restarts.
  `hyperspace release publish` writes a new manifest file and `release offer` of another version changes the
  version (§5), so both take effect at the next request. Nothing a client sees depends on this, since clients
  verify the bundle themselves (§3).

| Status | Body |
|---|---|
| 200 | `{"signed":{"manifest":"<b64>","sig_ed25519":"<b64>","sig_mldsa65":"<b64>"}}` (`api.ReleaseResponse`, `core/api/api.go:770-774`) |
| 401 | node auth errors |
| 409 | `{"error":"this node certificate is expired or superseded; renew the node certificate"}` (**new in v0.5.8**; 03) |
| 429 | `{"error":"too many requests; try again in <n>s"}`, with `Retry-After: <n>` (**new in v0.5.7**, §4.3) |
| 421 | only with `-node-api-mesh-only`, when not reached under the mesh TLS name ([01 §5.1](01-pki.md)) |
| 404 | `{"error":"no release published"}`: no `current` file |
| 500 | `{"error":"the published release doesn't verify"}`: any other failure (bad `current`, missing files, verification failure) |

### 4.2 `GET /api/v1/node/release/{version}/{platform}/{name}`

Source: `server/coord/release.go:336-372`.

The path segments:

- `version` MUST match `vX.Y.Z`.
- `platform` MUST match `^[a-z0-9]+-[a-z0-9]+$` and has the form `<os>-<arch>`.
- `name` MUST be exactly `subspace`.

The coordinator serves `<ReleaseDir>/<version>/<platform>/subspace` for **any** published version still on disk,
not only the current one (since v0.5.8 older versions are pruned, §5.2). Every answer that is not an error
carries `Content-Type: application/octet-stream` and, since v0.5.8, `Vary: Accept-Encoding`.

**Gzip (new in v0.5.8;** `server/coord/release.go:343-359`, `server/coord/release.go:213-226`**).** When the
request has **no `Range` header** and its `Accept-Encoding` accepts gzip, and the release has a gzip copy
(`subspace.gz`, written by `release publish` since v0.5.8, §5.2), the coordinator answers 200 with
`Content-Encoding: gzip`, `Content-Length` = the size of the **compressed** file, and the gzip stream as the
body. Nothing else applies on this path: no `Last-Modified`, no conditional request, no 206; a `HEAD` gets the
same headers and no body. The gzip stream decodes to exactly the bytes the manifest's `sha256` and `size` describe;
a client MUST decode it before checking the file (`File.Check`, §3) and MUST apply its size bound to the decoded
bytes. "Accepts gzip" means: some comma-separated element of an `Accept-Encoding` header has the coding name
`gzip` (case-insensitive), and its parameters, with spaces removed and a leading `q=` stripped, are not `0`,
`0.0`, `0.00` or `0.000`. Only the first `gzip` element counts; `*` and `x-gzip` do not count. A release
published before v0.5.8 has no gzip copy and is always served plain.

Otherwise the coordinator serves the file itself with Go `http.ServeContent`, so these work:

- `Range`,
- `If-Modified-Since` and `Last-Modified`,
- `Content-Length`,
- `HEAD`, because Go's `GET` pattern also matches HEAD.

**Interop note (gzip):** Go's HTTP client sends `Accept-Encoding: gzip` by itself on a request without `Range` and
decodes the answer transparently, so v0.5.7 and v0.5.8 daemons (and every earlier Go client) receive the
compressed form from a v0.5.8 coordinator and check the decoded bytes, with no change on their side. An
independent client whose HTTP library adds `Accept-Encoding: gzip` without decoding, or that sends the header
itself, MUST decode the body when `Content-Encoding: gzip` is present; one that cannot SHOULD send no
`Accept-Encoding` (or `identity`). Hashing the raw body of a gzip answer never matches the manifest.

| Status | Body |
|---|---|
| 200 | `Content-Type: application/octet-stream`, `Content-Encoding: gzip`, the compressed binary (gzip path above, **new in v0.5.8**) |
| 200 / 206 | `Content-Type: application/octet-stream`, the binary |
| 401 | node auth errors (JSON) |
| 409 | as in §4.1 (**new in v0.5.8**) |
| 421 | as in §4.1 |
| 429 | as in §4.1 (**new in v0.5.7**, §4.3); `HEAD` and `Range` requests are counted and refused like any other (the answer to a `HEAD` has no body) |
| 404 | `{"error":"no such release file"}`: bad segment, missing file, or not a regular file |

### 4.3 Rate limits (new in v0.5.7)

Source: `server/coord/limits.go:36-37,64-65,180-199`, `server/coord/nodeapi.go:43,45,150-157`; test
`TestNodeReadLimits`, `server/coord/limits_test.go:79-113`. The general rules are in 03 §3.1. Unchanged in
v0.5.8.

Each node has two budgets, kept in memory per node id and full again after a coordinator restart (a node's bucket
starts full; the v0.5.8 option of starting buckets low is used only for limits keyed by client address, 03):

| Call | Burst | Then one more every |
|---|---|---|
| `POST /api/v1/node/release` (the manifest, §4.1) | 10 | 1 min |
| `GET /api/v1/node/release/{version}/{platform}/{name}` (a file, §4.2) | 6 | 30 min |

- A call past its budget is answered **429** with header `Retry-After: <n>` (the whole seconds until the next
  token, rounded up) and the JSON body `{"error":"too many requests; try again in <n>s"}`.
- The limit is taken after node authentication and before anything else, so a request that would end in 404
  or 500 is counted and can be refused too.
- **Every request for a file counts**, whatever its method and headers and whatever it leads to: a `HEAD`, each
  `Range` request of a download fetched in parts, a conditional request answered 304, a request for a file that
  does not exist. A client that downloads one binary in many ranges uses one token per range.
- The budgets belong to the node, not to a version or platform, and are the same for every node whatever its
  tranche or state.
- Up to v0.5.6 neither call was limited.

What the v0.5.8 client spends (§6): `subspace update --check`, and a `subspace update` that finds nothing newer,
one manifest call; a `subspace update` that installs, two manifest calls (the check, then the stage) and one
file request, a single `GET` for the whole binary without `Range` (and with `Accept-Encoding: gzip`). It does not
retry a 429. A manifest call answered 409 is sent once more after the node renewed its certificate (§6.1), which
spends one more manifest token; v0.5.7 spent the same, without that retry.

A coordinator SHOULD limit these calls similarly. One that does MUST admit at least the calls of one update
(two manifest calls and one whole-file `GET`) from a node that made no other release call shortly before.
A client that fetches a file in parts SHOULD keep the number of requests per binary well below the burst.

---

## 5. Coordinator release store and `release publish`

Source: `server/coord/release.go:23-319`, `server/hostctl/commands.go:714-753`.

### 5.1 Layout

`ReleaseDir = <data>/releases` (`server/cmd/hyperspace/main.go:247`):

```
<ReleaseDir>/current                      "vX.Y.Z\n" (whitespace-trimmed when read)
<ReleaseDir>/<vX.Y.Z>/manifest.json
<ReleaseDir>/<vX.Y.Z>/manifest.sig.ed25519
<ReleaseDir>/<vX.Y.Z>/manifest.sig.mldsa65
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace.gz   (new in v0.5.8: gzip of the file above, §4.2)
```

### 5.2 `hyperspace release publish <dir>`

The coordinator MUST NOT offer a release that fails any of these steps:

1. Read the three manifest files from `<dir>` and run `release.Verify` with the compiled-in keys.
2. Reject if `files` is empty (`release lists no files`).
3. Check every `<dir>/<os>-<arch>/<name>` with `File.Check`.
4. Copy the manifest files and the listed binaries only into `<ReleaseDir>/<version>.tmp`, each with
   `O_EXCL`, mode 0644.
5. **Re-check every copied binary.** **New in v0.5.8:** for each listed file named `subspace`, write
   `<file>.gz` beside it (gzip, best compression, `O_EXCL`, mode 0644) and check that it decodes to exactly the
   file the manifest describes (`File.Check` on the decoded stream); a failure aborts the publish like a failed
   check (`server/coord/release.go:120-141`, `server/coord/release.go:180-211`).
6. Replace `<ReleaseDir>/<version>` by renaming (a version published again, for example to add a platform, is
   replaced as a whole).
7. Write `current` atomically (tmp + rename).
8. **New in v0.5.8: prune** (`pruneReleases`, `server/coord/release.go:153-176`; upstream finding #123). List the
   published versions (directories whose name is a release, §5.3), newest first, and remove every one except
   the newest **three** and the current one. So three versions stay when the current one is among the newest
   three, four when it is older. A failure to remove one is logged and does not fail the publish. Only
   `release publish` prunes; `release offer` does not. Up to v0.5.7 every published version stayed on disk.

On success it prints `published <version> (<os>/<arch>, …); nodes are now offered it`.

**Interop note (pruning):** a release that was pruned can no longer be downloaded (404 `no such release file`,
§4.2) nor offered again (`release offer` fails with `no published release <v>`). A client that fetched the
manifest of the current release always finds its files; only a client that holds on to an older manifest and
asks for its files later can meet the 404.

### 5.3 Other commands

- `hyperspace release offer <version>`: re-verifies the stored manifest and points `current` at it, and prints
  `nodes are now offered <version>`. This can "roll back" the offer, but clients never install a lower version
  (§6). Since v0.5.8 only the versions that pruning left can be offered.
- `hyperspace release list`: prints a table `VERSION  OFFERED`, the versions newest first (`release.Compare`
  over the directory names that are releases), with `current` in the second column of the one on offer.

---

## 6. Client update flow

There is **no automatic update** in v0.5.8. Updates happen only when a user runs `subspace update`.

### 6.1 Daemon side: socket command `release`

The CLI sends `{"cmd":"release","name":"check"}` (manifest only) or `{"cmd":"release"}` (manifest plus staged
binary). The daemon extends its socket deadline to `LongCallTimeout = 6 min` for this command
(`client/daemon/socket.go:330-331`, `client/daemon/socket.go:226-228`).

**Authorization** (unchanged since v0.5.7, `client/daemon/socket.go:55-119`): the daemon reads the caller's uid from the socket's
peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS). `release` with `name` `check` is allowed to
any caller that can open the CLI socket (root and the `subspace` / `admin` group); `release` without it (staging a
binary) and `reexec` need a caller whose uid is 0 or the daemon's own effective uid. Others get the response
`{"error":"this command needs root (run it with sudo)"}`. The gate-only socket answers neither. The socket's
v0.5.8 bounds on request size, time to send and concurrent callers are in 12.

`FetchRelease` (`client/daemon/update.go:36-109`):

1. Needs the tunnel session. If there is none, the error is `the tunnel is down (subspace up)`.
2. Loads the keys with `release.Trusted()`.
3. Uses a 5-min context.
4. Fetches with `POST /api/v1/node/release` over the session's coordinator client, which since v0.5.7
   authenticates the coordinator by the pinned mesh root ([01 §5.1](01-pki.md)). **New in v0.5.8:** a 409 answer
   makes the daemon renew its node certificate and, if that gave it a new one, ask once more; a 401 is asked
   again only if the node's certificate changed meanwhile (`client/daemon/update.go:51-58`,
   `client/daemon/sync.go:469-492`).
5. Runs `release.Verify`.
6. If `check`, returns `{"running":<core.Version>,"offered":<m.version>,"signed":{…}}`, plus
   `"dev_update":true` when the daemon was started with `-allow-dev-update` (**new in v0.5.8**).
7. Otherwise refuses a manifest that `CheckUpgrade(running, offered, allowSame = true, devUpdate)` refuses
   (`client/daemon/update.go:67-72`, `client/daemon/update.go:111-151`); `allowSame` lets the same version be
   staged for `--force`. This compares the manifest actually being staged, which may differ from the one an
   earlier `check` returned. **Changed in v0.5.8:** the order is `UpgradeOrder` (below), so besides
   `release <offered> is older than the running <running>; not downgrading` the staging call can fail because the
   running version cannot be ordered.
8. Finds the file for `runtime.GOOS/GOARCH` (error `release <v> has no build for <os>/<arch>`).
9. Downloads `GET …/release/<v>/<os>-<arch>/subspace` into `<StateDir>/update/subspace-<v>.part`:
   - directory mode 0700, file mode 0700,
   - at most `maxBinary = 256 MiB` (of decoded bytes),
   - a non-200 response is an error,
   - **new in v0.5.8:** with the session's current client and without the 409 retry of step 4 (a partial file
     would stay); the request carries Go's automatic `Accept-Encoding: gzip`, and a gzip answer (§4.2) is decoded
     on the way (`client/control/control.go:474-499`);
   - **new in v0.5.8:** bounded by the 5-minute context of step 3 only. The download uses an HTTP client without
     the whole-request timeout of the other calls (the server must still send the response headers within
     70 s); a download given no deadline would get 30 minutes (`downloadTimeout`, `client/control/control.go:59-61`,
     `client/control/control.go:132-138`).
10. Runs `File.Check`, then renames to `<StateDir>/update/subspace-<v>`.
11. Returns `staged` = that path.

**`UpgradeOrder(running, offered, devUpdate)`** (**new in v0.5.8**, `client/daemon/update.go:111-134`) returns
1 (offered is newer), 0 (same) or −1 (older), or an error:

- `offered` MUST be a release (`ParseVersion`), else `the offered version "<o>" is not a release (vX.Y.Z): not
  updating`. (A verified manifest always is.)
- Otherwise it is `release.Order(offered, running)` (§3.1). If `running` cannot be ordered (`dev`, a bare commit
  hash), the answer is 1 when `devUpdate` is set, and otherwise the error `this build's version is "<r>", which
  can't be placed among the releases, so there is no telling whether <o> is an upgrade: not updating. Install a
  release by hand, or start the daemon with -allow-dev-update to let a release replace this build (release:
  version can't be ordered)`.

`CheckUpgrade(running, candidate, allowSame, devUpdate)` (`client/daemon/update.go:136-151`) returns that error,
or `release <c> is older than the running <r>; not downgrading` for −1, or `release <c> is the running version`
for 0 without `allowSame`.

`devUpdate` is the daemon's `-allow-dev-update` flag (`subspace daemon -allow-dev-update`, default off;
`client/cmd/subspace/main.go:112`, 12). Up to v0.5.7 there was no such flag: a running version that was not
`vX.Y.Z` sorted below every release (§3.1), so every release was an upgrade for it.

`ReleaseInfo` JSON (`client/daemon/update.go:21-31`):

| JSON | Type | Encoding |
|---|---|---|
| `running` | string | |
| `offered` | string | |
| `signed` | Signed | omitempty |
| `staged` | string | omitempty |
| `dev_update` | bool | omitempty; **new in v0.5.8**: the daemon runs with `-allow-dev-update` |

**Interop note (v0.5.7 clients):** the v0.5.7 control HTTP client has a whole-request `Timeout` of
`DefaultLongPoll + 20 s = 75 s`, which applies to the download body too, so on a v0.5.7 node a binary that takes
longer than about 75 s to download fails even though the context allows 5 min. v0.5.8 keeps that timeout for
every other call (`client/control/control.go:127-139`) and downloads with a second client without it. Against a
v0.5.8 coordinator a v0.5.7 node receives the gzip form (§4.2), about 60 % smaller, which makes the limit less
likely to bite.

**429 (new with a v0.5.7 coordinator, §4.3).** Neither the v0.5.7 nor the v0.5.8 client changed for it. A refused manifest call
fails the socket command with `coordinator: coordinator: too many requests; try again in <n>s (HTTP 429)` (the
control client's error text, `coordinator: <error> (HTTP <code>)`, prefixed once more by `FetchRelease`,
`client/daemon/update.go:51-58`, `client/control/control.go:147`). A refused download fails it with
`coordinator: Too Many Requests (HTTP 429)`: the download reports only the status text of a non-200 answer and
does not read its body (`client/control/control.go:494-496`), and the `.part` file is removed
(`client/daemon/update.go:100-103`). Neither call is retried, `Retry-After` is not read, and the CLI ends with
that error; nothing has been installed at that point. Earlier clients behave the same way.

### 6.2 CLI side: `subspace update [--check] [--force] [--timeout 30s] [--socket PATH]`

Source: `client/cmd/subspace/update.go:22-256`.

1. Call `release check` and compute `cmp = UpgradeOrder(running, offered, dev_update)` (§6.1). **Changed in
   v0.5.8:** up to v0.5.7 this was `Compare(offered, running)`. If `UpgradeOrder` fails (the running version
   cannot be ordered and the daemon has no `-allow-dev-update`), the command fails with its error, with
   `--check` too. The `running` and `offered` strings are escaped for the terminal before they are compared and
   printed (control, C1, bidi and format characters; 12).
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
   then `CheckUpgrade(running, m.version, --force, dev_update)` (§6.1), which refuses a version it cannot
   order, a lower version (`release <v> is older than the running <r>; not downgrading`) and, without `--force`,
   the same version (`release <v> is the running version`), deleting the staged file in each case; then `Find`,
   then `File.Check` on the staged file. The CLI does not trust the daemon or the staged file. (Before step 3
   it prints `downloading <offered> for <os>/<arch>...`.)
4. Install (**changed in v0.5.8**, `installBinary`, `client/cmd/subspace/update.go:168-186`; `replaceWith`,
   `client/cmd/subspace/tools.go:114-149`; upstream finding #76):
   - Hard-link the current binary to `<target>.prev` (an existing `.prev` is removed first). If that fails, the
     command fails with `keep the previous binary: <error>` and nothing is replaced.
   - Write the staged file to a temp file `.<base>.new-*` in the target's directory, set mode 0755, **fsync** it,
     close it, and rename it onto `<target>`. This is atomic, and the running daemon keeps its inode. Then
     fsync the directory (best effort).
   - Delete the staged file.

   Up to v0.5.7 the temp file was `.subspace-update-*`, made before the `.prev` link, and nothing was synced: on
   XFS a crash right after the rename could leave a zero-length binary.
5. **New in v0.5.3:** look for the SSH session this command runs in, if it came in over the mesh: the `sshd*`
   processes among the command's ancestors that hold an established connection to an sshd port on one of
   the node's mesh addresses (the lookup of `subspace evict-ssh`; [12 §12.1.10](12-local-interfaces.md),
   [09 §5.7](09-ssh.md)). Then run `<target> install --refresh-unit`. If its stdout contains `refreshed`,
   restart with `systemctl restart subspace` (since v0.5.8 `systemctl` is run from the first of `/usr/sbin`,
   `/usr/bin`, `/sbin`, `/bin` that has it, never through `PATH`). Otherwise send socket command
   `{"cmd":"reexec"}`. Since v0.5.8 the processes found are pinned to their identity (start time and command,
   [09 §5.7](09-ssh.md)) before the restart, and signalled in step 10 only if they still have it.
6. **Re-exec** (`client/daemon/update.go:165-196`): the daemon replies and waits 200 ms. It then:
   - stops the tunnel (keeping `Up` in the saved state); **new in v0.5.4:** a userspace datapath saves its
     packet filter's flow table to `<state>/flows.json` as it closes, and the new process takes it over, so
     connections through the tunnel are no longer cut by the filter ([04 §13.4](04-netmap-and-policy.md)). The
     same happens on the `systemctl restart` path of step 5. It needs a v0.5.4 or later daemon on **both**
     sides of the restart: the daemon that an update to v0.5.4 replaces saves nothing. (The v0.5.8 filter
     writes its saved table in the form an older daemon reads, so a rollback to v0.5.7 takes it over too; 04),
   - removes the CLI socket,
   - calls `execve(<own executable path>, os.Args, os.Environ())`. The PID stays the same.

   On Linux, the `" (deleted)"` suffix is removed from the executable path. If exec fails, the daemon re-listens
   on the CLI socket and restarts the tunnel. Only the daemon's own path is ever executed.

   **What peers see (new in v0.5.8):** the restarted daemon starts a new session with a new session token, and
   reports the new client version. v0.5.8 peers that may open connections to the node take either as a restart
   and replace their PQ PSK with it at once (an update counts as a restart even from a v0.5.7 daemon, which sends
   no token, because the version in the map changes); see 06 and 04. v0.5.7 peers do nothing of the kind and
   re-key at their next rotation, as before.
7. Wait up to `--timeout` (polling `status` every 500 ms) until `status.version == <new version>`. If the tunnel
   was up before, also wait until `running` is true.
8. If the wait fails: print `the new version didn't come up (<reason>); rolling back to <old>` on stderr,
   rename `.prev` back to the target and re-exec again. The command then fails with
   `update to <v> failed; still running <old>`.
9. On success, print `updated <old> -> <new>; tunnel up, N peers (M live)` (or `tunnel down`). Since v0.5.8
   both versions, and the reason printed in step 8, are escaped for the terminal.
10. **New in v0.5.3:** if step 5 found processes, then after the result of step 8 or 9 is printed (after a
    rollback the CLI prints `subspace: <error>` on stderr itself), print
    `ending this ssh session: it came in over the mesh and doesn't survive the daemon restart` on stdout, wait
    300 ms and send them SIGTERM; exit 0 after a success and 1 after a rollback. Upstream's reason: the
    daemon restart of steps 5–6 cuts inbound mesh connections without closing them, so the session the
    update was started from would hang, as it does up to v0.5.2. (Since v0.5.4 the userspace filter keeps
    its flows across the restart, step 6; the CLI ends the session all the same.) Other sessions are not touched
    (`client/cmd/subspace/update.go:121-143,164`, `client/cmd/subspace/evict.go:180-218`).

The version check of step 1 alone compares the manifest from the first fetch; since v0.5.7 the client also checks
the manifest being installed (§6.1 step 7 and step 3 here), because whoever answers for the coordinator could
offer a newer release to the check and an older signed one to the stage.

**Interop note (upgrading to v0.5.8):** the success test of step 7 only needs the new daemon to report the new
version and a running tunnel, and a v0.5.8 daemon reports both as soon as its tunnel session starts, without
having reached the coordinator. A v0.5.8 client cannot reach a coordinator that lacks the mesh TLS certificate
(v0.2.x, [01 §5.1](01-pki.md)), so if a v0.5.8 release is published on a v0.2.x coordinator, `subspace update`
reports success, after which the node can neither sync (it fails closed when its map lease expires, 24 h) nor
fetch another release to roll back. Upgrade the coordinator before publishing a v0.5.8 client release. A v0.5.7
coordinator serves a v0.5.8 release to v0.5.8 and older clients unchanged, only without the gzip form.

**Interop note (development builds):** a node whose running version is `dev` or another string that is not a
build (§3.1) cannot be updated by a v0.5.8 `subspace update` unless its daemon runs with `-allow-dev-update`;
`--check` fails too. A build such as `v0.5.8-3-gabc1234` is newer than `v0.5.8`, so it is told `running … is
newer than the offered …; not downgrading` until a later release is offered.

**macOS (informative):** v0.5.8 verifies macOS updates with the release keys only. There is no Developer ID check
(spec §8 "Deviation").

---

## 7. Building and publishing

### 7.1 Reproducible build

`scripts/release.sh [version]` (`scripts/release.sh:1-26`):

```sh
CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$version" \
  -o dist/${os}_${arch}/subspace ./client/cmd/subspace
```

- The script builds for `linux/amd64`, `linux/arm64` and `darwin/arm64`. On Linux it also builds `hyperspace`,
  `relay` and, **since v0.5.8**, `zeropoint` (into `dist/<os>_<arch>/`). Only `subspace` goes into a release.
- It writes `dist/SHA256SUMS`.
- macOS binaries are **not** code-signed by this script.

Without an explicit version the script takes `git describe --tags --dirty` (a build version, §3.1), and a plain
`go build` leaves `core.Version` at `dev` (`core/core.go:12`); since v0.5.8 neither of those can be updated from by
`subspace update` without `-allow-dev-update` if it is `dev` (§6.1).

### 7.2 v0.5.8 client hashes

Built from commit `f90ed2f` (tag `v0.5.8`) with `scripts/release.sh v0.5.8`, i.e. `core.Version=v0.5.8`. The
values are those of the signed v0.5.8 manifest in [`vectors/release/`](vectors/release/) (`created`
`2026-11-26T16:33:53Z`):

| Platform | SHA-256 | Size (bytes) |
|---|---|---|
| darwin/arm64 | `d681e6f74202f74f7388524bff3d0a65888c4a14fef78c6068405834c91c4189` | 8682098 |
| linux/amd64 | `49d36c733a273f700f3ac82eb5472a162f5a6d92100db32d144411fbb8e7e97c` | 9429152 |
| linux/arm64 | `c3f827541ca71cb9200f883dc8e74d05ae1cfbfe4ad9ceeae39819cb4fcb61d3` | 8650912 |

No other platform is in the manifest (§1.2).

The binaries are reproducible (same toolchain and flags give the same bytes; rebuilding `f90ed2f` with the build
command of §7.1 and Go 1.27.4 gives all three exactly); the manifest is not, because `created` is the signing
time.

### 7.3 Publishing (informative)

`scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed] [--instance-connect]`
(`scripts/publish.sh:1-353`). At most one mode may be given, and `--instance-connect` may be added to any;
anything else prints the usage and exits 2. **New in v0.5.8:** the version must be `vX.Y.Z` exactly (it becomes
a directory name and part of a command run as root on the coordinator), else `publish: '<v>' is not a version
(vX.Y.Z)` and exit 2 (`scripts/publish.sh:72-78`).

**Who signs (changed in v0.5.7).** The two KMS release keys now let only one identity sign: the coordinator
stack's `ReleaseRole`. Their key policies deny `kms:Sign` to every other principal and deny `kms:CreateGrant`
to everyone, and the role can be assumed only by the operator principal with MFA
(`aws:MultiFactorAuthPresent`, and an MFA age below `ReleaseMfaMaxAge`, default 3600 s, where the session
carries one); the role has no permissions of its own: the two key policies name it and nothing else does
(`deploy/aws/hyperspace.yaml:73-80,198-262,296-320,564-588`). Unchanged in v0.5.8. Up to v0.5.6 the script signed with the
operator's own session. The keys themselves, their aliases, the algorithms and so the signatures a verifier
sees are unchanged (§2).

The script picks how to sign before it builds (`scripts/publish.sh:22-31,136-165`):

- `RELEASE_PROFILE=<name>`: an AWS CLI profile that assumes the role with `mfa_serial`; the CLI asks for the
  code.
- otherwise the role named by `RELEASE_ROLE_ARN`, or by the stack's `ReleaseRoleArn` output (stack
  `HYPERSPACE_STACK`, default `hyperspace`): the script assumes it with the current session for 1800 s. This
  works only when that session is MFA-authenticated. If it fails, the script prints the two ways to sign and
  exits 1; nothing has been built or signed.
- if the stack has no `ReleaseRoleArn` output (a stack from before the release role): the current credentials,
  as up to v0.5.6.

Steps, by mode (`scripts/publish.sh:263-353`):

| Step | no mode | `--no-upload` | `--manifest-only` | `--signed` |
|---|---|---|---|---|
| 0. Check that the upload can work (below) | yes | no | no | yes |
| 1. Refuse to run with uncommitted changes in `core`, `client`, `server`, `go.mod`, `scripts/release.sh` or `scripts/releasetool` (v0.5.7: the first three only) | yes | yes | yes | no |
| 1a. Warn when HEAD is not the commit tagged `<v>` (**new in v0.5.8**) | yes | yes | yes | no |
| 2. Pick the signer (above) | yes | yes | no | no |
| 3. Build (`scripts/release.sh`), lay out `dist/release/<v>/<os>-<arch>/subspace`, add `EXTRA_BINARIES` (**new in v0.5.8**), run `releasetool manifest` | yes | yes | yes | no |
| 3a. Run `releasetool show`: print every platform's SHA-256 and size after checking each file against the manifest (**new in v0.5.8**) | yes | yes | yes | yes |
| 4. Sign: `aws kms sign --message-type RAW` with both key aliases (§2), base64-decoding the output into the `.sig` files | yes | yes | no | no |
| 5. Run `releasetool verify` on `dist/release/<v>` | yes | yes | no | yes |
| 6. Upload and run `hyperspace release publish` on the coordinator host (**changed in v0.5.8**, below) | yes | no | no | yes |

- `--no-upload` ends after step 5 with `signed release in dist/release/<v> (not uploaded)`.
- `--manifest-only` ends after step 3a. It prints `manifest written: dist/release/<v>/manifest.json` and the two
  `aws kms sign` commands to run in the AWS console (CloudShell) as the release role, "if the hashes above are
  the ones you expect", for operators whose only MFA is a security key or passkey, which cannot answer an MFA
  prompt from the CLI. The operator downloads the two signature files into `dist/release/<v>/` and continues
  with `--signed`.
- `--signed` builds nothing: it needs `manifest.json`, `manifest.sig.ed25519` and `manifest.sig.mldsa65` to
  exist and be non-empty in `dist/release/<v>` (else `publish: <file> is missing; run --manifest-only first and
  sign the manifest`), shows the hashes (step 3a), verifies them and the binaries (step 5) and uploads.
- With a profile signer, `signing as <arn>` is printed after step 3a, and that is where the AWS CLI asks for the
  MFA code: the hashes are on screen before anything is signed (`scripts/publish.sh:167-178`).

**Tag check (new in v0.5.8,** `scripts/publish.sh:194-220`**).** If `refs/tags/<v>` does not name HEAD's commit
(no such tag, or a tag at another commit), the script prints a framed warning on stderr (`WARNING: HEAD is not
the tag being published.`, the short HEAD commit with `git describe --tags --always --dirty`, and how to fix it)
and goes on: the first build of a version is often made before its tag is pushed.

**Clients built elsewhere (new in v0.5.8,** `scripts/publish.sh:42-50,300-305`, `scripts/releasetool/main.go:63-114`**).**
`EXTRA_BINARIES` holds space-separated entries `<os>-<arch>=<file>@<sha256>`, e.g.
`windows-amd64=/path/to/subspace.exe@<64 hex digits>`, the hash being the one the build that made the file
reported. For each, `releasetool add dist/release/<v> <entry>`:

- requires `<os>-<arch>` to match `^[a-z0-9]+-[a-z0-9]+$` and the part after the last `@` to be 64 hex digits
  (case-insensitive), else fails;
- refuses a platform that is already in the directory (one this repository builds: `<p> is built from this
  repository; not replacing it with <file>`);
- copies the file to `<os>-<arch>/subspace` (created with `O_EXCL`, mode 0755), hashing it as it is copied, and
  removes it again with `<file> has SHA-256 <got>, not the <want> given for <p>: not added` if the hash differs;
- prints `added <p> from <file> (SHA-256 as given)`.

Any failure stops the script with `publish: EXTRA_BINARIES entries are <os>-<arch>=<file>@<sha256>; the hash
is the one the file's own build reported`. The binary is then listed in the manifest like the others, under the
name `subspace`, so a Windows client finds it with `Find("subspace", "windows", "amd64")` and downloads
`…/release/<v>/windows-amd64/subspace` (§4.2). The release role signs only bytes whose hash the builder named;
up to v0.5.7 (commit `67796f0`, which first let such clients join, is part of v0.5.8) nothing of the kind existed.
Publishing the same version again to add a platform replaces the release on the coordinator (§5.2 step 6);
nodes already on that version do not install it again (§6.2 step 1).

**`releasetool show <dir>`** (`scripts/releasetool/main.go:116-154`) parses `manifest.json`, requires a release
version and at least one file, requires every entry to be `<os>-<arch>` matching the pattern above with name
`subspace`, checks each file with `File.Check`, and prints

```
release <v> (manifest of <created RFC 3339>, <n> bytes), SHA-256 of each client:
  <os>-<arch padded to 16> <sha256>  <size padded to 9> bytes
```

**Upload (changed in v0.5.8,** `scripts/publish.sh:222-261`, `scripts/publish.sh:347-353`**).** The release
directory is packed as `release.tgz` (`tar --no-xattrs`, `COPYFILE_DISABLE=1`) and fed on standard input to a
script run on the coordinator host as `HYPERSPACE_SSH_USER` (default `ec2-user`):

```sh
set -eu
incoming=/var/lib/hyperspace/incoming
sudo install -d -o hyperspace -g hyperspace -m 0750 "$incoming"
dir=$(sudo -u hyperspace mktemp -d "$incoming/publish.XXXXXXXX")
# (refuses a directory that is not "$incoming"/publish.<8 characters>)
trap 'sudo rm -rf "$dir"' EXIT
sudo -u hyperspace tar -xzf - -C "$dir"
sudo hyperspace release publish "$dir/<v>"
sudo hyperspace release list
```

- **Default: over the mesh.** `subspace ssh <user>@<node> -- "<script>" < release.tgz`, `<node>` being
  `HYPERSPACE_NODE` (default `coordinator`): the coordinator host is enrolled as a mesh node of its own tranche
  and reached like any other node ([09](09-ssh.md)), so the upload needs the publisher's daemon to be up, a
  policy that grants the login, and, where the target requires it, the user's security-key touch on the link
  `subspace ssh` prints. No AWS session is involved. Before building, the script checks that the `subspace` CLI
  is installed and stops otherwise.
- **`--instance-connect`: break-glass,** for when the mesh cannot be used. It generates a throwaway Ed25519 key,
  pushes it with `aws ec2-instance-connect send-ssh-public-key` (as `OPERATOR_PROFILE`, a profile for the stack's
  MFA-gated `OperatorRole`, if set, else with the current session, with a warning that it carries no MFA) and
  runs the same script through `aws ec2-instance-connect open-tunnel` as `ProxyCommand`, accepting the first host
  key seen. It prints a `BREAK-GLASS` notice; the stack sends an `AlertInstanceConnect` email.
  `HYPERSPACE_INSTANCE` and `OPERATOR_PROFILE` are checked before the build (`i-` and hex digits; letters, digits,
  `_`, `.`, `-`).

Up to v0.5.7 the upload always went through EC2 Instance Connect with the operator's own session, which had no
MFA: it copied the tarball to `/tmp/subspace-release.tgz` and unpacked it as root into the fixed directory
`/var/lib/hyperspace/incoming/<v>`.

The script never asks for, prints or stores a credential or an MFA code. However a release was signed, what
is uploaded has passed `releasetool verify` locally, and `hyperspace release publish` verifies it again before
offering it (§5.2).

---

## 8. Docs vs. code

- spec §8: releases are verified by "`subspace` (and `zeropoint`)". v0.5.8 has no update path for `zeropoint`.
  Only the `subspace` client is in the manifest; `scripts/release.sh` now builds `zeropoint` (§7.1), but no
  release carries it.
- spec §8: "serves files only to enrolled nodes". This holds: node mTLS is required. Note, however, that
  non-strict nodes and relays are also served (§4).
- spec §1a (privileges) lists `update` as root-only and `update --check` as allowed to the CLI group; the daemon
  enforces exactly this split on the `release` socket command (§6.1).
- spec §8 "As built" describes signing by the MFA-gated release role as §7.3 does. It does not mention the
  per-node limits on the two release endpoints (§4.3).
- spec §10 (gate configuration and releases): "Release binaries are also stored gzip-compressed and served that
  way to clients that accept it; hashes are over the decoded bytes. The download has its own timeout." Matches
  the code, with two details the spec leaves out: a `Range` request is always served plain, and a release
  published before v0.5.8 has no gzip copy (§4.2). "Its own timeout" is the 5-minute staging context in
  practice; the 30-minute `downloadTimeout` applies only to a caller without a deadline (§6.1 step 9).
- spec §10 (database): "publishing keeps the newest three releases and always the one on offer". In the code the
  one on offer counts toward the three when it is among the newest (§5.2 step 8), so three or four versions
  stay.
- spec §10 (releases and scripts): "`subspace update` refuses to act on a version it cannot place". Matches,
  with the `-allow-dev-update` exception spec §10 names under "Updates" (§6.1). `--check` is refused too.
- spec §10 (releases and scripts): "`scripts/publish.sh` uploads with `subspace ssh ec2-user@coordinator` … into
  a `mktemp -d` directory". The node name and user are defaults (`HYPERSPACE_NODE`, `HYPERSPACE_SSH_USER`), and
  the directory is made under `/var/lib/hyperspace/incoming` as the `hyperspace` user (§7.3). Spec §3d and §7
  still say the coordinator is never a mesh node and is reached only through Instance Connect; spec §10 (AWS)
  says that text was left unchanged.
- spec §10: "Every platform's hash is printed and checked before any signature is asked for." With
  `--manifest-only` and `--signed` the console does the signing; the script prints the hashes before it prints
  the console steps and before it verifies (§7.3).

## 9. Open questions

- Relays, gates and the coordinator have no signed self-update path in v0.5.8. Whether a future manifest will
  list `relay` or `zeropoint` binaries is undecided; the file endpoint hard-codes `name == "subspace"`.
- Nothing in the release flow checks that the coordinator can serve the clients it offers a release to
  (§6.2 interop note); a manifest has no field for a minimum coordinator version.
- A Windows or Android client added with `EXTRA_BINARIES` is stored and listed as `subspace`, not
  `subspace.exe` or an APK name (§7.3). How such a client installs the file it downloads (and whether an
  Android client can use this path at all) is for its own contract chapter; upstream says nothing.
- `ParseVersion` (manifests) accepts components of any length, `ParseBuild` at most 9 digits. A signed release
  such as `v1234567890.0.0` would verify, and `UpgradeOrder` would then report the *running* version as the one
  that cannot be ordered (§6.1). No such release exists; the message would be misleading only.
