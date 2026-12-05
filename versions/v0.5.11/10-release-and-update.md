<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 10. Signed releases and client self-update

Release: **v0.5.11** (snapshot `133602a`). Citations are `path:LINE` relative to the snapshot root.

The signature schemes and compiled-in release keys (§2) are unchanged from v0.2.1. The manifest
gained two signed fields in v0.5.11 (§1.1); the verification rules of §3 gained one check for
them. Since v0.5.0:

- **Signed expiry and sequence (v0.5.11, §1.1, §3, §3.2, §6).** A manifest carries `expires`
  (180 days after `created`) and `sequence` (the signing time in Unix seconds). A client
  remembers the highest sequence it was offered and warns about an expired manifest and about one
  with a lower sequence; a manifest without the two fields is accepted with a warning until
  2027-06-01 and refused from then on. `Verify` refuses an `expires` that is not after `created`.
- **Coordinator (v0.5.11, §5.2).** `release publish` reads nothing through a link out of the
  source directory, writes the manifest and signatures from the bytes it verified, and builds the
  copy in a fresh temporary directory.
- **Version ordering (v0.5.8, §3.1).** A build made after a release (`vX.Y.Z-N-g<commit>`,
  `-dirty`) now sorts after that release instead of below every release, and a client whose own
  version can't be ordered (`dev`, a bare commit hash) refuses to update unless its daemon was
  started with `-allow-dev-update` (§6).
- **Coordinator (v0.5.7–v0.5.8, §4–§5).** Both release endpoints are rate limited per node; the
  binary is served gzip-compressed to clients that accept it; the current release is verified
  once per published manifest, not on every request; only the newest three published versions
  (and the current one) are kept.
- **Client (v0.5.2–v0.5.8, §6).** The download is no longer cut off after 75 s; the installed
  binary is synced to disk before and after it is renamed into place; `subspace update` ends the
  mesh SSH session it runs in; strings from the daemon and coordinator are escaped before they
  are printed.
- **Publishing (v0.5.7–v0.5.11, §7).** Signing needs the MFA-gated release role (from v0.5.9 with a
  YubiKey touch on the command line); from v0.5.8 the upload goes over the mesh, and clients built
  elsewhere from this contract can join the manifest with `EXTRA_BINARIES`, so a manifest may now
  list platforms other than `darwin` and `linux`. From v0.5.11 the build and `releasetool` run in an
  emptied Go environment, and the manifest gets `expires` and `sequence`.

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
| `created` | time | RFC 3339. v0.5.11's tool writes UTC truncated to whole seconds, e.g. `2026-11-20T03:04:05Z`. |
| `expires` | time | **New in v0.5.11**; omitted when zero (`omitzero`). RFC 3339. When the manifest stops counting as the current release (§3.2). v0.5.11's tool writes `created` + 180 days (`DefaultManifestLife`, `core/release/release.go:45-47`). If present it MUST be after `created` (§3 rule 7). |
| `sequence` | uint64 | **New in v0.5.11**; omitted when 0 (`omitempty`). Grows with every manifest signed; v0.5.11's tool writes `created` as Unix seconds. A client compares it with the highest it was offered before (§3.2). |
| `files` | array of File | one entry per platform binary |

`release.File`:

| JSON | Type | Meaning |
|---|---|---|
| `os` | string | Go `GOOS` (`darwin`, `linux`; from v0.5.8 also whatever an externally built client was added as, e.g. `windows`, §7.3) |
| `arch` | string | Go `GOARCH` (`amd64`, `arm64`) |
| `name` | string | binary name; always `subspace` in v0.5.11, on every platform (an externally built `subspace.exe` is listed and served as `subspace`, §7.3) |
| `sha256` | string | 64 **lowercase** hex digits |
| `size` | int64 | size in bytes, > 0 |

Unknown fields are ignored when the manifest is parsed (`encoding/json`, no `DisallowUnknownFields`).
So a client of v0.5.10 or earlier reads a v0.5.11 manifest unchanged and ignores `expires` and
`sequence` (both are inside the signed bytes either way).

A manifest without `expires` or without `sequence` (zero) is an **old-format** manifest: every
manifest signed before v0.5.11 is one. Both fields are signed with the rest; neither is checked
against the clock by `Verify`, only by the client's freshness check (§3.2).

### 1.2 Bytes that are signed

- The signatures cover the **exact bytes** of `manifest.json`. There is no canonicalization: verifiers MUST
  verify over the received bytes and parse only after both signatures pass.
- The manifest MUST be 1–4096 bytes (`MaxManifest = 4096`, the AWS KMS `RAW` message limit;
  `core/release/release.go:98-99`).

v0.5.11's `releasetool manifest` writes the manifest as follows (`scripts/releasetool/main.go:156-197`):

- Encoding is Go `json.Marshal` output: compact, no whitespace, no trailing newline. Field order is as in the tables
  above.
- `files` are in directory-name order (`os.ReadDir` sorts). Only directories named `<os>-<arch>` that contain a
  `subspace` file are included.
- `expires` and `sequence` are set from one reading of the clock: `created` = now (UTC, whole seconds),
  `expires` = `created` + 180 days, `sequence` = `created` in Unix seconds. A manifest signed again
  (for example to add a platform, §7.3) gets a new `created`, `expires` and `sequence`.
- The tool refuses to write a manifest larger than `MaxManifest` (the v0.5.11 manifest below uses 537 bytes for
  three platforms).

The signed v0.5.11 manifest (exact bytes, 537 of them, no trailing newline, with both signatures, in
[`vectors/release/`](vectors/release/)); its `sequence` 1796500699 is 2026-12-05T19:58:19Z, its `created`:

```json
{"version":"v0.5.11","created":"2026-12-05T19:58:19Z","expires":"2027-06-03T19:58:19Z","sequence":1796500699,"files":[{"os":"darwin","arch":"arm64","name":"subspace","sha256":"84ba5d83f4783d43b26d8d57a8e9a8bc3d646bd0b58b92cff44713cdf66204fc","size":8783442},{"os":"linux","arch":"amd64","name":"subspace","sha256":"a4927c8eb8b2935c4faea0fef1646c32761bb30feb52c56747ef4c0d4da3ddd4","size":9543840},{"os":"linux","arch":"arm64","name":"subspace","sha256":"9dc6e22e38fc67b3c9a44712cee62f2f69b0b9bdb09e792f80b762e1716afbcd","size":8781984}]}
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

Source: `scripts/publish.sh:108-111,428-429`, `core/release/release_test.go:213-246`.

The production keys are compiled in as SubjectPublicKeyInfo DER, in base64 (`core/release/keys.go:16-19`). Each was
generated in, and is held by, AWS KMS, under the key aliases `alias/subspace-release-ed25519` and
`alias/subspace-release-mldsa65`. The keys are the same as in every release since v0.2.0; what changed (v0.5.7) is
who may ask KMS to sign with them (§7.3).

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
7. **(v0.5.11)** If `expires` is present (non-zero), it MUST be after `created`, else reject
   (`release: malformed manifest`; `core/release/release.go:154-156`). An absent `expires` or a
   zero `sequence` passes `Verify`; what a client does with such a manifest is §3.2.

   An empty `files` list passes `Verify`, but the coordinator refuses to publish it (§5).

**Interop note:** a verifier of v0.5.10 or earlier does not apply rule 7, so it accepts a signed
manifest whose `expires` is not after `created`. Only the release role can sign such a manifest.

**Binary check** (`File.Check`, `core/release/release.go:175-186`): read at most `size+1` bytes. The byte count MUST
equal `size`, and the lowercase hex SHA-256 MUST equal `sha256` (exact string compare).

**Interop note:** the hash comparison is a case-sensitive string compare. A manifest with uppercase hex passes
`Verify` (length 64) but never matches any binary.

**Test vector:** [`vectors/release/`](vectors/release/) holds the signed v0.5.11 manifest and
both raw signatures (`manifest.sig.ed25519`, 64 bytes; `manifest.sig.mldsa65`, 3309 bytes). With the
compiled-in keys of §2 both signatures MUST verify, and a verifier MUST reject the bundle after
any single bit of either signature or of the manifest is flipped. (Checked for this contract with
upstream `release.Verify` at `133602a`: the bundle verifies, `Freshness` on 2026-12-06 gives no
warning, and each of the 31,280 single-bit flips is rejected.)

**Platform lookup** (`Manifest.Find`): first entry with `name == "subspace"`, `os == runtime.GOOS` and
`arch == runtime.GOARCH`.

### 3.1 Version comparison

Changed in v0.5.8 (`core/release/release.go:190-292`). There are now two kinds of version string:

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
whether to install a release (§6): until v0.5.7 it did, so a build that didn't know its own version took every
signed release, the oldest too, for an upgrade.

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

**Interop note:** `v0.1.4-dirty` against `v0.1.4` was −1 until v0.5.7 (not a release, so below all of them) and
is 1 from v0.5.8. The comparison is the same in both directions of a mixed pair only for release versions.

### 3.2 Freshness: expiry and sequence (new in v0.5.11)

A signed manifest proves who made it, not that it is the newest one: whoever answers for the
coordinator can keep offering an old signed release and so withhold a newer one. From v0.5.11 a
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
  every v0.5.11 client that is offered the manifest warns.
- The coordinator checks neither field (it publishes and offers whatever passes §3), so it will
  offer an old-format or expired manifest; v0.5.11 clients judge it.

**Interop note:** clients of v0.5.10 and earlier do not check freshness, and it is the old client
that performs an update (§6.2), so the check protects a node from its first update after
v0.5.11 on. A release published with an old-format manifest (re-publishing v0.5.10 or earlier)
can't be installed or even checked (`subspace update --check` fails) by a v0.5.11 client from
2027-06-01.

---

## 4. Node endpoints (normative)

Both are registered with node mTLS auth (`server/coord/nodeapi.go:42,44`). Unlike most node endpoints, **neither
checks `strict` identity**: any node whose certificate is current may fetch, including a node awaiting renewal, and
including relay nodes.

Both are rate limited per node id (v0.5.7; `server/coord/limits.go:72-73`, `server/coord/nodeapi.go:154-160`,
`server/coord/limits.go:230-243`), with a token bucket of `burst` calls and one more per `every`, kept in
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
  (`server/coord/release.go:313-347`, `server/coord/release.go:392-405`). From v0.5.7 it runs `release.Verify`
  once per published manifest rather than on every request: the verified bundle is cached in memory, keyed by
  the version and the size and modification time of its `manifest.json`, and a request whose `current` version
  and manifest file match the cache is answered from it. A failed verification is not cached. A coordinator
  MUST NOT serve a manifest it has not verified with the compiled-in keys.

| Status | Body |
|---|---|
| 200 | `{"signed":{"manifest":"<b64>","sig_ed25519":"<b64>","sig_mldsa65":"<b64>"}}` (`api.ReleaseResponse`, `core/api/api.go:819-823`) |
| 401 | node auth errors |
| 421 | only with `-node-api-mesh-only`, when not reached under the mesh TLS name ([01 §5.1](01-pki.md)) |
| 429 | rate limited (above) |
| 404 | `{"error":"no release published"}`: no `current` file |
| 500 | `{"error":"the published release doesn't verify"}`: any other failure (bad `current`, missing files, verification failure) |

### 4.2 `GET /api/v1/node/release/{version}/{platform}/{name}`

Source: `server/coord/release.go:407-443`.

The path segments:

- `version` MUST match `vX.Y.Z`.
- `platform` MUST match `^[a-z0-9]+-[a-z0-9]+$` and has the form `<os>-<arch>`.
- `name` MUST be exactly `subspace`.

The coordinator serves `<ReleaseDir>/<version>/<platform>/subspace` for **any** published version still on disk
(§5.1; from v0.5.8 old versions are removed), not only the current one. `platform` is not limited to the
platforms upstream builds: an externally built client is fetched as, for example,
`…/release/v0.5.11/windows-amd64/subspace` (§7.3).

Every answer that reaches the file lookup carries `Vary: Accept-Encoding` (v0.5.8).

**Compressed (v0.5.8).** If the request's `Accept-Encoding` lists `gzip` (compared without case; not with a
q-value written `0`, `0.0`, `0.00` or `0.000`), the request has **no `Range` header**, and the release was
published by a v0.5.8 or later coordinator (a regular file `<platform>/subspace.gz` exists beside the binary, §5.2), the coordinator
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

**Interop note:** upstream clients of every version ask for gzip without saying so: Go's HTTP transport adds
`Accept-Encoding: gzip` and decodes transparently when the caller sets no such header, so a v0.5.0 client
already downloads the compressed copy from a v0.5.8 coordinator. A v0.5.8 or later client against an older
coordinator gets the plain file.

---

## 5. Coordinator release store and `release publish`

Source: `server/coord/release.go:24-390`, `server/hostctl/commands.go:714-753`.

### 5.1 Layout

`ReleaseDir = <data>/releases` (`server/cmd/hyperspace/main.go:247`):

```
<ReleaseDir>/current                      "vX.Y.Z\n" (whitespace-trimmed when read)
<ReleaseDir>/<vX.Y.Z>/manifest.json
<ReleaseDir>/<vX.Y.Z>/manifest.sig.ed25519
<ReleaseDir>/<vX.Y.Z>/manifest.sig.mldsa65
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace
<ReleaseDir>/<vX.Y.Z>/<os>-<arch>/subspace.gz   (v0.5.8) gzip copy, served to clients that accept it (§4.2)
```

**Retention (v0.5.8, `server/coord/release.go:211-233`).** After each successful `release publish` the
coordinator removes published versions beyond the newest three (`releasesKept = 3`, in version order), never
the current one. A removed version can no longer be offered or downloaded. Releases published before v0.5.8
have no `.gz` copy and are served plain.

### 5.2 `hyperspace release publish <dir>`

The coordinator MUST NOT offer a release that fails any of these steps:

1. Read the three manifest files from `<dir>` and run `release.Verify` with the compiled-in keys.
   From v0.5.11 every file is read through an `os.Root` opened on `<dir>`, so nothing is read
   through a link that leads out of it.
2. Reject if `files` is empty (`release lists no files`); (v0.5.11) reject a `version` that is not
   a release version (§3.1).
3. Check every `<dir>/<os>-<arch>/<name>` with `File.Check`.
4. (v0.5.11) Create `<ReleaseDir>` if it doesn't exist (mode 0755; the first release creates it, as
   before), and make a new directory `<ReleaseDir>/.<version>.tmp-<random>` (`MkdirTemp`, then mode 0755). Write the
   manifest and both signatures into it **from the bytes verified in step 1**, not read from
   `<dir>` again, and copy the listed binaries only, each with `O_EXCL`, mode 0644. Until v0.5.10
   the copy went to a fixed `<ReleaseDir>/<version>.tmp` and all files were read from `<dir>` a
   second time.
5. **Re-check every copied binary.** From v0.5.8, for each file named `subspace`, also write `<file>.gz`
   (gzip, best compression, `O_EXCL`, mode 0644) and check that it decodes to a file that passes `File.Check`
   (`server/coord/release.go:151-209,238-271`).
6. Replace `<ReleaseDir>/<version>` by renaming.
7. Write `current` atomically (from v0.5.11 through a `CreateTemp` file `.current.tmp-<random>`,
   mode 0644, then rename).
8. (v0.5.8) Remove old versions (§5.1).

Source: `server/coord/release.go:73-147,286-311`. The coordinator does not look at `expires` or
`sequence` (§3.2).

Publishing a version that is already published replaces it (step 6), manifest included: this is how a platform
is added to a release (§7.3). Nodes already running that version are not offered it again (§6.2 step 1).

On success it prints `published <version> (<os>/<arch>, …); nodes are now offered it`.

### 5.3 Other commands

- `hyperspace release offer <version>`: re-verifies the stored manifest and points `current` at it. This can
  "roll back" the offer, but clients never install a lower version (§6). Only versions still on disk can be
  offered (§5.1). It prints `nodes are now offered <version>`.
- `hyperspace release list`: prints the versions newest first and marks the current one.

---

## 6. Client update flow

There is **no automatic update** in v0.5.11. Updates happen only when a user runs `subspace update`.

### 6.1 Daemon side: socket command `release`

The CLI sends `{"cmd":"release","name":"check"}` (manifest only) or `{"cmd":"release"}` (manifest plus staged
binary). The daemon extends its socket deadline to `LongCallTimeout = 6 min` for this command
(`client/daemon/socket.go:345`, `client/daemon/socket.go:237-238`).

**Authorization** (unchanged, `client/daemon/socket.go:84-119`): the daemon reads the caller's uid from the socket's
peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS). `release` with `name` `check` is allowed to
any caller that can open the CLI socket (root and the `subspace` / `admin` group); `release` without it (staging a
binary) and `reexec` need a caller whose uid is 0 or the daemon's own effective uid. Others get the response
`{"error":"this command needs root (run it with sudo)"}`. The gate-only socket answers neither.

`FetchRelease` (`client/daemon/update.go:64-141`):

1. Needs the tunnel session. If there is none, the error is `the tunnel is down (subspace up)`.
2. Loads the keys with `release.Trusted()`.
3. Uses a 5-min context.
4. Fetches with `POST /api/v1/node/release` over the session's coordinator client, which authenticates
   the coordinator by the pinned mesh root ([01 §5.1](01-pki.md)).
5. Runs `release.Verify`. Then (v0.5.11) checks freshness (§3.2; `client/daemon/update.go:37-59,91-94`): reads `lastSeq` from
   `<StateDir>/release-sequence` (decimal text; missing or unreadable counts as 0), runs
   `Freshness(now, lastSeq)` and fails the call with its error (an old-format manifest from
   2027-06-01, for `check` too). If the manifest's `sequence` is higher than `lastSeq` it writes the
   new value (decimal + `\n`, mode 0644, through `release-sequence.tmp` and a rename; a write
   failure is ignored). This happens for `check` too and before any version comparison, so a
   manifest that is then refused as a downgrade still raises the remembered sequence.
6. If `check`, returns `{"running":<core.Version>,"offered":<m.version>,"signed":{…}}`, with
   `"dev_update":true` if the daemon was started with `-allow-dev-update` and (v0.5.11) `"warnings":[…]`
   when step 5 gave any. No version comparison is made here; the CLI makes it (§6.2 step 1).
7. Otherwise refuses a manifest that is not an upgrade (`CheckUpgrade` with `allowSame` = true, so the same
   version may be staged for `--force`; `client/daemon/update.go:99-104,143-183`). This compares the manifest
   actually being staged, which may differ from the one an earlier `check` returned. The rule
   (`UpgradeOrder(running, offered, devUpdate)`, v0.5.8):
   - `offered` MUST be a release version (§3.1), else
     `the offered version "<offered>" is not a release (vX.Y.Z): not updating`.
   - If `release.Order(offered, running)` gives a result: lower is refused with
     `release <offered> is older than the running <running>; not downgrading`; equal is the same version;
     higher is an upgrade. A client running `v0.5.7-3-gabc1234` is therefore not offered v0.5.7.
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

`-allow-dev-update` is a flag of the daemon (`subspace daemon`, default off; `client/cmd/subspace/main.go:114`,
`client/daemon/daemon.go:66-72`), set by whoever starts the daemon, not by the caller of `update`.

`ReleaseInfo` JSON (`client/daemon/update.go:22-59`):

| JSON | Type | Encoding |
|---|---|---|
| `running` | string | |
| `offered` | string | |
| `signed` | Signed | omitempty |
| `staged` | string | omitempty |
| `dev_update` | bool | omitempty (v0.5.8): the daemon runs with `-allow-dev-update` |
| `warnings` | array of string | omitempty (v0.5.11): the freshness warnings of §3.2, English text for the user, set for `check` and for staging alike |

**Download time (fixed in v0.5.8).** Until v0.5.7 the download used the control HTTP client, whose whole-request
timeout of `DefaultLongPoll + 20 s = 75 s` cut off any binary that took longer. From v0.5.8 downloads use a
second HTTP client on the same transport with no whole-request timeout
(`client/control/control.go:138,474-498`); they are bounded by the 5-min context of step 3 (and by 30 min,
`downloadTimeout`, for a caller that sets no deadline; `client/control/control.go:59-61`). The transport's
`ResponseHeaderTimeout` (`DefaultLongPoll + 15 s`) still bounds the wait for the response headers.

**Interop note:** a daemon of v0.5.7 or earlier still has the 75 s limit, and it is the running (old) daemon
that downloads the update that replaces it.

### 6.2 CLI side: `subspace update [--check] [--force] [--timeout 30s] [--socket PATH]`

Source: `client/cmd/subspace/update.go:22-263`.

Every string that came from the daemon or the coordinator (versions, error texts) is printed through an
escaping function (v0.5.8, `client/cmd/subspace/clean.go:22-63`): control characters, bidirectional and other
format characters and invalid UTF-8 are shown as visible escapes.

1. Call `release check`. (v0.5.11) Print each entry of `warnings` on stderr as `warning: <text>`
   (escaped). Then compute `cmp = UpgradeOrder(running, offered, dev_update)` (§6.1 step 7; v0.5.8.
   Until v0.5.7: `Compare(offered, running)`). If it returns an error (the offered version is not a release, or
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
   (v0.5.11) then `Freshness(now, 0)`, which refuses an old-format manifest from 2027-06-01 (deleting the
   staged file; the sequence comparison is the daemon's, §6.1 step 5);
   then `CheckUpgrade(running, m.version, --force, dev_update)`, which refuses a lower version
   (`release <v> is older than the running <r>; not downgrading`), a version that can't be ordered against
   the running one (§6.1 step 7) and, without `--force`, the same version
   (`release <v> is the running version`), deleting the staged file in each case; then `Find`, then
   `File.Check` on the staged file. The CLI does not trust the daemon or the staged file. (`running` and
   `dev_update` are the daemon's word: a root caller that distrusts its daemon has other problems.)
4. Install (`client/cmd/subspace/update.go:183-193`, `client/cmd/subspace/tools.go:128-156`):
   - Remove any `<target>.prev`, then hard-link the current binary to `<target>.prev`.
   - Copy the staged file to a temp file `.<basename>.new-*` in the target's directory, set mode 0755, and
     (v0.5.8) sync it to disk before closing it.
   - Rename the temp file onto `<target>`. This is atomic, and the running daemon keeps its inode. Then
     (v0.5.8) sync the directory, best effort.
   - Delete the staged file.

   Until v0.5.7 the new binary was renamed into place without a sync, which after a crash or power loss could
   leave an empty binary; a compatible client SHOULD sync the file before the rename.
5. (v0.5.2–v0.5.5) Note whether this command runs in an SSH session that came in over the mesh: the sshd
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
10. (v0.5.2–v0.5.5) If step 5 found the command's own mesh SSH session: after the outcome of step 8 or 9 is
    printed, print `ending this ssh session: it came in over the mesh and doesn't survive the daemon restart`,
    wait 300 ms and send SIGTERM to those sshd processes (`client/cmd/subspace/evict.go:207-218`). After a
    failed update the exit status is 1. Restarting the daemon cuts inbound mesh connections without closing
    them; without this the session would hang.

The version check of step 1 alone compares the manifest from the first fetch; the manifest
being installed is checked too (§6.1 step 7 and step 3 here), because whoever answers for the coordinator could offer a newer
release to the check and an older signed one to the stage.

**Interop note (mixed versions):** the success test of step 7 only needs the new daemon to report the new
version and a running tunnel, and a daemon reports both as soon as its tunnel session starts, without
having reached the coordinator. A v0.3.0 or later client cannot reach a coordinator that lacks the mesh TLS certificate (v0.2.x,
[01 §5.1](01-pki.md)), so if such a release is published on a v0.2.x coordinator, `subspace update` reports
success, after which the node can neither sync (it fails closed when its map lease expires, 24 h) nor fetch
another release to roll back. Upgrade the coordinator before publishing a client release.

**Interop note (the old client performs the update):** steps 1–8 are run by the CLI and daemon that are being
replaced. A node updating from v0.5.7 or earlier therefore still uses `Compare` (a `dev` build there accepts any
release), still has the 75 s download limit, and does not sync the binary before renaming it.

**macOS (informative):** v0.5.11 verifies macOS updates with the release keys only. There is no Developer ID check
(spec §8 "Deviation").

---

## 7. Building and publishing

### 7.1 Reproducible build

`scripts/release.sh [version]` (`scripts/release.sh:1-49`):

```sh
CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$version" \
  -o dist/${os}_${arch}/subspace ./client/cmd/subspace
```

- (v0.5.11) The script re-executes itself in an emptied environment (`env -i`, keeping only `PATH`,
  `HOME` and `TMPDIR`) with `GOFLAGS=` (empty), `GOENV=off`, `GOWORK=off`, `GOTOOLCHAIN=local` and
  `CGO_ENABLED=0`, and checks with `go env` that this is so before building (`--check-env` only
  checks), so that nothing from the machine's Go setup (`GOFLAGS`, `go env -w`, a `go.work`) changes
  what is built. The bytes built are the same as before for the same tree and toolchain.
- The script builds for `linux/amd64`, `linux/arm64` and `darwin/arm64`. For Linux it also builds `hyperspace`,
  `relay` and (v0.5.8) `zeropoint`.
- It writes `dist/SHA256SUMS`.
- macOS binaries are **not** code-signed by this script.

Run without a version argument, the script uses `git describe --tags --always --dirty` (a build version, §3.1, when
a tag is reachable). A binary built without the `-X` flag has `core.Version` = `dev` (`core/core.go:12`), which
can't be ordered (§3.1).

### 7.2 v0.5.11 client hashes

Built from commit `133602a` (tag `v0.5.11`) with `scripts/release.sh v0.5.11`, i.e. `core.Version=v0.5.11`. The values are
those of the signed v0.5.11 manifest in [`vectors/release/`](vectors/release/):

| Platform | SHA-256 | Size (bytes) |
|---|---|---|
| darwin/arm64 | `84ba5d83f4783d43b26d8d57a8e9a8bc3d646bd0b58b92cff44713cdf66204fc` | 8783442 |
| linux/amd64 | `a4927c8eb8b2935c4faea0fef1646c32761bb30feb52c56747ef4c0d4da3ddd4` | 9543840 |
| linux/arm64 | `9dc6e22e38fc67b3c9a44712cee62f2f69b0b9bdb09e792f80b762e1716afbcd` | 8781984 |

The binaries are reproducible (same toolchain and flags give the same bytes; rebuilt for this contract with
Go 1.27.4, all three match); the manifest is not, because `created` is the signing time.

### 7.3 Publishing (informative)

`scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed] [--instance-connect]`
(`scripts/publish.sh:1-440`). The version MUST be `vX.Y.Z`; the script refuses anything else, because the
version becomes a directory name and part of a command run on the coordinator.

1. Refuses to run with uncommitted changes in `core/`, `client/`, `server/`, `go.mod`, (v0.5.11) `go.sum`,
   `scripts/release.sh` or `scripts/releasetool/`, and (v0.5.11) when a `go.work` or `go.work.sum` exists;
   and (v0.5.8) prints a loud warning, but continues, when `HEAD` is not the commit tagged with the version.
2. Decides who signs, before building (below).
3. Builds (`scripts/release.sh`) and lays out `dist/release/<v>/<os>-<arch>/subspace`.
4. (v0.5.8) Adds each entry of `EXTRA_BINARIES` with `releasetool add` (below), then runs `releasetool manifest`.
   From v0.5.11 every `releasetool` run uses the same emptied Go environment as the build (§7.1).
5. (v0.5.8) Runs `releasetool show`: checks every file against the manifest and prints the version
   ((v0.5.11) with the sequence and the `expires` day: `release <v> (manifest of <created>, sequence <n>,
   current until <YYYY-MM-DD>, <n> bytes)`) and each platform's SHA-256 and size. This is what is about to be signed; nothing is signed before it is shown.
6. Runs `aws kms sign --message-type RAW` with both key aliases (`ED25519_SHA_512`, `ML_DSA_SHAKE_256`),
   base64-decoding the output into the `.sig` files.
7. Runs `releasetool verify`.
8. Unless `--no-upload`: uploads a tarball of the release directory and runs `hyperspace release publish` and
   `hyperspace release list` on the coordinator host. From v0.5.8 the upload is one
   `subspace ssh ec2-user@coordinator` login over the mesh (a security-key touch, [09](09-ssh.md)), unpacked as
   the `hyperspace` user into a `mktemp -d` directory under `/var/lib/hyperspace/incoming`.
   `--instance-connect` is the break-glass path through EC2 Instance Connect, which until v0.5.7 was the only
   path.

**Who signs (v0.5.7, v0.5.9).** From v0.5.7 the KMS key policies let only the deployment's release role sign, and
that role can only be assumed with MFA (`deploy/aws/hyperspace.yaml:198-311,564-576`). The script uses, in this
order: an AWS CLI profile named by `RELEASE_PROFILE` (the CLI asks for the MFA code); from v0.5.9 a YubiKey, if
profile `subspace-release` names an MFA device and an inserted key holds the OATH account (the touch that
releases the code is the go-ahead; `scripts/release-mfa.sh` sets this up once: one TOTP device on the IAM user,
its secret loaded into each YubiKey with touch required; from v0.5.11 the code reaches `aws sts
assume-role` in a private temporary file rather than on its command line, and the script warns
when the IAM user has more than one MFA device, each of which can assume the role, and
`scripts/release-mfa.sh --replace` sets up a new device and deletes the old one); the current session, if it is MFA-authenticated; and
the current identity only for a stack that has no release role yet. `--manifest-only` stops after step 5 and
prints how to sign in the AWS console; `--signed` then verifies and uploads a directory signed that way.
None of this changes the keys, the signature formats or what a verifier does (§2, §3).

**Clients built elsewhere (`EXTRA_BINARIES`, v0.5.8).** `EXTRA_BINARIES="<os>-<arch>=<file>@<sha256> …"`
(space-separated; `scripts/publish.sh:54-62,387-392`, `scripts/releasetool/main.go:64-114`) adds a client built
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
version again to add a platform replaces that version's manifest on the coordinator (§5.2); `created`, (v0.5.11) `expires`, `sequence` and both
signatures change, the entries of the other platforms don't.

`releasetool` (`scripts/releasetool/main.go:45-60`): `add <dir> <os>-<arch>=<file>@<sha256>`,
`manifest <version> <dir>`, `show <dir>`, `verify <dir>`; `testkeys` and `testsign` are for tests only.

---

## 8. Docs vs. code

- spec §8: releases are verified by "`subspace` (and `zeropoint`)". v0.5.11 has no update path for `zeropoint`.
  Only the `subspace` client is in the manifest (`scripts/release.sh` builds `zeropoint` from v0.5.8, for
  deployment by hand).
- spec §8: "serves files only to enrolled nodes". This holds: node mTLS is required. Note, however, that
  non-strict nodes and relays are also served (§4).
- spec §1a (privileges) lists `update` as root-only and `update --check` as allowed to the CLI group; the daemon
  enforces exactly this split on the `release` socket command (§6.1).

## 9. Open questions

- Relays, zeropoint and the coordinator have no signed self-update path in v0.5.11. Whether a future manifest will list `relay`
  binaries is undecided; the file endpoint hard-codes `name == "subspace"`.
- The manifest has one entry per `os`/`arch` and one binary name, so two different clients for the same
  platform (for example two Windows builds) can't be in one release.
- Nothing in the release flow checks that the coordinator can serve the clients it offers a release to
  (§6.2 interop note); a manifest has no field for a minimum coordinator version.
- The freshness warnings (§3.2) are shown only when someone runs `subspace update` or `subspace
  doctor`; nothing checks them on a schedule, so a node nobody looks at does not notice withheld
  releases. Nothing re-signs a manifest before its `expires` either: keeping releases current is
  the publisher's job.
- The remembered sequence is per node and raised by `subspace update --check` too; a node that
  was once offered a manifest of a later sequence (another coordinator, a test deployment) warns
  on every later offer until a manifest of a higher sequence arrives. Only removing
  `release-sequence` resets it.
