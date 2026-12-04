<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 02 — Enrollment and the web sign-in surface (subspace v0.5.10)

Copyright (c) 2026, Mirae Research. Contract for release **v0.5.10** (commit `c1d59c4`).

This document specifies:

1. **Device-code enrollment** of a node (`subspace up`) and of a relay (`relay enroll`):
   key generation, `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll`, the coordinator
   fingerprint, the result and what the enrolling party stores.
2. **The approval flow on the coordinator**: the device page where the user **types** the code,
   the code lookup, sign-in, step-up, node creation side effects (owner, IP, name, certificate),
   relay-tranche specifics.
3. **The coordinator's human-facing web surface**: WebAuthn registration/sign-in ceremonies,
   registration links, sessions and cookies, CSRF defence, per-address rate limits, security
   headers, and **every web route**. A from-scratch coordinator MUST offer this surface, because
   the CLI output of real v0.5.10 (and older) clients and relays sends humans to it (`/device`, or
   `/device?code=…` from older coordinators), and because the browser script (`/static/app.js`)
   relies on the JSON API exactly as described.

Paths are relative to the snapshot root. Placeholders `control_host`, `webauthn_rp_id`,
`mesh_domain` are the deployment variables of `00-overview.md` (spec §0). Examples use
`hs.example.net` as `control_host` and `mesh.example.net` as `mesh_domain`.

Related documents: certificate profiles and the node/relay intermediate CAs are in
`01-pki.md`; every other node API endpoint is in `03-node-api.md`; relay configuration after
enrollment is in `08-relay-coordinator.md`; SSH touch approval (`/ssh-approve`) in `09-ssh.md`;
the zeropoint authorize flow (`/zp/authorize`) in `11-zeropoint.md`; CLI text and state files in
`12-local-interfaces.md`; the store schema in `13-coordinator-internals.md`.

---

## 1. Overview

```
 node / relay                          coordinator (https://control_host)              human + browser
 ------------                          ----------------------------------              ---------------
 generate keys (§2)
 POST /api/v1/enroll/start  ───────▶   rate limit, validate, keep pending (10 min, memory)
                            ◀───────   device_code, user_code, verification_url, fingerprint
 refuse if no fingerprint (§3.7)
 print URL, user code, fingerprint ──────────────────────────────────────────────▶   open /device
                                                                                      (303 → / sign-in if no session)
 POST /api/v1/enroll/poll   ───────▶   202 pending                                    sign in (WebAuthn get)
   (every `interval` s)                ◀─── POST /api/device/lookup {code} ───────── type the code from the device
                                       ───▶ name, tranche, system, source, sameNetwork  check details + fingerprint,
                                                                                      press Approve:
                                       ◀─── POST /api/login/begin|finish (step-up) ── touch key again
                                       ◀─── POST /api/device/approve {code} ─────────
                                       create node, allocate IP, issue cert
 POST /api/v1/enroll/poll   ───────▶   200 EnrollResult (exactly once)
 check fingerprint and that the certificate is for its own key; store cert chain, root,
 coordinator key; start syncing (03/04)
```

Enrollment endpoints are **unauthenticated** at the HTTP layer (no client certificate needed)
and are the only node API calls an enrolling party makes under the coordinator's public WebPKI
certificate for `control_host` (enrolled nodes use the pinned mesh root, 03 §2.1). They are
protected by the identity-key proof of possession (§3.3), by a per-address rate limit (§3.6),
by a refusal of requests that carry another site's `Origin` (§3.4, v0.5.8), and by a human typing the user code from the device's screen and approving it with a hardware
key.

---

## 2. Keys the enrolling party generates (normative)

Every enrollment carries three public keys. The private halves never leave the machine.

| Key | Algorithm | Wire form in `EnrollStart` | Node (client) keeps | Relay keeps |
|---|---|---|---|---|
| WireGuard static key | X25519 (Curve25519), private key clamped as in wg(8) | `wg_pubkey`: 32-byte raw public key | yes (`wg_private`, 32 bytes) | **no** (throwaway) |
| ML-KEM static key | ML-KEM-768 (FIPS 203) | `mlkem_static_pubkey`: 1184-byte encapsulation key | yes, as the 64-byte seed `(d‖z)` (`mlkem_seed`) | **no** (throwaway) |
| Identity key | ECDSA P-256 | `identity_key`: PKIX `SubjectPublicKeyInfo` DER (91 bytes for an uncompressed P-256 point) | yes, PKCS#8 DER | yes, PKCS#8 DER |

Requirements:

- A client MUST generate all three keys freshly for each new enrollment and MUST NOT reuse key
  material from a previous enrollment (spec §3c; `client/state/state.go:90-117`). The coordinator
  enforces uniqueness of `wg_pubkey` across all nodes (store unique index
  `server/db/db.go:412-417`); an approval with a WireGuard key already on file fails (§5.5).
- The identity key MUST be ECDSA on P-256. The coordinator rejects any other key type or curve
  (`server/coord/enroll.go:162-169`). It becomes the subject key of the node certificate (mTLS to
  the coordinator, relays and peers; `01-pki.md`).
- A relay is not a mesh peer but `EnrollStart` requires both peer keys, so a relay MUST send
  well-formed but **throwaway** X25519 and ML-KEM-768 public keys and discard the private halves
  (`relay/cmd/relay/main.go:126-139`). The coordinator only checks the lengths (32 and 1184).

Informative (v0.5.10 client): keys are created when the state file does not exist yet
(`client/state/state.go:69-109`); `subspace logout` calls `Reset`, which keeps only `server`,
`ca_file` and `ssh_server_off` and regenerates all three keys (`client/state/state.go:113-117`).
A failed, denied or expired enrollment does **not** reset keys: the next `subspace up` re-sends
the same (never-enrolled) keys. `subspace logout` while a request waits for approval ends that
wait (v0.5.8, §4.1): the request carries the keys that `logout` discards.

---

## 3. `POST /api/v1/enroll/start`

Source: `core/api/api.go:33-89`, `server/coord/nodeapi.go:98-127`, `server/coord/enroll.go:127-234`,
`server/coord/limits.go`.

### 3.1 Transport

- HTTPS to `https://control_host` with the TLS SNI `control_host`, authenticated by the public
  WebPKI certificate (`01-pki.md`): at first contact nothing is pinned yet. System roots plus an
  optional extra CA file (`--ca`). This is the only use of the public certificate and of `--ca`
  by a v0.5.10 node or relay; after enrollment they dial the coordinator under its mesh name and
  trust only the pinned root (03 §2.1).
- **TLS 1.3 (v0.5.8).** A v0.5.10 coordinator's HTTPS listener accepts TLS 1.3 only
  (`server/cmd/hyperspace/listen.go:51-56`); an enrolling party MUST offer TLS 1.3. The v0.5.10
  client's first-contact transport requires TLS 1.3 (`client/control/control.go:95-111`); the
  v0.5.10 relay's still allows TLS ≥ 1.2 (`relay/coordclient/coordclient.go:65-82`) and negotiates
  1.3 with any coordinator of this contract. **Interop note:** a client limited to TLS 1.2 that
  enrolled against v0.5.0–v0.5.7 coordinators fails the handshake against v0.5.8 and later; a
  coordinator limited to TLS 1.2 can't enroll a v0.5.8 or later client.
- No client certificate. The coordinator's TLS listener requests a client certificate and, when
  one is presented, requires it to chain to the mesh root (`server/coord/renew.go:65-89`; until
  v0.5.7 `VerifyClientCertIfGiven`): a client that presents a certificate that does not verify
  against the mesh root fails the handshake, so an enrolling party MUST NOT present one.
- Enrollment is never refused for its SNI: `hyperspace serve -node-api-mesh-only` restricts only
  `/api/v1/node/*` and `/api/v1/relay/sync` to the mesh name (03 §2.1,
  `server/coord/meshtls.go:87-109`).
- Request: `Content-Type: application/json` (not checked), body ≤ 1 MiB (`api.MaxRequestBody`;
  the coordinator reads at most 1 MiB with `io.LimitReader` and parses the result, so a longer
  body is truncated and fails as malformed — `server/coord/nodeapi.go:58-90`).
- **Body deadline (v0.5.8).** The whole body MUST arrive within **15 s** of the handler starting
  to read it; otherwise the read fails and the request is answered 400 `malformed request`
  (`server/coord/nodeapi.go:62,77-90`). This holds for every node API body, `enroll/poll`
  included.
- **Connection limits (v0.5.8, informative defaults).** The listener closes a new connection on
  arrival, before the TLS handshake, when 1024 connections are open in total or 64 from one
  client address (IPv4 address or IPv6 /64; 128 for an IPv6 /56, 256 for an IPv6 /48 or an IPv4
  /24); one HTTP/2 connection carries at most 32 concurrent streams (§8.5). An enrolling party
  SHOULD treat a connection closed before the handshake as transient.
- The coordinator decodes with Go `encoding/json` `Unmarshal`: **unknown fields are ignored**,
  key matching is case-insensitive, `[]byte` fields are standard base64 **with** padding.

### 3.2 Request body `EnrollStart`

| JSON name | Type | Encoding | Required | Meaning / validation |
|---|---|---|---|---|
| `name` | string | — | yes | Node name. MUST be a valid label: 1–63 bytes of `a-z`, `0-9`, `-`, no leading/trailing `-`, and not one of the reserved labels `www api relay _acme-challenge _zp hyperspace subspace zeropoint localhost` (case-insensitive) (`core/validate/validate.go:16-41`). |
| `tranche` | string | — | yes | Tranche **name** (not id). MUST be `relay` or a valid label (the rule of `name`); whether it exists is checked only at approval time (§3.4, §5.3; until v0.5.7 also at start). Relays always send `relay`. |
| `os` | string | — | **yes** | Go `runtime.GOOS` (`linux`, `darwin`, …). MUST be 1–16 bytes of `a-z`, `0-9`, `_` (§3.4). Shown on the approval page and stored. |
| `arch` | string | — | **yes** | Go `runtime.GOARCH` (`amd64`, `arm64`, …). Same rule as `os`. |
| `client_version` | string | — | no | Build version string of the sender (`core.Version`; see `10-release-and-update.md`). Empty, or 1–64 bytes that are, after ASCII lower-casing, `a-z`, `0-9`, `.`, `-`, `+`, `_` (§3.4). Stored on the node as sent. |
| `datapath` | string | — | see note | Client: `kernel` (Linux) or `userspace` (macOS; Linux with `-userspace`, or Linux **behind NAT**, i.e. no global unicast non-private address on any interface, unless `-kernel`) (`client/daemon/daemon.go:1020-1023,1577-1589`). Relay: `relay`. MUST be one of `""`, `kernel`, `userspace`, `relay` at start (§3.4); at approval a non-relay node's datapath MUST be `""`, `kernel` or `userspace` or the store rejects it (`core/model/model.go:495-499`); for relay-tranche nodes the coordinator stores `""`. |
| `wg_pubkey` | bytes | std base64, padded | yes | Exactly 32 bytes. |
| `mlkem_static_pubkey` | bytes | std base64, padded | yes | Exactly 1184 bytes (`model.MLKEM768PublicKeySize`). |
| `identity_key` | bytes | std base64, padded | yes | PKIX DER of an ECDSA P-256 public key. |
| `sig` | bytes | std base64, padded | yes | ASN.1 DER ECDSA signature (`SEQUENCE{r,s}`) by the identity key over `SHA-256(SigningBytes)` (§3.3). |

All fields are always emitted by Go clients (no `omitempty`); a nil `[]byte` marshals as `null`.

### 3.3 Signing bytes (proof of possession) — normative

```
SigningBytes = "subspace-enroll-v1" || 0x00 || JSON(EnrollStart with sig = null)
Sig          = ECDSA-P256-Sign(identity_key, SHA-256(SigningBytes))     // ASN.1 DER
```

(`core/api/api.go:71-76`, `client/control/control.go:210-221`, `relay/coordclient/coordclient.go:159-169`.)

`JSON(...)` is exactly Go's `json.Marshal` of the `EnrollStart` struct:

- Keys in this fixed order, no whitespace:
  `name, tranche, os, arch, client_version, datapath, wg_pubkey, mlkem_static_pubkey, identity_key, sig`.
- `sig` is present with the literal value `null`.
- `[]byte` values are standard base64 with `=` padding; an empty/absent byte field is `null`.
- Go string escaping: `"` → `\"`, `\` → `\\`, `\n` `\r` `\t` `\b` `\f` as two-character escapes,
  other C0 controls as `\u00XX` (lowercase hex), **`<` `>` `&` as `\u003c` `\u003e` `\u0026`**,
  U+2028/U+2029 as `\u2028`/`\u2029`, `/` and DEL (0x7F) not escaped, non-ASCII UTF-8 emitted raw,
  invalid UTF-8 bytes replaced by U+FFFD.

The coordinator MUST verify the signature over the signing bytes **it recomputes from the decoded
request** (`server/coord/enroll.go:170-173`), never over the raw request body.

**Interop note:** because the coordinator re-marshals the decoded struct, a non-Go client MUST
reproduce Go's canonical encoding byte for byte, including the HTML-safe escapes above and
`"sig":null`. Field values that Go would normalise on decode (invalid UTF-8 → U+FFFD,
non-canonical base64) change the recomputed bytes; a client SHOULD send only valid UTF-8 and
canonical padded base64. Fields the coordinator does not know are ignored on decode and are
therefore **not** covered by the signature.

#### Test vector (generated with the v0.2.0 `core/api` package; `SigningBytes` is unchanged in v0.5.10)

Identity private scalar `d = 0x0102…1f20` (bytes 1..32). Request fields: `name=laptop`,
`tranche=core`, `os=linux`, `arch=arm64`, `client_version=0.2.0`, `datapath=kernel`,
`wg_pubkey = 32×0x11`, `mlkem_static_pubkey = 1184×0x00`.

- `identity_key` (PKIX DER, hex):
  `3059301306072a8648ce3d020106082a8648ce3d03010703420004515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354`
- SigningBytes (1943 bytes). Shown with `\0` for the NUL byte and the ML-KEM value abbreviated —
  it is 1579 × `A` followed by one `=`:
  ```
  subspace-enroll-v1\0{"name":"laptop","tranche":"core","os":"linux","arch":"arm64","client_version":"0.2.0","datapath":"kernel","wg_pubkey":"ERERERERERERERERERERERERERERERERERERERERERE=","mlkem_static_pubkey":"AAAA…AAA=","identity_key":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUVw9brnjlrkE0/7Kf1T9zQzB6Ze/N13KUVrQpsO0A19FNr46UPMY+/mlR1kCoiFQK+8NV+CMU7LMClbxfZ+TVA==","sig":null}
  ```
- `SHA-256(SigningBytes)` = `85d7e067816c5dc67d11d127aa238dd6634f677c7d79316cf2bfe828b6305159`
- One valid signature (ECDSA is randomized; any valid signature is accepted):
  `3046022100e7741c0ef2f82ea334491ac6ad7088cf8e8e4b4ee100d6d226d8d6f0ea0e0fcd022100bffab1bb02ccfa6f4335be6a7a400e4f1181ce738db636fe397b43ed85d591bf`
- Escaping check: `os = "a<b>&c"` followed by U+2028 encodes as `"os":"a\u003cb\u003e\u0026c\u2028"`.

Note that the test vector's `client_version` `0.2.0` still passes the v0.5.10 version check of
§3.4 (rule 3). The signature does not cover anything the coordinator returns, in particular not
the fingerprint of §3.7.

Negative vectors from `server/coord/coord_test.go:527-595`: an unsigned request is rejected; a
request signed and then modified (e.g. `name` changed) is rejected. An unknown tranche is no
longer rejected at start (`server/coord/coord_test.go:597-666`).

### 3.4 Coordinator validation order (normative)

Before anything else the coordinator MUST refuse a request that carries an `Origin` header
whose value is non-empty and not the coordinator's own origin (`"https://" + control_host`):
**403** `{"error":"enrollment can't be started from another site's page"}`, body not read, no
rate-limit token taken (v0.5.8; `server/coord/nodeapi.go:98-106`). A request without `Origin`
(every device) passes. It then applies the per-address rate limit of §3.6 (**429**, body not
read). It then MUST reject (HTTP 400, §3.8) a request when, checked in this order
(`server/coord/nodeapi.go:107-127`, `server/coord/enroll.go:152-181`):

1. body is not valid JSON, or did not arrive within 15 s (§3.1) → `"malformed request"`;
2. `name` is not a valid label (§3.2) → `name "<n>": …` messages from `validate.Label`;
3. platform (`checkPlatform`, `server/coord/enroll.go:94-141`):
   - `os` or `arch` empty, longer than 16 bytes, or containing a byte other than `a-z`, `0-9`,
     `_` → `"bad os or arch"`;
   - `datapath` not one of `""`, `kernel`, `userspace`, `relay` → `"bad datapath"`;
   - `client_version` non-empty and, after ASCII lower-casing, longer than 64 bytes or containing
     a byte other than `a-z`, `0-9`, `.`, `-`, `+`, `_` → `"bad client version"`;
4. `len(wg_pubkey) != 32` or `len(mlkem_static_pubkey) != 1184` → `"bad WireGuard or ML-KEM public key"`;
5. `identity_key` is not PKIX DER → `"bad identity key"`;
6. it is not ECDSA P-256 → `"identity key must be ECDSA P-256"`;
7. the signature does not verify → `"identity key proof-of-possession failed"`;
8. `tranche` is neither `relay` nor a valid label (the rule of `name`) → `"bad tranche name"`.

**Changed in v0.5.8 (security).** Step 8 used to be `no tranche "<t>"` for a name no tranche
has, which told an unauthenticated caller which tranche names exist. A coordinator MUST NOT
answer `enroll/start` differently for a tranche that exists and a well-formed name that doesn't:
a request for an unknown tranche is accepted and fails only at approval (§5.3). Enrolling
parties MUST NOT rely on `enroll/start` to detect a mistyped tranche.

There is no longer a "table full" rejection: when the pending table is full the oldest request
is dropped instead (§3.5).

The coordinator does **not** check at start time whether the tranche exists, whether the name is
free, whether the WireGuard key is unique, or who may enroll into the tranche; those are
approval-time checks (§5).

**Interop note (mixed versions):** v0.2.x coordinators accepted any `os`, `arch` and
`client_version` (including empty `os`/`arch`). A third-party client that sends an empty or
upper-case `os`/`arch` (e.g. `Linux`) is refused by v0.5.10 with 400 `bad os or arch`. All real
subspace clients and relays send Go's `GOOS`/`GOARCH`, which pass.

### 3.5 Codes and lifetimes

| Item | Format | Lifetime / notes |
|---|---|---|
| `device_code` | 32 random bytes, base64url **without** padding (43 chars) | Secret bearer token for polling. |
| `user_code` | `XXXX-XXXX`: 8 characters from `BCDFGHJKLMNPQRSTVWXZ` (20 consonants, no vowels/look-alikes), hyphen after the 4th | Shown to the human, who types it on the device page (§5.1). v0.5.10 picks each character as `random_byte mod 20` (`server/coord/enroll.go:77-92`); uniqueness among pending codes is not enforced (informative). |
| `expires_at` | RFC 3339 time | `created + 10 min` (`EnrollTTL`). |
| `interval` | integer seconds | Always `3` in v0.5.10. |
| `verification_url` | string | `"https://" + control_host + "/device"` — **without** the code (`server/coord/enroll.go:211`; the prefix is the coordinator's origin, so `-dev` mode gives `http://localhost:PORT/device`). v0.2.x coordinators sent `…/device?code=<user_code>`. |
| `fingerprint` | string, omitempty | Coordinator fingerprint (§3.7), always present from v0.3.3 coordinators; absent from v0.2.x. Clients and relays from v0.5.7 refuse to enroll without it (§3.7). |

User-code input normalisation (lookup, approve and deny API;
`server/coord/enroll.go:143-149`): trim surrounding whitespace, remove every ASCII space, upper-case;
if the result is exactly 8 characters with no `-`, insert `-` after the 4th. So `wdjb mjht`,
`WDJBMJHT` and `WDJB-MJHT` are the same code.

Pending requests live **in coordinator memory only**: a coordinator restart forgets them (later
polls get 410). On every `start`, before the new entry is added (`server/coord/enroll.go:183-206`):

1. entries with `now > expires + 10 min` are pruned;
2. if **10** or more remaining entries (`maxPendingPerIP`) have the same requesting address (the
   host part of `RemoteAddr`, compared as a string) and no result yet, the oldest of those (by
   creation time) is dropped;
3. then, if **1000** or more entries remain (`maxPendingEnroll`), the oldest entry **without a
   result** is dropped. **New in v0.4.1:** an approved entry whose device has not yet polled its
   result is never dropped (the node already exists; dropping it left the node orphaned and the
   device without its certificate). If every remaining entry is approved, the request is refused
   with **503** (§3.8) and nothing is added (`server/coord/enroll.go:199-204`, `ErrEnrollBusy`).
   **Interop note:** v0.4.0 and earlier coordinators drop the oldest entry of any kind here.

A poll that observes success, denial or expiry deletes its entry (§4). A dropped entry answers
later polls with 410 `unknown or expired code`, exactly like a pruned one.

**Interop note:** rule 1 prunes by age whatever the entry's state, so an approved entry whose
device never polls is forgotten 10 minutes after `expires_at`: the node exists on the
coordinator, the device gets 410 (see §4 for the recovery).

### 3.6 Rate limit on `enroll/start` (normative in effect)

`POST /api/v1/enroll/start` is rate limited per client address with a token bucket, checked
**before** the body is read (`server/coord/nodeapi.go:107-109`, `server/coord/limits.go:41-51,172-199`,
`server/ratelimit/ratelimit.go:44-97,111-114`):

- Key: the client address of the TCP connection (`RemoteAddr`): an IPv4 address (IPv4-mapped
  IPv6 unmapped), or the **/64** of an IPv6 address.
- Bucket: burst **10**, refilled at one token per **minute** (fractional refill); a new key starts
  full. At most 20 000 keys are tracked (least recently used evicted, which only loosens a
  limit). In memory only: a restart resets every bucket.
- Refused: **429** with `Retry-After: <ceil(seconds until the next token)>` and
  `{"error":"too many requests; try again in <n>s"}`.

This limit is on the single address key only; the wider prefixes of §7.6 (IPv4 /24, IPv6 /56
and /48) are not used here.

Enrolling parties SHOULD treat 429 as a transient failure. The v0.5.10 client and relay report it
as an error and do not retry (the user re-runs the command).

### 3.7 Coordinator fingerprint (normative)

Source: `core/api/coordtls.go:69-139`.

The coordinator fingerprint identifies the two trust anchors a node pins at enrollment (§4.3),
so a human can check, before anything is pinned, that the device and the browser talk to the
same coordinator:

```
H  = SHA-256( "subspace coordinator fingerprint v1" || 0x00
              || uint32_be(len(root_der)) || root_der
              || uint32_be(len(coordinator_key)) || coordinator_key )
FP = upper-case hex of H[0:16], in 8 groups of 4 digits joined by "-"
```

`root_der` is the mesh root certificate DER (the `root_ca` of §4.2) and `coordinator_key` the
32-byte Ed25519 coordinator identity key. Example form: `8C13-F220-E951-5865-662F-3C32-1760-6AFF`.

- A v0.5.10 coordinator MUST return `fingerprint` in every `EnrollStartResponse` and MUST show the
  same value on the approval page (§5.1).
- **A fingerprint is required (v0.5.7, security).** An enrolling party MUST refuse to go on when
  the `EnrollStartResponse` carries no (or an empty) `fingerprint`: it MUST NOT show a code, poll
  or pin anything (`api.CheckShownFingerprint`, `core/api/coordtls.go:69-88`; client
  `client/daemon/daemon.go:1036-1038`, relay `relay/cmd/relay/main.go:151-153`). v0.5.7 and later
  fail with `the coordinator sent no fingerprint to compare with the approval page: not
  enrolling`. Until v0.5.6 an absent fingerprint passed every check, so whoever answered at first
  contact could switch the comparison off by leaving it out.
- **Expected fingerprint (v0.5.7).** `subspace up --fingerprint FP` and `relay enroll
  --fingerprint FP` name the coordinator to enroll with. When one is given, the enrolling party
  MUST compare it with the `fingerprint` of the `EnrollStartResponse` and refuse on a mismatch,
  before showing a code: `the coordinator's fingerprint is <shown>, not the expected <FP>: not
  enrolling`. Both sides of the comparison are normalised first (`NormalizeFingerprint`,
  `core/api/coordtls.go:103-113`): upper-cased, and every character other than `0-9A-F` removed,
  so separators and case don't matter. From v0.5.8 the client (CLI and daemon) refuses a
  `--fingerprint` that was given but has no hex digit in it (e.g. an unset shell variable)
  rather than treat it as absent (`client/daemon/socket.go:306-320`; 12); `relay enroll` still
  treats an empty value as none given.
- An enrolling party SHOULD print the fingerprint next to the user code (v0.5.10 client and relay
  do) and MUST NOT pin a result whose `CoordinatorFingerprint(root_ca, coordinator_key)` differs
  from the `fingerprint` it received at start (`api.CheckEnrollFingerprint`,
  `core/api/coordtls.go:90-101`): v0.5.10 fails enrollment with `coordinator fingerprint changed
  during enrollment (shown <a>, got <b>): not pinning`. This comparison is of the exact strings.

**Interop note (mixed versions):** a v0.5.7 or later client or relay cannot enroll with a v0.2.x
coordinator (no `fingerprint`). v0.3.3–v0.5.6 clients accept an absent fingerprint.

Test vectors (computed with the v0.5.0 `core/api` package; the function is unchanged in v0.5.10):

| `root_der` (hex) | `coordinator_key` (hex) | Fingerprint |
|---|---|---|
| `300100` | `0102…1f20` (bytes 1..32) | `8C13-F220-E951-5865-662F-3C32-1760-6AFF` |
| empty | empty | `0BAF-33F5-B46C-D61E-FF67-807B-F622-78EB` |

**Interop note:** both values travel over the same WebPKI-authenticated connection, so the
automatic check only catches a coordinator that changes its keys between start and poll; the
protection against a fake coordinator is the human comparing the device's printed value with
the approval page, which is served by the real coordinator.

### 3.8 Responses

| Status | Body | When |
|---|---|---|
| 200 | `EnrollStartResponse` | accepted |
| 400 | `{"error": "<message>"}` | any check of §3.4 failed |
| 403 | `{"error":"enrollment can't be started from another site's page"}` | foreign `Origin` header (§3.4; v0.5.8) |
| 429 | `{"error":"too many requests; try again in <n>s"}`, `Retry-After` | rate limit (§3.6) |
| 503 | `{"error":"too many approved enrollments waiting to be collected; try again shortly"}`, `Retry-After: 30` | pending table full of approved requests (§3.5; new in v0.4.1; `server/coord/nodeapi.go:117-121`) |
| 405 / 404 | Go mux plain text | wrong method / path |

`EnrollStartResponse` (`core/api/api.go:78-89`):

| JSON name | Type | Meaning |
|---|---|---|
| `device_code` | string | polling secret |
| `user_code` | string | e.g. `WDJB-MJHT` |
| `verification_url` | string | URL the human opens (§3.5) |
| `expires_at` | RFC 3339 | end of the approval window |
| `interval` | int | seconds between polls |
| `fingerprint` | string, omitempty | coordinator fingerprint (§3.7); new in v0.3.x |

```json
{"device_code":"q3Vd0pX…43 chars…","user_code":"WDJB-MJHT","verification_url":"https://hs.example.net/device","expires_at":"2026-11-20T12:10:00.123456789Z","interval":3,"fingerprint":"8C13-F220-E951-5865-662F-3C32-1760-6AFF"}
```

**Interop note (mixed versions):** clients print `verification_url` and the user code
verbatim, so against a v0.5.10 coordinator the user opens `/device` and types the printed code —
that works. (Both the v0.2.x and the v0.5.10 client still word it as "check the code matches";
only `relay enroll` says "enter the code" (`client/cmd/subspace/main.go:197-200`).) A v0.2.x client ignores `fingerprint` and never prints it, so the human has nothing to
compare with the approval page. A v0.5.10 client against a v0.2.x coordinator gets no
fingerprint and refuses to enroll (§3.7).

**Interop note:** `expires_at` is built from the coordinator's local clock without converting to
UTC (`c.Now()` = `time.Now`), so it carries the coordinator process's local UTC offset (e.g.
`+09:00`) if its time zone is not UTC. Parse any RFC 3339 offset, with or without fractional
seconds.

---

## 4. `POST /api/v1/enroll/poll`

Source: `server/coord/nodeapi.go:129-148`, `server/coord/enroll.go:387-406`.

Request `EnrollPoll`: `{"device_code": "<device_code>"}`. Same transport rules as §3.1.

Coordinator logic (in this order) for the pending entry keyed by `device_code`:

| Condition | Status | Body | Entry |
|---|---|---|---|
| malformed JSON, or body not received within 15 s (§3.1) | 400 | `{"error":"malformed request"}` | — |
| no such entry (never existed, already delivered, pruned or dropped (§3.5), coordinator restarted) | **410** | `{"error":"unknown or expired code"}` | — |
| approved | **200** | `EnrollResult` | deleted (delivered **exactly once**) |
| denied | **403** | `{"error":"enrollment was denied"}` | deleted |
| `now > expires_at` | **410** | `{"error":"enrollment request expired; run subspace up again"}` | deleted |
| otherwise | **202** | `{"error":"waiting for approval"}` | kept |
| any other error | 500 | `{"error": …}` | — (unused in v0.5.10) |

Note that approval wins over expiry: a request approved just before `expires_at` is still
delivered if polled afterwards.

**Interop note:** the result is delivered once and then forgotten. If the 200 response is lost in
transit, the node exists on the coordinator but the enrolling party never receives its
certificate; it must enroll again with fresh keys and a different name (or an admin deletes the
orphaned node first, since names are unique). The same happens when an approved entry is pruned
before it is polled (§3.5), when a client or relay refuses the result because its fingerprint
does not match (§3.7) or because the certificate is not for its key (§4.3), and when the client
dropped the request (logout, or a later `up` with other arguments; §4.1) before the approval.

### 4.1 Client polling behaviour (normative for interop with the coordinator's rate expectations)

- A client/relay MUST wait at least `interval` seconds between polls (v0.5.10 uses
  `max(interval, 1)` s, first poll immediately) and MUST stop at `expires_at`
  (`client/control/control.go:232-252`, `client/daemon/daemon.go:1041-1045,1109-1151`).
  `enroll/poll` is not rate limited.
- 202 → keep polling. 200 → done. 403/410/other HTTP error → stop and report.
- Informative difference: the v0.5.10 **client** treats a transport error (no HTTP status) as fatal;
  the v0.5.10 **relay** keeps polling through transport errors until the deadline
  (`relay/coordclient/coordclient.go:180-201`).
- On 200, a v0.5.10 client or relay checks the result against the fingerprint received at start
  (§3.7) before storing anything.
- **One request at a time, bound to its keys (v0.5.8, client).** A client MUST NOT store the
  result of a request whose keys it no longer holds. The v0.5.10 daemon keeps at most one
  enrollment waiting and drops it (the poll is cancelled; a result that still arrives is
  discarded and logged as a node to delete on the coordinator) when
  (`client/daemon/daemon.go:981-1006,1048-1056,1113-1123,1177-1180`):
  - `subspace logout` runs (it regenerates the keys, §2);
  - `subspace up` is given a server, CA file, tranche or name that differs from the waiting
    request's (the default name counts as given), or the waiting request has expired: a new
    request is started;
  - `subspace up` repeats the waiting request (same arguments, or none) with a `--fingerprint`
    that is not the one the coordinator sent for it: the up fails and nothing is started.

  An `up` that repeats the waiting request otherwise returns it unchanged (same code). Until
  v0.5.7 any `up` during a wait returned the first request whatever its arguments, and a result
  approved after a `logout` was stored next to the new keys, which locked the node out.

### 4.2 `EnrollResult` (200 body)

`core/api/api.go:96-104`, built at `server/coord/enroll.go:346-363`.

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `node_id` | string | 26-char lowercase base32 (no padding) of 16 random bytes (`server/db/db.go:273-279`) | Node id; also the certificate subject `serialNumber`. |
| `fqdn` | string | — | `<name>.<tranche>.<mesh_domain>`; for relays `<name>.relay.<mesh_domain>` (`server/coord/netmap.go:33-35`). |
| `cert_chain` | array of bytes | each std base64 DER | `[leaf, intermediate]`: node identity certificate (subject key = `identity_key`) and the tranche's (or relay) intermediate (`server/ca/ca.go:437-453`, `01-pki.md`). |
| `root_ca` | bytes | std base64 DER | Mesh root CA certificate. |
| `coordinator_key` | bytes | std base64, 32 bytes | Coordinator Ed25519 identity public key (signs network maps and more; `04-netmap-and-policy.md`). |
| `key_expires_at` | RFC 3339 (UTC, `Z`) | — | Node key expiry: approval time + 90 days for exposed tranches (the relay tranche is exposed), else + 180 days (`server/coord/netmap.go:392-399`). |

```json
{"node_id":"k5u3xq2v7m4b6n8p2r4t6w8y2a","fqdn":"laptop.core.mesh.example.net","cert_chain":["MIIC…","MIIB…"],"root_ca":"MIIB…","coordinator_key":"3q2+7w…=","key_expires_at":"2027-05-19T12:04:31.512Z"}
```

### 4.3 What the enrolling party stores and MUST verify

Normative (pinning): the enrolling party MUST store `root_ca` and `coordinator_key` as its trust
anchors for this mesh and MUST NOT accept replacements of them except through a new enrollment.
The pins are trust-on-first-use, authenticated by the WebPKI TLS connection to `control_host`
and, where the human compared it, by the coordinator fingerprint (§3.7). `coordinator_key`
verifies signed network maps (`04`); `root_ca` verifies peers, relays, the node's own chain
(`01`, `07`) and, from v0.3.x, **the coordinator itself** on every later node API connection
(03 §2.1). It MUST store `cert_chain` and use it with the identity private key as its mTLS client
certificate for all node endpoints (`03`).

A v0.5.10 node or relay derives the coordinator's mesh TLS name from `root_ca`: the root MUST
carry exactly one non-empty permitted DNS name constraint (`mesh_domain`), and the name is
`hyperspace.<mesh_domain>` (`core/api/coordtls.go:33-67`). Every root a subspace coordinator
creates has this form (`01-pki.md`); a coordinator MUST NOT hand out a root without it, or v0.5.10
nodes fail every sync with `api: pinned root is not a subspace root CA (no single permitted mesh
domain)`.

**The certificate must be for the enrolling key (v0.5.8).** A client MUST check, before saving
anything, that `cert_chain[0]` parses and that its public key is the identity key it holds
**now**; otherwise it MUST discard the result and stay unenrolled
(`client/daemon/daemon.go:1058-1077,1135-1141`; v0.5.10 reports `enrollment: the node
certificate is not for this node's key; have the node deleted on the coordinator (hyperspace
node delete) and run subspace up again`). The coordinator makes the matching check: it MUST
issue the certificate for the key that proved possession at start and refuses the approval if
the issued leaf carries any other key (`the issued certificate is not for the enrolling node's
key`, `server/coord/enroll.go:353-358`).

A client SHOULD also check before saving: `cert_chain` verifies to `root_ca`, its DNS SAN equals
`fqdn`, and `coordinator_key` is 32 bytes.

**Interop note (v0.5.10 behaviour):** apart from the fingerprint check and the key check above,
the v0.5.10 client verifies none of this; it saves the fields as received and starts
(`client/daemon/daemon.go:1129-1150`). The v0.5.10 relay checks the fingerprint and that
`cert_chain[0]` and `root_ca` parse (`relay/cmd/relay/main.go:163-178`,
`relay/state/state.go:62-87`). A coordinator MUST therefore send a consistent result; a stricter
client is compatible.

Informative storage: client `state.json` fields `node_id, fqdn, cert_chain, root_ca,
coordinator_key` (`client/state/state.go:49-53`), plus `enrolled=true, up=true`; relay
`identity.json` (`relay/state/state.go:35-47`). `key_expires_at` is not persisted by either.

---

## 5. Approval on the coordinator (normative)

Source: `server/coord/enroll.go:236-379`, `server/web/web.go:692-775`, `server/web/static/app.js:193-245`,
`server/web/templates/device.html`.

### 5.1 Device page `GET /device` and code lookup

The approval link never carries the code that gets approved: the user MUST type the code shown
on the device being set up, so that a genuine approval link for somebody else's request,
forwarded to a victim, can't get that request approved (spec §3a; upstream finding #20).

`GET /device` (`server/web/web.go:694-706`):

- No valid session (§7) → `303 See Other` to `/?next=%2Fdevice`. Any query (in particular the
  `?code=` that v0.2.x coordinators put into `verification_url`) is **ignored** and not carried
  into `next`.
- Otherwise **200** HTML page (`device.html`): a `<form id="device-code">` with one text input
  for the code (`maxlength=12`), a hidden `<form id="device">` (carrying `data-username`) for the
  details, "Owner: <you>", and, when the coordinator fingerprint (§3.7) is known, the hint
  `The device also prints a coordinator fingerprint. It must be <fingerprint>; if it differs, the
  device is not talking to this coordinator: deny.` (`templates/fingerprint.html`). The page
  itself never shows a pending request; it renders even when none exists.

`POST /api/device/lookup` (JSON API rules of §7.4–7.5; `server/web/web.go:708-736`). Request
`{"code": string}`. Checked in this order:

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| per-user limit on calls that commit nothing (§7.6; v0.5.8, until then the per-address limit) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
| malformed JSON | 400 | `{"error":"malformed JSON"}` |
| code not pending (normalised §3.5; must be unexpired, not denied, not yet approved) | **404** | `{"error":"this enrollment code is unknown or has expired"}` |
| found | 200 | object below |

| JSON name | Type | Meaning |
|---|---|---|
| `code` | string | canonical user code |
| `name` | string | requested node name |
| `tranche` | string | requested tranche name |
| `system` | string | `os + "/" + arch` |
| `remote` | string | requesting address: host part of `RemoteAddr` of the `enroll/start` connection (proxies are not considered) |
| `created` | RFC 3339 | when the request was started (coordinator local zone, as §3.8) |
| `browser` | string | host part of this lookup's `RemoteAddr` |
| `sameNetwork` | bool | `remote` and `browser` have the same rate-limit key (§3.6): equal IPv4 address, or same IPv6 /64 |

The v0.5.10 page shows these details and, when `sameNetwork` is false, the warning `This request
came from <remote>, but your browser is connecting from <browser>. That is expected only if the
device is on another network (a cloud server, for example). If you didn't just run subspace up on
a device yourself, deny it.` It then copies the canonical code into the approve and deny calls.

**Interop note:** the lookup is a UI step. `/api/device/approve` and `/api/device/deny` accept a
code directly and do not require a prior lookup, so the "typed code" property holds only for
the coordinator's own page; a replacement UI MUST NOT take the code from the link either.

**Codes can't be guessed at speed (v0.5.8, security).** Lookup, approve and deny each reveal
whether a code is pending, so a coordinator MUST rate limit all three per signed-in user
(§7.6). Until v0.5.7 approve and deny were not limited at all and lookup only per address.

### 5.2 Approve: step-up then `POST /api/device/approve`

Approval requires a **fresh session**: one created by a sign-in ≤ 5 minutes ago (`StepUpWindow`,
`server/auth/auth.go:35,703-704`). The v0.5.10 page always performs a new sign-in ceremony first
(`/api/login/begin` with the page's username, `navigator.credentials.get`, `/api/login/finish`,
which replaces the session and its cookie, §7.2) and then posts `{"code": <canonical code from
the lookup>}` to `/api/device/approve`. The step-up's `login/begin` is made with a session, so it
counts against that user's limits of §7.6, not an address's.

`POST /api/device/approve` (JSON API rules of §7.4–7.5; `server/web/web.go:738-761`). Request
`{"code": string}`.

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| per-user limit on calls that commit (§7.6; v0.5.8) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
| malformed JSON | 400 | `{"error":"malformed JSON"}` |
| session older than 5 min | 401 | `{"error":"please sign in again with your security key to continue"}` |
| code not pending/valid | 400 | `{"error":"this enrollment code is unknown or has expired"}` |
| any rule of §5.3 failed | 400 | `{"error":"<message from §5.3, or a store error text>"}` |
| success | 200 | `{"ok":true,"node":"<name>","ip":"<mesh IPv4>"}`; `ip` is `""` for a relay |

### 5.3 Approval rules and side effects

All in one store transaction with audit action `node.enroll` and actor
`{user, session credential, auth class}` (`server/coord/enroll.go:268-379`). In order:

**One refusal for three causes (v0.5.8, security).** The approver is any signed-in member, so
separate answers for "no such tranche" and "name taken" let one member list every tranche and
node name in the mesh. A coordinator MUST answer alike when (a) no tranche has the requested
name, (b) the approver may not enroll into it, or (c) the name is held by a node the approver
does not own. v0.5.10 answers all three (400) with

`this enrollment can't be approved: you may not enroll nodes into tranche "<t>", or the name
"<n>" is taken; pick another name (subspace up --name) or ask an admin`

(below: *the generic refusal*; `server/coord/enroll.go:290-296`). Until v0.5.7 the answers were
`no tranche "<t>"`, `you may not enroll nodes into tranche "<t>"; ask an admin` and the
name-collision message of rule 4 for any owner.

1. **Freshness** (§5.2) and **pending code** lookup.
2. **Tranche** with the requested name must exist → else the generic refusal.
3. **Who may approve / owner:**
   - Relay tranche (`relay: true`, name `relay`): the approver MUST have role `admin`
     (`only admins may approve relay enrollments`). The owner is the service user **`svc-relay`**,
     created on demand (role `member`, status `active`, display name
     `relay service user (no sign-in)`, `enroll_tranches = [relay tranche id]`); if it exists
     without the relay tranche in `enroll_tranches`, the id is appended
     (`server/coord/relay.go:98-116`). `svc-relay` can never hold credentials
     (`server/db/db.go:358-360`), so it can never sign in.
   - Any other tranche: the tranche id MUST be in the approver's `enroll_tranches` →
     else the generic refusal. This applies to admins too (role `admin` does not bypass it).
     The owner is the approver.
4. **Name collision:** if **any** node (any tranche, any status) already has `name`: when that
   node is owned by the approver → `a node named "<n>" already exists; pick another name
   (subspace up --name)`; otherwise → the generic refusal (for a relay enrollment the comparison
   is with the approving admin, not `svc-relay`). There is no
   automatic re-naming or replacement; re-enrolling a machine under its old name requires an admin
   to delete the old node first (`hyperspace node delete`, `server/hostctl/commands.go:248-273`).
5. **IPv4 allocation** (non-relay only, `AllocIP4`, `server/coord/coord.go:451-489`): the
   **next** free host address after the tranche's `last_ip4` cursor, round robin (13 §13.10):
   never the network or broadcast (last) address nor any existing node's `mesh_ip4` (all
   tranches); the chosen address is written back to the tranche row as `last_ip4` in the same
   transaction. A recently deleted node's address is therefore not handed out again until the
   subnet wraps around. None free → `tranche "<t>" has no free addresses`; a subnet longer than
   /30 → `tranche "<t>" has no host addresses`. No IPv6 address is assigned at enrollment
   (`mesh_ip6` stays unset). Relay nodes get no mesh address at all.
6. **Node record** (`server/coord/enroll.go:333-345`): new id (§4.2); owner per rule 3; tranche;
   name; `mesh_ip4`; `os`, `arch`, `client_version` copied (as validated at start, §3.4);
   `datapath` copied (`""` for relays); `wg_pubkey`, `mlkem_static_pubkey` copied;
   `key_expires_at` per §4.2; `status = active`; `created_at = now`;
   `enroll_credential_id = last_credential_id =` the session's credential;
   `last_credential_at = now`.
7. **Certificate:** `IssueNode` with identity `{node_id, owner id, tranche id}`, the FQDN of
   §4.2 and the request's identity public key, from the tranche's current intermediate (relay
   intermediate for relays); `node_cert_serial` = leaf serial in lowercase hex and
   `node_cert_not_after` = its NotAfter (`01-pki.md`, 13 §13.2.8). The leaf's key MUST be the
   request's identity key, else the approval fails (§4.3; v0.5.8). From v0.5.8 the certificate
   is also entered in the node's list of issued certificates (serial, NotAfter;
   `server/coord/enroll.go:359-360`; 03 §7, 13).
8. **Store constraints** then apply (`server/db/db.go:408-422`, `819-875`): unique `name`,
   `mesh_ip4`, `wg_pubkey`; datapath ∈ {`""`,`kernel`,`userspace`}; relay nodes owned by
   `svc-relay` and only they; and, from v0.5.8, **at most 100 nodes per owner**
   (`model.MaxNodesPerUser`; `user "<u>" already owns 100 nodes, the most one user may; delete
   one first`, `server/db/db.go:855-863`; `svc-relay` counts as one owner, so a mesh has at most
   100 relays). Violations abort with the store's message (HTTP 400).
9. **Relay record:** for the relay tranche, a `relays` row `{node_id, status: disabled,
   created_at}` is inserted; the relay stays disabled until an admin configures it
   (`hyperspace relay set …`, `08-relay-coordinator.md`).
10. On commit, the `EnrollResult` is attached to the pending entry; the next poll returns it.

The coordinator does not re-check the proof of possession at approval (it was checked at start)
and does not bind the approver's typed username to anything in the request.

### 5.4 Deny: `POST /api/device/deny`

Request `{"code": string}`; requires **any** valid session (no freshness, no ownership or role
check); response always `200 {"ok":true}` when signed in, even for an unknown code
(`server/web/web.go:763-775`). A matching pending request is marked denied; the node's next poll
gets 403. 401 without a session. From v0.5.8 it takes a token from the user's limit on calls
that commit nothing (§7.6; 429 when empty).

### 5.5 Re-enrollment (normative summary)

- A node is never re-keyed in place: the store refuses changing `wg_pubkey`/`mlkem_static_pubkey`
  of an existing node (`server/db/db.go:870-873`). New keys = new enrollment = new node id.
- The v0.5.10 client refuses `up` with a different `--server` while enrolled, and (v0.5.7) `up
  --fingerprint FP` when `FP` is not the fingerprint of the root and key it pinned (`already
  enrolled with the coordinator whose fingerprint is <pinned>, not <FP>; run subspace logout
  first`); to re-enroll the user runs `subspace logout` (fresh keys, §2) then `subspace up`
  (`client/daemon/daemon.go:965-980`). (From v0.3.x, enrolling and `logout` need root on the
  node; 12. What the client does after a sync 401 is in 03.)
- A relay refuses `relay enroll` while `identity.json` exists (`relay/cmd/relay/main.go:112-117`).
- Name and WireGuard key uniqueness (§5.3) apply across the whole mesh, including disabled and
  quarantined nodes.

---

## 6. WebAuthn relying party (normative)

Source: `server/webauthn/webauthn.go` (unchanged since v0.5.0), `server/auth/auth.go`,
`server/auth/ceremony.go`, `server/auth/bound.go`, `server/auth/keys.go`, `core/cbor/cbor.go`,
`server/cmd/hyperspace/main.go:177,238-244,317-326`.

### 6.1 RP parameters

| Parameter | Value |
|---|---|
| RP ID | `webauthn_rp_id` (deployment variable; `control_host` equals it or is a subdomain of it — `core/validate/validate.go:119-122`) |
| RP name | `subspace` |
| Expected origin | exactly `"https://" + control_host` (no port, no trailing slash) |
| User verification | **required** (flag UV MUST be set) |
| Resident key | `preferred` |
| Attestation conveyance | `none` in v0.5.10 (see §6.5) |
| Allowed algorithms | before the cutoff: EdDSA (`-8`, Ed25519) and ES256 (`-7`, P-256), offered in that order; after the cutoff: none (§6.7) |
| Challenge | 32 random bytes; ceremony timeout 300000 ms |

Dev mode (informative): `hyperspace serve -dev 127.0.0.1:PORT` serves plain HTTP with RP ID
`localhost` and origin `http://localhost:PORT`.

### 6.2 Ceremonies (server-side state)

Every `begin` creates an in-memory ceremony `{purpose, challenge, user id (register/addkey/bound),
link id (register), binding (bound)}` under a random id (16 bytes, base64url unpadded, 22
chars), valid 5 minutes (`server/auth/ceremony.go:84-93,139-220`). `purpose` is `register`,
`login`, `addkey`, or `bound:<act>` for an assertion that approves one named act (§6.11; the
only act in v0.5.10 is `ssh-approve`, 09). A `finish` MUST present the id; the ceremony is
removed whether the attempt succeeds or not (single use). Unknown, wrong-purpose, expired or
dropped ceremonies fail with `the request expired; please try again` (400).

**The pending table is bounded per owner (v0.5.8, security).** Until v0.5.7 the table held
10 000 ceremonies in all and a full table dropped its oldest entry, so a flood of `begin` calls
pushed out every real ceremony before its user could touch a key. A coordinator MUST NOT let
ceremony starts by one party drop another party's ceremony that is younger than the time a
person needs to answer. v0.5.10 (`server/auth/ceremony.go:13-77`):

| Started by | Counts against | Cap |
|---|---|---|
| a request without a session (`register/begin`, `login/begin`) | all session-less ceremonies together | 10 000 |
| | its client address (IPv4 address, or IPv6 /64) | 16 |
| | the network around it (IPv4 /24, or IPv6 /48) | 64 |
| a request with a session (`login/begin` as a step-up, `keys/begin`, bound ceremonies) | that user | 8 |

When an owner is at its cap, the new ceremony takes the place of that owner's **own oldest** one,
but only if that one is at least **1 minute** old (`CeremonyGrace`); otherwise the start is
refused with **429** `{"error":"too many sign-in attempts are in progress; wait a minute and try
again"}` and nothing is dropped. Expired ceremonies are removed first. Ceremonies started with
a session never count against, and are never dropped for, an address or the session-less
total. The ceremony starts themselves are also rate limited (§7.6).

### 6.3 Option documents sent to the browser

All binary values in these documents are **base64url without padding**.

`publicKey` for registration (`CreationOptions`, `server/auth/auth.go:232-303`):

```json
{"challenge":"<32B b64url>","rp":{"id":"hs.example.net","name":"subspace"},
 "user":{"id":"<b64url of the ASCII user id>","name":"alice","displayName":"Alice"},
 "pubKeyCredParams":[{"type":"public-key","alg":-8},{"type":"public-key","alg":-7}],
 "timeout":300000,
 "excludeCredentials":[{"type":"public-key","id":"<b64url credential id>"}],
 "authenticatorSelection":{"residentKey":"preferred","userVerification":"required"},
 "attestation":"none"}
```

- `user.id` = base64url of the user's id string bytes (the 26-char store id). `displayName`
  falls back to the username when empty.
- `excludeCredentials` lists **every** credential the user ever registered, whatever its status
  (including removed ones); `[]` when none (never `null`).

`publicKey` for sign-in (`RequestOptions`, `server/auth/auth.go:269-276,305-308,428-509`):

```json
{"challenge":"<32B b64url>","rpId":"hs.example.net","timeout":300000,
 "allowCredentials":[{"type":"public-key","id":"<b64url>"}],"userVerification":"required"}
```

- Empty username → `allowCredentials: []` (discoverable-credential sign-in).
- Username of a user with active credentials → those credentials' ids.
- Unknown username, or a user with no active credentials → **one to ten decoy** ids that look
  like a real user's keys (`decoys`, `server/auth/auth.go:464-509`). With `decoy_key` = 32 bytes
  derived from the coordinator's KEK (`kek.Derive("sign-in decoys")`,
  `server/cmd/hyperspace/main.go:241-244`; 13) and
  `stream(label, n)` = the first `n` bytes of `HMAC-SHA256(decoy_key, label ‖ 0x00 ‖ i ‖
  username)` for `i = 0, 1, …` concatenated:
  - `shape = stream("shape", 22)`; count = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 for `shape[0]` below
    52, 154, 205, 230, 243, 248, 251, 253, 255, 256 respectively (the first that applies);
  - `usual = [16, 20, 32, 48, 64, 64][shape[1] mod 6]`;
  - decoy `k` (k = 0 … count−1) has length `usual`, unless `shape[2+2k] mod 4 == 0`, in which
    case its length is `[16, 20, 32, 48, 64, 64][shape[3+2k] mod 6]`; its id is
    `stream("id" ‖ ASCII('0'+k), length)`.

  The exact derivation is informative. Normative (v0.5.8, security): a coordinator MUST make
  the answers for unknown and known usernames indistinguishable — in shape (a real user holds
  1–10 keys, §7.7), **across restarts** (real credential ids never change, so decoys MUST be
  derived from a secret that survives a restart and a restore; until v0.5.7 it was random per
  process start) and in cost (v0.5.10 derives the decoys for every username before it looks the
  user up). (v0.5.0–v0.5.7 sent two or three decoys; v0.2.x exactly one 32-byte decoy.)

### 6.4 Browser → server encodings

`credential` objects posted to `finish` endpoints (`server/auth/auth.go:354-363,511-522`):

| Field | Registration | Assertion |
|---|---|---|
| `id` | ignored | ignored |
| `rawId` | ignored (credential id is taken from authenticator data) | **used** to find the credential (base64url) |
| `type` | MUST be `public-key` | MUST be `public-key` |
| `response.clientDataJSON` | base64url | base64url |
| `response.attestationObject` | base64url | — |
| `response.authenticatorData` | — | base64url |
| `response.signature` | — | base64url |
| `response.userHandle` | — | base64url; `""` when absent |

Base64url here is decoded **strictly unpadded** (Go `RawURLEncoding`); a padded value fails with
`bad request` (400).

### 6.5 Registration verification (`VerifyRegistration`, `server/webauthn/webauthn.go:257-321`)

The coordinator MUST, in order:

1. Parse `clientDataJSON`: `type == "webauthn.create"`; `challenge` (base64url unpadded) equals
   the ceremony challenge (constant-time; challenge ≥ 16 bytes); `origin` equals the expected
   origin exactly; `crossOrigin` is false/absent and `topOrigin` absent/empty
   (`server/webauthn/webauthn.go:85-105`). Unknown clientData members are ignored.
2. CBOR-decode the attestation object (strict decoder, §6.9) as a map with `fmt` (text),
   `authData` (bytes), `attStmt` (map).
3. Parse authenticator data (§6.8) and check: `rpIdHash == SHA-256(RP ID)`; UP set; UV set; not
   (BS set and BE clear); AT set.
4. Parse the credential public key (COSE) — accepted only:
   - EC2: `kty(1)=2`, `alg(3)=-7`, `crv(-1)=1`, `x(-2)`, `y(-3)` each 32 bytes, valid P-256 point;
   - OKP: `kty(1)=1`, `alg(3)=-8`, `crv(-1)=6`, `x(-2)` 32 bytes.
   Anything else (ES384, ES512, RS256, Ed448, alg `-19`, …) → rejected
   (`unsupported COSE key`). The algorithm MUST also be in the current allowed list (§6.7).
5. Attestation statement by `fmt`:
   - `none`: `attStmt` MUST be an empty map.
   - `packed`: verified. Self attestation (no `x5c`): `attStmt.alg` MUST equal the credential
     alg and `sig` MUST verify with the credential key over `authData ‖ SHA-256(clientDataJSON)`.
     With `x5c`: `alg` MUST be -7 or -8 (otherwise registration fails), the leaf MUST verify the
     signature, be X.509 v3, not a CA, have OU `Authenticator Attestation`, and, if it has the
     FIDO AAGUID extension (OID 1.3.6.1.4.1.45724.1.1.4), the extension MUST equal the AAGUID.
   - any other format (`tpm`, `android-key`, `apple`, `fido-u2f`, unknown): accepted without
     verification.
6. Store the credential: `rp_id`, credential id (1–1023 bytes), COSE key bytes **exactly as
   sent**, alg, AAGUID, initial sign count, nickname, `status=active`, `position` after the user's
   other keys. The pair `(rp_id, credential_id)` is unique across all users and statuses; a
   duplicate yields 400 `this security key is already registered`.

Attestation trust roots and the AAGUID allowlist exist in code
(`webauthn.Config.AttestationRoots/AllowedAAGUIDs`) but **no v0.5.10 configuration sets them**, so
attestation is never required. Note: docs/spec.md §3a describes an optional AAGUID allowlist;
v0.5.10 has no way to enable it.

Self-service additions (`/api/keys/*`) are capped per user from v0.5.8 (§7.7); registration
through a link is not.

### 6.6 Assertion verification (`server/auth/auth.go:576-675`, `server/webauthn/webauthn.go:407-439`)

**One answer until the signature verifies (v0.5.8, security).** A coordinator MUST answer
every failure that happens before the assertion's signature has verified against the stored
key with the same status and message (403 `sign-in failed`) and at the same cost, whatever the
reason: an unknown credential id, a removed or flagged key, a suspended user, a key past the
sunset. Only a caller who has proved possession of the key is told what is wrong with it. Until
v0.5.7 the flagged and sunset answers were given before any signature check, which told anyone
with a credential id (or a username, through `login/begin`) that it was real.

1. Decode `rawId`, `clientDataJSON`, `authenticatorData`, `signature`, `userHandle` (unpadded
   base64url; any failure or `type != public-key` → 400 `bad request`).
2. Find the credential with `rp_id == current RP ID` and `credential_id == rawId`, and its
   user. If there is none, the checks of steps 3–4 are still run, against a P-256 key made at
   process start whose private half was discarded, and the answer is 403 `sign-in failed`.
3. clientData: `type == "webauthn.get"`, challenge, origin, cross-origin checks as §6.5.1.
   Authenticator data: AT MUST NOT be set; rpIdHash, UP, UV, BE/BS checks as §6.5.3.
4. Signature over `authenticatorData ‖ SHA-256(clientDataJSON)` with the stored key: ES256 =
   ECDSA P-256/SHA-256, ASN.1 DER signature; EdDSA = Ed25519, 64-byte signature.
   **Any** failure in steps 3–4 (including a missing UV flag) is 403 `sign-in failed`; the
   UV-specific message of §7.5 is produced only by registration.
5. Only now, in this order: credential not `active` or user not `active` → 403 `sign-in
   failed`; the ceremony names a user (bound ceremonies, §6.11) and the credential is another
   user's → 403 `sign-in failed`; `userHandle` is non-empty and differs from the user id bytes →
   403 `sign-in failed`; the credential is flagged → 403 `this security key is flagged as
   possibly cloned; ask an admin to review it`; the credential is classical and the cutoff has
   passed (§6.7) → 403 with the sunset message.
6. **Key uses per user (v0.5.8):** a token is taken from the user's bucket (burst **60**, one
   per **10 s**, bucket starts full); none → **429** `too many sign-ins and approvals in a short
   time; wait a minute and try again`. It is counted only here, after the signature verified, so
   nobody can exhaust it for a user without that user's key (`server/auth/auth.go:38-46,624-628`).
7. **Sign count:** let `new` = counter in authData, `stored` = the value read in step 2. If
   `(new != 0 || stored != 0) && new <= stored` → clone warning: the credential is flagged
   (audit action `credential.flag`, text `signature counter <new> did not increase past <stored>
   at <RFC3339>`) and the sign-in is refused (403 flagged).
8. **Record the use** in one transaction (audit action `auth.login` for a sign-in,
   `auth.<act>` for a bound ceremony): the credential is read again; if it is gone, not
   `active` or flagged → 403 `sign-in failed`; if `(new != 0 || current != 0) && new <=
   current` (another assertion of the same key was recorded since step 2) → 403 `sign-in
   failed`, **without** flagging (v0.5.8: two assertions that arrive out of order are not a
   clone, and the stored counter never moves backwards); otherwise `stored := new` and
   `last_used_at := now`.
9. For a sign-in, the session row of §7.2 is then inserted in a second transaction (audit
   action `session.create`; `server/auth/auth.go:547-569`).

The username typed on the sign-in form is **not** enforced server-side: a sign-in ceremony is not
bound to a user, so any valid assertion for any active credential signs that credential's owner
in (the allow-list is a browser hint). Bound ceremonies (§6.11) are bound to their user.

### 6.7 Classical-authentication sunset (`server/auth/auth.go:132-142`, `server/auth/sunset.go`, `server/hostenv/hostenv.go:20-93`)

- `HYPERSPACE_CLASSICAL_AUTH_SUNSET` = last UTC day classical keys are accepted (`YYYY-MM-DD`,
  default `2027-06-30`); **cutoff** = 00:00:00 UTC of the following day. Classical allowed iff
  `now < cutoff`. A malformed value prevents startup.
- A credential is post-quantum iff its COSE alg is a PQ algorithm; in v0.5.10 `IsPQAlg` returns
  false for every alg (`core/model/model.go:104`), so **all** credentials are classical.
- From the cutoff: registration begin/finish and add-key fail with 403 `classical security keys
  are no longer accepted …`; sign-in with a classical credential fails the same way; existing
  classical sessions are invalid (§7) and are deleted by the hourly maintenance (§7.2).
  Consequently in v0.5.10 nobody can sign in, approve enrollments or touch-approve SSH after
  the cutoff. Because of §6.6, the sunset message at sign-in is given only to a caller whose
  assertion verified.
- Classical sessions get `expires_at = min(issued + 12 h, cutoff)`.
- Countdown: `days_left = ceil((cutoff − now)/24 h)`, 0 once passed; warning level = the smallest
  of `90, 30, 7, 1` that is ≥ `days_left` (0 if > 90). Vectors (`server/auth/auth_test.go:441-451`):
  365→0, 91→0, 90→90, 31→90, 30→30, 8→30, 7→7, 2→7, 1→1, 0→1; `DaysLeft(cutoff−1 min)=1`,
  `DaysLeft(cutoff−24 h−1 min)=2`, `DaysLeft(cutoff)=0`. A session started 2 h before a cutoff
  of 2027-07-01T00:00:00Z expires exactly at the cutoff; sign-in at 2027-06-30T23:59:59Z is
  accepted, at the cutoff refused (`server/auth/auth_test.go:396-439`).
- `lockout_risk` = some active admin has no PQ credential and `days_left ≤ 30`.

Notes vs docs/spec.md §3b: the PQ warning banner is rendered only on `/home` (the sign-in page
does not know the user); classical credentials are not automatically set to `status=retired` at
the cutoff in v0.5.10; there is no `hyperspace login` command in v0.5.10.

### 6.8 Authenticator data layout

| Offset | Size | Field |
|---|---|---|
| 0 | 32 | rpIdHash = SHA-256(RP ID) |
| 32 | 1 | flags: UP 0x01, UV 0x04, BE 0x08, BS 0x10, AT 0x40, ED 0x80 |
| 33 | 4 | signCount, big-endian uint32 |
| 37 | 16 | AAGUID (if AT) |
| 53 | 2 | credentialIdLength L, big-endian, 1 ≤ L ≤ 1023 (if AT) |
| 55 | L | credentialId (if AT) |
| 55+L | var | credential public key, one CBOR item (if AT) |
| … | var | extensions, one CBOR map (if ED) |

Fewer than 37 bytes, a bad length, or **any trailing bytes** → rejected
(`server/webauthn/webauthn.go:118-159`).

### 6.9 CBOR decoder strictness (`core/cbor/cbor.go`)

Accepts only definite-length items; map keys only integers or text; **duplicate keys rejected**;
nesting depth ≤ 16; arrays/maps ≤ 65 536 declared items; integers must fit int64; text must be
valid UTF-8; simple values only false/true/null and floats (undefined rejected); tags pass
through; non-minimal (non-canonical) argument encodings are accepted. (From v0.5.8 the decoder
reserves room for at most 16 items of a declared count before reading them, `core/cbor/cbor.go:35-41`;
what it accepts is unchanged.) Reject vectors are in
`core/cbor/cbor_test.go:50-82` (e.g. `5f42010243030405ff` indefinite bytes, `a201020103`
duplicate key, `62c328` invalid UTF-8, `f7` undefined).

### 6.10 WebAuthn test vectors

`server/webauthn/testdata/w3c_vectors.json` contains the W3C WebAuthn Level 3 §16 vectors
(RP ID `example.org`, origin `https://example.org`). Expected v0.5.10 outcomes with UV **not**
required (`server/webauthn/w3c_test.go:57-80`):

| Vector | Registration |
|---|---|
| none-es256, none-es256-long-credential-id | accepted, fmt none |
| packed-self-es256 | accepted, verified |
| packed-es256, packed-eddsa | accepted, verified (trusted against the vector root) |
| tpm-es256, android-key-es256, apple-es256, fido-u2f-es256 | accepted, unverified |
| none-es256-crossOrigin, none-es256-topOrigin | rejected (cross-origin) |
| packed-es384, packed-es512, packed-rs256, packed-ed448 | rejected (unsupported COSE key) |

Each accepted vector's assertion verifies with stored count 0; with UV required it verifies iff
the authData UV flag is set. Inline vector `none-es256` (hex):

- reg_challenge `00c30fb78531c464d2b6771dab8d7b603c01162f2fa486bea70f283ae556e130`
- reg_clientDataJSON `7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a22414d4d507434557878475453746e63647134313759447742466938767049612d7077386f4f755657345441222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a20426b5165446a646354427258426941774a544c453551227d`
- reg_attestationObject `a363666d74646e6f6e656761747453746d74a068617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b559000000008446ccb9ab1db374750b2367ff6f3a1f0020f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220`
  → credential id `f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4`, AAGUID
  `8446ccb9ab1db374750b2367ff6f3a1f`, flags `0x59` (UP, BE, BS, AT; **no UV**, so a
  production coordinator with UV required rejects it).
- auth_challenge `39c0e7521417ba54d43e8dc95174f423dee9bf3cd804ff6d65c857c9abf4d408`
- auth_clientDataJSON `7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a224f63446e55685158756c5455506f334a5558543049393770767a7a59425039745a63685879617630314167222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73657d`
- auth_authenticatorData `bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000` (flags `0x19`, count 0)
- auth_signature `3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a87780218deffcd380221008480ac0f0b93538174f575bf11a1dd5d78c6e486013f937295ea13653e331e87`
  → valid without UV requirement; flipping any challenge bit, the last signature byte, the RP ID
  (`example.com`) or the origin (`https://evil.example.org`) must fail, as must using the
  `webauthn.create` client data for an assertion (`server/webauthn/w3c_test.go:135-157`).

### 6.11 Bound ceremonies: an assertion that approves one act (v0.5.8; `server/auth/bound.go`)

A fresh session proves only that the user touched a key in the last five minutes, for some
reason; from v0.5.8 an act that needs a touch of its own is approved by an assertion whose
challenge commits to that act. The only such act in v0.5.10 is SSH touch approval
(`/api/ssh/approve/begin`, `/api/ssh/approve`; 09), purpose `ssh-approve`.

- **Begin** (needs a session of the user): `nonce` = 32 random bytes;

  ```
  challenge = SHA-256( "subspace bound ceremony v1" || 0x00
                       || uint32_be(len(purpose)) || purpose
                       || uint32_be(len(binding)) || binding
                       || uint32_be(len(nonce))   || nonce )
  ```

  where `binding` is the caller's byte encoding of everything that identifies the act (for
  `ssh-approve` it is defined in 09). The ceremony `{purpose: "bound:" + purpose, user id,
  binding, challenge}` is stored like any other (§6.2, counted against the user). The answer is
  `RequestOptions` (§6.3) with that challenge and `allowCredentials` = the user's active
  credentials.
- **Finish**: the ceremony is taken (single use) and MUST have been started for the same
  purpose; its user MUST be the session's user and its binding MUST equal (constant-time) the
  binding the caller computes for the act now, else **400** `this approval was made for another
  request; start it again`. The assertion is then verified as in §6.6 with the ceremony's user
  enforced (step 5); the use is recorded under audit action `auth.<purpose>`. The result names
  the user and the credential that signed.

A coordinator MUST NOT accept a sign-in assertion, or a fresh session, in place of a bound one,
and MUST NOT accept a bound assertion for any other purpose or binding. The nonce is not sent
to the browser; the browser signs the challenge as an opaque value.

---

## 7. Registration links, sessions and cookies (normative)

### 7.1 Registration links (`server/auth/auth.go:152-228`)

- Created by host commands (`hyperspace init`, `user add`, `user register-link`, `recover`;
  `12`/`13`): token = 32 random bytes, base64url unpadded (43 chars). URL =
  `"https://" + control_host + "/register/" + token`. Stored as `SHA-256(token)` lowercase hex
  with `user_id`, `created_at`, `expires_at`, `used_at`.
- TTL default 1 h, maximum 7 days; refused for unknown or suspended users.
- **Issuing a link voids the user's earlier unused links** (v0.5.8; they are marked used in the
  same transaction, `server/auth/auth.go:174-195`): at most one link per user works at a time.
- **Suspending a user** (`hyperspace user suspend`) voids the user's unused links and deletes the
  user's sessions in the same transaction (v0.5.8; `server/auth/auth.go:197-210`,
  `server/hostctl/commands.go:855-870`), so resuming the user revives neither. Until v0.5.7
  suspension only made each use fail while it lasted.
- Valid iff: row exists, `used_at` unset, `now < expires_at`, user exists and is `active`.
- A link may start any number of ceremonies but is consumed (`used_at = now`) by the first
  successful `register/finish`; the ceremony is bound to the link and user it began with.
- Used and expired links are deleted by the hourly maintenance (§7.2).

### 7.2 Sessions (`server/auth/auth.go:524-570,677-718`)

- Created by `login/finish`: token = 32 random bytes base64url unpadded; stored (persistently, in
  the store) as `{id: SHA-256(token) hex, user_id, credential_id, auth_class ∈ classical|pq,
  issued_at, expires_at}`; `expires_at = issued_at + 12 h`, capped at the cutoff for classical.
- A session is valid iff: it exists, `now < expires_at`, it is not classical-after-cutoff, the
  user is `active`, and its credential exists, is `active` and unflagged. So suspending a user,
  removing or flagging a key ends its sessions immediately (key removal has always deleted
  them; suspension does from v0.5.8, §7.1).
- **Fresh** = `now − issued_at ≤ 5 min`. Required by: device approval, add-key begin/finish,
  key removal. (SSH touch approval needed a fresh session until v0.5.7; from v0.5.8 it needs a
  bound assertion instead, §6.11 and 09.)
- **Step-up replaces the session (v0.5.8, security).** Step-up = a new sign-in. When the
  `login/finish` request carries a session cookie whose session belongs to the user who just
  signed in, the coordinator MUST delete that session in the transaction that creates the new
  one (`server/auth/auth.go:555-564`, `server/web/web.go:561-567`); the new token is a new value, never the
  old one made fresh. A session cookie of another user, or an unknown one, is left alone. Until
  v0.5.7 every step-up left the previous session alive for the rest of its 12 hours.
- Logout deletes the current session (if valid; audit action `session.logout`) and always
  clears the cookie.
- **Maintenance (v0.5.8; `server/auth/maintain.go`):** at start and then hourly the coordinator
  deletes sessions that are expired (or classical after the cutoff) and registration links that
  are used or expired, at most 500 rows per commit, audit action `auth.prune`, actor host
  `hyperspace:maintenance`. Until v0.5.7 neither table was ever pruned.

### 7.3 Cookie

`__Host-hs_session=<token>; Path=/; Expires=<expires_at>; Secure; HttpOnly; SameSite=Strict`
(no `Domain`, no `Max-Age`; `server/web/web.go:34-36,571-574`). Cleared with the same attributes,
empty value and `Max-Age=0` (Go emits `Max-Age=0` for `MaxAge:-1`; `server/web/web.go:678-680`).

### 7.4 CSRF and request limits for the JSON API (`server/web/web.go:38-42,405-449`)

Every `POST /api/...` endpoint of the web surface (§8.2) MUST, before anything else:

- require the `Origin` header to equal the expected origin **exactly** (missing or different →
  403 `{"error":"cross-origin or non-JSON request refused"}`);
- require `Content-Type` to start with `application/json` (case-sensitive prefix; else the same
  403);
- limit the body to 64 KiB (more → 413 `{"error":"request too large"}`);
- **(v0.5.8)** give the body **15 s** to arrive in full, counted from when the handler starts to
  read it; a body that is not complete by then, or whose read fails for any other reason, →
  **408** `{"error":"the request did not arrive in time"}` (`server/ratelimit/body.go:19-50`).
  The body is read before the session or any limit is looked at.

Test vectors (`server/web/web_test.go:195-216`): no Origin → 403; `Origin: https://evil.example`
→ 403; `Content-Type: application/x-www-form-urlencoded` → 403; a 70 KiB body → 413;
`/api/keys/begin` without session → 401; `GET /register/bogus` → 404 with "invalid" text.

These checks do **not** apply to the node API (`/api/v1/...`), which browsers never call
(`enroll/start` has its own `Origin` rule, §3.4, and the node API its own body deadline, §3.1).

### 7.5 JSON API conventions

- Responses: `Content-Type: application/json`, one JSON value followed by `\n` (Go
  `json.Encoder`, HTML-escaping on). Success is 200 with the documented object; errors are
  `{"error": "<user message>"}`.
- Request bodies: Go `json.Unmarshal` (unknown fields ignored); malformed → 400
  `malformed JSON`.
- Error status mapping (`server/web/web.go:425-446`): errors that carry their own status (the 404 of
  `/api/device/lookup`, the 429 of §7.6) keep it; not signed in / not fresh → 401; unknown key
  id → 404; last key / keys changed / too many keys (§7.7) → 409; sign-in failed / flagged /
  sunset → 403; too many pending ceremonies (§6.2) / too many key uses (§6.6) / too many keys
  added today (§7.7) → 429; everything else → 400.
- User messages (`server/web/web.go:451-477`) are fixed strings: those quoted in §§5–7, plus
  `your security key must verify you (PIN or fingerprint)` (UV missing at registration/add-key;
  at sign-in it is `sign-in failed`, §6.6), `a key name is at most 64 characters and can't
  contain control characters` (bad nickname), `this is your only usable security key; add
  another key before removing it` (409), `bad request` (undecodable credential fields),
  `this security key is already registered`, `the request expired; please try again`, and the
  catch-all `the security key response could not be verified`. Rule-violation messages from
  approval (§5.3) and SSH approval are passed through verbatim.

### 7.6 Rate limits on the web API (`server/web/web.go:54-121`, `server/ratelimit/ratelimit.go:99-189`)

All buckets are token buckets in memory (a restart resets them). A refusal is **429**
`{"error":"too many requests; wait a moment and try again"}` without `Retry-After` (until
v0.5.7 the text was `too many attempts; wait a moment and try again`). Every limit is checked
after the CSRF/body checks of §7.4 and before the body is parsed; the per-user ones after the
session check (so no session → 401, never 429).

**(a) Callers without a session, by client address (findings #21, #42).** Guards
`POST /api/register/begin`, and `POST /api/login/begin` when the request carries no valid
session. The client address (`RemoteAddr`, IPv4-mapped IPv6 unmapped) is counted under several
prefixes at once; a request is allowed only if **every** one of them has a token, and then takes
one from each (if any is empty, none is taken):

| Key | Burst | Refill | A key not seen before starts with |
|---|---|---|---|
| IPv4 address; IPv6 /64 | 30 | 1 per 2 s | 6 |
| IPv6 /56 | 60 | 1 per 1 s | 12 |
| IPv4 /24; IPv6 /48 | 120 | 1 per 0.5 s | 24 |

At most 50 000 keys are tracked per row (least recently used evicted; an evicted key starts
again at the low value, not at a full burst). Until v0.5.7 there was one bucket per address or
/64 (burst 30, 1 per 2 s, starting full), so a client with many addresses got a full burst from
each. **Interop note:** browsers behind one IPv4 /24 share the third row.

**(b) Calls that commit nothing, per signed-in user (v0.5.8).** Burst **60**, 1 per **1 s**,
starting full: `POST /api/login/begin` when the request carries a valid session (a step-up;
its ceremony then also counts against the user, not the address, §6.2), `POST /api/keys/begin`,
`POST /api/device/lookup`, `POST /api/device/deny`, `POST /api/ssh/approve/begin`,
`POST /api/ssh/approve`, and `GET /zp/authorize` (there the refusal is a 429 HTML error page
titled "Slow down" with the same sentence).

**(c) Calls that commit, per signed-in user (v0.5.8, security: findings #43, #92).** Burst
**30**, 1 per **30 s**, starting full: `POST /api/keys/finish`, `/api/keys/rename`,
`/api/keys/reorder`, `/api/keys/remove`, `/api/device/approve`. Each is an fsync and an audit
row; until v0.5.7 nothing bounded them, and one member could flush the audit journal in minutes.
A coordinator MUST bound how fast one session can make it commit.

**(d) Verified key uses, per user:** §6.6 step 6 (burst 60, 1 per 10 s); this is what bounds
`login/finish` and `ssh/approve`, each of which commits.

`POST /api/logout`, `POST /api/login/finish` and `POST /api/register/finish` take no token from
(a)–(c). (b) and (c) track at most 100 000 users each.

Every device approval performs a `login/begin` (step-up): with the page's session it is counted
under (b). A coordinator behind a NAT or proxy that many browsers share would see them as one
address; v0.5.10 terminates TLS itself and sees real client addresses.

### 7.7 Caps on a user's keys (v0.5.8; `server/auth/keys.go:15-34,74-93`)

Self-service additions (`/api/keys/begin` and `/api/keys/finish`; checked at both) are refused
when the user

- already holds **10** keys that are not `removed` → **409** `you already have 10 security keys;
  remove one before adding another`;
- has had **5** keys created in the last 24 hours (by any route; removed ones included) → **429**
  `you have added 5 security keys in the last 24 hours; add the next one tomorrow`.

Registration through a link (`/api/register/*`) is not capped: a link is an admin's decision
and the way back in for a user whose keys are all lost. Until v0.5.7 there was no cap, and the
credential table could be grown without bound by one member.

---

## 8. Complete web HTTP surface of the coordinator (normative)

All routes are served by one handler on `https://control_host` (TCP 443, TLS 1.3 only from
v0.5.8, HTTP/2 and HTTP/1.1; listener limits in §8.5).
Go 1.22 `ServeMux` semantics apply: a `GET` route also answers `HEAD`; a known path with the
wrong method → `405` with `Allow`; unknown path → `404` `404 page not found` (text/plain).
A plain-HTTP listener on :80 (ACME HTTP-01 + `301` redirect to `https://control_host<uri>`)
is described in `13-coordinator-internals.md`.

### 8.1 Security headers (every response, including node API and errors; `server/web/web.go:236-249`)

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` (on a successful `/zp/authorize` page it is replaced by `default-src 'none'; script-src 'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri 'none'`, `server/web/web.go:878`) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` (registration tokens are in URLs) |
| `Cache-Control` | `no-store` (except a static file under its content-hashed name, §8.2: `public, max-age=31536000, immutable`; v0.5.8) |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Permissions-Policy` | `publickey-credentials-get=(self), publickey-credentials-create=(self)` |
| `Strict-Transport-Security` | `max-age=63072000` (only when the origin is `https://`) |

Because of the CSP, pages MUST NOT use inline script or style; all behaviour is in
`app.js` (and `zp.js`), which pages load under their content-hashed names (§8.2).

Exception (informative): the 421 answer of `hyperspace serve -node-api-mesh-only` (03 §2.1) is
written by a wrapper outside the web handler and carries none of these headers.

### 8.2 Route table

Auth column: **none** = public; **session** = valid session cookie; **fresh** = session ≤ 5 min
old; **mTLS** = node certificate (`03`). "JSON API" = §7.4/§7.5 rules.

| Method | Path | Auth | Purpose / responses |
|---|---|---|---|
| GET | `/` (exact) | none | Sign-in page. With a valid session → 303 to `safeNext(next)` or `/home`. Else 200 HTML with `<form id="signin" data-next="…">` (`safeNext(next)` or empty). `safeNext` (§8.4) accepts only this site's pages. |
| GET | `/register/{token}` | none (token) | 200 registration page (`<form id="register" data-token>`, shows username) if the link is valid; else 404 error page `this registration link is invalid, expired or already used`. |
| GET | `/home` | session | Account page: keys (order, alg, PQ/classical, added, last used, status/flagged), backup-key warning if < 2 keys, last 10 sign-ins with key label (kept in memory from v0.5.8; those from before the last coordinator start are found among the newest 2000 audit-journal entries, read once, so older ones can be missing; `server/auth/signins.go`), the user's devices (enrolling key, latest key), PQ countdown banner. No session → 303 `/`. |
| GET | `/device` | session | Enrollment approval page where the user types the code (§5.1); any query is ignored; no session → 303 `/?next=%2Fdevice`. |
| GET | `/ssh-approve?id=` | session | SSH touch-approval page; no session → 303 `/?next=…`; unknown/expired/already approved/not yours → 404 (`09-ssh.md`). |
| GET | `/zp/authorize?host=&state=&return=` | session | Zeropoint route sign-in (`11-zeropoint.md`): no session → 303 `/?next=<escaped request URI>`; `return` that is not a plain path (§8.4: starts with exactly one `/`, no byte < 0x20, no DEL, no `\`) becomes `/`; per-user limit (§7.6 b; v0.5.8) → 429 error page; refusal → 403 error page; success → 200 auto-submitting form POST to the route callback with fields `assertion`, `state`, `return`, CSP `form-action https://<host>`. |
| GET | `/static/{file}` | none | `app.js`, `app.css`, `zp.js` (embedded files), each under two names (v0.5.8; `server/web/static.go`): the plain one, and a content-hashed one `<stem>.<h>.<ext>` where `<h>` is the first 6 bytes of the file's SHA-256 in lowercase hex (e.g. `app.0123456789ab.js`). Pages link only to the hashed names. Both answer with `Content-Type` `text/javascript; charset=utf-8` or `text/css; charset=utf-8`, `ETag` = the first 16 bytes of the SHA-256 in hex, quoted, and Go `http.ServeContent` semantics (conditional and range requests); the hashed name with `Cache-Control: public, max-age=31536000, immutable`, the plain name with `no-store`. Any other name → 404; there is no directory listing any more (`GET /static/` → 404). |
| GET | `/healthz` | none | 200 `ok\n`; from v0.5.8 **503** `unhealthy\n` (text/plain) when the store refuses commits after an I/O failure or does not complete an empty read and an acquisition of its writer lock within 2 s, or the coordinator reports a problem (in v0.5.10: an SSH certificate whose record could not be committed, 09) (`server/web/web.go:251-278`; 13). |
| POST | `/api/register/begin` | none (token) JSON API | `{"token"}` → `{"ceremony","publicKey":CreationOptions}`. Invalid link 400; after cutoff 403; per-address limit 429 (§7.6 a); too many pending ceremonies 429 (§6.2). |
| POST | `/api/register/finish` | none (token) JSON API | `{"token","ceremony","credential","nickname"}` → `{"ok":true,"credential":"<credential row id>"}`; consumes the link. The nickname (rules as `/api/keys/rename`) is checked **before** the ceremony is taken, so a bad nickname (400) leaves the ceremony usable. The link is re-validated inside the store transaction and MUST be the one the ceremony began with (else 400 invalid link). Audit action `credential.register`. |
| POST | `/api/login/begin` | none, JSON API | `{"username"}` (trimmed; may be empty) → `{"ceremony","publicKey":RequestOptions}`. Without a valid session: per-address limit (§7.6 a) and ceremony caps (§6.2) of the address; with one (step-up): the user's (§7.6 b, §6.2). 429 either way. |
| POST | `/api/login/finish` | none, JSON API | `{"ceremony","credential"}` → sets cookie, `{"ok":true,"username","expires":<RFC3339 UTC>}`; a session named by the request's cookie is deleted if it is the same user's (§7.2); too many key uses 429 (§6.6). |
| POST | `/api/keys/begin` | fresh, JSON API | add a key: → `{"ceremony","publicKey":CreationOptions}`; no session → 401; per-user limit 429 (§7.6 b); stale → 401; key caps 409/429 (§7.7). |
| POST | `/api/keys/finish` | fresh, JSON API | `{"ceremony","credential","nickname"}` → `{"ok":true,"credential":id}`; per-user limit 429 (§7.6 c); ceremony must belong to the session's user and the session must still be fresh (else 401 not-fresh message). Same nickname rules; key caps re-checked (§7.7); audit action `credential.add`. |
| POST | `/api/keys/rename` | session, JSON API | `{"id","nickname"}` → `{"ok":true,"label"}`; per-user limit 429 (§7.6 c); empty nickname clears it (label `key-` + first 6 chars of id). Nickname: trimmed, valid UTF-8, ≤ 64 runes, no control chars or U+2028/2029, else 400. Not own / removed key → 404 `no such security key`. |
| POST | `/api/keys/reorder` | session, JSON API | `{"ids":[…]}`: must list every non-removed key of the user exactly once → positions 1..n; else 409 `your list of keys changed; reload the page and try again`; per-user limit 429 (§7.6 c). |
| POST | `/api/keys/remove` | fresh, JSON API | `{"id"}` → `{"ok":true,"signedOut":bool}`; per-user limit 429 (§7.6 c); marks the key `removed`, deletes its sessions; refuses (409) to remove the key if it is usable (active, unflagged, classical allowed) and no **other** non-removed key of the user is usable — an unusable (e.g. flagged) key can always be removed; not own / already removed → 404; clears the cookie if the current session used that key. |
| POST | `/api/logout` | none, JSON API | → `{"ok":true}`, deletes session, clears cookie. Never rate limited. |
| POST | `/api/device/lookup` | session, JSON API | `{"code"}` → request details or 404 (§5.1); per-user limit 429 (§7.6 b). New in v0.3.x. |
| POST | `/api/device/approve` | fresh, JSON API | §5.2; per-user limit 429 (§7.6 c). |
| POST | `/api/device/deny` | session, JSON API | §5.4; per-user limit 429 (§7.6 b). |
| POST | `/api/ssh/approve/begin` | session, JSON API | **New in v0.5.8.** `{"id"}` → `{"ceremony","publicKey":RequestOptions}`: starts the bound ceremony (§6.11) for one pending SSH touch request of the user (`09-ssh.md`); per-user limit 429 (§7.6 b). |
| POST | `/api/ssh/approve` | session, JSON API | **Changed in v0.5.8:** `{"id","ceremony","credential"}` → `{"ok":true}`; the assertion MUST be the one made for this request (§6.11, `09-ssh.md`). A fresh session no longer approves anything: a request without `ceremony` (the v0.5.7 page's `{"id"}`) → 400 `this page is out of date; reload it and approve again`. Per-user limit 429 (§7.6 b). |
| POST | `/api/v1/enroll/start` | none | §3. |
| POST | `/api/v1/enroll/poll` | none | §4. |
| GET | `/api/v1/root.pem` | none | mesh root certificate, PEM, `Content-Type: application/x-pem-file` (`server/coord/nodeapi.go:92-96`). Not restricted by `-node-api-mesh-only`. |
| POST | `/api/v1/node/sync`, `/api/v1/node/renew`, `/api/v1/node/service-cert`, `/api/v1/node/ssh-cert`, `/api/v1/node/ssh-host-cert`, `/api/v1/node/gate`, `/api/v1/node/release`, `/api/v1/relay/sync` | mTLS | see `03-node-api.md` (and `08`, `09`, `10`, `11`). With `-node-api-mesh-only`, 421 unless the TLS SNI is `hyperspace.<mesh_domain>` (03 §2.1). |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | mTLS | release file download (`10-release-and-update.md`). |

This is the complete list (`server/web/web.go:168-193`, `server/coord/nodeapi.go:30-46`).
`/device`, `/ssh-approve`, `/zp/authorize`, `/api/device/*`, `/api/ssh/approve*` and every
`/api/v1/*` route exist only when the coordinator is attached, which is always the case for
`hyperspace serve` (`server/web/web.go:183-193`); the other routes are always present. From v0.5.8 every
mTLS route is also rate limited per calling node (03).

HTML pages use `Content-Type: text/html; charset=utf-8`. Error pages (`error.html`) carry the
status shown above and a "Go to sign-in" link. Informative: element ids/`data-*` attributes used
by `app.js` (`signin`, `register`, `addkey`, `keys`, `device-code`, `user-code`,
`lookup-button`, `device`, `enroll-code`, `enroll-name`, `enroll-tranche`, `enroll-system`,
`enroll-remote`, `ip-warning`, `approve-button`, `deny-button`, `sshapprove`, `logout`, `status`,
`data-next`, `data-token`, `data-code`, `data-username`, `data-id`, `data-key-id`,
`data-key-label`) are internal to the coordinator's own page/script
pair and need not be reproduced if the script is replaced.

### 8.3 What a from-scratch coordinator MUST reproduce for interop

- `verification_url` MUST be `https://control_host/device` and that URL MUST lead a human
  (after sign-in) to an approval page where they type the user code — clients and relays print
  it verbatim. A coordinator SHOULD also accept `/device?code=…` (printed by clients enrolling
  against older coordinators, and by bookmarks) but MUST NOT take the code from the link.
- `fingerprint` in `EnrollStartResponse` and the same value on the approval page (§3.7).
- `/api/v1/enroll/start`, `/api/v1/enroll/poll`, `/api/v1/root.pem` exactly as §§3–4, 8.2.
- WebAuthn RP ID, origin and credential storage per §6 if existing credentials are to be carried
  over (stored COSE keys and sign counts are bound to the RP ID).
- The `/zp/authorize` and `/ssh-approve` entry points (`11`, `09`), since zeropoint and the client
  send browsers there.

The rest of §8 (account pages, JSON API shapes) is normative only for a coordinator that keeps
v0.5.10's `app.js`; a coordinator with its own UI MAY change it, provided the
security properties are kept: UV required, origin/RP checks, single-use challenges,
fresh-session step-up for device approval and key management, a step-up that replaces the
session (§7.2), an assertion bound to the request for SSH touch approval (§6.11), typed
enrollment codes, one answer for the enumerating cases of §3.4, §5.3 and §6.6, CSRF defence,
same-site sign-in redirects (§8.4), the limits of §6.2 and §7.6–7.7, body deadlines (§7.4),
cookie attributes.

### 8.4 Sign-in redirect targets (`safeNext`, `server/web/web.go:203-234`)

After sign-in the browser is sent to `next` only if it is one of this site's pages; anything
else becomes `/home` (upstream finding #16). `safeNext(next)` returns `next` unchanged iff:

1. it is a *plain path*: starts with `/` but not `//`, and contains no byte < 0x20, no DEL (0x7F)
   and no `\` (browsers drop tabs/newlines from URLs, so `/\t/evil.com` would become
   `//evil.com`);
2. Go `url.Parse` succeeds with empty scheme, host, userinfo, opaque part, **fragment** and
   `RawPath` (Go sets `RawPath` when the given escaping differs from its default escaping of the
   decoded path, e.g. `/%2Fevil.com` or `/hom%65`);
3. the decoded path is exactly one of `/home`, `/device`, `/ssh-approve`, `/zp/authorize` (any query
   allowed).

Otherwise it returns `""`. The same function decides the 303 target for a signed-in visitor of
`/` and the `data-next` attribute; `/static/app.js` repeats the check before navigating. Vectors
(`server/web/next_test.go`): accepted `/home`, `/device?code=ABCD-EFGH`, `/ssh-approve?id=x`,
`/zp/authorize?host=a&state=b`; refused `""`, `/\t/evil.com`, `/%09/evil.com`, `/home\t`,
`/\n/evil.com`, `/\r/evil.com`, `/\x7f/evil.com`, `/\x00`, `//evil.com`, `/\evil.com`,
`\\evil.com`, `https://evil.com/home`, `evil.com`, `/home#frag`, `/%2Fevil.com`,
`/register/abc`, `/api/logout`.

v0.2.x accepted any value starting with `/` but not `//` and without `\`, CR or LF.

### 8.5 Listener limits (v0.5.8; `server/cmd/hyperspace/listen.go`, `server/cmd/hyperspace/main.go:264-265,350-421`)

What a client of the HTTPS listener (browser, enrolling device, node, relay, zeropoint) can
observe:

| Item | v0.5.10 | until v0.5.7 |
|---|---|---|
| TLS versions | 1.3 only; ALPN `h2`, `http/1.1` (plus the ACME TLS-ALPN protocol) | ≥ 1.2 |
| Connections open at once, per listener | 1024 (`-max-conns`) | unbounded |
| … from one client address (IPv4 address or IPv6 /64) | 64 (`-max-conns-per-client`); 128 per IPv6 /56; 256 per IPv6 /48 or IPv4 /24 | unbounded |
| Over a limit | the TCP connection is closed as soon as it is accepted, before any TLS; nothing is queued | — |
| Concurrent streams per HTTP/2 connection | 32 | 250 (Go default) |
| Request headers | 10 s to arrive, ≤ 64 KiB | |
| Idle keep-alive connection | closed after 2 min | |
| Request bodies | 15 s (§3.1, §7.4); no overall read or write timeout (long-polls, downloads) | no deadline |
| TCP keep-alive probes | after 60 s of silence | 15 s (Go default) |

Every node behind one address needs a connection of its own, so the per-client cap bounds how
many nodes can share one NAT address (64 by default; operators raise `-max-conns-per-client`).
The same connection caps apply to the port-80 listener, which from v0.5.8 also has deadlines for
every phase of a request (headers 5 s, whole request 10 s, response 10 s, idle 30 s, headers
≤ 16 KiB; 13).

**Interop note:** clients MUST tolerate a connection that is closed before the TLS handshake
(over a cap) and retry with backoff, and MUST NOT open more than a few connections to the
coordinator at once; HTTP/2 clients MUST respect `SETTINGS_MAX_CONCURRENT_STREAMS`.

---

## 9. Relay enrollment specifics (summary)

`relay enroll --server URL --name NAME [--state DIR] [--ca FILE] [--fingerprint FP]`
(`relay/cmd/relay/main.go:95-181`):

- `name` validated as a label locally; refuses if `identity.json` exists.
- Generates an ECDSA P-256 identity key and throwaway X25519 / ML-KEM-768 keys (§2).
- `EnrollStart{tranche:"relay", datapath:"relay", os, arch, client_version}`; start timeout 20 s.
- Refuses to go on when the coordinator sent no fingerprint, or one other than `--fingerprint`
  (v0.5.7; §3.7).
- Prints the verification URL, the user code ("open … and enter the code …") and
  `The approval page must show the same coordinator fingerprint:  <fp>`; polls until
  `expires_at` (or SIGINT/SIGTERM); checks the result against the fingerprint (§3.7).
- Approval requires an **admin** (§5.3); the node is owned by `svc-relay`, has no mesh address,
  FQDN `<name>.relay.<mesh_domain>`, certificate from the relay intermediate, key lifetime 90 days,
  and a `relays` row with status `disabled`.
- On success stores `identity.json` `{server, ca_file, name, node_id, fqdn, identity_key (PKCS#8),
  cert_chain, root_ca, coordinator_key, enrolled_at}` (0600 in a 0700 dir). `ca_file` is used
  only for enrollment: `relay serve` authenticates the coordinator by the pinned `root_ca` under
  its mesh name (03 §2.1).

---

## 10. Open questions

1. `user_code` collisions among pending requests are not prevented; `byUserCode` returns an
   arbitrary match. Probability is negligible (20^8 codes), but behaviour on collision is
   undefined.
2. A non-relay client that sends `tranche: "relay"` is accepted at start; an admin approving it
   creates a relay-owned node (with the client's real WireGuard key) for which `BuildNetMap`
   refuses to build a map. Intended behaviour is unclear.
3. Approval-time store errors are returned verbatim (400); their exact text is store-internal and
   not part of the contract.
4. `/api/device/deny` lets any signed-in user deny any pending code. Whether this is intended (a
   cheap "this is not mine" action) or should require ownership is not stated.
5. `checkPlatform` accepts `datapath: "relay"` for any tranche; a non-relay request with it
   passes start but fails at approval with the store's datapath error (400). Whether start should
   refuse it is not stated.
6. The per-address pending limit (§3.5) compares the exact address string, while the rate limit
   (§3.6) and `sameNetwork` group IPv6 clients by /64. An IPv6 client can therefore hold 10 pending
   requests per address it uses within its /64 (still bounded by the start rate limit).
7. The `enroll/start` rate limit (§3.6) is still keyed on the single address or /64 with a bucket
   that starts full, unlike the web API's begin limit (§7.6 a), which v0.5.8 widened to /56, /48
   and /24 with a low start. Whether `enroll/start` was meant to follow is not stated.
8. The name-collision answer of §5.3 rule 4 still tells an approver that a name is held by one
   of their **own** nodes (by design), and `only admins may approve relay enrollments` still
   distinguishes the built-in relay tranche (by design: its existence is not a secret).

## 11. Docs vs code

- docs/spec.md §3a says `subspace` learns `control_host` from `--server` on first run "and the
  coordinator keeps it up to date after that". v0.5.10 has no such mechanism: the client keeps the
  `--server` URL it enrolled with; only the mesh TLS name and the pinned keys are independent of
  it (03 §2.1).
- docs/spec.md §3a describes a "step-up for admin actions" on `hyperspace` commands; v0.5.10 host
  commands need no key assertion (13 §13.6). The web step-up applies to device approval and key
  management; SSH touch approval uses a bound assertion (§6.11).
- docs/spec.md §5 says the client "refuses to pin a root and key that don't match what it
  printed"; v0.5.10 does so by comparing against the fingerprint the coordinator returned at
  `enroll/start` (§3.7), which comes over the same connection; the comparison with the approval
  page is left to the human, unless the operator passes `--fingerprint`.
- docs/spec.md §3b says classical credential rows get `status=retired` at the sunset and lists a
  `hyperspace login` command; v0.5.10 has neither (§6.7).
