<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 02 — Enrollment and the web sign-in surface (subspace v0.5.8)

Copyright (c) 2026, Mirae Research. Contract for release **v0.5.8** (tag `v0.5.8`, commit `f90ed2f`).

This document specifies:

1. **Device-code enrollment** of a node (`subspace up`) and of a relay (`relay enroll`):
   key generation, `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll`, the coordinator
   fingerprint, the result and what the enrolling party stores. **Changed in v0.5.8**, on the
   coordinator: `enroll/start` refuses requests carrying another site's `Origin` and no longer
   says whether a tranche exists (§3.4); approval refuses an unknown or forbidden tranche and a
   name held by another user with one message, and caps a user at 100 nodes (§5.3). In the
   client: `logout` ends a pending enrollment, a repeated `up` is compared with the pending
   one, an enrolled node refuses another `--fingerprint` (§3.7), and no certificate that is not
   for the node's own key is stored (§4.3). (v0.5.7 had made an enrolling party refuse a
   coordinator that sends no fingerprint, and added `--fingerprint`, §3.7.)
2. **The approval flow on the coordinator**: the device page where the user **types** the code,
   the code lookup, sign-in, step-up, node creation side effects (owner, IP, name, certificate),
   relay-tranche specifics.
3. **The coordinator's human-facing web surface**: WebAuthn registration/sign-in ceremonies,
   registration links, sessions and cookies, CSRF defence, per-address rate limits, security
   headers, and **every web route**. **Changed in v0.5.8:** limits per address prefix and per
   user, caps on pending ceremonies, a step-up that replaces the session, caps on keys,
   registration links that void their predecessors, a ceremony bound to each SSH approval,
   content-hashed static assets (§§6–8). A from-scratch coordinator MUST offer this surface,
   because the CLI output of real v0.5.8 (and older) clients and relays sends humans to it (`/device`, or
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
 POST /api/v1/enroll/start  ───────▶   Origin check, rate limit, validate, keep pending (10 min, memory)
                            ◀───────   device_code, user_code, verification_url, fingerprint
 refuse if there is no fingerprint, or it is not the one given with --fingerprint (§3.7)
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
 check fingerprint and key; store cert chain, root, coordinator key; start syncing (03/04)
```

Enrollment endpoints are **unauthenticated** at the HTTP layer (no client certificate needed)
and are the only node API calls an enrolling party makes under the coordinator's public WebPKI
certificate for `control_host` (enrolled nodes use the pinned mesh root, 03 §2.1). They are
protected by the identity-key proof of possession (§3.3), by a per-address rate limit (§3.6),
by refusing a start that a browser sends from another site's page (§3.4, new in v0.5.8),
and by a human typing the user code from the device's screen and approving it with a hardware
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
  `server/db/db.go:409-414`); an approval with a WireGuard key already on file fails (§5.5).
- The identity key MUST be ECDSA on P-256. The coordinator rejects any other key type or curve
  (`server/coord/enroll.go:162-169`). It becomes the subject key of the node certificate (mTLS to
  the coordinator, relays and peers; `01-pki.md`).
- A relay is not a mesh peer but `EnrollStart` requires both peer keys, so a relay MUST send
  well-formed but **throwaway** X25519 and ML-KEM-768 public keys and discard the private halves
  (`relay/cmd/relay/main.go:126-139`). The coordinator only checks the lengths (32 and 1184).

Informative (v0.5.8 client): keys are created when the state file does not exist yet
(`client/state/state.go:69-109`); `subspace logout` calls `Reset`, which keeps only `server`,
`ca_file` and `ssh_server_off` and regenerates all three keys (`client/state/state.go:113-117`).
**New in v0.5.8:** `logout` also ends an enrollment that is waiting for approval, since that
request carries the keys `Reset` discards; if it is approved later the daemon stores nothing
and logs `an enrollment was approved after this node dropped it; delete that node on the
coordinator (hyperspace node delete)` (`client/daemon/daemon.go:1048-1056,1111-1124,1174-1188`).
Up to v0.5.7 the pending request survived the logout, and its approval stored a certificate
for the old keys next to the new ones, which locked the node out. A failed, denied or expired
enrollment does **not** reset keys: the next `subspace up` re-sends the same (never-enrolled)
keys.

---

## 3. `POST /api/v1/enroll/start`

Source: `core/api/api.go:33-89`, `server/coord/nodeapi.go:98-127`, `server/coord/enroll.go:94-214`,
`server/coord/limits.go`.

### 3.1 Transport

- HTTPS to `https://control_host` with the TLS SNI `control_host`, authenticated by the public
  WebPKI certificate (`01-pki.md`): at first contact nothing is pinned yet. **The coordinator
  speaks TLS 1.3 only since v0.5.8** (01 §5.1); the v0.5.8 client asks for TLS 1.3, the relay
  for TLS ≥ 1.2, both with system roots plus an optional extra CA file (`--ca`)
  (`client/control/control.go:95-111`, `relay/coordclient/coordclient.go:65-82`). This is the
  only use of the public certificate and of `--ca` by a node or relay since v0.3.3; after
  enrollment they dial the coordinator under its mesh name and trust only the pinned root
  (03 §2.1).
- No client certificate. The coordinator requests client certificates and verifies a presented
  one in the handshake (`server/coord/renew.go:65-107`): a certificate that does not chain to
  the mesh root, or (since v0.5.8) a node certificate expired by more than 30 days, fails the
  handshake, so an enrolling party MUST NOT present one.
- Enrollment is never refused for its SNI: `hyperspace serve -node-api-mesh-only` restricts only
  `/api/v1/node/*` and `/api/v1/relay/sync` to the mesh name (03 §2.1,
  `server/coord/meshtls.go:87-109`).
- **No foreign `Origin` (new in v0.5.8).** A start request whose `Origin` header is present and
  is not exactly `https://control_host` (the coordinator's origin) is refused with **403**
  `{"error":"enrollment can't be started from another site's page"}`, before the rate limit and
  before the body is read (`server/coord/nodeapi.go:98-106`). Enrolling parties send no
  `Origin` (Go's HTTP client sends none; an HTTP library that adds one MUST NOT, or MUST send
  the coordinator's). Upstream's reason: another site's page could otherwise make a visitor's
  browser start enrollments from the visitor's address. `enroll/poll` has no such check.
- Request: `Content-Type: application/json`, body ≤ 1 MiB (`api.MaxRequestBody`; the coordinator
  reads at most 1 MiB with `io.LimitReader` and parses the result, so a longer body is
  truncated and fails as malformed — `server/coord/nodeapi.go:58-90`). Since v0.5.8 the body
  must arrive within 15 s; one that does not is answered as malformed (400).
- The coordinator decodes with Go `encoding/json` `Unmarshal`: **unknown fields are ignored**,
  key matching is case-insensitive, `[]byte` fields are standard base64 **with** padding.

### 3.2 Request body `EnrollStart`

| JSON name | Type | Encoding | Required | Meaning / validation |
|---|---|---|---|---|
| `name` | string | — | yes | Node name. MUST be a valid label: 1–63 bytes of `a-z`, `0-9`, `-`, no leading/trailing `-`, and not one of the reserved labels `www api relay _acme-challenge _zp hyperspace subspace zeropoint localhost` (case-insensitive) (`core/validate/validate.go:16-41`). |
| `tranche` | string | — | yes | Tranche **name** (not id). At start it MUST be `relay` or a valid label (§3.4 rule 8); whether the tranche exists is checked at approval only (**changed in v0.5.8**; up to v0.5.7 it had to exist at start too). Relays always send `relay`. |
| `os` | string | — | **yes** | Go `runtime.GOOS` (`linux`, `darwin`, …). MUST be 1–16 bytes of `a-z`, `0-9`, `_` (§3.4). Shown on the approval page and stored. |
| `arch` | string | — | **yes** | Go `runtime.GOARCH` (`amd64`, `arm64`, …). Same rule as `os`. |
| `client_version` | string | — | no | Build version string of the sender (`core.Version`; see `10-release-and-update.md`). Empty, or 1–64 bytes that are, after ASCII lower-casing, `a-z`, `0-9`, `.`, `-`, `+`, `_` (§3.4). Stored on the node as sent. |
| `datapath` | string | — | see note | Client: `kernel` (Linux) or `userspace` (macOS; Linux with `-userspace`, or Linux **behind NAT**, i.e. no global unicast non-private address on any interface, unless `-kernel`) (`client/daemon/daemon.go:1020-1023,1567-1578`). Relay: `relay`. MUST be one of `""`, `kernel`, `userspace`, `relay` at start (§3.4); at approval a non-relay node's datapath MUST be `""`, `kernel` or `userspace` or the store rejects it (`core/model/model.go:495-499`); for relay-tranche nodes the coordinator stores `""`. |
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

#### Test vector (generated with the v0.2.0 `core/api` package; `SigningBytes` is unchanged in v0.5.8)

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

Note that the test vector's `client_version` `0.2.0` still passes the v0.5.8 version check of
§3.4 (rule 3). The signature does not cover anything the coordinator returns, in particular not
the fingerprint of §3.7.

Negative vectors from `server/coord/coord_test.go:527-590`: an unsigned request is rejected; a
request signed and then modified (e.g. `name` changed) is rejected; a tranche that is not a
label (`No Such Tranche`) is rejected. Since v0.5.8 an unknown but well-formed tranche is
**accepted** at start and answered at start exactly as a known one is
(`server/coord/coord_test.go:592-664`).

### 3.4 Coordinator validation order (normative)

Before anything else the coordinator refuses a foreign `Origin` (§3.1, **403**, new in v0.5.8),
then applies the per-address rate limit of §3.6 (**429**, body not read). It then MUST reject
(HTTP 400, §3.8) a request when, checked in this order (`server/coord/nodeapi.go:98-127`,
`server/coord/enroll.go:152-181`):

1. body is not valid JSON (or did not arrive within 15 s) → `"malformed request"`;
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
8. **changed in v0.5.8:** `tranche` is neither `relay` nor a valid label (§3.2 `name` rule, so
   reserved labels other than `relay` are refused too) → `"bad tranche name"`. Whether a tranche
   of that name exists is not checked here: a start for an unknown tranche is accepted and
   answered like any other, and fails only at approval (§5.3). Up to v0.5.7 the rule was "no
   tranche has exactly this name → `no tranche "<t>"`", which told any unauthenticated caller
   which tranche names exist (upstream finding #85).

There is no longer a "table full" rejection: when the pending table is full the oldest request
is dropped instead (§3.5).

The coordinator does **not** check at start time whether the tranche exists, whether the name
is free, whether the WireGuard key is unique, or who may enroll into the tranche; those are
approval-time checks (§5).

**Interop note (mixed versions):** v0.2.x coordinators accepted any `os`, `arch` and
`client_version` (including empty `os`/`arch`). A third-party client that sends an empty or
upper-case `os`/`arch` (e.g. `Linux`) is refused by v0.5.7 and v0.5.8 with 400 `bad os or
arch`. All real
subspace clients and relays send Go's `GOOS`/`GOARCH`, which pass.

### 3.5 Codes and lifetimes

| Item | Format | Lifetime / notes |
|---|---|---|
| `device_code` | 32 random bytes, base64url **without** padding (43 chars) | Secret bearer token for polling. |
| `user_code` | `XXXX-XXXX`: 8 characters from `BCDFGHJKLMNPQRSTVWXZ` (20 consonants, no vowels/look-alikes), hyphen after the 4th | Shown to the human, who types it on the device page (§5.1). v0.5.8 picks each character as `random_byte mod 20` (`server/coord/enroll.go:81-92`); uniqueness among pending codes is not enforced (informative). |
| `expires_at` | RFC 3339 time | `created + 10 min` (`EnrollTTL`). |
| `interval` | integer seconds | Always `3` in v0.5.8. |
| `verification_url` | string | `"https://" + control_host + "/device"` — **without** the code (`server/coord/enroll.go:211`; the prefix is the coordinator's origin, so `-dev` mode gives `http://localhost:PORT/device`). v0.2.x coordinators sent `…/device?code=<user_code>`. |
| `fingerprint` | string, omitempty | Coordinator fingerprint (§3.7), always present from v0.3.3 coordinators; absent from v0.2.x. Since v0.5.7 the client and the relay refuse a response without it (§3.7). |

User-code input normalisation (lookup, approve and deny API;
`server/coord/enroll.go:143-149`): trim surrounding whitespace, remove every ASCII space, upper-case;
if the result is exactly 8 characters with no `-`, insert `-` after the 4th. So `wdjb mjht`,
`WDJBMJHT` and `WDJB-MJHT` are the same code.

Pending requests live **in coordinator memory only**: a coordinator restart forgets them (later
polls get 410). On every `start`, before the new entry is added (`server/coord/enroll.go:183-205`):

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

**Interop note:** rule 3 does not spare approved entries whose result has not been polled yet.
Under a flood of starts from many addresses, an approved node's result can be dropped before its
poll: the node exists on the coordinator, the device gets 410 (see §4 for the recovery).

### 3.6 Rate limit on `enroll/start` (normative in effect)

`POST /api/v1/enroll/start` is rate limited per client address with a token bucket, checked
**before** the body is read (`server/coord/nodeapi.go:107-109`,
`server/coord/limits.go:43-51,68,176-199`, `server/ratelimit/ratelimit.go`). Unchanged in
v0.5.8 (the `Origin` check of §3.1 comes before it):

- Key: the client address of the TCP connection (`RemoteAddr`): an IPv4 address (IPv4-mapped
  IPv6 unmapped), or the **/64** of an IPv6 address.
- Bucket: burst **10**, refilled at one token per **minute** (fractional refill); a new key starts
  full. At most 20 000 keys are tracked (least recently used evicted, which only loosens a
  limit). In memory only: a restart resets every bucket.
- Refused: **429** with `Retry-After: <ceil(seconds until the next token)>` and
  `{"error":"too many requests; try again in <n>s"}`.

Enrolling parties SHOULD treat 429 as a transient failure. The v0.5.8 client and relay report it
as an error and do not retry (the user re-runs the command). A start that the enrolling party
itself then refuses (§3.7) has still taken a token.

### 3.7 Coordinator fingerprint (normative)

Source: `core/api/coordtls.go:69-139`. The value and the coordinator's part are unchanged in
v0.5.8; what an enrolling party does with it changed in v0.5.7 (upstream finding #29), and the
client's handling of a repeated `up` in v0.5.8 (step 5; upstream finding #109).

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

**Coordinator.** A coordinator MUST return `fingerprint`, in exactly this form, in every
`EnrollStartResponse` and MUST show the same value on the approval page (§5.1)
(`server/coord/enroll.go:70-75,211-212`, `server/web/web.go:705`).

**Enrolling party.** In the order v0.5.8 applies them (node: in the daemon,
`client/daemon/daemon.go:1036-1038,1129-1135`; relay: `relay/cmd/relay/main.go:151-165`):

1. **No fingerprint, no enrollment (new in v0.5.7).** An enrolling party MUST NOT go on with a
   start response whose `fingerprint` is absent or empty. v0.5.8 stops there with the error
   `the coordinator sent no fingerprint to compare with the approval page: not enrolling`
   (`api.ErrNoFingerprint`); it prints no code and never polls.
2. **Expected fingerprint (new in v0.5.7, optional).** The operator may name the coordinator to
   enroll with: `subspace up --fingerprint F` (passed to the daemon as the control-socket
   request field `fingerprint`, 12 §12.2.3) and `relay enroll --fingerprint F`. Then the
   response's fingerprint and `F` are each *normalized* (the string upper-cased, then every
   character other than `0`–`9` and `A`–`F` removed) and MUST be equal as whole strings;
   v0.5.8 otherwise stops with
   `the coordinator's fingerprint is <received>, not the expected <F>: not enrolling`
   (both printed as they came), again before printing a code or polling
   (`api.CheckShownFingerprint`, `api.NormalizeFingerprint`). Without the option nothing is
   compared at this point. **New in v0.5.8:** `subspace up --fingerprint F` with an `F` that
   normalizes to nothing (empty, or no hex digit) is refused by the CLI before anything is
   sent: `the fingerprint given is empty; give the coordinator's (the approval page and
   subspace status on an enrolled node show it), or leave --fingerprint out`; up to v0.5.7 an
   empty value meant "no comparison" (`client/cmd/subspace/main.go:176-184`,
   `client/daemon/socket.go:312-320`).
3. **Show it.** An enrolling party SHOULD print the fingerprint next to the user code; the
   v0.5.8 client and relay always do (§3.8, §9).
4. **Before pinning.** It MUST NOT pin a result whose
   `CoordinatorFingerprint(root_ca, coordinator_key)` differs from the `fingerprint` it received
   at start. This comparison is exact string equality, not normalized
   (`api.CheckEnrollFingerprint`): v0.5.8 fails enrollment with
   `coordinator fingerprint changed during enrollment (shown <a>, got <b>): not pinning`.
5. **A repeated `up` (new in v0.5.8, client;** `client/daemon/daemon.go:962-1003`**).**
   - While an enrollment waits for approval, `subspace up` with no server, CA file, tranche or
     name, or with the same ones as the waiting request (the name defaulting as for a new
     one), returns that request; if `--fingerprint F` is given, `F` is first compared with the
     fingerprint the request was shown, as in step 2, and on a mismatch the waiting request is
     ended and the step-2 error returned. `up` with other arguments ends the waiting request
     and starts a new one. Up to v0.5.7 a waiting request was returned whatever the arguments,
     and `F` was compared with nothing.
   - On an enrolled node, `subspace up --fingerprint F` fails unless `F` normalizes to the
     fingerprint of the pinned root and key: `already enrolled with the coordinator whose
     fingerprint is <pinned>, not <F>; run subspace logout first`. Up to v0.5.7 `F` was
     ignored there.

How v0.5.8 reports these: the node daemon returns the errors of steps 1, 2 and 5 as the error of
the `up` call, so `subspace up` prints `subspace: <text>` and exits 1 with no enrollment
pending, and reports the error of step 4 as `enrollment: <text>` in its status, which the
waiting CLI prints as `subspace: not enrolled: enrollment: <text>` (12 §12.1.3); `relay enroll`
prints `relay: <text>` (steps 1, 2) or `relay: enrollment: <text>` (step 4) and exits 1.

Where the expected fingerprint comes from: the coordinator's approval page `/device`, which
shows it to any signed-in user whether or not a request is pending (§5.1), or an enrolled
node since v0.5.7, whose status carries the fingerprint of what it pinned
(`coordinator_fingerprint`; 12 §12.1.5, §12.2.5). The coordinator has no host command that
prints it.

A start that the enrolling party refuses in step 1 or 2 has already created a pending request
on the coordinator (§3.5). Nobody was shown its user code and nobody polls it; it lapses like
any other, and until then counts toward the per-address limit of §3.5 rule 2.

Test vectors (computed with the v0.5.7 `core/api` package; unchanged in v0.5.8):

| `root_der` (hex) | `coordinator_key` (hex) | Fingerprint |
|---|---|---|
| `300100` | `0102…1f20` (bytes 1..32) | `8C13-F220-E951-5865-662F-3C32-1760-6AFF` |
| empty | empty | `0BAF-33F5-B46C-D61E-FF67-807B-F622-78EB` |

Step 2, against a received fingerprint of `8C13-F220-E951-5865-662F-3C32-1760-6AFF`
(normalized: `8C13F220E9515865662F3C3217606AFF`):

| `--fingerprint` value | Normalized | Result |
|---|---|---|
| `8C13-F220-E951-5865-662F-3C32-1760-6AFF` | `8C13F220E9515865662F3C3217606AFF` | accepted |
| `8c13f220e9515865662f3c3217606aff` | same | accepted |
| `8c13 f220 e951 5865 662f 3c32 1760 6aff` | same | accepted |
| `8C13:F220:E951:5865:662F:3C32:1760:6AFF` | same | accepted |
| `8C13-F220` | `8C13F220` | refused (no prefix matching) |
| `0x8C13-F220-E951-5865-662F-3C32-1760-6AFF` | `08C13F220E9515865662F3C3217606AFF` | refused (the `0` of `0x` is a hex digit) |
| `8C13-F220-E951-5865-662F-3C32-1760-6AFG` | `8C13F220E9515865662F3C3217606AF` | refused |
| `-` or `xyz` | empty | refused |
| not given (empty) | — | no comparison; step 1 still applies |

A received fingerprint in another spelling (say lower-case without hyphens) would pass step 2
against the same `--fingerprint` and then fail step 4, which compares it as sent with the
canonical form the party computes: `coordinator fingerprint changed during enrollment (shown
8c13f220e9515865662f3c3217606aff, got 8C13-F220-E951-5865-662F-3C32-1760-6AFF): not pinning`.

**Interop note (what each check is worth):** the start response and the result travel over the
same WebPKI-authenticated connection, so step 4 only catches a coordinator that changes its
keys between start and poll. Against a fake coordinator at first contact the protection is
the human comparing the device's printed value with the approval page, which is served by the
real coordinator, or, with `--fingerprint`, the enrolling party itself refusing every
coordinator but the expected one.

**Interop note (mixed versions):**
- Clients and relays up to v0.5.6 have no steps 1 and 2: a start response without a
  fingerprint made them print none and skip step 4, so whoever answered at first contact
  could switch the check off by leaving the field out.
- A client or relay since v0.5.7 cannot enroll with a coordinator that sends no fingerprint
  (v0.2.x). Upstream's comment at `core/api/coordtls.go:69-73` says every coordinator "since
  v0.5.0" sends one; the coordinator has in fact sent it since the release that gave it the
  mesh TLS certificate (it is required from v0.3.3 on in this contract), so only v0.2.x is
  shut out, and an enrolled node since v0.3.3 could not reach a v0.2.x coordinator's node API anyway
  (03 §2.1).
- The comparisons of steps 2 and 5 are made by the node **daemon**. A v0.5.7 or v0.5.8 `subspace` CLI talking to
  an older daemon sends `fingerprint`, the older daemon ignores the field, and the enrollment
  proceeds without the comparison (12 §12.2.7).

### 3.8 Responses

| Status | Body | When |
|---|---|---|
| 200 | `EnrollStartResponse` | accepted |
| 400 | `{"error": "<message>"}` | any check of §3.4 failed |
| 403 | `{"error":"enrollment can't be started from another site's page"}` | an `Origin` header other than the coordinator's (§3.1; new in v0.5.8) |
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
| `fingerprint` | string, omitempty | coordinator fingerprint (§3.7); new in v0.3.x; a client or relay since v0.5.7 refuses a response without it |

```json
{"device_code":"q3Vd0pX…43 chars…","user_code":"WDJB-MJHT","verification_url":"https://hs.example.net/device","expires_at":"2026-11-20T12:10:00.123456789Z","interval":3,"fingerprint":"8C13-F220-E951-5865-662F-3C32-1760-6AFF"}
```

What the v0.5.8 client prints from it (`client/cmd/subspace/main.go:197-200`; the relay's
output is in §9): the URL, the user code and the time `expires_at` in local time as `15:04`,
then always (**changed in v0.5.7**: up to v0.5.6 only when the fingerprint was non-empty)

```
The approval page must show the same coordinator fingerprint:

  <fingerprint>

```

**Interop note (mixed versions):** clients print `verification_url` and the user code
verbatim, so against a v0.5.8 coordinator the user opens `/device` and types the printed code —
that works. (Both the v0.2.x and the v0.5.8 client still word it as "check the code matches";
only `relay enroll` says "enter the code" (`client/cmd/subspace/main.go:198-199`,
`relay/cmd/relay/main.go:154-155`).) A v0.2.x client ignores `fingerprint` and never prints it,
so the human has nothing to compare with the approval page. A client since v0.5.7 against a v0.2.x
coordinator gets the old `…/device?code=…` URL and no fingerprint, and refuses to enroll
(§3.7 step 1). **Changed in v0.5.7:** a client up to v0.5.6 enrolled there, and the enrolled
node then could not reach that coordinator's node API at all (03 §2.1).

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
| malformed JSON | 400 | `{"error":"malformed request"}` | — |
| no such entry (never existed, already delivered, pruned or dropped (§3.5), coordinator restarted) | **410** | `{"error":"unknown or expired code"}` | — |
| approved | **200** | `EnrollResult` | deleted (delivered **exactly once**) |
| denied | **403** | `{"error":"enrollment was denied"}` | deleted |
| `now > expires_at` | **410** | `{"error":"enrollment request expired; run subspace up again"}` | deleted |
| otherwise | **202** | `{"error":"waiting for approval"}` | kept |
| any other error | 500 | `{"error": …}` | — (unused in v0.5.8) |

Note that approval wins over expiry: a request approved just before `expires_at` is still
delivered if polled afterwards.

**Interop note:** the result is delivered once and then forgotten. If the 200 response is lost in
transit, the node exists on the coordinator but the enrolling party never receives its
certificate; it must enroll again with fresh keys and a different name (or an admin deletes the
orphaned node first, since names are unique). The same happens when the entry is dropped by the
flood rule of §3.5 after approval, when a client or relay since v0.5.7 refuses the result because
its fingerprint does not match (§3.7 step 4), and (new in v0.5.8) when a v0.5.8 client refuses
it because its certificate is not for the node's identity key (§4.3) or drops it because the
request was ended meanwhile (`logout`, or an `up` with other arguments, §2, §3.7 step 5). In
every case the name stays taken until the orphaned node is deleted (§5.3). The refusals of §3.7 steps 1 and 2 come before
any approval is possible and leave no node behind.

### 4.1 Client polling behaviour (normative for interop with the coordinator's rate expectations)

- A client/relay MUST wait at least `interval` seconds between polls (v0.5.8 uses
  `max(interval, 1)` s, first poll immediately) and MUST stop at `expires_at`
  (`client/control/control.go:232-252`, `client/daemon/daemon.go:1111-1151`). `enroll/poll` is not
  rate limited.
- 202 → keep polling. 200 → done. 403/410/other HTTP error → stop and report.
- Informative difference: the v0.5.8 **client** treats a transport error (no HTTP status) as fatal;
  the v0.5.8 **relay** keeps polling through transport errors until the deadline
  (`relay/coordclient/coordclient.go:180-201`).
- On 200, a v0.5.8 client or relay checks the result against the fingerprint received at start
  (§3.7 step 4), and the v0.5.8 client also that the certificate is for its identity key (§4.3),
  before storing anything. A v0.5.8 client or relay only gets as far as polling
  when the start response carried a fingerprint and, if one was expected, the expected one
  (§3.7 steps 1 and 2).

### 4.2 `EnrollResult` (200 body)

`core/api/api.go:96-104`, built at `server/coord/enroll.go:346-363`. Since v0.5.8 the
coordinator checks, before it commits the approval, that the issued leaf carries the identity key
of the start request (`server/coord/enroll.go:353-358`).

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `node_id` | string | 26-char lowercase base32 (no padding) of 16 random bytes (`server/db/db.go:270-276`) | Node id; also the certificate subject `serialNumber`. |
| `fqdn` | string | — | `<name>.<tranche>.<mesh_domain>`; for relays `<name>.relay.<mesh_domain>` (`server/coord/netmap.go:33-35`). |
| `cert_chain` | array of bytes | each std base64 DER | `[leaf, intermediate]`: node identity certificate (subject key = `identity_key`) and the tranche's (or relay) intermediate (`server/ca/ca.go:437-453`, `01-pki.md`). |
| `root_ca` | bytes | std base64 DER | Mesh root CA certificate. |
| `coordinator_key` | bytes | std base64, 32 bytes | Coordinator Ed25519 identity public key (signs network maps and more; `04-netmap-and-policy.md`). |
| `key_expires_at` | RFC 3339 (UTC, `Z`) | — | Node key expiry: approval time + 90 days for exposed tranches (the relay tranche is exposed), else + 180 days (`server/coord/netmap.go:394-399`). |

```json
{"node_id":"k5u3xq2v7m4b6n8p2r4t6w8y2a","fqdn":"laptop.core.mesh.example.net","cert_chain":["MIIC…","MIIB…"],"root_ca":"MIIB…","coordinator_key":"3q2+7w…=","key_expires_at":"2027-05-19T12:04:31.512Z"}
```

### 4.3 What the enrolling party stores and MUST verify

Normative (pinning): the enrolling party MUST store `root_ca` and `coordinator_key` as its trust
anchors for this mesh and MUST NOT accept replacements of them except through a new enrollment.
The pins are trust-on-first-use, authenticated by the WebPKI TLS connection to `control_host`
and, where the human compared it, by the coordinator fingerprint (§3.7). With an expected
fingerprint (`--fingerprint`, new in v0.5.7) they are held to a value the operator obtained
beforehand: steps 2 and 4 of §3.7 together admit only the root and key that hash to it.
`coordinator_key` verifies signed network maps (`04`); `root_ca` verifies peers, relays, the
node's own chain (`01`, `07`) and, from v0.3.x, **the coordinator itself** on every later node
API connection (03 §2.1). It MUST store `cert_chain` and use it with the identity private key
as its mTLS client certificate for all node endpoints (`03`).

A node or relay since v0.3.3 derives the coordinator's mesh TLS name from `root_ca`: the root MUST
carry exactly one non-empty permitted DNS name constraint (`mesh_domain`), and the name is
`hyperspace.<mesh_domain>` (`core/api/coordtls.go:33-67`). Every root a subspace coordinator
creates has this form (`01-pki.md`); a coordinator MUST NOT hand out a root without it, or v0.5.8
nodes fail every sync with `api: pinned root is not a subspace root CA (no single permitted mesh
domain)`.

A client SHOULD check before saving: `cert_chain[0]` parses, its public key equals the
`identity_key` it sent, `cert_chain` verifies to `root_ca`, its DNS SAN equals `fqdn`, and
`coordinator_key` is 32 bytes.

**Interop note (v0.5.8 behaviour):** apart from the fingerprint check, the v0.5.8 client verifies
only that `cert_chain[0]` parses and carries the public key of its identity key (**new in
v0.5.8**; otherwise it stores nothing and reports `enrollment: the node certificate is not for
this node's key; have the node deleted on the coordinator (hyperspace node delete) and run
subspace up again`); it does not check the chain against `root_ca`, the SAN or the key's size,
and saves the fields as received (`client/daemon/daemon.go:1061-1076,1129-1150`). Since v0.5.8
it also refuses to bring the tunnel up with a stored certificate that is not for its key
(`client/daemon/daemon.go:428-435`). Up to v0.5.7 the client verified none of this. The v0.5.8
relay checks the fingerprint and that `cert_chain[0]` and `root_ca` parse
(`relay/cmd/relay/main.go:163-178`, `relay/state/state.go:62-91`). A coordinator MUST therefore
send a consistent result; a stricter client is compatible.

Informative storage: client `state.json` fields `node_id, fqdn, cert_chain, root_ca,
coordinator_key` (`client/state/state.go:49-53`), plus `enrolled=true, up=true`; relay
`identity.json` (`relay/state/state.go:35-47`). `key_expires_at` is not persisted by either.

---

## 5. Approval on the coordinator (normative)

Source: `server/coord/enroll.go:246-386`, `server/web/web.go:695-775`, `server/web/static/app.js:193-245`,
`server/web/templates/device.html`.

### 5.1 Device page `GET /device` and code lookup

The approval link never carries the code that gets approved: the user MUST type the code shown
on the device being set up, so that a genuine approval link for somebody else's request,
forwarded to a victim, can't get that request approved (spec §3a; upstream finding #20).

`GET /device` (`server/web/web.go:695-706`):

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
| per-user limit on calls that commit nothing (§7.6; **changed in v0.5.8**: up to v0.5.7 the per-address limit shared with ceremony starts, body `too many attempts; wait a moment and try again`) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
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

The v0.5.8 page shows these details and, when `sameNetwork` is false, the warning `This request
came from <remote>, but your browser is connecting from <browser>. That is expected only if the
device is on another network (a cloud server, for example). If you didn't just run subspace up on
a device yourself, deny it.` It then copies the canonical code into the approve and deny calls.

**Interop note:** the lookup is a UI step. `/api/device/approve` and `/api/device/deny` accept a
code directly and do not require a prior lookup, so the "typed code" property holds only for
the coordinator's own page. Since v0.5.8 both are limited per user (§7.6; up to v0.5.7 they
were not limited at all, so a signed-in member could guess codes through them; upstream
finding #86); a replacement UI MUST NOT take
the code from the link either.

### 5.2 Approve: step-up then `POST /api/device/approve`

Approval requires a **fresh session**: one created by a sign-in ≤ 5 minutes ago (`StepUpWindow`,
`server/auth/auth.go:35,704`). The v0.5.8 page always performs a new sign-in ceremony first
(`/api/login/begin` with the page's username, `navigator.credentials.get`, `/api/login/finish`,
which replaces the session and its cookie, §7.2) and then posts `{"code": <canonical code from
the lookup>}` to `/api/device/approve`. The step-up's `login/begin` is made with a session, so
since v0.5.8 it counts against the signed-in user's limit and pending-ceremony cap, not the
per-address ones (§6.2, §7.6).

`POST /api/device/approve` (JSON API rules of §8.1). Request `{"code": string}`.

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| per-user limit on calls that commit (§7.6, new in v0.5.8) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
| session older than 5 min | 401 | `{"error":"please sign in again with your security key to continue"}` |
| code not pending/valid | 400 | `{"error":"this enrollment code is unknown or has expired"}` |
| any rule of §5.3 failed | 400 | `{"error":"<message from §5.3, or a store error text>"}` |
| success | 200 | `{"ok":true,"node":"<name>","ip":"<mesh IPv4>"}`; `ip` is `""` for a relay |

### 5.3 Approval rules and side effects

All in one store transaction with audit action `node.enroll` and actor
`{user, session credential, auth class}` (`server/coord/enroll.go:271-379`). In order:

1. **Freshness** (§5.2) and **pending code** lookup.
2. **Tranche** with the requested name must exist → else the *generic refusal* (below).
3. **Who may approve / owner:**
   - Relay tranche (`relay: true`, name `relay`): the approver MUST have role `admin`
     (`only admins may approve relay enrollments`; the relay tranche is built in, so naming it
     reveals nothing). The owner is the service user **`svc-relay`**, created on demand (role
     `member`, status `active`, display name `relay service user (no sign-in)`,
     `enroll_tranches = [relay tranche id]`); if it exists without the relay tranche in
     `enroll_tranches`, the id is appended (`server/coord/relay.go:100-116`). `svc-relay` can
     never hold credentials (`server/db/db.go:355-357`), so it can never sign in.
   - Any other tranche: the tranche id MUST be in the approver's `enroll_tranches` → else the
     generic refusal. This applies to admins too (role `admin` does not bypass it). The owner
     is the approver.
4. **Name collision:** if **any** node (any tranche, any status) already has `name`: when that
   node is owned by someone other than the approver → the generic refusal; when it is the
   approver's own → `a node named "<n>" already exists; pick another name (subspace up
   --name)`. There is no automatic re-naming or replacement; re-enrolling a machine under its
   old name requires the old node to be deleted first (`hyperspace node delete`,
   `server/hostctl/commands.go:248-273`).
5. **IPv4 allocation** (non-relay only, `AllocIP4`, `server/coord/coord.go:451-489`): the
   **next** free host address after the tranche's `last_ip4` cursor, round robin (13 §13.10):
   never the network or broadcast (last) address nor any existing node's `mesh_ip4` (all
   tranches); the chosen address is written back to the tranche row as `last_ip4` in the same
   transaction. A recently deleted node's address is therefore not handed out again until the
   subnet wraps around. None free → `tranche "<t>" has no free addresses`; a subnet longer than
   /30 → `tranche "<t>" has no host addresses`. No IPv6 address is assigned at enrollment
   (`mesh_ip6` stays unset). Relay nodes get no mesh address at all.
6. **Node record** (`server/coord/enroll.go:333-341`): new id (§4.2); owner per rule 3; tranche;
   name; `mesh_ip4`; `os`, `arch`, `client_version` copied (as validated at start, §3.4);
   `datapath` copied (`""` for relays); `wg_pubkey`, `mlkem_static_pubkey` copied;
   `key_expires_at` per §4.2; `status = active`; `created_at = now`;
   `enroll_credential_id = last_credential_id =` the session's credential;
   `last_credential_at = now`.
7. **Certificate:** `IssueNode` with identity `{node_id, owner id, tranche id}`, the FQDN of
   §4.2 and the request's identity public key, from the tranche's current intermediate (relay
   intermediate for relays). **New in v0.5.8:** the leaf's public key MUST equal the request's
   identity key, else the approval fails with `the issued certificate is not for the enrolling
   node's key`. `node_cert_serial` = leaf serial in lowercase hex, `node_cert_not_after` = its
   NotAfter, and (new in v0.5.8) `node_certs` = `[{serial, not_after}]` (`01-pki.md` §3.4,
   13 §13.2.8; `server/coord/enroll.go:349-360`).
8. **Store constraints** then apply (`server/db/db.go:405-420`, `816-900`): unique `name`,
   `mesh_ip4`, `wg_pubkey`; datapath ∈ {`""`,`kernel`,`userspace`}; relay nodes owned by
   `svc-relay` and only they; and (**new in v0.5.8**) a user owns at most **100** nodes, so the
   approval that would make the approver's 101st fails with `user "<u>" already owns 100 nodes,
   the most one user may; delete one first` (`server/db/db.go:852-860`, `model.MaxNodesPerUser`).
   Violations abort with the store's message (HTTP 400).
9. **Relay record:** for the relay tranche, a `relays` row `{node_id, status: disabled,
   created_at}` is inserted; the relay stays disabled until an admin configures it
   (`hyperspace relay set …`, `08-relay-coordinator.md`).
10. On commit, the `EnrollResult` is attached to the pending entry; the next poll returns it.

**The generic refusal (new in v0.5.8).** A tranche that does not exist, a tranche the approver may
not enroll into, and a name held by another user's node all fail with one message (HTTP 400):
`this enrollment can't be approved: you may not enroll nodes into tranche "<t>", or the name
"<n>" is taken; pick another name (subspace up --name) or ask an admin`. Up to v0.5.7 they were
`no tranche "<t>"`, `you may not enroll nodes into tranche "<t>"; ask an admin` and `a node
named "<n>" already exists; pick another name (subspace up --name)`, which let any signed-in
member map the mesh's tranche and node names (upstream finding #85).

The coordinator does not re-check the proof of possession at approval (it was checked at start)
and does not bind the approver's typed username to anything in the request.

### 5.4 Deny: `POST /api/device/deny`

Request `{"code": string}`; requires **any** valid session (no freshness, no ownership or role
check); response always `200 {"ok":true}` when signed in, even for an unknown code
(`server/web/web.go:763-775`). A matching pending request is marked denied; the node's next poll
gets 403. 401 without a session. **Changed in v0.5.8:** limited per user with the calls that
commit nothing (§7.6; 429 `too many requests; wait a moment and try again`); up to v0.5.7 not
rate limited.

### 5.5 Re-enrollment (normative summary)

- A node is never re-keyed in place: the store refuses changing `wg_pubkey`/`mlkem_static_pubkey`
  of an existing node (`server/db/db.go:867-870`). New keys = new enrollment = new node id.
- The v0.5.8 client refuses `up` with a different `--server` while enrolled, and (new in
  v0.5.8) `up --fingerprint F` with an `F` other than the pinned coordinator's (§3.7 step 5); to
  re-enroll the user runs `subspace logout` (fresh keys, §2; since v0.5.8 it also ends a pending
  enrollment) then `subspace up` (`client/daemon/daemon.go:962-980,1174-1188`).
- **Changed in v0.5.8:** after a sync 401 the daemon fails closed, keeps asking (03 §6.1) and
  sets its status error to `the coordinator refuses this node's certificate (<message>): the node
  was deleted or revoked there, or the certificate is not the one on record. The node has no
  peers meanwhile and asks again every <wait>. If the node was deleted, or this doesn't pass:
  have it deleted on the coordinator (hyperspace node delete), then run subspace logout and
  subspace up --server ... --tranche ... to enroll it again` (`client/daemon/sync.go:278-301`;
  what `subspace status` then shows is in 12 §12.2.8). Up to v0.5.7 it stopped syncing and
  logged `the coordinator rejected this node (revoked or deleted); run subspace up again to
  re-enroll`. (From v0.3.x, enrolling and `logout` need root on the node; 12.)
- A node whose keys expired is not re-enrolled any more: since v0.5.8 `hyperspace node
  reauthorize` extends them, and within 30 days of its certificate's end the node renews by
  itself (01 §9).
- A new enrollment goes through the checks of §3.7 like a first one. `logout` discards the
  pinned root and coordinator key with everything else (`client/state/state.go:113-117`), so
  nothing ties the next enrollment to the coordinator the node had before unless the operator
  passes `--fingerprint`.
- A relay refuses `relay enroll` while `identity.json` exists (`relay/cmd/relay/main.go:112-117`).
- Name and WireGuard key uniqueness (§5.3) apply across the whole mesh, including disabled and
  quarantined nodes.

---

## 6. WebAuthn relying party (normative)

Source: `server/webauthn/webauthn.go`, `server/auth/auth.go`, `core/cbor/cbor.go`,
`server/cmd/hyperspace/main.go:177,238-239,319-326`.

### 6.1 RP parameters

| Parameter | Value |
|---|---|
| RP ID | `webauthn_rp_id` (deployment variable; `control_host` equals it or is a subdomain of it — `core/validate/validate.go:119-122`) |
| RP name | `subspace` |
| Expected origin | exactly `"https://" + control_host` (no port, no trailing slash) |
| User verification | **required** (flag UV MUST be set) |
| Resident key | `preferred` |
| Attestation conveyance | `none` in v0.5.8 (see §6.5) |
| Allowed algorithms | before the cutoff: EdDSA (`-8`, Ed25519) and ES256 (`-7`, P-256), offered in that order; after the cutoff: none (§6.7) |
| Challenge | 32 random bytes; ceremony timeout 300000 ms |

Dev mode (informative): `hyperspace serve -dev 127.0.0.1:PORT` serves plain HTTP with RP ID
`localhost` and origin `http://localhost:PORT`.

### 6.2 Ceremonies (server-side state)

Every `begin` creates an in-memory ceremony `{purpose ∈ register|login|addkey|bound:<purpose>,
challenge, user id (register/addkey/bound), link id (register), binding (bound)}` under a random
id (16 bytes, base64url unpadded, 22 chars), valid 5 minutes (`server/auth/ceremony.go`,
`server/auth/auth.go:144-150`). A `finish` MUST present the id; the ceremony is removed whether
the attempt succeeds or not (single use). Unknown, wrong-purpose, expired or evicted ceremonies
fail with `the request expired; please try again` (400).

**Caps on pending ceremonies (changed in v0.5.8;** `server/auth/ceremony.go:13-77,139-207`**).**
Each ceremony counts against its owners:

- started **without a session** (`register/begin`, a `login/begin` from a browser that is not
  signed in): the client address (IPv4 address or IPv6 /64) at most **16** pending, the network
  around it (IPv4 /24 or IPv6 /48) at most **64**, and all such ceremonies together at most
  **10 000**;
- started **with a session** (a step-up `login/begin`, `keys/begin`, `ssh/approve/begin`): the
  signed-in user at most **8**, and nothing else.

When an owner is at its cap, its own oldest pending ceremony is dropped to make room, but only if
that one is older than one minute (`CeremonyGrace`); otherwise the new ceremony is refused with
**429** `{"error":"too many sign-in attempts are in progress; wait a minute and try again"}`
(`auth.ErrBusy`), and nothing is dropped. Expired ceremonies are removed first. Up to v0.5.7
there was one table of 10 000 for everyone, and when it was full the oldest ceremonies of
anyone were evicted, so a flood of begins could push out a real user's ceremony while the
user was touching the key (upstream finding #42). The ceremony starts are also rate limited
(§7.6).

### 6.3 Option documents sent to the browser

All binary values in these documents are **base64url without padding**.

`publicKey` for registration (`CreationOptions`, `server/auth/auth.go:233-303`):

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

`publicKey` for sign-in (`RequestOptions`, `server/auth/auth.go:270-277,305-309,428-466`):

```json
{"challenge":"<32B b64url>","rpId":"hs.example.net","timeout":300000,
 "allowCredentials":[{"type":"public-key","id":"<b64url>"}],"userVerification":"required"}
```

- Empty username → `allowCredentials: []` (discoverable-credential sign-in).
- Username of a user with active credentials → those credentials' ids.
- Unknown username, or a user with no active credentials → **decoy** ids that look like a real
  user's keys (`decoys`, `server/auth/auth.go:468-509`). **Changed in v0.5.8.** With `secret` =
  `KEK.Derive("sign-in decoys")` (32 bytes, the same at every start and after a restore, 01 §4;
  up to v0.5.7: 32 random bytes per process start, so asking for a name before and after a
  restart told real from made up, upstream finding #66) and `stream(label, n)` = the first `n`
  bytes of `HMAC-SHA256(secret, label ‖ 0x00 ‖ i ‖ username)` for `i = 0, 1, …` concatenated:
  - `shape = stream("shape", 22)`;
  - count: the first entry of `[(52,1), (154,2), (205,3), (230,4), (243,5), (248,6), (251,7),
    (253,8), (255,9), (256,10)]` with `shape[0] < below` gives the count (so 1–3 keys mostly,
    up to 10, the cap on a user's keys, §7.1);
  - the usual length is `U = [16, 20, 32, 48, 64, 64][shape[1] mod 6]`; decoy `k` (k = 0 … count−1)
    has length `[16, 20, 32, 48, 64, 64][shape[3+2k] mod 6]` if `shape[2+2k] mod 4 == 0`, else
    `U`, and id `stream("id" ‖ ASCII('0'+k), length)`.

  The decoys are worked out for every non-empty username, real or not, so both cost the same.
  They are stable for a username for as long as the KEK is the same, so the response does not
  reveal whether the username exists. (v0.5.7 and earlier v0.5.x: two or three decoys,
  `shape = stream("shape", 4)`, count 3 if `shape[0] mod 4 == 0`, length by `shape[1+k]`;
  v0.2.x sent exactly one 32-byte decoy `HMAC-SHA256(server_secret, username)`.) The exact
  derivation is informative; a replacement coordinator MUST only make unknown and known
  usernames indistinguishable in shape and timing, also across restarts.

### 6.4 Browser → server encodings

`credential` objects posted to `finish` endpoints (`server/auth/auth.go:355-364,512-523`):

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
   (`webauthn.go:85-105`). Unknown clientData members are ignored.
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
(`webauthn.Config.AttestationRoots/AllowedAAGUIDs`) but **no v0.5.8 configuration sets them**, so
attestation is never required. Note: docs/spec.md §3a describes an optional AAGUID allowlist;
v0.5.8 has no way to enable it.

### 6.6 Assertion verification (`server/auth/auth.go:576-675`, `webauthn.go:407-439`)

**Reordered in v0.5.8** (upstream finding #66): until the signature has verified, every failure
is the same 403 `sign-in failed` and costs the same, so an answer no longer tells which
credential ids (and so which usernames) exist; once it has verified, the caller holds the key
and is told what is wrong with it.

1. Decode `rawId`, `clientDataJSON`, `authenticatorData`, `signature`, `userHandle` (unpadded
   base64url; any failure or `type != public-key` → 400 `bad request`).
2. Find the credential with `rp_id == current RP ID` and `credential_id == rawId` and its user.
   If there is none, the assertion is still verified (steps 3–5) against a P-256 key made at
   process start whose private half was thrown away, and the answer is 403 `sign-in failed`.
3. clientData: `type == "webauthn.get"`, challenge, origin, cross-origin checks as §6.5.1.
4. Authenticator data: AT MUST NOT be set; rpIdHash, UP, UV, BE/BS checks as §6.5.3.
5. Signature over `authenticatorData ‖ SHA-256(clientDataJSON)`: ES256 = ECDSA P-256/SHA-256,
   ASN.1 DER signature; EdDSA = Ed25519, 64-byte signature. **Any** failure in steps 3–5
   (including a missing UV flag) is 403 `sign-in failed`; the UV-specific message of §7.5 is
   produced only by registration (`server/web/web.go:470-471`).
6. Then refuse if: the credential is not `active` or its user not `active` (403 `sign-in
   failed`); the ceremony was started for a user (bound ceremonies, [09](09-ssh.md)) and this is
   another (403 `sign-in failed`); `userHandle` is non-empty and differs from the user id
   bytes (403 `sign-in failed`); the credential is flagged (403 `this security key is flagged
   as possibly cloned; ask an admin to review it`); the credential is classical and the cutoff
   has passed (403, §6.7). Up to v0.5.7 these were checked before the signature (step 2 also
   answered 403 `sign-in failed` without verifying anything).
7. **Key uses (new in v0.5.8):** at most 60 verified assertions per user, then one per 10 s
   (in memory); over it → 429 `{"error":"too many sign-ins and approvals in a short time;
   wait a minute and try again"}` (`auth.ErrTooMany`, `server/auth/auth.go:38-46,624-628`).
   Counted only after the signature verified, so a credential id alone cannot lock its owner
   out.
8. **Sign count:** let `new` = counter in authData, `stored` = last stored. If
   `(new != 0 || stored != 0) && new <= stored` → clone warning: the credential is flagged
   (audit action `credential.flag`, text `signature counter <new> did not increase past <stored>
   at <RFC3339>`) and the sign-in is refused (403 flagged). Otherwise, in one commit that first
   checks again that the credential is still active and unflagged and (new in v0.5.8) that
   `new` is still above the counter stored by then, `stored := new` and `last_used_at := now`
   (audit action `auth.login` for sign-in). If another assertion of the same key was recorded
   meanwhile with a higher counter, this one is refused with 403 `sign-in failed` and the key
   is **not** flagged (two assertions arrived out of order). The session row of §7.2 is then
   inserted in a second transaction (audit action `session.create`;
   `server/auth/auth.go:537-570`).

The username typed on the sign-in form is **not** enforced server-side: a sign-in ceremony is not
bound to a user, so any valid assertion for any active credential signs that credential's owner
in (the allow-list is a browser hint).

### 6.7 Classical-authentication sunset (`server/auth/auth.go:132-142`, `sunset.go`, `server/hostenv/hostenv.go:20-93`)

- `HYPERSPACE_CLASSICAL_AUTH_SUNSET` = last UTC day classical keys are accepted (`YYYY-MM-DD`,
  default `2027-06-30`); **cutoff** = 00:00:00 UTC of the following day. Classical allowed iff
  `now < cutoff`. A malformed value prevents startup.
- A credential is post-quantum iff its COSE alg is a PQ algorithm; in v0.5.8 `IsPQAlg` returns
  false for every alg (`core/model/model.go:104`), so **all** credentials are classical.
- From the cutoff: registration begin/finish and add-key fail with 403 `classical security keys
  are no longer accepted …`; sign-in with a classical credential fails the same way; existing
  classical sessions are invalid (§7). Consequently in v0.5.8 nobody can sign in, approve
  enrollments or touch-approve SSH after the cutoff.
- Classical sessions get `expires_at = min(issued + 12 h, cutoff)`.
- Countdown: `days_left = ceil((cutoff − now)/24 h)`, 0 once passed; warning level = the smallest
  of `90, 30, 7, 1` that is ≥ `days_left` (0 if > 90). Vectors (`server/auth/auth_test.go:441-451`):
  365→0, 91→0, 90→90, 31→90, 30→30, 8→30, 7→7, 2→7, 1→1, 0→1; `DaysLeft(cutoff−1 min)=1`,
  `DaysLeft(cutoff−24 h−1 min)=2`, `DaysLeft(cutoff)=0`. A session started 2 h before a cutoff
  of 2027-07-01T00:00:00Z expires exactly at the cutoff; sign-in at 2027-06-30T23:59:59Z is
  accepted, at the cutoff refused (`auth_test.go:396-439`).
- `lockout_risk` = some active admin has no PQ credential and `days_left ≤ 30`.

Notes vs docs/spec.md §3b: the PQ warning banner is rendered only on `/home` (the sign-in page
does not know the user); classical credentials are not automatically set to `status=retired` at
the cutoff in v0.5.8 (since v0.5.8 the hourly maintenance deletes classical sessions once the
cutoff has passed, §7.2); there is no `hyperspace login` command in v0.5.8.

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
nesting depth ≤ 16; arrays/maps ≤ 65 536 declared items (since v0.5.8 a declared count reserves
memory for at most 16 items before they arrive, upstream finding #68); integers must fit int64; text must be
valid UTF-8; simple values only false/true/null and floats (undefined rejected); tags pass
through; non-minimal (non-canonical) argument encodings are accepted. Reject vectors are in
`core/cbor/cbor_test.go:50-82` (e.g. `5f42010243030405ff` indefinite bytes, `a201020103`
duplicate key, `62c328` invalid UTF-8, `f7` undefined).

### 6.10 WebAuthn test vectors

`server/webauthn/testdata/w3c_vectors.json` contains the W3C WebAuthn Level 3 §16 vectors
(RP ID `example.org`, origin `https://example.org`). Expected v0.5.8 outcomes with UV **not**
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
  `webauthn.create` client data for an assertion (`w3c_test.go:130-157`).

---

## 7. Registration links, sessions and cookies (normative)

### 7.1 Registration links (`server/auth/auth.go:152-228`)

- Created by host commands (`hyperspace init`, `user add`, `user register-link`, `recover`;
  `12`/`13`): token = 32 random bytes, base64url unpadded (43 chars). URL =
  `"https://" + control_host + "/register/" + token`. Stored as `SHA-256(token)` lowercase hex
  with `user_id`, `created_at`, `expires_at`, `used_at`.
- TTL default 1 h, maximum 7 days; refused for unknown or suspended users.
- **New in v0.5.8:** issuing a link marks every unused link of that user as used, so only the
  newest works; suspending a user (`hyperspace user suspend`) does the same and deletes the
  user's sessions, in the commit that suspends (`EndUserAccess`, `server/auth/auth.go:186-211`),
  so resuming the user revives neither (upstream finding #67).
- Valid iff: row exists, `used_at` unset, `now < expires_at`, user exists and is `active`.
- A link may start any number of ceremonies but is consumed (`used_at = now`) by the first
  successful `register/finish`; the ceremony is bound to the link and user it began with.
- A key registered through a link is not subject to the caps on keys (§8.2 `keys/finish`): a
  link is an admin's decision, and the way back in for a user whose keys are all lost.
- **New in v0.5.8:** used and expired links are deleted by the hourly maintenance
  (`server/auth/maintain.go:17-84`).

### 7.2 Sessions (`server/auth/auth.go:524-718`)

- Created by `login/finish`: token = 32 random bytes base64url unpadded; stored (persistently, in
  the store) as `{id: SHA-256(token) hex, user_id, credential_id, auth_class ∈ classical|pq,
  issued_at, expires_at}`; `expires_at = issued_at + 12 h`, capped at the cutoff for classical.
- A session is valid iff: it exists, `now < expires_at`, it is not classical-after-cutoff, the
  user is `active`, and its credential exists, is `active` and unflagged. So suspending a user,
  removing or flagging a key ends its sessions immediately (`server/auth/auth.go:680-701`).
- **Fresh** = `now − issued_at ≤ 5 min`. Required by: device approval, add-key begin/finish,
  key removal. (SSH touch approval needs a session but, since v0.5.8, not a fresh one: it is
  approved by a key ceremony bound to the request, [09](09-ssh.md).) Step-up = a new sign-in,
  which creates a **new** session and cookie.
- **Changed in v0.5.8:** when `login/finish` is called by a browser that sends a session cookie
  naming a session of the **same user**, that session is deleted in the commit that creates the
  new one, so a step-up replaces the session rather than adding one; a cookie of another user's
  session is left alone (`FinishLoginReplacing`, `server/auth/auth.go:526-570`). Up to v0.5.7
  the previous session was not deleted, and every step-up left one more 12-hour session
  (upstream finding #67).
- Logout deletes the current session (if valid) and always clears the cookie.
- **New in v0.5.8:** expired sessions, and classical sessions once the cutoff has passed, are
  deleted by the hourly maintenance (`server/auth/maintain.go:17-84`).

### 7.3 Cookie

`__Host-hs_session=<token>; Path=/; Expires=<expires_at>; Secure; HttpOnly; SameSite=Strict`
(no `Domain`, no `Max-Age`; `server/web/web.go:36,570-575`). Cleared with the same attributes,
empty value and `Max-Age=0` (Go emits `Max-Age=0` for `MaxAge:-1`; `web.go:678-680`).

### 7.4 CSRF and request limits for the JSON API (`server/web/web.go:405-451`)

Every `POST /api/...` endpoint of the web surface (§8.2) MUST, before anything else:

- require the `Origin` header to equal the expected origin **exactly** (missing or different →
  403 `{"error":"cross-origin or non-JSON request refused"}`);
- require `Content-Type` to start with `application/json` (case-sensitive prefix; else the same
  403);
- limit the body to 64 KiB (more → 413 `{"error":"request too large"}`) and, since v0.5.8, give
  it 15 s to arrive (else 408 `{"error":"the request did not arrive in time"}`;
  `server/ratelimit/body.go`).

Test vectors (`server/web/web_test.go:195-216`): no Origin → 403; `Origin: https://evil.example`
→ 403; `Content-Type: application/x-www-form-urlencoded` → 403; a 70 KiB body → 413;
`/api/keys/begin` without session → 401; `GET /register/bogus` → 404 with "invalid" text.

These checks do **not** apply to the node API (`/api/v1/...`), which browsers never call.

### 7.5 JSON API conventions

- Responses: `Content-Type: application/json`, one JSON value followed by `\n` (Go
  `json.Encoder`, HTML-escaping on). Success is 200 with the documented object; errors are
  `{"error": "<user message>"}`.
- Request bodies: Go `json.Unmarshal` (unknown fields ignored); malformed → 400
  `malformed JSON`.
- Error status mapping (`web.go:425-441`): errors that carry their own status (the 404 of
  `/api/device/lookup`, the 429 of §7.6) keep it; not signed in / not fresh → 401; unknown key
  id → 404; last key / keys changed / (new in v0.5.8) too many keys → 409; sign-in failed /
  flagged / sunset → 403; (new in v0.5.8) too many pending ceremonies (§6.2), too many key uses
  (§6.6), too many keys added today → 429; everything else → 400.
- User messages (`web.go:453-477`) are fixed strings: those quoted in §§5–7, plus
  `your security key must verify you (PIN or fingerprint)` (UV missing at registration/add-key;
  at sign-in it is `sign-in failed`, §6.6), `a key name is at most 64 characters and can't
  contain control characters` (bad nickname), `this is your only usable security key; add
  another key before removing it` (409), `bad request` (undecodable credential fields),
  `this security key is already registered`, `the request expired; please try again`, (new in
  v0.5.8) `you already have 10 security keys; remove one before adding another` (409), `you
  have added 5 security keys in the last 24 hours; add the next one tomorrow` (429), `this
  approval was made for another request; start it again` ([09](09-ssh.md)), and the catch-all
  `the security key response could not be verified`. Rule-violation messages from
  approval (§5.3) and SSH approval are passed through verbatim.

### 7.6 Rate limits of the web surface (`server/web/web.go:51-121`)

**Rewritten in v0.5.8** (upstream findings #42, #43, #86). Three kinds of in-memory token
buckets, all reset by a restart; a refused call gets **429** `{"error":"too many requests; wait
a moment and try again"}` (no `Retry-After`).

- **Without a session, per address prefix** (`ratelimit.Tiered`, `server/ratelimit/ratelimit.go:116-189`):
  `POST /api/register/begin`, and `POST /api/login/begin` from a browser that is not signed in.
  A call is allowed only if every prefix of the client address still has a token, and then takes
  one from each:

  | Prefix | Starts with | Burst | Refill |
  |---|---|---|---|
  | IPv4 address, IPv6 /64 | 6 | 30 | one per 2 s |
  | IPv6 /56 | 12 | 60 | one per 1 s |
  | IPv4 /24, IPv6 /48 | 24 | 120 | one per 0.5 s |

  A prefix not seen lately starts with the "starts with" tokens, not a full burst (up to v0.5.7
  every new address started full); at most 50 000 keys are tracked per prefix length (least
  recently used dropped, which starts that prefix low again). Checked after the CSRF/body checks
  of §7.4 and before the body is parsed.
- **With a session, per user, calls that commit nothing** (*asks*): burst 60, then one per
  second: `keys/begin`, `device/lookup`, `device/deny`, `ssh/approve/begin`, `ssh/approve`, a
  `login/begin` from a signed-in browser (a step-up), and `GET /zp/authorize` (which answers its
  429 as an HTML error page titled `Slow down`). Checked after the session check (no session →
  401 first).
- **With a session, per user, calls that commit** (*changes*): burst 30, then one per 30 s:
  `keys/finish`, `keys/rename`, `keys/reorder`, `keys/remove`, `device/approve`. Checked after the
  session check.
- Not limited: `register/finish`, `login/finish` (but see the key-use limit of §6.6 and the
  ceremony caps of §6.2), `logout`.

Up to v0.5.7 there was one bucket per client address (IPv4 address or IPv6 /64), burst 30, one
per 2 s, new addresses full, shared by `register/begin`, `login/begin`, `keys/begin` and
`device/lookup`, with the message `too many attempts; wait a moment and try again`; nothing
limited what a session did.

A coordinator behind a NAT or proxy that many browsers share would see them as one address;
v0.5.8 terminates TLS itself and sees real client addresses.

---

## 8. Complete web HTTP surface of the coordinator (normative)

All routes are served by one handler on `https://control_host` (TCP 443, HTTP/2 and HTTP/1.1).
Go 1.22 `ServeMux` semantics apply: a `GET` route also answers `HEAD`; a known path with the
wrong method → `405` with `Allow`; unknown path → `404` `404 page not found` (text/plain).
A plain-HTTP listener on :80 (ACME HTTP-01 + `301` redirect to `https://control_host<uri>`)
is described in `13-coordinator-internals.md`.

### 8.1 Security headers (every response, including node API and errors; `web.go:237-250`)

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` (on a successful `/zp/authorize` page it is replaced by `default-src 'none'; script-src 'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri 'none'`, `web.go:878`) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` (registration tokens are in URLs) |
| `Cache-Control` | `no-store`; since v0.5.8 a static asset requested under its content-hashed name gets `public, max-age=31536000, immutable` instead (§8.2) |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Permissions-Policy` | `publickey-credentials-get=(self), publickey-credentials-create=(self)` |
| `Strict-Transport-Security` | `max-age=63072000` (only when the origin is `https://`) |

Because of the CSP, pages MUST NOT use inline script or style; all behaviour is in
`/static/app.js` (and `/static/zp.js`).

Exception (informative): the 421 answer of `hyperspace serve -node-api-mesh-only` (03 §2.1) is
written by a wrapper outside the web handler and carries none of these headers.

### 8.2 Route table

Auth column: **none** = public; **session** = valid session cookie; **fresh** = session ≤ 5 min
old; **mTLS** = node certificate (`03`). "JSON API" = §7.4/§7.5 rules.

| Method | Path | Auth | Purpose / responses |
|---|---|---|---|
| GET | `/` (exact) | none | Sign-in page. With a valid session → 303 to `safeNext(next)` or `/home`. Else 200 HTML with `<form id="signin" data-next="…">` (`safeNext(next)` or empty). `safeNext` (§8.4) accepts only this site's pages. |
| GET | `/register/{token}` | none (token) | 200 registration page (`<form id="register" data-token>`, shows username) if the link is valid; else 404 error page `this registration link is invalid, expired or already used`. |
| GET | `/home` | session | Account page: keys (order, alg, PQ/classical, added, last used, status/flagged), backup-key warning if < 2 keys, last 10 sign-ins with key label (since v0.5.8 kept in memory per user: read once from the newest 2000 audit-journal entries, at the first sign-in or account page after a start, then added as they happen; up to v0.5.7 searched in those entries on every load; 13 §13.3.3), the user's devices (enrolling key, latest key), PQ countdown banner. No session → 303 `/`. |
| GET | `/device` | session | Enrollment approval page where the user types the code (§5.1); any query is ignored; no session → 303 `/?next=%2Fdevice`. |
| GET | `/ssh-approve?id=` | session | SSH touch-approval page; no session → 303 `/?next=…`; unknown/expired/not yours → 404 (`09-ssh.md`). |
| GET | `/zp/authorize?host=&state=&return=` | session | Zeropoint route sign-in (`11-zeropoint.md`): no session → 303 `/?next=<escaped request URI>`; `return` that is not a plain path (§8.4: starts with exactly one `/`, no byte < 0x20, no DEL, no `\`) becomes `/`; refusal → 403 error page; success → 200 auto-submitting form POST to the route callback with fields `assertion`, `state`, `return`, CSP `form-action https://<host>`. |
| GET | `/static/{file}` | none | `app.js`, `app.css`, `zp.js` (embedded files). **Changed in v0.5.8** (`server/web/static.go`): each is also served as `<name>.<first 6 bytes of its SHA-256, 12 hex digits>.<ext>` (e.g. `app.0123456789ab.js`), which is the name pages link to, with `Cache-Control: public, max-age=31536000, immutable`; under its plain name it stays `no-store`. Both answer with `Content-Type` `text/javascript; charset=utf-8` or `text/css; charset=utf-8`, an `ETag` (first 16 bytes of the SHA-256, hex, quoted) and conditional/range support (Go `http.ServeContent`). Any other name, and `GET /static/` itself, → 404 (up to v0.5.7: Go `http.FileServerFS`, which listed the directory). |
| GET | `/healthz` | none | 200 `ok\n`; since v0.5.8 503 `unhealthy\n` (text/plain) when the store does not answer a read or its writer lock within 2 s, or refuses commits, or the coordinator reports a problem (an SSH certificate whose record could not be stored, [09](09-ssh.md)) (`server/web/web.go:253-278`). |
| POST | `/api/register/begin` | none (token) JSON API | `{"token"}` → `{"ceremony","publicKey":CreationOptions}`. Invalid link 400; after cutoff 403; per-address limit 429 (§7.6). |
| POST | `/api/register/finish` | none (token) JSON API | `{"token","ceremony","credential","nickname"}` → `{"ok":true,"credential":"<credential row id>"}`; consumes the link. The nickname (rules as `/api/keys/rename`) is checked **before** the ceremony is taken, so a bad nickname (400) leaves the ceremony usable. The link is re-validated inside the store transaction and MUST be the one the ceremony began with (else 400 invalid link). Audit action `credential.register`. |
| POST | `/api/login/begin` | none, JSON API | `{"username"}` (trimmed; may be empty) → `{"ceremony","publicKey":RequestOptions}`; without a session the per-address limit, with one (a step-up) the per-user limit, 429 (§7.6); pending-ceremony caps 429 (§6.2). |
| POST | `/api/login/finish` | none, JSON API | `{"ceremony","credential"}` → sets cookie, `{"ok":true,"username","expires":<RFC3339 UTC>}`. |
| POST | `/api/keys/begin` | fresh, JSON API | add a key: → `{"ceremony","publicKey":CreationOptions}`; stale → 401; per-user limit 429 (§7.6, after the session check; up to v0.5.7 the per-address limit, checked first); since v0.5.8 refused when the user already holds 10 keys that are not removed (409) or added 5 keys, removed ones included, in the last 24 hours (429); pending-ceremony cap 429 (§6.2). |
| POST | `/api/keys/finish` | fresh, JSON API | `{"ceremony","credential","nickname"}` → `{"ok":true,"credential":id}`; ceremony must belong to the session's user and the session must still be fresh (else 401 not-fresh message). Same nickname rules; the key caps of `keys/begin` are checked again in the commit (v0.5.8); per-user limit 429 (§7.6). Audit action `credential.add`. |
| POST | `/api/keys/rename` | session, JSON API | per-user limit 429 (§7.6, v0.5.8). `{"id","nickname"}` → `{"ok":true,"label"}`; empty nickname clears it (label `key-` + first 6 chars of id). Nickname: trimmed, valid UTF-8, ≤ 64 runes, no control chars or U+2028/2029, else 400. Not own / removed key → 404 `no such security key`. |
| POST | `/api/keys/reorder` | session, JSON API | per-user limit 429 (§7.6, v0.5.8). `{"ids":[…]}`: must list every non-removed key of the user exactly once → positions 1..n; else 409 `your list of keys changed; reload the page and try again`. |
| POST | `/api/keys/remove` | fresh, JSON API | per-user limit 429 (§7.6, v0.5.8). `{"id"}` → `{"ok":true,"signedOut":bool}`; marks the key `removed`, deletes its sessions; refuses (409) to remove the key if it is usable (active, unflagged, classical allowed) and no **other** non-removed key of the user is usable — an unusable (e.g. flagged) key can always be removed; not own / already removed → 404; clears the cookie if the current session used that key. |
| POST | `/api/logout` | none, JSON API | → `{"ok":true}`, deletes session, clears cookie. Never rate limited. |
| POST | `/api/device/lookup` | session, JSON API | `{"code"}` → request details or 404 (§5.1); per-user limit 429 (§7.6; up to v0.5.7 per address). New in v0.3.x. |
| POST | `/api/device/approve` | fresh, JSON API | §5.2. |
| POST | `/api/device/deny` | session, JSON API | §5.4. |
| POST | `/api/ssh/approve/begin` | session, JSON API | **New in v0.5.8.** `{"id"}` → `{"ceremony","publicKey":RequestOptions}`: a key ceremony whose challenge commits to that one SSH request (`09-ssh.md`); per-user limit 429 (§7.6). |
| POST | `/api/ssh/approve` | session, JSON API | **Changed in v0.5.8:** `{"id","ceremony","credential"}` → `{"ok":true}`: approves with the assertion made for the ceremony of `ssh/approve/begin`; a session alone, however fresh, approves nothing, and the approval creates no session. A request without `ceremony` (a page from v0.5.7) → 400 `this page is out of date; reload it and approve again`. Up to v0.5.7: fresh session, `{"id"}` only (`09-ssh.md`). |
| POST | `/api/v1/enroll/start` | none | §3. |
| POST | `/api/v1/enroll/poll` | none | §4. |
| GET | `/api/v1/root.pem` | none | mesh root certificate, PEM, `Content-Type: application/x-pem-file` (`server/coord/nodeapi.go:92-96`). Not restricted by `-node-api-mesh-only`. |
| POST | `/api/v1/node/sync`, `/api/v1/node/renew`, `/api/v1/node/service-cert`, `/api/v1/node/ssh-cert`, `/api/v1/node/ssh-host-cert`, `/api/v1/node/gate`, `/api/v1/node/release`, `/api/v1/relay/sync` | mTLS | see `03-node-api.md` (and `08`, `09`, `10`, `11`). With `-node-api-mesh-only`, 421 unless the TLS SNI is `hyperspace.<mesh_domain>` (03 §2.1). |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | mTLS | release file download (`10-release-and-update.md`). |

This is the complete list (`server/web/web.go:168-191`, `server/coord/nodeapi.go:30-46`).
`/device`, `/ssh-approve`, `/zp/authorize`, `/api/device/*`, `/api/ssh/approve*` and every
`/api/v1/*` route exist only when the coordinator is attached, which is always the case for
`hyperspace serve` (`web.go:183-192`); the other routes are always present.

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
  Since v0.5.7 this is a condition for enrolling at all: the client and the relay refuse a
  start response without it.
- `/api/v1/enroll/start`, `/api/v1/enroll/poll`, `/api/v1/root.pem` exactly as §§3–4, 8.2, over
  TLS 1.3 (v0.5.8 clients ask for nothing older; relays and v0.5.7 clients accept TLS 1.2 but
  speak 1.3 too).
- WebAuthn RP ID, origin and credential storage per §6 if existing credentials are to be carried
  over (stored COSE keys and sign counts are bound to the RP ID).
- The `/zp/authorize` and `/ssh-approve` entry points (`11`, `09`), since zeropoint and the client
  send browsers there.

The rest of §8 (account pages, JSON API shapes) is normative only for a coordinator that keeps
v0.5.8's `/static/app.js` (a v0.5.7 page left open in a browser cannot approve SSH logins any
more, §8.2); a coordinator with its own UI MAY change it, provided the security properties (UV
required, origin/RP checks, single-use challenges, fresh-session step-up for enrollment
approvals and key management, ceremonies bound to the request for SSH approvals, typed
enrollment codes, CSRF defence, same-site sign-in redirects (§8.4), per-address and per-user
limits and pending-ceremony caps, cookie attributes) are kept.

### 8.4 Sign-in redirect targets (`safeNext`, `server/web/web.go:204-235`)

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

---

## 9. Relay enrollment specifics (summary)

`relay enroll --server URL --name NAME [--state DIR] [--ca FILE] [--fingerprint F]`
(`relay/cmd/relay/main.go:95-185`; `--fingerprint` is new in v0.5.7; the relay's own enrollment is
unchanged in v0.5.8, and it asks for TLS ≥ 1.2, which a v0.5.8 coordinator meets with 1.3):

- `name` validated as a label locally; refuses if `identity.json` exists.
- Generates an ECDSA P-256 identity key and throwaway X25519 / ML-KEM-768 keys (§2).
- `EnrollStart{tranche:"relay", datapath:"relay", os, arch, client_version}`; start timeout 20 s.
- **New in v0.5.7:** checks the start response's fingerprint before printing anything (§3.7
  steps 1 and 2): none → `relay: the coordinator sent no fingerprint to compare with the
  approval page: not enrolling`; with `--fingerprint F`, another one →
  `relay: the coordinator's fingerprint is <received>, not the expected <F>: not enrolling`.
  Exit status 1 in both cases; the state directory has been created by then, `identity.json`
  has not.
- Prints the verification URL, the user code ("open … and enter the code …") and then, always
  since v0.5.7 (up to v0.5.6 only if the response carried one),
  `The approval page must show the same coordinator fingerprint:  <fp>`; polls until
  `expires_at` (or SIGINT/SIGTERM); checks the result against the fingerprint (§3.7 step 4).
- Approval requires an **admin** (§5.3); the node is owned by `svc-relay`, has no mesh address,
  FQDN `<name>.relay.<mesh_domain>`, certificate from the relay intermediate, key lifetime 90 days,
  and a `relays` row with status `disabled`.
- On success stores `identity.json` `{server, ca_file, name, node_id, fqdn, identity_key (PKCS#8),
  cert_chain, root_ca, coordinator_key, enrolled_at}` (0600 in a 0700 dir). `ca_file` is used
  only for enrollment: `relay serve` authenticates the coordinator by the pinned `root_ca` under
  its mesh name (03 §2.1, `relay/cmd/relay/main.go:251-253`).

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
7. (Answered in v0.5.8: v0.5.7's open question 7, `--fingerprint` on an enrolled node or with a
   pending enrollment compared with nothing; §3.7 step 5.) What remains: an enrolled node
   accepts an `F` equal to the pinned fingerprint and goes on, but nothing checks that the
   coordinator at `--server` is still that one beyond the pinned root (01 §5.1), which is the
   same thing.
8. (v0.5.8) Approval refuses a name held by the approver's own node with the specific message,
   which tells the approver nothing new; a name held by another user's node and an unknown
   tranche give the generic refusal. An approver can still tell "my own name" from "the
   generic case", by design.
9. (v0.5.8) A start for an unknown tranche is held for 10 minutes like any other and counts
   toward the per-address pending limit (§3.5); it can only fail at approval.

## 11. Docs vs code

- docs/spec.md §3a says `subspace` learns `control_host` from `--server` on first run "and the
  coordinator keeps it up to date after that". v0.5.8 has no such mechanism: the client keeps the
  `--server` URL it enrolled with; only the mesh TLS name and the pinned keys are independent of
  it (03 §2.1).
- docs/spec.md §3a describes a "step-up for admin actions" on `hyperspace` commands; v0.5.8 host
  commands need no key assertion (13 §13.6). The web step-up applies to device approval and key
  management only; SSH touch approval is a bound key ceremony since v0.5.8 ([09](09-ssh.md)).
- docs/spec.md §5 says the client "refuses to pin a root and key that don't match what it
  printed"; v0.5.8 does so by comparing against the fingerprint the coordinator returned at
  `enroll/start` (§3.7), which comes over the same connection; the comparison with the approval
  page is left to the human unless `--fingerprint` is given.
- docs/spec.md §5 (text added for v0.5.7) names the approval page and `subspace status` on an
  enrolled node as the places to take `--fingerprint` from, which is what the code offers. The
  help text of `subspace up --fingerprint` says "from the admin page, or subspace status on an
  enrolled node" (`client/cmd/subspace/main.go:170`); the coordinator has no admin page, the
  page that shows the fingerprint is `/device` (§5.1). `subspace status` prints it only in its
  plain form and in `--json`, not in the styled form a terminal gets (12 §12.1.5).
- The comments at `core/api/api.go:85-88` and `client/daemon/daemon.go:165-167` still describe
  the start fingerprint as "empty from" old coordinators; a client since v0.5.7 never holds an
  enrollment with an empty one (§3.7 step 1).
- docs/spec.md §10 ("Sign-in", "Limits") gives the limits without a session as "6 ceremony
  starts at once per new address, one more every 2 s up to 30, and four times that per /24 or
  /48"; the code also limits the IPv6 /56, at twice the address's allowance (§7.6). Its "Per
  user: 30 changes, then one per 30 s" is one of three per-user limits in the code: calls that
  commit nothing have 60, then one per second, and verified key uses 60, then one per 10 s
  (§6.6, §7.6). "Pending ceremonies: 16 per address, 64 per network, 8 per signed-in user"
  matches; the code also caps all ceremonies without a session at 10 000 together (§6.2).
- docs/spec.md §10 ("Coordinator: enrollment") says "Approval gives one generic refusal for an
  unknown tranche, a tranche not permitted, or a name held by another user"; the code agrees,
  and keeps the specific message for a name held by the approver's own node (§5.3).
- docs/spec.md §3a describes registration links without saying that a new one voids the
  user's earlier unused ones; §10 does, and the code agrees (§7.1).
