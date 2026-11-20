<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 02 — Enrollment and the web sign-in surface (subspace v0.2.1)

Copyright (c) 2026, Mirae Research. Contract for release **v0.2.1** (commit `0193685`).

This document specifies:

1. **Device-code enrollment** of a node (`subspace up`) and of a relay (`relay enroll`):
   key generation, `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll`, the result and what
   the enrolling party stores.
2. **The approval flow on the coordinator**: the device page, sign-in, step-up, node creation
   side effects (owner, IP, name, certificate), relay-tranche specifics.
3. **The coordinator's human-facing web surface**: WebAuthn registration/sign-in ceremonies,
   registration links, sessions and cookies, CSRF defence, security headers, and **every web
   route**. A from-scratch coordinator MUST offer this surface, because the CLI output of real
   v0.2.1 clients and relays sends humans to it (`/device?code=…`), and because the browser script
   (`/static/app.js`) relies on the JSON API exactly as described.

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
 POST /api/v1/enroll/start  ───────▶   validate, keep pending (10 min, memory)
                            ◀───────   device_code, user_code, verification_url
 print URL + user code  ─────────────────────────────────────────────────────────▶   open /device?code=…
                                                                                      (303 → / sign-in if no session)
 POST /api/v1/enroll/poll   ───────▶   202 pending                                    sign in (WebAuthn get)
   (every `interval` s)                                                               compare code, press Approve:
                                       ◀─── POST /api/login/begin|finish (step-up) ── touch key again
                                       ◀─── POST /api/device/approve {code} ───────── 
                                       create node, allocate IP, issue cert
 POST /api/v1/enroll/poll   ───────▶   200 EnrollResult (exactly once)
 store cert chain, root, coordinator key; start syncing (03/04)
```

Enrollment endpoints are **unauthenticated** at the HTTP layer (no client certificate needed);
they are protected by the identity-key proof of possession (§3.3) and by a human approving the
user code with a hardware key.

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
  material from a previous enrollment (spec §3c; `client/state/state.go:81-108`). The coordinator
  enforces uniqueness of `wg_pubkey` across all nodes (store unique index
  `server/db/db.go:246-251`); an approval with a WireGuard key already on file fails (§5.5).
- The identity key MUST be ECDSA on P-256. The coordinator rejects any other key type or curve
  (`server/coord/enroll.go:97-104`). It becomes the subject key of the node certificate (mTLS to
  the coordinator, relays and peers; `01-pki.md`).
- A relay is not a mesh peer but `EnrollStart` requires both peer keys, so a relay MUST send
  well-formed but **throwaway** X25519 and ML-KEM-768 public keys and discard the private halves
  (`relay/cmd/relay/main.go:121-135`). The coordinator only checks the lengths (32 and 1184).

Informative (v0.2.1 client): keys are created when the state file does not exist yet
(`client/state/state.go:60-100`); `subspace logout` calls `Reset`, which keeps only `server`,
`ca_file` and `ssh_server_off` and regenerates all three keys (`client/state/state.go:104-108`).
A failed, denied or expired enrollment does **not** reset keys: the next `subspace up` re-sends
the same (never-enrolled) keys.

---

## 3. `POST /api/v1/enroll/start`

Source: `core/api/api.go:31-74`, `server/coord/nodeapi.go:64-77`, `server/coord/enroll.go:89-138`.

### 3.1 Transport

- HTTPS to `https://control_host` (public WebPKI certificate; `01-pki.md`). The v0.2.1 client and
  relay use TLS ≥ 1.2, system roots plus an optional extra CA file (`--ca`)
  (`client/control/control.go:40-63`, `relay/coordclient/coordclient.go:36-62`).
- No client certificate. The coordinator's TLS listener uses `VerifyClientCertIfGiven`
  (`server/coord/pem.go:18-21`): a client that presents a certificate that does not verify against
  the mesh root fails the handshake, so an enrolling party MUST NOT present one.
- Request: `Content-Type: application/json`, body ≤ 1 MiB (`api.MaxRequestBody`; the coordinator
  reads at most 1 MiB with `io.LimitReader` and parses the result, so a longer body is
  truncated and fails as malformed — `server/coord/nodeapi.go:50-56`).
- The coordinator decodes with Go `encoding/json` `Unmarshal`: **unknown fields are ignored**,
  key matching is case-insensitive, `[]byte` fields are standard base64 **with** padding.

### 3.2 Request body `EnrollStart`

| JSON name | Type | Encoding | Required | Meaning / validation |
|---|---|---|---|---|
| `name` | string | — | yes | Node name. MUST be a valid label: 1–63 bytes of `a-z`, `0-9`, `-`, no leading/trailing `-`, and not one of the reserved labels `www api relay _acme-challenge _zp hyperspace subspace zeropoint localhost` (case-insensitive) (`core/validate/validate.go:16-41`). |
| `tranche` | string | — | yes | Tranche **name** (not id). Must name an existing tranche at start time **and** at approval time. Relays always send `relay`. |
| `os` | string | — | no (not validated) | Go `runtime.GOOS` (`linux`, `darwin`, …). Shown on the approval page and stored. |
| `arch` | string | — | no (not validated) | Go `runtime.GOARCH` (`amd64`, `arm64`, …). |
| `client_version` | string | — | no (not validated) | Build version string of the sender (`core.Version`; see `10-release-and-update.md`). Stored on the node. |
| `datapath` | string | — | see note | Client: `kernel` (Linux, unless forced userspace) or `userspace` (`client/daemon/daemon.go:720-723`). Relay: `relay`. Not checked at start; at approval a non-relay node's datapath MUST be `""`, `kernel` or `userspace` or the store rejects it (`core/model/model.go:389-393`); for relay-tranche nodes the coordinator stores `""`. |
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

(`core/api/api.go:69-74`, `client/control/control.go:106-117`, `relay/coordclient/coordclient.go:107-117`.)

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
request** (`server/coord/enroll.go:105-108`), never over the raw request body.

**Interop note:** because the coordinator re-marshals the decoded struct, a non-Go client MUST
reproduce Go's canonical encoding byte for byte, including the HTML-safe escapes above and
`"sig":null`. Field values that Go would normalise on decode (invalid UTF-8 → U+FFFD,
non-canonical base64) change the recomputed bytes; a client SHOULD send only valid UTF-8 and
canonical padded base64. Fields the coordinator does not know are ignored on decode and are
therefore **not** covered by the signature.

#### Test vector (generated with the v0.2.0 `core/api` package)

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

Negative vectors from `server/coord/coord_test.go:433-481`: an unsigned request is rejected; a
request signed and then modified (e.g. `name` changed) is rejected; an unknown tranche is
rejected.

### 3.4 Coordinator validation order (normative)

The coordinator MUST reject (HTTP 400, §3.6) a request when, checked in this order
(`server/coord/enroll.go:91-128`):

1. body is not valid JSON → `"malformed request"`;
2. `name` is not a valid label (§3.2) → `name "<n>": …` messages from `validate.Label`;
3. `len(wg_pubkey) != 32` or `len(mlkem_static_pubkey) != 1184` → `"bad WireGuard or ML-KEM public key"`;
4. `identity_key` is not PKIX DER → `"bad identity key"`;
5. it is not ECDSA P-256 → `"identity key must be ECDSA P-256"`;
6. the signature does not verify → `"identity key proof-of-possession failed"`;
7. no tranche has exactly this name → `no tranche "<t>"`;
8. 1000 or more pending requests exist after pruning → `"too many pending enrollments; try again later"`.

The coordinator does **not** check at start time whether the name is free, whether the WireGuard
key is unique, or who may enroll into the tranche; those are approval-time checks (§5).

### 3.5 Codes and lifetimes

| Item | Format | Lifetime / notes |
|---|---|---|
| `device_code` | 32 random bytes, base64url **without** padding (43 chars) | Secret bearer token for polling. |
| `user_code` | `XXXX-XXXX`: 8 characters from `BCDFGHJKLMNPQRSTVWXZ` (20 consonants, no vowels/look-alikes), hyphen after the 4th | Shown to the human. v0.2.1 picks each character as `random_byte mod 20` (`server/coord/enroll.go:64-79`); uniqueness among pending codes is not enforced (informative). |
| `expires_at` | RFC 3339 time | `created + 10 min` (`EnrollTTL`). |
| `interval` | integer seconds | Always `3` in v0.2.1. |
| `verification_url` | string | `"https://" + control_host + "/device?code=" + user_code` (`server/coord/enroll.go:135`; the prefix is the coordinator's origin, so `-dev` mode gives `http://localhost:PORT/device?code=…`). The user code is inserted unescaped (it is `[A-Z-]` only). |

User-code input normalisation (approval page and approve/deny API;
`server/coord/enroll.go:81-87`): trim surrounding whitespace, remove every ASCII space, upper-case;
if the result is exactly 8 characters with no `-`, insert `-` after the 4th. So `wdjb mjht`,
`WDJBMJHT` and `WDJB-MJHT` are the same code.

Pending requests live **in coordinator memory only**: a coordinator restart forgets them (later
polls get 410). An entry is pruned (on the next `start`) once `now > expires + 10 min`; a poll that
observes success, denial or expiry deletes it (§4).

### 3.6 Responses

| Status | Body | When |
|---|---|---|
| 200 | `EnrollStartResponse` | accepted |
| 400 | `{"error": "<message>"}` | any check of §3.4 failed |
| 405 / 404 | Go mux plain text | wrong method / path |

`EnrollStartResponse` (`core/api/api.go:76-83`):

| JSON name | Type | Meaning |
|---|---|---|
| `device_code` | string | polling secret |
| `user_code` | string | e.g. `WDJB-MJHT` |
| `verification_url` | string | URL the human opens |
| `expires_at` | RFC 3339 | end of the approval window |
| `interval` | int | seconds between polls |

```json
{"device_code":"q3Vd0pX…43 chars…","user_code":"WDJB-MJHT","verification_url":"https://hs.example.net/device?code=WDJB-MJHT","expires_at":"2026-11-20T12:10:00.123456789Z","interval":3}
```

**Interop note:** `expires_at` is built from the coordinator's local clock without converting to
UTC (`c.Now()` = `time.Now`), so it carries the coordinator process's local UTC offset (e.g.
`+09:00`) if its time zone is not UTC. Parse any RFC 3339 offset, with or without fractional
seconds.

---

## 4. `POST /api/v1/enroll/poll`

Source: `server/coord/nodeapi.go:79-98`, `server/coord/enroll.go:267-286`.

Request `EnrollPoll`: `{"device_code": "<device_code>"}`. Same transport rules as §3.1.

Coordinator logic (in this order) for the pending entry keyed by `device_code`:

| Condition | Status | Body | Entry |
|---|---|---|---|
| malformed JSON | 400 | `{"error":"malformed request"}` | — |
| no such entry (never existed, already delivered, pruned, coordinator restarted) | **410** | `{"error":"unknown or expired code"}` | — |
| approved | **200** | `EnrollResult` | deleted (delivered **exactly once**) |
| denied | **403** | `{"error":"enrollment was denied"}` | deleted |
| `now > expires_at` | **410** | `{"error":"enrollment request expired; run subspace up again"}` | deleted |
| otherwise | **202** | `{"error":"waiting for approval"}` | kept |
| any other error | 500 | `{"error": …}` | — (unused in v0.2.1) |

Note that approval wins over expiry: a request approved just before `expires_at` is still
delivered if polled afterwards.

**Interop note:** the result is delivered once and then forgotten. If the 200 response is lost in
transit, the node exists on the coordinator but the enrolling party never receives its
certificate; it must enroll again with fresh keys and a different name (or an admin deletes the
orphaned node first, since names are unique).

### 4.1 Client polling behaviour (normative for interop with the coordinator's rate expectations)

- A client/relay MUST wait at least `interval` seconds between polls (v0.2.1 uses
  `max(interval, 1)` s, first poll immediately) and MUST stop at `expires_at`
  (`client/control/control.go:128-150`, `client/daemon/daemon.go:772-792`).
- 202 → keep polling. 200 → done. 403/410/other HTTP error → stop and report.
- Informative difference: the v0.2.1 **client** treats a transport error (no HTTP status) as fatal;
  the v0.2.1 **relay** keeps polling through transport errors until the deadline
  (`relay/coordclient/coordclient.go:127-148`).

### 4.2 `EnrollResult` (200 body)

`core/api/api.go:90-98`, built at `server/coord/enroll.go:242-249`.

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `node_id` | string | 26-char lowercase base32 (no padding) of 16 random bytes (`server/db/db.go:113-119`) | Node id; also the certificate subject `serialNumber`. |
| `fqdn` | string | — | `<name>.<tranche>.<mesh_domain>`; for relays `<name>.relay.<mesh_domain>` (`server/coord/netmap.go:29-31`). |
| `cert_chain` | array of bytes | each std base64 DER | `[leaf, intermediate]`: node identity certificate (subject key = `identity_key`) and the tranche's (or relay) intermediate (`server/ca/ca.go:403-419`, `01-pki.md`). |
| `root_ca` | bytes | std base64 DER | Mesh root CA certificate. |
| `coordinator_key` | bytes | std base64, 32 bytes | Coordinator Ed25519 identity public key (signs network maps and more; `04-netmap-and-policy.md`). |
| `key_expires_at` | RFC 3339 (UTC, `Z`) | — | Node key expiry: approval time + 90 days for exposed tranches (the relay tranche is exposed), else + 180 days (`server/coord/netmap.go:237-242`). |

```json
{"node_id":"k5u3xq2v7m4b6n8p2r4t6w8y2a","fqdn":"laptop.core.mesh.example.net","cert_chain":["MIIC…","MIIB…"],"root_ca":"MIIB…","coordinator_key":"3q2+7w…=","key_expires_at":"2027-05-19T12:04:31.512Z"}
```

### 4.3 What the enrolling party stores and MUST verify

Normative (pinning): the enrolling party MUST store `root_ca` and `coordinator_key` as its trust
anchors for this mesh and MUST NOT accept replacements of them except through a new enrollment.
The pins are trust-on-first-use, authenticated only by the WebPKI TLS connection to
`control_host`. `coordinator_key` verifies signed network maps (`04`); `root_ca` verifies peers,
relays and the node's own chain (`01`, `07`). It MUST store `cert_chain` and use it with the
identity private key as its mTLS client certificate for all node endpoints (`03`).

A client SHOULD check before saving: `cert_chain[0]` parses, its public key equals the
`identity_key` it sent, `cert_chain` verifies to `root_ca`, its DNS SAN equals `fqdn`, and
`coordinator_key` is 32 bytes.

**Interop note (v0.2.1 behaviour):** the v0.2.1 client verifies **none** of this; it saves the
fields as received and starts (`client/daemon/daemon.go:783-791`). The v0.2.1 relay only checks
that `cert_chain[0]` and `root_ca` parse (`relay/cmd/relay/main.go:162-167`,
`relay/state/state.go:62-91`). A coordinator MUST therefore send a consistent result; a stricter
client is compatible.

Informative storage: client `state.json` fields `node_id, fqdn, cert_chain, root_ca,
coordinator_key` (`client/state/state.go:48-52`), plus `enrolled=true, up=true`; relay
`identity.json` (`relay/state/state.go:35-47`). `key_expires_at` is not persisted by either.

---

## 5. Approval on the coordinator (normative)

Source: `server/coord/enroll.go:150-265`, `server/web/web.go:526-580`, `server/web/static/app.js:184-210`.

### 5.1 Device page `GET /device?code=<user_code>`

- No valid session (§7) → `303 See Other` to `/?next=` + `QueryEscape("/device?code=" + code)`
  (the raw `code` query value is inserted before escaping).
- Session valid, code not found by `LookupEnrollment` (normalised; must be pending, unexpired, not
  denied, not yet approved) → **404** HTML error page, message
  `This code is unknown or has expired. Run subspace up again on the device.`
- Otherwise **200** HTML page (`server/web/templates/device.html`) showing: the canonical user
  code, requested name, tranche name, `os/arch`, requesting IP (`RemoteAddr` host of the
  `enroll/start` connection; proxies are not considered) and creation time, and "Owner: <you>".
  The `<form id="device">` carries `data-code` (canonical user code) and `data-username`.

### 5.2 Approve: step-up then `POST /api/device/approve`

Approval requires a **fresh session**: one created by a sign-in ≤ 5 minutes ago (`StepUpWindow`,
`server/auth/auth.go:32,545-546`). The v0.2.1 page always performs a new sign-in ceremony first
(`/api/login/begin` with the page's username, `navigator.credentials.get`, `/api/login/finish`,
which replaces the session cookie) and then posts `{"code": data-code}` to
`/api/device/approve`.

`POST /api/device/approve` (JSON API rules of §8.1). Request `{"code": string}`.

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| session older than 5 min | 401 | `{"error":"please sign in again with your security key to continue"}` |
| code not pending/valid | 400 | `{"error":"this enrollment code is unknown or has expired"}` |
| any rule of §5.3 failed | 400 | `{"error":"<message from §5.3, or a store error text>"}` |
| success | 200 | `{"ok":true,"node":"<name>","ip":"<mesh IPv4>"}`; `ip` is `""` for a relay |

### 5.3 Approval rules and side effects

All in one store transaction with audit action `node.enroll` and actor
`{user, session credential, auth class}` (`server/coord/enroll.go:193-257`). In order:

1. **Freshness** (§5.2) and **pending code** lookup.
2. **Tranche** with the requested name must still exist → else `no tranche "<t>"`.
3. **Who may approve / owner:**
   - Relay tranche (`relay: true`, name `relay`): the approver MUST have role `admin`
     (`only admins may approve relay enrollments`). The owner is the service user **`svc-relay`**,
     created on demand (role `member`, status `active`, display name
     `relay service user (no sign-in)`, `enroll_tranches = [relay tranche id]`); if it exists
     without the relay tranche in `enroll_tranches`, the id is appended
     (`server/coord/relay.go:95-111`). `svc-relay` can never hold credentials
     (`server/db/db.go:193-195`), so it can never sign in.
   - Any other tranche: the tranche id MUST be in the approver's `enroll_tranches` →
     else `you may not enroll nodes into tranche "<t>"; ask an admin`. This applies to admins too
     (role `admin` does not bypass it). The owner is the approver.
4. **Name collision:** if **any** node (any tranche, any status) already has `name` →
   `a node named "<n>" already exists; pick another name (subspace up --name)`. There is no
   automatic re-naming or replacement; re-enrolling a machine under its old name requires an admin
   to delete the old node first (`hyperspace node delete`, `server/hostctl/commands.go:247-269`).
5. **IPv4 allocation** (non-relay only, `server/coord/coord.go:265-286`): the lowest address
   in the tranche's `subnet4` that is neither the network address nor the broadcast (last)
   address nor any existing node's `mesh_ip4` (all tranches). None free →
   `tranche "<t>" has no free addresses`. No IPv6 address is assigned at enrollment
   (`mesh_ip6` stays unset). Relay nodes get no mesh address at all.
6. **Node record** (`server/coord/enroll.go:226-238`): new id (§4.2); owner per rule 3; tranche;
   name; `mesh_ip4`; `os`, `arch`, `client_version` copied; `datapath` copied (`""` for relays);
   `wg_pubkey`, `mlkem_static_pubkey` copied; `key_expires_at` per §4.2; `status = active`;
   `created_at = now`; `enroll_credential_id = last_credential_id =` the session's credential;
   `last_credential_at = now`.
7. **Certificate:** `IssueNode` with identity `{node_id, owner id, tranche id}`, the FQDN of
   §4.2 and the request's identity public key, from the tranche's current intermediate (relay
   intermediate for relays); `node_cert_serial` = leaf serial in lowercase hex (`01-pki.md`).
8. **Store constraints** then apply (`server/db/db.go:242-256`, `517-560`): unique `name`,
   `mesh_ip4`, `wg_pubkey`; datapath ∈ {`""`,`kernel`,`userspace`}; relay nodes owned by
   `svc-relay` and only they. Violations abort with the store's message (HTTP 400).
9. **Relay record:** for the relay tranche, a `relays` row `{node_id, status: disabled,
   created_at}` is inserted; the relay stays disabled until an admin configures it
   (`hyperspace relay set …`, `08-relay-coordinator.md`).
10. On commit, the `EnrollResult` is attached to the pending entry; the next poll returns it.

The coordinator does not re-check the proof of possession at approval (it was checked at start)
and does not bind the approver's typed username to anything in the request.

### 5.4 Deny: `POST /api/device/deny`

Request `{"code": string}`; requires **any** valid session (no freshness, no ownership or role
check); response always `200 {"ok":true}` when signed in, even for an unknown code
(`server/web/web.go:568-580`). A matching pending request is marked denied; the node's next poll
gets 403. 401 without a session.

### 5.5 Re-enrollment (normative summary)

- A node is never re-keyed in place: the store refuses changing `wg_pubkey`/`mlkem_static_pubkey`
  of an existing node (`server/db/db.go:552-555`). New keys = new enrollment = new node id.
- The v0.2.1 client refuses `up` with a different `--server` while enrolled; to re-enroll the user
  runs `subspace logout` (fresh keys, §2) then `subspace up` (`client/daemon/daemon.go:689-702`).
  After a sync 401 the client tells the user to run `subspace up` again
  (`client/daemon/daemon.go:364-367`).
- A relay refuses `relay enroll` while `identity.json` exists (`relay/cmd/relay/main.go:108-113`).
- Name and WireGuard key uniqueness (§5.3) apply across the whole mesh, including disabled and
  quarantined nodes.

---

## 6. WebAuthn relying party (normative)

Source: `server/webauthn/webauthn.go`, `server/auth/auth.go`, `core/cbor/cbor.go`,
`server/cmd/hyperspace/main.go:178,238-239,296-303`.

### 6.1 RP parameters

| Parameter | Value |
|---|---|
| RP ID | `webauthn_rp_id` (deployment variable; `control_host` equals it or is a subdomain of it — `core/validate/validate.go:100-103`) |
| RP name | `subspace` |
| Expected origin | exactly `"https://" + control_host` (no port, no trailing slash) |
| User verification | **required** (flag UV MUST be set) |
| Resident key | `preferred` |
| Attestation conveyance | `none` in v0.2.1 (see §6.5) |
| Allowed algorithms | before the cutoff: EdDSA (`-8`, Ed25519) and ES256 (`-7`, P-256), offered in that order; after the cutoff: none (§6.7) |
| Challenge | 32 random bytes; ceremony timeout 300000 ms |

Dev mode (informative): `hyperspace serve -dev 127.0.0.1:PORT` serves plain HTTP with RP ID
`localhost` and origin `http://localhost:PORT`.

### 6.2 Ceremonies (server-side state)

Every `begin` creates an in-memory ceremony `{purpose ∈ register|login|addkey, challenge, user
id (register/addkey), link id (register)}` under a random id (16 bytes, base64url unpadded, 22
chars), valid 5 minutes, max 10 000 outstanding (an arbitrary one is evicted when full)
(`server/auth/auth.go:65-138`). A `finish` MUST present the id; the ceremony is removed whether
the attempt succeeds or not (single use). Unknown, wrong-purpose or expired ceremonies fail with
`the request expired; please try again` (400).

### 6.3 Option documents sent to the browser

All binary values in these documents are **base64url without padding**.

`publicKey` for registration (`CreationOptions`, `server/auth/auth.go:197-268`):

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

`publicKey` for sign-in (`RequestOptions`, `server/auth/auth.go:234-241,379-404`):

```json
{"challenge":"<32B b64url>","rpId":"hs.example.net","timeout":300000,
 "allowCredentials":[{"type":"public-key","id":"<b64url>"}],"userVerification":"required"}
```

- Empty username → `allowCredentials: []` (discoverable-credential sign-in).
- Username of a user with active credentials → those credentials' ids.
- Unknown username, or a user with no active credentials → exactly one **decoy** id:
  `HMAC-SHA256(server_secret, username)` (32 bytes), where `server_secret` is 32 random bytes per
  process start, so the response does not reveal whether the username exists.

### 6.4 Browser → server encodings

`credential` objects posted to `finish` endpoints (`server/auth/auth.go:306-315,406-417`):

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
(`webauthn.Config.AttestationRoots/AllowedAAGUIDs`) but **no v0.2.1 configuration sets them**, so
attestation is never required. Note: docs/spec.md §3a describes an optional AAGUID allowlist;
v0.2.1 has no way to enable it.

### 6.6 Assertion verification (`server/auth/auth.go:447-517`, `webauthn.go:407-439`)

1. Decode `rawId`, `clientDataJSON`, `authenticatorData`, `signature`, `userHandle` (unpadded
   base64url; any failure or `type != public-key` → 400 `bad request`).
2. Find the credential with `rp_id == current RP ID` and `credential_id == rawId`; exactly one
   MUST match, its user MUST exist → else 403 `sign-in failed`.
3. Refuse (403) if: credential not `active` or user not `active` (`sign-in failed`);
   `userHandle` is non-empty and differs
   from the user id bytes; the credential is flagged (`this security key is flagged as possibly
   cloned; ask an admin to review it`); the credential is classical and the cutoff has passed
   (§6.7).
4. clientData: `type == "webauthn.get"`, challenge, origin, cross-origin checks as §6.5.1.
5. Authenticator data: AT MUST NOT be set; rpIdHash, UP, UV, BE/BS checks as §6.5.3.
6. Signature over `authenticatorData ‖ SHA-256(clientDataJSON)`: ES256 = ECDSA P-256/SHA-256,
   ASN.1 DER signature; EdDSA = Ed25519, 64-byte signature. Failure → 403 `sign-in failed`.
   **Any** failure in steps 4–6 (including a missing UV flag) is reported as 403 `sign-in failed`;
   the UV-specific message of §7.5 is produced only by registration (`auth.go:489-492`).
7. **Sign count:** let `new` = counter in authData, `stored` = last stored. If
   `(new != 0 || stored != 0) && new <= stored` → clone warning: the credential is flagged
   (audit action `credential.flag`, text `signature counter <new> did not increase past <stored>
   at <RFC3339>`) and the sign-in is refused (403 flagged). Otherwise `stored := new` and
   `last_used_at := now` (audit action `auth.login` for sign-in). The session row of §7.2 is then
   inserted in a second transaction (audit action `session.create`; `auth.go:430-440`).

The username typed on the sign-in form is **not** enforced server-side: a sign-in ceremony is not
bound to a user, so any valid assertion for any active credential signs that credential's owner
in (the allow-list is a browser hint).

### 6.7 Classical-authentication sunset (`server/auth/auth.go:94-104`, `sunset.go`, `server/hostenv/hostenv.go:20-93`)

- `HYPERSPACE_CLASSICAL_AUTH_SUNSET` = last UTC day classical keys are accepted (`YYYY-MM-DD`,
  default `2027-06-30`); **cutoff** = 00:00:00 UTC of the following day. Classical allowed iff
  `now < cutoff`. A malformed value prevents startup.
- A credential is post-quantum iff its COSE alg is a PQ algorithm; in v0.2.1 `IsPQAlg` returns
  false for every alg (`core/model/model.go:101`), so **all** credentials are classical.
- From the cutoff: registration begin/finish and add-key fail with 403 `classical security keys
  are no longer accepted …`; sign-in with a classical credential fails the same way; existing
  classical sessions are invalid (§7). Consequently in v0.2.1 nobody can sign in, approve
  enrollments or touch-approve SSH after the cutoff.
- Classical sessions get `expires_at = min(issued + 12 h, cutoff)`.
- Countdown: `days_left = ceil((cutoff − now)/24 h)`, 0 once passed; warning level = the smallest
  of `90, 30, 7, 1` that is ≥ `days_left` (0 if > 90). Vectors (`server/auth/auth_test.go:321-331`):
  365→0, 91→0, 90→90, 31→90, 30→30, 8→30, 7→7, 2→7, 1→1, 0→1; `DaysLeft(cutoff−1 min)=1`,
  `DaysLeft(cutoff−24 h−1 min)=2`, `DaysLeft(cutoff)=0`. A session started 2 h before a cutoff
  of 2027-07-01T00:00:00Z expires exactly at the cutoff; sign-in at 2027-06-30T23:59:59Z is
  accepted, at the cutoff refused (`auth_test.go:277-319`).
- `lockout_risk` = some active admin has no PQ credential and `days_left ≤ 30`.

Notes vs docs/spec.md §3b: the PQ warning banner is rendered only on `/home` (the sign-in page
does not know the user); classical credentials are not automatically set to `status=retired` at
the cutoff in v0.2.1; there is no `hyperspace login` command in v0.2.1.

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
through; non-minimal (non-canonical) argument encodings are accepted. Reject vectors are in
`core/cbor/cbor_test.go:49-81` (e.g. `5f42010243030405ff` indefinite bytes, `a201020103`
duplicate key, `62c328` invalid UTF-8, `f7` undefined).

### 6.10 WebAuthn test vectors

`server/webauthn/testdata/w3c_vectors.json` contains the W3C WebAuthn Level 3 §16 vectors
(RP ID `example.org`, origin `https://example.org`). Expected v0.2.1 outcomes with UV **not**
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

### 7.1 Registration links (`server/auth/auth.go:140-193`)

- Created by host commands (`hyperspace init`, `user add`, `user register-link`, `recover`;
  `12`/`13`): token = 32 random bytes, base64url unpadded (43 chars). URL =
  `"https://" + control_host + "/register/" + token`. Stored as `SHA-256(token)` lowercase hex
  with `user_id`, `created_at`, `expires_at`, `used_at`.
- TTL default 1 h, maximum 7 days; refused for unknown or suspended users.
- Valid iff: row exists, `used_at` unset, `now < expires_at`, user exists and is `active`.
- A link may start any number of ceremonies but is consumed (`used_at = now`) by the first
  successful `register/finish`; the ceremony is bound to the link and user it began with.

### 7.2 Sessions (`server/auth/auth.go:419-557`)

- Created by `login/finish`: token = 32 random bytes base64url unpadded; stored (persistently, in
  the store) as `{id: SHA-256(token) hex, user_id, credential_id, auth_class ∈ classical|pq,
  issued_at, expires_at}`; `expires_at = issued_at + 12 h`, capped at the cutoff for classical.
- A session is valid iff: it exists, `now < expires_at`, it is not classical-after-cutoff, the
  user is `active`, and its credential exists, is `active` and unflagged. So suspending a user,
  removing or flagging a key ends its sessions immediately.
- **Fresh** = `now − issued_at ≤ 5 min`. Required by: device approval, add-key begin/finish,
  key removal, SSH touch approval (`09`). Step-up = a new sign-in, which creates a **new**
  session and cookie; the previous session is not deleted.
- Logout deletes the current session (if valid) and always clears the cookie.

### 7.3 Cookie

`__Host-hs_session=<token>; Path=/; Expires=<expires_at>; Secure; HttpOnly; SameSite=Strict`
(no `Domain`, no `Max-Age`; `server/web/web.go:32-34,407-410`). Cleared with the same attributes,
empty value and `Max-Age=0` (Go emits `Max-Age=0` for `MaxAge:-1`; `web.go:514-516`).

### 7.4 CSRF and request limits for the JSON API (`server/web/web.go:272-307`)

Every `POST /api/...` endpoint of the web surface (§8.2) MUST, before anything else:

- require the `Origin` header to equal the expected origin **exactly** (missing or different →
  403 `{"error":"cross-origin or non-JSON request refused"}`);
- require `Content-Type` to start with `application/json` (case-sensitive prefix; else the same
  403);
- limit the body to 64 KiB (more → 413 `{"error":"request too large"}`).

Test vectors (`server/web/web_test.go:194-215`): no Origin → 403; `Origin: https://evil.example`
→ 403; `Content-Type: application/x-www-form-urlencoded` → 403; a 70 KiB body → 413;
`/api/keys/begin` without session → 401; `GET /register/bogus` → 404 with "invalid" text.

These checks do **not** apply to the node API (`/api/v1/...`), which browsers never call.

### 7.5 JSON API conventions

- Responses: `Content-Type: application/json`, one JSON value followed by `\n` (Go
  `json.Encoder`, HTML-escaping on). Success is 200 with the documented object; errors are
  `{"error": "<user message>"}`.
- Request bodies: Go `json.Unmarshal` (unknown fields ignored); malformed → 400
  `malformed JSON`.
- Error status mapping (`web.go:285-300`): not signed in / not fresh → 401; unknown key id → 404;
  last key / keys changed → 409; sign-in failed / flagged / sunset → 403; everything else → 400.
- User messages (`web.go:309-335`) are fixed strings: those quoted in §§5–7, plus
  `your security key must verify you (PIN or fingerprint)` (UV missing at registration/add-key;
  at sign-in it is `sign-in failed`, §6.6), `a key name is at most 64 characters and can't
  contain control characters` (bad nickname), `this is your only usable security key; add
  another key before removing it` (409), `bad request` (undecodable credential fields),
  `this security key is already registered`, `the request expired; please try again`, and the
  catch-all `the security key response could not be verified`. Rule-violation messages from
  approval (§5.3) and SSH approval are passed through verbatim.

---

## 8. Complete web HTTP surface of the coordinator (normative)

All routes are served by one handler on `https://control_host` (TCP 443, HTTP/2 and HTTP/1.1).
Go 1.22 `ServeMux` semantics apply: a `GET` route also answers `HEAD`; a known path with the
wrong method → `405` with `Allow`; unknown path → `404` `404 page not found` (text/plain).
A plain-HTTP listener on :80 (ACME HTTP-01 + `301` redirect to `https://control_host<uri>`)
is described in `13-coordinator-internals.md`.

### 8.1 Security headers (every response, including node API and errors; `web.go:120-133`)

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` (on a successful `/zp/authorize` page it is replaced by `default-src 'none'; script-src 'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri 'none'`, `web.go:639`) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` (registration tokens are in URLs) |
| `Cache-Control` | `no-store` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Permissions-Policy` | `publickey-credentials-get=(self), publickey-credentials-create=(self)` |
| `Strict-Transport-Security` | `max-age=63072000` (only when the origin is `https://`) |

Because of the CSP, pages MUST NOT use inline script or style; all behaviour is in
`/static/app.js` (and `/static/zp.js`).

### 8.2 Route table

Auth column: **none** = public; **session** = valid session cookie; **fresh** = session ≤ 5 min
old; **mTLS** = node certificate (`03`). "JSON API" = §7.4/§7.5 rules.

| Method | Path | Auth | Purpose / responses |
|---|---|---|---|
| GET | `/` (exact) | none | Sign-in page. With a valid session → 303 to `safeNext(next)` or `/home`. Else 200 HTML with `<form id="signin" data-next="…">`. `safeNext`: value must start with `/`, not `//`, and contain no `\`, CR or LF, else ignored. |
| GET | `/register/{token}` | none (token) | 200 registration page (`<form id="register" data-token>`, shows username) if the link is valid; else 404 error page `this registration link is invalid, expired or already used`. |
| GET | `/home` | session | Account page: keys (order, alg, PQ/classical, added, last used, status/flagged), backup-key warning if < 2 keys, last 10 sign-ins with key label, the user's devices (enrolling key, latest key), PQ countdown banner. No session → 303 `/`. |
| GET | `/device?code=` | session | Enrollment approval page (§5.1). |
| GET | `/ssh-approve?id=` | session | SSH touch-approval page; no session → 303 `/?next=…`; unknown/expired/not yours → 404 (`09-ssh.md`). |
| GET | `/zp/authorize?host=&state=&return=` | session | Zeropoint route sign-in (`11-zeropoint.md`): no session → 303 `/?next=<escaped request URI>`; `return` not starting with `/` (or starting `//`) becomes `/`; refusal → 403 error page; success → 200 auto-submitting form POST to the route callback with fields `assertion`, `state`, `return`, CSP `form-action https://<host>`. |
| GET | `/static/{file}` | none | `app.js`, `app.css`, `zp.js` (embedded files, served by Go `http.FileServerFS`; `GET /static/` itself returns a directory listing of them). |
| GET | `/healthz` | none | 200 `ok\n`. |
| POST | `/api/register/begin` | none (token) JSON API | `{"token"}` → `{"ceremony","publicKey":CreationOptions}`. Invalid link 400; after cutoff 403. |
| POST | `/api/register/finish` | none (token) JSON API | `{"token","ceremony","credential","nickname"}` → `{"ok":true,"credential":"<credential row id>"}`; consumes the link. The nickname (rules as `/api/keys/rename`) is checked **before** the ceremony is taken, so a bad nickname (400) leaves the ceremony usable. The link is re-validated inside the store transaction and MUST be the one the ceremony began with (else 400 invalid link). Audit action `credential.register`. |
| POST | `/api/login/begin` | none, JSON API | `{"username"}` (trimmed; may be empty) → `{"ceremony","publicKey":RequestOptions}`. |
| POST | `/api/login/finish` | none, JSON API | `{"ceremony","credential"}` → sets cookie, `{"ok":true,"username","expires":<RFC3339 UTC>}`. |
| POST | `/api/keys/begin` | fresh, JSON API | add a key: → `{"ceremony","publicKey":CreationOptions}`; stale → 401. |
| POST | `/api/keys/finish` | fresh, JSON API | `{"ceremony","credential","nickname"}` → `{"ok":true,"credential":id}`; ceremony must belong to the session's user and the session must still be fresh (else 401 not-fresh message). Same nickname rules; audit action `credential.add`. |
| POST | `/api/keys/rename` | session, JSON API | `{"id","nickname"}` → `{"ok":true,"label"}`; empty nickname clears it (label `key-` + first 6 chars of id). Nickname: trimmed, valid UTF-8, ≤ 64 runes, no control chars or U+2028/2029, else 400. Not own / removed key → 404 `no such security key`. |
| POST | `/api/keys/reorder` | session, JSON API | `{"ids":[…]}`: must list every non-removed key of the user exactly once → positions 1..n; else 409 `your list of keys changed; reload the page and try again`. |
| POST | `/api/keys/remove` | fresh, JSON API | `{"id"}` → `{"ok":true,"signedOut":bool}`; marks the key `removed`, deletes its sessions; refuses (409) to remove the key if it is usable (active, unflagged, classical allowed) and no **other** non-removed key of the user is usable — an unusable (e.g. flagged) key can always be removed; not own / already removed → 404; clears the cookie if the current session used that key. |
| POST | `/api/logout` | none, JSON API | → `{"ok":true}`, deletes session, clears cookie. |
| POST | `/api/device/approve` | fresh, JSON API | §5.2. |
| POST | `/api/device/deny` | session, JSON API | §5.4. |
| POST | `/api/ssh/approve` | fresh, JSON API | `{"id"}` → `{"ok":true}` (`09-ssh.md`). |
| POST | `/api/v1/enroll/start` | none | §3. |
| POST | `/api/v1/enroll/poll` | none | §4. |
| GET | `/api/v1/root.pem` | none | mesh root certificate, PEM, `Content-Type: application/x-pem-file` (`server/coord/nodeapi.go:58-62`). |
| POST | `/api/v1/node/sync`, `/api/v1/node/renew`, `/api/v1/node/service-cert`, `/api/v1/node/ssh-cert`, `/api/v1/node/ssh-host-cert`, `/api/v1/node/gate`, `/api/v1/node/release`, `/api/v1/relay/sync` | mTLS | see `03-node-api.md` (and `08`, `09`, `10`, `11`). |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | mTLS | release file download (`10-release-and-update.md`). |

This is the complete list (`server/web/web.go:79-101`, `server/coord/nodeapi.go:26-37`).
`/device`, `/ssh-approve`, `/zp/authorize`, `/api/device/*`, `/api/ssh/approve` and every
`/api/v1/*` route exist only when the coordinator is attached, which is always the case for
`hyperspace serve` (`web.go:94-102`); the other routes are always present.

HTML pages use `Content-Type: text/html; charset=utf-8`. Error pages (`error.html`) carry the
status shown above and a "Go to sign-in" link. Informative: element ids/`data-*` attributes used
by `app.js` (`signin`, `register`, `addkey`, `keys`, `device`, `approve-button`, `deny-button`,
`sshapprove`, `logout`, `status`, `data-next`, `data-token`, `data-code`, `data-username`,
`data-id`, `data-key-id`, `data-key-label`) are internal to the coordinator's own page/script
pair and need not be reproduced if the script is replaced.

### 8.3 What a from-scratch coordinator MUST reproduce for interop

- `verification_url` MUST be `https://control_host/device?code=<user_code>` and that URL MUST
  lead a human (after sign-in) to an approval page — v0.2.1 clients and relays print it verbatim.
- `/api/v1/enroll/start`, `/api/v1/enroll/poll`, `/api/v1/root.pem` exactly as §§3–4, 8.2.
- WebAuthn RP ID, origin and credential storage per §6 if existing credentials are to be carried
  over (stored COSE keys and sign counts are bound to the RP ID).
- The `/zp/authorize` and `/ssh-approve` entry points (`11`, `09`), since zeropoint and the client
  send browsers there.

The rest of §8 (account pages, JSON API shapes) is normative only for a coordinator that keeps
v0.2.1's `/static/app.js`; a coordinator with its own UI MAY change it, provided the
security properties (UV required, origin/RP checks, single-use challenges, fresh-session step-up
for approvals, CSRF defence, cookie attributes) are kept.

---

## 9. Relay enrollment specifics (summary)

`relay enroll --server URL --name NAME [--state DIR] [--ca FILE]` (`relay/cmd/relay/main.go:92-170`):

- `name` validated as a label locally; refuses if `identity.json` exists.
- Generates an ECDSA P-256 identity key and throwaway X25519 / ML-KEM-768 keys (§2).
- `EnrollStart{tranche:"relay", datapath:"relay", os, arch, client_version}`; start timeout 20 s.
- Prints the verification URL and user code; polls until `expires_at` (or SIGINT/SIGTERM).
- Approval requires an **admin** (§5.3); the node is owned by `svc-relay`, has no mesh address,
  FQDN `<name>.relay.<mesh_domain>`, certificate from the relay intermediate, key lifetime 90 days,
  and a `relays` row with status `disabled`.
- On success stores `identity.json` `{server, ca_file, name, node_id, fqdn, identity_key (PKCS#8),
  cert_chain, root_ca, coordinator_key, enrolled_at}` (0600 in a 0700 dir).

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
