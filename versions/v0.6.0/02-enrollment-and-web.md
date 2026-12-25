<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 02 — Enrollment and the web sign-in surface (subspace v0.6.0)

Copyright (c) 2026, Mirae Research. Contract for **v0.6.0** (upstream commit `3724ec6`,
branch `main`, tag `v0.6.0`). Citations are `path:LINE` relative to commit `3724ec6` (tag `v0.6.0`).

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No
success answer, cookie or signed form changed. §4: `enroll/poll` refuses a foreign `Origin` with 403, as
`enroll/start` does. §4.1, §4.4: `relay enroll` polls on through a 429, a 5xx and a lost connection. §7.4: the
body of a web API request has 20 s to arrive. §8.2: script, style sheet and logos go out gzipped to a browser that
takes it. §8.5: what counts as an open request, a pace for the bytes of connections without a node certificate,
224 header fields, and the same pools and paces on port 80.

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). No route,
request, success answer or cookie changed. §3.1, §8.5: a connection without a current node certificate
carries four HTTP/2 requests at once, its requests are paced per client address, and a request's headers
hold 16 KiB. §4.1: how long an enrolling party waits between polls has bounds, and it follows no redirect.
§7.4, §7.6: the web API looks at the session and at the limits before it reads the body, so a request that
fails for both gets 401 or 429 where it got 413 or 408. §7.8: a node is renamed twice, then once a day,
and all nodes of one user together 120 times, then once in two hours; a rename waits while the
certificates it revokes could not be issued again; one to the name the node has costs nothing. §7.9: a
third budget, for what a user's nodes ask for.

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). No
request, answer, cookie or limit of enrollment changed. §3.1: a relay's first contact is over TLS
1.3 only, as a client's was. §6.5: a `packed` attestation carries at most eight certificates, and an
intermediate with an RSA key of more than 8192 bits vouches for nothing. §8.2: upstream clients now
also ask `/healthz`, for the time of its answer ([03 §5.10](03-node-api.md)).

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). No request, answer, cookie, limit or page address
changed. §8.2: the pages show a logo and an icon, three more static files; their title and header no longer
say `hyperspace`. The upstream documents were corrected in the points §11 used to list.

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`; README §4). No request, no
success answer and no cookie of enrollment or sign-in changed, and no route was added. §5.3
rule 4: a new node name can't be one that would answer for the short name of an operator-defined
DNS record; at approval such a name gets the generic refusal, at a rename "taken" (§7.8). The
exact name of a record gets the generic refusal at approval too, where it had another text.
§6.11: the commit that carries out an approved act asks once more whether the approver and the
key that touched still count; if not, the answer is 403 `sign-in failed` and nothing changes
(§5.2, §7.7, §7.8). The commit that creates a session asks the same (§7.2). §7.6 (e), §7.8: a user
asks for 20 names to rename a node to, then one every 5 minutes; past that `POST
/api/nodes/rename/begin` has a 429 of its own. §3.8: the enrollment answers are never compressed,
though large answers of other node API calls now are ([03 §5.9](03-node-api.md)).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). No request, response or cookie of enrollment or sign-in changed; one cookie is new on `/midway/authorize`. §5.3: a name another owner's node gave up less than 24 h ago gets the generic refusal at approval (and "taken" at a rename, §7.8). §6.6: every assertion is checked once per algorithm, so a failed sign-in costs the same whatever key the credential id names. §7.2: a sign-in over another user's session cookie ends that session too; a sign-in that the user's suspension (or the key's removal) overtook leaves no session; logout deletes the session row even while the session is refused. §8.2: `/midway/authorize` posts by itself only for a sign-in that started from the route (cookie `__Host-hs_route_signin`; [11 §4](11-midway.md)). The deployment's install scripts enroll the relay and the gate host with the coordinator fingerprint read on the master host (§3.7).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). Nothing on the wire changed. Reserved names are still refused at enrollment (`name "midway" is reserved`); what changed is that a node that already holds one keeps it ([00 §5.2](00-overview.md)).

**Changes since v0.6.0-next in this chapter:** the gate sign-in page moved from `/zp/authorize` to
**`/midway/authorize`** (routes, the pages sign-in may return to, the per-user limit; §7.6, §8.2,
§8.4), its script is `midway.js` and its form id `midway-post` (§8.2); and the reserved labels a
node name may not be are now `_midway` and `midway` in place of `_zp` and `zeropoint` (§3.2).
On top of that, from upstream `2b5e305..v0.5.16` (the round-9 commits, which no client release
carried under a version of its own, then v0.5.15 and v0.5.16):

- **Enrollment.** A new node's name can't be a top-level domain's, except in the relay tranche
  (§3.2, §3.4 rule 2). The bodies of `enroll/start` and `enroll/poll` are bounded at 16 KiB and
  4 KiB, and a body over its bound is refused, not cut off (§3.1, §4). `enroll/poll` is rate
  limited per client address (§4.4). A start that is refused leaves the pending requests as they
  were, its own device's earlier one included, and a full allocation or table makes room by a
  changed rule (§3.4 rule 9, §3.5). A mesh address given up in the last 24 hours is not handed
  out (§5.3 rule 5), and a node records the key that touched for its approval (§5.3 rule 6).
- **WebAuthn.** Whether superadmins and admins are held to hardware keys is a setting of the
  network, `hardware_keys` (`enforce` or `warn`); it no longer follows from
  `-attestation-roots`. No registration is refused for its attestation any more; a key the rule
  refuses gets a 403 answer of its own; a session made with such a key ends (§6.3, §6.5, §6.6,
  §6.12, §7.2). Pending ceremonies are also capped per allocation (§6.2).
- **Web surface.** Owners rename their own nodes on the account page: `POST
  /api/nodes/rename/begin` and `POST /api/nodes/rename`, approved by a fifth bound act,
  `node-rename` (§6.11, §7.8, §8.2; v0.5.15). What the sessions of one account may add to the
  audit journal in a day is bounded: 429 `this account has made too many changes today; try
  again later` (§7.9). The route table lists the new node API call `POST /api/v1/node/rename`
  (03).
- **Listener.** A full pool makes room by allocation first; the node pool is also bounded per
  owner, judged again every 30 s and cut on a stalled write; an HTTP/1.x request answered
  before its body was read has 2 s for the rest of it (§8.5).

v0.5.16 itself (punch calls, 07) changes nothing in this chapter; everything above is in
v0.5.15 too, and all of it but the node rename was on the coordinator from round 9.

This document specifies:

1. **Device-code enrollment** of a node (`subspace up`) and of a relay (`relay enroll`):
   key generation, `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll`, the coordinator
   fingerprint, the result and what the enrolling party stores.
2. **The approval flow on the coordinator** (the `master` binary): the device page where the
   user **types** the code, the code lookup, sign-in, the key touch bound to that one request,
   node creation side effects (owner, IP, name, certificate), relay-tranche specifics.
3. **The coordinator's human-facing web surface**: WebAuthn registration/sign-in ceremonies,
   key kinds and the attestation policy, registration links, sessions and cookies, CSRF
   defence, per-address and per-user rate limits, listener limits, security headers, and
   **every web route**. A from-scratch coordinator MUST offer this surface, because the CLI
   output of clients and relays sends humans to it (`/device`), and because the browser script
   (`/static/app.js`) relies on the JSON API exactly as described.

Paths are relative to the upstream repository root. Placeholders `control_host`,
`webauthn_rp_id`, `mesh_domain` are the deployment variables of `00-overview.md` (spec §0).
Examples use `control.example.net` as `control_host` and `mesh.example.net` as `mesh_domain`.

Related documents: the sx1 crypto suite and the keyx static key are in `06-suite-and-keyx.md`
(06 §2); certificate profiles and the node/relay intermediate CAs are in `01-pki.md`; every
other node API endpoint is in `03-node-api.md`; relay configuration after enrollment is in
`08-relay-coordinator.md`; SSH touch approval (`/ssh-approve`) in `09-ssh.md`; the gate's
authorize flow (`/midway/authorize`; `/zp/authorize` through v0.6.0-next) in
`11-midway.md`; CLI text and state files in `12-local-interfaces.md`; the store schema, roles
and host commands in `13-coordinator-internals.md`.

**No compatibility with v0.5.14 and earlier.** v0.5.15 and later are releases of the new
network that the v0.6.0-next contract first described; upstream's version numbers run on from
v0.5.14, the network does not. (Where this chapter says "v0.5.x" of a client, relay or state
file, it means v0.5.14 or earlier.) A client or relay of v0.5.14 or earlier can't
enroll with it: its `mlkem_static_pubkey` is a 1184-byte ML-KEM-768 key, which `enroll/start`
refuses with 400 `bad static KEM public key` (§3.4 rule 4). Had it got further, it would pin a
2727-byte sx1 `coordinator_key` (§4.2) that its Ed25519 map verification can't use, and dial
the coordinator's mesh TLS name as `hyperspace.<mesh_domain>` rather than
`master.<mesh_domain>` (§4.3). Its state file has no `kem_key`, so a v0.6.0 client that
finds one discards it and enrolls afresh (§2). Browser pages of the old coordinator are not
compatible either: approvals and key changes now need a touch bound to the act (§5.2, §6.11).

**Within the new network** every enrollment message of this chapter is the one v0.6.0-next
specified: a client or relay built to the v0.6.0-next contract (or from upstream `fded081` or
`2b5e305`) enrolls with a v0.6.0 coordinator, and a v0.6.0 client or relay with a
coordinator of those commits. What such a client newly meets at a v0.6.0 coordinator is a
refused name (§3.4 rule 2, §5.3 rule 4), a 429 on a poll (§4.4), the changed room-making of §3.5 and
the limits of §8.5 on its connection, which it stays within; what
changed for browsers is in §6.12, §7.4, §7.8 and §7.9.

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
                                       ◀─── POST /api/device/approve/begin {code} ───
                                       ───▶ challenge bound to code + device key ───▶ touch key (WebAuthn get)
                                       ◀─── POST /api/device/approve {code, ceremony, credential}
                                       verify the bound assertion, create node,
                                       allocate IP, issue cert
 POST /api/v1/enroll/poll   ───────▶   200 EnrollResult (exactly once)
 check fingerprint and that the certificate is for its own key; store cert chain, root,
 coordinator key; start syncing (03/04)
```

Enrollment endpoints are **unauthenticated** at the HTTP layer (no client certificate needed)
and are the only node API calls an enrolling party makes under the coordinator's public WebPKI
certificate for `control_host` (enrolled nodes use the pinned mesh root, 03 §2.1). They are
protected by the identity-key proof of possession (§3.3), by a per-address and per-network
rate limit on starts (§3.6) and on polls (§4.4), by bounds on their bodies (§3.1), by caps on
the requests that wait (§3.5), by a refusal of requests that carry
another site's `Origin` (§3.4), and by a human typing the user code from the device's screen and
approving it with a security-key touch whose challenge commits to that request (§5.2).

---

## 2. Keys the enrolling party generates (normative)

Every enrollment carries three public keys. The private halves never leave the machine.

| Key | Algorithm | Wire form in `EnrollStart` | Node (client) keeps | Relay keeps |
|---|---|---|---|---|
| WireGuard static key | X25519 (Curve25519), private key clamped as in wg(8) | `wg_pubkey`: 32-byte raw public key | yes (`wg_private`, 32 bytes) | **no** (throwaway) |
| keyx static key | sx1 hybrid KEM: ML-KEM-1024 + ECDH P-521 (06 §2.4) | `mlkem_static_pubkey`: **1701-byte** encapsulation key, **untagged** = ML-KEM-1024 encapsulation key (1568) ‖ P-521 uncompressed point `0x04‖X‖Y` (133) | yes, as the 130-byte decapsulation key `kem_key` = ML-KEM-1024 seed `(d‖z)` (64) ‖ P-521 scalar (66, big-endian) | **no** (throwaway) |
| Identity key | ECDSA P-256 | `identity_key`: PKIX `SubjectPublicKeyInfo` DER (91 bytes for an uncompressed P-256 point) | yes, PKCS#8 DER | yes, PKCS#8 DER |

The JSON field keeps its old name `mlkem_static_pubkey` (`core/api/api.go:70`) although the value
is now an sx1 KEM key; the store checks its length as `model.KEMPublicKeySize = 1568 + 133`
(`core/model/model.go:539-542,563-564`). The keyx exchange that uses it is specified in 06.

Requirements:

- A client MUST generate all three keys freshly for each new enrollment and MUST NOT reuse key
  material from a previous enrollment (spec §3c; `client/state/state.go:132-159`). The coordinator
  enforces uniqueness of `wg_pubkey` across all nodes (store unique index
  `master/db/db.go:572-577`) and of `mlkem_static_pubkey` at approval: an approval with either
  key already on file fails (§5.3 rule 4a, §5.5).
- The identity key MUST be ECDSA on P-256. The coordinator rejects any other key type or curve
  (`master/coord/enroll.go:240-247`). It becomes the subject key of the node certificate (mTLS to
  the coordinator, relays and peers; `01-pki.md`).
- The keyx static key MUST be one the coordinator's parser accepts (§3.4 rule 4): the first 1568
  bytes an ML-KEM-1024 encapsulation key that passes the FIPS 203 modulus check, the last 133 an
  uncompressed P-521 point on the curve (not the identity). A client generates it with the sx1
  KEM's key generation (06 §2.4; `core/keyx/keyx.go:134-171`).
- A relay is not a mesh peer but `EnrollStart` requires both peer keys, so a relay MUST send
  well-formed but **throwaway** X25519 and keyx public keys and discard the private halves
  (`relay/cmd/relay/main.go:130-143`). Both must parse (§3.4) and be unused (§5.3), so a relay
  MUST generate a real key pair of each kind, fresh each time. The v0.6.0 relay makes its
  keyx key with `keyx.GenerateStatic` and an all-zero WireGuard key, which does not enter the
  public value.

Informative (v0.6.0 client): keys are created when the state file does not exist yet, and
when an existing state file has no (or an empty) `kem_key`, i.e. one written by a v0.5.x client
(its key field was `mlkem_seed`): that state is `Reset` and its `server` cleared, so the node is
unenrolled with fresh keys and must run `subspace up --server … --tranche …` again
(`client/state/state.go:102-151`). `subspace logout` calls `Reset`, which keeps only `server`,
`ca_file` and `ssh_server_off` and regenerates all three keys (`client/state/state.go:153-159`;
`ssh_server_unguarded`, `exit_node` and `exit_hold` are not kept). A failed, denied or expired enrollment
does **not** reset keys: the next `subspace up` re-sends the same (never-enrolled) keys, with a
new signature (so it replaces the request those keys still have waiting rather than getting
409, §3.4 rule 9). `subspace logout` while a request waits for approval ends that wait (§4.1):
the request carries the keys that `logout` discards.

---

## 3. `POST /api/v1/enroll/start`

Source: `core/api/api.go:34-97`, `master/coord/nodeapi.go:116-149`, `master/coord/enroll.go:193-478`,
`master/coord/limits.go:318-409`.

### 3.1 Transport

- HTTPS to `https://control_host` with the TLS SNI `control_host`, authenticated by the public
  WebPKI certificate (`01-pki.md`): at first contact nothing is pinned yet. System roots plus an
  optional extra CA file (`--ca`). This is the only use of the public certificate and of `--ca`
  by a node or relay; after enrollment they dial the coordinator under its mesh name
  `master.<mesh_domain>` and trust only the pinned root (03 §2.1).
- **TLS 1.3.** The coordinator's HTTPS listener accepts TLS 1.3 only
  (`master/cmd/master/listen.go:192-197`); an enrolling party MUST offer TLS 1.3. The
  first-contact transports of the client and, since v0.5.21, of the relay require it
  (`client/control/control.go:106-122`, `relay/coordclient/coordclient.go:60-83`).
- No client certificate. The coordinator's TLS listener requests a client certificate and, when
  one is presented, requires it to chain to the mesh root (`master/coord/renew.go:68-95`): a
  client that presents a certificate that does not verify against the mesh root fails the
  handshake, so an enrolling party MUST NOT present one.
- Enrollment is never refused for its SNI: `master serve -node-api-mesh-only` restricts only
  `/api/v1/node/*` and `/api/v1/relay/sync` to the mesh name (03 §2.1,
  `master/coord/meshtls.go:86-109`).
- **Socket (client, informative).** The v0.6.0 client dials with a socket option that pins
  it to the physical interface (`bypass.Control`, `client/control/control.go:143-146`), so that its
  control traffic never enters the tunnel once an exit node is chosen, and while that is so it
  resolves the coordinator's name outside the tunnel too (`bypass.DialContext`; 05 §12); before
  enrollment there is no tunnel and it makes no difference.
- Request: `Content-Type: application/json` (not checked), body ≤ **16 KiB**
  (`enrollStartBody`, `master/coord/nodeapi.go:76-84,129`; an `EnrollStart` is about 2.8 KiB, most
  of it the keyx key). A body over the bound is **refused**: the read fails and the request is
  answered 400 `malformed request`, with nothing of the body parsed
  (`http.MaxBytesReader`, `core/ratelimit/body.go:19-55`). The bound of `enroll/poll` is 4 KiB
  (§4). Every other node API body keeps the bound of 1 MiB (`api.MaxRequestBody`) and is
  likewise refused over it (03). (Through `2b5e305` both enrollment calls took 1 MiB, and a
  longer body was cut off at the bound and then failed to parse: the same 400 for the caller.)
- **Body deadline.** The whole body MUST arrive within **15 s** of the handler starting to read
  it; otherwise the read fails and the request is answered 400 `malformed request`
  (`master/coord/nodeapi.go:74,94-108`). This holds for every node API body, `enroll/poll`
  included.
- **Connection limits (informative defaults).** An enrolling party shows no client certificate,
  so its connection is *anonymous* once it has made its first request (§8.5): at most 8 from one
  client address (16 per IPv6 /56, 32 per IPv6 /48 or IPv4 /24) and 1024 in all, closed after
  15 s idle, at its first idle moment after 60 s, after 5 min whatever it is doing, and when
  one write of a response makes no progress for 15 s. New connections from one address are
  rate limited (a burst of 64, then one per 125 ms). A newcomer over a limit displaces the
  connection of its address (or of the pool) that has been idle longest. **Since v0.5.22** one HTTP/2
  connection of this kind carries at most 4 concurrent requests (32 before), a request's headers are at
  most 16 KiB (64 KiB before), and requests from one address that come faster than 100 at once and 20 a
  second are answered half a second later (§8.5). An enrolling party sends one request at a time, a few
  hundred bytes of headers with it, and polls every 3 s: it meets none of these. On HTTP/1.x, a request
  that the coordinator answers before it has read the body (the 403 and 429 of §3.4, the 429 of §4.4) must have the rest of
  its body there within 2 s, or the answer comes with `Connection: close` (§8.5); a client that
  sends its body with its headers never notices. An enrolling party MUST treat a connection
  closed at any point as transient and repeat its request (start or poll) on a new connection.
- The coordinator decodes with Go `encoding/json` `Unmarshal`: **unknown fields are ignored**,
  key matching is case-insensitive, `[]byte` fields are standard base64 **with** padding.

### 3.2 Request body `EnrollStart`

| JSON name | Type | Encoding | Required | Meaning / validation |
|---|---|---|---|---|
| `name` | string | — | yes | Node name. MUST be a valid label: 1–63 bytes of `a-z`, `0-9`, `-`, no leading/trailing `-`, and not one of the reserved labels `www api relay _acme-challenge _midway master subspace midway localhost` (case-insensitive) (`core/validate/validate.go:16-94`; **since v0.6.0-next:** `midway` is reserved and `zeropoint` no longer is, 00 §5.2). Also not one of the names reserved for nodes, nor (**new**, unless `tranche` is `relay`) the name of a top-level domain (§3.4 rule 2); and, checked at approval, not a tranche's name, not one another owner's node had until less than 24 hours ago, and (**new in v0.5.19**) not one that would answer for the short name of an operator-defined DNS record (§5.3 rule 4). |
| `tranche` | string | — | yes | Tranche **name** (not id). MUST be `relay` or a valid label (the rule of `name`); whether it exists is checked only at approval time (§3.4, §5.3). Relays always send `relay`. |
| `os` | string | — | **yes** | Go `runtime.GOOS` (`linux`, `darwin`, …). MUST be 1–16 bytes of `a-z`, `0-9`, `_` (§3.4). Shown on the approval page and stored. |
| `arch` | string | — | **yes** | Go `runtime.GOARCH` (`amd64`, `arm64`, …). Same rule as `os`. |
| `client_version` | string | — | no | Build version string of the sender (`core.Version`; see `10-release-and-update.md`). Empty, or 1–64 bytes that are, after ASCII lower-casing, `a-z`, `0-9`, `.`, `-`, `+`, `_` (§3.4). Stored on the node as sent. A release build reports its tag with the leading `v`, here `v0.6.0` (`scripts/publish.sh:169-173,602-618` hands the tag to `scripts/release.sh:171,189-191`, run in the build image or natively, which links it into `core.Version`); a build made by `scripts/deploy-next.sh` reports `git describe --tags --always --dirty` (`scripts/deploy-next.sh:89`), which is `v0.6.0` at the tagged commit and e.g. `v0.6.0-3-g0123abc` past it; a build with nothing linked in reports `dev`. All of these pass. |
| `datapath` | string | — | see note | Client: `kernel` (Linux) or `userspace` (macOS; Linux with `-userspace`; or, unless `-kernel`, Linux whose state holds a chosen exit node with `exit_hold` (05 §12) and Linux **behind NAT**, i.e. no global unicast non-private address on any interface) (`client/daemon/daemon.go:1321-1324,1954-1983`). Relay: `relay`. MUST be one of `""`, `kernel`, `userspace`, `relay` at start (§3.4); at approval a non-relay node's datapath MUST be `""`, `kernel` or `userspace` or the store rejects it (`core/model/model.go:573-577`); for relay-tranche nodes the coordinator stores `""`. |
| `wg_pubkey` | bytes | std base64, padded | yes | Exactly 32 bytes. |
| `mlkem_static_pubkey` | bytes | std base64, padded | yes | The keyx static public key (§2): exactly **1701** bytes (`model.KEMPublicKeySize`, 2268 base64 characters, no padding needed), untagged, and it MUST parse as an sx1 KEM encapsulation key (§3.4 rule 4). |
| `identity_key` | bytes | std base64, padded | yes | PKIX DER of an ECDSA P-256 public key. |
| `sig` | bytes | std base64, padded | yes | ASN.1 DER ECDSA signature (`SEQUENCE{r,s}`) by the identity key over `SHA-256(SigningBytes)` (§3.3). |

All fields are always emitted by Go clients (no `omitempty`); a nil `[]byte` marshals as `null`.

### 3.3 Signing bytes (proof of possession) — normative

```
SigningBytes = "subspace-enroll-v1" || 0x00 || JSON(EnrollStart with sig = null)
Sig          = ECDSA-P256-Sign(identity_key, SHA-256(SigningBytes))     // ASN.1 DER
```

(`core/api/api.go:79-84`, `client/control/control.go:298-309`, `relay/coordclient/coordclient.go:191-201`.)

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
request** (`master/coord/enroll.go:248-251`), never over the raw request body.

**Interop note:** because the coordinator re-marshals the decoded struct, a non-Go client MUST
reproduce Go's canonical encoding byte for byte, including the HTML-safe escapes above and
`"sig":null`. Field values that Go would normalise on decode (invalid UTF-8 → U+FFFD,
non-canonical base64) change the recomputed bytes; a client SHOULD send only valid UTF-8 and
canonical padded base64. Fields the coordinator does not know are ignored on decode and are
therefore **not** covered by the signature.

#### Test vector (the `core/api` encoding at `3724ec6`; bytes and hash recomputed independently)

Identity private scalar `d = 0x0102…1f20` (bytes 1..32). Request fields: `name=laptop`,
`tranche=core`, `os=linux`, `arch=arm64`, `client_version=0.2.0`, `datapath=kernel`,
`wg_pubkey = 32×0x11`, `mlkem_static_pubkey = 1701×0x00` (the size of a keyx static key; 1701
zero bytes are **not** a valid key, so this request would fail §3.4 rule 4 after its signature
checks — the vector tests the encoding and the signature only).

- `identity_key` (PKIX DER, hex):
  `3059301306072a8648ce3d020106082a8648ce3d03010703420004515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354`
- SigningBytes (2631 bytes). Shown with `\0` for the NUL byte and the key value abbreviated —
  it is 2268 × `A` with no padding (1701 is a multiple of 3):
  ```
  subspace-enroll-v1\0{"name":"laptop","tranche":"core","os":"linux","arch":"arm64","client_version":"0.2.0","datapath":"kernel","wg_pubkey":"ERERERERERERERERERERERERERERERERERERERERERE=","mlkem_static_pubkey":"AAAA…AAA","identity_key":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUVw9brnjlrkE0/7Kf1T9zQzB6Ze/N13KUVrQpsO0A19FNr46UPMY+/mlR1kCoiFQK+8NV+CMU7LMClbxfZ+TVA==","sig":null}
  ```
- `SHA-256(SigningBytes)` = `362b233b99a1f14000ba9e86c5a1bf71a9b9ebd3f826c82e24f3d83df83c3e86`
- One valid signature (ECDSA is randomized; any valid signature is accepted):
  `3044022028d94e526a48dcffe8f61eed5df6c76fbfdcc55daab9090df537734d68e65c710220152aa18900b9edfd1a5f8070f16e6e02bccb593d7039fcc307e69c0c696a6ab3`
- Escaping check: `os = "a<b>&c"` followed by U+2028 encodes as `"os":"a\u003cb\u003e\u0026c\u2028"`.

(`SigningBytes` itself is unchanged since v0.2.0; only the size of the key value changed.) The
test vector's `client_version` `0.2.0` passes the version check of §3.4 (rule 3). The signature
does not cover anything the coordinator returns, in particular not the fingerprint of §3.7.

Negative vectors from `master/coord/coord_test.go:604-696`: an unsigned request is rejected; a
request signed and then modified (e.g. `name` changed) is rejected; a tranche that isn't a label
is rejected. An unknown tranche that is a label is not rejected at start
(`master/coord/coord_test.go:698-770`). Names (`core/validate/validate_test.go:136-162`,
`master/coord/enrollflood_test.go:312-326`): `web1`, `laptop`, `db`, `exit-1`, `com-1` and
`dev-1` are accepted; `com`, `dev`, `web`, `app`, `io`, `lan`, `internal`, `wpad`, `relay`,
`Web` and the empty name are refused; with `tranche` `relay`, `aws`, `com` and `relay1` are
accepted and `wpad`, `relay`, `localhost`, `a.b` and the empty name refused.

### 3.4 Coordinator validation order (normative)

Before anything else the coordinator MUST refuse a request that carries an `Origin` header
whose value is non-empty and not the coordinator's own origin (`"https://" + control_host`):
**403** `{"error":"enrollment can't be started from another site's page"}`, body not read, no
rate-limit token taken (`master/coord/nodeapi.go:116-124`). A request without `Origin`
(every device) passes. It then applies the per-address rate limit of §3.6 (**429**, body not
read). It then MUST reject (HTTP 400, §3.8) a request when, checked in this order
(`master/coord/nodeapi.go:125-149`, `master/coord/enroll.go:219-263`):

1. body is not valid JSON, or did not arrive within 15 s (§3.1) → `"malformed request"`;
2. `name` is not a valid label (§3.2) → `name "<n>": …` messages from `validate.Label`; or
   it is one of the names reserved for nodes, `wpad`, `isatap`, `autodiscover`,
   `autoconfig`, `local`, `localdomain`, `broadcasthost`, `ip6-localhost`, `ip6-loopback`,
   `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters` (exact, after the label check) →
   `name "<n>" is reserved for nodes`; or, **unless the request's `tranche` is exactly
   `relay`**, it is the name of a top-level domain (below) → `name "<n>" is a top-level
   domain, and names under it would lead to this node: pick another, such as <n>-1`
   (`validate.NodeName`, `validate.RelayNodeName`, `core/validate/validate.go:23-62`;
   `master/coord/enroll.go:220-228`);
3. platform (`checkPlatform`, `master/coord/enroll.go:160-207`):
   - `os` or `arch` empty, longer than 16 bytes, or containing a byte other than `a-z`, `0-9`,
     `_` → `"bad os or arch"`;
   - `datapath` not one of `""`, `kernel`, `userspace`, `relay` → `"bad datapath"`;
   - `client_version` non-empty and, after ASCII lower-casing, longer than 64 bytes or containing
     a byte other than `a-z`, `0-9`, `.`, `-`, `+`, `_` → `"bad client version"`;
4. `len(wg_pubkey) != 32` → `"bad WireGuard public key"`; `mlkem_static_pubkey` is not an sx1
   KEM encapsulation key (`keyx.ValidPublic`, `master/coord/enroll.go:232-239`,
   `core/keyx/keyx.go:167-171`, `core/crypto/suite/hybrid.go:179-192`) → `"bad static KEM public
   key"`. It is one exactly when it is 1701 bytes long, its first 1568 bytes are an ML-KEM-1024
   encapsulation key that Go's `mlkem.NewEncapsulationKey1024` accepts (all coefficients
   reduced mod q, the FIPS 203 input check), and its last 133 bytes are an uncompressed P-521
   point that Go's `ecdh.P521().NewPublicKey` accepts (prefix `0x04`, on the curve, not the
   point at infinity). There is no suite tag on this value.
5. `identity_key` is not PKIX DER → `"bad identity key"`;
6. it is not ECDSA P-256 → `"identity key must be ECDSA P-256"`;
7. the signature does not verify, or its `r` can't be read (`signatureR`: the DER must decode
   exactly, with no trailing bytes) → `"identity key proof-of-possession failed"`
   (`master/coord/enroll.go:248-255,360-370`);
8. `tranche` is neither `relay` nor a valid label (the rule of `name`) → `"bad tranche name"`.

**Top-level domain names (rule 2; new in round 9).** A node named like a top-level domain
would answer, through the search domains of the nodes that reach it, for every name under
that domain that failed to resolve as given (`x.com` tried again as
`x.com.<tranche>.<mesh_domain>`; 04 §14, mesh DNS). The names refused are, compared in lower case
(`validate.IsTLD`, `core/validate/tld.go`):

- the DNS root zone's top-level domains as IANA publishes them
  (`https://data.iana.org/TLD/tlds-alpha-by-domain.txt`), of which v0.6.0 embeds version
  2026121000, 1435 names, `xn--` forms included (`core/validate/tlds.txt`); and
- `internal`, `lan`, `home`, `corp`, `intranet`, `private`, `local`, `localdomain`,
  `localhost`, `test`, `example`, `invalid`, `onion`, `alt`.

A name that only contains one (`com-1`, `dev-1`) is not refused. The rule is for **new**
names: a node enrolled under such a name before keeps it (the store checks a name only when
it is new, §5.3 rule 8). A relay has no name in the mesh's DNS, so a request for the relay
tranche is held to the label and reserved-name checks only (`aws` is a relay's name in
upstream's tests); the store applies the rule again at approval, by the tranche the node is
really created in (§5.3 rule 8). A coordinator MUST refuse such names for new non-relay
nodes and SHOULD keep its copy of the list current; which names a given coordinator refuses
therefore depends on its build, and an enrolling party MUST NOT take a name's acceptance by
one coordinator as acceptance by another. **Interop note:** the v0.6.0 client's default node
name is the host name's first label, lower-cased, with other characters turned into `-`
(`client/daemon/daemon.go:1380-1408`), and `subspace up` does not check it against the list:
on a host called `dev`, `home` or `lan` the start fails with this 400 until the user passes
`--name`. A client built to the v0.6.0-next contract sees the same 400 and reports it like
any other (§3.8).

After validation (`master/coord/enroll.go:265-349`):

9. **Replay (409).** A request whose identity key (by SHA-256 of `identity_key`) already has a
   pending request (waiting, being approved, approved or collected and not yet pruned) with the
   same signature `r` value (the ECDSA `r`, so `(r, s)` and `(r, n−s)` count as the same
   signature) → **409** `{"error":"this enrollment request was sent already"}`. A request with
   the same identity key and a *new* signature replaces that key's request that still waits for
   approval (the old code stops working; an approved one is kept until collected or pruned),
   **provided the new start is accepted**: a start that goes on to be refused with 503 (§3.5)
   replaces nothing, and the device's earlier request and code stay as they were (new in
   round 9; through `2b5e305` the earlier request was gone even then).
   A device that starts over MUST therefore sign anew (ECDSA's random nonce does that; a
   deterministic-nonce signer MUST vary the signed bytes, which it can't for an identical
   request, so it MUST NOT repeat an identical `start` while the first one waits).
10. **Pending caps (503).** See §3.5.

**No tranche enumeration (security).** A coordinator MUST NOT answer `enroll/start` differently
for a tranche that exists and a well-formed name that doesn't: a request for an unknown tranche
is accepted and fails only at approval (§5.3). Enrolling parties MUST NOT rely on
`enroll/start` to detect a mistyped tranche.

The coordinator does **not** check at start time whether the tranche exists, whether the name is
free, a tranche's or a DNS record's (its short name included), whether the WireGuard and keyx keys are unique, or who may enroll into
the tranche; those are approval-time checks (§5).

**Interop note:** a client that sends an empty or upper-case `os`/`arch` (e.g. `Linux`) is
refused with 400 `bad os or arch`. Go clients send `GOOS`/`GOARCH`, which pass; a gomobile
client on Android reports `GOOS` `android` and e.g. `arm64`, which pass too.

### 3.5 Codes and lifetimes

| Item | Format | Lifetime / notes |
|---|---|---|
| `device_code` | 32 random bytes, base64url **without** padding (43 chars) | Secret bearer token for polling. |
| `user_code` | `XXXX-XXXX`: 8 characters from `BCDFGHJKLMNPQRSTVWXZ` (20 consonants, no vowels/look-alikes), hyphen after the 4th | Shown to the human, who types it on the device page (§5.1). The coordinator picks each character as `random_byte mod 20` (`master/coord/enroll.go:143-158`); uniqueness among pending codes is not enforced (informative). |
| `expires_at` | RFC 3339 time | `created + 10 min` (`EnrollTTL`). |
| `interval` | integer seconds | Always `3` (`enrollPollEvery`). |
| `verification_url` | string | `"https://" + control_host + "/device"` — **without** the code (`master/coord/enroll.go:355`; the prefix is the coordinator's origin, so `-dev` mode gives `http://localhost:PORT/device`). |
| `fingerprint` | string, omitempty | Coordinator fingerprint (§3.7), always present. Clients and relays refuse to enroll without it (§3.7). |

User-code input normalisation (lookup, approve-begin, approve and deny API;
`master/coord/enroll.go:209-215`): trim surrounding whitespace, remove every ASCII space, upper-case;
if the result is exactly 8 characters with no `-`, insert `-` after the 4th. So `wdjb mjht`,
`WDJBMJHT` and `WDJB-MJHT` are the same code.

Pending requests live **in coordinator memory only**: a coordinator restart forgets them (later
polls get 410). Each request is counted under three keys of the requesting address (the host
part of `RemoteAddr`, IPv4-mapped IPv6 unmapped, and a 6to4 address `2002:AABB:CCDD::/48` or a
NAT64 address `64:ff9b::AABB:CCDD` taken as the IPv4 address `AA.BB.CC.DD` it carries;
`core/ratelimit/ratelimit.go:99-178`):

| Key | IPv4 | IPv6 | Cap on waiting requests |
|---|---|---|---|
| *address* (`host`, first of `ClientPrefixes`) | the address | its /64 | **10** (`maxPendingPerHost`) |
| *network* (`net`, last of `ClientPrefixes`) | its /24 | its /48 | **40** (`maxPendingPerNet`) |
| *allocation* (`wide`, `WideKey`) | its /16 | its /32 | **160** (`maxPendingPerWide = 4 × 40`) |
| the whole table | | | **1000** entries of any state (`maxPendingEnroll`) |

The caps on address, network and allocation count only entries still **waiting** (not being
approved, not approved, not collected). On every `start` the table is pruned (step 1), rule 9
of §3.4 is applied (which may take this identity key's waiting request out), and then, before
the new entry is added (`master/coord/enroll.go:265-478`):

1. entries are pruned when collected (§4) and past `expires_at`, or, unless an approval is
   being committed for them, past `expires_at + 10 min`;
2. **address cap:** if the address holds 10 waiting entries, its oldest waiting entry that was
   created at least **2 minutes** ago (`enrollGrace`; someone may be typing its code) is
   dropped; if none is that old, the start is refused (503). The counts are then taken again;
3. **network cap:** the same at 40 for the network;
4. **allocation cap:** if the allocation holds 160 waiting entries, one of the allocation's
   waiting entries that *gives way* to the newcomer is dropped; if none does, the start is
   refused (503). Whether an entry gives way (`yields`) is decided by the counts of waiting
   entries at the widest key where it and the newcomer differ (within one allocation: the
   network, else the address): at any age when the newcomer's count plus one (itself) is
   **less** than the entry's count; once the entry is at least 2 minutes old, also when the
   newcomer's count plus one **equals** it; an entry that shares every key with the newcomer
   gives way only once it is 2 minutes old. Of the entries that give way, the one dropped is
   the one whose allocation holds the most waiting entries, then whose network does, then
   whose address does, then the oldest (`roomFor`, `before`,
   `master/coord/enroll.go:405-466`);
5. **table cap:** at 1000 entries in all, the oldest *collected* entry is dropped; failing
   that, a waiting entry that gives way to the newcomer by the rule of step 4, taken over
   every waiting entry and all three keys (allocation, then network, then address) with the
   counts taken again, the first in the same order; if none gives way, the start is refused
   (503).

**Age alone makes room for nobody who would hold more (changed in round 9).** Through
`2b5e305` steps 4 and 5 picked the most-represented entry first and tested only that one, and a
full table dropped its first-ranked entry of 2 minutes or older for any newcomer. Now every
waiting entry is tested, and an entry is never dropped for a newcomer whose own allocation
(or, inside one, network or address) would then hold more than the entry's does, however old
the entry is: a device may sign its request again as often as it likes, each new one replacing
its last (§3.4 rule 9), so a crowd's requests can all be young, and the old ones are other
people's.

**A refused start changes nothing (new in round 9).** What a start took out of the table at
an earlier step (its own device's earlier request under rule 9 of §3.4, an entry dropped at the
address or network cap) is put back when a later step refuses it.

If a cap is reached and nothing gives way, the start is refused with **503** and
`Retry-After: 30`, `{"error":"too many enrollment requests are waiting for approval; try again
in a minute"}`, and nothing is added or removed (`ErrEnrollBusy`,
`master/coord/nodeapi.go:135-139`). An
entry being approved, or approved and not yet collected, is never dropped.

**Interop note:** a flood of starts from one address, network or allocation gets 503 for up to
two minutes rather than pushing out other requests, and a newcomer from a less crowded network
(or allocation) can push out a young request of a crowded one. An enrolling party SHOULD wait
`Retry-After` and try again, or tell the user. (v0.5.11–v0.5.13 had no allocation cap and made
room in a full table only from requests at least 2 minutes old; the allocation cap and the
crowd-based choice came with v0.5.14 security round 8.)

A poll that observes denial or expiry deletes its entry; one that observes success keeps it,
without the result, marked collected (§4). A dropped entry answers later polls with 410
`unknown or expired code`, exactly like a pruned one.

**Interop note:** rule 1 prunes by age whatever the entry's state (except during an approval's
commit), so an approved entry whose device never polls is forgotten 10 minutes after
`expires_at`: the node exists on the coordinator, the device gets 410 (see §4 for the
recovery).

### 3.6 Rate limit on `enroll/start` (normative in effect)

`POST /api/v1/enroll/start` is rate limited per client address and per network, with token
buckets checked **before** the body is read (`master/coord/nodeapi.go:125-127`,
`master/coord/limits.go:318-409`, `core/ratelimit/ratelimit.go:163-229`):

- Keys: the client address of the TCP connection (`RemoteAddr`; IPv4-mapped IPv6 unmapped; a
  6to4 or NAT64 address counts as the IPv4 address it carries, §3.5). For IPv4 the address and
  its /24; for IPv6 its /64, /56 and /48. A start takes a token from every key and is allowed
  only if each has one (`ratelimit.Tiered`); if any is empty, none is taken.
- Buckets: per IPv4 address or IPv6 /64, burst **10**, one token per **20 s**, and a key not
  seen lately starts with **3** tokens; an IPv6 /56 gets twice all three (burst 20, one per
  10 s, start 6); an IPv6 /48 or IPv4 /24 four times (burst 40, one per 5 s, start 12). At most
  20 000 keys are tracked per prefix length (least recently used evicted; an evicted key starts
  again at the low value). In memory only: a restart resets every bucket.
- Refused: **429** with `Retry-After: <max(1, ceil(seconds until every key has a token))>` and
  `{"error":"too many requests; try again in <n>s"}` (`master/coord/limits.go:398-409`).

Enrolling parties SHOULD treat 429 (and the 503 of §3.5) as a transient failure. The
v0.6.0 client and relay make one `start` call (timeouts 15 s and 20 s) and report any
error without retrying (the user re-runs the command); the client's error carries the
`Retry-After` value (`client/control/control.go:163-201`) but `subspace up` does not wait on it.

### 3.7 Coordinator fingerprint (normative)

Source: `core/api/coordtls.go:188-258`.

(v0.5.18) Besides the approval page, the admin page and an enrolled node's `subspace status`,
the coordinator host itself gives the fingerprint: `master fingerprint` (12 §12.3.6). The
reference deployment's scripts read it there and enroll the relay and the gate host with
`--fingerprint`, so that those hosts' first contact does not rest on the web PKI's word for the
control host's name (08 §9, 11 §7.1). Nothing in the fingerprint or in the enrollment messages
changed.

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
coordinator identity key exactly as `EnrollResult.coordinator_key` carries it: the **tagged sx1
signature public key**, 2727 bytes = suite id `0x0001` (2 bytes, big-endian) ‖ P-521
uncompressed point (133) ‖ ML-DSA-87 public key (2592) (06 §2.1, §2.5; `master/ca/ca.go:231-246,433-436`).
The function is unchanged since v0.3.x; only the key it covers changed. Example form:
`DBC1-A469-2A4D-7CED-3CD9-B966-945F-1261`.

- A coordinator MUST return `fingerprint` in every `EnrollStartResponse` and MUST show the same
  value on the approval page (§5.1).
- **A fingerprint is required (security).** An enrolling party MUST refuse to go on when the
  `EnrollStartResponse` carries no (or an empty) `fingerprint`: it MUST NOT show a code, poll or
  pin anything (`api.CheckShownFingerprint`, `core/api/coordtls.go:188-207`; client
  `client/daemon/daemon.go:1337-1339`, relay `relay/cmd/relay/main.go:155-157`). The client and
  relay fail with `the coordinator sent no fingerprint to compare with the approval page: not
  enrolling`.
- **Expected fingerprint.** `subspace up --fingerprint FP` and `relay enroll --fingerprint FP`
  name the coordinator to enroll with. When one is given, the enrolling party MUST compare it
  with the `fingerprint` of the `EnrollStartResponse` and refuse on a mismatch, before showing a
  code: `the coordinator's fingerprint is <shown>, not the expected <FP>: not enrolling`. Both
  sides of the comparison are normalised first (`NormalizeFingerprint`,
  `core/api/coordtls.go:222-232`): upper-cased, and every character other than `0-9A-F`
  removed, so separators and case don't matter. The client (CLI and daemon) refuses a
  `--fingerprint` that was given but has no hex digit in it (e.g. an unset shell variable)
  rather than treat it as absent (`client/daemon/socket.go:218-232`; 12); `relay enroll` treats
  an empty value as none given.
- An enrolling party SHOULD print the fingerprint next to the user code (the client and relay
  do) and MUST NOT pin a result whose `CoordinatorFingerprint(root_ca, coordinator_key)`
  differs from the `fingerprint` it received at start (`api.CheckEnrollFingerprint`,
  `core/api/coordtls.go:209-220`): enrollment fails with `coordinator fingerprint changed during
  enrollment (shown <a>, got <b>): not pinning`. This comparison is of the exact strings.

Test vectors (the first two from the v0.5.0 `core/api` package, the third from the `2b5e305`
one; the function is the same at `3724ec6`, and all three were recomputed independently for
this contract):

| `root_der` (hex) | `coordinator_key` (hex) | Fingerprint |
|---|---|---|
| `300100` | `0102…1f20` (bytes 1..32) | `8C13-F220-E951-5865-662F-3C32-1760-6AFF` |
| empty | empty | `0BAF-33F5-B46C-D61E-FF67-807B-F622-78EB` |
| `300100` | `0001` followed by 2725 × `00` (2727 bytes, the length of a tagged sx1 key) | `DBC1-A469-2A4D-7CED-3CD9-B966-945F-1261` |

**Interop note:** both values travel over the same WebPKI-authenticated connection, so the
automatic check only catches a coordinator that changes its keys between start and poll; the
protection against a fake coordinator is the human comparing the device's printed value with
the approval page, which is served by the real coordinator.

### 3.8 Responses

| Status | Body | When |
|---|---|---|
| 200 | `EnrollStartResponse` | accepted |
| 400 | `{"error": "<message>"}` | any check of §3.4 failed (`malformed request` also for a body over 16 KiB or one that is late, §3.1) |
| 403 | `{"error":"enrollment can't be started from another site's page"}` | foreign `Origin` header (§3.4) |
| 429 | `{"error":"too many requests; try again in <n>s"}`, `Retry-After` | rate limit (§3.6) |
| 409 | `{"error":"this enrollment request was sent already"}` | the same signed request again (same identity key and signature `r`) while the first is held (§3.4 rule 9; `master/coord/nodeapi.go:140-143`) |
| 503 | `{"error":"too many enrollment requests are waiting for approval; try again in a minute"}`, `Retry-After: 30` | a pending cap reached with nothing it may drop (§3.5; `master/coord/nodeapi.go:135-139`) |
| 405 / 404 | Go mux plain text | wrong method / path |

**Never compressed (security).** The 200 answer carries the device code, which is all that is
needed to collect the result. A coordinator MUST NOT compress an answer of `enroll/start` or
`enroll/poll`, whatever `Accept-Encoding` the request sends; none carries a `Content-Encoding`
(`master/coord/gzip.go:16-23`, `master/coord/nodeapi.go:52-56,148,178`). This needs saying since
v0.5.19, whose coordinator does compress the large answers of other node API calls
([03 §5.9](03-node-api.md)). An enrolling party MAY send `Accept-Encoding: gzip` on every call, as
Go's HTTP client does by itself, and MUST be ready to read these two plain. *(Informative: the
pages and the JSON API of §8 are not compressed either.)*

`EnrollStartResponse` (`core/api/api.go:86-97`):

| JSON name | Type | Meaning |
|---|---|---|
| `device_code` | string | polling secret |
| `user_code` | string | e.g. `WDJB-MJHT` |
| `verification_url` | string | URL the human opens (§3.5) |
| `expires_at` | RFC 3339 | end of the approval window |
| `interval` | int | seconds between polls |
| `fingerprint` | string, omitempty | coordinator fingerprint (§3.7) |

```json
{"device_code":"q3Vd0pX…43 chars…","user_code":"WDJB-MJHT","verification_url":"https://control.example.net/device","expires_at":"2026-11-20T12:10:00.123456789Z","interval":3,"fingerprint":"DBC1-A469-2A4D-7CED-3CD9-B966-945F-1261"}
```

**Interop note:** clients print `verification_url` and the user code verbatim; the user opens
`/device` and types the printed code. The v0.6.0 client words it as "check the code
matches"; only `relay enroll` says "enter the code" (`client/cmd/subspace/main.go:274-277`;
12).

**Interop note:** `expires_at` is built from the coordinator's local clock without converting to
UTC (`c.Now()` = `time.Now`), so it carries the coordinator process's local UTC offset (e.g.
`+09:00`) if its time zone is not UTC. Parse any RFC 3339 offset, with or without fractional
seconds.

---

## 4. `POST /api/v1/enroll/poll`

Source: `master/coord/nodeapi.go:151-180`, `master/coord/enroll.go:733-757`,
`master/coord/limits.go:340-396`.

Request `EnrollPoll`: `{"device_code": "<device_code>"}`. Same transport rules as §3.1, with a
body bound of **4 KiB** (`enrollPollBody`, `master/coord/nodeapi.go:76-84,163`; a poll body is
under 100 bytes). The answers are never compressed (§3.8).

Coordinator logic (in this order) for the pending entry keyed by `device_code`:

| Condition | Status | Body | Entry |
|---|---|---|---|
| an `Origin` header other than the coordinator's own origin (**new in v0.6.0**; checked before the poll limit, `master/coord/nodeapi.go:151-157`) | **403** | `{"error":"an enrollment can't be followed from another site's page"}` | untouched |
| the client address is over its poll rate (§4.4; checked before the body is read) | **429** | `{"error":"too many requests; try again in <n>s"}`, with `Retry-After: <n>` | untouched |
| malformed JSON, a body over 4 KiB, or body not received within 15 s (§3.1) | 400 | `{"error":"malformed request"}` | — |
| no such entry (never existed, pruned or dropped (§3.5), coordinator restarted), or already delivered | **410** | `{"error":"unknown or expired code"}` | — |
| approved | **200** | `EnrollResult` | kept without the result, marked collected: delivered **exactly once** |
| an approval is being committed | **202** | `{"error":"waiting for approval"}` | kept |
| denied | **403** | `{"error":"enrollment was denied"}` | deleted |
| `now > expires_at` | **410** | `{"error":"enrollment request expired; run subspace up again"}` | deleted |
| otherwise | **202** | `{"error":"waiting for approval"}` | kept |
| any other error | 500 | `{"error": …}` | — (unused) |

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

- A client/relay MUST wait at least `interval` seconds between polls (first poll immediately) and MUST
  stop at `expires_at` (`client/control/control.go:320-365`,
  `client/daemon/daemon.go:1342-1346,1410-1452`). It SHOULD hold the number to a sane range: the v0.5.22
  client and relay wait at least 1 s and at most 60 s, whatever `interval` says (`PollEvery`,
  `core/api/api.go:99-103`; up to v0.5.21 there was no upper bound). A coordinator MUST NOT send an
  `interval` above 60 and count on it.
  `enroll/poll` is rate limited per client address (§4.4; it was not through `2b5e305`), far
  above what polling at `interval` takes.
- 202 → keep polling. 200 → done. 403, 410 or any other 4xx but 429 → stop and report. A redirect (3xx) is
  no answer to either call: since v0.5.22 the upstream client and relay don't follow one, and end the
  enrollment with it (`client/control/control.go:157-160,347-356`,
  `relay/coordclient/coordclient.go:121-123,223-228`; 03 §3). An enrolling party SHOULD do the same: a
  coordinator sends none here.
- **Retries (client; v0.5.13).** A poll that gets no HTTP answer (connection refused or reset,
  timeout, a coordinator restarting), or a **429** or **5xx**, is not the end of the request:
  a client SHOULD poll again, waiting longer each time. The v0.6.0 client waits
  `max(min(2 × previous wait, 30 s), interval, Retry-After)` (the previous wait starts at
  `interval` and goes back to it after a 202) and stops only at a definitive answer or at
  `expires_at` (`client/control/control.go:320-365`). `Retry-After` is read as delta-seconds or
  an HTTP date (RFC 9110 §10.2.3), ignored when absent, invalid, zero or in the past, and capped
  at 2 h (`client/control/control.go:166-201`). Giving up at the first transport error, as
  v0.5.12 clients did, can leave a node on the coordinator that no device holds the
  certificate of (the request is still approved afterwards).
- The relay polls at the plain interval, without reading `Retry-After`. **Since v0.6.0** it goes on through
  transport errors (no HTTP status), a 429 and any 5xx until the code expires, and stops only at another status
  (`relay/coordclient/coordclient.go:212-235`). Up to v0.5.22 it stopped at any status but 202, so one 429 from the
  poll limit of §4.4, or a coordinator that restarted behind a proxy, ended a relay's enrollment.
- On 200, the client or relay checks the result against the fingerprint received at start
  (§3.7) before storing anything.
- **One request at a time, bound to its keys (client).** A client MUST NOT store the result of
  a request whose keys it no longer holds. The v0.6.0 daemon keeps at most one enrollment
  waiting and drops it (the poll is cancelled; a result that still arrives is discarded and
  logged as a node to delete on the coordinator with `master node delete`) when
  (`client/daemon/daemon.go:1282-1307,1349-1357,1414-1424,1493-1527`):
  - `subspace logout` runs (it regenerates the keys, §2);
  - `subspace up` is given a server, CA file, tranche or name that differs from the waiting
    request's (the default name counts as given), or the waiting request has expired: a new
    request is started;
  - `subspace up` repeats the waiting request (same arguments, or none) with a `--fingerprint`
    that is not the one the coordinator sent for it: the up fails and nothing is started.

  An `up` that repeats the waiting request otherwise returns it unchanged (same code).

### 4.2 `EnrollResult` (200 body)

`core/api/api.go:110-118`, built at `master/coord/enroll.go:683-700`.

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `node_id` | string | 26-char lowercase base32 (no padding) of 16 random bytes (`master/db/db.go:403-409`) | Node id; also the certificate subject `serialNumber`. |
| `fqdn` | string | — | `<name>.<tranche>.<mesh_domain>`; for relays `<name>.relay.<mesh_domain>` (`master/coord/netmap.go:35-37`). |
| `cert_chain` | array of bytes | each std base64 DER | `[leaf, intermediate]`: node identity certificate (subject key = `identity_key`) and the tranche's (or relay) intermediate (`master/ca/ca.go:494-510`, `01-pki.md`). |
| `root_ca` | bytes | std base64 DER | Mesh root CA certificate. |
| `coordinator_key` | bytes | std base64, **2727 bytes** (3636 characters, no padding) | Coordinator ("master") identity public key, **suite-tagged** sx1 signature key: `0x0001` ‖ P-521 point (133) ‖ ML-DSA-87 public key (2592) (06 §2.5; `master/ca/ca.go:433-436`). It verifies signed network maps (context `"subspace netmap"`, `04-netmap-and-policy.md`, `core/api/api.go:286-322`). |
| `key_expires_at` | RFC 3339 (UTC, `Z`) | — | Node key expiry: approval time + 90 days for exposed tranches (the relay tranche is exposed), else + 180 days (`master/coord/netmap.go:575-582`). |

```json
{"node_id":"k5u3xq2v7m4b6n7p2r4t6w5y2a","fqdn":"laptop.core.mesh.example.net","cert_chain":["MIIC…","MIIB…"],"root_ca":"MIIB…","coordinator_key":"AAEEA…(3636 chars)","key_expires_at":"2027-05-19T12:04:31.512Z"}
```

### 4.3 What the enrolling party stores and MUST verify

Normative (pinning): the enrolling party MUST store `root_ca` and `coordinator_key` as its trust
anchors for this mesh and MUST NOT accept replacements of them except through a new enrollment.
The pins are trust-on-first-use, authenticated by the WebPKI TLS connection to `control_host`
and, where the human compared it, by the coordinator fingerprint (§3.7). `coordinator_key`
verifies signed network maps (`04`): it MUST be kept exactly as received (tagged), since map
verification parses the tag (`suite.ParsePublicKey`); `root_ca` verifies peers, relays, the
node's own chain (`01`, `07`) and **the coordinator itself** on every later node API connection
(03 §2.1). It MUST store `cert_chain` and use it with the identity private key as its mTLS
client certificate for all node endpoints (`03`).

A node or relay derives the coordinator's mesh TLS name from `root_ca`: the root MUST carry
exactly one non-empty permitted DNS name constraint (`mesh_domain`), and the name is
`master.<mesh_domain>` (`api.CoordinatorLabel = "master"`, `core/api/coordtls.go:31-48,164-186`). Every
root a subspace coordinator creates has this form (`01-pki.md`); a coordinator MUST NOT hand
out a root without it, or nodes fail every sync with `api: pinned root is not a subspace root
CA (no single permitted mesh domain)`. (New in round 9: before the client installs the
pinned root in the system trust store, `subspace trust install`, it holds the root to a
stricter form, `api.CheckMeshRoot`, `core/api/coordtls.go:50-162`: critical name constraints,
one permitted DNS domain that is the mesh domain of the node's own FQDN, and IP addresses
excluded or limited to private ranges; see 01 and 12. Nothing at enrollment applies it.)

**The certificate must be for the enrolling key.** A client MUST check, before saving
anything, that `cert_chain[0]` parses and that its public key is the identity key it holds
**now**; otherwise it MUST discard the result and stay unenrolled
(`client/daemon/daemon.go:1359-1378,1436-1442`; the v0.6.0 client reports `enrollment: the
node certificate is not for this node's key; have the node deleted on the coordinator (master
node delete) and run subspace up again`). The coordinator makes the matching check: it MUST
issue the certificate for the key that proved possession at start and refuses the approval if
the issued leaf carries any other key (`the issued certificate is not for the enrolling node's
key`, `master/coord/enroll.go:690-695`).

A client SHOULD also check before saving: `cert_chain` verifies to `root_ca`, its DNS SAN equals
`fqdn`, and `coordinator_key` parses as a tagged sx1 signature public key of 2727 bytes (06
§2.1, §2.5).

**Interop note (v0.6.0 behaviour):** apart from the fingerprint check and the key check
above, the client verifies none of this; it saves the fields as received and starts
(`client/daemon/daemon.go:1430-1451`); a `coordinator_key` that does not parse shows up only
when the first map fails to verify (`api: network map signature invalid`, 03/04). The relay
checks the fingerprint and that `cert_chain[0]` and `root_ca` parse
(`relay/cmd/relay/main.go:167-182`, `relay/state/state.go:63-141`). A coordinator MUST therefore
send a consistent result; a stricter client is compatible.

Informative storage: client `state.json` fields `node_id, fqdn, cert_chain, root_ca,
coordinator_key` (`client/state/state.go:63-67`), plus `enrolled=true, up=true`; relay
`identity.json` (`relay/state/state.go:36-48`). `key_expires_at` is not persisted by either.

### 4.4 Rate limit on `enroll/poll` (new in round 9; normative in effect)

`POST /api/v1/enroll/poll` is rate limited per client address and per network, with the keys
and the all-or-nothing rule of §3.6 (`ratelimit.Tiered`: the client address of the TCP
connection; for IPv4 the address and its /24; for IPv6 its /64, /56 and /48; a poll takes a
token from every key and is allowed only if each has one), and **before** the body is read
(`master/coord/nodeapi.go:151-161`, `master/coord/limits.go:340-396`):

- Buckets: per IPv4 address or IPv6 /64, burst **40**, one token per **125 ms** (8 a second),
  and a key not seen lately starts with **20** tokens; an IPv6 /56 gets twice all three (burst
  80, 16 a second, start 40); an IPv6 /48 or IPv4 /24 four times (burst 160, 32 a second, start
  80). At most 20 000 keys are tracked per prefix length (least recently used evicted). In
  memory only: a restart resets every bucket. The buckets are apart from those of
  `enroll/start`.
- Refused: **429** with `Retry-After: <max(1, ceil(seconds until every key has a token))>` and
  `{"error":"too many requests; try again in <n>s"}` (`master/coord/limits.go:387-409`). The
  poll is not looked at: no entry is collected, deleted or changed by a refused poll, and an
  approved result stays to be collected by the next one.

The limit is for callers that poll without an enrollment, not for devices. One device polls
once in `interval` (3 s); an address has at most 10 requests waiting and a network 40 (§3.5),
and a network's may all sit in one /56: 3.4 polls a second from an address where 8 are
allowed, 13.4 from a /56 or a network where 16 and 32 are. A coordinator that limits polls
MUST leave every request that may wait at an address room to poll at `interval`. An enrolling
party MUST NOT poll faster than `interval` (§4.1) and SHOULD treat a 429 as transient: wait
`Retry-After` and poll again, as the v0.6.0 client does. **Interop note:** the
relay up to v0.5.22, and any client that follows the 4xx rule of §4.1 without its 429 exception,
gives the request up at a 429 (the device then starts over); a coordinator of `2b5e305` or
earlier never answers a poll with 429.

---

## 5. Approval on the coordinator (normative)

Source: `master/coord/enroll.go:480-731`, `master/web/web.go:967-1080`,
`master/web/static/app.js:99-105,199-248`, `master/web/templates/device.html`.

### 5.1 Device page `GET /device` and code lookup

The approval link never carries the code that gets approved: the user MUST type the code shown
on the device being set up, so that a genuine approval link for somebody else's request,
forwarded to a victim, can't get that request approved (spec §3a; upstream finding #20).

`GET /device` (`master/web/web.go:969-981`):

- No valid session (§7) → `303 See Other` to `/?next=%2Fdevice`. Any query (for instance a
  `?code=` from an old bookmark) is **ignored** and not carried into `next`.
- Otherwise **200** HTML page (`device.html`): a `<form id="device-code">` with one text input
  for the code (`maxlength=12`), a hidden `<form id="device">` (carrying `data-username`) for the
  details, "Owner: <you>", and, when the coordinator fingerprint (§3.7) is known, the hint
  `The device also prints a coordinator fingerprint. It must be <fingerprint>; if it differs, the
  device is not talking to this coordinator: deny.` (`templates/fingerprint.html`). The page
  itself never shows a pending request; it renders even when none exists.

`POST /api/device/lookup` (JSON API rules of §7.4–7.5; `master/web/web.go:983-1011`). Request
`{"code": string}`. Checked in this order:

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| per-user limit on calls that commit nothing (§7.6 b) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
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
| `sameNetwork` | bool | `remote` and `browser` have the same address key (§3.5): equal IPv4 address, or same IPv6 /64 (a 6to4 or NAT64 address counting as the IPv4 address it carries) |

The coordinator's page shows these details and, when `sameNetwork` is false, the warning `This
request came from <remote>, but your browser is connecting from <browser>. That is expected only
if the device is on another network (a cloud server, for example). If you didn't just run
subspace up on a device yourself, deny it.` It then copies the canonical code into the
approve-begin, approve and deny calls.

**Interop note:** the lookup is a UI step. `/api/device/approve/begin`, `/api/device/approve`
and `/api/device/deny` accept a code directly and do not require a prior lookup, so the "typed
code" property holds only for the coordinator's own page; a replacement UI MUST NOT take the
code from the link either.

**Codes can't be guessed at speed (security).** Lookup, approve-begin, approve and deny each
reveal whether a code is pending, so a coordinator MUST rate limit all of them per signed-in
user (§7.6).

### 5.2 Approve: a touch bound to the request

**A session approves nothing (v0.5.14 security round 8, finding #210).** An approval MUST carry
a WebAuthn assertion made, by one of the approver's own keys, over a challenge that commits to
this one request; a session, however fresh, is not enough. (Until v0.5.13 a session less than
5 minutes old approved, so anyone holding the cookie in its first five minutes could enroll a
device of theirs as the user's.) The approval is a bound ceremony (§6.11) with

```
purpose = "enroll-approve"
binding = user_code (canonical, "XXXX-XXXX", ASCII) || 0x00 || SHA-256(identity_key)
```

where `identity_key` is the PKIX DER the device sent in `enroll/start`
(`master/coord/enroll.go:526-530`, `master/auth/auth.go:894-899`). A different request, even
with the same code, has a different binding. The coordinator's page does
(`master/web/static/app.js:99-105,225-239`):

1. `POST /api/device/approve/begin` `{"code": <canonical code from the lookup>}` →
   `{"ceremony": "<id>", "publicKey": RequestOptions}` (§6.3; the challenge is the bound
   challenge of §6.11, `allowCredentials` the user's active keys);
2. `navigator.credentials.get({publicKey})`;
3. `POST /api/device/approve` `{"code": <code>, "ceremony": "<id>", "credential":
   <assertion, §6.4>}`.

There is no sign-in step-up and no freshness requirement any more (`StepUpWindow` is kept only
to mark a session fresh on the account page, `master/auth/auth.go:37,861-862`).

`POST /api/device/approve/begin` (JSON API rules of §7.4–7.5; `master/web/web.go:1013-1032`,
`master/coord/enroll.go:532-551`). Request `{"code": string}`.

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| per-user limit on calls that commit nothing (§7.6 b) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
| malformed JSON | 400 | `{"error":"malformed JSON"}` |
| code neither pending nor approved (or being approved) by this user | 400 | `{"error":"this enrollment code is unknown or has expired"}` |
| too many ceremonies pending for this user (§6.2) | 429 | `{"error":"too many sign-in attempts are in progress; wait a minute and try again"}` |
| otherwise | 200 | `{"ceremony":"<22-char id>","publicKey":RequestOptions}` |

A code this user approved already gets a ceremony too (its binding is computed from the held
request), so that a page that lost the first answer can approve again.

`POST /api/device/approve` (JSON API rules of §7.4–7.5; `master/web/web.go:1034-1066`,
`master/coord/enroll.go:553-717`). Request `{"code": string, "ceremony": string, "credential":
AssertionResponse}` (the `ceremony` and `credential` members are `auth.Approval`,
`master/auth/auth.go:901-906`, embedded). Checked in this order:

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| per-user limit on calls that commit (§7.6 c) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
| malformed JSON | 400 | `{"error":"malformed JSON"}` |
| code not pending, and not approved or being approved by this user | 400 | `{"error":"this enrollment code is unknown or has expired"}` |
| this user's approval of the code is being committed | 400 | `{"error":"this enrollment is being approved; wait a moment"}` |
| the same user approving a code it approved already | 200 | the first approval's answer, see below (no assertion is checked) |
| *the request is now held (below)*; `ceremony` empty (a page from before round 8) | 400 | `{"error":"this page is out of date; reload it and try again"}` |
| ceremony unknown, expired, already used or of another purpose | 400 | `{"error":"the request expired; please try again"}` |
| ceremony started by another user, or for another request (binding differs) | 400 | `{"error":"this approval was made for another request; start it again"}` |
| undecodable assertion fields | 400 | `{"error":"bad request"}` |
| assertion fails (§6.6: unknown key, bad signature, removed key, another user's key, suspended user, …) | 403 | `{"error":"sign-in failed"}` |
| the key that signed is not a hardware key, the approver is a superadmin or admin and `hardware_keys` is `enforce` (§6.12) | 403 | `{"error":"this account signs in with hardware security keys of an approved model only, and this key is not one (synced passkeys, keys built into a phone or computer and other models are not accepted)"}` (changed in round 9: this case read `sign-in failed`, and applied only with attestation roots) |
| key flagged / classical key after the sunset | 403 | flagged or sunset message (§6.6, §6.7) |
| too many key uses (§6.6 step 6) | 429 | `{"error":"too many sign-ins and approvals in a short time; wait a minute and try again"}` |
| *the assertion is now verified and its use committed*; in the commit that would create the node, the approver or the key that touched no longer counts (below; **new in v0.5.19**) | 403 | `{"error":"sign-in failed"}` |
| any rule of §5.3 failed | 400 | `{"error":"<message from §5.3>"}`; a store constraint or CA failure reads `the coordinator could not complete this request; try again later`, and other store errors `this enrollment could not be approved; start it again on the device (subspace up), or ask an admin` (the detail goes to the log). An approver over the daily journal budget of §7.9 gets these two 400s as well, not that section's 429: the second text when it is the assertion's own commit that is refused, the first when it is the node's |
| success | 200 | `{"ok":true,"node":"<name>","ip":"<mesh IPv4>"}`; `ip` is `""` for a relay |

The bound ceremony is single use: it is spent by the attempt whatever its outcome (§6.2), and a
failed approval releases the request for another try with a new `approve/begin`. The assertion
is verified (and its use committed, audit action `auth.enroll-approve`) while the request is
held, before the node is created.

**The approver is asked for again at the commit (security; new in v0.5.19).** Between the commit
that records the assertion and the one that creates the node, another commit can suspend the
approver, reset their keys, or remove or flag the key that touched. The transaction that creates
the node therefore first reads the user and the key again, by the rule of §6.11 ("The act's own
commit"), and refuses with 403 `sign-in failed` if either no longer counts
(`master/coord/enroll.go:608-613`). Nothing is enrolled; the request goes on waiting, and may
still be approved by someone who can, until it expires. (Through v0.5.18 the node was created.)

**Approval is idempotent.** A second approve of a code by the user who approved it (a page that
sent it twice, or a lost answer) gets the same 200 answer for the same node, for as long as the
pending entry is kept (until it is pruned, §3.5, even after the device collected its result).
That answer is given before any assertion is looked at (`master/coord/enroll.go:558-572`).
While an approval is being committed the entry is held: it is not dropped, does not expire and
can't be approved by anyone else (others get "unknown or expired"), and the device's poll gets
202 (`master/coord/enroll.go:573-587,709-716`, `master/web/web.go:1048-1060`).

### 5.3 Approval rules and side effects

After the request is held and the bound assertion verified (§5.2), all in one store transaction
with audit action `node.enroll` and as actor the approval's `{user, approving credential, auth
class}` (`master/coord/enroll.go:588-717`). In order:

**One refusal for all these causes (security).** The approver is any signed-in user, so separate
answers for "no such tranche" and "name taken" would let one user list every tranche and node
name in the mesh. A coordinator MUST answer alike when (a) no tranche has the requested name,
(b) the approver may not enroll into it, (c) the name is held by a node the approver does
not own, or (d) no node has the name, but a new node may not take it because of a tranche, a DNS
record or the node that had it before (rule 4). The coordinator answers all of these (400) with

`this enrollment can't be approved: you may not enroll nodes into tranche "<t>", or the name
"<n>" is taken; pick another name (subspace up --name) or ask an admin`

(below: *the generic refusal*; `master/coord/enroll.go:601-607`). Which cause of (d) it was is
written to the coordinator's log only (`enrollment refused`, with the user, the name, the tranche
and why; `master/coord/enroll.go:648-650`).

1. **Pending code** lookup and the bound assertion (§5.2).
2. **Tranche** with the requested name must exist → else the generic refusal.
3. **Who may approve / owner.** Users have exactly one role, `superadmin`, `admin`, `user` or
   `service` (`core/model/model.go:31-38`; rules in `master/identity/identity.go`; 13). Service
   accounts never sign in (§6.6), so every approver is a person.
   - Relay tranche (`relay: true`, name `relay`): the approver MUST be an admin or above
     (`u.AtLeast(model.RoleAdmin)`: role `admin` or `superadmin`; `only admins may approve relay
     enrollments`). The owner is the service user **`svc-relay`**, created on demand (role
     `user`, status `active`, display name `relay service user (no sign-in)`, `enroll_tranches
     = [relay tranche id]`); if it exists without the relay tranche in `enroll_tranches`, the id
     is appended (`master/coord/relay.go:153-171`). `svc-relay` can never hold credentials
     (`master/db/db.go:517-520`), so it can never sign in.
   - Any other tranche: the tranche id MUST be in the approver's `enroll_tranches` → else the
     generic refusal. This applies to admins and superadmins too (no role bypasses it). The
     owner is the approver.
4. **Name collision:** if **any** node (any tranche, any status) already has `name`: when that
   node is owned by the approver → `a node named "<n>" already exists; pick another name
   (subspace up --name)`; otherwise → the generic refusal (for a relay enrollment the comparison
   is with the approving admin, not `svc-relay`; `master/coord/enroll.go:637-642`). A name that no
   node has gets the generic refusal as well when it is one of these
   (`master/coord/enroll.go:643-653`; `db.CheckNodeName`, `master/db/db.go:1257-1280`):
   - a **tranche's name** (any tranche, the relay tranche included);
   - the name of an **operator-defined DNS record** in the tranche's zone, that is, a record
     `<n>.<t>.<mesh_domain>` exists (through v0.5.18 this one was left to rule 8 and answered
     with its text);
   - **(new in v0.5.19)** a name that would **answer for the short name** of an operator-defined
     DNS record ("Names that answer for a record", below);
   - **(v0.5.18)** a name that a node of **another owner** than the enrollment's owner gave up in
     a rename, or was deleted under, less than 24 hours ago (`db.NameHeld`,
     `master/db/db.go:1215-1247`; [00 §5.2](00-overview.md)): the host that had it may still
     answer to it. The owner's own freed names can be taken at once.

   There is no automatic re-naming or replacement; re-enrolling a machine under its old name
   requires an admin to delete the old node first (`master node delete`,
   `master/hostctl/commands.go:306-331`).
4a. **Keys in use:** if any node (any tranche, any status) holds the request's WireGuard key or
   its keyx key → `this enrollment can't be approved: the device's WireGuard or ML-KEM key is
   another node's; the device must make new keys (subspace logout, then subspace up)` (the
   text still says "ML-KEM"; `master/coord/enroll.go:654-661,723-725`).
5. **IPv4 allocation** (non-relay only, `AllocIP4`, `master/coord/coord.go:527-595`): the
   **next** free host address after the tranche's `last_ip4` cursor, round robin (13 §13.10):
   never the network or broadcast (last) address nor any existing node's `mesh_ip4` (all
   tranches); the chosen address is written back to the tranche row as `last_ip4` in the same
   transaction. A recently deleted node's address is therefore not handed out again until the
   subnet wraps around. **New in round 9:** nor is an address handed out while it is *held*:
   for **24 hours** (`AddrHold` = the map lease, `api.NetMapLeaseValid`,
   `master/coord/coord.go:493-517`) after its node was deleted or was moved to another tranche
   (`master node demote`), whatever the cursor says, since peers may still hold a map, flows or
   rules that give the address to the old node (the hold is recorded as `held_ip4` in the
   deleted node's tombstone and in the moved node's own row; 13). None free → `tranche "<t>"
   has no free addresses`; none free but held ones → `tranche "<t>" has no free addresses: <n>
   given up in the last 24h0m0s are kept out of use (the first until <RFC 3339 UTC time>);
   wait, or use a tranche with room` (the approval is refused, never served from a held
   address); a subnet longer than
   /30 → `tranche "<t>" has no host addresses`. No IPv6 address is assigned at enrollment
   (`mesh_ip6` stays unset). Relay nodes get no mesh address at all.
6. **Node record** (`master/coord/enroll.go:668-682`): new id (§4.2); owner per rule 3; tranche;
   name; `mesh_ip4`; `os`, `arch`, `client_version` copied (as validated at start, §3.4);
   `datapath` copied (`""` for relays); `wg_pubkey`, `mlkem_static_pubkey` (the keyx key)
   copied; `key_expires_at` per §4.2; `status = active`; `created_at = now`;
   `enroll_credential_id = last_credential_id =` the credential **whose assertion approved
   the request** (the audit actor of §5.2), which need not be the key that signed the session
   in (**changed in round 9:** through `2b5e305` it was the session's credential);
   `last_credential_at = now`. No `exit_users` (13).
7. **Certificate:** `IssueNode` with identity `{node_id, owner id, tranche id}`, the FQDN of
   §4.2 and the request's identity public key, from the tranche's current intermediate (relay
   intermediate for relays); `node_cert_serial` = leaf serial in lowercase hex and
   `node_cert_not_after` = its NotAfter (`01-pki.md`, 13 §13.2.8). The leaf's key MUST be the
   request's identity key, else the approval fails (§4.3). The certificate is also entered in
   the node's list of issued certificates (serial, NotAfter; `master/coord/enroll.go:696-697`;
   03 §7, 13).
8. **Store constraints** then apply (`master/db/db.go:568-582,987-1082`): unique `name`,
   `mesh_ip4`, `wg_pubkey`; `mlkem_static_pubkey` exactly 1701 bytes; datapath ∈
   {`""`,`kernel`,`userspace`}; relay nodes owned by `svc-relay` and only they; the owner's
   `enroll_tranches` holds the tranche; **at most 100
   nodes per owner** (`model.MaxNodesPerUser`, `master/db/db.go:1034-1042`; `svc-relay` counts as
   one owner, so a mesh has at most 100 relays); and, for a new name, once more everything rule 4
   asks of it, and that it is not a name reserved for nodes nor, outside the relay tranche, a
   top-level domain's (§3.4 rule 2, judged here by the tranche the node is created in;
   `master/db/db.go:992-1009,1100-1126`).
   Violations abort with HTTP
   400 and the generic `the coordinator could not complete this request; try again later`; the
   store's message is only logged (`publicErr`, `master/coord/nodeapi.go:659-690`). (A name whose form is
   invalid fails at rule 4 already, with its own text.)
9. **Relay record:** for the relay tranche, a `relays` row `{node_id, status: disabled,
   created_at}` is inserted; the relay stays disabled until an admin configures it
   (`master relay set …`, `08-relay-coordinator.md`).
10. On commit, the `EnrollResult` is attached to the pending entry; the next poll returns it.

The coordinator does not re-check the proof of possession at approval (it was checked at start).
What the approver's touch commits to is the user code and the identity key of the request
(§5.2), not its name, tranche or other keys; those are what the lookup showed.

**Names that answer for a record (rule 4; security; new in v0.5.19).** An operator-defined DNS
record (13 §13.6.11) is reached by its short name through the nodes' search domains, which are the
zones of the tranches a node sees and then the mesh domain (04 §14); and a node answers, in its
own tranche's zone, for its name and for every name under it. A node `git` in tranche `edge` would
thus answer for `git` before the operator's record `git.<mesh_domain>` does, on every node that may
reach it. What a record is called is the operator's to say, so a coordinator MUST refuse such a
name to a new node, and to a node that is renamed (§7.8, 03 §12). A node in tranche `t` may not
newly be called `n` if this holds for any record (`hidesRecord`, `HiddenRecords`,
`master/db/db.go:1128-1185`):

1. The record's name lies under the mesh domain. Take it without `.<mesh_domain>`. (A record for
   a name elsewhere never counts.)
2. If what is left has two labels or more and the last one is the name of a tranche: when that
   tranche is `t` itself, the record doesn't count (its exact name is the second item of rule 4,
   and a record under a node's name is found before the node is asked); when it is another one,
   drop that label.
3. What is left equals `n` or ends in `.<n>`.

A record that answers with one node and nothing else (one node target, no address) doesn't count
for **that** node; a node being enrolled is no record's target yet, so this can matter at a rename
only. The relay tranche is exempt, since relays have no name in the mesh's DNS. Examples (all but
the fifth are in `master/coord/recordname_test.go`), with the tranches `core`, `cloud` and `edge`
and the mesh domain `mesh.example.net`:

| Record | Node name | Tranche | Answer |
|---|---|---|---|
| `git.mesh.example.net` | `git` | `edge` | refused |
| `wiki1.team-1.mesh.example.net` (`team-1` is no tranche) | `team-1` | `edge` | refused |
| `wiki1.team-1.mesh.example.net` | `wiki1` | `edge` | allowed |
| `nas.cloud.mesh.example.net` | `nas` | `edge` | refused |
| `nas.cloud.mesh.example.net` | `nas` | `cloud` | refused (the record has the node's FQDN) |
| `printer.lab.cloud.mesh.example.net` (`lab` is no tranche) | `lab` | `cloud` | allowed |
| `ads1.example.net` (not under the mesh domain) | `ads1` | `edge` | allowed |

The rule is for **new** names. A node that has such a name already, because the record came later
or the node is older than the rule, keeps it, a demotion included, and goes on
answering; `master dns set|add|remove` and `master status` then name the node to the operator (13).
An enrolling party learns nothing of the cause: its request stays pending, and the approval page
shows the generic refusal, which tells the user to pick another name.

### 5.4 Deny: `POST /api/device/deny`

Request `{"code": string}`; requires **any** valid session (no touch, no ownership or role
check); response always `200 {"ok":true}` when signed in, even for an unknown code
(`master/web/web.go:1068-1080`). A matching pending request is marked denied; the node's next poll
gets 403. 401 without a session. It takes a token from the user's limit on calls that commit
nothing (§7.6 b; 429 when empty).

### 5.5 Re-enrollment (normative summary)

- A node is never re-keyed in place: the store refuses changing `wg_pubkey`/`mlkem_static_pubkey`
  of an existing node (`master/db/db.go:1049-1052`). New keys = new enrollment = new node id.
- The client refuses `up` with a different `--server` while enrolled, and `up --fingerprint FP`
  when `FP` is not the fingerprint of the root and key it pinned (`already enrolled with the
  coordinator whose fingerprint is <pinned>, not <FP>; run subspace logout first`); to
  re-enroll the user runs `subspace logout` (fresh keys, §2) then `subspace up`
  (`client/daemon/daemon.go:1266-1281`). (Enrolling and `logout` need root on the node; 12.
  What the client does after a sync 401 is in 03.)
- A relay refuses `relay enroll` while `identity.json` exists (`relay/cmd/relay/main.go:116-121`).
- Name, WireGuard key and keyx key uniqueness (§5.3) apply across the whole mesh, including
  disabled and quarantined nodes. A client MUST generate fresh WireGuard and keyx keys for each
  new enrollment (§2); the coordinator refuses to approve reused ones.
- Nodes of the v0.5.x network can't be carried over: the new network has its own root, its own
  coordinator key and its own store, and a v0.5.x state file is reset on load (§2).

---

## 6. WebAuthn relying party (normative)

Source: `core/webauthn/webauthn.go` (moved from `server/webauthn`; unchanged since v0.5.0 but
for comments), `master/auth/auth.go`, `master/auth/ceremony.go`, `master/auth/bound.go`,
`master/auth/keys.go`, `master/identity/identity.go`, `master/cmd/master/attestation.go`,
`core/cbor/cbor.go`, `master/cmd/master/main.go:196,265-271,295-297,353-366`.

### 6.1 RP parameters

| Parameter | Value |
|---|---|
| RP ID | `webauthn_rp_id` (deployment variable; `control_host` equals it or is a subdomain of it — `core/validate/validate.go:172-175`) |
| RP name | `subspace` |
| Expected origin | exactly `"https://" + control_host` (no port, no trailing slash) |
| User verification | **required** (flag UV MUST be set) |
| Resident key | `preferred` |
| Attestation conveyance | `none`; `direct` when the coordinator runs with attestation roots (`-attestation-roots`, §6.12; `master/auth/auth.go:370-373`) |
| Authenticator attachment | not sent; `cross-platform` for an account that must register a hardware key (§6.3, §6.12; new in round 9) |
| Allowed algorithms | before the cutoff: EdDSA (`-8`, Ed25519) and ES256 (`-7`, P-256), offered in that order; after the cutoff: none (§6.7) |
| Challenge | 32 random bytes; ceremony timeout 300000 ms |

Dev mode (informative): `master serve -dev 127.0.0.1:PORT` serves plain HTTP with RP ID
`localhost` and origin `http://localhost:PORT`, and no node API (it needs TLS).

### 6.2 Ceremonies (server-side state)

Every `begin` creates an in-memory ceremony `{purpose, challenge, user id (register/addkey/bound),
link id (register), binding (bound)}` under a random id (16 bytes, base64url unpadded, 22
chars), valid 5 minutes (`master/auth/ceremony.go:136-150,299-392`). `purpose` is `register`,
`login`, `addkey`, or `bound:<act>` for an assertion that approves one named act (§6.11; the
acts are `ssh-approve` (09), `enroll-approve` (§5.2), `key-add` and `key-remove` (§7.7), and
`node-rename` (§7.8)). A
`finish` MUST present the id; the ceremony is
removed whether the attempt succeeds or not (single use). Unknown, wrong-purpose, expired or
dropped ceremonies fail with `the request expired; please try again` (400).

**The pending table is bounded per owner (security).** A coordinator MUST NOT let ceremony
starts by one party drop a ceremony that is younger than the time a person needs to answer,
unless whoever holds that ceremony holds more of the table than the starter would
(`master/auth/ceremony.go:13-132,231-380`):

| Started by | Counts against | Cap |
|---|---|---|
| a request without a session (`register/begin`, `login/begin`) | all session-less ceremonies together | 10 000 |
| | its client address (IPv4 address, or IPv6 /64) | 16 |
| | the network around it (IPv4 /24, or IPv6 /48) | 64 |
| | its allocation (IPv4 /16, or IPv6 /32; **new in round 9**) | 256 (`MaxPendingPerWide`) |
| a request with a session (`login/begin` from a signed-in browser, `keys/begin`, which starts two: the `addkey` registration and its `key-add` approval, and every bound ceremony) | that user | 8 |

Expired ceremonies are removed first. The caps are then looked at from the narrowest to the
widest (address, network, allocation, all; for a signed-in caller the user's alone), and the
**first** one that is reached decides which one ceremony makes room. If none may, the start
is refused with **429** `{"error":"too many sign-in attempts are in progress; wait a minute and
try again"}` and nothing is dropped.

- **Address, network, user:** the owner's **own oldest** ceremony, and only if it is at least
  **1 minute** old (`CeremonyGrace`).
- **Allocation (new in round 9):** a ceremony of the allocation that gives way to the
  newcomer, by the rule of the enrollment table (§3.5 step 4) with 1 minute in place of 2:
  decided by the counts of pending ceremonies at the widest key where the two differ (the
  network, else the address), a ceremony gives way at any age when the newcomer's count plus
  one is less than its own, from 1 minute old also when the two are equal, and to a newcomer
  from its own address only from 1 minute old. Of those that give way, the one whose network
  holds the most ceremonies goes, then whose address does, then the oldest.
- **All session-less ceremonies (changed in round 9; it was the oldest of them all, once a
  minute old):** a ceremony of the allocation that holds the most, when that is at least two
  more than the newcomer's allocation holds (picked inside it as above, at any age); failing
  that, and only if the oldest session-less ceremony is a minute old, one at least 1 minute old
  of an allocation that holds exactly one more than the newcomer's; failing that, one of the
  newcomer's own allocation that gives way as above.

Ceremonies started with
a session never count against, and are never dropped for, an address, an allocation or the
session-less total. The ceremony starts themselves are also rate limited (§7.6). Nothing of
this is visible to a browser but the 429, which is the same as before.

### 6.3 Option documents sent to the browser

All binary values in these documents are **base64url without padding**.

`publicKey` for registration (`CreationOptions`, `master/auth/auth.go:290-375`):

```json
{"challenge":"<32B b64url>","rp":{"id":"control.example.net","name":"subspace"},
 "user":{"id":"<b64url of the ASCII user id>","name":"alice","displayName":"Alice"},
 "pubKeyCredParams":[{"type":"public-key","alg":-8},{"type":"public-key","alg":-7}],
 "timeout":300000,
 "excludeCredentials":[{"type":"public-key","id":"<b64url credential id>"}],
 "authenticatorSelection":{"residentKey":"preferred","userVerification":"required"},
 "attestation":"none"}
```

- `attestation` is `"direct"` instead when attestation roots are configured (§6.12), whatever
  the user's role: a user's key that proves to be a hardware key is recorded as one.
- **New in round 9:** `authenticatorSelection` gains the member
  `"authenticatorAttachment":"cross-platform"` when the account is one the hardware-key rule
  would refuse a passkey of right now: its role is `superadmin` or `admin` **and**
  `hardware_keys` is `enforce` (§6.12). The browser then offers security keys and not the
  device's own passkey store. In every other case the member is absent (Go `omitempty`), as
  in the example.
- `user.id` = base64url of the user's id string bytes (the 26-char store id). `displayName`
  falls back to the username when empty.
- `excludeCredentials` lists **every** credential the user ever registered, whatever its status
  (including removed ones); `[]` when none (never `null`). **Exception (new in round 9):** for
  a superadmin or admin (whether or not the rule is enforced), on a coordinator that can
  recognise a hardware key (attestation roots and at least one approved model, §6.12), the
  user's credentials whose kind is not `hardware` are left out of the list
  (`excludedKeys`, `master/auth/keyrule.go:115-129`). A security key registered before the
  coordinator checked attestation can prove what it is only by registering again, and an
  authenticator refuses to make a credential next to one it is told to exclude. The new
  registration is a new credential with its own id; the older entry stays until the user
  removes it.

`publicKey` for sign-in (`RequestOptions`, `master/auth/auth.go:331-338,377-380,517-598`):

```json
{"challenge":"<32B b64url>","rpId":"control.example.net","timeout":300000,
 "allowCredentials":[{"type":"public-key","id":"<b64url>"}],"userVerification":"required"}
```

- Empty username → `allowCredentials: []` (discoverable-credential sign-in).
- Username of a user with active credentials → those credentials' ids.
- Unknown username, or a user with no active credentials → **one to ten decoy** ids that look
  like a real user's keys (`decoys`, `master/auth/auth.go:553-598`). With `decoy_key` = 32 bytes
  derived from the coordinator's KEK (`kek.Derive("sign-in decoys")`,
  `master/cmd/master/main.go:268-271`; 13) and
  `stream(label, n)` = the first `n` bytes of `HMAC-SHA256(decoy_key, label ‖ 0x00 ‖ i ‖
  username)` for `i = 0, 1, …` concatenated:
  - `shape = stream("shape", 22)`; count = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 for `shape[0]` below
    52, 154, 205, 230, 243, 248, 251, 253, 255, 256 respectively (the first that applies);
  - `usual = [16, 20, 32, 48, 64, 64][shape[1] mod 6]`;
  - decoy `k` (k = 0 … count−1) has length `usual`, unless `shape[2+2k] mod 4 == 0`, in which
    case its length is `[16, 20, 32, 48, 64, 64][shape[3+2k] mod 6]`; its id is
    `stream("id" ‖ ASCII('0'+k), length)`.

  The exact derivation is informative. Normative (security): a coordinator MUST make the
  answers for unknown and known usernames indistinguishable — in shape (a real user holds 1–10
  keys, §7.7), **across restarts** (real credential ids never change, so decoys MUST be derived
  from a secret that survives a restart and a restore) and in cost (the coordinator derives the
  decoys for every username before it looks the user up). A service account (§5.3) normally
  holds no keys (no registration link can be issued for one, §7.1), so its name gets decoys;
  one that still holds active keys from before it became a service account gets them listed,
  although they can't sign in (§6.6 step 5).

### 6.4 Browser → server encodings

`credential` objects posted to `finish` endpoints, and as the `credential` member of a bound
approval (§6.11) (`master/auth/auth.go:431-440,600-611`):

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

### 6.5 Registration verification (`VerifyRegistration`, `core/webauthn/webauthn.go:273-334`)

The coordinator MUST, in order:

1. Parse `clientDataJSON`: `type == "webauthn.create"`; `challenge` (base64url unpadded) equals
   the ceremony challenge (constant-time; challenge ≥ 16 bytes); `origin` equals the expected
   origin exactly; `crossOrigin` is false/absent and `topOrigin` absent/empty
   (`core/webauthn/webauthn.go:88-108`). Unknown clientData members are ignored.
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
     With `x5c` (at least one entry and, new in v0.5.21, at most **eight**, each a certificate that
     parses; anything else fails the registration, whatever `alg` is; real keys send one or two):
     when `alg` is -7 or -8,
     the leaf MUST verify the signature, be X.509 v3, not a CA, have OU `Authenticator
     Attestation`, and, if it has the FIDO AAGUID extension (OID 1.3.6.1.4.1.45724.1.1.4), the
     extension MUST be one DER OCTET STRING with nothing after it and equal the AAGUID; any of
     these failing fails the registration. An `x5c` statement with **any other `alg`** (RS256,
     say) is not checked further: the key registers, with nothing vouching for it (changed in
     round 9; it failed the registration before) (`core/webauthn/webauthn.go:351-433`).
   - any other format (`tpm`, `android-key`, `apple`, `fido-u2f`, unknown): accepted without
     verification, and never trusted, whatever certificates it carries.
5a. **What the attestation is worth (changed in round 9).** Attestation is never demanded: a
   registration with `none`, self, unchecked or untrusted attestation passes this step with or
   without attestation roots. (Through `2b5e305`, a coordinator with roots failed every
   registration, of any role, that did not carry trusted `packed` attestation, and with an
   AAGUID list every one whose model was not on it, with 400 `the security key response could
   not be verified`; ordinary users lost their passkeys that way.) What the coordinator now
   keeps is two facts about the registration (`core/webauthn/webauthn.go:248-271,418-431`):
   - *trusted*: `packed` attestation with `x5c`, verified as in step 5, whose leaf chains to
     one of the configured attestation roots (intermediates taken from the rest of `x5c`, any
     extended key usage; since v0.5.21 one with an RSA key of more than 8192 bits is left out, so a
     chain that needs it is not trusted, and the key registers without being `hardware`). Never
     without roots, and never for another format;
   - *names its model*: trusted, and the leaf itself carries the FIDO AAGUID extension (which
     step 5 held equal to the AAGUID in the authenticator data). Without the extension the
     AAGUID is vouched for only by some attestation key under that root.

   From these the key's **kind** is decided (§6.12; `master/auth/auth.go:494-502`). Whether
   the user's role may hold a key of that kind is judged where the key is stored (step 6).
6. Store the credential: `rp_id`, credential id (1–1023 bytes), COSE key bytes **exactly as
   sent**, alg, AAGUID, `kind` (`hardware` or `passkey` with attestation roots, else empty),
   initial sign count, nickname, `status=active`, `position` after the user's other keys. The
   pair `(rp_id, credential_id)` is unique across all users and statuses; a duplicate yields 400
   `this security key is already registered`. In the same transaction, before the insert, the
   hardware-key rule is applied to the key for its user's role as it is then (§6.12): under
   `enforce`, a superadmin's or admin's key whose kind is not `hardware` is refused with
   **403** `this account signs in with hardware security keys of an approved model only, and
   this key is not one (synced passkeys, keys built into a phone or computer and other models
   are not accepted)`; nothing is stored, and a registration link is not consumed by the
   attempt (its ceremony is) (`checkNewKey`, `master/auth/keyrule.go:72-89`,
   `master/auth/auth.go:458-475,997-1010`).

Self-service additions (`/api/keys/*`) are capped per user (§7.7) and need a touch of an
existing key (§7.7); registration through a link is not capped.

### 6.6 Assertion verification (`master/auth/auth.go:690-822`, `core/webauthn/webauthn.go:444-476`)

**One answer until the signature verifies (security).** A coordinator MUST answer every
failure that happens before the assertion's signature has verified against the stored key with
the same status and message (403 `sign-in failed`) and at the same cost, whatever the reason:
an unknown credential id, a removed or flagged key, a suspended user, a key past the sunset.
Only a caller who has proved possession of the key is told what is wrong with it.

1. Decode `rawId`, `clientDataJSON`, `authenticatorData`, `signature`, `userHandle` (unpadded
   base64url; any failure or `type != public-key` → 400 `bad request`).
2. Find the credential with `rp_id == current RP ID` and `credential_id == rawId`, and its
   user. If there is none, the checks of steps 3–4 are still run, against keys made at
   process start whose private halves were discarded, and the answer is 403 `sign-in failed`.
   **(v0.5.18;** `keysToCheck`, `master/auth/auth.go:90-171,723-738`**)** The checks run **once
   per algorithm**, ES256 and EdDSA, for every assertion: against the stored key for the
   algorithm the credential uses and against a discarded key (a *decoy*) for the other, or
   against two decoys when no credential was found; only the stored key's answer counts. Up to
   v0.5.17 an unknown credential id was checked against a P-256 decoy alone, which turned a
   64-byte signature down at once where a real Ed25519 key spends a whole verification: the
   time told a caller whether a credential id existed. A coordinator MUST make a failed
   assertion cost the same whether the credential exists and whichever algorithm it uses.
3. clientData: `type == "webauthn.get"`, challenge, origin, cross-origin checks as §6.5.1.
   Authenticator data: AT MUST NOT be set; rpIdHash, UP, UV, BE/BS checks as §6.5.3.
4. Signature over `authenticatorData ‖ SHA-256(clientDataJSON)` with the stored key: ES256 =
   ECDSA P-256/SHA-256, ASN.1 DER signature; EdDSA = Ed25519, 64-byte signature.
   **Any** failure in steps 3–4 (including a missing UV flag) is 403 `sign-in failed`; the
   UV-specific message of §7.5 is produced only by registration.
5. Only now, in this order: credential not `active`, user not `active`, or the user's role is
   `service` → 403 `sign-in failed`; the ceremony names a user (bound ceremonies, §6.11) and the credential is another
   user's → 403 `sign-in failed`; `userHandle` is non-empty and differs from the user id bytes →
   403 `sign-in failed`; the hardware-key rule refuses the key for its owner's role **as it is
   now** (§6.12: a superadmin's or admin's key whose stored kind is not `hardware`, while
   `hardware_keys` is `enforce`) → 403 `this account signs in with hardware security keys of an
   approved model only, and this key is not one (synced passkeys, keys built into a phone or
   computer and other models are not accepted)`; the credential is flagged → 403 `this security key is flagged as
   possibly cloned; ask an admin to review it`; the credential is classical and the cutoff has
   passed (§6.7) → 403 with the sunset message. (Changed in round 9: the key-kind check
   answered `sign-in failed`, stood second in this list, and was made only when the coordinator
   had attestation roots.) Under `warn` nothing is refused here; a sign-in of a superadmin or
   admin with another key is only logged by the coordinator, after step 7.
6. **Key uses per user:** a token is taken from the user's bucket (burst **60**, one
   per **10 s**, bucket starts full); none → **429** `too many sign-ins and approvals in a short
   time; wait a minute and try again`. It is counted only here, after the signature verified, so
   nobody can exhaust it for a user without that user's key (`master/auth/auth.go:40-48,761-765`).
7. **Sign count and record the use** (one step, judged inside the commit;
   `master/auth/auth.go:770-822`, `master/auth/counter.go`). In one transaction (audit action
   `auth.login` for a sign-in, `auth.<act>` for a bound ceremony, e.g. `auth.enroll-approve`)
   the credential is read again;
   if it is gone, not `active` or flagged → 403 `sign-in failed`. Let `new` = the counter in
   authData and `current` = the stored counter. If `(new != 0 || current != 0) && new <=
   current`, the counter that was stored **when this ceremony's challenge was issued** decides
   (`then`; the coordinator remembers, in memory, the last 8 counter changes per credential and
   where each ceremony began among them):
   - `new <= then` → clone warning: the credential is flagged in a separate commit (audit
     action `credential.flag`, text `signature counter <new> did not increase past <then> at
     <RFC3339>`; not again if already flagged) and the sign-in is refused (403 flagged);
   - `new > then`, or `then` is no longer known (more than 8 changes since) → 403 `sign-in
     failed`, **without** flagging: the key signed this assertion before another one of its
     own that was recorded first (two tabs, a sign-in and an approval).
   Otherwise `stored := new` and `last_used_at := now`. The stored counter never moves
   backwards.
8. For a sign-in, the session row of §7.2 is then inserted in a second transaction (audit
   action `session.create`; `master/auth/auth.go:638-668`), which asks for the user and the key
   once more (§7.2). For a bound ceremony, so does the commit of the act it approves (§6.11).

The username typed on the sign-in form is **not** enforced server-side: a sign-in ceremony is not
bound to a user, so any valid assertion for any active credential signs that credential's owner
in (the allow-list is a browser hint). Bound ceremonies (§6.11) are bound to their user.

### 6.7 Classical-authentication sunset (`master/auth/auth.go:186-196`, `master/auth/sunset.go`, `master/hostenv/hostenv.go:20-93`)

- `MASTER_CLASSICAL_AUTH_SUNSET` (in the host `.env`, default `/etc/master/.env`) = last UTC day classical keys are accepted (`YYYY-MM-DD`,
  default `2027-06-30`); **cutoff** = 00:00:00 UTC of the following day. Classical allowed iff
  `now < cutoff`. A malformed value prevents startup.
- A credential is post-quantum iff its COSE alg is a PQ algorithm; at `3724ec6` `IsPQAlg` returns
  false for every alg (`core/model/model.go:123`), so **all** credentials are classical.
- From the cutoff: registration begin/finish and add-key fail with 403 `classical security keys
  are no longer accepted …`; sign-in with a classical credential fails the same way; existing
  classical sessions are invalid (§7) and are deleted by the hourly maintenance (§7.2).
  Consequently nobody can sign in, approve enrollments, change keys or touch-approve SSH after
  the cutoff. Because of §6.6, the sunset message at sign-in is given only to a caller whose
  assertion verified.
- Classical sessions get `expires_at = min(issued + 12 h, cutoff)`.
- Countdown: `days_left = ceil((cutoff − now)/24 h)`, 0 once passed; warning level = the smallest
  of `90, 30, 7, 1` that is ≥ `days_left` (0 if > 90). Vectors (`master/auth/auth_test.go:642-652`):
  365→0, 91→0, 90→90, 31→90, 30→30, 8→30, 7→7, 2→7, 1→1, 0→1; `DaysLeft(cutoff−1 min)=1`,
  `DaysLeft(cutoff−24 h−1 min)=2`, `DaysLeft(cutoff)=0`. A session started 2 h before a cutoff
  of 2027-07-01T00:00:00Z expires exactly at the cutoff; sign-in at 2027-06-30T23:59:59Z is
  accepted, at the cutoff refused (`master/auth/auth_test.go:597-640`).
- `lockout_risk` = some active admin or superadmin (`AtLeast(admin)`) has no PQ credential and
  `days_left ≤ 30` (`master/auth/sunset.go:96-113`).

The PQ warning banner is rendered only on `/home` (the sign-in page does not know the user; docs/spec.md §3b
says so since v0.5.20). Classical
credentials are not set to `status=retired` at the cutoff; the cutoff is enforced at sign-in.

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
(`core/webauthn/webauthn.go:121-162`).

### 6.9 CBOR decoder strictness (`core/cbor/cbor.go`)

Accepts only definite-length items; map keys only integers or text; **duplicate keys rejected**;
nesting depth ≤ 16; arrays/maps ≤ 65 536 declared items; integers must fit int64; text must be
valid UTF-8; simple values only false/true/null and floats (undefined rejected); tags pass
through; non-minimal (non-canonical) argument encodings are accepted. (The decoder reserves
room for at most 16 items of a declared count before reading them, `core/cbor/cbor.go:35-41`.)
Reject vectors are in
`core/cbor/cbor_test.go:51-87` (e.g. `5f42010243030405ff` indefinite bytes, `a201020103`
duplicate key, `62c328` invalid UTF-8, `f7` undefined).

### 6.10 WebAuthn test vectors

`core/webauthn/testdata/w3c_vectors.json` contains the W3C WebAuthn Level 3 §16 vectors
(RP ID `example.org`, origin `https://example.org`). Expected outcomes with UV **not** required
(`core/webauthn/w3c_test.go:57-80`); they are the same with and without attestation roots
(changed in round 9: with roots, every vector but the two trusted ones used to be refused).
With the vectors' root configured only packed-es256 and packed-eddsa are marked trusted; with
no root, or with a root that did not sign their chain, none is
(`core/webauthn/w3c_test.go:108-128`):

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
  `webauthn.create` client data for an assertion (`core/webauthn/w3c_test.go:145-167`).

### 6.11 Bound ceremonies: an assertion that approves one act (`master/auth/bound.go`)

A fresh session proves only that the user touched a key in the last five minutes, for some
reason; an act that needs a touch of its own is approved by an assertion whose challenge
commits to that act. At `3724ec6` there are five such acts, and for none of them is a session
enough, however fresh:

| Purpose | Act | `binding` | Endpoints |
|---|---|---|---|
| `ssh-approve` | SSH touch approval | defined in 09 | `/api/ssh/approve/begin`, `/api/ssh/approve` |
| `enroll-approve` | approving an enrollment (§5.2) | canonical user code (ASCII) ‖ `0x00` ‖ SHA-256(request's `identity_key` DER) (`master/coord/enroll.go:526-530`) | `/api/device/approve/begin`, `/api/device/approve` |
| `key-add` | adding a key while signed in (§7.7) | the ASCII id of the `addkey` registration ceremony it goes with | `/api/keys/begin`, `/api/keys/finish` |
| `key-remove` | removing a key (§7.7) | the ASCII id of the key (its credential row id, as listed on `/home`) | `/api/keys/remove/begin`, `/api/keys/remove` |
| `node-rename` | renaming one of one's own nodes (§7.8; **new in v0.5.15**) | `uint32_be(len(id))` ‖ node id (ASCII) ‖ `uint32_be(len(name))` ‖ the new name, exactly as the request gives it (`master/coord/rename.go:211-220`) | `/api/nodes/rename/begin`, `/api/nodes/rename` |

(`master/auth/auth.go:887-924`; `enroll-approve`, `key-add` and `key-remove` came with v0.5.14
security round 8, finding #210; until then a fresh session approved them. `node-rename` came
with v0.5.15, together with the act it approves.)

Vector for the `node-rename` binding: node id `k5u3xq2v7m4b6n7p2r4t6w5y2a`, new name `laptop-2`
→ 42 bytes, hex
`0000001a6b35753378713276376d3462366e387032723474367738793261000000086c6170746f702d32`.

- **Begin** (needs a session of the user): `nonce` = 32 random bytes;

  ```
  challenge = SHA-256( "subspace bound ceremony v1" || 0x00
                       || uint32_be(len(purpose)) || purpose
                       || uint32_be(len(binding)) || binding
                       || uint32_be(len(nonce))   || nonce )
  ```

  (`master/auth/bound.go:20-31`) where `binding` is the caller's byte encoding of everything
  that identifies the act. The ceremony `{purpose: "bound:" + purpose, user id, binding,
  challenge}` is stored like any other (§6.2, counted against the user). The answer is
  `RequestOptions` (§6.3) with that challenge and `allowCredentials` = the user's active
  credentials. The begin step does not check that the act is possible (e.g. that the key to be
  removed exists); the finish step does. (`node-rename` is the exception: its begin refuses,
  before any touch, a rename that the finish would refuse, §7.8.) The keys listed are all of
  the user's active ones, including any that the hardware-key rule would refuse at the finish
  (§6.6 step 5).
- **Finish**: the request carries `"ceremony": "<id>"` and `"credential": <assertion, §6.4>`
  (`auth.Approval`, `master/auth/auth.go:901-924`); an empty `ceremony` is refused with **400**
  `this page is out of date; reload it and try again` for the three round-8 acts and for
  `node-rename` (for `ssh-approve`, `this page is out of date; reload it and approve again`, 09). The ceremony is
  taken (single use) and MUST have been started for the same purpose (else 400 `the request
  expired; please try again`); its user MUST be the session's user and its binding MUST equal
  (constant-time) the binding the caller computes for the act now, else **400** `this approval
  was made for another request; start it again`. The assertion is then verified as in §6.6
  with the ceremony's user enforced (step 5); the use is recorded under audit action
  `auth.<purpose>`. The result names the user and the credential that signed, which become the
  actor of the act's own commit.
- **The act's own commit (security; new in v0.5.19).** The act is a second transaction, and
  another commit may come between the two (the user suspended, their keys reset, this key removed
  or flagged). The transaction that carries out the act MUST read the user and the key again,
  before anything else, and MUST change nothing unless both still count (`Service.Stands`,
  `master/auth/auth.go:671-684`): the user exists, is `active` and is not a service account; the
  key exists, is that user's, is `active` and unflagged, is not a classical key past the cutoff
  (§6.7), and is not one the hardware-key rule refuses for the user's role as it is now (§6.12;
  `usableBy`, `master/auth/keyrule.go:131-139`, `usable`, `master/auth/keys.go:114-117`).
  Otherwise the answer is **403** `sign-in failed`, the same whatever the reason: a key refused
  at this point does not get the hardware-key, flagged or sunset text of §6.6 step 5. The ceremony
  and the key use are spent. It is asked for `node.enroll` (`master/coord/enroll.go:609-613`),
  `node.rename` from the account page (`master/coord/rename.go:269-272`), `credential.add`
  (`master/auth/auth.go:997-1001`) and `credential.remove` (`master/auth/keys.go:186-189`), and by
  the sign-in for its session (§7.2). An SSH approval has no such commit: whether its key still
  counts is asked when the certificate is issued (09 §4.2). Renaming and reordering keys need no
  touch and are not asked. Tests: `master/auth/stands_test.go`, `master/coord/overtaken_test.go`.

A coordinator MUST NOT accept a sign-in assertion, or a fresh session, in place of a bound one,
and MUST NOT accept a bound assertion for any other purpose or binding. The nonce is not sent
to the browser; the browser signs the challenge as an opaque value.

### 6.12 Attestation policy, key kinds and roles (`master/auth/keyrule.go`, `master/cmd/master/attestation.go`, `master/identity/identity.go:69-133`)

**Rewritten for round 9.** Through `2b5e305` one thing switched this whole section on:
whether `master serve` was given attestation roots. Without them no key had a kind and no
rule about keys applied; with them every registration, of any role, needed trusted
attestation, and superadmins and admins could register and sign in with `hardware` keys only.
At `3724ec6` these are three separate things: what the coordinator can *recognise* (flags of
`master serve`), what kind a key *is* (decided once, when it registers), and whether the rule
*refuses* anything (the network's `hardware_keys` setting, in the store).

**What the coordinator is given.** `master serve` takes
(`master/cmd/master/main.go:295-297,364-366`, `master/cmd/master/attestation.go:24-135`):

- `-attestation-roots FILE`: a PEM file of authenticator vendors' attestation root
  certificates. A file that is named MUST exist, and every `CERTIFICATE` block in it MUST
  parse, or `master serve` does not start; a file with no certificate configures no roots
  (changed: such a file used to be refused). With at least one root, every registration asks
  for `"attestation": "direct"` (§6.3).
- `-allowed-aaguids UUID,…` and (new) `-allowed-aaguids-file FILE`: the approved
  authenticator models, as AAGUIDs written as UUIDs (dashes optional, 32 hex digits). The
  file holds any number to a line, separated by commas, spaces or tabs, and `#` starts a
  comment; the two sources add up and a model named twice counts once. Either one without
  `-attestation-roots` → `master serve` refuses to start (`-allowed-aaguids and
  -allowed-aaguids-file need -attestation-roots: an AAGUID that no attestation vouches for is
  whatever the client says`).

The coordinator *can attest* when it has at least one root **and** at least one model
(`CanAttest`, `master/auth/keyrule.go:43-47`). `master install` writes a unit that runs
`master serve … -attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file
/etc/master/allowed-aaguids` and creates both files without a certificate or a model
(`master/cmd/master/install.go:18-24`; `deploy/next/install-master.sh:200` starts the server
with the same two flags), so a newly installed coordinator can't attest until its operator
has filled both in. `master key-policy`, with the same three flags, reads the files as
`master serve` would and prints `attestation roots: <n>, approved models: <m>`
(`master/cmd/master/attestation.go:137-161`; 13).

**Key kinds.** With attestation roots, each new key gets a **kind** when it registers, which
is stored with it and never judged again (`identity.Classify`,
`master/identity/identity.go:83-94`):

- `hardware`: its attestation is trusted **and names its model** (§6.5 step 5a: `packed`,
  chained to a configured root, the attestation certificate itself carrying the AAGUID), that
  AAGUID is one of the approved models, **and** its authenticator data has BE (backup
  eligible) clear;
- `passkey`: anything else that registered: synced passkeys, platform authenticators, keys
  that send no attestation or one that is not trusted, models that are not approved, and
  (new) keys whose attestation certificate does not carry the AAGUID extension. With no
  approved model every key is a passkey.

Without attestation roots the kind is stored empty, which is not `hardware`.

**The rule.** An account's role says whether it is *held to hardware keys*
(`identity.NeedsHardwareKey`, `master/identity/identity.go:113-118`):

| Role | Held to `hardware` keys |
|---|---|
| `superadmin` | yes |
| `admin` | yes, unless the network allows admin passkeys (`identity.Settings.AdminPasskeys`; at `3724ec6` nothing sets it, so it is always off) |
| `user` | no: any kind |
| `service` | not applicable: service accounts never sign in (§6.6 step 5) |

A key *falls short* when its owner is held to hardware keys and its stored kind is not
`hardware`. Whether a key that falls short is **refused** is the network's `hardware_keys`
setting, a member of the deployment config row of the store (`master/db/db.go:354-387`; 13):

| `hardware_keys` | Effect |
|---|---|
| `enforce` | a key that falls short is refused at every point of the next table |
| `warn` | nothing is refused. The coordinator reports who would be: in its log at start and at each registration and sign-in of such an account with such a key, in `master status`, and on the account page |
| not recorded (a store written before round 9, until `master serve` next starts on it) | as `warn` |

It is set by `master init -hardware-keys enforce|warn` (default **`enforce`**) and changed by
`master config set hardware_keys enforce|warn [-force]` (audit action `config.set`; in effect
with the commit, without a restart; `enforce` is refused without `-force` while no superadmin
has a hardware key and some superadmin can sign in today); once recorded it can't be unset.
On a store that has none, `master serve` records one at start (audit action
`config.hardware_keys`): `enforce` if it was given attestation roots, unless no active
superadmin has an active, unflagged `hardware` key while one of them has an active, unflagged
key of another kind; otherwise `warn`. An upgrade from `2b5e305` therefore never starts
refusing keys by itself (`master/cmd/master/main.go:130-137`,
`master/hostctl/keyrule.go:59-102`, `master/db/init.go:47-72`,
`master/cmd/master/attestation.go:183-216`).

Under `enforce` the rule holds for the account's role **as it is at that moment** (a user
who is made an admin is held to it from that commit), at each of these points
(`master/auth/keyrule.go:49-141`):

| Where | A superadmin or admin |
|---|---|
| `POST /api/register/begin` and `POST /api/keys/begin`, on a coordinator that can't attest | **403** `this account needs a hardware security key of an approved model, and this server has no approved models yet; ask its operator`; no ceremony is made |
| a new key being stored (`register/finish`, `keys/finish`; §6.5 step 6) that is not `hardware` | **403** `this account signs in with hardware security keys of an approved model only, and this key is not one (synced passkeys, keys built into a phone or computer and other models are not accepted)` |
| an assertion by a key that is not `hardware`: sign-in and every bound act (§6.6 step 5) | **403**, the same text, and only after its signature verified |
| a session that was made with a key that is not `hardware` (§7.2) | no longer valid: 401 `not signed in` from the JSON API, the redirect to sign-in from pages |
| removing a key (§8.2) | a key that is not `hardware` does not count as usable: it can always be removed, and it is no reason to let the last usable `hardware` key go |
| an SSH touch window or approval made with a key that is not `hardware` | void (09) |

Both messages are given only to a caller who holds a registration link, a session or a key of
the account.

Under `warn`, or with no setting recorded, none of this is refused, whatever flags `master
serve` has; the creation options carry no `authenticatorAttachment` (§6.3); and `GET /home`
shows a superadmin or admin, none of whose active, unflagged keys is `hardware`, on a
coordinator that can attest, the banner `Your role (<role>) signs in with hardware security
keys of an approved model only, and none of your keys is on file as one. This network does not
enforce that yet. Add your hardware keys below, including any you registered before (then
remove their older entries): once the rule is enforced, your other keys stop signing you in.`
(`master/web/web.go:510-512`, `master/web/templates/home.html:7-9`).

**Interop notes.**

- The rule is applied to the stored `kind`, and a key registered while the coordinator had no
  attestation roots has an empty kind, which is not `hardware`, whatever device it is.
  Enforcing the rule therefore refuses every such key of a superadmin or admin until its
  owner has registered the device again (the exclusion exception of §6.3 allows it) on a
  coordinator that can attest: on the account page while still signed in (under `warn`), or
  through a registration link (`master recover NAME`, §7.1). Turning `-attestation-roots` on
  no longer refuses anything by itself. Users are not affected by any of it: their passkeys
  register and sign in with or without roots.
- With `enforce` on a coordinator that can't attest (no roots, or no approved model), no
  superadmin or admin can register a key, and none who has no `hardware` key on file can sign
  in. A network made by `master init` with its default is in that state until `master serve`
  has both files: the first admin's registration link answers the 403 of the table's first
  row until then.
- A from-scratch coordinator that offers `enforce` MUST apply the rule at every point of the
  table, MUST decide a key's kind from its attestation when it registers and from nothing a
  client says later, and MUST NOT count a key as `hardware` on an AAGUID that no trusted
  attestation certificate names. A browser, and a client of the JSON API, need nothing new:
  the answers are 403 and 401 with the texts above.
- **Mixed versions.** A store written by a `2b5e305` coordinator and opened by a later one gets
  the setting recorded as above; kinds already stored are kept. A page of the `2b5e305`
  `app.js` works unchanged against v0.6.0 for everything it does (it has no node rename,
  §7.8).

`master/identity` also holds role rules that no endpoint uses at `3724ec6` (who may manage what,
superadmin quorums for role changes, an approval challenge hashed under the suite); they are
not part of the web surface. The one role rule on the web surface besides the above is the
relay approval of §5.3 rule 3.

---

## 7. Registration links, sessions and cookies (normative)

### 7.1 Registration links (`master/auth/auth.go:207-286`)

- Created by host commands (`master init`, `master user add`, `master user register-link`,
  `master user reset-keys`, `master recover`; `12`/`13`): token = 32 random bytes, base64url
  unpadded (43 chars). URL = `"https://" + control_host + "/register/" + token`. Stored as
  `SHA-256(token)` lowercase hex with `user_id`, `created_at`, `expires_at`, `used_at`.
- TTL default 1 h, maximum 7 days; refused for unknown or suspended users and for service
  accounts (`"<u>" is a service account: service accounts never sign in`,
  `master/auth/auth.go:212-242`). `master recover` issues one only for an admin or superadmin
  (`master/hostctl/commands.go:992-1029`). For a superadmin or admin the command also says,
  under the link, what the link's page will ask for (new in round 9): a hardware key of an
  approved model under `enforce`, with a warning when the running server can't attest, or
  that hardware keys are not enforced (§6.12; 13).
- **Issuing a link voids the user's earlier unused links** (they are marked used in the same
  transaction, `master/auth/auth.go:232-234,244-253`): at most one link per user works at a
  time.
- **Suspending a user** (`master user suspend`) voids the user's unused links and deletes the
  user's sessions in the same transaction (`master/auth/auth.go:255-268`,
  `master/hostctl/commands.go:1031-1050`), so resuming the user revives neither.
- **Resetting a user's keys** (`master user reset-keys USER [-ttl D]`, new in v0.6.0-next): in one
  transaction (audit action `user.reset_keys`) every key of the user that is not `removed` is
  marked `removed`, the user's sessions are deleted and unused links voided; then a new link
  is issued and printed. Refused for a service account (`master/hostctl/commands.go:202-234`).
  The user signs in again only with a key registered through the new link. This is the way
  back in for a user whose keys are lost or must not be trusted any more (e.g. before
  attestation roots are turned on, §6.12).
- Valid iff: row exists, `used_at` unset, `now < expires_at`, user exists, is `active` and is
  not a service account (`master/auth/auth.go:276-286`).
- A link may start any number of ceremonies but is consumed (`used_at = now`) by the first
  successful `register/finish`; the ceremony is bound to the link and user it began with.
- Used and expired links are deleted by the hourly maintenance (§7.2).

### 7.2 Sessions (`master/auth/auth.go:613-669,828-883`)

- Created by `login/finish`: token = 32 random bytes base64url unpadded; stored (persistently, in
  the store) as `{id: SHA-256(token) hex, user_id, credential_id, auth_class ∈ classical|pq,
  issued_at, expires_at}`; `expires_at = issued_at + 12 h`, capped at the cutoff for classical.
- A session is valid iff: it exists, `now < expires_at`, it is not classical-after-cutoff, the
  user is `active`, its credential exists, is `active` and unflagged, and (**new in round 9**)
  that credential is not one the hardware-key rule refuses for the user's role as it is now
  (§6.12; `master/auth/auth.go:846-855`). So suspending a user,
  resetting its keys, removing or flagging a key ends its sessions immediately (§7.1), and so,
  for the sessions of superadmins and admins that were made with a key that is not
  `hardware`, does setting `hardware_keys` to `enforce`; a user who is made an admin under
  `enforce` loses the sessions made with such keys with that commit. Nothing deletes these
  sessions' rows: they stop being accepted, and count again if the rule stops refusing the
  key before they expire. (A
  session does not otherwise re-check the role: a user who becomes a service account
  keeps a session already open until it expires or is deleted.)
- **Fresh** = `now − issued_at ≤ 5 min`. At `3724ec6` freshness is **required by nothing**: device
  approval, adding and removing a key, renaming a node and SSH touch approval each need a
  bound assertion instead (§6.11). It only marks the session on the account page
  (`master/web/web.go:489`).
- **A new sign-in replaces the session (security).** When the `login/finish` request carries a
  session cookie whose session belongs to the user who just signed in, the coordinator MUST
  delete that session in the transaction that creates the new one
  (`master/auth/auth.go:646-663`, `master/web/web.go:733-739`); the new token is a new value,
  never the old one made fresh. **(v0.5.18)** A session cookie of **another** user is deleted in
  that transaction as well (someone else signing in on a shared browser: the cookie is
  overwritten, and the row would only serve a copy of it); up to v0.5.17 it was left alone. An
  unknown cookie is ignored.
- **No session behind a suspension (v0.5.18; stricter in v0.5.19).** In the transaction that
  creates the session the user and the key are read again, by the rule every approved act is held
  to (§6.11, "The act's own commit"; `master/auth/auth.go:647-654,671-684`): if the user is no
  longer `active` or is a service account, or the key is no longer that user's `active` and
  unflagged key, or (new in v0.5.19) the classical cutoff has passed for it or the hardware-key
  rule now refuses it, nothing is created, a session the request's cookie names is left as it is,
  and the answer is 403 `sign-in failed`. Through v0.5.17 such a session row was left behind
  and counted again when the user was resumed.
- Logout deletes the session the cookie names and always clears the cookie (audit action
  `session.logout`). **(v0.5.18)** It deletes the row whether or not the session is accepted at
  the moment: one refused only for now (its key flagged, the hardware-key rule enforced, the
  classical cutoff reached) would otherwise count again for any copy of the cookie once that is
  undone (`master/auth/auth.go:863-884`). Up to v0.5.17 only a valid session was deleted.
- **Maintenance (`master/auth/maintain.go`):** at start and then hourly the coordinator deletes
  sessions that are expired (or classical after the cutoff) and registration links that are
  used or expired, at most 500 rows per commit, audit action `auth.prune`, actor host
  `master:maintenance`.

### 7.3 Cookie

`__Host-hs_session=<token>; Path=/; Expires=<expires_at>; Secure; HttpOnly; SameSite=Strict`
(no `Domain`, no `Max-Age`; `master/web/web.go:42-44,743-746`). Cleared with the same attributes,
empty value and `Max-Age=0` (Go emits `Max-Age=0` for `MaxAge:-1`; `master/web/web.go:879-881`).

### 7.4 CSRF and request limits for the JSON API (`master/web/web.go:50-57,542-580`)

Every `POST /api/...` endpoint of the web surface (§8.2) MUST, before it does anything the request asks for:

- require the `Origin` header to equal the expected origin **exactly** (missing or different →
  403 `{"error":"cross-origin or non-JSON request refused"}`);
- require `Content-Type` to start with `application/json` (case-sensitive prefix; else the same
  403);
- limit the body to 64 KiB (more → 413 `{"error":"request too large"}`);
- give the body **20 s** to arrive in full (15 s up to v0.5.22; `bodyWithin`, `master/web/web.go:50-57`: 64 KiB take 16 s
  at the slowest pace of §8.5), counted from when the handler starts to
  read it; a body that is not complete by then, or whose read fails for any other reason, →
  **408** `{"error":"the request did not arrive in time"}` (`core/ratelimit/body.go:19-55`).

**The order (changed in v0.5.22).** First `Origin` and `Content-Type` (403); then, where the route needs one,
the session (401); then the limit of §7.6 (a) to (c) that the route has (429); then the body (413, 408); then
its JSON (400 `malformed JSON`); then the rest, limit (e) of §7.6 included. So a request that is refused for
its session or a limit is answered whatever its body is, and without waiting for it, where up to v0.5.21 the
body was read first (`master/web/web.go:135-152,630-662`). A coordinator SHOULD keep this order.
`/api/login/begin` and `/api/register/begin` take their token before the body too;
`/api/login/finish`, `/api/register/finish` and `/api/logout` look at neither a session nor such a limit and begin
with the body. A page sends what it sent before; it MUST be ready for an answer before its request has been
sent whole (over HTTP/1.1 what is left of the body then has 2 s to arrive, §8.5).

Test vectors (`master/web/web_test.go:217-238`): no Origin → 403; `Origin: https://evil.example`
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
- Error status mapping (`master/web/web.go:550-577`): a commit refused for the account's daily
  journal budget → 429 with the text of §7.9 (checked first); errors that carry their own
  status (the 404 of `/api/device/lookup`, the 429 of §7.6, the refusals of a node rename,
  §7.8) keep it; not signed in / not fresh → 401; unknown key
  id → 404; last key / keys changed / too many keys (§7.7) → 409; sign-in failed / flagged /
  sunset / a key or a registration that the hardware-key rule refuses (§6.12) → 403; too many
  pending ceremonies (§6.2) / too many key uses (§6.6) / too many keys
  added today (§7.7) → 429; everything else → 400 (including a bound approval that is missing,
  `this page is out of date; reload it and try again`, or made for another act, §6.11).
- User messages (`master/web/web.go:595-622`) are fixed strings: those quoted in §§5–7, plus
  `your security key must verify you (PIN or fingerprint)` (UV missing at registration/add-key;
  at sign-in it is `sign-in failed`, §6.6), `a key name is at most 64 characters and can't
  contain control characters` (bad nickname), `this is your only usable security key; add
  another key before removing it` (409), `bad request` (undecodable credential fields),
  `this security key is already registered`, `the request expired; please try again`, and the
  catch-all `the security key response could not be verified`. Rule-violation messages from
  approval (§5.3) and SSH approval are passed through verbatim.

### 7.6 Rate limits on the web API (`master/web/web.go:69-152`, `core/ratelimit/ratelimit.go:99-229`)

All buckets are token buckets in memory (a restart resets them). A refusal is **429**
`{"error":"too many requests; wait a moment and try again"}` without `Retry-After`; (d) and (e) have
texts of their own, without `Retry-After` too. Limits (a) to (c) are checked
after the `Origin` and `Content-Type` checks of §7.4 and, since v0.5.22, before the body is read; the
per-user ones after the session check (so no session → 401, never 429).

**(a) Callers without a session, by client address (findings #21, #42).** Guards
`POST /api/register/begin`, and `POST /api/login/begin` when the request carries no valid
session. The client address (`RemoteAddr`, IPv4-mapped IPv6 unmapped, a 6to4 or NAT64 address
taken as the IPv4 address it carries, §3.5) is counted under several
prefixes at once; a request is allowed only if **every** one of them has a token, and then takes
one from each (if any is empty, none is taken):

| Key | Burst | Refill | A key not seen before starts with |
|---|---|---|---|
| IPv4 address; IPv6 /64 | 30 | 1 per 2 s | 6 |
| IPv6 /56 | 60 | 1 per 1 s | 12 |
| IPv4 /24; IPv6 /48 | 120 | 1 per 0.5 s | 24 |

At most 50 000 keys are tracked per row (least recently used evicted; an evicted key starts
again at the low value, not at a full burst). **Interop note:** browsers behind one IPv4 /24
share the third row.

**(b) Calls that commit nothing, per signed-in user.** Burst **60**, 1 per **1 s**, starting
full: `POST /api/login/begin` when the request carries a valid session (a sign-in again; its
ceremony then also counts against the user, not the address, §6.2), `POST /api/keys/begin`,
`POST /api/keys/remove/begin`, `POST /api/device/lookup`, `POST /api/device/approve/begin`,
`POST /api/device/deny`, `POST /api/ssh/approve/begin`, `POST /api/ssh/approve`,
`POST /api/nodes/rename/begin` (v0.5.15), and
`GET /midway/authorize` (there the refusal is a 429 HTML error page titled "Slow down" with the
same sentence).

**(c) Calls that commit, per signed-in user (security: findings #43, #92).** Burst **30**, 1
per **30 s**, starting full: `POST /api/keys/finish`, `/api/keys/rename`, `/api/keys/reorder`,
`/api/keys/remove`, `/api/device/approve`, `/api/nodes/rename` (v0.5.15). Each is an fsync and
an audit row. A coordinator
MUST bound how fast one session can make it commit, and (new in round 9) SHOULD bound how
much one account's sessions can make it write in a day (§7.9).

**(d) Verified key uses, per user:** §6.6 step 6 (burst 60, 1 per 10 s); this is what bounds
`login/finish`, `ssh/approve` and the bound approvals of §6.11, each of which commits.

**(e) Names to rename a node to, per user (security; new in v0.5.19).** Burst **20**, 1 per
**5 min**, starting full, on top of (b): `POST /api/nodes/rename/begin` only
(`limitNameAsk`, `master/coord/limits.go:126-129`; at most 20 000 users tracked). What counts, the
answer and why are in §7.8.

`POST /api/logout`, `POST /api/login/finish` and `POST /api/register/finish` take no token from
(a)–(c). (b) and (c) track at most 100 000 users each.

A coordinator behind a NAT or proxy that many browsers share would see them as one address;
the coordinator terminates TLS itself and sees real client addresses.

### 7.7 Managing one's keys: a touch per change, and caps (`master/auth/auth.go:885-1012`, `master/auth/keys.go:15-34,74-93,169-227`)

**Adding a key needs two touches (v0.5.14 round 8).** `POST /api/keys/begin` (no body
needed; §7.6 b) answers

```json
{"ceremony":"<addkey id>","publicKey":CreationOptions,
 "approval":{"ceremony":"<bound id>","publicKey":RequestOptions}}
```

`approval` is a bound ceremony (§6.11) with purpose `key-add` and binding = the `addkey`
ceremony id. The page first has one of the user's **existing** keys sign the approval
(`navigator.credentials.get`), then the **new** key register (`navigator.credentials.create`),
and posts `POST /api/keys/finish` `{"ceremony":"<addkey id>","credential":<attestation>,
"nickname":"…","approval":{"ceremony":"<bound id>","credential":<assertion>}}` (§7.6 c;
`master/web/static/app.js:172-192`). The coordinator checks the nickname, takes the `addkey`
ceremony (spent whatever follows; it MUST belong to the session's user, else 401 `not signed
in`), verifies the approval (§6.11; 400 out-of-date page if `approval.ceremony` is empty), then
the new key (§6.5), and stores the key with the approval's user and credential as the actor of
`credential.add`. That commit first asks for the approver once more (**new in v0.5.19**, §6.11:
403 `sign-in failed` and no key), then re-checks the caps below
(`master/auth/auth.go:997-1010`).

**Removing a key needs a touch bound to it (v0.5.14 round 8).** `POST /api/keys/remove/begin`
`{"id":"<key id>"}` (§7.6 b) → `{"ceremony","publicKey":RequestOptions}` with purpose
`key-remove` and binding = the key id; then `POST /api/keys/remove` `{"id":"<key id>",
"ceremony":"<id>","credential":<assertion>}` (§7.6 c) → `{"ok":true,"signedOut":bool}`
(`master/web/web.go:833-877`). The assertion may come from any of the user's active keys,
including the one being removed. The commit that removes the key asks for the approver once more
before anything else (**new in v0.5.19**, §6.11: 403 `sign-in failed` and nothing removed;
`master/auth/keys.go:186-189`). The rules of the removal itself are in §8.2.

Neither needs a fresh session any more; until v0.5.13 both needed a session at most 5 minutes
old (the page signed in again first).

**Caps.** Self-service additions (`/api/keys/begin` and `/api/keys/finish`; checked at both)
are refused when the user

- already holds **10** keys that are not `removed` → **409** `you already have 10 security keys;
  remove one before adding another`;
- has had **5** keys created in the last 24 hours (by any route; removed ones included) → **429**
  `you have added 5 security keys in the last 24 hours; add the next one tomorrow`.

Registration through a link (`/api/register/*`) is not capped and needs no touch of another
key: a link is an admin's decision and the way back in for a user whose keys are all lost.

**Hardware keys (new in round 9; §6.12).** For a superadmin or admin under `enforce`:
`/api/keys/begin` answers 403 `this account needs a hardware security key of an approved
model, and this server has no approved models yet; ask its operator` when the coordinator
can't attest (after the caps above, before any ceremony is made); its `CreationOptions` carry
`authenticatorAttachment` and the exclusion exception of §6.3; the approval MUST be signed by
a key the rule does not refuse; and `/api/keys/finish` refuses a new key that is not
`hardware` with the 403 of §6.5 step 6, after the approval was verified and spent. In
`/api/keys/remove`, "usable" (§8.2) means usable by this user as they are now: a key the rule
refuses is not.

### 7.8 Renaming one's own nodes: a touch bound to the node and the name (new in v0.5.15)

Source: `master/web/web.go:896-965`, `master/coord/rename.go`, `master/db/db.go:1084-1280`,
`master/web/static/app.js:280-322`, `master/web/templates/home.html:52-72`.

A node is renamed in three ways, all through one store operation with audit action
`node.rename`: by an admin on the coordinator host (`master node rename`, 13), by the node
itself with its certificate (`POST /api/v1/node/rename`, which `subspace rename NEW` sends;
03, 12), and by its owner on the account page, which is specified here. On the page a session
renames nothing: the rename is a bound ceremony (§6.11) with

```
purpose = "node-rename"
binding = uint32_be(len(id)) || id || uint32_be(len(name)) || name
```

where `id` is the node's id (26 characters, §4.2) and `name` the new name, both as ASCII bytes
exactly as the two requests carry them (`master/coord/rename.go:211-220`; vector in §6.11).
The page lower-cases and trims what the user typed before it asks; the coordinator does
neither, so the two requests MUST carry the same `name` byte for byte.

**`POST /api/nodes/rename/begin`** (JSON API rules of §7.4–7.5; §7.6 b). Request `{"id":
string, "name": string}`. Checked in this order:

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| per-user limit on calls that commit nothing (§7.6 b) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
| malformed JSON | 400 | `{"error":"malformed JSON"}` |
| the user has asked for too many names lately (**new in v0.5.19**, "Limit on names" below) | **429** | `{"error":"you tried too many names in a short time; try again in a few minutes"}`, no `Retry-After` |
| no node has this id, or it is not owned by the session's user | **404** | `{"error":"you have no such node"}` |
| the node is in the relay tranche or a gate tranche | **403** | `{"error":"relays and midway hosts are renamed by an admin (master node rename)"}` |
| the node is not active: its status is not `active`, its keys have expired (`key_expires_at` passed), or its owner is not active | **403** | `{"error":"this node is not active (suspended, or its keys have expired); ask an admin"}` |
| `name` is the node's name already | 200 | a ceremony, as below (the rename will change nothing) |
| another node of the same user has the name | **409** | `{"error":"you already have a node named \"<name>\""}` |
| `name` is not a name a new node may take (§3.4 rule 2: label, reserved labels, names reserved for nodes, top-level domains) | 400 | `{"error":"<the message of §3.4 rule 2>"}` |
| `name` is a tranche's name, a DNS record `<name>.<tranche>.<mesh_domain>` exists, (**new in v0.5.19**) the name would answer for the short name of a DNS record whose only target is not this node (§5.3, "Names that answer for a record"), another user's node has the name, or (v0.5.18) another user's node gave it up or was deleted under it less than 24 h ago ([00 §5.2](00-overview.md)) | **409** | `{"error":"the name \"<name>\" is taken; pick another"}` (one answer for all of these, as at enrollment, §5.3) |
| the certificates the rename would revoke could not all be issued again (**new in v0.5.22**, "Room for the certificates" below) | **429** | one of the three texts there, no `Retry-After` |
| too many ceremonies pending for this user (§6.2) | 429 | `{"error":"too many sign-in attempts are in progress; wait a minute and try again"}` |
| otherwise | 200 | `{"ceremony":"<22-char id>","publicKey":RequestOptions}` (§6.3; the bound challenge of §6.11, `allowCredentials` the user's active keys) |

The quoted name in the two 409 texts is written with Go's `%q` (double quotes, Go escaping).

**`POST /api/nodes/rename`** (JSON API rules of §7.4–7.5; §7.6 c). Request `{"id": string,
"name": string, "ceremony": string, "credential": AssertionResponse}` (`ceremony` and
`credential` are `auth.Approval`, embedded, as in §5.2). Checked in this order:

| Result | Status | Body |
|---|---|---|
| no/invalid session | 401 | `{"error":"not signed in"}` |
| per-user limit on calls that commit (§7.6 c) | 429 | `{"error":"too many requests; wait a moment and try again"}` |
| malformed JSON | 400 | `{"error":"malformed JSON"}` |
| `ceremony` empty | 400 | `{"error":"this page is out of date; reload it and try again"}` |
| ceremony unknown, expired, already used or of another purpose | 400 | `{"error":"the request expired; please try again"}` |
| ceremony started by another user, or for another node or another name (binding differs) | 400 | `{"error":"this approval was made for another request; start it again"}` |
| the assertion fails or its key is refused (§6.6: 400 `bad request`, 403 `sign-in failed`, the hardware-key, flagged and sunset 403s, 429 too many key uses) | as §5.2 | as §5.2 |
| *the assertion is now verified and its use committed (audit action `auth.node-rename`)*; any refusal of the begin table from the 404 on, checked again in the same order (the limit on names is not asked again) | as there | as there |
| `name` is the node's name already | 200 | as at the end of this table, with `old` = `name`: nothing changes, and no token of the two limits that follow is taken (changed in v0.5.22) |
| the node was renamed as often as "Limits on renames" below allows | **429** | `{"error":"this node was renamed too often lately; try again later"}`, no `Retry-After` |
| all nodes of this user together were (**new in v0.5.22**) | **429** | `{"error":"the nodes of this owner were renamed too often lately; try again later"}`, no `Retry-After` (the node's token above is spent) |
| in the rename's own commit, the user or the key that touched no longer counts (**new in v0.5.19**; §6.11) | **403** | `{"error":"sign-in failed"}` (the tokens above are spent) |
| the account is over its daily journal budget (§7.9), at the assertion's commit above or at the rename's | 429 | `{"error":"this account has made too many changes today; try again later"}` |
| the store refuses the rename's commit for another reason | 400 | `{"error":"this node could not be renamed; try again later"}` (the detail goes to the log) |
| success | 200 | `{"ok":true,"old":"<name before>","name":"<name as requested>"}` |

The bound ceremony is single use and is spent by the attempt whatever its outcome; a refused
rename needs a new `begin` and a new touch.

**Limit on names (security; new in v0.5.19).** `begin` says whether a name can be had before any
touch, and a name can be refused because of a node, tranche or DNS record the user is shown
nowhere. So that the page doesn't answer for a list of words, each user has a bucket of **20**
names, refilled by one every **5 minutes** and starting full (`limitNameAsk`,
`master/coord/limits.go:126-129`; `BeginRenameNode`, `master/coord/rename.go:229-236`). A coordinator
MUST have such a limit, MUST count every name alike whatever the answer, and MUST refuse all names
alike once it is reached. What counts:

- Every `POST /api/nodes/rename/begin` of the user that got past the session, limit (b) and the
  parsing of its body takes a token, before the node or the name is looked at: a free name, a
  taken one, an invalid one, the node's present name, and an id that is not the user's node.
- A call refused with this 429 takes none. `POST /api/nodes/rename` takes none, nor do a node's
  own `subspace rename` (03 §12) and an admin's rename.
- The count is per user, over all their sessions and nodes, in memory (a restart of the
  coordinator fills it).

A page SHOULD therefore ask once per name the user submits, not while they type. Test:
`master/web/rename_test.go` and `master/coord/nametries_test.go` (after a free name, 19 taken ones
get 409 and the next is refused, a free name like any other).

**Limits on renames (changed in v0.5.22;** up to v0.5.21 one node had two, then one per 2 hours, and an
owner's nodes together had no limit**).** A rename that would otherwise go through takes a token from two
buckets, both starting full, in memory (`allowRename`, `master/coord/rename.go:115-139`):

- one per **node**: burst **2**, one token per **24 hours**, for renames by the node itself and on the
  account page together (`limitRenamed`, `master/coord/limits.go:115-121`);
- one per **owner**, for all their nodes together: burst **120**, one token per **2 hours**
  (`limitRenamedOwner`, `master/coord/limits.go:122-125`; 120 is the 100 nodes a user may own (§5.3 rule 8),
  and 20). A node that is over its own limit takes nothing from this one.

On the account page the tokens are taken after the assertion verified and after the checks of the begin
table passed, so only the owner's own touch can use them up. A refusal for any other reason, and a rename
to the name the node already has, take none. An admin's rename takes none and isn't refused for them.
The limits are set well below the node's limit on certificate renewals, so that a node is never
renamed out of the renewals it then needs ([01 §7.1](01-pki.md)). The limit of a node's own calls, which
counts refused ones too, is in [03 §12.2](03-node-api.md).

**Room for the certificates (new in v0.5.22).** A rename revokes every certificate the node has, and is
refused while those it needs could not be issued again: when more than 10 unexpired node certificates are on
record for it, or when as many service certificates as are valid now would take the node over 256 certificates on
record, or its owner's nodes together over 2048 ([01 §7.2](01-pki.md); `roomToRename`,
`master/coord/certroom.go:100-130`). It is asked at `begin`, at `POST /api/nodes/rename` and once more in the commit.
The answer is 429 without `Retry-After`, with one of:

- `this node was renamed too often lately; try again later`
- `a rename revokes this node's <n> service certificates, and it was renamed too often lately to be issued as
  many again; try again later`
- `a rename revokes this node's <n> service certificates, and its owner's nodes together have too many
  certificates on record to be issued as many again; try again later`

What makes room is that certificates expire, 7 days after they were issued at the latest. A page MUST show the
text and SHOULD NOT try again by itself.

**What a rename does** (`RenameNode`, `master/coord/rename.go:56-81`). In one transaction,
with the approval's `{user, approving credential, auth class}` as actor: when the name
differs, every certificate issued to the node is revoked at once (they name the old FQDN,
which another node of the same owner may take from that moment) and the name is changed; the node's id, keys,
mesh address, tranche and owner stay. The node finds out at its next call: every node API
call but a renewal is answered 409 until it has renewed into the new name, which it does by
itself (03); services, SSH host certificates and DNS names under the old name are the
other chapters' (04, 09). The old name is free at once for the same owner's nodes, and for
another owner's after 24 hours (v0.5.18; [00 §5.2](00-overview.md)).

**The page (informative).** `GET /home` lists the user's nodes in a table with
`id="devices"`, one row per node with `data-node-id` and `data-node-name`; a node its owner
may rename (not in the relay or a gate tranche, and active) has a form
`.node-rename-form` (one input `name`, `maxlength=63`) and a `Rename` button, shown by
`app.js`, which posts `{id, name: <typed, trimmed, lower-cased>}` to `begin`, calls
`navigator.credentials.get`, posts the result, and then shows `<old> is now <name>. It renews
its certificate by itself.` A coordinator with its own page MAY do otherwise, provided the
rename is approved by an assertion bound to that node and that name.

**Old peers.** A coordinator of `2b5e305` or earlier has neither route (404 `404 page not
found`). A node of any version of the new network is renamed from the account page all the
same: its part is the 409-then-renew of 03, which is not new.

### 7.9 Daily budget of audit-journal bytes per account (new in round 9)

Every commit writes an audit row that holds each changed row before and after, so a cheap
request repeated can write a great deal (a key reorder rewrites every key of the user). The
limits of §7.6 bound how often a session commits; this bounds how much. Each commit made in
a user's name by a browser session (actor = a user, with no node and no host behind it)
counts its journal bytes against one of two budgets of that user, and since v0.5.22 a third holds what
the user's nodes ask for (`db.JournalBudget`, `master/db/budget.go:11-61`; `master/store/budget.go`; 13):

| Budget | Commits counted (by audit action) |
|---|---|
| *key* | `auth.*` (every verified key use: `auth.login` and the bound acts), `session.*` (`session.create`, `session.logout`), `credential.remove` |
| *other* | everything else a session commits: `credential.register`, `credential.add`, `credential.rename`, `credential.reorder`, `node.enroll`, `node.rename`, and any action not listed here |
| *nodes* (**new in v0.5.22**) | `node.service-cert` and `node.rename` made by the user's nodes under their own certificates, all those nodes together |

Not counted: host commands; everything else nodes do under their own certificates (renewals,
reports); `ssh.*` records, also
when a user's touch approved them; `credential.flag`. The *key* and the *other* budget each hold, with the store's
defaults, about **2.1 MiB** of journal a day (a sixteenth of what the journal keeps, 64
segments of 16 MiB, spread over its 30 days), the *nodes* budget four times that, about **8.5 MiB**. Each fills
again continuously over 24 hours, is kept
in memory and starts full at a restart. None takes from another: nodes that have used up theirs keep
nobody from the account page, nor the other way round. A commit that would take a budget below zero is
refused and writes nothing, except that a commit larger than a whole budget passes when the
budget is full.

What a caller sees (`master/web/web.go:116,550-555`): the JSON API answers **429**
`{"error":"this account has made too many changes today; try again later"}`, without
`Retry-After`. This holds for `login/finish` (the key use or the session), `register/finish`,
`keys/finish`, `keys/rename`, `keys/reorder`, `keys/remove` and `nodes/rename`. Three
routes word it otherwise: `/api/device/approve` answers 400 with one of its two store texts
(§5.2); `/api/ssh/approve` is in 09; and `/api/logout` answers `{"ok":true}` and clears the
cookie as always, though the session's row then stays until it expires. Over the *nodes* budget a node's call is
answered 429 with a text of its own and `Retry-After: 900` ([03 §8.1](03-node-api.md)); the web API never shows
it. The *key* and *other* budgets are
apart so that a session which has used up the *other* budget can still be signed out, have
its key removed, and be replaced by a new sign-in.

A from-scratch coordinator MAY bound this differently or, with a store that does not grow
with each commit, not at all; a browser client MUST treat this 429 as "not today", not as a
request to retry soon. A coordinator of `2b5e305` or earlier never sends it.

---

## 8. Complete web HTTP surface of the coordinator (normative)

All routes are served by one handler on `https://control_host` (TCP 443, TLS 1.3 only,
HTTP/2 and HTTP/1.1; listener limits in §8.5).
Go 1.22 `ServeMux` semantics apply: a `GET` route also answers `HEAD`; a known path with the
wrong method → `405` with `Allow`; unknown path → `404` `404 page not found` (text/plain).
A plain-HTTP listener on :80 (ACME HTTP-01 + `301` redirect to `https://control_host<uri>`)
is described in `13-coordinator-internals.md`.

### 8.1 Security headers (every response, including node API and errors; `master/web/web.go:275-288`)

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'` (on a successful `/midway/authorize` page it is replaced by `default-src 'none'; script-src 'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri 'none'`, `master/web/web.go:1206`) |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` (registration tokens are in URLs); `origin` on a successful `/midway/authorize` page, so its form POST carries `Origin: <coordinator origin>`, which the gate checks (`master/web/web.go:1210`; 11) |
| `Cache-Control` | `no-store` (except a static file under its content-hashed name, §8.2: `public, max-age=31536000, immutable`) |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Permissions-Policy` | `publickey-credentials-get=(self), publickey-credentials-create=(self)` |
| `Strict-Transport-Security` | `max-age=63072000` (only when the origin is `https://`) |

Because of the CSP, pages MUST NOT use inline script or style; all behaviour is in
`app.js` (and `midway.js`), which pages load under their content-hashed names (§8.2).

Exception (informative): the 421 answer of `master serve -node-api-mesh-only` (03 §2.1) is
written by a wrapper outside the web handler and carries none of these headers.

### 8.2 Route table

Auth column: **none** = public; **session** = valid session cookie; **session + touch** = valid
session cookie and a bound assertion for this act (§6.11); **mTLS** = node certificate (`03`).
"JSON API" = §7.4/§7.5 rules. No route needs a fresh session.

| Method | Path | Auth | Purpose / responses |
|---|---|---|---|
| GET | `/` (exact) | none | Sign-in page. With a valid session → 303 to `safeNext(next)` or `/home`. Else 200 HTML with `<form id="signin" data-next="…">` (`safeNext(next)` or empty). `safeNext` (§8.4) accepts only this site's pages. |
| GET | `/register/{token}` | none (token) | 200 registration page (`<form id="register" data-token>`, shows username) if the link is valid; else 404 error page `this registration link is invalid, expired or already used`. |
| GET | `/home` | session | Account page: keys (order, alg, PQ/classical, added, last used, status/flagged), backup-key warning if < 2 keys, last 10 sign-ins with key label (kept in memory; those from before the last coordinator start are found among the newest 2000 audit-journal entries, read once, so older ones can be missing; `master/auth/signins.go`), the user's devices (enrolling key, latest key; since v0.5.15 with the controls that rename one, §7.8), PQ countdown banner, and for a superadmin or admin without a hardware key the banner of §6.12. No session → 303 `/`. |
| GET | `/device` | session | Enrollment approval page where the user types the code (§5.1); any query is ignored; no session → 303 `/?next=%2Fdevice`. |
| GET | `/ssh-approve?id=` | session | SSH touch-approval page; no session → 303 `/?next=…`; unknown/expired/already approved/not yours → 404 (`09-ssh.md`). |
| GET | `/midway/authorize?host=&state=&return=` | session | Gate (midway) route sign-in (`11-midway.md`; the path was `/zp/authorize` through v0.6.0-next, which is no longer served): no session → 303 `/?next=<escaped request URI>`; `return` that is not a plain path (§8.4: starts with exactly one `/`, no byte < 0x20, no DEL, no `\`) becomes `/`; per-user limit (§7.6 b) → 429 error page; refusal → 403 error page; success → 200 page with a form POST to the route callback with fields `assertion`, `state`, `return`, CSP `form-action https://<host>`, `Cache-Control: no-store`. The form submits itself (via `midway.js`) only when the navigation came from the route's own origin or was typed (`Sec-Fetch-Site` absent or `none`, or a `Referer` of `https://<host>…`), or (v0.5.18) when the sign-in that led here was started by such a request, which the cookie `__Host-hs_route_signin` (Path=/, Max-Age 600, Secure, HttpOnly, SameSite=Strict; set on the 303 to sign-in, cleared when used) says; `Sec-Fetch-Site: same-origin` alone no longer counts (11 §4); otherwise (v0.5.14) the page, titled `Sign in to <host>`, loads no script and shows `Sign in to <host> as <username>?` with a button the user must press (`master/web/web.go:1180-1252`, `master/web/templates/midway_post.html`). |
| GET | `/static/{file}` | none | `app.js`, `app.css`, `midway.js` and, since v0.5.20, `logo.svg`, `logo-on-dark.svg`, `favicon.svg` (embedded files; `zp.js` through v0.6.0-next, now 404), each under two names (`master/web/static.go`): the plain one, and a content-hashed one `<stem>.<h>.<ext>` where `<h>` is the first 6 bytes of the file's SHA-256 in lowercase hex (e.g. `app.0123456789ab.js`). Pages link only to the hashed names. Both answer with `Content-Type` `text/javascript; charset=utf-8`, `text/css; charset=utf-8` or (v0.5.20) `image/svg+xml`, `ETag` = the first 16 bytes of the SHA-256 in hex, quoted, and Go `http.ServeContent` semantics (conditional and range requests); the hashed name with `Cache-Control: public, max-age=31536000, immutable`, the plain name with `no-store`. **(v0.6.0)** A file that gzip makes smaller has `Vary: Accept-Encoding` in every answer, and goes out with `Content-Encoding: gzip` and an `ETag` of its own (the same with `-gz` before the closing quote) to a request that accepts gzip and has no `Range` (`master/web/static.go:77-83,105-114`). Any other name → 404; there is no directory listing any more (`GET /static/` → 404). |
| GET (HEAD) | `/healthz` | none | 200 `ok\n`; **503** `unhealthy\n` (text/plain) when the store refuses commits after an I/O failure or does not complete an empty read and an acquisition of its writer lock within 2 s, or the coordinator reports a problem (an SSH certificate whose record could not be committed, 09) (`master/web/web.go:330-358`; 13). An unhealthy answer is logged only when the state changes, and an unchanged one once a minute (`master/web/web.go:360-389`). `HEAD` is answered like `GET`, without the body. Since v0.5.21 an enrolled upstream client that isn't sure of the time asks this way, over its pinned connection, and reads only the answer's `Date`, whatever its status (`client/control/control.go:236-249`; [03 §5.10](03-node-api.md)). |
| POST | `/api/register/begin` | none (token) JSON API | `{"token"}` → `{"ceremony","publicKey":CreationOptions}`. Per-address limit 429 (§7.6 a); after cutoff 403; invalid link 400; the link of a superadmin or admin under `enforce`, on a coordinator that can't attest, 403 (§6.12); too many pending ceremonies 429 (§6.2). |
| POST | `/api/register/finish` | none (token) JSON API | `{"token","ceremony","credential","nickname"}` → `{"ok":true,"credential":"<credential row id>"}`; consumes the link. Key checks of §6.5; under `enforce`, a superadmin's or admin's key that is not `hardware` → 403, and the link stays usable (§6.5 step 6, §6.12). The nickname (rules as `/api/keys/rename`) is checked **before** the ceremony is taken, so a bad nickname (400) leaves the ceremony usable. The link is re-validated inside the store transaction and MUST be the one the ceremony began with (else 400 invalid link). Audit action `credential.register`. |
| POST | `/api/login/begin` | none, JSON API | `{"username"}` (trimmed; may be empty) → `{"ceremony","publicKey":RequestOptions}`. Without a valid session: per-address limit (§7.6 a) and ceremony caps (§6.2) of the address; with one (a sign-in again): the user's (§7.6 b, §6.2). 429 either way. |
| POST | `/api/login/finish` | none, JSON API | `{"ceremony","credential"}` → sets cookie, `{"ok":true,"username","expires":<RFC3339 UTC>}`; a session named by the request's cookie is deleted if it is the same user's (§7.2); too many key uses 429 (§6.6). |
| POST | `/api/keys/begin` | session, JSON API | add a key (§7.7): → `{"ceremony","publicKey":CreationOptions,"approval":{"ceremony","publicKey":RequestOptions}}`; no session → 401; per-user limit 429 (§7.6 b); after the cutoff 403; key caps 409/429 (§7.7); a superadmin or admin under `enforce` on a coordinator that can't attest 403 (§7.7); too many pending ceremonies 429 (§6.2). **Changed in v0.5.14:** adds the `approval` ceremony; no longer needs a fresh session. |
| POST | `/api/keys/finish` | session + touch, JSON API | `{"ceremony","credential","nickname","approval":{"ceremony","credential"}}` → `{"ok":true,"credential":id}`; per-user limit 429 (§7.6 c); the `addkey` ceremony must belong to the session's user (else 401 `not signed in`); `approval` a bound `key-add` assertion for that ceremony (§6.11; errors as §5.2). Same nickname rules; key checks of §6.5/§6.12; key caps re-checked (§7.7); audit action `credential.add` with the approving key as actor. |
| POST | `/api/keys/rename` | session, JSON API | `{"id","nickname"}` → `{"ok":true,"label"}`; per-user limit 429 (§7.6 c); empty nickname clears it (label `key-` + first 6 chars of id). Nickname: trimmed, valid UTF-8, ≤ 64 runes, no control chars or U+2028/2029, else 400. Not own / removed key → 404 `no such security key`. |
| POST | `/api/keys/reorder` | session, JSON API | `{"ids":[…]}`: must list every non-removed key of the user exactly once → positions 1..n; else 409 `your list of keys changed; reload the page and try again`; per-user limit 429 (§7.6 c). |
| POST | `/api/keys/remove/begin` | session, JSON API | **New in v0.5.14.** `{"id"}` → `{"ceremony","publicKey":RequestOptions}`: the bound `key-remove` ceremony for that key id (§6.11, §7.7; nothing is checked about the id yet); per-user limit 429 (§7.6 b). |
| POST | `/api/keys/remove` | session + touch, JSON API | **Changed in v0.5.14:** `{"id","ceremony","credential"}` → `{"ok":true,"signedOut":bool}`; per-user limit 429 (§7.6 c); the assertion MUST be the one made for removing this key (§6.11; errors as §5.2, a request without `ceremony` → 400 `this page is out of date; reload it and try again`); then marks the key `removed`, deletes its sessions; refuses (409) to remove the key if it is usable (active, unflagged, classical allowed, and, since round 9, not refused for this user by the hardware-key rule, §6.12) and no **other** non-removed key of the user is usable — an unusable (e.g. flagged) key can always be removed; not own / already removed → 404; clears the cookie if the current session used that key. |
| POST | `/api/logout` | none, JSON API | → `{"ok":true}`, deletes session, clears cookie. Never rate limited. |
| POST | `/api/device/lookup` | session, JSON API | `{"code"}` → request details or 404 (§5.1); per-user limit 429 (§7.6 b). |
| POST | `/api/device/approve/begin` | session, JSON API | **New in v0.5.14.** `{"code"}` → `{"ceremony","publicKey":RequestOptions}`: the bound `enroll-approve` ceremony for that request (§5.2); per-user limit 429 (§7.6 b). |
| POST | `/api/device/approve` | session + touch, JSON API | **Changed in v0.5.14:** `{"code","ceremony","credential"}` (§5.2); per-user limit 429 (§7.6 c). |
| POST | `/api/device/deny` | session, JSON API | §5.4; per-user limit 429 (§7.6 b). |
| POST | `/api/ssh/approve/begin` | session, JSON API | `{"id"}` → `{"ceremony","publicKey":RequestOptions}`: starts the bound ceremony (§6.11) for one pending SSH touch request of the user (`09-ssh.md`); per-user limit 429 (§7.6 b). |
| POST | `/api/ssh/approve` | session + touch, JSON API | `{"id","ceremony","credential"}` → `{"ok":true}`; the assertion MUST be the one made for this request (§6.11, `09-ssh.md`); a request without `ceremony` → 400 `this page is out of date; reload it and approve again`. Per-user limit 429 (§7.6 b). |
| POST | `/api/nodes/rename/begin` | session, JSON API | **New in v0.5.15.** `{"id","name"}` → `{"ceremony","publicKey":RequestOptions}`: the bound `node-rename` ceremony for that node and that name (§7.8), given only for a rename that would not be refused (404, 403, 409, 400 and, since v0.5.22, 429 for the certificates it revokes otherwise); per-user limits 429 (§7.6 b and, new in v0.5.19, e: 20 names, then one every 5 minutes). |
| POST | `/api/nodes/rename` | session + touch, JSON API | **New in v0.5.15.** `{"id","name","ceremony","credential"}` → `{"ok":true,"old","name"}` (§7.8); per-user limit 429 (§7.6 c); the limits on renames, per node (two, then one a day) and for all nodes of the user together, and the room for the certificates it revokes 429 (changed in v0.5.22). |
| POST | `/api/v1/enroll/start` | none | §3. |
| POST | `/api/v1/enroll/poll` | none | §4. Rate limited per client address since round 9 (§4.4). |
| GET | `/api/v1/root.pem` | none | mesh root certificate, PEM, `Content-Type: application/x-pem-file` (`master/coord/nodeapi.go:110-114`). Not restricted by `-node-api-mesh-only`. |
| POST | `/api/v1/node/sync`, `/api/v1/node/renew`, `/api/v1/node/service-cert`, `/api/v1/node/ssh-cert`, `/api/v1/node/ssh-host-cert`, `/api/v1/node/gate`, `/api/v1/node/release`, `/api/v1/relay/sync`, `/api/v1/node/rename` (**new in v0.5.15**) | mTLS | see `03-node-api.md` (and `08`, `09`, `10`, `11`). With `-node-api-mesh-only`, 421 unless the TLS SNI is `master.<mesh_domain>` (03 §2.1). |
| GET | `/api/v1/node/release/{version}/{platform}/{name}` | mTLS | release file download (`10-release-and-update.md`). |

This is the complete list (`master/web/web.go:202-232`, `master/coord/nodeapi.go:31-50`). Since v0.5.22 upstream
registers all of them in one table that names who may call each (anyone, a signed-in user, a node, a node
whose certificate is good for renewing only), and a route without such a name can't be added
(`master/routes/routes.go`; 13); v0.5.22 added, removed and changed no route.
`/device`, `/ssh-approve`, `/midway/authorize`, `/api/device/*`, `/api/ssh/approve*`,
`/api/nodes/rename*` and every
`/api/v1/*` route exist only when the coordinator is attached, which is always the case for
`master serve` (`master/web/web.go:219-232`); the other routes are always present. Every mTLS
route is also rate limited per calling node (03). Compared with v0.5.12, this release adds exactly
five routes: `POST /api/keys/remove/begin` and `POST /api/device/approve/begin` (both v0.5.14),
and `POST /api/nodes/rename/begin`, `POST /api/nodes/rename` and the node API's
`POST /api/v1/node/rename` (all three v0.5.15; the last is specified in 03);
and renames one, `GET /zp/authorize` to `GET /midway/authorize` (since v0.6.0-next); `/api/keys/begin`, `/api/keys/finish`, `/api/keys/remove`
and `/api/device/approve` changed their bodies (above). Compared with the v0.6.0-next contract
and with `2b5e305`, the three v0.5.15 routes are the only new ones, and no route was removed.

HTML pages use `Content-Type: text/html; charset=utf-8`. Error pages (`error.html`) carry the
status shown above and a "Go to sign-in" link. Informative: element ids/`data-*` attributes used
by `app.js` (`signin`, `register`, `addkey`, `keys`, `device-code`, `user-code`,
`lookup-button`, `device`, `enroll-code`, `enroll-name`, `enroll-tranche`, `enroll-system`,
`enroll-remote`, `ip-warning`, `approve-button`, `deny-button`, `sshapprove`, `logout`, `status`,
`midway-post`, `addkey-button`, `nickname`, `devices`,
`data-next`, `data-token`, `data-code`, `data-username`, `data-id`, `data-key-id`,
`data-key-label`, `data-node-id`, `data-node-name`, and the classes `device-actions`,
`node-name`, `node-rename`, `node-rename-form`, `rename-cancel`) are internal to the coordinator's own page/script
pair and need not be reproduced if the script is replaced. (v0.5.20) The title of a page is `<name of the page> · subspace`;
its head links the icon and its header shows the logo, `logo-on-dark.svg` where the browser prefers a dark scheme.
The pictures are the marks of upstream's authors and are **not** under its license (`TRADEMARKS.md` there): another
coordinator uses its own or none, and nothing depends on them.

### 8.3 What a from-scratch coordinator MUST reproduce for interop

- `verification_url` MUST be `https://control_host/device` and that URL MUST lead a human
  (after sign-in) to an approval page where they type the user code — clients and relays print
  it verbatim. A coordinator SHOULD also accept `/device?code=…` (old bookmarks) but MUST NOT
  take the code from the link.
- `fingerprint` in `EnrollStartResponse` and the same value on the approval page (§3.7).
- `/api/v1/enroll/start`, `/api/v1/enroll/poll`, `/api/v1/root.pem` exactly as §§3–4, 8.2, the
  answers of the first two never compressed (§3.8).
- WebAuthn RP ID, origin and credential storage per §6 if existing credentials are to be carried
  over (stored COSE keys and sign counts are bound to the RP ID).
- The `/midway/authorize` and `/ssh-approve` entry points (`11`, `09`), since the gate (`midway`)
  and the client send browsers there. (The gate takes the first from `GateConfig.sign_in_url`, so
  the path is the coordinator's to choose as long as `sign_in_url` names it; the callback path the
  page posts to, `/_midway/callback`, is not, 11 §4.)
- `GET` and `HEAD /healthz` without a credential, and a correct `Date` header on every answer
  (v0.5.21): clients read the time from it, and have only their own clock without it ([03
  §5.10](03-node-api.md)).

The rest of §8 (account pages, JSON API shapes) is normative only for a coordinator that keeps
the `3724ec6` `app.js`; a coordinator with its own UI MAY change it, provided the security
properties are kept: UV required, origin/RP checks, single-use challenges, an assertion bound
to the act for device approval, adding a key, removing a key, renaming a node and SSH touch
approval (§6.11), the approver asked for again in the act's own commit (§6.11), a
new sign-in that replaces the session (§7.2), the hardware-key rule at every point of §6.12
when it is enforced, typed enrollment codes, one answer for the enumerating cases of §3.4, §5.3 and §6.6,
CSRF defence, same-site sign-in redirects (§8.4), the limits of §6.2 and §7.6–7.7, body
deadlines (§7.4), cookie attributes.

### 8.4 Sign-in redirect targets (`safeNext`, `master/web/web.go:242-273`)

After sign-in the browser is sent to `next` only if it is one of this site's pages; anything
else becomes `/home` (upstream finding #16). `safeNext(next)` returns `next` unchanged iff:

1. it is a *plain path*: starts with `/` but not `//`, and contains no byte < 0x20, no DEL (0x7F)
   and no `\` (browsers drop tabs/newlines from URLs, so `/\t/evil.com` would become
   `//evil.com`);
2. Go `url.Parse` succeeds with empty scheme, host, userinfo, opaque part, **fragment** and
   `RawPath` (Go sets `RawPath` when the given escaping differs from its default escaping of the
   decoded path, e.g. `/%2Fevil.com` or `/hom%65`);
3. the decoded path is exactly one of `/home`, `/device`, `/ssh-approve`, `/midway/authorize` (any query
   allowed; `master/web/web.go:242-261`). `/zp/authorize` is no longer in the list: as `next` it becomes
   `/home`.

Otherwise it returns `""`. The same function decides the 303 target for a signed-in visitor of
`/` and the `data-next` attribute; `/static/app.js` repeats the check before navigating. Vectors
(`master/web/next_test.go`): accepted `/home`, `/device?code=ABCD-EFGH`, `/ssh-approve?id=x`,
`/midway/authorize?host=a&state=b`; refused `""`, `/\t/evil.com`, `/%09/evil.com`, `/home\t`,
`/\n/evil.com`, `/\r/evil.com`, `/\x7f/evil.com`, `/\x00`, `//evil.com`, `/\evil.com`,
`\\evil.com`, `https://evil.com/home`, `evil.com`, `/home#frag`, `/%2Fevil.com`,
`/register/abc`, `/api/logout`.

### 8.5 Listener limits (`core/ratelimit/conn.go`, `core/ratelimit/stall.go`, `master/cmd/master/listen.go:199-398`, `master/cmd/master/main.go:291-294,395-406,452-457`)

What a client of the HTTPS listener (browser, enrolling device, node, relay, gate) can observe,
with the default flags. Every per-client limit counts an IPv4 address or IPv6 /64 (a 6to4 or
NAT64 address as the IPv4 address it carries), with twice as many per IPv6 /56 and four times
per IPv6 /48 or IPv4 /24. An *allocation* (an IPv4 /16, an IPv6 /32; the key of §3.5) has no
limit of its own, so that a fleet in one provider's range is not capped; since round 9 it
counts where a full pool decides who makes room.

| Item | `3724ec6` (the v0.5.14 pools, with the changes of round 9, v0.5.22 and v0.6.0 marked) |
|---|---|
| TLS versions | 1.3 only; ALPN `h2`, `http/1.1` (plus the ACME TLS-ALPN protocol) |
| New connections | per client address a burst of 64 (at least `-max-conns-per-client`), then one per 125 ms; one over the rate is closed on arrival, before TLS, and displaces nobody (`master/cmd/master/listen.go:210-219`) |
| Pending connections (accepted, first request not yet made) | 256 per listener (a quarter of `-max-anon-conns`, at least 16); per client address 64 (the larger of the anonymous and node per-client limits); closed 15 s after accept without a first request. A quarter of the pending slots (64) is kept for addresses that held a node connection in the last hour (each node remembered under up to 4 addresses, one owner's nodes under at most about half of the reserve; the list survives a coordinator restart) |
| Node connections (a **current** node certificate shown in the TLS handshake), per listener | 1024 (`-max-conns`); 64 from one client address (`-max-conns-per-client`); at most 8 per node; **new in round 9:** at most 256 for all the nodes of one owner together (a quarter of `-max-conns`, and at least two for each of the 100 nodes one user may own, as far as the pool goes; `master/cmd/master/listen.go:239-247`). A connection over the per-node or the per-owner bound is served as an anonymous one |
| Anonymous connections (all others, past their first request), per listener | 1024 (`-max-anon-conns`); 8 from one client address (`-max-anon-conns-per-client`) |
| Anonymous connection lifetime | closed after 15 s idle, at its first idle moment past 60 s, at 5 min whatever it is doing, and when one write of a response makes no progress for 15 s |
| Node connection lifetime | idle 2 min. **New in round 9:** closed when one write of a response on it makes no progress for 2 min; and judged again every 30 s: a connection whose node has been deleted, or whose certificate has been retired (the node was renamed, transferred or moved) or has run out, leaves the node pool and is served as an anonymous connection from then on, its age counted from that moment, or is closed if the anonymous pool has no room for it. It is not closed outright, since the renewal that replaces a retired certificate may be in progress on it (`core/ratelimit/conn.go:1223-1287`, `master/cmd/master/listen.go:249-262`) |
| Over a limit | the pool makes room rather than refusing. Pending: the victim is a pending connection of the allocation (**new in round 9**), then in it the network, then the address, holding the most pending slots (ties between allocations, and between networks: the one that opened the most connections that went nowhere lately; then a connection that has sent nothing yet; then the oldest), and it gives way only to a newcomer whose own allocation would hold fewer, or as many and has opened fewer lately; two of one allocation are compared by network, then address, in the same way; one pending longer than 5 s gives way to anyone. Anonymous: the connection idle longest of the client whose limit was reached, or of the pool; none idle, the oldest active one past 60 s; none of those either, the oldest of the allocation (**new in round 9**), and in it the network, holding the most anonymous connections, if the newcomer's allocation (or, inside the same one, its network or address) would hold fewer. Refused (closed) only if there is no such victim. Node connections are never displaced; a certificate connection that doesn't fit the node pool (or whose certificate is not current) is served as an anonymous one |
| Requests at once on one HTTP/2 connection (**changed in v0.5.22**; 32 for all before) | **32** if the certificate shown in the handshake is a node's current one, **4** otherwise: browsers, enrolling devices, a certificate good for renewing only. Settled once, at the handshake (`master/cmd/master/listen.go:23-33,86-145`, `core/ratelimit/conn.go:1128-1141`). A connection that shows a current certificate is told 32 even if the node pool had no room for it. **Changed in v0.6.0:** a request counts until its handler is done and its stream has ended, given up by the client or not, and the next one isn't read from the connection before there is room: 32 in the node pool, 4 everywhere else (`master/cmd/master/h2conn.go:18-237`; [03 §2.1](03-node-api.md)) |
| HTTP/2 windows for request bodies (**new in v0.5.22**) | with a node's current certificate 1 MiB for a stream and for the connection; otherwise 64 KiB for both. Frames of at most 16 KiB (1 MiB before) (`master/cmd/master/listen.go:39-58,86-95`) |
| Pace of requests without a node certificate (**new in v0.5.22**) | every request on an *anonymous* connection, whatever its path, is counted per client address: **100** at once, then one per **50 ms** (20 a second), twice that per IPv6 /56, four times per IPv6 /48 or IPv4 /24. One over it is answered like any other, **500 ms later**; none is refused. Since v0.6.0 one whose client has gone by then isn't handled (`master/cmd/master/listen.go:300-330`, `core/ratelimit/stall.go:29-34`) |
| Pace of reading without a node certificate (**new in v0.6.0**) | what *anonymous* connections send, TLS included, per client address: **16 KiB** at once, then **1 KiB** per **250 ms**; twice that per IPv6 /56, four times per IPv6 /48 or IPv4 /24; past it 2 KiB of each connection every 500 ms; four times as much while at most an eighth of the anonymous pool is in use. Pending and node connections aren't paced (`master/cmd/master/listen.go:221-233`, `core/ratelimit/conn.go:89-100`) |
| Request headers | 10 s to arrive, ≤ **16 KiB** (**changed in v0.5.22**; 64 KiB before) in at most **224** fields (**v0.6.0**; 500 before, and room for the 180 cookies a browser may keep for a site), else **431** ([03 §2.1](03-node-api.md)) |
| Request bodies | 15 s on the node API (§3.1), 20 s on the web API (§7.4); no overall read or write timeout (long-polls, downloads). **New in round 9**, on HTTP/1.x: when a request is answered before its body was read to the end (a refusal, a rate limit, no such page), what is left of the body has **2 s** to arrive. If it does, and is at most 256 KiB, the connection is kept; if not, the answer goes out with `Connection: close` and the connection is closed. No time is given when the handler's own read of the body failed, when the client sent `Expect: 100-continue` and nothing was read, or when the answer closes the connection anyway. On HTTP/2 a stream the handler is done with is reset and waits for nothing (`core/ratelimit/stall.go:141-187`, `master/cmd/master/listen.go:273-279`) |
| TCP keep-alive probes | after 60 s of silence |

(v0.5.11–v0.5.12 had the same totals, 8 pending per address, no accept rate, no node reserve,
no per-node limit, no write-stall cut, and displaced the pending connection accepted first.
Through `2b5e305` the node pool had no bound per owner, no recheck and no write-stall cut;
there was no wait for an unread HTTP/1.x body, whose connection counted as busy until its
5 minutes were up; and full pools compared networks only, not allocations. Through v0.5.21 every HTTP/2
connection had 32 requests at once, frames of up to 1 MiB and windows of 1 MiB, headers could be 64 KiB, and
no request was held back for its pace.)

A connection is classified at its first request (`ConnState` active or idle), from the TLS
state (`core/ratelimit/conn.go:1049-1126`): it goes to the node pool only if its client
certificate is a node's **current** one, unexpired, of a node that still exists
(`Coordinator.ConnNode`, `master/coord/renew.go:97-125`); a certificate good only for
renewing, or of a revoked or deleted node, is served as an anonymous connection (the handshake
itself accepts any certificate that chains to the root, `TLSClientAuth`, 01 §5.1). A full pool
is logged once a minute as `connection pool full` (`master/cmd/master/listen.go:360-398`).

Every node behind one address needs a connection of its own, so the node pool's per-client cap
bounds how many nodes can share one NAT address (64 by default; operators raise
`-max-conns-per-client`). All the nodes of one owner share 256 node connections, wherever
they connect from: enough for the 100 nodes one account may own (§5.3 rule 8) at two
connections each, and the relays, which are all `svc-relay`'s, count as one owner's. Browsers and enrolling devices behind one address share 8 anonymous
connections (32 per IPv4 /24). The same pools, with the same limits, apply to the port-80
listener, where every connection is anonymous; since v0.6.0 the paces apply there too, and its 301 has neither a body nor a
`Content-Type`. It also has deadlines for every phase of a
request (headers 5 s, whole request 10 s, response 10 s, idle 30 s, headers ≤ 16 KiB; 13).

**Interop note:** clients MUST tolerate a connection that is closed at any point (on arrival,
before or during the TLS handshake, while idle, when they stop reading a response, or, for
anonymous connections, after 5 min mid-request) and retry the request on a new connection with
backoff; an enrollment poll (§4) or any other request made without a client certificate MUST
NOT rely on one connection living longer than 5 min. Clients MUST present their node
certificate in the TLS handshake (not only after it) for their connection to count as a node
connection, MUST NOT open more than a few connections to the coordinator at once, and MUST NOT
open new connections faster than the accept rate; HTTP/2 clients MUST respect
`SETTINGS_MAX_CONCURRENT_STREAMS`, which is 4 since v0.5.22 without a current node certificate, and the other
settings and windows the coordinator sends; and every client MUST keep the headers of a request, with what
its library adds, under 16 KiB. What a client that doesn't meets, and what it does then, is in
[03 §2.1](03-node-api.md). A page is answered as before: a browser waits, or opens another connection, by itself
(`master/cmd/master/http2_test.go:163-229`). Many nodes behind one NAT that reconnect together (64 TLS
handshakes in flight from one address, 256 per /24) displace each other's pending connections,
and those nodes retry. Since round 9: an HTTP/1.x client MUST send a request's body right
behind its headers (within 2 s) if it wants to keep the connection after an early answer; a
node MUST take the responses it asked for (a write that makes no progress for 2 min ends its
connection); and a node whose certificate has just been retired (it was renamed, §7.8, or
transferred or moved) MUST expect the connection it holds to be treated as an anonymous one
within 30 s, and to be closed like one, and reconnect with the certificate it renews into.

---

## 9. Relay enrollment specifics (summary)

`relay enroll --server URL --name NAME [--state DIR] [--ca FILE] [--fingerprint FP]`
(`relay/cmd/relay/main.go:99-185`):

- `name` validated as a label locally; refuses if `identity.json` exists. A relay's name may
  be a top-level domain's (`aws`): the rule of §3.4 rule 2 against such names does not apply
  to a request for the relay tranche, at start or in the store.
- Generates an ECDSA P-256 identity key and throwaway X25519 and keyx (sx1 KEM, 1701-byte
  public key) keys (§2).
- `EnrollStart{tranche:"relay", datapath:"relay", os, arch, client_version}`; start timeout 20 s.
- Refuses to go on when the coordinator sent no fingerprint, or one other than `--fingerprint`
  (§3.7).
- Prints the verification URL, the user code ("open … and enter the code …") and
  `The approval page must show the same coordinator fingerprint:  <fp>`; polls until
  `expires_at` (or SIGINT/SIGTERM), through transport errors but not through 429 or 5xx (§4.1;
  since round 9 a 429 can also come from the poll limit of §4.4, which a relay polling every
  `interval` stays far below); checks the result against the fingerprint (§3.7).
- Approval requires an **admin or superadmin** (§5.3), with a touch bound to the request (§5.2);
  the node is owned by `svc-relay`, has no mesh address,
  FQDN `<name>.relay.<mesh_domain>`, certificate from the relay intermediate, key lifetime 90 days,
  and a `relays` row with status `disabled`.
- On success stores `identity.json` `{server, ca_file, name, node_id, fqdn, identity_key (PKCS#8),
  cert_chain, root_ca, coordinator_key, enrolled_at}` (0600 in a 0700 dir). `ca_file` is used
  only for enrollment: `relay serve` authenticates the coordinator by the pinned `root_ca` under
  its mesh name `master.<mesh_domain>` (03 §2.1); `coordinator_key` is the 2727-byte tagged key
  (§4.2).
- Prints `Next: give it endpoints and a priority on the coordinator (master relay set), then run
  relay serve.`

---

## 10. Open questions

1. `user_code` collisions among pending requests are not prevented; `byUserCode` returns an
   arbitrary match. Probability is negligible (20^8 codes), but behaviour on collision is
   undefined.
2. A non-relay client that sends `tranche: "relay"` is accepted at start; an admin approving it
   creates a relay-owned node (with the client's real WireGuard key) for which `BuildNetMap`
   refuses to build a map. Intended behaviour is unclear.
3. `/api/device/deny` lets any signed-in user deny any pending code. Whether this is intended (a
   cheap "this is not mine" action) or should require ownership is not stated.
4. `checkPlatform` accepts `datapath: "relay"` for any tranche; a non-relay request with it
   passes start but fails at approval with the store's datapath error (400, generic text).
   Whether start should refuse it is not stated.
5. The name-collision answer of §5.3 rule 4 still tells an approver that a name is held by one
   of their **own** nodes (by design), and `only admins may approve relay enrollments` still
   distinguishes the built-in relay tranche (by design: its existence is not a secret).
6. A repeated `/api/device/approve` by the user who approved a code is answered with the node
   before any assertion is checked (§5.2): within the pending entry's life a session alone gets
   that answer (it reveals only what that user already approved). Whether this is meant is not
   stated.
7. (Settled in round 9.) `enroll_credential_id` records the key that touched for the approval
   (§5.3 rule 6); through `2b5e305` it recorded the session's credential.
8. (Half settled in round 9.) Keys registered before a coordinator had attestation roots have
   an empty kind; whether that refuses anything is now the `hardware_keys` setting, and such a
   key can register again (§6.12), as docs/spec.md now says. `identity.Settings.AdminPasskeys`
   still has no flag or setting that turns it on at `3724ec6`.
9. A commit refused for the account's journal budget reads 429 on every route but
   `/api/device/approve`, where it reads 400 with a text that says nothing of the budget
   (§5.2, §7.9). Whether that is meant is not stated.
10. `/api/nodes/rename` for the name the node already has spends a touch and changes nothing (§7.8; since
    v0.5.22 it takes no token of the limits on renames); the coordinator's page never sends it.
11. A session that the hardware-key rule stopped accepting is not deleted, and is accepted
    again if the rule stops refusing its key before it expires (§7.2: `hardware_keys` set
    back to `warn`). `master config set hardware_keys enforce` says such sessions "have
    ended". Whether they are meant to end for good is not stated.

## 11. Docs vs code

- (v0.6.0) docs/spec.md §10, under "Listeners", has the 20 s, the pace of reading, the 224 fields, how a request counts
  and what port 80 answers, and agrees with the code (§7.4, §8.5). Neither it nor another document mentions the 403 of
  `enroll/poll` for a foreign `Origin` (§4).
- docs/spec.md §3a, §3b and §10 ("Sign-in limits", "Enrollment limits") describe enrollment,
  the sign-in pages, the bound touches and their limits as this chapter does: the typed code,
  the one generic refusal, the sx1 static key check, a touch for every approval and key
  change, the sunset, and the numbers of §3.5, §3.6, §6.2, §7.6 and §7.7; and, since round 9
  and v0.5.15, the poll limit and the body bounds (§3.1, §4.4), the hardware-key rule and its
  setting (§6.12), the node rename (§7.8) and the journal budget (§7.9). (v0.5.18) §3a now has
  the 24 hours a freed name is held, and §3e the rule for when the `/midway/authorize` form
  submits itself, with the short-lived cookie; both as §5.3, §7.8 and §8.2 here. It still does not
  mention the per-algorithm assertion check (§6.6) or the three session changes of §7.2 that
  v0.5.18 made.
- (v0.5.22) docs/spec.md §3 has the third journal budget (§7.9 here); its §3a the new limits on renames, for
  the node's calls, for a node and for all nodes of an owner, and that a rename waits until its certificates
  can be issued again (§7.8); its §10 ("Listeners") the 16 KiB of headers and the 431, the 4 or 32 requests at
  once, the pace of 100 and then 20 a second, and that a body is read only from a caller who is within the limits
  and, where one is needed, has a session (§7.4, §8.5). docs/operations.md has rows for the messages an operator
  meets. All of it agrees with the code. Not in the docs: the windows and the frame size, the texts of the 429s,
  and that a rename to the name the node has takes no token.
- (v0.5.21) docs/spec.md §3a ("Key policy") has the two bounds on an attestation (§6.5: at most
  eight certificates, RSA keys of at most 8192 bits), as the code does. Nothing else that this
  chapter describes was changed in the documents.
- (v0.5.19) docs/spec.md now says: in §0 ("Mesh naming"), that a new node name can't be one that
  answers for the short name of an operator-defined record, a node that is the record's only
  target excepted; in §3a, that a user asks for 20 names on the account page, then one every 5
  minutes (429), and ("Key policy") that "the commit that makes the approved change asks once
  more: the user must be active then, and the touched key one they could sign in with"; in §10
  ("Compression"), that an answer that carries a secret is never compressed, enrollment's among
  them. `docs/operations.md` tells the operator the same of names and records, and `docs/setup.md`
  and `docs/deploy-next.md` make a new registration link with `scripts/deploy-next.sh link`. All
  of it agrees with the code (§3.8, §5.3, §6.11, §7.8). Not in the docs: the texts of the answers;
  that the check at the commit answers `sign-in failed` whatever the reason; and that the
  exception for a record's only target can apply at a rename only, not at an enrollment. What
  remains of earlier releases:
- docs/spec.md §0 says a client "keeps the address it enrolled with" and gets `mesh_domain` and the mesh
  ranges with its network map, and that `gate_domain` reaches only gate nodes. So it is: the enrollment
  result has none of them (§4.2, `core/api/api.go:111-118,331,354-359`; 03 §2.1; 04; 11), and
  `webauthn_rp_id` and `relay_domain` reach no node.
- docs/spec.md §3a ("Key policy") was rewritten with round 9 and now describes key kinds, the
  rule and the `hardware_keys` setting as §6.12 does; its earlier sentence about
  `-attestation-roots`, "Keys registered earlier keep working", which the code of `2b5e305`
  did not bear out for superadmins and admins, is gone. No difference was found between the
  new text and the code (`master/auth/keyrule.go`, `master/auth/auth.go:711-760,846-855`).
- docs/spec.md §5 says the client "refuses to pin a root and key that don't match" the
  fingerprint. It does so by comparing against the fingerprint the coordinator returned at
  `enroll/start` (§3.7), which comes over the same connection; the comparison with the
  approval page is left to the person, unless the operator passes `--fingerprint`.
- (v0.5.20) docs/spec.md was corrected where this section had listed a difference, and now agrees with the code: what
  a client gets of the deployment variables (§0); the five reserved `ip6-…` names (§0; §3.2 here), any other being
  accepted; the touch for the removal of a key, which may be of any of the user's keys, bound to the one that goes
  (§3a; §7.7); a flagged credential, which nothing clears (§3a; §7.1); a taken name, 409 on the account page and
  403 for the node's own call (§3a; §7.8, 03 §12); the warning about a missing PQ credential, on the account page only
  (§3b; §6.7); and the connection that stays open when the rest of an HTTP/1.1 body arrives in time (§10; §8.5).
  The pages no longer say `hyperspace`, in the title, the header or the text after a relay's approval (§8.2).
- The approval refusal for a reused key still says "WireGuard or ML-KEM key" (§5.3 rule 4a)
  although the second key is an sx1 keyx key.
