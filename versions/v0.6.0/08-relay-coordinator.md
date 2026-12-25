<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 08 — Relays and the coordinator (tranche, enrollment, records, sync, tickets, relay host)

Release: subspace **v0.6.0** (commit `3724ec6`, tag `v0.6.0`, branch `main`). Copyright (c) 2026, Mirae Research.

Citations are `path:LINE` relative to commit `3724ec6` (tag `v0.6.0`, branch `main`).

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No endpoint, JSON
field, status code or stored format of relay sync changed, and relays and coordinators of any two releases since
v0.6.0-next still work together (§10.1).

- **Enrollment waits through more**: `relay enroll` polls on after a 429, a 5xx and no answer at all, until its code
  expires (§2.1 step 6, §2.2). Before, a 429 or a 5xx ended it.
- **A coordinator that stops** answers the open long polls at once, with a 503; a relay asks again after 5 s (§4.6).
- The relay's own limits and warnings changed a little (07 §5.1, §8.4, §9).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). No endpoint, JSON
field, status code or stored format of relay sync changed, and relays and coordinators of any two releases since
v0.6.0-next still work together (§10.1).

- **The size of a relay's configuration** (§4.7, new): a relay reads at most 4 MiB, as before. An answer over
  that is now a failure of its own, of which nothing is used, and the relay logs what it means; the
  coordinator logs a warning from 3 MiB on and an error past 4 MiB.
- **No redirects**: a relay follows none, at first contact either (§2.1, §4.6).
- **Poll interval**: `relay enroll` waits at least 1 s and at most 60 s between polls, whatever `interval` says (§2.1).
- **Renames**: the limits on renames by owners changed (§3.4). None of them lets a relay rename itself, and an admin's
  rename has no limit.
- The relay's budget for connections that have not finished their handshake changed (07 §5.1). Nothing between relay
  and coordinator depends on it.

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). No endpoint, JSON
field, status code or stored format changed, and relays and coordinators of any two releases since v0.6.0-next still
work together (§10.1).

- **Ticket key rotation does not depend on the clock** (§5): the new key is dated after every ticket key
  before it, so that it is the one that signs, and a rotation with `--overlap 0` records no `not_before`.
- **A relay forgets the issue times** it remembers from bundles under a ticket key it no longer accepts (§7).
- **`relay enroll` offers TLS 1.3 only** (§2.1 step 4), which is all a master serves.
- **At most four certificates** in a chain that a client presents, to a master (§4.1) or to a relay (07 §5.1).
- The mesh's time (03 §5.10) has no part in this chapter: it is for what nodes check of each other. A relay judges
  tickets, certificates and its cap day by its system's clock, as before, and reads no time in what it forwards.

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). Relay sync, relay enrollment, tickets and the relay
itself are those of v0.5.19. `docs/relay.md` was completed (§11).

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`, 112 commits; README §4). No
endpoint and no JSON field of relay sync or enrollment changed, and a relay needs no change to
work with a coordinator of v0.5.19 or later.

- **Relay sync answers may be gzip-encoded** when the request's `Accept-Encoding` takes gzip
  (§4.3, 03 §5.9). The response holds no secret and MUST hold none.
- **Compact Deliver** (`compact-deliver`) is agreed between a node and a relay alone; the
  coordinator has no part in it (§6.2; the frame: 07 §3.16). `egress_bytes` counts each frame at
  the size it is sent in (§4.1).
- **What a relay may look at in a payload** is stated anew: the header of a WireGuard transport
  message, which the compact form shortens and the receiver restores (§9.2).
- **Approval** of a relay is judged again in the commit that creates it, and a name refused there
  is refused in one way for every reason; the new rule on names that answer for a DNS record's
  short name does not apply to relays (§2.2, §3.4).
- **`relay install`** changes owners inside the state directory only (§9).
- **UDP on Linux** is read and written several datagrams at a time;
  `SUBSPACE_UDP_BATCH=false` turns it off (§9). No datagram differs.
- **Status**: one per burst of refused frames (07 §7). Nothing in relay sync changes with it.

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). No endpoint, field or frame changed. Relay: a 204 that comes sooner than 30 s after its request started is followed by the next request only when the 30 s are over (§4.6); a renewed certificate chain is kept only if the relay can still use it (§4.6); frames from a session's bound address are checked at a pace of their own ([07 §8.4](07-relay-protocol.md)); `relay serve` makes itself undumpable on Linux (§9). Coordinator: a `relay_domain` being set may not lie inside the WebAuthn RP ID (§3.2). Deployment: the relay host's first enrollment pins the coordinator fingerprint the master host gives, and the host keeps everything but root from the instance metadata service (§9; informative).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). Nothing in this chapter changed; the relay is the v0.5.16 binary's behaviour.

**Changes since v0.6.0-next in this chapter.** Each is marked with where it arrived upstream:
*round-9* (the untagged commits between `2b5e305` and v0.5.15), *v0.5.15* or *v0.5.16*; the
`gate_domain` item was already in `2b5e305`. The relay sync request and response (§4.1, §4.3),
the ticket key and bundles (§5, §6.2), the relay engine and the relay's state files (§7, §8)
are unchanged.

- **Relay defaults** (round-9): `RELAY_REQUIRE_BIND_CHECK` and `RELAY_REFUSE_ANY_RELAY_TICKETS`
  are **on unless set to `false`**; they were off unless set to `true`. A relay started with
  no settings gives no UDP binding to a session that did not ask for `bind-check` and refuses
  the any-relay `tickets` bundle (§7, §9, §9.1).
- **Relay names** (round-9): a new node's name may not be a top-level domain's label, except
  in the relay tranche (§2.2).
- **Enrollment** (round-9): the coordinator rate limits enrollment polls and bounds the start
  and poll bodies; a relay's enrollment ends at a 429 (§2.1 step 6, §2.2).
- **Relay sync request body** (round-9): a body longer than 1 MiB is refused, not cut off at
  1 MiB (§4.1).
- **Connection pools** (round-9, informative): the node pool has a share per owner, and every
  relay has the same owner (§4.1).
- **Tombstones** (round-9) also record `held_ip4`; the denylist is as before (§6.1).
- **`master config set`** takes `gate_domain` (`2b5e305`) and `hardware_keys` (round-9)
  besides `relay_domain`; the error for any other variable reads `… only relay_domain,
  gate_domain and hardware_keys can`, and `config show` prints a `hardware_keys` line (§3.2,
  §3.3; 13 §13.6.10).
- **Node rename** (v0.5.15): `POST /api/v1/node/rename` exists; a relay that calls it is
  refused, and a relay is renamed with `master node rename` only (§3.4).
- **Punch calls** (v0.5.16): nothing changes in the relay, which carries a punch call as the
  payload of an ordinary Data frame (§9.2; `07`).
- **Version string**: a release build of this commit reports `v0.6.0` in relay sync (§4.1).

This document covers everything between a **relay** and the **coordinator** (the `master`
binary), how the coordinator puts relays and tickets into node maps, the admin commands that
configure relays, and the relay binary's local state, flags and environment. The node ↔ relay
wire protocol is in `07-relay-protocol.md`.

Sources: `master/coord/{relay,netmap,mesh,enroll,nodeapi,renew,limits,meshtls}.go`, `master/hostctl/relay.go`,
`master/hostctl/commands.go`, `master/db/db.go`, `master/ca/ca.go`, `core/model/model.go`,
`core/policy/policy.go`, `core/validate/validate.go`, `core/api/{api,coordtls}.go`, `core/keyx/keyx.go`,
`relay/cmd/relay/{main,install}.go`, `relay/{state,coordclient,engine}/*.go`, `docs/relay.md`,
`deploy/next/install-relay.sh`.
Tests: `master/coord/relay_test.go`, `master/hostctl/relay_test.go`, `relay/coordclient/
coordclient_test.go`, `relay/engine/{sync,revoke,serves}_test.go`.

**What v0.6.0-next changed in this chapter (against v0.5.12).** The relay sync API, the relay engine,
the relay's state files, its flags and environment are those of v0.5.12. What changed:

- **Names.** The coordinator binary and CLI are `master` (`master relay set`, `master node
  reauthorize`, …; was `hyperspace`), and its mesh TLS name, which an enrolled relay sends as SNI
  and verifies, is **`master.<mesh_domain>`** (`core/api/coordtls.go:33-39`; §4.1, §4.6).
- **Enrollment** (§2): the relay sends a throwaway **sx1 KEM static key** (1701 bytes, made by
  `keyx.GenerateStatic` with an all-zero WireGuard key) where it sent an ML-KEM-768 key; the
  master checks it with `keyx.ValidPublic`. The pinned `coordinator_key` is the master's
  2727-byte tagged sx1 identity key, and the fingerprint covers it (`06` §2). Approval is by a
  key assertion bound to the request, and needs the `admin` role or above (a `superadmin` too).
- **`svc-relay`** has role **`user`** (`member` no longer exists) (§1.3).
- **Ticket keys stay Ed25519** (§5); only maps moved to sx1 signatures.
- The live deployment runs every relay with `RELAY_REQUIRE_BIND_CHECK=true` and
  `RELAY_REFUSE_ANY_RELAY_TICKETS=true` (§9) and the master with `-withhold-from-old-clients`
  (not `-node-api-mesh-only`). (From round-9 those two relay settings are the binary's own
  defaults, §9.1.)
- **No compatibility with v0.5.x**, the old network, whose last release is v0.5.14 (§10).

"(v0.5.x)" tags below name the release that introduced a rule; "(round-9)" and "(v0.5.15)" to
"(v0.6.0)" mark what is new since v0.6.0-next. Every rule applies at v0.6.0.

---

## 1. The relay tranche

### 1.1 Definition (coordinator)

There is exactly one built-in relay tranche per deployment (`master/coord/relay.go:50-98`,
`core/model/model.go:311-323,877-879`):

| Field | Value |
|---|---|
| `name` | `relay` (reserved label; no other tranche may use it) |
| `relay` | `true` |
| `level` | `1000` (`RelayTrancheLevel`, least trusted) |
| `exposed` | `true` |
| `routable`, `gate` | `false` (validation enforces) |
| `subnet4`, `subnet6` | none (validation enforces) |
| `description` | `built-in: relays (docs/relay.md)` (informative) |
| intermediate CA | a tranche intermediate whose name constraint is `relay.<mesh_domain>` |
| SSH CAs | none |

A coordinator MUST create the tranche, its intermediate and the relay ticket key (§5) at
`master init` (`master/cmd/master/main.go:190-192`) and, as an **idempotent migration**,
at every coordinator start for stores that predate relays (`master/cmd/master/main.go:342-346`).
Once the tranche exists, a missing or expiring intermediate is rotated like any other tranche's
(`master/coord/relay.go:73-75`; see `01-pki.md`).

### 1.2 Consequences (coordinator MUST)

- Relay-tranche nodes are **not mesh peers**: they never appear in any node's `peers`, `inbound`,
  `dns`, `search_domains`; no flow, pinhole or route involves them (`core/policy/policy.go:230-235,
  341,371`; `master/coord/mesh.go:181-187`).
- A relay-tranche node calling `POST /api/v1/node/sync` gets **403** `{"error":"relays are not
  mesh peers; use /api/v1/relay/sync"}` (`master/coord/nodeapi.go:217-231`); `BuildNetMap`
  refuses relays (`master/coord/netmap.go:134-136`).
- Relays get no service certificates (`master/coord/nodeapi.go:623-625`, "relays get no service
  certificates").
- Observations reported by relays are not used as peer candidates (`master/coord/netmap.go:442`).
- A relay's FQDN (its identity) is `<name>.relay.<mesh_domain>` (`master/coord/netmap.go:33-37`).
- A relay is never an exit node and never uses one: `MayUseExit` is false when either side is in
  the relay tranche (`core/policy/policy.go:175-194`), so no map gives a relay `exit_clients`.

### 1.3 The service user `svc-relay`

Every relay node is owned by the user `svc-relay` (`master/db/db.go:139-141`), created on demand
when the first relay enrollment is approved (`master/coord/relay.go:153-171`):

| Field | Value |
|---|---|
| `username` | `svc-relay` |
| `display_name` | `relay service user (no sign-in)` |
| `status` | `active` |
| `roles` | exactly `["user"]` (never admin, and not the `service` role; store-enforced, `master/db/db.go:876-879`, whose error text still says "member only") |
| `enroll_tranches` | contains the relay tranche id (added if missing) |

`svc-relay` is an ordinary `user` with no credentials, not a `service` account in the sense of
`core/model` (`RoleService`), although it never signs in either (`master/coord/relay.go:153-171`).

Store invariants (`master/db/db.go:518-519,612-613,880-891,1027-1028`): `svc-relay` can't have credentials
or register keys (so it can never sign in); it may only have the relay tranche in
`enroll_tranches`, and no other user may; nodes in the relay tranche are owned by `svc-relay` and
`svc-relay` owns nothing else. Suspending `svc-relay` would make every relay inactive (§6).

---

## 2. Relay enrollment

Relays use the ordinary device-code enrollment (`02-enrollment-and-web.md`,
`POST /api/v1/enroll/start` and `/poll`) with these specifics.

### 2.1 Relay side (`relay enroll`, `relay/cmd/relay/main.go:99-189`)

1. `--server` and `--name` are required; `--name` MUST be a valid DNS label (`validate.Label`).
   The coordinator checks the name further (§2.2).
2. Refuses if `<state>/identity.json` already exists ("already enrolled as …").
3. Generates an ECDSA P-256 identity key, plus a **throwaway** X25519 WireGuard key and a
   **throwaway sx1 KEM static key** (`keyx.GenerateStatic([32]byte{})`: a fresh P-521 +
   ML-KEM-1024 decapsulation key, labelled with an all-zero WireGuard key, which plays no part in
   the key itself; `relay/cmd/relay/main.go:137-140`, `core/keyx/keyx.go:134-159`). Public halves
   only are sent; private halves are discarded, since a relay is never a mesh peer, but
   `EnrollStart` requires valid keys.
4. Sends `api.EnrollStart` with: `name`, `tranche: "relay"`, `os` = GOOS, `arch` = GOARCH,
   `client_version` = relay version, `datapath: "relay"`, `wg_public_key` (32 B),
   `mlkem_static_pubkey` (the 1701-byte untagged sx1 KEM encapsulation key, `06` §2.4),
   `identity_key` (PKIX DER), `sig` (ASN.1 ECDSA over SHA-256 of `SigningBytes()`), with a 20 s
   timeout (`relay/cmd/relay/main.go:141-151`).
   This first contact uses the **public web PKI** for `control_host` (system roots plus the
   optional `--ca` file) over **TLS 1.3 only**, like every other connection to the master (§4.6; up to
   v0.5.20 the relay offered TLS 1.2 here too, which no master took; `coordclient.New`,
   `relay/coordclient/coordclient.go:60-83`; test `TestFirstContactTLS13`). The relay follows no redirect here either
   (v0.5.22; §4.6): `--server` has to be the coordinator's own URL.
5. The response MUST carry a non-empty `fingerprint`; without one the
   relay refuses with `the coordinator sent no fingerprint to compare with the approval page: not
   enrolling` and does not poll. With `--fingerprint F` the fingerprint sent MUST
   equal `F` after both are reduced to their hex digits in upper case (separators and case are
   ignored), else `the coordinator's fingerprint is <sent>, not the expected <F>: not enrolling`
   (`api.CheckShownFingerprint`, `core/api/coordtls.go:188-209,222-232`).
6. Prints the verification URL and user code and the line `The approval page must show the same
   coordinator fingerprint:  <fingerprint>`; polls `/api/v1/enroll/poll` every `interval` seconds, held between
   **1 and 60** (`EnrollStartResponse.PollEvery`, `core/api/api.go:99-103`, `relay/cmd/relay/main.go:163`; the upper
   bound is new in v0.5.22; a relay SHOULD bound the number it is sent in the same way), until
   `expires_at`: `202` = pending; transport errors, a **429** and any **5xx** = no answer about the request yet, keep
   polling (the last two since v0.6.0; before, they ended the enrollment); any other
   non-200 = fail (`relay/coordclient/coordclient.go:212-235`). The 429
   (round-9) is there because the coordinator rate limits enrollment polls per client address and network
   (20 at once from an address not seen lately, then 8 a second, at most 40 saved up; wider
   prefixes get a multiple; `master/coord/limits.go:340-356,387-396`,
   `02-enrollment-and-web.md`) and answers **429** with `Retry-After`. The relay doesn't read
   `Retry-After`: it polls on at its interval. The limit is sized so that devices polling at the `interval` they
   were given (3 s) are not refused, however many share an address; a relay MUST NOT poll
   faster than `interval`, and SHOULD go on polling after these answers, as upstream's clients do too. It MAY wait
   `Retry-After` seconds first.
7. On success checks the result against the fingerprint it printed
   (`api.CheckEnrollFingerprint`, `core/api/coordtls.go:211-220,234-258`: SHA-256 over
   `"subspace coordinator fingerprint v1\x00" ‖ u32be(len root) ‖ root DER ‖ u32be(len key) ‖
   coordinator key`, first 16 bytes as eight dash-separated groups of four upper-case hex digits;
   the coordinator key is now the 2727-byte tagged sx1 key)
   and refuses to pin a different root/key (`coordinator fingerprint changed during enrollment
   (shown …, got …): not pinning`); then stores `identity.json` (§8) and prints the next step
   (`master relay set`; `relay/cmd/relay/main.go:187`). The approver must type the user code on
   the device page (`02-enrollment-and-web.md`).

A relay MUST NOT enroll with a coordinator that sends no fingerprint: first contact is
authenticated by the public web PKI only, and whoever answers there could otherwise leave the
fingerprint out to switch off both the operator's comparison and the check of what is pinned.
The master always sends one (§2.2).

### 2.2 Coordinator side (`master/coord/enroll.go:219-358,528-717`)

- `StartEnrollment` validates as for any node (name, as below, `os`/`arch`/`datapath`/
  `client_version` tokens with `datapath: "relay"` allowed (`master/coord/enroll.go:194-207`),
  32-byte WG key, a static KEM key that parses as an sx1 encapsulation key (`keyx.ValidPublic`,
  else 400 `bad static KEM public key`, `master/coord/enroll.go:235-239`), P-256 identity key,
  proof of possession) and answers with the coordinator `fingerprint`. The tranche is checked for
  its form only at this step (`relay`, or any valid label), not for existence (`master/coord/enroll.go:256-263`); the
  general limits on enrollment starts are in `02-enrollment-and-web.md`.
- **Name** (the top-level-domain rule is round-9). When the request's `tranche` is `relay`, the
  name is checked with `validate.RelayNodeName`: a label (1–63 characters of `a-z`, `0-9` and
  inner `-`, not a reserved label) that is none of the reserved node names `wpad`, `isatap`,
  `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost`, `ip6-localhost`,
  `ip6-loopback`, `ip6-localnet`, `ip6-allnodes`, `ip6-allrouters`; one of those is refused with
  **400** and the error text `name "<name>" is reserved for nodes`. For every other tranche
  the name may, from round-9, also not be the label of a top-level domain (`validate.NodeName`;
  `02-enrollment-and-web.md`). **Relays are exempt** from that rule: a relay is a peer in no
  node's map and has no name in the mesh DNS, so a relay may be called `aws` or `dev`
  (`core/validate/validate.go:23-62`, `core/validate/tld.go`, `master/coord/enroll.go:220-228`).
  The start goes by the tranche the request names; the store applies the same check, by the
  tranche the node is created in, when the approval commits
  (`master/db/db.go:992-997,1100-1115`).
- **Body bounds** (round-9): the coordinator accepts at most 16 KiB for an enrollment start
  and 4 KiB for a poll and answers a longer body **400** `{"error":"malformed request"}`
  (`master/coord/nodeapi.go:76-84,129-132,163-166`). A relay's start is under 3 KiB.
- `ApproveEnrollment` for the relay tranche, as for every approval, takes a WebAuthn assertion
  made for this request: `BeginEnrollApproval` binds it to the user code and the SHA-256 of the
  device's identity key (`auth.PurposeEnroll`; `master/coord/enroll.go:528-551,588-593`; v0.5.14,
  details in `02-enrollment-and-web.md`); a fresh session alone no longer approves. Then, in the
  commit that creates the node:
  - (v0.5.19) the approver is judged again: the user MUST still exist and be active, and the key
    that touched MUST still be theirs and usable, else `sign-in failed` and nothing is created
    (`Service.Stands`, `master/coord/enroll.go:608-613`, `master/auth/auth.go:677-684`; 02 §5.2);
  - the approving user MUST have role `admin` or above (`superadmin`; `u.AtLeast(RoleAdmin)`),
    else `only admins may approve relay enrollments` (`master/coord/enroll.go:622-628`);
  - owner = `svc-relay` (ensured);
  - the node name MUST be unique among **all** nodes (the refusal names the taken name only if
    the approver owns the node holding it; otherwise it is the general `this enrollment can't be
    approved: …` answer, `master/coord/enroll.go:606-607,637-642`). Nor may it be a tranche's
    name, the first label of a DNS record `<name>.relay.<mesh_domain>`, or a name that a node of
    another owner than `svc-relay` gave up less than 24 h ago. From v0.5.19 all of these get the
    same general answer, and the master's log says which it was (`db.CheckNodeName`,
    `master/coord/enroll.go:643-653`, `master/db/db.go:1257-1280`). The v0.5.19 rule that a node's
    name may not answer for the short name of a DNS record (02 §5.3) exempts relays, which have
    no name in the mesh DNS (`master/db/db.go:1169-1185`);
  - its WireGuard and static KEM keys MUST be held by no other node
    (`master/coord/enroll.go:654-661`);
  - no mesh IP is allocated (`mesh_ip4` zero);
  - `key_expires_at = now + 90 days` (exposed-tranche key lifetime, `KeyLifetime`,
    `master/coord/netmap.go:575-582`);
  - `datapath` is stored as `""` (not `relay`);
  - the node certificate is issued by the relay intermediate for `<name>.relay.<mesh_domain>`;
  - a relay record `{node_id, status: "disabled", created_at}` with no endpoints, priority 0 and
    empty serves is inserted in the same transaction.
- The `EnrollResult` is the same as for any node (`node_id`, `fqdn`, `cert_chain`, `root_ca`,
  `coordinator_key` = the 2727-byte tagged sx1 identity key, `key_expires_at`). The relay stores
  `coordinator_key` in `identity.json` (§8) but verifies nothing with it: it authenticates the
  master by the pinned root (§4.6) and verifies tickets with the Ed25519 ticket key (§5).

**Key expiry.** A relay node becomes inactive 90 days after enrollment
unless its keys are re-authorized: its sync gets 403, certificate renewal fails, and it
disappears from maps. `master node reauthorize <name> [-days N]` sets
`key_expires_at = now + N days` (default and most: the tranche's key lifetime, 90 days for the
relay tranche) (`master/hostctl/commands.go:350-354,1213-1251`); `master relay show` and
`master status` say when a relay's keys have 30, 7 and 1 day(s) left or have expired
(`master/hostctl/relay.go:178-181`, `master/hostctl/commands.go:1192-1205,1254-1269`). A relay
whose keys had expired comes back by itself after `node reauthorize` as long as its certificate
expired no more than 30 days ago (`model.RenewGrace`, `core/model/model.go:472-475`; renewal
rules in `03-node-api.md` §7 and 03 §2.3); past that it must be deleted and enrolled again.

---

## 3. Relay records and admin commands

### 3.1 Model (`core/model/model.go:881-931`, table `relay`, keyed by `node_id`)

| JSON name | Type | Meaning |
|---|---|---|
| `node_id` | string | the relay's node (MUST be in the relay tranche; FK to `node`) |
| `priority` | uint32 | lower is tried first by nodes |
| `endpoints` | array of `RelayEndpoint` | where it listens (`null` when none) |
| `serves` | array of tranche ids, omitempty | tranches whose nodes may use it; empty = all (FK to `tranche`) |
| `status` | `"active"` \| `"disabled"` | |
| `created_at` | RFC 3339 | |

`RelayEndpoint`: `{"transport":"udp"|"tls","host":string,"port":uint16}`.

Validation (store-enforced, `core/model/model.go:911-931`, `master/db/db.go:895-918`):
- status ∈ {active, disabled}; an **active** relay needs ≥ 1 endpoint;
- every endpoint: transport `udp` or `tls`, non-empty host, port ≠ 0;
- every host passes `validate.RelayHost(host, relay_domain)` (`core/validate/validate.go:225-242`):
  an IP literal (any form `netip.ParseAddr` accepts), **or** a valid domain name strictly below
  `relay_domain` (equal to `relay_domain` is refused; names are refused entirely while
  `relay_domain` is unset). No override exists;
- `serves` has no duplicates and never contains the relay tranche;
- the node must be in the relay tranche.

Deleting a node (`master node delete`) also deletes its relay record and relay usage row,
and keeps its unexpired certificates revoked through the `retiredcerts` table (01 §7)
(`master/hostctl/commands.go:306-331`). Deleting a node that is **not** a relay
also writes a tombstone that keeps its WireGuard key on every relay's denylist for 24 h (§6.1).

### 3.2 `relay_domain`

Deployment variable `relay_domain` (`core/validate/validate.go:151-155,195-207`): optional; if set it MUST be a
valid domain, MUST NOT overlap (`Within` either way) `mesh_domain` or `gate_domain`, and MUST NOT
contain `control_host`. It and, from v0.5.16 (upstream `2b5e305`), `gate_domain` are the only deployment variables
that can change after init (`master/db/db.go:431-468`; 13 §13.1). A new `gate_domain` is held to
the same rule from its side: it can't be set to a domain that overlaps `relay_domain`.
**(v0.5.18; `core/validate/validate.go:211-223`, `master/db/db.go:446-450`,
`master/hostctl/relay.go:358-367`)** A `relay_domain` **being set** (first set, or changed) MUST
NOT be the WebAuthn RP ID or lie under it: `master config set relay_domain` and the store refuse
it with `webauthn_rp_id "<rp id>" must not contain relay_domain "<domain>"`. A relay serves
HTTPS under its name on a host trusted less than the master, and a page served from a name
inside the RP ID could ask users' security keys for assertions in the master's name (the mesh
and gate domains were held to this already, 13 §13.1). A deployment whose stored `relay_domain`
lies inside its RP ID keeps it through every other write: the rule is not applied to a value
that is already there, so that it can't stop a network that runs; such a deployment SHOULD move
its relays to a domain outside the RP ID.
The row that holds the deployment variables also holds the `hardware_keys` setting (round-9:
`enforce` or `warn`; 13), which `master config set` changes too (§3.3) and which can't be
unset once recorded. It has no bearing on relays.

### 3.3 Host commands (`master <cmd>`; `master/hostctl/relay.go`)

Positional arguments may precede or follow flags (`master/hostctl/hostctl.go:110`). All writes are
audited store commits; each wakes node and relay long-polls.

| Command | Behaviour |
|---|---|
| `relay list` | table `RELAY PRIORITY STATUS SERVES ENDPOINTS DAY EGRESS/CAP USED REGISTRATIONS LAST SEEN`, sorted by priority then name; usage columns from the last report (live if synced since process start, else persisted); `-` / `never` without a report |
| `relay show <name>` | identity, node id, node status, key expiry (followed by ` (<N> days left; master node reauthorize <name>)` within 30 days of expiry, or `(EXPIRED; …)`), status, priority, serves, one `endpoint:` line each, and the last usage report (incl. `cap reached N times`, relay `version`) |
| `relay set <name> [--priority N] [--serves t1,t2\|all] [--endpoint udp:HOST:PORT]... [--endpoint tls:HOST:PORT]...` | at least one flag required. `--priority` 0..4294967295. `--endpoint` (repeatable) **replaces** the whole endpoint list (duplicates removed); `HOST` lower-cased, trailing dot removed, IPv6 in brackets; port 1..65535; each host checked with `RelayHost`. `--serves` takes tranche **names** (`all` or empty = all; stored as ids). A relay that is **fresh** (disabled with no endpoints, i.e. never configured) becomes **active** when this command sets `--priority` and it ends up with endpoints; a relay an admin disabled stays disabled. Prints `relay <name>: <status>, priority N, serves X, endpoints Y` |
| `relay disable <name>` | status → disabled |
| `relay enable <name>` | status → active; refused if the relay has no endpoints |
| `relay rotate-ticket-key [--overlap D]` | stores a new relay ticket key, which signs from then on; relays keep accepting the key before it for `--overlap` (a Go duration, 0 to 24 h; default 24 h = `api.NetMapLeaseValid`; outside that range refused). Prints `relay ticket key rotated; relays accept the old key for <D> more` or, with 0, `relay ticket key rotated; relays refuse the old key from their next sync` (§5) (`master/hostctl/relay.go:39-43,273-292`) |
| `config show` | deployment variables, one `name value` line each: `control_host`, `webauthn_rp_id`, `mesh_domain`, `mesh_cidr`, `gate_domain`, `relay_domain` (value `(not set)` if empty) and, from round-9, `hardware_keys` (`master/hostctl/relay.go:312-328`) |
| `config set relay_domain <domain>` | lower-cased, trailing dot removed, `Deployment.Check()` applied; refused if any configured relay endpoint name would fall outside the new domain (`master/hostctl/relay.go:359-376`). (`config set gate_domain <domain>` and, from round-9, `config set hardware_keys enforce\|warn [-force]` are the other forms of the command: 13 §13.6.10, 11 §2.4. Any other variable is refused with `"<name>" can't be changed after init; only relay_domain, gate_domain and hardware_keys can`, `master/hostctl/relay.go:330-339`) |

Endpoint text form in output: `udp:host:port` / `tls:[v6]:port`, space separated, `-` when none.
Byte units in `relay list` are decimal (`GB` = 10⁹).

**Interop note:** `relay list` shows `cap_bytes = 0` as `unlimited`, but a relay with cap 0
refuses **all** relaying (`07` §9) (`master/hostctl/relay.go:132-135`).

### 3.4 Renaming a relay (v0.5.15)

v0.5.15 added `POST /api/v1/node/rename` (body `{"name": "<new name>"}`; `03-node-api.md`), with
which a node's owner renames it from the node, and a rename on the account page. Neither
renames a relay:

- A relay-tranche node that calls `POST /api/v1/node/rename` under its node certificate gets
  **403** `{"error":"relays and midway hosts are renamed by an admin (master node rename)"}`
  (`master/coord/rename.go:83-139,156-209`). Before that answer come, in this order,
  authentication and the mesh-name rule as for relay sync (401/409/421, §4.1), the limit on a node's
  calls (**429** with `Retry-After`; two calls at once, then one per 2 hours, whatever the answer,
  `master/coord/limits.go:112-114`), the identity check (**409**
  `node identity changed; renew the node certificate`) and the body (**400** `malformed
  request`). The limits on renames that go through (v0.5.22; 03 §12.2, 13 §13.6.4) come after the 403 and are never
  reached. The upstream relay binary never makes the call.
- The account page offers no relay: relays belong to `svc-relay`, which cannot sign in (§1.3).
- `master node rename <relay> <new-name>` renames a relay, as it did before v0.5.15
  (`master/hostctl/commands.go:332-349`; `coord.RenameNode`, `master/coord/rename.go:56-81`). The
  new name is held to the rules of enrollment (§2.2: `RelayNodeName`, so a top-level domain's label
  is allowed), and it may not be a tranche's name, the first label of a DNS record
  `<new-name>.relay.<mesh_domain>`, another node's name, or a name a node of another owner gave up
  less than 24 h ago (`db.CheckNodeName`, `master/db/db.go:1100-1126,1215-1280`); an admin is told
  which. As at enrollment, a relay may be named like the short name of a DNS record elsewhere in the
  mesh (v0.5.19; `master/db/db.go:1169-1185`). The name the relay gives up is kept from other
  owners' nodes for 24 h (`NameHold`, `master/coord/rename.go:78`, `master/coord/coord.go:498-502`);
  another relay may take it at once, because `svc-relay` owns them all. The command is held to none of the limits on
  owners' renames (`master/coord/limits.go:115-125`, `master/coord/certroom.go:100-104`). The name the relay already
  has changes nothing. Otherwise the relay's certificates are revoked in the same commit, since they
  name the old identity: their serials are in every node's `revoked_serials` and in every relay's
  (§6.1), and the relay's own calls are answered **409** until it has renewed into
  `<new-name>.relay.<mesh_domain>` (§4.1, §4.6, §9). The command prints `<old> is now <new>; it
  renews its certificate automatically`.

What a rename changes for nodes: the relay's entry in `relays` has the new `name` and
`identity`, and `relay_tickets` is keyed by the new name (§6.2). The relay's node id does not
change, and with it the `relay` field of the per-relay bundles, so a bundle issued before the
rename is still accepted by the relay. Until the relay has renewed, its listener presents a
certificate whose serial is revoked, and clients refuse it (`07` §5.1); a running relay renews
within moments, because the commit ends its waiting sync with a new configuration and its
next sync is the one answered 409.

The upstream relay takes `fqdn` in `identity.json` from the renewed certificate and leaves
`name` as it was enrolled (§8, §9), so `relay status` and `status.json` go on showing the old
name; nothing on the wire uses that field.

---

## 4. `POST /api/v1/relay/sync`

Source: `master/coord/relay.go:173-437`, `master/coord/nodeapi.go:47,52-108,182-189`, `master/coord/gzip.go`,
`master/coord/renew.go:221-272`, `master/coord/limits.go:97,368-419`, `core/ratelimit/body.go`,
`master/coord/meshtls.go`,
`relay/coordclient/coordclient.go`, `relay/engine/sync.go`, `relay/cmd/relay/main.go:352-375`.

### 4.1 Request

- Method/path: `POST /api/v1/relay/sync` on `https://<control_host>`.
- Server authentication (upstream finding #11): an enrolled relay connects to `control_host`
  but sends the TLS SNI **`master.<mesh_domain>`** and accepts only a server certificate chaining
  to the mesh root it pinned at enrollment, for that name (§4.6). The master serves that name
  with a mesh-root certificate on the same listener (`master/coord/meshtls.go`,
  `core/api/coordtls.go:20-50,165-186`; `01-pki.md`, `03-node-api.md`). The master's HTTPS listener and
  the relay's pinned client both speak **TLS 1.3 only** (§4.6).
  A master started with `-node-api-mesh-only` answers relay sync (and every enrolled-node
  API call) that did not arrive under that SNI with **421** `{"error":"the node API is served only
  under the mesh certificate (master.<mesh_domain>); update this client"}`
  (`master/coord/meshtls.go:87-109`); by default it serves both, and the live deployment does not
  set the flag (`deploy/next/install-master.sh:200`).
- Connection pools (informative; v0.5.13–v0.5.14): the master's listeners keep pending-connection
  slots per node, and a relay's connection counts as its node's (owner `svc-relay`) only while
  it presents its current, unexpired certificate (`Coordinator.ConnNode`,
  `master/coord/renew.go:97-125`); the pools are specified in `03-node-api.md`. From round-9
  the node pool also has a share per **owner**, `max(total/4, min(total, 200))` connections
  for a pool of `total` (256 of the default 1024), and one over is served as an anonymous
  connection. All relays draw on one share, because `svc-relay` owns every relay (§1.3). Each
  pooled connection's node and certificate are judged again every 30 s
  (`master/cmd/master/listen.go:239-254,353-354`, `master/cmd/master/main.go:291`).
- Auth: **node mTLS** with the relay's node certificate chain, exactly like node endpoints
  (`nodeAuth`, `03-node-api.md`): the chain must verify to the root and the node must exist,
  else **401** with `node certificate required` / `node certificate not valid` / `node
  certificate revoked or node deleted` (`master/coord/renew.go:221-272`). From v0.5.21 a chain of more than
  **four** certificates is refused in the handshake, before any of them is verified
  (`master/coord/renew.go:77-94`, `core/api/peerchain.go:14-30`; 03 §2.2): a relay MUST present its leaf and its
  intermediate and SHOULD present nothing else. The certificate that
  authenticates (details in 03 §2.3) is the one issued last, **or the one the last renewal was asked
  with** until the new one is first used plus one minute (or it expires); any other certificate
  of the node that is still on record, an expired current/previous one (up to 30 days), or a
  retired one gets **409** `{"error":"this node certificate is expired or superseded; renew the
  node certificate"}` here and is accepted only by `/api/v1/node/renew`; a certificate not on
  record for the node gets 401 (`master/coord/renew.go:149-191`).
- Rate limit: per relay node id, a bucket of 30 requests refilled at one per
  2 s (`limitRelaySync`, `master/coord/limits.go:97`), checked after authentication and before
  anything else; when empty the answer is **429** `{"error":"too many requests; try again in
  <N>s"}` with `Retry-After: <N>` (`master/coord/limits.go:368-419`,
  `master/coord/nodeapi.go:182-189`). A relay that long-polls back to back stays far below it.
- Body: JSON `api.RelaySyncRequest`, at most `MaxRequestBody` = 1 MiB; it must arrive within **15 s** of the handler starting.
  A body that is longer, or late, fails as malformed (§4.2 step 3). Round-9: a longer body is
  refused as a whole; before, the first 1 MiB was read and parsed
  (`master/coord/nodeapi.go:70-101`, `core/ratelimit/body.go:28-55`). The body is parsed with plain
  `json.Unmarshal` (unknown fields ignored). `Content-Type: application/json` is sent but not checked.

| JSON name | Type | Required | Meaning |
|---|---|---|---|
| `day` | string | yes | current cap day `YYYY-MM-DD` in the relay's fixed offset; a non-empty value that is not a date in that form is refused (§4.2 step 5) |
| `egress_bytes` | uint64 | yes | bytes counted today (`07` §9): the Deliver frames sent, each at the size of the form it went out in, so a compact one (v0.5.19, 07 §3.16) counts for less than a full one with the same payload (`relay/engine/engine.go:1461-1469`, `relay/engine/compact.go:14-24`) |
| `cap_bytes` | uint64 | yes | configured daily cap (0 = relaying refused) |
| `cap_reached_total` | uint64 | yes | cumulative refused-at-cap frames (never resets) |
| `registrations` | int | yes | live registrations now |
| `version` | string | yes | relay software version (`core.Version`: `v0.6.0` for a release build of this commit, since `scripts/deploy-next.sh:89` takes the version from `git describe --tags --always --dirty` and `scripts/release.sh:171,190` stamps it; a build after the tag reads like `v0.6.0-2-g1a2b3c4`, with `-dirty` from a changed tree, and an unstamped build is `dev`, `core/core.go:10-12`); the coordinator keeps it only if, lower-cased, it is 1–64 characters of `a-z 0-9 . - + _`, else records `""` (`master/coord/relay.go:394`, `master/coord/enroll.go:163-182`) |
| `known_version` | uint64 | yes | `version` of the last `RelaySyncResponse` the relay applied; 0 = none since process start. The relay MUST send the value back unchanged and MUST NOT interpret it (§4.4) |

Example:

```json
{"day":"2026-11-21","egress_bytes":512340,"cap_bytes":1000000000,"cap_reached_total":0,"registrations":3,"version":"v0.6.0","known_version":0}
```

### 4.2 Processing order (coordinator MUST)

1. If the certificate identity's owner or tranche differs from the store (`strict` false) →
   **409** `{"error":"node identity changed; renew the node certificate"}`.
2. If the ticket key does not exist → **503** `{"error":"relay ticket key not ready"}`.
3. Malformed JSON, or a body that is over 1 MiB or did not arrive in 15 s (§4.1) → **400**
   `{"error":"malformed request"}`.
4. If the caller is not an **active relay-tranche node** (node exists, in the relay tranche, and
   `Active`: node status `active`, `key_expires_at` in the future, owner active) → **403**
   `{"error":"only active relays may sync as relays"}`. The relay **record** status does not
   matter here (a disabled relay record still syncs, with `enabled:false`).
5. If `day` is non-empty and not a date `YYYY-MM-DD` → **400**
   `{"error":"day must be YYYY-MM-DD"}` (the report is stored and audited as sent).
6. Record the usage report (§4.5).
7. Take the relay's one long-poll slot: a relay has at most one waiting
   sync. A newer sync from the same relay node ends the one already waiting, which is answered
   **429** `{"error":"replaced by a newer sync from this relay"}` with `Retry-After: 1`, as for
   node sync and gate polls (`master/coord/relay.go:402-405,429-432`). A relay that polls one
   request at a time never sees it.
8. Long-poll loop (deadline `LongPoll`, default `api.DefaultLongPoll` = 55 s):
   - compute the relay's configuration (§4.4) from a consistent view of the store; if the caller
     is no longer an active relay → **403** `{"error":"relay is no longer active"}`;
   - if its `version ≠ known_version` → **200** with the configuration;
   - else wait for a store commit that changes a watched table (then recompute; commits that
     only touch logs, sign-in tables, relay usage or kept renewals do not wake it), the instant an
     active node's keys (or a pinhole or route review date) expire by the clock (then recompute),
     the deadline (→ **204**, empty body), or the client going
     away (no response).

Before step 1 come authentication (401/409) and the rate limit (429), §4.1.
Error bodies are `{"error": "<text>"}` with `Content-Type: application/json`
(`master/coord/nodeapi.go:52-60`).

### 4.3 Response (200)

`api.RelaySyncResponse` (`core/api/api.go:493-521`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `ticket_key` | string | std base64 of the 32-byte Ed25519 public key | key tickets are signed with |
| `previous_ticket_keys` | array of string, **omitted when empty** | std base64 of 32-byte Ed25519 public keys; the master sends at most one | retired ticket keys whose bundles are still accepted while a rotation overlaps (§5, §7) |
| `denylist` | array of string | std base64 of 32-byte WireGuard keys, sorted bytewise ascending, no duplicates; `[]` (never `null`) when empty | keys to refuse (§6.1); only of nodes in the tranches the relay serves |
| `revoked_serials` | array of string, **omitted when empty** | lower-case hex certificate serials (Go `SerialNumber.Text(16)`, no leading zeros), sorted ascending, no duplicates | node certificates to refuse at registration and drop (§6.1, `07` §5.3) |
| `enabled` | bool | | relay record exists and `status == "active"` |
| `serves` | array of string, **omitted when empty** | tranche **ids** (the same ids node certificates carry), sorted ascending | tranches whose nodes this relay may carry traffic for; absent or empty = all (§7, `07` §5.3) |
| `version` | uint64 | never 0 | version of this configuration: an opaque value to compare for equality only (§4.4) |

Example:

```json
{"ticket_key":"Hk3m3l0v2u8Yc3Wq7j1oWvJ0yq0aF8Xk2f0bM9Q4c1E=","denylist":["kq7Cw0n2s6m1xY8b3V9z0aQ4r5t6u7w8y9A0B1C2D3E="],"revoked_serials":["5d1f3a9c0e5d7b2a4c8e6f10b3a7c921"],"enabled":true,"serves":["h4k2m6n3p5q7r2s4t6v2w3x5ya"],"version":11382904471120346021}
```

A relay MUST enforce every field: the scoped denylist and revoked serials (§6.1) are correct
only for a relay that also enforces `serves` (a relay that ignored `serves` would accept nodes of
every tranche but be told only the denylisted keys and revoked serials of the tranches it
serves).

**Compressed answers (new in v0.5.19).** The 200 is the one answer of relay sync that may be
gzip-encoded. When the request's `Accept-Encoding` takes `gzip` and the JSON is 1024 bytes long or
more, the master sends it with `Content-Encoding: gzip` (`master/coord/relay.go:416-419`,
`master/coord/gzip.go:40-64`); a shorter answer, a 204 and every error go out as before. The exact
rules, the padding in the gzip header included, are in 03 §5.9; what is decoded is the same JSON,
so `version` and the table above do not depend on it. For a relay:

- A relay whose HTTP library asks for gzip and decodes it by itself has nothing to do. The
  upstream relay is one: Go's transport adds the header and undoes the encoding
  (`relay/coordclient/coordclient.go:111-115,155-189`), so relays of every version since
  v0.6.0-next get the shorter answer without a change.
- Any other relay MUST either send no `Accept-Encoding` that takes gzip, and gets plain JSON, or
  decode the body before it parses it.
- A limit on the size of an answer MUST count **decoded** bytes, and decoding MUST stop at it. The
  upstream relay reads at most 4 MiB of decoded JSON; what it does with a longer answer is in §4.7.

`RelaySyncResponse` holds no secret, and because it may travel compressed a coordinator MUST NOT
add one to it (`core/api/api.go:493-495`, `master/coord/gzip.go:16-23`).

**Interop note:** `version` uses the full uint64 range. A relay implementation MUST
parse it as an unsigned 64-bit integer (not a float or signed integer) and echo it exactly.

### 4.4 Configuration and versions (coordinator)

- Configuration = (ticket public key, enabled, sorted denylist, revoked serials, serves,
  previous ticket keys) (`relayConfig` and `buildRelayConfig`, `master/coord/relay.go:216-328`).
  The master computes each relay's configuration once per mesh view and set of
  ticket keys and reuses it for every wake-up of the long-poll (informative,
  `master/coord/relay.go:215-255`).
- **Version rule.** `version` is a digest of the configuration's content:
  the first 8 bytes, big-endian, of SHA-256 over

  ```
  u32be(32) ‖ ticket_key ‖ u32be(1) ‖ enabled byte (0/1)
  ‖ u32be(count) ‖ for each denylist key:    u32be(len) ‖ key
  ‖ u32be(count) ‖ for each revoked serial:  u32be(len) ‖ serial (ASCII hex)
  ‖ u32be(count) ‖ for each serves entry:    u32be(len) ‖ tranche id (ASCII)
  [ ‖ u32be(count) ‖ for each previous ticket key: u32be(len) ‖ key ]   (only when non-empty)
  ```

  with 0 replaced by 1 (`relayConfigVersion`, `master/coord/relay.go:330-373`). The same
  configuration therefore has the same version in every coordinator process, and versions do
  **not** grow: a relay MUST compare `version` for equality only and MUST NOT assume ordering.
- `known_version = 0` never equals a current version, so a relay's first sync after starting is
  always answered at once.
- After a coordinator restart an unchanged configuration has the version the relay already
  holds, so the relay's sync is held (204 at the deadline), not answered with a redundant 200.
- The previous-keys part is appended only when the list is non-empty.

A from-scratch coordinator need not reproduce the digest; it MUST ensure: `version ≠ 0`; a
changed configuration never gets a version the relay may hold for a different configuration
(across coordinator restarts too); an unchanged configuration keeps its version at least within
one process.

Note: revoked serials leave the list when the certificate's `not_after` passes and tombstoned
keys leave the denylist when the tombstone ends (§6.1); both change the configuration without a
store commit, and a waiting relay sees them at its next answer (long-poll deadline, any watched
commit, or a key-expiry instant). A node's keys expiring by the clock wakes the long-poll at
that instant (§4.2). The end of a ticket-key overlap (§5) is likewise not a wake-up:
relays learn that the previous key is gone at their next answer, at most one long-poll (55 s)
later.

### 4.5 Usage persistence (coordinator)

`recordRelayUsage` (`master/coord/relay.go:190-214`) keeps the latest report per relay in memory
with `last_seen = now`, and writes it to the store table `relayusage` (`db.RelayUsageRow`:
`{"node_id","report":<RelaySyncRequest>,"at"}`, `master/db/db.go:143-149,715-722`, actor = the
node, action `relay.usage`) when any of these holds:

- there is no earlier in-memory report for this relay (first report since process start);
- at least `relayUsagePersistEvery` = **1 hour** since the last persist;
- `day` or `cap_reached_total` changed **and** at least `relayUsagePersistMin` = **1 minute**
  has passed since the last persist (`master/coord/relay.go:27-35`).

Persist failures are logged and ignored. `RelayUsages` merges persisted rows with the live
in-memory reports (live wins) for `relay list`/`show` (`master/coord/relay.go:173-188`).

The `relayusage` table is not watched, so a usage persist does not change any node's map or
wake any long-poll (`master/db/db.go:715-722`,
`master/store/store.go:651-662`).

### 4.6 Relay client behaviour (`relay/engine/sync.go`, `relay/cmd/relay/main.go:277-400`)

- HTTP client (`coordclient.NewPinned`, `relay/coordclient/coordclient.go:85-145`;
  `core/api/coordtls.go:165-186`): dials `identity.json`'s `server` URL (`https://<control_host>`)
  with **TLS 1.3 only** (with 1.2 the node certificate, which names the relay, its owner and
  tranche, would cross in clear), **SNI and verified name `master.<mesh_domain>`**
  (`api.CoordinatorServerName`, `core/api/coordtls.go:33-39`), and the pinned `root_ca` as the **only** trusted
  root (system roots and the `--ca` file are not used after enrollment). `<mesh_domain>` is the
  single permitted DNS domain of the pinned root's name constraints; a root without exactly one
  is refused and the relay does not start. Client certificate = current relay identity (read at
  each **new** handshake); HTTP/2 attempted; idle pooled connections kept 90 s; dial timeout
  30 s; response-header timeout `DefaultLongPoll + 15 s` = 70 s; overall timeout `+20 s` = 75 s;
  responses read up to 4 MiB, counted after a gzip-encoded answer is decoded (§4.3, §4.7)
  (`relay/coordclient/coordclient.go:98-145,170`).
- **No redirects (changed in v0.5.22).** The coordinator answers no call of a relay's with a redirect, and a
  relay SHOULD NOT follow one (03 §3): a 3xx is an error like every status but 200 and 204 (and 202 to an enrollment
  poll), at first contact too (`stay`, `relay/coordclient/coordclient.go:114,121-123`). Slashes at the end of
  `server` are dropped before a path is appended (`relay/coordclient/coordclient.go:116-118`): a path that
  begins with two would be answered with a redirect to the one that begins with one.
- TCP keep-alive on the coordinator connection: first probe after 45 s of
  silence, then every 45 s, the connection given up after 4 unanswered probes
  (`relayproto.TCPKeepAlive`, `core/relayproto/relayproto.go:72-77`;
  `relay/coordclient/coordclient.go:107-110`). Informative.
- A relay MUST NOT authenticate the coordinator by the public web PKI after enrollment: the ticket
  key, denylist, revoked serials, serves and renewed certificates all arrive over this channel.
- Loop (`RunSync`, `relay/engine/sync.go:25-73`):
  - **204** → (v0.5.18) wait `30 s − elapsed` since the request was sent, so the next request
    follows at once only if the coordinator held this one for 30 s or longer (its long poll
    does); backoff reset to 5 s. Up to v0.5.17 the relay polled again immediately whatever the
    time, and a coordinator that answered 204 at once was asked without pause;
  - **200** → apply (§7); wait `30 s − elapsed` (`SyncInterval`) if nothing changed, **1 s** if
    the configuration changed; cache the configuration to `config.json`;
  - **409** → renew the certificate (`POST /api/v1/node/renew`) and retry once in the same attempt;
  - **401** (also after the 409 retry) → open a new coordinator connection (below)
    and retry once in the same attempt (`relay/cmd/relay/main.go:352-375`);
  - any other error (403, 400, 429 including the "replaced" answer of §4.2, 503, a redirect, a second
    401, a 200 that is too large (§4.7), breaks off or doesn't parse, transport) → keep serving on the cached
    configuration, back off 5 s, doubling to 60 s. `Retry-After` is not read. The first failure after a sync that
    worked is logged, `coordinator sync failed; serving on cached configuration`, and the last one is in
    `status.json` (`relay/cmd/relay/main.go:380-399,456-478`); informative. **(v0.6.0)** A coordinator that stops ends
    the open long polls with **503** `{"error":"the coordinator is stopping; try again"}` ([03 §5.4](03-node-api.md)), so a
    relay is back about 5 s later, or as soon after that as the coordinator is.
- The relay MUST keep forwarding on its cached configuration while the coordinator is unreachable
  or refusing (tickets still expire, bounding the damage).
- After a successful renewal a relay MUST make its next coordinator requests on a **new** TLS
  connection presenting the new chain. After saving the renewed chain the relay replaces its HTTP client with one that has no connections and closes the old one's idle
  connections; a request in flight finishes on the old connection (`Client.Reconnect`,
  `relay/coordclient/coordclient.go:46-59`; `relay/cmd/relay/main.go:325-345`). Renewals are
  serialized (one at a time).
- **A renewed chain is kept only if the relay can still use it (v0.5.18;**
  `relay/state/state.go:79-130`**).** Before it saves a renewal answer the relay checks that
  (1) the leaf's public key is its own identity key; (2) the leaf chains, through the other
  certificates of the answer, to the **pinned** `root_ca`, both for TLS client use and for TLS
  server use, judged at the latest `NotBefore` of the certificates given (the relay's clock is
  not consulted: a leaf the CA just issued is taken as current); and (3) the leaf's first DNS
  name is `<label>.<domain>` with `<domain>` equal to everything after the first label of the
  relay's present FQDN (an admin may rename a relay, so the label may change; the name is then
  taken as the new `fqdn`). An answer that fails any of them is refused (`state: renewed
  certificate is not for this relay's key`, `… does not chain to the mesh root: …`, `… names no
  relay`, `… is for "<name>", not a relay under <domain>`), nothing is saved, and the relay goes
  on with the certificate it has. Up to v0.5.17 any answer whose leaf parsed was saved, and a
  chain the relay could not use left it unable to serve nodes or to reach the coordinator to
  renew again. A relay SHOULD make these checks; a coordinator's answers pass them already
  (01 §3.5).

The master accepts the certificate a renewal was asked with until the new one is first used
(plus one minute) or it expires, then answers it **409** (§4.1); a relay that kept a pooled
connection after renewing would therefore fail every sync once that certificate is refused. A
coordinator implementation MAY close the connection after answering a successful renewal (HTTP/2
GOAWAY or `Connection: close`) to protect such clients (derived from
`master/coord/renew.go:28-58,149-191,322-332`).

A coordinator answers a renewal that is not due (more than half the 7-day lifetime left, same
identity and name, certificate not retired) with **429** and `Retry-After`
(`master/coord/renew.go:336-369`), which does not affect relays (they renew with fewer than
3 days left), and rate limits renewals to 3 per hour per node (`master/coord/limits.go:58`).

**Interop note:** a relay whose **node** was disabled or quarantined gets 403 and keeps forwarding
on its cached configuration (until registrations' tickets expire), but nodes stop receiving it in
their maps. To stop a relay from forwarding at once, use `master relay disable` (sent as
`enabled:false`).

**Interop note (versions):** there is no compatibility with relays or coordinators of the old
network, v0.5.14 and earlier (§10). A relay MUST accept TLS 1.3 from the master; a coordinator that offers only TLS 1.2
cannot be reached by relays or nodes.

Note: docs/relay.md says "a master that answers at once is asked every 30 s". From v0.5.18 that
holds for a 204 as well as for a 200 without a change; the relay still asks again 1 s after an
answer that changed its configuration, and at once after a request that was held for 30 s or
more. (Up to v0.5.17 a 204 was always followed at once.)

### 4.7 The size of a configuration (new in v0.5.22)

A relay takes a configuration whole or not at all.

**Relay.**

- The upstream relay reads at most **4 MiB** (4,194,304 bytes, decoded; `maxAnswer`,
  `relay/coordclient/coordclient.go:125-128`) of an answer. If a 200 is one byte longer, or breaks off, nothing of it is
  used: the call fails, for the longer one with `coordinator: the answer is larger than the 4 MiB a relay reads`
  (`ErrTooLarge`; `readAnswer`, `relay/coordclient/coordclient.go:130-145,170-173`). An answer with any other
  status counts by its status, whatever its text is.
- The sync has then failed like any other (§4.6): the relay goes on with the configuration it has and backs off. While
  the coordinator's configuration stays that large, no revoked serial, denylisted key, `serves`, `enabled` or
  ticket key reaches the relay. That does not pass by itself, so the relay logs it as an error of its own, when
  it happens and then at most once an hour: `the relay configuration is larger than this relay reads; serving
  on the one it has: revoked certificates, denylist and ticket keys stay as they are until the coordinator
  sends a smaller one` (`syncFailures.note`, `relay/cmd/relay/main.go:456-478`; informative).
- A relay implementation MUST take an answer of up to 4 MiB, because the coordinator goes by that number (below). It
  MUST NOT use a part of an answer that is longer than it reads, that breaks off or that does not parse, and
  MUST keep the configuration it has then. It SHOULD tell its operator of an answer that is too long in words
  of its own, apart from a coordinator that can't be reached.

**Coordinator.**

- It sends a configuration whatever its size, and notes the size, uncompressed, of each one it sent
  (`noteConfigSize`, `master/coord/gzip.go:66-92`, `master/coord/relay.go:416-419`). From **3 MiB** on it logs the
  warning `a relay configuration is near the size a relay reads, or over it` (`node`, `bytes`, `limit`,
  `revoked_certificates`), and past 4 MiB the error `a relay's configuration is larger than a relay reads: the relay
  keeps the one it has until this one is smaller` (`relay` in place of `node`), once an hour for each relay at the most.
  The log lines are informative.
- Nearly all of a configuration of that size is `revoked_serials`, at about 35 bytes each: 4 MiB holds some
  120,000. A serial leaves the list when its certificate expires, within 7 days.
- What keeps the list short is the bound on the certificates on record, per node and per owner (13 §13.3.7). A
  coordinator implementation MUST keep a relay's configuration within 4 MiB in any network it is meant for, by such a
  bound or another, and SHOULD tell its operator before the size is reached. It MUST NOT shorten the
  list to fit: every serial of §6.1 belongs in it.

---

## 5. Relay ticket key lifecycle

- **Creation:** an Ed25519 key with purpose `relay-ticket`, no tranche, stored in the `key`
  table, its 32-byte seed sealed with the KEK (like the route-assertion key), created by
  `EnsureRelay` at init or at the first start of a coordinator that has none
  (`master/coord/relay.go:54-67`, `master/ca/ca.go:59-63,104-114,304-318,356-361,606-636`).
- **Use:** the coordinator signs each node's ticket bundles with the **newest** ticket key (by
  `created_at`) when a map is sent (§6.2) and sends its public key in every relay sync response.
  If there is no key, maps carry no `tickets` and no `relay_tickets`, and relay sync returns 503.
- **Signature:** `sig = Ed25519(ticket_key, payload)` over the raw JSON bytes of `api.Tickets`
  (Go `json.Marshal` field order `src_node, src_key, dsts, issued, expires`, then `relay` when
  non-empty; `core/api/api.go:400-412`), no context string. Verifiers MUST check the signature
  over the `payload` bytes as received and only then parse them (`core/api/api.go:418-429`).
- **Rotation:** `master relay rotate-ticket-key [--overlap D]` (§3.3;
  `RotateTicketKey`, `master/coord/relay.go:100-151`; tests `TestRotateTicketKey`,
  `TestRotateTicketKeyClockSetBack`) stores a new ticket key with `created_at = now` and, for D > 0,
  `not_before = now + D`, where `not_before` here means "when the key before this one
  stops being accepted". **(Changed in v0.5.21)** If a ticket key already in the store has a `created_at` that is not
  before `now` (it was made while the master's clock ran ahead), the new key's is one nanosecond after the
  latest of them, so the new key is always the newest; and with D = 0 the key has no `not_before` at all
  (the field is left out), which means that the key before it is not accepted, whatever the clock says
  later. From the commit on, the new key signs; every waiting node sync and relay
  sync is woken, and because the ticket key is part of the map digest (§6.2) every node is sent a
  new map with bundles under the new key. Until `not_before`, relay sync lists the key before the
  newest in `previous_ticket_keys` (`PreviousTicketKey`, `master/ca/ca.go:613-623`; none without a
  `not_before`); only the
  newest key and the one before it are ever accepted, so rotating again during an overlap ends
  that overlap for the key before the previous one. There is no schedule: rotation is by hand.
- **Relays during a rotation (§7):** a relay accepts a bundle that verifies under
  `ticket_key` or any key in `previous_ticket_keys`, and at each applied configuration drops every
  registration whose bundle verified under a key no longer in either. With the default overlap
  (24 h, the bundle lifetime) no node loses a registration: nodes get bundles under the new key at
  once and the old bundles expire within the overlap. With `--overlap 0` (for a key that must not
  be trusted any more) relays drop every registration made under the old key at their next sync
  and refuse old bundles, and nodes register again once their new map arrives. From v0.5.21 they also
  forget the issue times they remember from bundles under it (§7).
- **A coordinator built elsewhere** MUST sign with the key it made last, and after a rotation without overlap
  MUST NOT list the key before it again, whatever its clock does. After an overlap has ended it SHOULD NOT list
  that key again either (upstream does, if its clock is set back to before `not_before`,
  `master/ca/ca.go:613-623`). Relays go by the lists alone (§7), and know nothing of `created_at` or
  `not_before`, which are the store's.
- **Algorithm:** the ticket key is and stays **Ed25519** at v0.6.0 (32-byte public key,
  64-byte signature, `unsealSigner` refuses anything but a 32-byte sealed seed for this purpose,
  `master/ca/ca.go:110-115`). v0.6.0-next moved the master's **identity** key, which signs
  network maps, to the sx1 suite (`master/ca/ca.go:231-246`, `06` §2.5), but not the ticket key,
  the route-assertion key or the SSH CAs. A relay MUST NOT expect a suite-tagged ticket key.

---

## 6. Denylist, relays and tickets in node maps

### 6.1 Denylist and revoked serials (`master/coord/relay.go:216-328`)

The denylist sent to a relay is, sorted bytewise with duplicates removed:

1. the WireGuard public keys of all nodes that are **not Active and not in the relay tranche**
   and are in a tranche the relay serves (every tranche when its `serves` is
   empty).
   Not Active = node status ≠ `active` (disabled, quarantined, …), or `key_expires_at ≤ now`, or
   owner not `active` (e.g. suspended) (`core/policy/policy.go:167-173,196-200`). Relay nodes are never
   denylisted (their WireGuard keys are throwaway);
2. the WireGuard public keys of **deleted nodes**, for
   `api.NetMapLeaseValid` = 24 h after the deletion, unless a node that exists now holds the same
   key, and only if the tombstone's tranche is one the relay serves (a tombstone with no tranche
   goes to every relay) (`master/coord/relay.go:314-323`). `master node delete` records a row in the table
   `tombstone` (`{"node_id","node_name","wg_pubkey","tranche_id","held_ip4","held_names","owner_user_id","deleted_at","until"}`,
   with `tranche_id`, `held_ip4`, `held_names` and `owner_user_id` omitted when empty; `held_ip4`
   (round-9) is the array of mesh addresses the node left behind, which no other node is given
   while the row lasts, and `held_names` and `owner_user_id` (v0.5.18) are the names it left
   behind and whose they were, for the rule that keeps a name from other owners' nodes for 24 h
   (13); none of the three has a part in the denylist; `until = deleted_at +
   24 h`; none for a relay node; rows past `until` are pruned at the next deletion)
   (`RetireNode`, `master/coord/netmap.go:634-674`; `master/db/db.go:161-184,729-738`). Reason
   given upstream: a deleted node is in no snapshot, so nothing else named its key, and the
   tickets it was last issued stay valid at every relay for up to a map lease.

A coordinator MUST keep a deleted node's WireGuard key on the denylist until every ticket bundle
it issued to that node has expired, and MUST NOT list a key that a currently existing, active
node holds only because an earlier node with that key was deleted.

Changes reach waiting relays within moments (the long-poll wakes on the commit; test
`TestRelaySync`). A key expiring by time alone wakes the long-poll at that instant (§4.2).

`revoked_serials` (how long it can get: §4.7, 13 §13.3.7) is the same list the network map carries
(`revokedSerials`, `master/coord/netmap.go:595-631`; `04-netmap-and-policy.md`): for every node
that is not Active (relays included), every unexpired certificate on record for it: its current
node certificate, its **superseded node certificates** that have not expired,
and its service certificates; plus, for every node, the serials of certificates retired before
expiry (issued for an owner, tranche or name the node no longer has) that have not yet expired;
plus the unexpired certificates of deleted nodes (`retiredcerts`); sorted,
duplicates removed. Serials are `SerialNumber.Text(16)` (lower-case hex). A relay matches them
against the serial of the client certificate a registration was made with (`07` §5.3, §5.5).
Certificates superseded by an ordinary renewal of an **Active** node are **not** listed (the
coordinator stops accepting them for its own API, §4.1); a renewal after a rename does list
them (03 §7), and a rename itself retires the node's certificates at once: `master node
rename`, and from v0.5.15 a rename by the node's owner, which a relay cannot have (§3.4)
(`master/hostctl/commands.go:332-349`, `master/coord/rename.go:56-81`).

**Scoped to served tranches.** For a relay with a non-empty `serves`,
`revoked_serials` leaves out the serials of the unexpired certificates of inactive nodes in
tranches the relay does not serve, unless the serial is also among a node's retired
certificates (the tranche those were issued in is not recorded). Retired certificates of nodes
that changed tranche and the certificates of deleted nodes (`retiredcerts`) go to every relay.
A relay that serves every tranche gets the full list (`master/coord/relay.go:285-313`).
Reason given upstream: a relay refuses the nodes of other tranches anyway and has no need to
learn their keys. The network map's `revoked_serials` is not scoped.

### 6.2 Relays and tickets in `NetMap` (`master/coord/netmap.go:73-119,242-293`)

For a node that is **Active** (otherwise the map is quarantined: no peers, **no relays, no
tickets**; `master/coord/netmap.go:161-164`):

- `relays` = relay records with `status == "active"` whose node is Active, and whose `serves` is
  empty or contains the receiving node's tranche id; sorted by `priority` ascending, then `name`
  ascending. Each entry: `{"name": node name, "node_id", "identity": "<name>.relay.<mesh_domain>",
  "priority", "endpoints": [{"transport","host","port"}...], "serves": [...]}` (`api.Relay`,
  `core/api/api.go:378-389`). Omitted (`omitempty`) when empty.
  - `serves` (omitted when empty): the **names** (not ids) of the tranches the relay record serves,
    sorted ascending; absent or empty = all. Only the served tranches this node sees are listed: its
    own tranche and the tranche names its map gives its peers
    (`master/coord/netmap.go:249-254,267-275`). Since a relay is in a map only when it serves the
    node's own tranche, a relay with a non-empty `serves` is never shown with an empty list. The
    client rule below gives the same result as with the full list. A client MUST NOT send to a peer
    through a relay whose `serves` is non-empty and does not contain the peer's tranche name, when
    the map gives the peer's tranche (a peer shown without one is governed by the bundle's
    destinations alone) (client rule and the peer-tranche source: `07` §11.4;
    `client/relaynet/choose.go:44-85,98-107`, `client/relaynet/relaynet.go:354-358`,
    `client/daemon/apply.go:420`).
- `tickets` = `SignedTickets` over `Tickets{src_node: self id, src_key: self WG key, dsts: the
  WG keys of exactly the peers in this map (in peer order; includes reply-only peers), issued:
  the map's `issued`, expires: the map's `lease_expires` (= issued + 24 h, `NetMapLeaseValid`)}`,
  with no `relay` field: the bundle "for any relay". `dsts` is `[]` when there are no peers; the
  bundle is present whenever the ticket key exists (even with no relays). The master still sends
  it in every map (its code comment calls it the bundle "which relays and clients from before
  v0.5.8 use", `master/coord/netmap.go:92-97`); a relay refuses it unless it was started with
  `RELAY_REFUSE_ANY_RELAY_TICKETS=false` (round-9: refusing is the default; §7, §9.1).
- `relay_tickets` (JSON object, omitted when the map has no relays) = one
  `SignedTickets` per relay in `relays`, keyed by the relay's **name**. Its payload is the same
  `Tickets` with `relay` = that relay's **node id** and `dsts` = the WG keys (in peer order) of
  only those peers whose tranche the relay serves (all peers when the relay's `serves` is empty;
  `[]` when none) (`master/coord/netmap.go:92-119,277-283`, `core/api/api.go:364-371,400-412`).
  A relay shown this bundle learns only the peers it may carry traffic for, and the bundle is
  refused by any other relay (§7).
- A client MUST register at a relay with `relay_tickets[<relay name>]` when the map has one, and
  with `tickets` otherwise (`client/relaynet/relaynet.go:308-352`). The master puts every relay of
  `relays` in `relay_tickets`, so the second case does not arise with it.
- Clients MUST hand bundles to the relay protocol unchanged (`07` §5.2) and MUST NOT use relays
  or tickets from a quarantined or lease-expired map (`client/daemon/apply.go:253,489-497`).
- The map's `revoked_serials` also lists revoked **relay** certificates; clients refuse a
  relay whose certificate serial is listed (`07` §5.1).
- Signing is deferred until the map is known to be sent, and the map digest that decides
  "unchanged for this node" covers what the tickets will say but not their times (informative;
  `master/coord/netmap.go:73-85`, `master/coord/limits.go:281-307`; `03-node-api.md`). The digest
  also covers the public ticket key the bundles will be signed with
  (`master/coord/netmap.go:246-248`, `master/coord/limits.go:298`), so a rotation (§5) makes
  every node's map new.

The coordinator does not know or filter by relay software version.

**Compact Deliver needs nothing from the coordinator (new in v0.5.19).** `compact-deliver` (07
§3.16, 07 §5.6) is agreed between a node and a relay when the node registers: the relay grants it to
a session that asked for it and has `bind-check` (`relay/engine/engine.go:697-702`). No field of the
map, of relay sync or of the relay's record says whether a relay has it, and a coordinator MUST NOT
expect a relay to report it. The two ends use a list the coordinator signs: a compact frame names
the sender by its **place**, from 0, in `dsts` of the bundle the session was registered with
(`core/relayproto/compact.go:37-43,82-106`). For the coordinator this means:

- Any order of `dsts` will do, because node and relay read the same signed payload, and the order
  may differ from one bundle to the next. It stands with the session: a bundle with another order
  counts from the registration made with it.
- What carries a bundle MUST hand on `payload` byte for byte, as the signature requires anyway
  (§5). An implementation that reads `dsts` into a set MUST keep the order as well.
- Bundles are as large as before: `dsts` has the same keys as at v0.5.18.

**`serves` enforcement.** `serves` is enforced in three places: the coordinator's map (above),
the relay itself (it is told `serves` as tranche ids in relay sync, refuses and drops
registrations of nodes whose certificate carries another tranche id, and refuses bundles naming
another relay; §7), and the client's choice of relay per peer.

Example `relays` entry:

```json
{"name":"aws","node_id":"q3v7x2k6m4n5p6r7s2t3u2w3xy","identity":"aws.relay.mesh.example.net","priority":10,
 "endpoints":[{"transport":"udp","host":"aws.relay.example.net","port":41900},
              {"transport":"tls","host":"aws.relay.example.net","port":443}],
 "serves":["core","edge"]}
```

Example per-relay ticket payload (the bytes that are signed; `relay` is the relay's node id):

```json
{"src_node":"b2c4d6e2f3g5h7j2k4m6n2p3q5","src_key":"3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","dsts":["kq7Cw0n2s6m1xY8b3V9z0aQ4r5t6u7w8y9A0B1C2D3E="],"issued":"2026-12-04T10:00:00Z","expires":"2026-12-05T10:00:00Z","relay":"q3v7x2k6m4n5p6r7s2t3u2w3xy"}
```

---

## 7. Applying a sync response (relay MUST)

`engine.Apply` (`relay/engine/engine.go:390-487`):

1. If `ticket_key` is exactly 32 bytes and differs from the current key, install it and set
   `ticket_key_since = now`; a key of any other length is ignored (the old one is kept), and
   then `previous_ticket_keys` is ignored too. With a 32-byte `ticket_key`, replace
   the accepted previous keys with the 32-byte entries of `previous_ticket_keys` that are not
   the current key (others ignored).
2. Set `enabled`.
3. Replace the denylist with the 32-byte entries (others ignored).
4. Replace the revoked-serial set with `revoked_serials` (lower-cased; an absent field means
   none).
5. Replace the served set with `serves` (tranche ids; an absent or empty field means every
   tranche).
6. **Immediately drop** every registration whose key is now denylisted, whose client
   certificate serial is now revoked, whose node certificate carries a tranche id
   that is no longer served, or whose bundle verified under a ticket key that is
   neither the current one nor a listed previous one (closing its TLS connection) (tests
   `TestRevokedCertificates`, `relay/engine/serves_test.go`, `relay/engine/hardening_test.go`).
   (v0.5.21) Forget the remembered `issued` times (below) of bundles that verified under such a key
   (`relay/engine/engine.go:461-467`; test `TestRetiredTicketKeyLeavesNoIssueTime`).
7. Remember `version` as `known_version` for the next request.
8. Report "changed" iff the cached form (`config.json` content without `synced_at`, including
   `revoked_serials`, `serves` and `previous_ticket_keys`) changed.

The cached configuration (`config.json`, §8) is loaded at start, so revocations and the served
set survive a relay restart while the coordinator is unreachable (`relay/engine/engine.go:342`).

Effects of the configuration: `enabled:false` → Data refused with `Denied` (registrations and Echo
still work); no ticket key → registrations refused (`07` §5.3).

Registration checks that come from the coordinator's configuration (frame-level
detail in `07` §5.3 and 07 §5.7;
`relay/engine/engine.go:641-744`). A relay MUST refuse a registration, with the `error` text
shown, when:

- the bundle's signature (Ed25519) verifies under neither the current ticket key nor a listed
  previous one, or the key it verified under was retired while it was being checked: `bad
  ticket signature`;
- the bundle's payload has a non-empty `relay` that is not the relay's own node id (the node id
  in its own certificate): `tickets are for another relay`. A bundle with no `relay` (the
  any-relay `tickets`) is refused with `tickets name no relay; update the client`, unless the
  relay was started with `RELAY_REFUSE_ANY_RELAY_TICKETS=false` (§9, §9.1; round-9: refusing is
  the default, where accepting was), in which case it is accepted;
- the served set is non-empty and the tranche id in the registering node's certificate is not in
  it: `this relay doesn't serve the node's tranche`;
- a bundle for the same WireGuard key (`src_key`) with a later `issued` was
  already registered and has not expired: `tickets are older than ones already registered; use
  the newest`. The relay remembers, per key, the newest `issued` it registered until that bundle
  expires or, from v0.5.21, until the ticket key it verified under is retired
  (`relay/engine/engine.go:232-237,461-467,721-732`). A client MUST register its newest bundle and MUST
  NOT go back to an older one (07 §11.2). The relay also answers `Status(Denied)` to a sender
  whose bundle is older than its destination's when the destination's bundle does not list the
  sender (07 §5.7).

**Interop note:** a relay started with `RELAY_REFUSE_ANY_RELAY_TICKETS=false`
accepts the any-relay bundle, so a node of a **served** tranche can register with
`tickets` and then relay to any of its peers, including peers in tranches the relay does not
serve; the per-relay destination filter binds only clients that use `relay_tickets`. The setting
closes that. From round-9 it is on unless set to `false` (§9.1); up to `2b5e305` it was off
unless set, and the deployment script set it, as it still does
(`deploy/next/install-relay.sh:114-118`). The master still sends the any-relay bundle in every map;
docs/relay.md says it is to be dropped "later" (§11).

## 8. Relay state directory

Default `/var/lib/relay` (`relay/state/state.go:30-31`), overridable by `--state` or
`RELAY_STATE`. Directory mode 0700, files 0600, every write atomic: temp file `.<name>.*` in the
directory, fsync, rename, directory fsync (`relay/state/state.go:197-255`). JSON, two-space indented, trailing
newline.

| File | Written by | Content |
|---|---|---|
| `identity.json` | `relay enroll`, certificate renewal | `server` (coordinator URL), `ca_file` (omitempty; used only by `relay enroll`), `name`, `node_id`, `fqdn`, `identity_key` (base64 PKCS#8 ECDSA P-256), `cert_chain` (array of base64 DER: leaf, intermediate), `root_ca` (base64 DER, pinned at enrollment; also the only root trusted for the coordinator), `coordinator_key` (base64 of the master's 2727-byte tagged sx1 identity key; stored, not used by the relay), `enrolled_at` |
| `usage.json` | `relay serve` (every 5 s if changed, at exit) | `day`, `bytes`, `cap_reached_total` (`07` §9) |
| `config.json` | `relay serve`, after each 200 sync | `ticket_key` (omitempty), `ticket_key_since` (omitzero), `previous_ticket_keys` (omitempty, base64), `denylist` (omitempty), `revoked_serials` (omitempty), `serves` (omitempty, tranche ids), `enabled`, `synced_at` (omitzero) (`relay/state/state.go:150-163`) |
| `status.json` | `relay serve`, every 5 s and at exit | informative, for `relay status` (below) |

On start, `relay serve` loads `identity.json` (required: "not enrolled: run relay enroll …"),
`usage.json` and `config.json` (both optional) and serves at once on the cached configuration.
A `config.json` without `serves` is read as "every tranche" until the first sync.

`status.json` (informative; `relay/state/state.go:165-195`): `written`, `version`, `name`, `fqdn`, `udp`,
`tls`, `day`, `relay_egress_bytes_today`, `relay_egress_cap_bytes`, `relay_cap_reached_total`,
`enabled`, `ticket_key_known`, `ticket_key_since`, `denylisted` (count), `serves` (tranche ids,
omitted when empty), `last_sync_attempt`,
`last_sync_ok`, `last_sync_error`, `cert_not_after`, `registrations` (array of `{node_id, key
(base64 WG key), udp, last_seen, expires}`, sorted by node id).

---

## 9. Relay binary: commands, flags, environment, service

`relay <command>` (`relay/cmd/relay/main.go:44-88`); errors print `relay: <err>` and exit 1;
usage errors exit 2.

| Command | Flags (env default) | Notes |
|---|---|---|
| `enroll` | `--server URL` (required), `--name NAME` (required), `--state DIR` (`RELAY_STATE`, else `/var/lib/relay`), `--ca FILE` (extra PEM CA for the control host's TLS cert), `--fingerprint F` (enroll only with the coordinator that has this fingerprint) | §2.1 |
| `serve` | `--state DIR` (`RELAY_STATE`), `--udp ADDR` (`RELAY_UDP`, else `:41900`), `--tls ADDR` (`RELAY_TLS`, else `:443`) | env `RELAY_DAILY_CAP` (default `1GB`), `RELAY_NODE_SHARE` (default `25%`; the part of the cap the nodes of one **owner** use together; `07` §9), `RELAY_DAY_UTC_OFFSET` (default `+09:00`), `RELAY_REQUIRE_BIND_CHECK` (default `true` from round-9, `false` before; any value Go's `strconv.ParseBool` accepts; below and §9.1), `RELAY_REFUSE_ANY_RELAY_TICKETS` (default `true` from round-9, `false` before; same syntax; below and §9.1); stops on SIGINT/SIGTERM; refuses to start on a bad value (also on a cap or share that is NaN or infinite) |
| `status` | `--state DIR`, `--json` | reads `status.json`; "status is stale" if older than 30 s; a line `serves:        nodes of N tranches only (<ids>)` when the served set is not empty; ends with Prometheus-style lines `relay_egress_bytes_today N`, `relay_egress_cap_bytes N`, `relay_cap_reached_total N`, `relay_registrations N` |
| `install` | `--bin PATH` (default `/usr/local/bin/relay`), `--state DIR` (default `/var/lib/relay`) | Linux + root only; needs an existing system user `relay`; copies itself to `--bin`, writes `/etc/relay/relay.env` (if absent) and `/etc/systemd/system/relay.service`, gives the state dir and all that is in it to `relay` (below), `systemctl daemon-reload` + `enable`; restarts the service if already enrolled |
| `version` / `--version` | | prints `relay <version>` |

An environment variable set to the empty string counts as unset (`envOr`,
`relay/cmd/relay/main.go:90-95`).

(v0.5.18; `relay/cmd/relay/main.go:72-74`, `core/dumpable_linux.go`) On Linux `relay serve` first
makes its process undumpable (`prctl(PR_SET_DUMPABLE, 0)`: no ptrace attach or `/proc/<pid>/mem`
by other processes of the same user, no core file); a failure is the warning `relay: warning:
memory stays open to same-user processes: …` on stderr. Informative.

**`relay install` changes owners inside the state directory only (changed in v0.5.19; security;**
`relay/cmd/relay/install.go:140-146,167-186`**).** On an upgrade the command runs as root over
the state of a relay that is running and may write to that directory meanwhile. It opens the
directory once and changes every owner relative to it (Go's `os.Root`), so no step leaves it: a
symbolic link in it gets the new owner itself and is not followed, also where a directory on the
way has become one. An entry that has gone meanwhile is skipped; a state directory that isn't
there, and any other failure, is an error that ends the install before the unit file is written.
An installer that gives a relay's state to its user as root MUST have the same bound.

**UDP in batches (new in v0.5.19; informative;** `core/udpio/udpio.go:3-25`,
`relay/engine/engine.go:1142-1239`**).** On Linux (amd64, arm64) `relay serve` reads the datagrams
that are waiting with one system call and sends what they cause together, 64 at the most, in the
order it was made. It never waits for a datagram to go with another, each frame is checked,
charged and answered by itself, and what is on the wire is the same datagrams as before; where
the system or a sandbox refuses the calls it is one datagram per call (07 §8.5). The environment variable
`SUBSPACE_UDP_BATCH` set to exactly `false` turns it off, for the relay in
`/etc/relay/relay.env` and after a restart: for a host whose network driver mishandles the joined
packets, which shows as small packets that pass and large transfers that stall
(`docs/operations.md:656`). `relay install` does not write the variable into the file.

*(informative; the reference deployment, since v0.5.18)* `deploy/next/install-relay.sh` takes a sixth
argument, the coordinator's fingerprint, which `scripts/deploy-next.sh install-relay` reads from
the master host with `master fingerprint` (12 §12.3.6): a first enrollment runs `relay enroll
--server https://CONTROL_HOST --fingerprint <F> --name NAME` and is refused without one (`relay:
no coordinator fingerprint to enroll with …`), so what the host pins for good is the coordinator
with that fingerprint and not whatever answered for the name with a certificate the web PKI
takes (§2.1). An upgrade needs none. The script also loads an nftables table (`imds_guard`,
kept in `/etc/imds-guard.nft` and loaded at boot by `imds-guard.service`) that refuses the
instance metadata service's two addresses to every user id but root's; the `relay` unit was
kept from it already (`docs/deploy-next.md`).

`RELAY_REQUIRE_BIND_CHECK` (`relay/cmd/relay/main.go:199-222,245-248,275`,
`relay/engine/engine.go:137-144,1358`): when on (the default from round-9), a session whose node did not ask for the
`bind-check` capability at registration gets **no UDP binding** and is served on its TLS stream
only; with `false` such a session binds the source address its Bind arrives from.
Every client since v0.6.0-next asks for the capability. The capability and its frames are in
`07` §6.5. A session without it is not given `compact-deliver` either (v0.5.19, §6.2).

`RELAY_REFUSE_ANY_RELAY_TICKETS` (`relay/cmd/relay/main.go:199-222,245-248,275`,
`relay/engine/engine.go:145-149,673-674`): when on (the default from round-9), registrations whose bundle names no relay
(the any-relay `tickets` bundle) are refused with `tickets name no relay; update the client`
(§7). Clients that register with `relay_tickets`, as every client since v0.6.0-next does, are
unaffected. The env file `relay install` creates names both settings, commented out, as
`=false` (below).

**Live deployment (informative).** `deploy/next/install-relay.sh` installs the relay with
`relay install`, sets `RELAY_DAILY_CAP`, and writes `RELAY_REQUIRE_BIND_CHECK=true` and
`RELAY_REFUSE_ANY_RELAY_TICKETS=true` into `/etc/relay/relay.env` ("No older clients in the new
network: their accommodations are off", `deploy/next/install-relay.sh:101,109-118`), which from
round-9 only spells out the defaults (§9.1); a first install
then runs `relay enroll` against `CONTROL_HOST` in the background and the approval code is shown
to the operator. After approval, `scripts/deploy-next.sh relay-approved` starts the relay and
runs `master relay set NAME --priority 0 --endpoint udp:HOST:41900 --endpoint tls:HOST:443` and
`master relay enable NAME` (`scripts/deploy-next.sh:486-489`). A replacement client MUST therefore ask for
`bind-check` and register with the
per-relay bundles to use these relays, as it must at any relay left at its defaults.
From round-9 the script also stops before changing anything unless the `SHA256SUMS` file it
fetched is the one the build made (its SHA-256 comes with the command, from the machine that
built) and `/var/lib/relay` is a mount point, and it adds a unit drop-in
(`IPAddressDeny=169.254.169.254 fd00:ec2::254`) that keeps the service from the instance
metadata addresses (`deploy/next/install-relay.sh:78-82,88-91,102-108`). None of that is
visible to nodes or to the coordinator.

`serve` runtime duties (`relay/cmd/relay/main.go:223-454`):
- UDP and TCP listeners; a listener failure stops the process.
- Maintenance every 5 s (sweep expired registrations, flush usage), status file every 5 s.
- Coordinator sync loop (§4.6).
- **Certificate renewal:** checked at start and hourly; renews via `POST /api/v1/node/renew` with
  the same identity key when fewer than **3 days** remain (node certificates live 7 days), and on
  a 409 from relay sync. The new chain is saved to `identity.json` (FQDN updated from the leaf's
  first DNS SAN; `name` is left as enrolled, also after a rename, §3.4) and used for new TLS
  handshakes on the relay listener; the coordinator client
  is replaced so its next request opens a new connection with the new chain (§4.6)
  (`relay/cmd/relay/main.go:325-350,401-419`).

Systemd unit (informative; `relay/cmd/relay/install.go:21-79`): `After=` and `Wants=`
`network-online.target time-sync.target`, `User=relay`, `EnvironmentFile=-/etc/relay/relay.env`,
`Environment=RELAY_STATE=<dir>`, `ExecStart=<bin> serve`, `Restart=always`, `RestartSec=2`,
`AmbientCapabilities=CAP_NET_BIND_SERVICE` (TLS on 443), `ProtectSystem=strict`,
`ReadWritePaths=<dir>`, plus standard hardening. The env file written by `install` when none
exists (`relay/cmd/relay/install.go:82-98`; it does not set `RELAY_NODE_SHARE`, so the 25 %
default applies), other comment lines left out here (round-9: the last eight lines replace
three comment lines and `#RELAY_REQUIRE_BIND_CHECK=true`):

```
RELAY_DAILY_CAP=1GB
RELAY_DAY_UTC_OFFSET=+09:00
RELAY_UDP=:41900
RELAY_TLS=:443
# On unless set to false; false is only for a network that still has
# nodes older than v0.5.8 (docs/relay.md):
# deliver over UDP only to addresses a node has confirmed it receives at
# (older nodes can't, and are served over their TLS connection only),
#RELAY_REQUIRE_BIND_CHECK=false
# and refuse the ticket bundle that names no relay, which only such
# nodes register with.
#RELAY_REFUSE_ANY_RELAY_TICKETS=false
```

`relay install` leaves an existing env file alone. A file written by an earlier version sets
neither variable (its `#RELAY_REQUIRE_BIND_CHECK=true` is a comment), so a relay updated in
place from `2b5e305` or earlier changes from both off to both on unless the file sets them
(§9.1).

Deployment (informative; `deploy/aws/relay.yaml`): the host firewall must admit UDP on the relay
UDP port (default 41900) and TCP on the TLS port (default 443) from anywhere. The template
turns on termination protection and adds alarms for charged surplus CPU credits and for
outbound bytes per hour (default 2 GB, twice the default daily cap in one hour; the relay's cap
counts relayed packets only, not what the relay answers itself). The container image
(`deploy/relay-container/Dockerfile`) takes the same environment variables. It sets
`RELAY_STATE=/var/lib/relay`, `RELAY_UDP=:41900`, `RELAY_TLS=:8443` (not 443: the image runs
unprivileged), `RELAY_DAILY_CAP=1GB` and `RELAY_DAY_UTC_OFFSET=+09:00`, and leaves the two
settings of §9.1 to the binary's defaults (`deploy/relay-container/Dockerfile:23-36,48-52`).

### 9.1 The two settings for clients from before v0.5.8, and their defaults (round-9)

`RELAY_REQUIRE_BIND_CHECK` and `RELAY_REFUSE_ANY_RELAY_TICKETS` decide whether a relay still
serves clients the way relays did before v0.5.8. Up to `2b5e305` each was off unless set to a
true value. From round-9 on each is **on unless set to a false value**
(`compatSettings`, `relay/cmd/relay/main.go:199-222`; test `TestCompatSettingsDefaultOn`,
`relay/cmd/relay/main_test.go`).

| Variable | Unset, empty, or `1`, `t`, `T`, `TRUE`, `true`, `True` | `0`, `f`, `F`, `FALSE`, `false`, `False` |
|---|---|---|
| `RELAY_REQUIRE_BIND_CHECK` | a session registered without the `bind-check` capability gets no UDP binding: its Bind and Keepalive datagrams bind nothing, and what is delivered to it goes on its TLS stream. A session with the capability confirms its bindings (`07` §6.5) | a session without the capability binds the source address of its newest Bind or Keepalive, unconfirmed |
| `RELAY_REFUSE_ANY_RELAY_TICKETS` | a registration whose bundle has no `relay` is answered with the error `tickets name no relay; update the client` and gets no session (§7) | such a bundle is accepted, and the per-relay destination filter of §6.2 does not bind the client that used it (§7, Interop note) |

Any other value (`yes`, `no`, `on`, `off`, …) stops `relay serve` at start: `relay:
RELAY_REQUIRE_BIND_CHECK: want true or false: …`, or the same with the other name. An empty
value counts as unset (§9), so it means **on**.

At start the relay logs the line `relay serving` with `require_bind_check` and
`refuse_any_relay_tickets`, and, when either is false, the warning `serving clients from before
v0.5.8 on their terms (RELAY_REQUIRE_BIND_CHECK or RELAY_REFUSE_ANY_RELAY_TICKETS is false);
unset them once no such client is left` (`relay/cmd/relay/main.go:297-303`). Log text is
informative.

What a node meets at a relay left at the defaults:

- A client that follows this contract (it asks for `bind-check` and registers with
  `relay_tickets[<relay name>]`; §6.2, `07` §5.2, §6.5) sees no difference between a relay at
  the defaults, one configured as `deploy/next/install-relay.sh` does, and a relay of
  v0.6.0-next.
- A node that registers with the any-relay `tickets` bundle (a client from before v0.5.8, or
  one that ignores `relay_tickets`) is refused at every attempt, at every such relay: it has no
  relayed path.
- A node that registers with its per-relay bundle but without `bind-check` is registered and
  relayed over its TLS stream only; the relay delivers nothing to it over UDP, and what it
  delivers comes in the full form (07 §3.16).

A relay implementation MUST have both checks and MUST apply them unless its operator has
turned one off. An operator sets a variable to `false` only while the network still has nodes
of the second or third kind (docs/operations.md, docs/relay.md); no client or coordinator of
v0.6.0-next or later needs it. The coordinator does not know how a relay is set (§6.2) and
signs the any-relay bundle into every map either way.

### 9.2 Punch calls (v0.5.16)

v0.5.16 adds the punch call (`relayproto.PunchCall`, frame type `0x33`; `07`, punch calls),
which a node sends to a relayed peer **through the relay**. The relay does nothing with it but
forward it:

- A punch call is the payload of an ordinary Data frame on channel 1 (`ChannelWG`, which from
  v0.5.16 means "what a node would send to the peer's WireGuard port",
  `core/relayproto/relayproto.go:79-83`), and it leaves the relay as the payload of a Deliver
  frame, like a WireGuard datagram. The relay forwards payloads without acting on what they hold,
  and the receiver learns the channel (`relay/engine/engine.go:10,1484-1518`). It has no case for type
  `0x33`, and nothing under `relay/engine`, `relay/state` or `relay/coordclient` differs
  between `2b5e305` and v0.5.16.
- Every relay check on a Data frame applies as to any other: the sender's registration and its
  bundle's destinations, `enabled`, the denylist, the daily cap, the owner's share and the
  per-node rate (`07` §5.7, §9). The relay has no limit of its own for punch calls, and a call
  counts toward `egress_bytes` (§4.1) like any delivered payload.
- The call's addresses are sealed for the peer (`07`): the relay cannot read them, and nothing
  in relay sync, in the relay's state files or in its status mentions punch calls.
- A relay of any version that forwards channel-1 payloads unread therefore carries punch
  calls, relays built before v0.5.16 included. A relay implementation MUST NOT filter Data
  payloads or act on what they hold, and MUST deliver each so that the receiver has it byte for
  byte: from v0.5.16 a channel-1 payload that starts with the relay protocol's magic is a frame
  for the peer, never one for the relay.
- **(changed in v0.5.19)** The one look a relay may take at a payload is at the first 16 bytes of
  one on channel 1, to choose the body of a compact Deliver: of a WireGuard transport message it
  leaves out header bytes that the receiver puts back (07 §3.16;
  `core/relayproto/compact.go:108-125`). A punch call starts with the magic, so in a compact
  Deliver it is carried as it is (body 0), like every payload that is not such a message.

Which peers are sent a call, and how a node checks one, is in `07`.

---

## 10. Compatibility

**v0.6.0 has no compatibility with relays or coordinators of the old network.** "v0.5.x" in
this section means that network: the releases up to v0.5.14, whose coordinator binary was
`hyperspace`. v0.5.15 to v0.6.0 carry v0.5 numbers but are releases of the redesigned
network that an earlier contract called v0.6.0-next (§10.1). The relay sync request
and response are unchanged since v0.5.12, but neither side of a mixed pair gets that far:

- **v0.5.x relay ↔ master:** the relay's pinned client sends SNI `hyperspace.<mesh_domain>` and
  trusts only the old network's root; the master serves `master.<mesh_domain>` under a new root,
  so every handshake fails (and without `-node-api-mesh-only`, a sync under the public name would
  still need a node certificate from the new root: 401). The relay keeps forwarding on its cached
  configuration, for clients of the old network only.
- **v0.6.0 relay ↔ v0.5.x coordinator:** enrollment fails at `StartEnrollment` (a v0.5.x
  coordinator wants a 1184-byte ML-KEM-768 key, not 1701 bytes); a relay that had somehow
  enrolled would fail the pinned handshake for the same name reason.
- **Clients:** a v0.5.x client never gets a v0.6.0 map (`03`, `07` §13), so it never holds a
  ticket bundle for a v0.6.0 relay.
- **Stores:** the deployment creates a new store with `master init` (`docs/deploy-next.md`);
  running `master` on a v0.5.x store is not covered here (see `13`). The `EnsureRelay` migration still runs at every start and is idempotent
  (`master/cmd/master/main.go:342-346`; test `TestRelayMigration`). Tranche rows with an obsolete
  `may_relay_for` field are ignored on load and the field dropped on the next write
  (`core/model/model.go:306-308`).

What is still negotiated or switched at v0.6.0: the relay's `RELAY_REQUIRE_BIND_CHECK` and
`RELAY_REFUSE_ANY_RELAY_TICKETS` (§9.1; both on by default from round-9), the any-relay `tickets`
bundle the master still signs (§6.2), `-node-api-mesh-only` on the master (§4.1; off live), the
encoding of relay sync answers (§4.3), and, between node and relay, `bind-check` and
`compact-deliver` (07 §5.6).

### 10.1 v0.6.0-next, `2b5e305` and the releases since v0.5.15 together

These are one network: the same roots and names, the same relay sync, ticket format and state
files. A relay and a coordinator from any two of them work together, in either order of
updating, and a relay's state directory carries over unchanged. What differs ("v0.5.16" below
means that release and every later one):

| Pair | What happens |
|---|---|
| v0.5.16 relay ↔ client of v0.6.0-next or `2b5e305` | nothing new: those clients ask for `bind-check` and register with `relay_tickets`. Only a client that does neither meets the new defaults (§9.1) |
| relay of v0.6.0-next or `2b5e305`, started without the two settings ↔ any client | the relay accepts the any-relay bundle and binds unconfirmed addresses (the defaults of that version). A relay installed by `deploy/next/install-relay.sh` had both set to `true` |
| relay updated in place to v0.5.16 | both checks are on unless its env file says `false` (§9, §9.1); its cached `config.json`, `usage.json` and `identity.json` are read as they are |
| v0.5.16 coordinator ↔ relay of v0.6.0-next or `2b5e305` | relay sync and renewal are unchanged. Enrollment: that relay's start (under 3 KiB) and its polls (one per 3 s) are within the new body bounds and poll limit; a poll answered 429 ends its enrollment, as it does for every relay up to v0.5.22 (§2.1). A relay may still be named like a top-level domain (§2.2) |
| v0.5.16 relay ↔ coordinator of v0.6.0-next or `2b5e305` | unchanged: the relay sends nothing new |
| nodes sending punch calls (v0.5.16) ↔ relay of any version | the relay forwards them (§9.2); whether the peer acts on one is the peer's version (`07`) |
| `POST /api/v1/node/rename` from a relay | 403 from v0.5.15 on (§3.4); the endpoint does not exist before. No upstream relay calls it |
| coordinator of v0.5.19 or later ↔ any earlier relay | its answers of 1 KiB and more come gzip-encoded, because the HTTP client of those relays asks for it and decodes by itself; the relay notices nothing (§4.3) |
| relay of v0.5.19 or later ↔ any earlier coordinator | the answers come plain. The relay grants `compact-deliver` all the same: every coordinator's bundles have `dsts` (§6.2) |
| relay of v0.5.19 or later ↔ client of v0.5.18 or earlier; earlier relay ↔ client of v0.5.19 or later | no `compact-deliver` in the session: every Deliver has the full form (07 §3.8, 07 §13) |
| relay of v0.5.19 or later ↔ any client | refused frames of one burst get one Status (07 §7). Earlier clients act on one as they did: they never could count on one per frame |
| relay or coordinator of v0.5.21 ↔ the other of any release | the same requests and answers. A coordinator up to v0.5.20 records a `not_before` for a rotation without overlap too, equal to its time then; a relay sees no difference (§5). Every upstream client and relay presents two certificates, so none comes near the limit of four (§4.1, 07 §5.1) |
| relay or coordinator of v0.5.22 ↔ the other of any release | the same requests and answers. An earlier relay reads 4 MiB of an answer too: a longer one fails to parse there, is a failed sync, and is logged only if the sync before it worked. The warnings of §4.7 come from the coordinator, whatever the relay's release |

---

## 11. Interop notes and docs/code differences (summary)

- **Interop note:** relay nodes' keys expire 90 days after enrollment; they are extended with
  `master node reauthorize` (§2.2).
- **Interop note:** disabling a relay's node (vs. its relay record) doesn't stop forwarding on the
  cached configuration (§4.6), although its certificate serial is then in every node's
  `revoked_serials`, so clients stop connecting to it.
- **Interop note:** `relay list` shows cap 0 as `unlimited` (§3.3).
- **Interop note:** a relay needs TLS 1.3 and the mesh name `master.<mesh_domain>` from the
  master (§4.6).
- **Interop note:** relay sync `version` is an opaque 64-bit digest, not a growing counter
  (§4.4).
- **Interop note:** the any-relay `tickets` bundle is still sent. A relay refuses it unless it
  was started with `RELAY_REFUSE_ANY_RELAY_TICKETS=false` (the default changed in round-9,
  §9.1); where it is accepted, the per-relay destination filter binds only clients that use
  `relay_tickets` (§7).
- **Interop note:** a relay started with no settings requires `bind-check` for a UDP binding
  and refuses the any-relay bundle (round-9; §9.1). A relay of `2b5e305` or earlier did
  neither unless told to.
- **Interop note:** a 429 or a 5xx on an enrollment poll ends `relay enroll` of a relay up to v0.5.22; from v0.6.0 on it
  polls on (§2.1). The coordinator's poll limit is new in round-9.
- **Interop note:** a relay cannot rename itself (403), and an admin's rename leaves `name` in
  the relay's `identity.json` as enrolled (§3.4).
- **Interop note:** punch calls (v0.5.16) pass through a relay as Data payloads; a relay must
  not act on what a payload holds, and may read only the header of a WireGuard transport message,
  for the compact form (§9.2).
- **Interop note:** a relay whose HTTP library does not undo gzip by itself must not ask for it,
  or must decode; its limit on an answer's size counts decoded bytes (§4.3; new in v0.5.19).
- **Interop note:** `compact-deliver` is between node and relay; it rests on the order of `dsts`
  in the signed bundle and on nothing else the coordinator says (§6.2; new in v0.5.19).
- **Interop note:** the relay ticket key and its signatures are Ed25519, not sx1 (§5); a relay's
  pinned `coordinator_key` is sx1 but unused by the relay (§2.2).
- (v0.5.22) docs/relay.md has nothing new on relay sync or enrollment; what it changed is about connections before their
  handshake (docs/relay.md:117-121,282; 07 §5.1) and about messages between nodes (docs/relay.md:269,355; 07
  §10.1, 07 §10.2). The size of a configuration is in docs/operations.md:679 and redirects are in
  docs/spec.md:657, both as the code has them (§4.7, §4.6). None of the documents mentions the bounds on the
  poll interval (§2.1).
- (v0.5.21) What changed in docs/relay.md agrees with the code: no `not_before` with `--overlap 0`, the new key
  dated after every ticket key before it (docs/relay.md:330-333; §5), what a relay remembers of a bundle going
  with its ticket key (docs/relay.md:324; §7), and four certificates at the most (docs/relay.md:286). It does not
  mention that `relay enroll` asks for TLS 1.3 (§2.1). `docs/spec.md:761` has the chain limit for every
  server of the network.
- docs/relay.md vs v0.6.0: the doc describes the relay tranche (level 1000, created at
  `master init` and checked at every start, §1.1), the `master relay` and `relay` commands and their
  flags (`--state`, `--ca`, `--fingerprint` included; §3.3, §9), relay sync and its `Version` as a
  digest of the configuration (§4.4), and the deployment's settings (§9) as the code has them. Its
  "v0.5.11 additions" say the relay sync configuration is computed once per view, the denylist and
  revoked serials are scoped, and one poll waits per relay, all as the code does (§4.2, §4.4, §6.1).
  What remains: usage flush 5 s (doc: "fsynced at least every 10 s"); sync pacing is now as the
  doc says (v0.5.18 rewrote the sentence with the code: again a second after a change, at once
  after a wait of 30 s or more, otherwise 30 s after the last request started; §4.6,
  `relay/engine/sync.go:22-69`), and the doc's new sentence on the renewed chain a relay refuses
  agrees with §4.6; the doc says the denylist holds deleted nodes' keys "for 24 hours",
  which in the code is the map lease (`api.NetMapLeaseValid`, 24 h); and its "Master" paragraph
  orders a peer's endpoint candidates differently from the code (04 §16). It says both settings
  of §9.1 are on unless set to `false`, as the code has them, and that the master still signs
  the any-relay bundle into every map, to be dropped "later"; that holds at v0.6.0 (§6.2). Its
  "v0.5.16 additions" say a punch call is the payload of a Data frame on channel 1 and that
  the relay "doesn't look for one", as the code has it (§9.2).
- docs/relay.md, what v0.5.19 added, agrees with the code: relay sync answers "gzipped from 1 KiB
  up" (docs/relay.md:63-65; §4.3), two capabilities (docs/relay.md:255), one Status per burst of
  250 ms (docs/relay.md:284; `relay/engine/status.go:11-44`), batched UDP on Linux
  (docs/relay.md:133-136) and "Compact Deliver" (docs/relay.md:370-399; 07 §3.16). Its "Planned:
  compact Data header" (docs/relay.md:401-403) is not built: a Data frame has the full form in
  every session. Since v0.5.20 the list of `RelaySyncResponse` fields there (docs/relay.md:64) has
  `Serves` and `PreviousTicketKeys` too (§4.3), and the doc names `SUBSPACE_UDP_BATCH` among the relay's variables
  (docs/relay.md:107-108; §9).
- docs/spec.md §10 ("Compression", docs/spec.md:778) says of all large answers what §4.3 says of
  relay sync, the rule that an answer with a secret is never compressed included.
- `master/coord/limits.go:349-351` says that "a relay built before this limit ends its
  enrollment at" a 429. That was true of every relay up to v0.5.22; the relay of v0.6.0 polls on
  (`relay/coordclient/coordclient.go:212-235`; §2.1).
- (v0.6.0) `docs/relay.md` says that an enrollment waits on while the coordinator is away or asks for patience, as §2.1 does.
- docs/deploy-next.md ("Not done yet") says relay tickets still use Ed25519, which agrees with the
  code (§5). Its relay steps (`install-relay`, `relay-approved`: priority 0, a `udp` endpoint on 41900
  and a `tls` endpoint on 443 under `relay_domain`, then `relay enable`) are those of
  `scripts/deploy-next.sh` and `deploy/next/install-relay.sh` (§9).
- docs/spec.md §3 says `svc-relay` is "a built-in account (role `user`)", as in the code (§1.3). The
  store check for it refuses any other role with the text "member only, never admin"
  (`master/db/db.go:878-879`), naming the role that no longer exists.

## 12. Open questions

- Ticket key rotation is by hand only; v0.6.0 has no schedule for it, and the end of an overlap
  does not wake waiting relay syncs (§4.4, §5).
- `revoked_serials` drops a registration only if the relay's **current** registration for that
  WireGuard key was made with the revoked certificate; tickets (signed per map, 24 h) are not
  tied to a certificate serial, so a node can re-register with a new, valid certificate and the
  same tickets. This is consistent (the node is then active again), but it means the serial list
  is not a substitute for the denylist.
- The version values need not be reproducible across implementations; only the rules of §4.4
  are normative.
- `svc-relay` is created with role `user`, not `service`, although it never signs in and owns
  only relays (§1.3). Whether code that treats `service` accounts specially (exit nodes,
  `user reset-keys`, identity rules) should also cover `svc-relay` is not stated upstream; at
  v0.6.0 it matters only in that `svc-relay` would pass the person-role checks were it ever
  given a credential, which the store forbids.
- The master still signs the any-relay `tickets` bundle into every map although relays refuse
  it by default from round-9 (§6.2, §9.1). docs/relay.md says it is to be dropped "later" and
  names no version; a client MUST NOT depend on `tickets` being present.
- After `master node rename`, the upstream relay keeps the old `name` in `identity.json` and
  in its status (§3.4). Whether that is intended is not stated upstream.
