<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.2.1 — interface contract

This directory specifies every externally observable interface of subspace **v0.2.1**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.2.1 implementations of the other two.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.2.1` (linked into `core.Version`) |
| Upstream commit | `0193685` ("Fix coordinator-restart map stall and mixed-version PQ (v0.2.0 regression)") |
| Released | 2026-11-20 (manifest `created` 12:21:12Z), signed client manifest (Ed25519 + ML-DSA-65), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27.1, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.2.1"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `0193685` with the flags above gives binaries
byte-identical to the release. The upstream commits after it up to `5c7c036` touch only tests
and `zeropoint` and produce the same three binaries.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `4419129288dfc39978ffb52eb5e86fbe7f13df59400273d508d6377349bf13cf` |
| `subspace` | linux/amd64 | `1ae4f554a06feee80edeadc4460363591c977982ed6d0453b1623795d16470c7` |
| `subspace` | linux/arm64 | `190a75e463d9452b7581e936cd39dd86fe3733c4e6e088ba11f0b36aafc67a55` |
| `hyperspace` | linux/amd64 | `05b8f77eaa31e01c11d4b4fcff348ab2462a6aae0d1109e4a764f5caab16df94` |
| `hyperspace` | linux/arm64 | `f59263237b095e98cf2bdf7250e10b0367c8c655c3fa0f6ac00c10c16dc2889f` |
| `relay` | linux/amd64 | `580ddba37ef35ebf3932bc7b78381d00e067478441854dffa48b1ac7aa955d1d` |
| `relay` | linux/arm64 | `779f4da7e9ecd18e61c4526fbd9ce4a273dcd8512adbf753466ff1a6ff2b9b9d` |

Only the `subspace` binaries are in the signed update manifest; `hyperspace` and `relay` are
deployed by hand.

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming, identifiers, wire encoding conventions, HTTP conventions, versioning |
| 01 | [PKI](01-pki.md) | CA hierarchy, every certificate profile, every TLS connection, node identity, revocation, non-X.509 signing keys, key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment, WebAuthn relying party, sessions, registration links, full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, sync long-poll, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the coordinator builds each node's map; how the client applies it: peers, packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, interface, ports, peers, roaming, PSK installation, kernel vs userspace |
| 06 | [PQ PSK exchange](06-pq-psk.md) | ML-KEM-768 PSK exchange v1/v2, byte layouts, key schedule, "SQ" UDP framing, engine timers, test vector |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` frames, node↔relay TLS and UDP, tickets, caps, hole punching, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche, relay enrollment, `/api/v1/relay/sync`, ticket key, denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, user/host certificates, touch approval, managed sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, compiled-in release keys, update endpoints and flow |
| 11 | [zeropoint](11-zeropoint.md) | Gate config, assertions, `/zp/authorize`, the daemon `gate` call |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of all three binaries, daemon control socket, state files, service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model, store, `init`, migrations, admin commands, KEK, ACME, background jobs, IP allocation |
| — | [vectors/pqpsk](vectors/pqpsk/) | Deterministic PQ PSK test-vector generator and expected output |
| — | [vectors/release](vectors/release/) | The real signed v0.2.1 manifest and both signatures |

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.2.1 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.2.1 does; this contract follows
the code.

## 4. Changes since v0.2.0

v0.2.1 is a bug-fix release; every wire format, endpoint, certificate profile and message is
unchanged. Three behaviors changed:

| Component | v0.2.0 | v0.2.1 | Where |
|---|---|---|---|
| Coordinator | live-state counter in the map version starts at 0 on every start | starts at the start time in Unix ms, so versions keep growing across restarts | 03 §5.5, 13 §13.9 |
| Coordinator | `node/sync` answers only when `version > known_version` | answers when `version != known_version` | 03 §5.4 |
| Client | PQ v2 for peers whose `client_version` is empty, `dev` or not `vX.Y.Z` | PQ v2 only for exactly `dev` or a release ≥ v0.2.0; empty and other values get v1 | 06 §7.2 |

Together these fix the v0.2.0 hazards "map versions can go backwards after a coordinator
restart" and "unknown peer versions select PQ v2, which v0.1.x peers can't answer".

**Mixed deployments.** A v0.2.1 coordinator works with v0.2.0 clients (they apply any verified
map; they now also recover at once after a restart). A v0.2.0 coordinator with v0.2.1 clients
still has the restart stall. Between a v0.2.0 and a v0.2.1 client, PQ exchanges with a peer whose
version the map shows as empty complete only if the v0.2.0 side is the designated initiator;
otherwise they wait until the map shows both versions (06 §7.2). With known versions both select
v2.

For changes from v0.1.4 to v0.2.0 (relays, PQ v2, new store tables), see the
[v0.2.0 contract](../v0.2.0/README.md#4-changes-since-v014-summary).

## 5. Interop hazards worth knowing first

These are collected from the chapters; each is detailed where cited.

1. **Byte-exact JSON for signatures.** The enrollment signature covers Go's `encoding/json`
   re-encoding of the request (field order, `"sig":null`, HTML-safe escaping of `<>&`, padded
   base64). Non-Go clients must reproduce it exactly (02 §3, 00 §7).
2. **Map versions after a restart** (fixed in v0.2.1): versions are clock-seeded and any
   difference gets an answer; a replacement coordinator MUST answer on any difference
   (03 §5.4–5.5).
3. **Leases are not refreshed on an idle mesh**: after 24 h with no change, clients fail closed
   until the next map arrives (03 §6).
4. **PQ version selection** (changed in v0.2.1): only `dev` or a release ≥ v0.2.0 selects v2;
   empty (unknown) selects v1. v0.2.0 clients default the other way (06 §7.2).
5. **Mesh IPv6 is not in use**: no IPv6 mesh address is ever allocated (01, 04, 05).
6. **Expired node certificates fail the TLS handshake** (client certs are verified in the
   handshake), so an expired node can't renew and must re-enroll (01 §5, 03 §7).
7. **Ticket signatures have no context prefix**, unlike the network map (07 §5).
8. **Node keys are never extended**: `key_expires_at` is set once at approval (90 days in
   exposed tranches, including the relay tranche; 180 days otherwise) and only re-enrollment
   resets it (01 §9, 08 §11).
9. **Relays lose the coordinator after their first certificate renewal**: the v0.2.1 relay (unchanged from v0.2.0)
   reuses its pooled TLS connection, which still presents the retired certificate, so every
   later sync and renewal gets 401 until the relay restarts (08 §4.6).
10. **IPv4 hole punching doesn't complete on the userspace datapath**: its `[::]` socket reports
    IPv4 senders as IPv4-mapped IPv6 addresses, so punch replies never match and IPv4 peers
    behind NAT stay on a relay (07 §10).

## 6. Scope limits

- v0.1.x client and coordinator internals are not specified; only v0.2.1's behavior toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
