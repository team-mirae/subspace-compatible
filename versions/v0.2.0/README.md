<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.2.0 — interface contract

This directory specifies every externally observable interface of subspace **v0.2.0**: wire
formats, HTTP APIs, cryptographic protocols, certificate profiles, timers, local interfaces and
the behavior each component must exhibit so that an independently built client, coordinator or
relay interoperates with the real v0.2.0 implementations of the other two.

## 1. Release identity

| Item | Value |
|---|---|
| Version string | `v0.2.0` (linked into `core.Version`) |
| Upstream commit | `48b692a` ("status: quarantined nodes show the ssh server off, not starting") |
| Released | 2026-11-20, signed client manifest (Ed25519 + ML-DSA-65), see [10](10-release-and-update.md) |
| Toolchain | Go 1.27.1, `CGO_ENABLED=0`, `-trimpath -buildvcs=false -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.2.0"` |
| Git tag | none (the latest upstream tag is `v0.1.4`) |

Reproducibility was verified: building commit `48b692a` with the flags above gives binaries
byte-identical to the release.

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `ee864fda6d448305f519764e7fa741e4064cb2ebda3de3c0680bfccf575ef2a4` |
| `subspace` | linux/amd64 | `2f3c684a07bd32dad9715a675cc573d780a9f59133cee1f9a1ef66417a61c72f` |
| `subspace` | linux/arm64 | `7a821f875dd99f6aeb3ecc92015ef5596218ff13c631699215aa553035379bb3` |
| `hyperspace` | linux/amd64 | `2cd4c18e592501b5bd3e76344c46f82517514858cba56d3e40b201b94f9ee32e` |
| `hyperspace` | linux/arm64 | `0f393b577ba148334c7f61eff948356d7e6e55fd29c47ee585ad3f45dc2ae054` |
| `relay` | linux/amd64 | `ce07d0a623980ed22014ebfce66bebaddef2bbbf1b345e4ab33cf0544f821b44` |
| `relay` | linux/arm64 | `0843fe5371b8aa1b633b559dc30bc6b3f352f9d539f96fe417b2648256c5d6da` |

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

## 3. What to read to build one component

All three: **00, 01** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps) |
| **Coordinator** (`hyperspace`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (version selection) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real v0.2.0 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`) differ from what v0.2.0 does; this contract follows
the code.

## 4. Changes since v0.1.4 (summary)

v0.1.4 was the previous tagged release. v0.2.0 adds:

- **Relays and NAT traversal** (milestone 8): the built-in `relay` tranche and `svc-relay`
  owner; `relay` binary; `NetMap.relays` and `NetMap.tickets`; the `relayproto` wire format;
  `/api/v1/relay/sync`; `deployment.relay_domain`; hole punching and endpoint discovery;
  `SyncRequest.observed`, `.mapped`, `.nat`.
- **PQ exchange v2** (message types 3–6, initiator key confirmation). v1 (types 1–2) is still used
  toward peers whose `client_version` parses as a release older than v0.2.0 (see 06 §7.2;
  `Peer.client_version` is new in the map for this purpose).
- Store: new tables `relay` and `relayusage`; obsolete tranche field `may_relay_for` ignored. A
  v0.2.0 coordinator opens a v0.1.x store; a v0.1.x coordinator cannot open a v0.2.0 store.

## 5. Interop hazards worth knowing first

These are collected from the chapters; each is detailed where cited.

1. **Byte-exact JSON for signatures.** The enrollment signature covers Go's `encoding/json`
   re-encoding of the request (field order, `"sig":null`, HTML-safe escaping of `<>&`, padded
   base64). Non-Go clients must reproduce it exactly (02 §3, 00 §7).
2. **Map versions can go backwards** after a coordinator restart (store sequence + an in-memory
   counter); nodes holding a higher `known_version` get 204 until it catches up or their lease
   expires (03 §5, 13 §13.9).
3. **Leases are not refreshed on an idle mesh**: after 24 h with no change, clients fail closed
   until the next map arrives (03 §6).
4. **PQ version selection**: an empty or unparsable `client_version` (e.g. a peer that hasn't
   synced since the coordinator restarted) selects v2, which v0.1.x peers can't answer (06 §7.2).
5. **Mesh IPv6 is not in use**: no IPv6 mesh address is ever allocated (01, 04, 05).
6. **Expired node certificates fail the TLS handshake** (client certs are verified in the
   handshake), so an expired node can't renew and must re-enroll (01 §5, 03 §7).
7. **Ticket signatures have no context prefix**, unlike the network map (07 §5).
8. **Node keys are never extended**: `key_expires_at` is set once at approval (90 days in
   exposed tranches, including the relay tranche; 180 days otherwise) and only re-enrollment
   resets it (01 §9, 08 §11).
9. **Relays lose the coordinator after their first certificate renewal**: the v0.2.0 relay
   reuses its pooled TLS connection, which still presents the retired certificate, so every
   later sync and renewal gets 401 until the relay restarts (08 §4.6).
10. **IPv4 hole punching doesn't complete on the userspace datapath**: its `[::]` socket reports
    IPv4 senders as IPv4-mapped IPv6 addresses, so punch replies never match and IPv4 peers
    behind NAT stay on a relay (07 §10).

## 6. Scope limits

- v0.1.x client and coordinator internals are not specified; only v0.2.0's behavior toward them.
- `zeropoint` itself is described only as far as client and coordinator must serve it.
- The web UI's HTML/CSS is informative; its routes, cookies, and WebAuthn ceremonies are normative
  (02 §8).
