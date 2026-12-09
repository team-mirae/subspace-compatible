<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace v0.6.0-next — interface contract

This directory specifies every externally observable interface of the **next** design of
subspace, as of upstream commit **`fded081`** on branch `next`: wire formats, HTTP APIs,
cryptographic protocols, certificate profiles, timers, local interfaces and the behavior each
component must exhibit so that an independently built client, coordinator (`master`), relay or
gate (`midway`) interoperates with the real fded081 implementations of the others.

`next` is a ground-up redesign that is deployed live and **replaced the old network outright**.
It keeps the shape of v0.5.x — device-code enrollment, signed network maps, WireGuard with a
post-quantum PSK, relays, a gate — but changes the cryptography under all of it and renames the
coordinator and the gate. There is **no compatibility with v0.5.x** in either direction (§4.2):
every device enrolls again and every user registers their security key again.

"v0.6.0-next" is this contract's name for the commit; upstream has no such tag. The previous
contract is [v0.5.12](../v0.5.12/README.md); this one covers every change from the `v0.5.12` tag
to `fded081`, including the security releases `v0.5.13` and `v0.5.14`, which were tagged
without a contract of their own (§4).

## 1. Release identity

| Item | Value |
|---|---|
| Contract name | `v0.6.0-next` |
| Upstream commit | **`fded081`** (`fded081dc6fbb42c7a4b03cbcc081ac3278a9c78`, "exit nodes: master node exit, subspace exit, forwarding and NAT on the exit", 2026-12-09) on branch `next`; no tag |
| Ancestry | `v0.5.12` tag (`c0ef990`) → `v0.5.13` (`2df71a7`) → `v0.5.14` (`ded37f6`) → 16 commits of the redesign (`git log v0.5.14..fded081`) |
| Version string | builds made by `scripts/deploy-next.sh` link `git describe --tags --always --dirty` into `core.Version`; for this commit that is **`v0.5.14-16-gfded081`** (`-dirty` if built from a modified tree). It is not a release `vX.Y.Z` (see `00` §9, `06` §7.2) |
| Toolchain | Go 1.27 (rebuilt for this contract with Go 1.27.4), `CGO_ENABLED=0`, `-trimpath -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=v0.5.14-16-gfded081"` (`scripts/deploy-next.sh:95-111`) |
| Signed release | **none**. The next network is deployed from `scripts/deploy-next.sh` builds; no signed client manifest exists for this commit (`10`) |

The v0.5.12 contract names its commit `c0f35a3`; in the upstream repository the `v0.5.12` tag
is `c0ef990`, with the same tree as the citations of that contract. Citations here were carried
from the tag.

Reference hashes of this contract's build: `git archive fded081`, built outside a repository
(`-buildvcs=false`) in an emptied environment (`GOFLAGS=`, `GOENV=off`, `GOWORK=off`,
`GOTOOLCHAIN=local`) with the flags above and version `v0.5.14-16-gfded081`. They were **not**
compared with the binaries running on the live network, which were built by
`scripts/deploy-next.sh` in a work tree (whose VCS stamping and version suffix depend on that
tree).

| Binary | Platform | SHA-256 |
|---|---|---|
| `subspace` | darwin/arm64 | `0e66845d36882dc2584b30a93dee318cd530e60d025a316563bbc146739b1fe5` |
| `subspace` | linux/amd64 | `5c1fe029c4a3c3e0b69ee4092f6691c9a53c1c5db73298b563a5694c25034731` |
| `subspace` | linux/arm64 | `d61ec625c9bf236ea8518897460c5f7a1f397c460ea008121f86fd854a9d0bea` |
| `master` | linux/amd64 | `b0a870eabbae7b5917703225a2bcff69dfee4499fc4221e901bcfbfdc0d59e5f` |
| `master` | linux/arm64 | `d8a96410fd7f456eeffada654e4b85f05b62908ed54661be43c15e479809e5b4` |
| `relay` | linux/amd64 | `be4d4585aac0dd154103cb0c1b7722ba1965c725d3d3a40e5b2dfff3c0246569` |
| `relay` | linux/arm64 | `39c62bf0d88deb29d1262e09f9563631cbbbd541cb05b524b3ffbc7bb60012ca` |
| `midway` | linux/amd64 | `e0ffdbadbd3e3abdf929f12f47063298036c00ce0f7b59625d75b7ce2ef69062` |
| `midway` | linux/arm64 | `b38f1801f4902e8041d939b0889f260eb21625ce8214683143ba9fb69250298c` |

Component names: the coordinator binary is **`master`** (was `hyperspace`; source `master/`,
was `server/`); the gate is **`midway`** (was `zeropoint`; source `midway/`). The client
(`subspace`) and the relay (`relay`) keep their names. The chapters say "coordinator" for the
role and `master` for the program.

## 2. Documents

| # | Document | Contents |
|---|---|---|
| 00 | [Overview](00-overview.md) | Architecture, trust model, key inventory, naming and reserved names, identifiers, wire encoding conventions (incl. suite-tagged values), HTTP conventions (connection pools, generic errors), capabilities, peer caps and version gates |
| 01 | [PKI](01-pki.md) | CA hierarchy, certificate profiles (mesh TLS certificate for `master.<mesh_domain>`), every TLS connection and its SNI, coordinator fingerprint over the sx1 identity key, revocation, non-X.509 keys (sx1 identity key, Ed25519 ticket, route and SSH keys), key sealing |
| 02 | [Enrollment and web](02-enrollment-and-web.md) | Device-code enrollment (sx1 static KEM key, fingerprint, pinned 2727-byte coordinator key), WebAuthn relying party (attestation, key kinds, role rules), bound ceremonies, sessions, registration links, rate limits, full web HTTP surface |
| 03 | [Node API](03-node-api.md) | Every node-facing `/api/v1` endpoint, connection pools, SNI, per-node rate limits, sync long-poll and capabilities, renewal, service certificates, client sync loop |
| 04 | [Network map and policy](04-netmap-and-policy.md) | How the master builds each node's map (roles, exit nodes, `caps`); the sx1 map signature and how a client accepts a map; mesh ranges, peers, packet filter, mesh DNS |
| 05 | [Datapath](05-datapath.md) | WireGuard conformance, handshake budgets, interface, ports, peers, roaming, PSK installation (30 s / 150 s), kernel vs userspace, guards, unreachable routes, sleep and network changes, **exit nodes** (§12) |
| 06 | [Crypto suite and keyx](06-suite-and-keyx.md) | The sx1 suite (P-521 + ML-KEM-1024 KEM, ECDSA P-521 + ML-DSA-87 signature, SLH-DSA root signature, HKDF-SHA-512, ChaCha20-Poly1305, tagged encodings); the keyx PSK exchange (types `0x11`–`0x14`, InitAuth, "SQ" framing, engine timers and budgets); test vectors |
| 07 | [Relay protocol](07-relay-protocol.md) | `relayproto` v2 frames and MACs, bindings, punch probes, node↔relay TLS and UDP, tickets (Ed25519), caps, client path selection |
| 08 | [Relay ↔ coordinator](08-relay-coordinator.md) | Relay tranche and enrollment, `/api/v1/relay/sync`, ticket key and rotation, ticket bundles, denylist, relay state and CLI |
| 09 | [SSH](09-ssh.md) | SSH CAs, certificate profiles, forwarding policy, superadmin access, touch approval, managed and system sshd, `subspace ssh` |
| 10 | [Release and update](10-release-and-update.md) | Signed manifest, release keys (unchanged), version ordering, update endpoints and flow; what the next network serves |
| 11 | [midway](11-midway.md) | Gate config and long-poll, gate-only socket, assertions, `/zp/authorize`, the sign-in callback, the daemon `gate` call, midway's request handling |
| 12 | [Local interfaces](12-local-interfaces.md) | CLIs of `subspace`, `master` and `relay`, daemon control socket, `Status`, state files (incl. the reset of old-network state), service units |
| 13 | [Coordinator internals](13-coordinator-internals.md) | Data model (roles, exit users), store and journal, `master init`, admin commands, KEK, TLS and ACME, background jobs, IP allocation |
| — | [vectors/suite](vectors/suite/) | Independent sx1 implementation: hash, KDF, KEM combiner known answer, hybrid signature verification (positive and negative), a signed network map and the coordinator fingerprint; checked against upstream |
| — | [vectors/keyx](vectors/keyx/) | Independent keyx implementation: a fully deterministic exchange (all intermediate values, full messages, InitAuth, SQ frames at both cuts), checked against upstream `core/keyx` both ways and against a live `client/pq` responder |
| — | [vectors/relayproto](vectors/relayproto/) | Independent builder for every `relayproto` v2 frame (incl. BindCheck, BindAck, Punch2), the punch key and tags, checked against upstream; unchanged |
| — | [vectors/release](vectors/release/) | The signed v0.5.12 manifest, kept as a verification vector for the unchanged release format and keys (`10`) |

**Vectors.**

- `suite` and `keyx` are new (`06` §9). Each is a Go program, standard library only apart from
  the upstream packages it cross-checks; `go run .` in the directory, with `go.mod`'s `replace`
  pointing at an upstream checkout of `fded081`, prints its `expected-output.txt` byte for byte
  (checked for this contract; the keyx run binds two UDP ports on 127.0.0.1).
- `pqpsk` was removed: the exchange it tested no longer exists (`06` §10).
- `relayproto`: unchanged. The generator, run against `fded081`, prints the v0.5.12
  `expected-output.txt` byte for byte and ends with `ALL CROSS-CHECKS PASSED`; only comments
  name the new commit. No frame, MAC or constant of `core/relayproto` changed (07).
- `release`: the v0.5.12 manifest and signatures, unchanged. The manifest format and the
  compiled-in release keys did not change, so it still verifies with fded081's `release.Verify`;
  no manifest exists for fded081 itself.

## 3. What to read to build one component

All: **00, 01, 06 §2** first.

| Component | Required | Needed for the parts it touches |
|---|---|---|
| **Client** (`subspace`) | 02 §1–4, 03, 04 §3–§14, 05, 06, 07 (node side), 09 §4–6, 10 §1–4 & §6, 11 §3, 12 §12.1–12.2 & §12.5 | 08 §6 (relays in maps); 05 §12 (exit nodes, optional) |
| **Coordinator** (`master`) | 02, 03, 04 §1–§9, 08 §1–§6, 09 §1–4, 10 §1–5, 11 §2 & §4–5, 13, 12 §12.3 | 05 §4 (ports nodes report), 06 §7.2 (which peers get an exchange) |
| **Relay** (`relay`) | 02 §1–4 & §9, 03 §7 (renew), 07 (relay side), 08, 12 §12.4–12.5 | 04 §7 (tickets) |
| **Gate** (`midway`) | 11, 03 (as a node), 12 §12.2 (gate socket) | 01 §8 (route key) |

Every chapter lists its own normative requirements with MUST/SHOULD naming the component bound.
Statements marked **Interop note:** describe real fded081 behavior — including bugs — that a
replacement must match or tolerate. "Docs vs code" sections record where upstream design
documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`) differ from what fded081
does; this contract follows the code. `docs/spec.md` at fded081 still describes the v0.5.x
cryptography (ML-KEM-768, Ed25519 maps, `hyperspace`); chapters 01, 04 and 06 note where.

## 4. Changes since v0.5.12

Three steps: the security releases **v0.5.13** and **v0.5.14** (rounds 6–8 of the upstream
security review; same network, same cryptography), then the **redesign** (`v0.5.14..fded081`).
"Where" names the chapter section that specifies the change. Rows marked † are
security-relevant.

### 4.1 The redesign (wire-incompatible)

| Component | Change | Where |
|---|---|---|
| All | **Crypto suite sx1**: P-521 ECDH + ML-KEM-1024 KEM with an X-Wing-style SHA-512 combiner; ECDSA P-521 + ML-DSA-87 signatures (both halves must verify, over a length-prefixed SHA-512 digest with a context); HKDF-SHA-512 and SHA-512 hashes labelled `subspace-sx1 …`; ChaCha20-Poly1305; SLH-DSA-SHAKE-256s root signatures (defined, unused). Public values that are pinned or travel as keys are suite-tagged (`00 01` ‖ encoding) † | 06 §2; 00 §7 |
| Client, coordinator | **Signed maps**: `SignedNetMap.sig` is an sx1 signature over the exact payload bytes with context `subspace netmap` (was Ed25519 over `subspace-netmap-v1\0 ‖ payload`). The pinned `coordinator_key` is the 2727-byte tagged sx1 key (was a 32-byte Ed25519 key) † | 04 §10; 01 §8.1; 02 §4.2 |
| Client, coordinator | **Coordinator fingerprint**: same function, but over the tagged sx1 key | 01 §8.6; 02 §3.7 |
| Client | **keyx** replaces the ML-KEM-768 PSK exchange: messages `0x11` Init (3461 B), `0x12` Resp (3445 B), `0x13` Conf / `0x14` Ack (43 B), each with a suite id; three sx1 encapsulations; transcript and PSK from SHA-512 / HKDF-SHA-512; tags 32 bytes from the KDF. The InitAuth envelope (type 7) and the "SQ" framing are kept; an InitAuth is now 3486 B, in four 1100-byte or three 1200-byte fragments † | 06 §3–§6 |
| Client | **Rotation**: PSKs rotate every **30 s** (non-designated side at 38 s) and fail closed after **150 s** (were 120 s, 128 s, 10 min) † | 06 §7.1, §7.6; 05 §7 |
| Client | Checks of forged responses are capped **across all peers** (200/s, burst 400) | 06 §7.4 |
| Client, relay, coordinator | **Static KEM keys** are sx1 KEM keys: 1701-byte public half in `mlkem_static_pubkey` (and its SHA-256 in `mlkem_static_sha256`), 130-byte private half in state `kem_key`. The coordinator refuses anything else ("bad static KEM public key") | 02 §2, §3.4; 04 §8; 12 §12.5 |
| Client, relay | **TLS name**: the coordinator's mesh certificate and the SNI enrolled nodes and relays send are `master.<mesh_domain>` (was `hyperspace.<mesh_domain>`); `master` is a reserved label (replacing `hyperspace`) | 01 §3.8, §5.1; 03 §2.1; 00 §5.2 |
| Client | **Old state is discarded**: a state file without `kem_key` (any v0.5.x state) is reset on load — fresh keys, enrollment dropped, `server` cleared; only `ca_file` and `ssh_server_off` survive — and the node must enroll again | 12 §12.5.1; 02 §2 |
| Coordinator, web | **Roles**: every user has exactly one of `superadmin`, `admin`, `user`, `service` (`member` is gone); `master init` makes a superadmin; service accounts never sign in and get no registration link; approving enrollments needs admin or above; with `-attestation-roots` set, superadmins (and admins unless allowed passkeys) need hardware keys (`Credential.kind`) † | 02 §5.3, §6.12, §7.1; 13 §13.2.3–§13.2.4 |
| Client, coordinator | **Superadmin SSH**: a superadmin's own devices in a level-0 tranche (not exposed, not a gate) get SSH certificates for any login (`*`) on every node with no touch and no grant; peers' filters open tcp/22 to them accordingly | 04 §2.7; 09 §4.1.1 |
| Client, coordinator | **Exit nodes** (optional for a client): `master node exit NODE USERS`; the exit's map has `self.exit` and `exit_clients`, its users' maps list it with `peers[].exit`; `subspace exit NAME` routes the node's IPv4 internet traffic through it (`0.0.0.0/1`, `128.0.0.0/1`; IPv6 dropped) with the daemon's own sockets pinned to the physical interface; the exit (Linux, userspace datapath) forwards and masquerades to public IPv4 only | 04 §2.9, §5, §8, §12.7, §13.4; 05 §12; 12 §12.1.15; 13 §13.6.4 |
| Coordinator | Caps by the version a node **reports live** rather than the one it enrolled with; the live master runs with `-withhold-from-old-clients`, so every peer has `punch2` and `pq-large-fragments` | 04 §5.5; 00 §9.2 |
| All | Renames: coordinator `hyperspace` → `master` (binary, `MASTER_*` environment, `/var/lib/master`, `/etc/master`, units, backups `master-*.ssbk`); gate `zeropoint` → `midway` (binary, default gate socket group `midway`, `Midway-*` headers). Routes and formats of the gate protocol keep their `zp` names | 12; 13; 11 |
| Coordinator | No migration: a v0.5.x store or backup cannot be loaded; the next network starts with `master init` | 13 §13.5 |
| Release | Nothing changed in the manifest, keys or endpoints; the next network publishes no release (404 `no release published`) and its builds report `git describe` versions | 10 §3.1, §4.3, §7.4 |

### 4.2 v0.5.13 and v0.5.14 (same network, carried into the redesign)

| Component | Change | Where |
|---|---|---|
| Client † | WireGuard handshake budgets per peer for the sources it is expected at (address and port; direct and relay budgets), and a bounded table for strangers; the endpoint moves only on a confirmed session; symmetric-NAT handling | 05 §2.4, §6 |
| Client † | Packet filter: ICMP may start a connection only as an echo request; ICMP errors pass as related only from the connection's far end to the node's own mesh address; kernel ruleset with peer address sets, 4096 connections per source and a 10-minute lease renewed every minute | 04 §13.1, §13.3; 05 §9 |
| Client † | Linux: unreachable routes (metric 2147483647) beneath the mesh ranges, removed by down, logout and uninstall; systemd `ExecStopPost` (`service-stopped`) and `RestartPreventExitStatus=3`; a daemon refuses to start (status 3) while another answers on its socket | 05 §5.6, §11.3; 12 §12.1.2, §12.6.1 |
| Client † | macOS: the pf anchor guarding the mesh address is evaluated before Apple's; a DNS watchdog restores the system's DNS when the daemon dies; the managed sshd is held back while the guard fails (IP forwarding on) unless `subspace ssh server unguarded` | 05 §9.1, §10; 09 §5.1; 12 §12.1.9 |
| Client | systemd-resolved stub on `127.77.0.53:53`; sync waits out every failure with decorrelated jitter and honours `Retry-After`; enrollment polling retries on no answer, 429 and 5xx; renewal honours `Retry-After` | 04 §14; 03 §6.1, §7.1; 02 §4.1 |
| Client | `subspace install` refuses a binary path writable by non-root, waits for the daemon to answer, restarts a running daemon on Linux; system sshd drop-in kept current | 12 §12.1.11; 09 §5.6.1 |
| Coordinator † | Connection pools: a pending pool with per-address accept pacing and a reserve for node addresses (kept across restarts), a node pool for current certificates only (8 per node), anonymous connections cut after a 15 s write stall; 6to4 and NAT64 count as the IPv4 they carry; enrollment caps per address / network / allocation | 00 §8.1; 03 §2.1; 02 §3.5, §8.5; 13 §13.8 |
| Coordinator, web † | Enrollment approval, adding a key and removing a key need a touch bound to that act (`/api/device/approve/begin` …); attestation roots and allowed AAGUIDs (opt-in); ACME requests only to the directory's origin | 02 §5.2, §6.11, §7.7; 01 §3.7 |
| Gate † | `/zp/authorize` posts the assertion by itself only for a navigation from the route or the coordinator; long polls may hold back headers (5 min, 64 waits per site); per-site WebSocket cap; busy-connection fairness; revocations close only connections whose certificate was revoked | 11 §4, §7 |
| Relay | Relay container build requires `RELAY_UID`; the live relays run with `RELAY_REQUIRE_BIND_CHECK` and `RELAY_REFUSE_ANY_RELAY_TICKETS` | 07 §13; 12 §12.6.6 |

### 4.3 No mixed deployments with v0.5.x

There are **no mixed deployments**: v0.6.0-next and v0.5.x components do not interoperate in
any combination, and nothing in fded081 tries to.

- A v0.5.x **client** can't enroll (its 1184-byte ML-KEM-768 key is refused) and, if it was
  enrolled in the old network, can't reach the master: it sends SNI `hyperspace.<mesh_domain>`
  and pins another root and a 32-byte Ed25519 key, so even a map it fetched would not verify.
- A v0.5.x **peer** never completes a PSK exchange with an fded081 node (06 §10): message types,
  sizes and fragment counts differ, so each side drops the other's messages at reassembly.
- A v0.5.x **relay** fails TLS with the master (SNI) and pins the old keys; relayproto itself is
  unchanged (07), but relays and nodes of the two networks never share tickets.
- A v0.5.x **coordinator** store or backup can't be loaded by `master`; v0.5.x `zeropoint` and
  `midway` read different headers and groups.
- A client that starts with a v0.5.x state file resets it (§4.1) and needs a new `subspace up`;
  the operator approves it again and every user registers their key again.

### 4.4 What an implementation built from the v0.5.12 contract must change

**Client** (the minimum to join the live network):

| Requirement | Where |
|---|---|
| **MUST** implement the sx1 suite as far as it verifies maps and runs keyx: tags, length-prefixed SHA-512 hash, HKDF-SHA-512 with the `subspace-sx1 ` prefix, P-521 + ML-KEM-1024 KEM with the combiner, ECDSA P-521 + ML-DSA-87 verification. Check against `vectors/suite` | 06 §2, §9.1 |
| **MUST** generate an sx1 static KEM key, persist its 130-byte private encoding, and send the 1701-byte public half as `mlkem_static_pubkey` | 02 §2; 12 §12.5.1 |
| **MUST** pin the 2727-byte tagged `coordinator_key` and verify every map with the sx1 signature, context `subspace netmap`, over the payload bytes as received | 04 §10; 02 §4.2 |
| **MUST** compute the fingerprint over the tagged key | 01 §8.6 |
| **MUST** send SNI `master.<mesh_domain>` to the coordinator after enrollment | 01 §5.1; 03 §2.1 |
| **MUST** replace the PSK exchange with keyx (types `0x11`–`0x14`, sizes, transcript, KDF, 32-byte tags), keep the InitAuth envelope and SQ framing, accept 4 or 3 fragments, rotate at 30 s and fail closed at 150 s. Check against `vectors/keyx` | 06 §3–§8, §9.2 |
| **MUST** discard any state from the old network and enroll again | 12 §12.5.1 |
| **MUST** (live relays) ask for `bind-check` and register with the per-relay ticket bundle | 07 §13 |
| SHOULD cap checks of forged responses across all peers; SHOULD follow the v0.5.13–v0.5.14 client changes of §4.2 (handshake budgets, ICMP rules, `Retry-After`, sync jitter) | 06 §7.4; 05 §2.4; 04 §13; 03 §6.1 |
| MAY implement exit nodes (`peers[].exit`, `exit_clients`, `self.exit`); a client that doesn't simply never routes through one, and is never made one if it doesn't run the userspace datapath on Linux | 05 §12; 04 §12.7 |

**Coordinator:** everything in §4.1–§4.2 that names it, starting from an empty store
(`master init`). **Relay:** the sx1 static key at enrollment, SNI `master.<mesh_domain>`, the
tagged pinned key. **Gate:** `midway` names, the default group, and the changes of §4.2.

## 5. Interop hazards worth knowing first

1. **Nothing from v0.5.x works here** (§4.3). Re-enroll every device; a client keeps no part
   of an old state but `ca_file` and `ssh_server_off`.
2. **Versions are not releases.** fded081 builds report `git describe` strings such as
   `v0.5.14-16-gfded081`. Every code path that still gates on "a release ≥ v0.5.8" (caps when
   the master is started without `-withhold-from-old-clients`, the fragment fallback, Punch2)
   treats them as old; the live master sets the flag, so every peer has both caps. `subspace
   update` would treat any v0.5.x release up to v0.5.14 as a downgrade (00 §9.2; 06 §7.2;
   10 §3.1).
3. **Clocks within 2 minutes** between every pair of peers, as before (InitAuth, Punch2); and
   now a PSK lives at most 150 s, so a pair whose exchanges fail loses its tunnel within 2.5
   minutes instead of 10 (06 §7.5, §7.6).
4. **More PQ traffic.** Four times as many exchanges (every 30 s), each about 3.5 kB each way in
   three or four datagrams, and each check of a response costs about 1 ms of CPU (06 §1, §7.4).
5. **Byte-exact payload for the map signature**: verify the base64-decoded `payload` as
   received; any re-encoding fails (04 §10).
6. **The suite tag is part of the pinned key**: `coordinator_key` starts `00 01 04`; dropping
   the tag, or fingerprinting the untagged key, gives a different fingerprint and no
   verification (01 §8.6).
7. **ECDSA P-521 over a 64-byte digest**: the digest is the ECDSA message hash itself (no
   second hashing), and ML-DSA-87 signs the same digest with the context as FIPS 204 context
   (06 §2.5).
8. **Exit nodes on the kernel datapath**: the client still adds `0.0.0.0/0` to the chosen exit
   peer there although it reports the exit unusable (open question, 04 §12.7). A Linux exit
   node, and a Linux node that uses one, must run the userspace datapath; macOS can use an exit
   but not serve as one; an unusable exit is not a kill switch (05 §12).
9. **Connection pools** (v0.5.13–v0.5.14): send the first request within 15 s of connecting;
   use a new connection after a renewal (the old certificate is served from the anonymous
   pool); honour `Retry-After` (00 §8.1; 03 §2.1).
10. **Approvals need a touch bound to the act**: enrollment, key add and key remove; scripts that
    approved with a session alone fail (02 §5.2).
11. **Attestation settings can lock out admins**: with `-attestation-roots` but no
    `-allowed-aaguids`, no key counts as hardware, so superadmins and admins can neither
    register nor sign in; keys registered before roots were set have no kind and stop working
    for those roles (02 §6.12, §10).
12. **No releases on the next network**: the update endpoints answer 404 (10 §4.3).
13. **Live relays require bind-check and per-relay tickets** (07 §13).
14. **SSH after re-enrollment**: the managed sshd's host certificate and user CA in the state
    directory are not cleared when old state is reset; a node that gets the same FQDN can keep
    serving the old network's host certificate until it is renewed (09 §5.5, §9).

## 6. Scope limits

- v0.5.x components are not specified here beyond what fails against them (§4.3); their own
  contracts are in [`../v0.5.12/`](../v0.5.12/) and earlier.
- `midway` itself is described only as far as client and coordinator must serve it, plus its
  request handling where it affects them (11).
- The web UI's HTML/CSS and the styled terminal output are informative; the web routes,
  cookies and WebAuthn ceremonies are normative (02 §8).
- Nothing here was observed on the live network: no node of it was contacted for this contract.
  Statements about the live deployment (the master's `-withhold-from-old-clients`, the relays'
  settings, the tranche layout) come from `deploy/next/` and `scripts/deploy-next.sh` at
  fded081.
- Example addresses in maps, filter vectors and SSH examples are private ranges taken from
  upstream tests (`10.96.0.0/12` and its subnets) or documentation ranges; they do not describe
  any deployment.
- Citations were carried from the `v0.5.12` tag to `fded081` by git's diff hunks across the
  renames (`server/` → `master/`, `zeropoint/` → `midway/`, `server/ratelimit` and
  `server/webauthn` → `core/`); 324 citations whose lines a hunk touched were checked by hand,
  `core/pqpsk` and the rewritten `core/ratelimit/conn.go` were re-cited from scratch, and every
  `path:LINE` resolves within its file at fded081.
