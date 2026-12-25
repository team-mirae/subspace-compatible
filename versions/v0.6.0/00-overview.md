<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 00 — Overview, conventions and common rules (subspace v0.6.0)

This is the entry point of the subspace v0.6.0 interface contract. It defines the
components, the trust model, the key inventory, deployment variables and naming rules,
identifier formats, wire-encoding conventions, common HTTP behavior and versioning. Everything
else builds on it.

## 1. Scope and conventions

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No message, frame, field,
capability or signed form changed. §8.1: the coordinator counts an HTTP/2 request until its handler is done and its stream
has ended, reads the next one only when there is room for it, and reads what connections without a node certificate send at
a pace per address. §8.3: at most 224 header fields in a request, and 20 s for the body of a web request. §8.4: a 503 when
the coordinator stops, new reasons for a 429 on `sync` and on release files, a 403 on `enroll/poll`. §8.5: what a stop
does to long polls. §9.2, §9.3: v0.6.0 among the releases; what is decided by a version is as before.

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). No message, frame,
field or capability changed; the coordinator's limits did. §5.7: how often a node is renamed. §8.1: a connection without a
node certificate has 4 HTTP/2 requests open at once instead of 32, and requests on such connections are paced. §8.3: a
request's headers hold 16 KiB; what a node's certificates and renames may add to the journal. §8.4: new reasons for a 429,
on `service-cert`, `ssh-host-cert` and `rename`. §8.5: nobody follows a redirect of the coordinator's; how often an
enrollment is polled. §9.2: peers are told a node's version only if it has the form of a build's.

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). Nothing
on the wire changed: no message, frame, field, header or capability. §8.1: whoever checks a peer's
certificate looks at four certificates at most. §8.2, §8.4: the upstream client reads the `Date`
header of the coordinator's answers and asks for it with `HEAD /healthz`; the time it gets is the
mesh's time ([03 §5.10](03-node-api.md)). §9.2, §9.3: v0.5.21 among the releases; what is decided by
a version is as before. §10: what the upstream documents say now.

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). Nothing on the wire changed: no
field, header, capability, name rule or limit. §9.2, §9.3: v0.5.20 among the releases. §10: the upstream documents were
corrected in the points it used to list. New for whoever builds from upstream's tree: its logo and mascot are not under the
code's license (`TRADEMARKS.md`, `brand/` there).

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`, 112 commits, 14 of them merges;
README §4). §2.2: a pair's key exchange may also run between the two nodes' WireGuard ports. §4: the
keys of sealed key-exchange frames. §5.2: a node can't newly take a name that would answer for the
short name of an operator's DNS record. §5.7: how to obtain and check the list of top-level domains,
who needs it, and what a component without it does; a limit on the names a user asks for on the
account page. §7: where the new encodings are specified. §8: the first request header of the node API
(`Subspace-Delta-From`), a second media type and gzip on answers. §9.2: four new capability names, and,
rewritten, what each version string leads to and which one a client built elsewhere reports. §9.4 (new):
the capabilities of v0.5.19 together.

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). §3: a client holds each peer to the keys its node id was first seen with, and refuses a release manifest signed before one it was offered. §5.1: a `relay_domain` being set may not lie inside the WebAuthn RP ID. §5.2: a node name freed by a rename or a deletion is kept from other owners' nodes for 24 hours; the reference deployment's gate node is no longer named `midway` by default. §9.2: the optional fields v0.5.18 adds (`call_mapped_only`, `key_changes`, the manifest's `commit` and `go`) and what a peer that does not know them does. The module's `go` line is `go 1.27.5`.

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). §5.2: a node keeps a reserved name it already holds through every change of its row, its certificate renewal included; reserved names are refused only where a node takes a name. §9.2: every "release ≥ …" rule now uses `release.Since`, so a build version `vX.Y.Z-N-g<hex>` (or `-dirty`) counts as its release, on the client and the coordinator.

- **Release:** v0.6.0, upstream commit `3724ec6` (annotated tag `v0.6.0`, branch `main`), tagged
  on 2026-12-25 (what is built and signed of it: [README](README.md) §1 and
  [10](10-release-and-update.md)); 10 commits after v0.5.22 (`3447d07`), whose
  contract is [`../v0.5.22/`](../v0.5.22/README.md). Citations are
  `path:LINE` relative to commit `3724ec6` (tag `v0.6.0`). The system described is the redesign
  upstream calls `next` (developed on branch `next`, which became `main`; "a `next` build" below means a
  build of it). It replaced the network of v0.5.14 and earlier outright and has **no compatibility
  with v0.5.14 or anything older** (§9.1): the tags `v0.5.15` (upstream `519639f`) and `v0.5.16` are
  the first two on the redesign's line, so "v0.5.x" no longer names one generation, and this
  contract says "v0.5.14 and earlier" where it means the old one. **This release is not v0.6.0-next.** The first contract of the
  redesign has that name, and is older than every release named here: v0.6.0-next (upstream `fded081`; a working name, for a commit that has no tag
  and whose builds report `v0.5.14-16-gfded081`), with which this release is compatible except
  between coordinator and gate and with the differences of §9.3; what changed since is listed in the
  [README](README.md) §4. That covers the commits up to `2b5e305` (the gate's renaming to
  `midway` among them) and eight later steps, which this contract names where it matters to a
  mixed network: **round 9**, the untagged hardening commits `2b5e305..83679e0`, never released
  to clients under a version of their own (a build of the last one reports
  `v0.5.14-38-g83679e0`); **v0.5.15**, in which a node is renamed by its owner; **v0.5.16**,
  which adds punch calls; **v0.5.17**, fixes to key ages, path selection, version gates and
  reserved names; **v0.5.18**, upstream's "round-11 fixes": peers' keys pinned by node id, a
  packet filter that holds an exit's client to its tunnel, a release manifest that names its
  commit and toolchain and is refused when older than one seen, and coordinator rules for the
  endpoints a node reports and the names it frees; **v0.5.19**, in which network maps and
  client updates travel as changes, the key exchange goes in sealed frames and over WireGuard's own
  direct path, a relay's deliveries have a shorter form, and names are held against the operator's DNS
  records; **v0.5.20**, which changes nothing on the wire: a full store of pinned keys, one line of
  `subspace status`, and the logo and the mascot; **v0.5.21**, which changes nothing on the wire
  either: the dates a node puts into its messages come from the coordinator's clock, and ciphers,
  certificate checks, certificate requests and an exit node's forwarding have tighter bounds;
  **v0.5.22**, which changes no message: what a connection, a node and an owner may ask of the
  coordinator is bounded more closely, messages dated ahead of a receiver's clock are remembered one
  by one ([06 §7.14](06-suite-and-keyx.md)), and an exit that is held stays held while the daemon restarts; and **v0.6.0**, which changes no
  message either: a client leaves a relay that has fallen silent within seconds and starts relayed pairs at once, and the
  coordinator, the relay and the gate bound what one sender can hold more closely (README §4). What a chapter
  says of v0.5.19 to v0.5.22, by that name, holds for v0.6.0 unless it says
  otherwise. The contract before
  v0.6.0-next is v0.5.12 (tag `v0.5.12`); v0.5.13 and v0.5.14 were
  released without a contract, and their changes are folded in here. Statements about what "v0.5.8" or older
  peers do come from version cut-offs that are still compiled into `3724ec6` (§9). Where the
  code and the upstream documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`)
  disagree, the documents describe the code and say so (§10).
- **RFC 2119** keywords (MUST, MUST NOT, SHOULD, MAY) are normative, and each names the component
  it binds: *client* (`subspace`), *coordinator* (the role; binary `master`), *relay* (`relay`),
  *gate* (`midway`).
- Sections marked **(informative)** describe how v0.6.0 happens to work and are not needed for
  interop. **Interop note:** marks a quirk that a compatible implementation must reproduce or
  tolerate.
- Examples use `example.net` names: `control_host` = `control.example.net`, `mesh_domain` =
  `mesh.example.net`, `gate_domain` = `gate.example.net`, `relay_domain` = `relays.example.net`.
  Operator documents use the placeholders `CONTROL_HOST`, `MESH_DOMAIN`, `GATE_DOMAIN`.

### 1.1 Document set

| File | Contents |
|---|---|
| 00-overview.md | this file |
| [01-pki.md](01-pki.md) | CA hierarchy, certificate profiles, every TLS connection, node identity, revocation, signing keys and contexts |
| [02-enrollment-and-web.md](02-enrollment-and-web.md) | device-code enrollment (nodes, relays), WebAuthn sign-in, approval pages, sessions |
| [03-node-api.md](03-node-api.md) | every node-facing `/api/v1/...` endpoint; network maps sent as changes, and compressed answers |
| [04-netmap-and-policy.md](04-netmap-and-policy.md) | NetMap construction and application, policy, inbound rules, exit nodes, mesh DNS, versions and leases |
| [05-datapath.md](05-datapath.md) | WireGuard usage, kernel/userspace datapaths, OS integration, exit nodes on the client |
| [06-suite-and-keyx.md](06-suite-and-keyx.md) | the crypto suite sx1 and the `keyx` post-quantum PSK exchange, its frames in the clear and sealed, and the ways it travels |
| [07-relay-protocol.md](07-relay-protocol.md) | relayproto (compact Deliver included), node↔relay TLS/UDP, tickets, NAT classification, path selection |
| [08-relay-coordinator.md](08-relay-coordinator.md) | relay tranche, relay enrollment, relay sync, relay CLI/state |
| [09-ssh.md](09-ssh.md) | SSH CAs, certificates, managed sshd, touch approval |
| [10-release-and-update.md](10-release-and-update.md) | release manifest, signatures, update flow, release deltas |
| [11-midway.md](11-midway.md) | the gate (`midway`): configuration, assertions, `/midway/authorize` |
| [12-local-interfaces.md](12-local-interfaces.md) | CLIs, daemon control socket, state files, env vars, service units |
| [13-coordinator-internals.md](13-coordinator-internals.md) | data model, store, host commands, init/migrations, ACME, background jobs |

## 2. Architecture

### 2.1 Components

| Component | Binary | Runs on | Responsibilities |
|---|---|---|---|
| **Client** | `subspace` (daemon + CLI) | every mesh node | Generates and holds the node's keys; enrolls via device code (checking the coordinator fingerprint); long-polls its signed network map over TLS pinned to the mesh root; configures WireGuard (kernel or userspace) and the packet filter; runs the `keyx` PSK exchange with each peer (in sealed frames with a peer that opens them, v0.5.19; [06](06-suite-and-keyx.md)); resolves mesh DNS; registers with relays (refusing revoked relay certificates) and chooses direct or relayed paths, calling a peer it reaches only through a relay to probe it back (punch calls, v0.5.16; [07](07-relay-protocol.md)); sends its internet traffic through an exit node when its user chose one, or acts as an exit; renews its node certificate; issues service certificates and SSH certificates on request; self-updates from signed releases; optionally runs a managed sshd. |
| **Coordinator** | `master` (server + host CLI) | one dedicated host (not a mesh node) | User directory (roles `superadmin`, `admin`, `user`, `service`) and WebAuthn sign-in; tranches; node registry; policy, pinholes, routes, exit nodes; the internal CA hierarchy, all signing keys and its own mesh TLS certificate; enrollment approval; certificate revocation lists; NetMap construction and signing; relay configuration and ticket signing; SSH certificate issuance; gate route tables and user assertions; release distribution; audit log, backup and restore. |
| **Relay** | `relay` | dedicated hosts in the built-in `relay` tranche | Enrolls like a node (into tranche `relay`); accepts mTLS connections from nodes; forwards WireGuard and PQ-exchange datagrams between registered nodes that hold valid coordinator-signed tickets; answers UDP echo for NAT discovery; enforces a daily egress cap (with per-node quotas), the coordinator's denylist, its revoked certificate serials and the tranches the coordinator says it serves; reports usage to the coordinator. It is not a mesh peer: no mesh IP, no WireGuard peers, no DNS records. |
| **Gate** | `midway` (formerly `zeropoint`) | hosts in a gate tranche, next to a normal `subspace` daemon | Public HTTPS entry point for published routes under `gate_domain`; gets its route table from the coordinator through the local daemon; enforces per-route rules; verifies coordinator-signed user assertions; proxies to mesh targets over the mesh interface. Only the contracts the client and coordinator must honor for it are specified ([11](11-midway.md)). |

All four binaries share the module `github.com/team-mirae/subspace`; `core/` holds the shared
wire types and algorithms (public-key cryptography of the new design only through
`core/crypto/suite`), and `client/`, `master/`, `relay/`, `midway/` never import each other
(`core/core.go:3-8`, `scripts/check.sh:6-11,47-50`).

### 2.2 Connections

```
          HTTPS: WebPKI cert for control_host (enrollment) or, by SNI, the
          mesh-root cert for master.<mesh_domain> (enrolled nodes, mTLS)
   ┌──────────┐  ───────────────────────────────────────────────►  ┌─────────────┐
   │  client  │   /api/v1/enroll/*, /api/v1/node/*                  │ coordinator │
   │(subspace)│                                                     │  (master)   │
   └──┬───┬───┘                                                     └──────▲──────┘
      │   │ WireGuard UDP (+ keyx PSK exchange UDP) ┌──────────┐           │ HTTPS mTLS
      │   └───────────── peer-to-peer ─────────────►│  client  │           │ /api/v1/relay/sync,
      │                                             └──────────┘           │ /api/v1/node/renew
      │  TLS 1.3 mTLS (mesh PKI) + UDP relayproto   ┌──────────┐           │
      └────────────────────────────────────────────►│  relay   │───────────┘
                                                    └──────────┘
   browser ──HTTPS──► coordinator web UI (sign-in, /device approval, /ssh-approve, /midway/authorize)
   internet ──HTTPS──► midway ──(mesh, via local subspace daemon)──► mesh service
```

| Connection | Transport | Specified in |
|---|---|---|
| client/relay/gate host → coordinator | HTTPS, JSON, long-poll; enrollment under the public certificate; everything else under the mesh TLS certificate (SNI `master.<mesh_domain>`); TLS 1.3 only (§8.1) | [01 §5.1](01-pki.md), [02](02-enrollment-and-web.md), [03](03-node-api.md), [08](08-relay-coordinator.md) |
| client ↔ client | WireGuard over UDP; `keyx` PSK exchange over UDP, between the two nodes' exchange ports (`pq_port`), through a relay, or, new in v0.5.19 and only between nodes whose WireGuard socket is the daemon's own (userspace datapath), between their WireGuard ports, beside the tunnel's own packets | [05](05-datapath.md), [06](06-suite-and-keyx.md) (§6.3, §7.12) |
| client ↔ relay | TLS 1.3 stream + UDP relayproto | [01 §5.3](01-pki.md), [07](07-relay-protocol.md) |
| browser → coordinator | HTTPS, HTML + JSON | [02](02-enrollment-and-web.md) |
| CLI ↔ local daemon; midway ↔ local daemon | Unix sockets (CLI socket; gate-only socket) | [12](12-local-interfaces.md) |

## 3. Trust model

The coordinator host (and whoever controls its cloud account) is the root of trust for the
whole mesh (`docs/spec.md` §3d). It can issue any certificate, change policy and enroll nodes.
It cannot decrypt past traffic: WireGuard and PQ PSK keys are negotiated node-to-node.
It cannot push client updates: release keys are held elsewhere. From v0.5.18 two things narrow
what it, or whoever holds its keys, can do unnoticed: it cannot give a peer **that a node already
knows** other keys (the node leaves that peer out and says so, [04 §10.2](04-netmap-and-policy.md)),
and it cannot take a node back to a signed release older than one the node was offered
([10 §3.2](10-release-and-update.md)). A peer a node has never seen is still taken on the
coordinator's word.

What each component trusts, and how it learned it:

| Component | Trust anchor | Learned | Used for |
|---|---|---|---|
| client | public WebPKI roots (+ optional `--ca` file) | OS / build | TLS to `control_host` during enrollment only (first contact, nothing pinned yet) |
| client | coordinator fingerprint | printed by `subspace up` next to the code; shown on the approval page; optionally given beforehand (`--fingerprint`) | the person compares them; the client refuses to enroll without one and refuses to pin a root and key that don't match ([01 §8.6](01-pki.md)) |
| client | coordinator identity key (sx1 hybrid signature key: ECDSA P-521 + ML-DSA-87, suite-tagged, 2727 bytes) | `EnrollResult.coordinator_key`, pinned | NetMap signature ([01 §8.1](01-pki.md)) |
| client | mesh root certificate | `EnrollResult.root_ca` (DER), pinned | every node-endpoint TLS connection to the coordinator (server name `master.<mesh_domain>`, [01 §5.1](01-pki.md)); relay server certificates; installable into the OS trust store on request, since round 9 only when its name constraints cover this node's mesh and nothing beyond it (`api.CheckMeshRoot`, `core/api/coordtls.go:79-149`; [12](12-local-interfaces.md), [01](01-pki.md)) |
| client | `NetMap.revoked_serials` | signed NetMap | refusing revoked relay certificates ([01 §7](01-pki.md)) |
| client | release keys (Ed25519 + ML-DSA-65) | compiled in | signed release manifests ([10](10-release-and-update.md)) |
| client | peer WireGuard and static KEM public keys | signed NetMap; from v0.5.18 only the keys each node id was **first** seen with (their SHA-256 kept in the node's state, [04 §10.2](04-netmap-and-policy.md)) | datapath ([05](05-datapath.md), [06](06-suite-and-keyx.md)); punch-probe and PQ-Init MACs, from v0.5.16 the seal of punch calls, and from v0.5.19 the keys of sealed key-exchange frames (all from the X25519 static-static secret, [07](07-relay-protocol.md), [06 §6.4](06-suite-and-keyx.md)) |
| coordinator | its own root CA | generated at init | node and relay client certificates (mTLS); issues its own mesh TLS certificate |
| coordinator | WebAuthn credentials. A *hardware key* is one whose packed attestation chains to a root in `-attestation-roots`, of a model the operator listed (`-allowed-aaguids`, `-allowed-aaguids-file`) and not backup-eligible; with the store's `hardware_keys` setting at `enforce` (what `master init` writes unless told `warn`; §5.1) the rule that superadmins and admins register, sign in and approve with hardware keys only is enforced, and at `warn` it is only reported ([02](02-enrollment-and-web.md), [13](13-coordinator-internals.md)) | user registration | sign-in, approvals |
| relay | public WebPKI roots (+ optional `--ca` file) | OS | TLS to `control_host` during `relay enroll` only |
| relay | mesh root certificate | `EnrollResult.root_ca`, pinned | node client certificates; TLS to the coordinator (server name `master.<mesh_domain>`), hence the ticket key, denylist and revoked serials |
| relay | relay ticket key (Ed25519), and the retired keys a rotation still overlaps with | `RelaySyncResponse.ticket_key` and `previous_ticket_keys`, replaced when the coordinator sends others | node tickets |
| gate (`midway`) | route-assertion key, mesh root, revoked serials | `GateConfig` via the local daemon's gate socket (the daemon's mesh-root-pinned mTLS connection to the coordinator; not separately signed) | user assertions; upstream service certificates |

Normative consequences:
- A client MUST NOT apply a NetMap whose signature does not verify under the pinned key, and it
  discards a verified map issued before the one it holds ([01 §8.1](01-pki.md)).
- (v0.5.18) A client MUST NOT configure a peer that a verified map shows with a WireGuard or
  static KEM key other than the one its node id was first seen with, for as long as it remembers
  that key; the rest of the map is applied ([04 §10.2](04-netmap-and-policy.md)).
- (v0.5.18) A client MUST NOT install a release whose manifest was signed before one it has been
  offered ([10 §3.2](10-release-and-update.md)).
- (v0.5.19) A map that arrives as what changed in the one held ([03 §5.8](03-node-api.md)) and a
  release binary that arrives as a delta ([10 §4.4](10-release-and-update.md)) are ways of carrying,
  not other kinds of map or release: the client MUST make the whole of it first and then check that as
  if it had come whole (the map's signature over the payload it made; the size and SHA-256 the signed
  manifest gives for the binary), and MUST NOT use anything of it before (`core/api/mapdelta.go:21-27`,
  `client/daemon/update.go:195-281`).
- A client MUST verify relay certificates against the pinned mesh root only.
- An enrolled client or relay authenticates the coordinator by the pinned mesh root only, under
  the name `master.<mesh_domain>`, never by public roots ([01 §5.1](01-pki.md)). A compatible
  client and relay MUST do the same: it is what makes certificates, SSH CAs, `GateConfig`,
  tickets, the ticket key and revocation lists trustworthy without a separate signature.
- Enrollment is trust-on-first-use over WebPKI-authenticated TLS: the client MUST obtain
  `coordinator_key` and `root_ca` only from `EnrollResult` over a verified HTTPS connection to
  `control_host`. The client and the relay MUST refuse to enroll when
  `EnrollStartResponse.fingerprint` is empty, MUST refuse when the operator gave a fingerprint
  beforehand and it differs, MUST refuse to pin a root and key whose fingerprint differs from
  the one shown, and SHOULD show the fingerprint to the user next to the code
  (`core/api/coordtls.go:188-220`, `client/daemon/daemon.go:1337-1339`,
  `relay/cmd/relay/main.go:155-157`). The client also refuses to store an approved enrollment
  whose certificate is not for the identity key it holds now, or that was approved after it
  dropped the request (`client/daemon/daemon.go:1359-1378,1412-1445`). It does not verify the
  returned certificate chain against the returned root; a mismatch shows up only as failing
  TLS afterwards.
- Data other than NetMaps (certificates, SSH material, `GateConfig`, relay configuration) is
  trusted because it arrived over TLS authenticated by the pinned mesh root.

## 4. Key inventory

What changed with v0.6.0-next: the coordinator identity key and the nodes' static KEM keys
moved to the crypto suite **sx1** ([06 §2](06-suite-and-keyx.md)); everything else kept its
algorithm.

| Key / secret | Algorithm | Generated by | Held by | Public part distributed via | Verified / used by |
|---|---|---|---|---|---|
| KEK | AES-256 (32 bytes, hex file) | `master init` | coordinator host file (mode 0400); escrowed by host tooling | — | coordinator (seals all private keys, [01 §4](01-pki.md)) |
| Root CA key | ECDSA P-256 | coordinator, init | coordinator (sealed; unsealed only to sign intermediates and the coordinator mesh TLS certificate) | root cert: `EnrollResult.root_ca`, `GET /api/v1/root.pem`, `GateConfig.mesh_root` | clients, relays, gate, coordinator |
| Coordinator mesh TLS key | ECDSA P-256 | coordinator, at every start and at each reissue (≤ 10 days left) | coordinator **memory only** (never stored) | its certificate (`master.<mesh_domain>`, chain `[leaf]`) in the TLS handshake | clients and relays ([01 §3.8](01-pki.md)) |
| Tranche intermediate keys (incl. relay) | ECDSA P-256 | coordinator, per tranche, rotated | coordinator (online) | in every issued chain | all verifiers |
| Coordinator identity key | **sx1 signature**: ECDSA P-521 (SHA-512) + ML-DSA-87, both must verify; public key 2725 bytes, carried suite-tagged (2727 bytes) | coordinator, init (`ca.NewSuiteKey`, `master/ca/ca.go:231-246`) | coordinator (sealed, suite-tagged) | `EnrollResult.coordinator_key` (tagged); covered by the coordinator fingerprint | clients (NetMap, context `subspace netmap`, [01 §8.1](01-pki.md)) |
| Relay ticket key | Ed25519 | coordinator (init / migration; also `master relay rotate-ticket-key`) | coordinator | `RelaySyncResponse.ticket_key` (the newest key); during a rotation's overlap the one before it in `previous_ticket_keys` | relays |
| Route-assertion key | Ed25519 | coordinator (init / migration) | coordinator | `GateConfig.assertion_key` | gate |
| SSH user CA, SSH host CA (per non-relay tranche) | Ed25519 | coordinator, with tranche | coordinator | SSH responses ([09](09-ssh.md)) | sshd (`TrustedUserCAKeys`), ssh (`@cert-authority`) |
| Node identity key | ECDSA P-256 | client / relay | node state (PKCS#8) | `EnrollStart.identity_key` → node cert | coordinator, relays (mTLS); enrollment PoP |
| Node WireGuard static key | X25519 | client | node state | `EnrollStart.wg_pubkey` → NetMap peers | peers; relays (ticket subjects); also the X25519 static-static input of the punch and PQ-Init MAC keys and of the sealed-frame keys (below) |
| Node static KEM key | **sx1 KEM**: ML-KEM-1024 + P-521 ECDH; public key 1701 bytes (ML-KEM-1024 encapsulation key 1568 ‖ P-521 uncompressed point 133), untagged; private key 130 bytes (ML-KEM seed 64 ‖ P-521 scalar 66), state field `kem_key` | client | node state | `EnrollStart.mlkem_static_pubkey` → NetMap `Peer.mlkem_static_pubkey` (the JSON names kept their ML-KEM wording) | peers (`keyx` PSK exchange, [06](06-suite-and-keyx.md)) |
| Relay throwaway WG / KEM keys | X25519 / sx1 KEM | relay at enrollment (`relay/cmd/relay/main.go:130-143`) | discarded | `EnrollStart` | none (format requirement only) |
| Service certificate keys | ECDSA (the client generates P-256) or Ed25519 | client on request | the requesting process | service cert | gate, mesh TLS clients |
| Relay registration MAC key | 32 random bytes | relay, per registration | relay + node | `RelayRegistered.key` over TLS | relay and node (counters and MACs on UDP frames in both directions, compact Delivers included, [07](07-relay-protocol.md)) |
| Punch MAC key, PQ-Init MAC key | 32 bytes, HKDF-SHA256 over X25519(own WG static, peer WG static), salt = both WG public keys sorted, info `subspace-punch` / `subspace-pq-init-auth` | each node, per peer | both peers | never | peers (hole-punch probes, [07](07-relay-protocol.md); every PQ Init, [06](06-suite-and-keyx.md)) |
| Punch call key (new in v0.5.16) | 32 bytes, HMAC-SHA-256 keyed with the pair's punch MAC key over `subspace-punch-call` ‖ the sender's 32-byte WireGuard public key: one key per direction (`relayproto.PunchCallKey`, `core/relayproto/relayproto.go:805-812`) | each node, per peer | both peers | never | peers (ChaCha20-Poly1305 seal of the addresses in a punch call, [07](07-relay-protocol.md)) |
| Sealed-frame keys (new in v0.5.19) | four keys of 32 bytes per pair, the 128 bytes of HKDF-SHA256 over the same X25519 secret with the same salt, info `subspace-pq-frames`: for what the node with the lower WireGuard key sends a ChaCha20-Poly1305 key, then an AES-256 hint key; then the same two for the other direction (`client/pq/seal.go:91-134`) | each node, per peer | both peers | never | peers (sealed key-exchange frames, [06 §6.4](06-suite-and-keyx.md)) |
| `keyx` response tag key (round 9) | 32 bytes, derived per exchange from that exchange's `ss_R` and session id under the label `keyx resp auth` (`core/keyx/keyx.go:242-252`) | both nodes of one exchange | both, for that exchange | never | the initiator (tag of a Resp2, checked before any KEM work, [06](06-suite-and-keyx.md)) |
| PQ PSKs | 32 bytes | per peer pair, derived by `keyx`, rotated every 30 s | both peers | never | WireGuard PSK slot |
| SSH ephemeral user key | Ed25519 | `subspace ssh` per login | client process | `SSHCertRequest.public_key` | sshd via user cert |
| Managed sshd host key | Ed25519 | client | node | `SSHHostRequest.public_key` | ssh via host cert |
| WebAuthn credentials | ES256 (COSE −7), EdDSA (COSE −8) or the PQ algorithms of [02 §6](02-enrollment-and-web.md) | user's authenticator | authenticator | registration ceremony | coordinator |
| Release signing keys | Ed25519 + ML-DSA-65 | release operator (KMS) | outside the mesh | compiled into clients | clients (both MUST verify) |
| ACME account keys | ECDSA P-256 | coordinator, gate | their data dirs | ACME server | ACME server |
| Session, registration, device codes | random tokens | coordinator | coordinator (hashed where stored) | browser / client | coordinator ([02](02-enrollment-and-web.md)) |

The suite also defines a *root signature* (adding SLH-DSA-SHAKE-256s); nothing on the wire uses
it at v0.6.0 ([06 §2.6](06-suite-and-keyx.md)). Signing contexts for every signature are
listed in [01 §8.5](01-pki.md).

## 5. Deployment variables and naming rules

### 5.1 Deployment variables

Set at `master init` and stored in the coordinator's store (`core/validate/validate.go:144-156`,
`master/cmd/master/main.go:118-151`). Only `relay_domain` and, from v0.5.16 (not in v0.6.0-next), `gate_domain` can
change after init (`master config set`; `master/db/db.go:431-468`, `master/hostctl/relay.go:330-378`).
The coordinator reads them once, when `master serve` starts, so a changed `gate_domain` takes effect at
its next start ([11 §2.4](11-midway.md), [13 §13.6.10](13-coordinator-internals.md)).

| Variable (JSON) | Init flag (default) | Meaning |
|---|---|---|
| `control_host` | `-control-host` (required) | public hostname of the coordinator (web UI, enrollment, node API); coordinator origin is `https://<control_host>` |
| `webauthn_rp_id` | `-rp-id` (= `control_host`) | WebAuthn relying-party ID |
| `mesh_domain` | `-mesh-domain` (required) | internal DNS suffix; root CA name constraint |
| `mesh_cidr` | `-mesh-cidr` (required, comma-separated) | mesh address space |
| `gate_domain` | `-gate-domain` (required); later `master config set gate_domain <d>` | public zone for gate routes: every route is published as `<label>.<gate_domain>` |
| `relay_domain` | `master config set relay_domain <d>` (unset) | zone for relay endpoint names; omitempty |

**Changed in round 9: no built-in names.** Up to v0.6.0-next `-control-host`, `-mesh-domain` and
`-gate-domain` had defaults that named one upstream deployment. They have none now: `master init`
without any of them, or without `-mesh-cidr` or `-admin`, stops with `init: -control-host,
-mesh-domain, -gate-domain, -mesh-cidr and -admin are required`
(`master/cmd/master/main.go:122-134`). No flag or setting of any binary defaults to a
deployment's host name or domain any more (the release scripts likewise take their cloud region
from the operator's environment, [10](10-release-and-update.md)), so a compatible implementation
has nothing to default to either: a client and a relay are told the coordinator's URL when they
enroll (`--server`, no default) and keep it ([02 §11](02-enrollment-and-web.md),
[12](12-local-interfaces.md)). The label of the client's macOS service, `dev.teammirae.subspace`,
is unchanged: it is an identifier by which installed nodes are found, not a name anything
resolves ([12](12-local-interfaces.md)).

The row that holds the deployment variables (id `deployment`, §6) also holds one setting that is
not a deployment variable and is not sent to any node: `hardware_keys`, `enforce` or `warn`
(round 9; `master init -hardware-keys`, default `enforce`; later `master config set hardware_keys
enforce|warn`; it can't be unset once recorded; `master/db/db.go:353-373,461-465`,
`master/hostctl/relay.go:331-336`). It is specified in [02](02-enrollment-and-web.md) and
[13](13-coordinator-internals.md).

`Deployment.Check` (`core/validate/validate.go:158-209`) — the coordinator MUST refuse a
deployment unless all of the following hold (no override exists):

1. `control_host`, `webauthn_rp_id`, `mesh_domain`, `gate_domain` each pass **Domain** (§5.2).
2. `control_host` is within `webauthn_rp_id` (equal or a subdomain).
3. Neither `control_host` nor `webauthn_rp_id` is within `mesh_domain` or within `gate_domain`.
4. Neither `mesh_domain` nor `gate_domain` is within `webauthn_rp_id`.
5. `gate_domain` and `mesh_domain` are not within each other.
6. `mesh_cidr` passes **MeshCIDR** (§5.3).
7. If `relay_domain` is set: it passes Domain; it does not overlap (either direction of
   "within") `mesh_domain` or `gate_domain`; and `control_host` is not within it.

(v0.5.18; `CheckNewRelayDomain`, `core/validate/validate.go:211-223`) On top of `Check`, a
`relay_domain` that a write **sets or changes** MUST NOT be within `webauthn_rp_id`
(`webauthn_rp_id "<rp id>" must not contain relay_domain "<domain>"`): a relay serves HTTPS
under its name on a host trusted less than the coordinator, and a page under the RP ID could ask
users' keys for assertions in the coordinator's name. Rule 4 says the same of the mesh and gate
domains on every write; this one is not applied to a `relay_domain` that is already stored, so
that a rule made later does not stop a network that runs
([08 §3.2](08-relay-coordinator.md), [13 §13.1](13-coordinator-internals.md)).

"Within(name, domain)": case-insensitive; `name == domain` or `name` ends with `"." + domain`
(`core/validate/validate.go:134-138`).

### 5.2 Labels, domains, reserved names

**Reserved labels** (case-insensitive): `www`, `api`, `relay`, `_acme-challenge`, `_midway`,
`master`, `subspace`, `midway`, `localhost` (`core/validate/validate.go:16-18`). **Changed in
v0.5.16 (against v0.6.0-next):** `_midway` and `midway` replaced `_zp` and `zeropoint`, which are no longer
reserved (v0.6.0-next had replaced `hyperspace` by `master`). So a node, tranche, group, route or
service certificate can no longer be named `midway`, and can be named `zeropoint`.

**Interop note (names reserved after the fact; changed in v0.5.17).** The reserved list is
checked whenever a **node takes a name** (enrollment, the owner's rename of §5.7 and an admin's
`master node rename`, and the store's own check of a new node name, `checkNewNodeName`,
`master/db/db.go:1100-1115`), and for **tranche, group and route rows** every time the row is
changed (`core/model/model.go:276,324,726`, run by the store for every row a commit changes,
`master/store/schema.go:162-173,396-422`). A **node's own row** is checked for the form of its
name only (`validate.LabelSyntax`, `core/model/model.go:544-551`,
`core/validate/validate.go:77-94`), so a node that holds a name reserved after it took it keeps
it: its certificate renewal ([03 §7](03-node-api.md)), `master node disable`, `quarantine`,
`transfer` and every other change of its row succeed. **At v0.5.16** every such change was
refused with an error ending `node name "midway" is reserved` (HTTP 403 on renewal); the
reference deployment enrolled its gate node under the name `midway` unless told otherwise
(`MIDWAY_NAME`; from v0.5.18 the default is `midway-1`, `scripts/deploy-next.sh:79`), so a gate node
enrolled before the label was reserved could not renew, its certificate expired, and the gate failed
closed on every route once its configuration lease ran out ([11](11-midway.md)). A compatible
coordinator MUST let a node keep a name it holds through every change of its row, renewal included,
and MUST refuse a reserved name wherever a node takes one (enrolling or renaming a node as `midway`
is refused with 400 `name "midway" is reserved`).

**A freed node name is held for a day (v0.5.18;** `db.NameHeld`, `master/db/db.go:1215-1255`;
`coord.NameHold`, `master/coord/coord.go:498-502`**).** When a node is renamed, or deleted, the
name it gives up can be taken at once only by a node of the **same owner** (and by the node
itself, back). From every node of another owner it is kept for **24 hours** (a map lease):
enrollment under it, the owner's rename and an admin's `master node rename` are refused. The
host that had the name may answer to it that long: peers hold it in the map of their lease, and
its sshd accepts certificates for `<login>@<old FQDN>` until its daemon has heard of the change,
while whoever holds a name is who such certificates are issued to ([09 §3.6](09-ssh.md)). The
refusal is the one a taken name gets, so that it tells nobody whose the name was: `the name
"<name>" is taken; pick another`, with 403 from the node API ([03 §12.2](03-node-api.md)) and 409 on the
account page ([02 §7.8](02-enrollment-and-web.md)), the generic refusal at an enrollment approval
([02 §5.3](02-enrollment-and-web.md)); only the host command names the reason and the time
([13 §13.2.18a](13-coordinator-internals.md)). A compatible coordinator MUST NOT give a node
name to another owner's node while a host that had it may still be answering to it. A client
needs nothing new: it sees a refusal it already knows.

A tranche, group or route row stored under a reserved name is still read and used, but every
later change of it is refused (`tranche name …`, `route name …`, `group name …`). A tranche can't
be renamed ([13](13-coordinator-internals.md)); one named `midway` can no longer take new nodes
(allocating an address changes its row). A client applies the same list to the name given to
`subspace exit` ([05 §12.1](05-datapath.md)), so an exit node named `midway` can't be chosen by a
client of this release.

`master` is also the label of the coordinator's mesh TLS name
`master.<mesh_domain>` (`core/api/coordtls.go:31-39`); being reserved, no node, tranche or
service name can collide with it, and no tranche intermediate can issue it (§5.4,
[01 §3.8](01-pki.md)).

**Label** (`core/validate/validate.go:64-94`) — used for node names (incl. relay names), tranche
names, group names, route hosts and service-certificate names:
- 1–63 bytes; only `a-z`, `0-9`, `-`; `-` not first or last (consecutive hyphens allowed);
  digits may lead. Equivalent regex: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
- MUST NOT be a reserved label.
- Errors: `name "X": must be 1-63 characters`, `name "X": only lowercase letters, digits and
  inner hyphens are allowed`, `name "X" is reserved`.

**Node names** (`validate.NodeName`, `core/validate/validate.go:23-62`): a *new* node name
(enrollment, `node rename`) must also not be one of `wpad`, `isatap`, `autodiscover`,
`autoconfig`, `local`, `localdomain`, `broadcasthost`, `ip6-localhost`, `ip6-loopback`,
`ip6-localnet`, `ip6-allnodes`, `ip6-allrouters` (names resolvers and browsers look up on their
own, or that hosts files give the machine; error `name "X" is reserved for nodes`), nor any
tranche's name; and a new tranche can't take a node's name. Nodes that hold such a name already
keep it ([02 §3.4](02-enrollment-and-web.md), [13 §13.2.8](13-coordinator-internals.md)).
From round 9 a new node name outside the relay tranche must also not be a top-level domain's
name, and from v0.5.15 a node's owner can rename it: §5.7. From v0.5.19 it must also not answer for
the short name of a DNS record the operator made:

**A node can't newly take the short name of an operator's DNS record (new in v0.5.19;
security-relevant;** `db.HiddenRecords`, `master/db/db.go:1128-1185,1206-1213`**).** On a system that has
the map's search domains a short name is tried in each tranche zone the node sees and then in the mesh
domain itself, in that order ([04](04-netmap-and-policy.md)), and a node answers in its tranche's
zone for its own name and, as services, for every name under it. So a node `git` in tranche `edge`
would be what `git` leads to on every node that reaches it, before the record `git.<mesh_domain>`
the operator made ([04 §5.1](04-netmap-and-policy.md), [13 §13.2.16](13-coordinator-internals.md)).
What such a record is called is the operator's decision; what a node is called is its owner's. A
coordinator MUST therefore refuse the name *N* to a node in tranche *T*, unless *T* is the relay
tranche, if there is an operator record *R* for which all of this holds:

1. *R*'s name ends with `.<mesh_domain>`. What is before that is *short*. (An override of an outside
   name never counts.)
2. If *short* has two labels or more and the last one is the name of a tranche: when that is *T* itself,
   *R* does not count (a record in the node's own zone is found as such before the node is asked); when
   it is another tranche, that label is cut off *short*.
3. *short* is *N*, or ends with `.` and *N*.
4. *R* is not a record that leads to this node alone (its only target is this node, and it has no
   addresses). For a node that is only being enrolled every record counts.

| Operator record | Name refused | Not refused |
|---|---|---|
| `git.<mesh_domain>` | `git`, in every tranche | |
| `wiki1.team-1.<mesh_domain>` (`team-1` is no tranche) | `team-1` (`wiki1.team-1` would be a service of that node) | `wiki1` |
| `nas.cloud.<mesh_domain>` (`cloud` is a tranche) | `nas` in every tranche but `cloud`; in `cloud` it is refused by the rule before this one, that no node may have the full name of a record (`master/db/db.go:1117-1126`) | |
| `printer.lab.cloud.<mesh_domain>` | `lab` in every tranche but `cloud` | `lab` in `cloud` |
| `ads1.example.net` (an override) | none | `ads1` |
| `build1.<mesh_domain>` → node *n* alone | `build1`, for every other node | `build1`, for *n* |

(`master/coord/recordname_test.go:44-101`.) It is checked where a node takes a name: at the enrollment
approval, at the owner's rename and at an admin's (`master/db/db.go:992-1003,1257-1280`,
`master/coord/enroll.go:643-653`). A change of tranche is not one. A node that had its name before
keeps it through every change of its row, and the operator may still make a record that such a node
hides: `master dns set`, `dns add`, `dns remove` and `master status` then say so
(`master/hostctl/dns.go:204-215`, [13 §13.6.11](13-coordinator-internals.md)). The refusal is the one a
taken name gets, as below for a freed name: 403 from the node API, 409 on the account page, the generic
refusal at an approval; only the host command names the record. A client needs nothing new.

**Domain** (`core/validate/validate.go:115-132`): 1–253 bytes, no trailing dot, at least two
dot-separated labels, each of which passes Label **or** is a reserved label (so
`subspace.example.net` and `master.example.net` are valid).
**Interop note:** the reserved-label exemption is case-insensitive while Label is lowercase-only,
so e.g. `WWW.example.net` and `_midway.example.net` pass Domain (and `_zp.example.net`, which
passed in v0.6.0-next, no longer does).

**Usernames** (`core/model/model.go:97-111`): `^[a-z][a-z0-9._-]{0,31}$` (1–32 bytes; also a
valid SSH principal). Reserved service user: `svc-relay` (owns every relay; cannot sign in or
hold credentials, `master/db/db.go:139-141,518-519,612-613`). Every user has exactly one role:
`superadmin`, `admin`, `user` or `service` (service accounts never sign in;
`core/model/model.go:31-38,74-76`; rules in [02](02-enrollment-and-web.md) and
[13](13-coordinator-internals.md)).

**Relay endpoint host** (`core/validate/validate.go:225-242`): an IP literal, or a Domain that is
strictly under `relay_domain` (not equal to it). With `relay_domain` unset only IP literals are
accepted.

### 5.3 Address space

**MeshCIDR** (`core/validate/validate.go:244-274`): every prefix canonical (no host bits),
private (IPv4 RFC 1918 `10/8`, `172.16/12`, `192.168/16`; IPv6 ULA `fc00::/7`), not overlapping
`100.64.0.0/10`, not overlapping each other; **exactly one** IPv4 prefix and **at most one**
IPv6 prefix.

- Each tranche (except the relay tranche) has a canonical IPv4 `subnet4`; default: the first
  free /16 inside the IPv4 mesh prefix in ascending order (`master/db/db.go:1356-1390`).
- A node's `mesh_ip4` (at enrollment approval and at `master node demote`) is allocated
  **round robin** (`AllocIP4`, `master/coord/coord.go:520-595`): starting after the tranche's
  `last_ip4` (the address handed out last, stored in the tranche row), the next host address of
  the tranche subnet not used by any node, wrapping from the broadcast address to the first host
  address; network and broadcast addresses are skipped; subnets longer than /30 have no host
  addresses. On a tranche without `last_ip4` the search starts after the highest address in use
  in the subnet. A deleted node's address is therefore not reused until the subnet wraps around.
  **Changed in round 9:** nor is it reused within 24 hours (`AddrHold` = the map lease,
  `master/coord/coord.go:493-518`), even when the subnet wraps: the address of a deleted node
  (kept in its tombstone) and the address a node gave up at `master node demote` (kept in the
  node's row, `held_ip4`) are skipped for 24 h from that moment, because a peer may go on using
  a map that still gives the address to the old node for that long
  ([04](04-netmap-and-policy.md)). When only such addresses are free the allocation is refused,
  not served from them (`tranche "X" has no free addresses: N given up in the last 24h0m0s are
  kept out of use (the first until <RFC 3339 time, UTC>); wait, or use a tranche with room`), so an
  enrollment approval into a full tranche fails for up to a day after a node was deleted from it
  ([13](13-coordinator-internals.md)).
- v0.6.0 assigns no IPv6 mesh addresses (`mesh_ip6` and `subnet6` are always absent), even
  if an IPv6 prefix is configured.
- Relays have no mesh address.

### 5.4 Mesh names

| Object | Name | Source |
|---|---|---|
| tranche zone | `<tranche>.<mesh_domain>` | `master/coord/coord.go:339` |
| node | `<node>.<tranche>.<mesh_domain>` | `master/coord/netmap.go:35-37` |
| relay identity | `<relay>.relay.<mesh_domain>` | same rule, tranche `relay` |
| service | `<service>.<node>.<tranche>.<mesh_domain>` | `master/coord/nodeapi.go:633` |
| coordinator (mesh TLS server name; SNI only, no DNS record) | `master.<mesh_domain>` | `core/api/coordtls.go:31-39` |
| route (public) | `<route host>.<gate_domain>` | `master/coord/gate.go:48` |
| relay endpoint (public) | `<anything>.<relay_domain>` or IP literal | §5.2 |

Node names are unique mesh-wide (all tranches), enforced at enrollment approval
(`master/coord/enroll.go:637-642`) and at every rename (§5.7; `master/db/db.go:1257-1280`). The
apexes `<mesh_domain>` and `<tranche>.<mesh_domain>` never get records or certificates.
`master.<mesh_domain>` gets a certificate (issued by the root) but no DNS record: clients connect to
`control_host` and only send this name as SNI.

### 5.5 Tranches

Tranche constraints (`core/model/model.go:282-343`): `level` 0–1000 (0 = most trusted); a
level-0 tranche is never `routable`; a `gate` tranche is `exposed` and not `routable`. The
built-in relay tranche: name `relay`, level 1000, `exposed`, not routable, not gate, no subnet
(`master/coord/relay.go:24-25,81-82`). Semantics are in [04](04-netmap-and-policy.md).

### 5.6 Coordinator host environment (informative)

`.env` on the coordinator host (default `/etc/master/.env`; own parser: `KEY=VALUE`, `#`
comments, no expansion): `MASTER_CLASSICAL_AUTH_SUNSET` (`YYYY-MM-DD`, default `2027-06-30`)
and `MASTER_KEK_FILE` (default `/etc/master/kek`) (`master/hostenv/hostenv.go:19-25`). The
store lives in `/var/lib/master` (`master/cmd/master/main.go:39-44`). See
[13](13-coordinator-internals.md).

### 5.7 Node names like top-level domains; renaming a node (round 9, v0.5.15)

**A new node can't be named like a top-level domain (round 9; security-relevant).**
`validate.NodeName` (`core/validate/validate.go:32-46`) refuses, after Label and the
reserved node names of §5.2, every name for which `validate.IsTLD` is true
(`core/validate/tld.go:11-42`):

- a top-level domain of the DNS root zone, as IANA lists them (1435 names in the copy upstream
  compiles in, 151 of them `xn--` labels, which pass Label like any other);
- one of **14 labels** that are in no root zone but end names all the same, all of which upstream adds in
  code (`core/validate/tld.go:17-21`): `internal`, `lan`, `home`, `corp`, `intranet`, `private`,
  `local`, `localdomain`, `localhost`, `test`, `example`, `invalid`, `onion`, `alt`.

**How a label is compared.** The whole label, with `A`–`Z` made lower case, is looked up for
equality in the set of both (`core/validate/tld.go:23-42`). There is no matching of beginnings or
ends, no trailing dot, no list of public suffixes (`co.uk` is no entry; `co` and `uk` are), and no
conversion from or to Unicode: an internationalized domain is in the list as its `xn--` label and
compared as that.

**Getting the list.** This contract does not carry it, because IANA states no licence for that file
(its CC0 statement covers the protocol registries only). An implementer fetches it from
`https://data.iana.org/TLD/tlds-alpha-by-domain.txt` and compiles it in, as upstream does; a program
SHOULD NOT fetch it while it runs. The file is ASCII with LF line ends: one comment line,
`# Version <YYYYMMDDNN>, Last Updated <date>`, then one name a line, in **upper case** and in byte
order, ending with a line end. IANA serves the newest version only; a newer version need not mean
that a name changed.

Upstream's copy is `core/validate/tlds.txt`, made from **version 2026121000** of it, and is the same
from v0.5.18 to v0.6.0:

- four comment lines (each begins with `#`):

  ```
  # Top-level domains of the DNS root zone, lower case, one a line.
  # Source: https://data.iana.org/TLD/tlds-alpha-by-domain.txt
  # Version 2026121000, Last Updated Thu Dec 10 07:07:01 2026 UTC
  # To update: replace the names below with a newer copy of the source, in lower case.
  ```

- then IANA's names, all of them, in IANA's order, with `A`–`Z` made lower case, one a line, LF line
  ends, the last line included: **1435** names, from `aaa`, `aarp`, `abb` to `zone`, `zuerich`,
  `zw`. `arpa` is one of them; none of the 14 labels above is.

| Bytes | Length | SHA-256 |
|---|---|---|
| `core/validate/tlds.txt`, whole | 9724 | `8b0f76aa951b73b4ac360babfe4440972d3d7e7fca3698d33a671f19ff143876` |
| the names alone, lower case (`tail -n +2 tlds-alpha-by-domain.txt \| tr A-Z a-z` of that version) | 9448 | `6d44b0469ca01c6b5037a5f1597289cc2f7a20519bec4302e5136d31e14ce572` |

The second line of the table is the useful check: the output of that command on a **newer** version
has the same hash for as long as no name was added or removed. (The file IANA served on 2026-12-22,
version 2026122200, was as long as version 2026121000 is, 9512 bytes.) If the hash differs, the copy
is still good to use; what that changes is below.

**Who needs the list.**

| Component | What it checks | Without the list |
|---|---|---|
| coordinator | every new name of a node outside the relay tranche (below) | it can't meet this rule: a coordinator MUST have it |
| client, when it enrolls | nothing: it sends the name and shows the coordinator's 400 | nothing is missing |
| client, renaming its node | nothing it needs to: upstream refuses a name of its own list before it asks, to answer sooner | it sends the name and shows the coordinator's answer. The coordinator is the authority in both cases |
| client, mesh DNS stub, **only where the system is given the mesh's zones as search domains** (upstream: Linux; `client/daemon/daemon.go:829`) | the node label of a service name: `<service>.<node>.<tranche>.<mesh_domain>` is NXDOMAIN if `<node>` is in the list, whoever enrolled that node and when ([04 §14.1](04-netmap-and-policy.md); `client/meshdns/meshdns.go:371-385,570-581`) | this is the one place where a client needs it. A client without it MUST NOT answer **any** service name while search domains are installed (NXDOMAIN for every name under a node's name that has no record of its own); nodes' own names and the operator's records resolve as before. Checking the 14 labels only is not enough |
| client that gives the system no search domains (upstream: macOS) | nothing | nothing is missing |

**A copy of another version.** Nothing is negotiated, and no message carries the list or its version. A
coordinator with a newer copy refuses new nodes a few more names (domains delegated since) and
allows a few that were removed; nodes that have such names keep them. A client that checks before it
renames, with another copy than its coordinator's, refuses a name the coordinator would take or is
refused one it would have allowed itself: it SHOULD therefore leave the decision to the coordinator,
and MUST NOT assume that a name its own copy allows will be accepted. In the stub a newer copy is
the better one: it covers the domains that exist now. A component SHOULD take the current list when
a release of it is built.

The error is `name "X" is a top-level domain, and names under it would lead to this node: pick
another, such as X-1`. So `com`, `dev`, `web`, `app`, `io`, `lan` and `internal` are refused, and
`web1`, `laptop`, `db`, `exit-1` and `com-1` are accepted (`core/validate/validate_test.go:138-151`);
many short machine names are top-level domains (`box`, `studio`, `mini`, `zip`, `aws`, every
two-letter country code). The reason is how a node's name is used (§5.4): on a system that has
the mesh's zones as search domains, a lookup of `x.com` that did not resolve as given is tried
again as `x.com.<tranche>.<mesh_domain>`, which has the shape of a service name of a node named
`com`.

Where upstream checks it:

1. **Coordinator, `POST /api/v1/enroll/start`.** A request whose `tranche` is not `relay` is
   checked with `NodeName`, one that asks for the tranche `relay` with `RelayNodeName` (Label and
   the reserved node names only: `core/validate/validate.go:48-62`); a refusal is 400 with the
   error above as its message (`master/coord/enroll.go:219-228`,
   `master/coord/nodeapi.go:144-147`).
2. **Coordinator store, whenever a node row is created or its name changes** (enrollment
   approval, every rename): by the tranche the node is really in, `RelayNodeName` in the relay
   tranche and `NodeName` in every other (`master/db/db.go:992-1004,1100-1115`). So a request
   that asked for the tranche `relay` under the name `aws` can be started and can't be approved
   into another tranche. A relay has no name in the mesh's DNS and is in no node's map, and a
   node can't move into or out of the relay tranche, which is why a relay may be named `aws`.
3. **Client, `subspace rename <new-name>`** checks `NodeName` before it asks the coordinator, in
   the CLI and again in the daemon (`client/cmd/subspace/main.go:381-393`,
   `client/daemon/rename.go:24-27`). The client does not check the name it enrolls under; the
   coordinator's 400 says why.

A row whose name does not change is not checked: a node that was named `web` or `dev` before
its coordinator had this rule keeps the name through renewals, transfers and every other change,
and can be renamed away from it but not back. For such a node the client's mesh DNS answers no
service name under it where the system searches the mesh's zones (Linux); the node's own name
still resolves ([04](04-netmap-and-policy.md)). Tranche names, group names, route hosts and
service-certificate names are not checked against the list.

A coordinator built from this contract MUST refuse these names for new nodes outside the relay
tranche and MUST NOT rename or refuse a node that already holds one. It MAY use a later copy
of the IANA list. A client SHOULD show the coordinator's message.

**Mixed networks.** A v0.6.0-next coordinator accepts such names; a v0.5.16 client enrolls under
one there without complaint and refuses only to `subspace rename` to one. A v0.6.0-next client
is refused by a v0.5.16 coordinator with the 400 above, which it shows.

**Renaming a node (v0.5.15).** A node's name could change only by the host command `master node
rename`. From v0.5.15 its owner can change it too: on the node, with `subspace rename
<new-name>`, which calls the new node endpoint `POST /api/v1/node/rename` under the node's own
certificate ([03](03-node-api.md), [12](12-local-interfaces.md)); or on the account page of the
web UI, with a key touch made for that node and that name (`POST /api/nodes/rename/begin`,
`POST /api/nodes/rename`; [02](02-enrollment-and-web.md)). All three do the same thing
(`coord.RenameNode`, `master/coord/rename.go:56-81`; audit action `node.rename`,
[13](13-coordinator-internals.md)):

- the new name is checked as a new node's name is (item 2 above; §5.2, with the rule on the short
  names of the operator's DNS records, new in v0.5.19, and the one on names given up lately; and unique
  mesh-wide, §5.4); renaming a node to the name it has changes nothing;
- the node id, keys, mesh address, tranche and owner stay; the FQDN and every name under it
  change (§5.4), in the maps of its peers and in mesh DNS with the next map
  ([04](04-netmap-and-policy.md));
- every certificate issued to the node that is still valid is revoked at once (its node
  certificates, superseded ones included, and its service certificates:
  `core/model/model.go:524-537`), because they name the old FQDN, which the next node of the same
  owner may take right away (one of another owner only after 24 hours, §5.2;
  `master/coord/rename.go:56-64`): every node call but a renewal is answered 409 until the node has
  renewed into the new name (§8.4; [01 §5.2](01-pki.md), [01 §7](01-pki.md), [01 §9](01-pki.md)).
  The client renews right after its own rename; after a rename made elsewhere it renews at its next
  call. Service certificates are asked for again under the new name ([03](03-node-api.md)); what a
  rename means for SSH certificates and the managed sshd is in [09](09-ssh.md).

An owner's rename (from the node or the account page, counted together) is limited to **2 at once and
then one more every 24 hours for each node** (2 hours up to v0.5.21), and, new in v0.5.22, to **120 at once
and then one more every 2 hours for all nodes of one owner together** (`master/coord/limits.go:115-125`).
Counted is a rename that would otherwise go through; what is refused for another reason, and asking for the
name the node has, cost nothing (`master/coord/rename.go:115-139`). It is refused with the same answer while
the certificates it revokes could not be issued again: when the node has renewed so often lately that no
two more node certificates fit on its record, or when its service certificates, made again, would go over the
number a node or its owner may have on record (`master/coord/certroom.go:100-130`;
[03](03-node-api.md)). And it is refused for a node in the relay tranche or a gate tranche, for a node that is not active, and for a
name that is taken (by a node, a tranche or a DNS record, by the short name of the operator's DNS record,
or because another owner's node had it until less than 24 hours ago: §5.2; one answer for them all,
but for a name another node of the same owner has). On the node endpoint these are 429 with
`Retry-After` for the limits, and 403 for the other three; a name no node may have is 400
(`master/coord/rename.go:83-139,179-205`). The web API words and numbers its refusals differently
([02 §7.8](02-enrollment-and-web.md)). `master node rename` has neither the limits nor the refusals
by tranche and state; a taken name is refused for everyone.

On the account page a name is judged before the touch, so the page would tell a member of any name
whether someone has it. From v0.5.19 a user may therefore **ask for 20 names at once, then one more
every 5 minutes**, over all their nodes, free names counted too; past that the answer to
`rename/begin` is 429 `you tried too many names in a short time; try again in a few
minutes` (`master/coord/rename.go:222-246`, `master/coord/limits.go:126-129`;
[02 §7.8](02-enrollment-and-web.md)). And the user and key that approved a rename there, or an
enrollment, are looked at again in the transaction that makes the change: if the user was suspended
or the key removed since the touch, nothing is changed (`master/coord/rename.go:269-272`,
`master/coord/enroll.go:608-613`; [02](02-enrollment-and-web.md)). The node endpoint has neither:
in their place it takes 2 calls at once from a node and then one more every 2 hours, counted before the name
is looked at, whatever the answer (`master/coord/limits.go:112-114`, `master/coord/nodeapi.go:48`), beside
the limits on renames above; and there is no approving key; it does refuse, in the same transaction, a node that isn't active or whose owner is
suspended (403; `master/coord/rename.go:90-113,173-198`). A client
asking a coordinator that has no such endpoint (v0.6.0-next and every build before v0.5.15) gets 404
and says that the coordinator can't rename nodes yet (`client/daemon/rename.go:40-42`).

## 6. Identifier formats

| Identifier | Format | Source |
|---|---|---|
| Store ids: user, node, tranche, credential, key, pinhole, route, … | 16 CSPRNG bytes, RFC 4648 base32 **without padding**, lowercased: 26 chars of `[a-z2-7]`, e.g. `k5xq3m7c2vbn4yhz6wq2r3t4ua` | `master/db/db.go:403-409` |
| Singleton row ids | `policy`, `deployment`, `host` | `master/db/db.go:340,390,400` |
| Node id in certificates | subject `serialNumber` attribute = node store id | [01 §3.4](01-pki.md) |
| Certificate serial (text) | lowercase hex, no leading zeros | [01 §2](01-pki.md) |
| Device code | 32 CSPRNG bytes, base64url unpadded (43 chars) | `master/coord/enroll.go:350-352` |
| User code | 8 letters from `BCDFGHJKLMNPQRSTVWXZ`, hyphen after the 4th: `WDJB-MJHT`; input is normalized (trim, drop spaces, upper-case, insert hyphen if 8 chars without one) | `master/coord/enroll.go:143-158,209-215` |
| Coordinator fingerprint | 32 upper-case hex digits in eight groups of four joined by `-`, e.g. `3F9A-0C21-…` (39 chars) | [01 §8.6](01-pki.md), `core/api/coordtls.go:234-258` |
| SSH approval id | 12 CSPRNG bytes, base64url unpadded (16 chars) | `master/coord/ssh.go:192-196` |
| Assertion `jti` | 18 CSPRNG bytes, base64url unpadded (24 chars) | `master/coord/gate.go:227-235` |
| Session / registration tokens | CSPRNG, base64url unpadded; stored as hex SHA-256 | `master/auth/auth.go:173-184` |
| WireGuard public key | 32 bytes; standard base64 (padded) in JSON | `core/model/model.go:562-563` |
| Static KEM public key (sx1) | 1701 bytes, untagged; standard base64 in JSON (2268 chars) | `core/model/model.go:539-542` |
| Coordinator identity public key | 2727 bytes, suite-tagged (`00 01` ‖ 2725-byte sx1 signature key); standard base64 in JSON (3636 chars) | `master/ca/ca.go:433-436` |
| Versions | a release `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`; what a release build of v0.6.0 reports: `v0.6.0`), a build version `vX.Y.Z[-N-g<hex>][-dirty]` (what a build made N commits after a tag, or from a modified tree, reports, e.g. `v0.6.0-2-g1a2b3c4`), or a string that can't be placed among the releases, such as `dev` | §9.2 |

Ids are opaque: a component MUST NOT parse them, and SHOULD accept any non-empty string.

## 7. Wire encoding conventions

All control-plane bodies are JSON as produced and consumed by Go `encoding/json`. A compatible
implementation MUST accept everything Go produces and SHOULD produce exactly what Go produces.

| Go type | JSON form |
|---|---|
| `[]byte` | standard base64 (RFC 4648 §4) **with** padding. On decode, padding is required and URL-safe characters are rejected (`\r`, `\n` are ignored). `nil` → `null`; empty non-nil → `""`. `null` decodes to nil. |
| `[][]byte` | array of base64 strings |
| `string` | UTF-8; Go escapes `<` `>` `&` as `<` `>` `&`, U+2028/U+2029 as ` `/` `, and replaces invalid UTF-8 with U+FFFD |
| `time.Time` | RFC 3339 with up to 9 fractional digits, trailing zeros removed (`2026-11-20T01:02:03.0000045Z`). The offset is whatever the producer's time carries: most coordinator times are UTC (`Z`), but some (e.g. `EnrollStartResponse.expires_at`) use the host's local zone, e.g. `+09:00`. Receivers MUST accept any offset. Zero time = `0001-01-01T00:00:00Z`. |
| `netip.Addr` | `10.96.0.5`, `fd00::5`, IPv4-mapped `::ffff:10.0.0.1`, zone `fe80::1%eth0`; zero value ↔ `""` |
| `netip.AddrPort` | `10.96.0.5:51820`, `[fd00::5]:51820`; zero ↔ `""` |
| `netip.Prefix` | `10.96.0.0/16`; zero ↔ `""` |
| `uint64`, `uint32`, `uint16`, `int` | JSON numbers; versions are `uint64` and may exceed 2^53 in principle (node-map versions are about 1.8×10^12, since the live-state counter starts at Unix milliseconds, 03 §5.5; still below 2^53). `RelaySyncResponse.version` and `GateConfig.version` are digests of the content, not counters: any 64-bit value except 0, to be compared for equality only and never ordered (`core/api/api.go:516-520,854-859`); a JSON parser that reads numbers as IEEE doubles corrupts them |
| nil slice / map | `null` (not `[]`). Fields that the coordinator always initializes (e.g. NetMap `peers`, `inbound`, `dns`, `search_domains`) are `[]` when empty. |
| struct field order | declaration order (matters only for signed bytes: [01 §8.4](01-pki.md)) |

- `omitempty` omits `false`, `0`, `""`, nil/empty slices and maps; it never omits structs
  (`time.Time`, `netip.*`). `omitzero` omits a value equal to its zero value (or whose
  `IsZero()` is true): this is how optional `time.Time` and `netip.Addr` fields disappear.
  Field tables in each document state which applies.
- Not every body of the control plane is JSON any more: from v0.5.19 a map may travel as a binary
  body of its own media type, and a release binary as a delta (table below, §8.4).
- **Unknown fields are ignored** by every decoder on the wire. The only strict decoder is the
  coordinator's named-policy JSON (host command input, `master/coord/policynames.go:309-323`).
  This is what lets the coordinator add fields (v0.6.0-next added `Self.exit`,
  `Peer.exit`, `NetMap.exit_clients`, [04](04-netmap-and-policy.md)) without breaking clients
  that don't know them. Where an absent field would be misread, the new form is negotiated
  first (§9).
- Duplicate keys: last wins (Go). Field-name matching on decode is case-insensitive in Go; senders
  MUST use the exact names given.
- Signed payloads (`SignedNetMap.payload`, `SignedTickets.payload`, release `manifest`) are JSON
  documents carried as base64 `[]byte`; verifiers MUST check the signature over the decoded bytes
  as received, never over a re-encoding. (A map that came as changes has its payload made, byte for byte,
  from the one held; the signature is checked over those bytes: [03 §5.8](03-node-api.md).)

**Suite-tagged values (new in v0.6.0-next).** A public value of the crypto suite that is pinned
or must be told apart from other suites travels *tagged*: a 2-byte big-endian suite id followed
by the suite's encoding (`suite.Tag`, `core/crypto/suite/suite.go:157-174`). Suite id 0 is
never valid; the only registered suite is sx1 = 1 (`core/crypto/suite/suite.go:29-35`), so a
tagged sx1 value starts with the bytes `00 01`. A reader MUST check the tag
(`suite.ParsePublicKey`, `core/crypto/suite/suite.go:188-199`) and MUST NOT strip it before
hashing or comparing. At v0.6.0:

| Value | Tagged? | Size |
|---|---|---|
| coordinator identity public key (`EnrollResult.coordinator_key`, state `coordinator_key`, fingerprint input, key record `public_key`) | **yes** | 2 + 2725 = 2727 bytes |
| coordinator identity private key, sealed at rest ([01 §4](01-pki.md)) | **yes** | 2 + 98 = 100 bytes |
| NetMap signature (`SignedNetMap.sig`) | no | at most 4772 bytes (`u16be(len(ECDSA DER))` ‖ ECDSA DER ‖ 4627-byte ML-DSA-87 signature) |
| static KEM public keys (`mlkem_static_pubkey`; `mlkem_static_sha256` is the SHA-256 of these untagged bytes) | no | 1701 bytes |
| client state `kem_key` (static KEM private key) | no | 130 bytes |
| `keyx` messages | the suite id is a header field of every message ([06 §3](06-suite-and-keyx.md)); sealed frames (v0.5.19) carry the same messages and no suite id of their own | — |

The algorithms, encodings and byte layouts of sx1 are specified in [06 §2](06-suite-and-keyx.md).

**Binary encodings new in v0.5.19.** Each is used only with a party that said it takes it (§9.2,
§9.4), and the older form stays valid everywhere:

| Encoding | Begins with | Carries | Integers | Specified in |
|---|---|---|---|---|
| map as changes (media type `application/vnd.subspace.map-delta`) | the SHA-256 of the payload it starts from | a `SignedNetMap`, as the difference to a payload the client named | unsigned varints (LEB128, as Go's `encoding/binary` writes them) | [03 §5.8](03-node-api.md) |
| release delta | `SSDELTA1` | a release binary, as the difference to the one the node has | varints and unsigned varints, signed ones zigzag (the same package), in raw DEFLATE streams | [10 §4.4](10-release-and-update.md) |
| sealed key-exchange frame | `SQ`, `0x02` | one fragment of a `keyx` message | big-endian | [06 §6.4](06-suite-and-keyx.md) |
| compact Deliver | `0x80`–`0x8f` | what a relay's Deliver frame carries | big-endian (the counter inside a WireGuard message stays little-endian) | [07 §3.16](07-relay-protocol.md) |

So the first byte of a datagram at a node's WireGuard port tells what it is: `0x01`–`0x04` WireGuard,
`S` a relayproto (`SR`) or key-exchange (`SQ`) frame, `0x80`–`0x8f` a compact Deliver
([06 §7.12](06-suite-and-keyx.md)).

## 8. Common HTTP conventions (coordinator)

### 8.1 Transport

- HTTPS only on `https://<control_host>` (port 443 by default); TLS and client certificates per
  [01 §5.1](01-pki.md). **TLS 1.3 only** (`master/cmd/master/listen.go:192-197`): a client, relay
  or browser that offers at most TLS 1.2 can't connect. A client and a relay MUST offer
  TLS 1.3; both refuse anything lower on every coordinator connection, the pinned ones
  (`core/api/coordtls.go:182-185`) and that of first contact (`client/control/control.go:106-107`;
  the relay, which allowed 1.2 there before, since v0.5.21,
  `relay/coordclient/coordclient.go:66-67`). HTTP/2 and HTTP/1.1. Port 80 only redirects (301) and serves ACME
  HTTP-01.
- **HTTP/2 limits (changed in v0.5.22).** A connection whose client certificate the node pool takes (below)
  has at most **32** requests open at once, as before; every other one, a connection good for renewing only
  included, at most **4**, and at most 64 KiB of request bodies sent ahead of the handlers that read them.
  Frames hold 16 KiB, the least the protocol allows. The coordinator says so in its HTTP/2 settings before
  the first request, so an HTTP/2 library keeps to it by itself: further requests wait on the client's side
  (`master/cmd/master/listen.go:23-58,86-145`, `core/ratelimit/conn.go:1128-1141`). A client
  that enrolls, or renews an expired certificate, needs no more than that.
- **Pace of requests without a node certificate (new in v0.5.22).** Requests on connections of the anonymous
  pool (below) are counted per client address: 100 at once, then 20 a second, twice that for an IPv6
  /56 and four times for an IPv4 /24 or an IPv6 /48. One that comes faster is answered as any other, half a
  second later; none is refused for it (`master/cmd/master/listen.go:300-330`). All a client has to do is to leave
  room for that in its timeouts ([03 §2.1](03-node-api.md)).
- **Connection pools** (reworked in v0.5.13 and v0.5.14, and again in round 9: what round 9
  changed is marked; `core/ratelimit/conn.go:15-101,1059-1126`,
  `master/cmd/master/listen.go:199-298,332-358`, `master/cmd/master/main.go:291-294,395-406`,
  `master/coord/renew.go:97-125`). Every listener (443, and 80 in ACME mode) sorts its
  connections into three pools:
  - *Pending*: every accepted connection, until its first HTTP request. At most a quarter of
    `-max-anon-conns` (at least 16; 256 by default), per client address
    `max(-max-anon-conns-per-client, -max-conns-per-client)` (64 by default); a quarter of the
    pending room is kept for client addresses that held a node connection within the last hour
    (remembered across restarts). A pending connection that has made no request after 15 s is
    closed. New connections are also paced per client address: a burst of 64 (at least
    `-max-conns-per-client`), then one per 125 ms; one over the pace is closed on arrival.
    A full pending pool makes room rather than refusing, from whoever holds the most of it:
    since round 9 the *allocation* (an IPv4 /16 or an IPv6 /32; a 6to4 or NAT64 address as the
    IPv4 address it carries) that holds the most pending connections gives way first, then in
    it the network (an IPv4 /24, an IPv6 /48), and only to a newcomer whose own allocation or
    network would hold fewer (or as many, and has left fewer connections unused lately); a
    connection that has been pending for 5 s gives way to any newcomer
    (`core/ratelimit/conn.go:508-616`). An allocation has no limit of its own.
  - *Node*: at its first request, a connection whose TLS handshake carried a client
    certificate that is the node's **current** certificate (unexpired, on record, not retired,
    node not deleted: standing *current* of [01 §5.2](01-pki.md)): at most `-max-conns`
    (default 1024) per listener, `-max-conns-per-client` (default 64) per client address and 8
    per node; never displaced, with the 2-minute idle timeout. **Round 9** added three things
    (`master/cmd/master/listen.go:235-262`, `core/ratelimit/conn.go:1032-1040,1223-1287`):
    all the nodes of one owner together hold at most `max(N/4, min(N, 200))` of the node pool,
    N being `-max-conns` (256 by default; 200 is two connections for each of the 100 nodes one
    user may own), and a connection over that share is served as an anonymous one; every 30 s
    each node connection is judged again, and one whose node was deleted or whose certificate
    was retired or ran out since (a rename, a transfer, a renewal that took its place) leaves
    the node pool and is served as an anonymous connection from then on, with its age counted
    from that moment, or closed if there is no room for it there; and a node connection is
    closed when one write of a response on it makes no progress for 2 minutes.
  - *Anonymous*: every other connection, **including one with a certificate that is good for
    renewing only**, revoked, unknown, or over the node pool's limits: at most
    `-max-anon-conns` (1024) and `-max-anon-conns-per-client` (8) per client address; closed
    after 15 s idle, at its first idle moment after 60 s, after 5 min whatever it is doing,
    and when one write of a response makes no progress for 15 s. A full pool makes room by
    closing the connection idle longest, or with none idle the oldest active one older than
    60 s, or with none of those one of the allocation, and in it the network, holding the most
    (the allocation is counted since round 9), for a newcomer whose own would hold fewer
    (`core/ratelimit/conn.go:415-506`).
  - **Unread request bodies (round 9; every pool, HTTP/1.1 only).** When a request is answered
    without its body having been read to the end (a refusal, a 429, a 404), what is left of the
    body has 2 s to arrive and may be at most 256 KiB; otherwise the answer is sent with
    `Connection: close` and the connection is closed. No time is given to a body sent under
    `Expect: 100-continue` that was never asked for, or to one that was read and failed (too
    long, too late: §8.3) (`core/ratelimit/stall.go:59-190`,
    `master/cmd/master/listen.go:273-279`). A client that sends a body MUST send it right
    behind its headers, and MUST be ready for the connection to close after such an answer. On
    HTTP/2 the stream is reset instead and the connection stays.
  - **Requests and bytes (v0.5.22, v0.6.0).** An HTTP/2 connection has 32 requests open at a time with a node's
    current certificate and 4 without; requests on anonymous connections are answered at a pace; and since v0.6.0
    a request counts until its handler is done and its stream has ended, also when the client has given it up, the
    next one isn't read before there is room for it, and what anonymous connections send is read at a pace per
    client address. What a client meets, and has to do, is in [03 §2.1](03-node-api.md).

  Per-client limits count an IPv4 address or IPv6 /64, twice that per /56, four times per /48
  or IPv4 /24 (so 32 anonymous connections per /24); a 6to4 (`2002::/16`) or NAT64
  (`64:ff9b::/96`) address counts as the IPv4 address it carries
  (`core/ratelimit/ratelimit.go:111-178`). Round 9 counts one wider unit, the allocation (an
  IPv4 /16 or an IPv6 /32, with the same rule for 6to4 and NAT64 addresses): it has no
  connection limit of its own and only decides who makes room in a full pending or anonymous
  pool (above); the table of sign-in ceremonies in progress is bounded per allocation as well
  ([02](02-enrollment-and-web.md)). Details in [02 §8.5](02-enrollment-and-web.md) and
  13 §13.8. Every node behind one public address needs one connection, so an implementation
  SHOULD keep to one connection per node (HTTP/2), MUST present its node certificate in the TLS
  handshake of every connection it holds open (not only where a request needs it), MUST send
  its first request within 15 s of connecting, MUST open new connections after a renewal
  ([01 §5.1](01-pki.md); since round 9 a connection opened with the certificate that a renewal,
  a rename or a transfer replaced is moved to the anonymous pool within 30 s, with that pool's
  5-minute life), and MUST retry a request on a new connection when an anonymous one is
  closed under it.
- The same listener presents two server certificates, chosen by SNI: the public certificate for
  `control_host` (browsers, enrollment) and the mesh TLS certificate for `master.<mesh_domain>`
  (enrolled clients and relays, for everything except enrollment). Clients always connect to
  `control_host` and send `Host: <control_host>`; only the SNI and the trusted root differ
  ([01 §5.1](01-pki.md)).
- **At most four certificates (new in v0.5.21).** A node presents its certificate and its tranche's
  intermediate, two in all. The coordinator, a relay and the gate (of the servers behind it) refuse
  a peer that presents more than **4**, and follow a chain only through intermediates whose key is
  ECDSA P-256, as every one the mesh issues is (`core/api/peerchain.go:14-54`). A client MUST NOT
  present more
  ([01 §5.1](01-pki.md)).
- One listener and one Go `http.ServeMux` serve both the web UI and the node API
  (`master/web/web.go:155-234`, `master/coord/nodeapi.go:31-50`).

### 8.2 Endpoint map

| Method + path | Auth | Spec |
|---|---|---|
| `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll` | none | [02](02-enrollment-and-web.md) |
| `GET /api/v1/root.pem` | none; returns the root as PEM, `Content-Type: application/x-pem-file` | [03](03-node-api.md) |
| `POST /api/v1/node/sync`, `/renew`, `/service-cert`, `/ssh-cert`, `/ssh-host-cert`, `/gate`, `/release`, `/rename` (new in v0.5.15: the calling node renames itself, §5.7); `GET /api/v1/node/release/{version}/{platform}/{name}` | node mTLS ([01 §5.2](01-pki.md)) | [03](03-node-api.md), [09](09-ssh.md), [10](10-release-and-update.md), [11](11-midway.md) |
| `POST /api/v1/relay/sync` | node mTLS, active relay only | [08](08-relay-coordinator.md) |
| `GET /device`, `GET /ssh-approve`, `GET /midway/authorize`, `GET /`, `GET /home`, `GET /register/{token}`, `POST /api/{register,login,keys,device,ssh,logout}/…`, `POST /api/nodes/rename/begin` and `POST /api/nodes/rename` (new in v0.5.15), `GET /static/…` | browser session / WebAuthn | [02](02-enrollment-and-web.md), [09](09-ssh.md), [11](11-midway.md) |
| `GET /healthz` | none; `200`, body `ok\n`; `503`, body `unhealthy\n`, when the store doesn't answer within 2 s or the coordinator reports a problem (`master/web/web.go:334-358`). `HEAD` is answered too, without the body: the upstream client asks this way for the coordinator's time (v0.5.21; §8.4) | [13](13-coordinator-internals.md), [03 §5.10](03-node-api.md) |

Paths and methods are matched by Go 1.22+ `ServeMux` patterns: a `GET` pattern also matches
`HEAD`; an existing path with the wrong method gets **405** (`Allow` header, plain-text body
`Method Not Allowed\n`); an unknown path gets **404** (plain text `404 page not found\n`);
non-canonical paths (e.g. `//`, `/./`) get a redirect to the cleaned path (307 with the Go 1.27 the release is
built with), which an upstream client or relay does not follow (§8.5). Clients MUST NOT expect JSON
bodies on 404/405.

### 8.3 Requests

- Node API requests: method `POST` (except the two `GET`s above), body JSON. Clients send
  `Content-Type: application/json`; the node API does not check it. Endpoints with no request
  fields accept `{}` (the client sends `{}`).
- **Body limit (node API):** the coordinator reads at most `MaxRequestBody` = 1 MiB (1048576
  bytes) (`core/api/api.go:49`, `master/coord/nodeapi.go:70-108`, `core/ratelimit/body.go:19-55`).
  A longer body is refused with 400 `malformed request`. (Up to v0.6.0-next it was cut off at
  the limit and then failed to parse, with the same answer; since round 9 it is refused as too
  long, nothing of it is read further, and an HTTP/1.1 connection is closed after the answer.)
  **Since round 9 the two calls anyone can make have smaller limits:** 16 KiB (16384 bytes) for
  `enroll/start`, whose body is about 3 KiB with an sx1 key in it, and 4 KiB (4096 bytes) for `enroll/poll`, whose
  body is under 100 bytes; over them, 400 `malformed request` as well
  (`master/coord/nodeapi.go:76-84,129,163`; [02](02-enrollment-and-web.md)). An implementation
  MUST keep its enrollment requests under these sizes: no optional or unknown field may make
  them grow. The body MUST arrive within 15 s
  of the handler starting to read it; a body that doesn't is also answered 400 `malformed
  request`.
- **Body limit (web JSON API):** 64 KiB, exceeding it → 413 `{"error":"request too large"}`;
  these endpoints also require `Origin` = `https://<control_host>` exactly and a `Content-Type`
  starting with `application/json`, else 403 `{"error":"cross-origin or non-JSON request
  refused"}` (`master/web/web.go:55,542-550`). The body has 20 s to arrive (15 s up to v0.5.22; `master/web/web.go:50-57`), else 408
  `{"error":"the request did not arrive in time"}`. Since round 9 the changes a signed-in user
  makes through these endpoints are also bounded per day: past the account's budget a change is
  answered 429 `{"error":"this account has made too many changes today; try again later"}`
  (`master/web/web.go:116,550-555`, `master/db/budget.go:11-51`; [02](02-enrollment-and-web.md),
  [13](13-coordinator-internals.md)). What a node does under its own certificate is not
  counted there. Two things nodes ask for, service certificates and renames, have a budget of their own since
  v0.5.22, for all nodes of one owner together: past it a node gets 429 (§8.4). From v0.5.22 these endpoints
  look at who asks, and count the request against their limits, before they read the body: a request that is
  refused for either gets its answer without the wait for its body.
- **Size of a request's headers (changed in v0.5.22).** The coordinator reads at most 16 KiB of them (64 KiB
  up to v0.5.21; `master/cmd/master/listen.go:35-38,81-84`); what it answers past that is in
  [03 §2](03-node-api.md). The upstream client and relay send well under 1 KiB. A client MUST stay below the
  limit, with whatever its library adds. **New in v0.6.0:** a request may have at most 224 header fields, and name at
  most 224 more in `Trailer` (`master/cmd/master/listen.go:40-47,78-83`; Go's own bound, 500, held before); one with more
  gets 431.
- **Request headers.** No API version header and no auth header: node authentication is the
  TLS client certificate only. `User-Agent` is Go's default. Up to v0.5.18 there was no header of
  subspace's own on a request; **v0.5.19 has one**, `Subspace-Delta-From`, on the download of a
  release file only: the SHA-256, in lower-case hex, of the binary the node has
  (`core/api/api.go:228-234`, `client/control/control.go:658-700`;
  [10 §4.4](10-release-and-update.md)). A coordinator that does not know it ignores it.
- `Accept-Encoding: gzip` is honoured (§8.4). Go's HTTP client sends it by itself on every request
  that sets none, and decodes the answer; a client built on another library either does both or
  doesn't send the header.

### 8.4 Responses

- JSON responses: `Content-Type: application/json`, body = Go `json.Encoder` output, i.e. the
  JSON value followed by a single `\n` (`master/coord/nodeapi.go:52-56`).
- **Compressed answers (new in v0.5.19).** The 200 answers that can be large, which are a whole
  network map, a gate's configuration and a relay's configuration, are sent with
  `Content-Encoding: gzip` when the request's `Accept-Encoding` takes gzip and the JSON is 1024
  bytes or more (then without the final `\n`, and with a comment of spaces in the gzip header that
  hides the exact size: [03 §5.9](03-node-api.md); `master/coord/gzip.go:16-64`). No other JSON
  answer is ever compressed, because some of them carry a secret (an enrollment its device code, an
  SSH certificate its window token). Release binaries are sent as gzip as before v0.5.19
  ([10 §4.2](10-release-and-update.md)). A client MUST count its limit on an answer's size (§8.5)
  over the decompressed bytes.
- **A second media type (new in v0.5.19).** The 200 answer to a sync that named a map (`map_hash`)
  may be of type `application/vnd.subspace.map-delta` instead of JSON ([03 §5.8](03-node-api.md);
  `core/api/mapdelta.go:33-43`). A client that sends `map_hash` MUST look at the `Content-Type`; one
  that never sends it is always answered in JSON. Release files are `application/octet-stream`,
  whole or as a delta.
- Headers of subspace's own on answers: `Subspace-Sync-Caps` on answers to a sync (§9.2),
  and from v0.5.19 `Subspace-Delta-From` on a release file that is sent as a delta, with the value
  the request had: without it the body is the binary itself. Release files carry
  `Vary: Accept-Encoding, Subspace-Delta-From` (`master/coord/release.go:432-443`).
- **`Date` (read since v0.5.21).** Every answer of a handler, an error too, carries HTTP's `Date` header: the
  coordinator's clock, in whole seconds. Go's HTTP server sets it, and always has (what it refuses itself before
  any handler, such as headers that are too large over HTTP/1.1, may come without: [03 §2.1](03-node-api.md)). The upstream
  client reads it from each answer of the node API to an enrolled node
  (`client/control/control.go:222-234`) and dates by it what it sends to other nodes: the mesh's
  time, [03 §5.10](03-node-api.md). A coordinator MUST send it with every answer, from the clock
  it dates its maps by, and keep that clock right. A client that does not read it works as before.
- **Error body:** `{"error":"<human-readable message>"}` (`core/api/api.go:703-706`). Messages are
  informative, not stable identifiers; clients MUST branch on the status code only (the client
  and relay show the message to the user). If the body is missing or not JSON, clients use the
  HTTP status text (`client/control/control.go:290-295`).
- **Internal failures.** A node API failure that is not the caller's own (a store constraint, a
  failed commit, a CA failure) is answered with the generic message `the coordinator could not
  complete this request; try again later` and the detail is logged (`publicErr`,
  `master/coord/nodeapi.go:659-690`). The status code is the one the failure would have had.
- Headers on **every** coordinator response (`master/web/web.go:275-288`; the content-hashed files under `/static/` replace `Cache-Control` with `public, max-age=31536000, immutable`, `master/web/static.go:102`):
  `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
  `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy: publickey-credentials-get=(self), publickey-credentials-create=(self)`,
  and `Strict-Transport-Security: max-age=63072000` when the origin is `https://`.
  `GET /midway/authorize` overrides `Referrer-Policy` with `origin`, so that the browser's POST to
  the gate carries the coordinator's origin (`master/web/web.go:1210`; 11); the page that posts
  to the gate also replaces the `Content-Security-Policy` by `default-src 'none'; script-src
  'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri
  'none'`, `<host>` being the route's public name from the request's `host` parameter
  (`master/web/web.go:1182,1205-1206`; 11).
- **Status codes used by the node API** (exact per-endpoint lists in each document):

| Code | Meaning on the node API |
|---|---|
| 200 | success, JSON body (possibly gzip-compressed); on `sync` also a map as changes, and on release files the binary or a delta (above) |
| 202 | enrollment still pending; body is an error JSON (`waiting for approval`) — clients MUST treat 202 as "poll again", not as success |
| 204 | long-poll ended with no change (sync, relay sync, and the gate configuration when asked as a long-poll, [11](11-midway.md)); empty body |
| 400 | malformed JSON or invalid field (e.g. `bad static KEM public key` on enroll/start, or a node name that is refused, §5.2 and §5.7); a body that didn't arrive in time or is longer than the endpoint's limit (§8.3) |
| 401 | node certificate missing, invalid, or one that will never be accepted (node deleted, or the certificate is not on record for the node, [01 §5.2](01-pki.md)); the client MUST fail closed (remove all peers). The client keeps asking with a growing, jittered pause (30 s up to 15 min, or `Retry-After` if longer), and first retries once with a newer certificate if a renewal finished meanwhile (`client/daemon/sync.go:394-421`) |
| 403 | refused by policy or state (inactive node, wrong tranche for the endpoint, enrollment denied, a rename its owner may not make or to a name that is taken, …); `enroll/start` and, since v0.6.0, `enroll/poll` with an `Origin` header other than the coordinator's own (`master/coord/nodeapi.go:117-124,151-157`) |
| 404 | release file not found; also what a coordinator from before v0.5.15 answers `rename` with (no such path: plain text, §8.2) |
| 409 | the certificate is good for renewing only: its identity (owner, tranche, name) differs from the store, or it is expired or superseded by one already in use. Renew, then repeat the call ([01 §5.2](01-pki.md), [01 §9](01-pki.md)). This is what every call but a renewal gets after the node was renamed, until it has renewed (§5.7); `rename` itself never answers 409 for a name that is taken (that is 403), because a client takes any 409 as "renew first". On `enroll/start`: the same signed request was sent already ([02 §3.4](02-enrollment-and-web.md)) |
| 410 | enrollment code unknown or expired |
| 421 | only with `master serve -node-api-mesh-only`: a node endpoint (`/api/v1/node/…`, `/api/v1/relay/sync`) reached without SNI `master.<mesh_domain>`; body `{"error":"the node API is served only under the mesh certificate (master.<mesh_domain>); update this client"}` (`master/coord/meshtls.go:93-109`). Checked before node authentication. |
| 428 | on `ssh-cert`: the certificate needs a security-key touch; body carries the approval URL ([09](09-ssh.md)). On `sync` (`SyncReportNeeded`): the request carried only a `report_hash` the coordinator holds no report for; repeat it with the full report ([03](03-node-api.md)) |
| 429 | rate limited, with `Retry-After: <seconds>` and body `{"error":"too many requests; try again in <n>s"}`: per node on **every** authenticated node endpoint (`rename` included: §5.7), per owner on `ssh-cert` and, since v0.5.22, on `rename` and on `ssh-host-cert` (1000 at once, then one a minute); since v0.5.22 also on `service-cert` when 256 unexpired certificates are on record for the node or 2048 for its owner's nodes together, the revoked ones counted, with a `Retry-After` that is the time until the first of them expires (up to 7 days), and on `service-cert` and `rename` when the owner's nodes have used up their journal budget, with `Retry-After: 900` (`master/coord/nodeapi.go:582-657`, `master/coord/certroom.go:16-98`; [03](03-node-api.md)); per client address and network on enroll/start and, since round 9, on enroll/poll, before the body is read (from an address not seen lately 20 polls at once, then one more every 125 ms, at most 40 saved up; a /56 twice that, a /48 or an IPv4 /24 four times: far above a device that polls every 3 s as it is told) (`master/coord/limits.go:52-133,321-419`, `master/coord/nodeapi.go:37-49,151-161,182-189`; [02 §3.6](02-enrollment-and-web.md)). The client polls on through a 429 on enroll/poll, and so does `relay enroll` since v0.6.0 (up to v0.5.22 it ended at any answer but 200 and 202; `relay/coordclient/coordclient.go:212-235`; [08](08-relay-coordinator.md)); also renew while the node certificate is not yet due ([01 §9](01-pki.md)); also, with `Retry-After: 1` and `{"error":"replaced by a newer sync from this node"}`, a sync that was waiting when the same node sent another one (one sync per node at a time, `master/coord/nodeapi.go:260-267`); since v0.6.0 also, with `Retry-After: 1`, a sync with a report of more than 64 KiB while another such report of the same node is being read (`master/coord/reportroom.go:15-86`; [03 §5.3](03-node-api.md)), and a whole release file past 200 for one owner's nodes, then one every 10 minutes ([03 §3.1](03-node-api.md)). Clients MUST wait at least `Retry-After` before they ask again (on `ssh-host-cert` a SHOULD: [09 §4.3](09-ssh.md)). The client does (since v0.5.13): it reads `Retry-After` as seconds or an HTTP date, caps it at 2 h, and waits the longer of it and its own backoff, on sync and on enrollment polling (`client/control/control.go:162-201`, `client/daemon/sync.go:278-289`, [03 §6.1](03-node-api.md)). |
| 500 | internal error |
| 503 | a signing key the endpoint needs does not exist yet (route key, ticket key); `enroll/start` when a pending-request cap is reached and nothing old enough can make room, with `Retry-After: 30` ([02 §3.5](02-enrollment-and-web.md)); since v0.6.0 every long poll that waits when the coordinator is told to stop, with `Retry-After: 1` and `{"error":"the master is stopping; ask again in a moment"}` (`master/coord/nodeapi.go:62-68`; §8.5) |

### 8.5 Timeouts and long polling

| Parameter | Value | Bound by | Source |
|---|---|---|---|
| Long-poll hold (sync, relay sync) | 55 s (`DefaultLongPoll`), then 204 | coordinator | `core/api/api.go:50`, `master/coord/coord.go:230` |
| Client total request timeout | 75 s (long poll + 20 s); a release download by a caller without a deadline of its own: 30 min (upstream's update has 5 min for all of it, 10 §6.1) | client, relay | `client/control/control.go:138-151,65-67`, `relay/coordclient/coordclient.go:111-115` |
| Client response-header timeout | 70 s (long poll + 15 s) | client, relay | same |
| Idle connection timeout | 90 s client; 2 min server (node connections; anonymous ones §8.1) | both | same; `master/cmd/master/listen.go:81-84` |
| Server read-header timeout | 10 s (headers at most 16 KiB: §8.3) | coordinator | `master/cmd/master/listen.go:81-84` |
| Request body | 15 s to arrive on the node API, 20 s on the web API (since v0.6.0) | coordinator | §8.3 |
| TCP keep-alive | 60 s idle (coordinator listener and client); client sends an HTTP/2 ping after 60 s without data and drops the connection if unanswered for 10 s | coordinator, client | `master/cmd/master/listen.go:60-64`, `client/control/control.go:34-58` |
| Client sync retry after a failure | decorrelated jitter: a random wait from 1 s to 3 × the previous one, at most 60 s, or `Retry-After` if longer; after a 401 the same from 30 s to 15 min | client | `client/daemon/sync.go:24-84`; [03 §6.1](03-node-api.md) |
| Client response body read limit | 64 MiB, 1 MiB for SSH cert, counted after decompression; a larger answer is an error, not a truncation. The payload a map delta makes is held to 64 MiB as well | client (the relay reads at most 4 MiB, and since v0.5.22 says that an answer is larger instead of reading it cut off, `relay/coordclient/coordclient.go:125-145,170-173`; [08](08-relay-coordinator.md)) | `client/control/control.go:60-64,209-220,602` |
| Pause between enrollment polls | the `interval` of the answer to `enroll/start`, in seconds: at least 1 and at most 60, whatever number it is (bounds new in v0.5.22) | client, relay | `core/api/api.go:99-103` |

**Redirects (new in v0.5.22).** The coordinator sends none on the node API. The upstream client and relay follow none: a
3xx is an answer like any other that isn't success, an error, and the host it names is never asked: what a node
says, and the answer it goes by, stay with the host it was told to ask (`client/control/control.go:149-160`, `relay/coordclient/coordclient.go:114-123`). Both take slashes off the end of the
server address they are given, because a path that begins with two is redirected (§8.2). A client or a relay SHOULD
follow no redirect on the node API; a coordinator MUST NOT rely on one.

**When the coordinator stops (new in v0.6.0).** It answers the long polls that wait (`sync`, the gate configuration,
`relay/sync`) with 503 and `Retry-After: 1`, closes connections that have no request, and gives the other requests up to
10 s (`master/cmd/master/main.go:470-487`, `master/coord/nodeapi.go:62-68`). Up to v0.5.22 a stop waited up to those 10 s
for the polls and then cut them off. A 503 here and not an early 204, because a relay waits out half a minute after a 204
that came early. A client treats it as any failed sync (it waits at least 1 s, with jitter); a relay asks again after 5 s.

A coordinator MUST answer a long poll within 55 s ± a few seconds so that clients (70 s header
timeout) do not abort; a client MUST allow at least 60 s. Retry/backoff rules per endpoint are
in [03](03-node-api.md) and [08](08-relay-coordinator.md).

## 9. Versioning

### 9.1 No compatibility with v0.5.14 and earlier

(This section was titled "No compatibility with v0.5.x" while the redesign had no tag. The
old generation is every release up to and including v0.5.14; `v0.5.15` and `v0.5.16` are
releases of the redesign. The version number alone therefore does not say which generation a
component is: a release below v0.5.15 is the old one and a release from v0.5.15 on is the new
one, while a build version `v0.5.14-N-g<hex>` (§9.2) can be either, since the redesign's commits
follow the tag `v0.5.14`: v0.6.0-next builds report `v0.5.14-16-gfded081`, and a build of the
last round-9 commit reports `v0.5.14-38-g83679e0`.)

v0.5.16 is a new network that replaced the network of v0.5.14 and earlier outright: every device enrolls
again and every user registers their keys again (`docs/deploy-next.md`). Nothing negotiates
between the two generations. Concretely, between a component of v0.5.14 or earlier (called "old" in the
rest of this section) and one of the redesign (written as v0.5.16 below; v0.5.17 to v0.6.0 are the
same in all of it):

- **Enrollment.** An old client or relay sends a 1184-byte ML-KEM-768 key in
  `mlkem_static_pubkey`; `master` refuses it with 400 `bad static KEM public key`
  (`master/coord/enroll.go:232-239`). A v0.5.16 client sends a 1701-byte sx1 key, which an
  old coordinator refuses by size.
- **Pinned coordinator key and map signature.** An old client pins a raw 32-byte Ed25519 key and
  verifies Ed25519 over `subspace-netmap-v1\x00` ‖ payload; `master` hands out a 2727-byte
  suite-tagged sx1 key and signs maps with sx1 under the context `subspace netmap`
  ([01 §8.1](01-pki.md)). Neither side verifies the other's maps, and the fingerprints differ.
- **Mesh TLS name.** Enrolled components send and verify the SNI `master.<mesh_domain>`; an
  old coordinator serves `hyperspace.<mesh_domain>` (and has another root), so every pinned
  connection fails TLS verification, in both directions.
- **PSK exchange.** `keyx` (Init `0x11`, Resp `0x12`, Conf `0x13`, Ack `0x14`, and since round 9
  Init2 `0x15` and Resp2 `0x16`, §9.2; sx1 KEM) replaced
  the v2 ML-KEM-768 exchange; an old node and a v0.5.16 node never complete an exchange,
  so they keep the random placeholder PSK (`client/daemon/daemon.go:750-760`) and no WireGuard
  handshake between them succeeds ([06 §10](06-suite-and-keyx.md)).
- **Client state.** A v0.5.16 client that loads a state file without `kem_key` (as v0.5.14 and
  earlier wrote them) discards it: fresh keys, `server` cleared, the node must enroll again
  (`client/state/state.go:120-128`).
- **Coordinator store.** The identity key record of an old store holds an Ed25519 seed, which
  `master` can't load as a suite key (`master/ca/ca.go:248-263,340-345`); a new network starts
  with `master init` ([01 §10](01-pki.md)).

Formats the redesign did not touch (relayproto, tickets, SSH certificates, the payload and
encoding of gate assertions, release manifests) are still specified in their chapters, but a
component of one network can't take part in the other because of the points above.

**Updates across the generations.** Release versions are ordered by number alone (§9.2), so
`v0.5.16` is "newer" than `v0.5.14` to every comparison. That does not make it an update of an
old node: an old client asks its own coordinator for releases, and an old client whose program
is replaced by a v0.5.16 one by hand starts with its state discarded (above) and enrolls again
([10](10-release-and-update.md)).

### 9.2 Versions and capabilities

- **API path version:** all node-facing endpoints live under `/api/v1/`. There is no version
  negotiation header. `api.ProtocolVersion = 1` exists in `core/api/api.go:48` but is never sent.
- **Signing contexts** carry their own names (`subspace-enroll-v1`, `subspace netmap`,
  `subspace-midway-assertion-v1`, and the sx1 and `keyx` labels); see [01 §8.5](01-pki.md).
- **Software versions:** each binary reports `core.Version`, set at link time; release builds are
  `vX.Y.Z`, others (e.g. `dev`) are non-release (`core/core.go:10-12`). Commit `3724ec6` carries
  the tag `v0.6.0`, and a `subspace` binary released from it reports exactly `v0.6.0`, a release
  version: `scripts/publish.sh v0.6.0` takes only a `vX.Y.Z` argument, from v0.5.22 only at the commit of
  that signed tag on the public `main` (`scripts/publish.sh:594-599`), and has
  `scripts/release.sh` link it in, from v0.5.19 inside a build container unless told otherwise
  (`scripts/publish.sh:152-173,602-618`, `scripts/release.sh:171,189-191`;
  [10 §7](10-release-and-update.md)). A build made without a version argument reports what
  `git describe --tags --always --dirty` prints (`scripts/release.sh:171`,
  `scripts/deploy-next.sh:89`, which is how the reference deployment builds `master`, `relay` and
  `midway`): `v0.6.0` from an unmodified tree at the tag, and from anywhere else a build version
  such as `v0.6.0-2-g1a2b3c4` or `v0.6.0-dirty`, which is **not** a release version (though from
  v0.5.17 the version gates place it at its release, below). **Changed against v0.6.0-next**, whose
  commit had no tag: every build of it reported a build version (`v0.5.14-16-gfded081`), so
  upstream's own clients never took the "release ≥ …" branches below; v0.5.15 and v0.5.16 clients
  do. Clients send it as `client_version` in `EnrollStart` and every `SyncRequest`; relays send it
  in enrollment (with `datapath` `relay`) and `RelaySyncRequest.version`.
- **Version sanitizing (coordinator):** a reported version is kept, as it was sent, only if it is
  1–64 bytes of letters `a-z A-Z`, digits and `. - + _` (`master/coord/enroll.go:175-182`). At
  enrollment anything else (when non-empty) is refused with 400 `bad client version`
  (`master/coord/enroll.go:203-205`); on sync and relay sync it is recorded as `""` (unknown), which
  every version gate below treats as "older" (`master/coord/nodeapi.go:475-476`,
  `master/coord/relay.go:394`).
- **What reads a node's version** (all of it, at v0.6.0: every use of `release.Since`,
  `ParseVersion`, `ParseBuild` and of the string itself in `master/` and `client/`). "Placed at or after X" is
  `Since(v, X)`, below.

  | Reader | Test | What follows |
  |---|---|---|
  | coordinator, enrollment and sync | the sanitizer above | kept, refused (enrollment) or recorded as unknown (sync) |
  | coordinator, building peers' maps | a build version (`Order`, below), since v0.5.22 | passed on as `Peer.client_version` to the peers that get a full entry, while the coordinator holds a report of the node; any other string is left out, and peers see none (`master/coord/netmap.go:201-209,408-418`). Up to v0.5.21 every string was passed on |
  | coordinator, `Peer.caps` of the node's entry | placed at or after `v0.5.8` | `punch2` and `pq-large-fragments` are listed for it in the map of a peer that sends **no** session token, if the node sends one. Between two nodes that both send a token, which every client of this network MUST, and with `-withhold-from-old-clients`, both names are listed and the version is not looked at (`master/coord/netmap.go:194-195,216,352-356`) |
  | coordinator, `master status` | exactly `vX.Y.Z` and below `v0.5.8` | the node is named among the old clients that keep `-withhold-from-old-clients` from being turned on (`OldClients`, `master/coord/netmap.go:369-394`) |
  | coordinator, on a report | differs from the version it held for the node | new maps for the nodes that see it, for 5 changes at once and then one every 5 minutes (session token and version together); past that peers go on seeing the old one (`master/coord/coord.go:609-627`, `master/coord/limits.go:82-86`) |
  | coordinator, `master node list` | none | shown to the operator, beside `os` and `arch` (`master/hostctl/commands.go:1291-1308`) |
  | peer, if **no** entry of its map carries a cap | placed at or after `v0.5.8` | it sends the node Punch2 and 1200-byte `keyx` fragments first (`client/daemon/apply.go:117-130`). Does not arise between nodes that send session tokens |
  | peer | placed at or after `v0.5.16` | it sends the node **punch calls** while it reaches it through a relay (`client/daemon/apply.go:416-418`) |
  | peer | not empty, and differs from the version it saw before | it takes the node's daemon as started over and replaces the PSK at once (`client/daemon/apply.go:400-405`; [04 §12.5](04-netmap-and-policy.md)) |

  No other threshold exists. Releases above `v0.5.16` are not told apart by anybody: **a node that
  reports `v0.6.0` is taken to have nothing more than one that reports `v0.5.18`**, or `v0.5.16`.
  What v0.5.19 added goes by capability name only (§9.4), and v0.5.20 to v0.6.0 added nothing a peer has
  to know of. Nor does what a coordinator offers as an
  update, or whether it has a delta for it, depend on what a node reports
  ([10](10-release-and-update.md)).
- **What a version string leads to**, for a node that sends a session token. What is left for the
  string to decide is whether the node's peers call it:

  | Reported | Placed | Punch calls |
  |---|---|---|
  | `v0.6.0`, or any `vX.Y.Z` from `v0.5.16` on | at that release | sent |
  | `v0.6.0-12-g1a2b3c4`, `v0.6.0-dirty`, `v0.6.0-12-g1a2b3c4-dirty` | after `v0.6.0`, before `v0.6.1` | sent, by peers of v0.5.17 on (a v0.5.16 peer sends them only to `vX.Y.Z`) |
  | any `vX.Y.Z` below `v0.5.16`, and builds after it such as `v0.5.15-9-g1a2b3c4` | at or after that release | none |
  | `acme-1.4.0`, `dev`, `1a2b3c4`, `0.6.0`, `V0.6.0`, `v0.6.0-win`, `v0.6.0-next`, `v0.6.0+acme`, `v0.6.0-acme-dirty` | nowhere | none; a coordinator of v0.5.22 or later doesn't tell peers the string |
  | empty, or not kept by the sanitizer | nowhere | none; and peers see no change when it changes |

- **The version string of a client built elsewhere** (a client not built from the upstream tree). No
  string can both name the implementation and be placed among the releases: the form that can be
  placed (`Order`, below) has no room for a name, and being placed is what brings the punch calls.
  The rule is therefore:

  - A client that acts on punch calls as [07 §10.2](07-relay-protocol.md) specifies, and does what
    else this contract requires of a client, **SHOULD report the release whose contract it
    implements, exactly: `v0.6.0`.** To tell its own builds apart it MAY report
    `v0.6.0-<N>-g<hex>` instead, *N* being a decimal number of at most nine digits and *hex* 4 to
    40 lower-case hex digits (its build number, say, and a commit of its own): every reader of
    v0.5.17 and later treats both alike.
  - A client that could act on punch calls, because it reads and writes WireGuard's UDP socket itself,
    and does **not** MUST NOT report a string that is placed at or after `v0.5.16`. (To act on them, it takes a relay delivery on the WireGuard channel that begins with
    the relayproto magic as a relayproto frame, never as a WireGuard datagram, and answers the call
    as 07 §10.2 says.) It reports a string that is placed nowhere, such as
    `<name>-<its own version>`, until it does. It works with every peer, but a pair that only a call
    to it would move to a direct path stays on its relay.
  - A client whose WireGuard owns its port (a kernel datapath) can neither send the probes a call asks
    for nor answer any. It reports the release like the others, drops the calls it is sent, and never
    hands one to its WireGuard; that is what an upstream node on kernel WireGuard does
    (`client/daemon/wiring.go:352-354`).
  - Punch2 and the 1200-byte fragments are no part of this choice: a client that sends a session
    token is taken to have both whatever it reports, so every client MUST have both
    ([07 §10.1](07-relay-protocol.md), [06 §6.1](06-suite-and-keyx.md)). Nor are the capabilities of
    §9.4: a client reports `v0.6.0` whether or not it lists them, and whether or not it dates its
    messages by the coordinator's clock ([03 §5.10](03-node-api.md)).
  - The string MUST pass the sanitizer, or enrollment is refused, and MUST stay the same for as long
    as the daemon runs: a change is taken as a sign that it started over. It need not change with
    each build: what tells peers of a restart is the session token (below).
  - Which implementation a node runs is **not** to be read from `client_version`. The operator sees
    `os` and `arch` (each 1–16 bytes of `a-z 0-9 _` at enrollment, `master/coord/enroll.go:193-207`)
    in `master node list`: a client reports its real platform there (`windows`, `android`), and
    shows its own name and build in its own user interface and log.

  (Up to v0.5.18 this contract said both that the string SHOULD name the implementation and that only a
  release is sent punch calls. The two exclude each other; the rule above replaces both.) No
  capability name stands for punch calls at v0.6.0.
- **Version comparison** (`core/release/release.go:264-379`). Three forms:
  - `ParseVersion`: exactly `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`); the only form a release
    manifest may carry.
  - `Order(a, b)`: both must be *build versions*, `vX.Y.Z`, `vX.Y.Z-N-g<4–40 hex>`, either
    optionally followed by `-dirty` (what `git describe --tags --dirty` prints). They compare
    by X, Y, Z, then N (commits after the release; absent = 0), then dirty after clean. So
    `v0.5.15-3-g1a2b3c4` is newer than `v0.5.15` and older than `v0.5.16`, `v0.5.16-dirty` is
    newer than `v0.5.16`, and the v0.6.0-next build `v0.5.14-16-gfded081` is older than both
    tags. The exact pattern is
    `^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-(\d{1,9})-g[0-9a-f]{4,40})?(-dirty)?$`: at most nine
    digits a number, lower-case hex only (`core/release/release.go:290`). Anything else
    (`dev`, a bare commit hash) is an error (`ErrUnordered`), not "older than every release".
  - `Compare(a, b)`: `Order`, except that a version that can't be ordered sorts below every
    one that can, and two such compare equal.
  - `Since(v, since)` (new in v0.5.17, `core/release/release.go:350-359`): `Order(v, since) ≥ 0`
    without an error. It is the test every "a release ≥ …" rule uses, on the client
    (`peerSince`) and the coordinator (`versionSince`): `v0.5.16`, `v0.5.17`, `v0.5.16-3-g1a2b3c4`
    and `v0.5.16-dirty` all pass `Since(·, "v0.5.16")`; `v0.5.15-9-g1a2b3c4`, `dev` and the empty
    string do not.
  The client's update decision uses `Order`: a running version that can't be ordered MUST NOT
  be updated unless the operator allowed it ([10](10-release-and-update.md);
  `client/daemon/update.go:283-306`). A v0.6.0-next or round-9 client reports a build version
  after `v0.5.14`, which orders below `v0.5.15` and `v0.5.16`: to it either release is newer
  than what it runs.
- **Feature selection per peer: capabilities first, then version.** Wire forms are chosen
  per peer by the client. The coordinator states them in the map as `Peer.caps`
  (`core/api/api.go:589-645`), with five names (two up to v0.6.0-next; `pq-resp-tag` is new in
  round 9, `pq-sealed-frames` and `pq-wg-port` are new in v0.5.19):

  | Peer cap | Form used with the peer | Otherwise |
  |---|---|---|
  | `punch2` | hole-punch probes are sent as Punch2, and the old Punch from that peer is not answered ([07](07-relay-protocol.md)) | probes are sent as the old Punch, and it is answered (Punch2 is answered from any peer) |
  | `pq-large-fragments` | the first Init of a `keyx` exchange goes in fragments of 1200 bytes, three of them under sx1 ([06 §6](06-suite-and-keyx.md)) | fragments of 1100 bytes, four under sx1 (retries always; both sizes are accepted from anyone; a response takes the cut its Init came in) |
  | `pq-resp-tag` (round 9) | every `keyx` exchange with the peer is started with an Init2 (type `0x15`), and only a Resp2 (`0x16`: a Resp followed by a 32-byte tag, which the initiator checks before any KEM work) is taken in answer; the peer, when it is the pair's designated initiator, makes way for the other side's exchange when its own ends unfinished ([06](06-suite-and-keyx.md)) | exchanges are started with an Init (`0x11`) and answered with a Resp (`0x12`), as in v0.6.0-next. A client that lists the capability still answers an Init with a Resp; one that doesn't have it ignores an Init2 |
  | `pq-sealed-frames` (v0.5.19) | everything of the key exchange this node starts with the peer goes in sealed frames, the retries too, on every path; there is no going back to frames in the clear when nothing comes back ([06 §6.4, §7.11](06-suite-and-keyx.md)) | frames in the clear. Both kinds are accepted from anyone and answered in the kind they came in; a client without the capability drops a sealed frame |
  | `pq-wg-port` (v0.5.19) | while WireGuard has a direct path to the peer, an exchange with it is also offered on that path, from this node's WireGuard port to the peer's ([06 §7.12](06-suite-and-keyx.md)) | the exchange's own ports and the relay only |

  The coordinator gives a peer the first two names, `punch2` and `pq-large-fragments`, when it
  runs with `-withhold-from-old-clients`; when both the peer and the node the map is for sent a
  session token (the condition under which a reply-only entry is a bare one,
  [04 §5.2](04-netmap-and-policy.md); the names are given on full entries just as well, and whatever
  version the peer reports); or when the peer itself sent a session token and reports a version that
  `Since` places at or after v0.5.8 (v0.5.17; before, only a **release** `vX.Y.Z` ≥ v0.5.8);
  otherwise neither (`peerCaps`, `master/coord/netmap.go:194-195,216,332-367,418-422`;
  [04 §5.5](04-netmap-and-policy.md)). The client decides by `caps` when **any** peer of the map
  carries a cap (a peer with none then gets the old forms), and otherwise by `Peer.client_version`:
  a version `Since` places at or after v0.5.8 gets the new forms — a build version such as
  `v0.5.16-2-g1a2b3c4` included from v0.5.17 on — and empty, `dev` and other unordered strings get
  the old ones (`capsAware`, `peerHas`, `peerSince`, `client/daemon/apply.go:95-130,418,442`).
  Unknown cap names MUST be ignored. Sources for the forms:
  `client/relaynet/magicsock.go:396-404,791-840`, `client/pq/pq.go:131-138`.

  **`pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` follow another rule**
  (`master/coord/netmap.go:341-367`, `master/coord/nodeapi.go:475-478`,
  `client/daemon/apply.go:132-138,436-448`, `client/daemon/sync.go:234-238,246-251`): each is in a
  peer's entry only on the peer's own word, never for a deployment as a whole and never by version.
  A client that has what the name stands for says so by listing the sync capability of the same name
  in `SyncRequest.caps` (table below); the coordinator puts the peer cap on that node's entry in its
  peers' maps for as long as the report it holds for the node lists it, whatever
  `-withhold-from-old-clients` says and whether the entry is bare or full. A node the coordinator
  has not heard from since it started is without them until its first report, and its pairs use the
  older forms meanwhile. The client goes by the entry alone: Init2 to a peer whose `caps` contain
  `pq-resp-tag`, Init to every other, sealed frames to a peer whose `caps` contain
  `pq-sealed-frames`, and so on, with no falling back to `client_version`. Each name counts as "a
  cap" for the "any peer carries a cap" rule above. A compatible coordinator MUST NOT put one of the
  three on the entry of a node that did not list it: a client without `pq-resp-tag` never answers an
  Init2 and one without `pq-sealed-frames` drops a sealed frame, so every exchange its peers start
  with it would go unanswered. A compatible client MUST NOT list `pq-resp-tag` unless it answers an
  Init2 with a Resp2, nor `pq-sealed-frames` unless it opens sealed frames and answers them sealed,
  nor `pq-wg-port` unless key-exchange frames that arrive at its WireGuard port reach its exchange
  ([06](06-suite-and-keyx.md)); and whether or not it lists them it MUST go on answering an Init
  with a Resp and a frame in the clear in the clear.

  **The live deployment** runs `master serve -withhold-from-old-clients`
  (`deploy/next/install-master.sh:193-201`), so every peer of every map carries `punch2` and
  `pq-large-fragments` and
  every pair uses Punch2 and the 1200-byte fragments. Without the flag the same holds for every pair
  of nodes that both send a session token, once the coordinator has heard from both; until then a
  peer's entry carries neither name. **Interop note:** a compatible client MUST accept and send both
  forms of each pair (it can't know what a coordinator will say), and SHOULD choose by `Peer.caps`
  as the client does.

  **Punch calls go by version, not by a capability (new in v0.5.16).** While a client of v0.5.16 or later
  reaches a peer through a relay, it sends the peer a punch call (relayproto type `0x33`, on
  the WireGuard channel, through the relay) with each round of punch probes, once the relay has
  delivered something from that peer, asking the peer
  to probe the caller's addresses from its own side ([07](07-relay-protocol.md), punch calls).
  It does so only for a peer whose `Peer.client_version` `Since` places at or after `v0.5.16`
  (`peerSince(p.ClientVersion, "v0.5.16")`, `client/daemon/apply.go:95-103,416-418`;
  `client/relaynet/paths.go:150-153`), whatever `Peer.caps` say and whether or not the map
  carries caps at all: a release ≥ `v0.5.16`, or (from a v0.5.17 caller on) a build made after
  one, such as `v0.5.16-3-g1a2b3c4`. So no call goes to a peer that reports `v0.5.15`, a build
  after it (`v0.5.15-9-g…`) or `dev`, nor to a peer whose entry carries no version: a bare
  entry, or a node the coordinator has not heard from since it started. A v0.5.16 client still
  sends calls only to releases `vX.Y.Z`. No capability names punch calls, neither in `Peer.caps`
  nor between node and relay: the relay carries a call as it carries any payload on that
  channel, and relays of every version do. Frame types added after v0.5.7 are used only with
  a peer that is known to understand them, and a receiver ignores a type it doesn't know, which
  is never an error (`core/relayproto/relayproto.go:21-26`). A client that reports a version placed
  at or after `v0.5.16` MUST take a relay delivery on the WireGuard channel that begins with the
  relayproto magic as a relayproto frame, never as a WireGuard datagram, and, unless its WireGuard
  owns the port, act on a punch call as [07](07-relay-protocol.md) specifies.
- **Not gated any more.** Every Init is sent authenticated (InitAuth envelope) to every peer, and
  an Init without the envelope is not handled at all (`client/pq/pq.go:125-130,1543-1556`); a
  compatible client MUST send authenticated Inits only and MUST NOT act on an unauthenticated
  one ([06](06-suite-and-keyx.md)). SSH user certificates carry only the target-bound principal
  `<login>@<target fqdn>`, whatever the target reports (`master/coord/ssh.go:376-380`;
  [09](09-ssh.md)).
- **Feature selection by capability.** Optional behavior is negotiated by name; unknown names
  MUST be ignored by every party (`core/api/api.go:150-247,437-469`, `core/api/mapdelta.go:29-31`).
  §9.4 says what the four of v0.5.19 mean for one another and for a client that has none of them:

  | Name | Sent in | Meaning | Where |
  |---|---|---|---|
  | `kem-hash` | `SyncRequest.caps` (client → coordinator); `Subspace-Sync-Caps` response header (coordinator → client) | the client keeps peers' static KEM keys by node id; the coordinator may then send `Peer.mlkem_static_sha256` in place of a key the client can be expected to have (03 §5.1.3), and the client asks again with `need_kem` when it lacks one | [03](03-node-api.md), [04](04-netmap-and-policy.md) |
  | `report-hash` | same | the client may send `report_hash` in place of an unchanged report. It MUST do so only when the sync before this one was answered 200 or 204 with `report-hash` listed in `Subspace-Sync-Caps`. The coordinator answers 428 when it holds no report under the hash | [03](03-node-api.md) |
  | `bind-check` | `RelayRegister.caps` (node → relay); `RelayRegistered.caps` (relay → node, the ones it will use) | UDP bindings are confirmed (BindAck with a nonce, echoed by the node) before the relay delivers to them. **Since round 9 a relay requires it unless told otherwise** (`RELAY_REQUIRE_BIND_CHECK`, now `true` by default): a session registered without `bind-check` gets no UDP binding and is served on its TLS stream only. By the same change a relay refuses a registration whose ticket bundle names no relay (`RELAY_REFUSE_ANY_RELAY_TICKETS`, now `true` by default) (`relay/cmd/relay/main.go:199-221`, `relay/engine/engine.go:137-149`) | [07](07-relay-protocol.md), [08](08-relay-coordinator.md) |
  | `pq-resp-tag` (round 9) | `SyncRequest.caps` only (client → coordinator). It is **not** listed in `Subspace-Sync-Caps` and asks nothing of the sync itself | the client's word about its own key exchange: it answers an Init2 with a Resp2. A coordinator that knows the name puts the peer cap `pq-resp-tag` on this node's entry in its peers' maps for as long as the node's report lists it; one that doesn't know it ignores it, and the node's peers go on with Init and Resp | above; [03](03-node-api.md), [04](04-netmap-and-policy.md), [06](06-suite-and-keyx.md) |
  | `pq-sealed-frames` (v0.5.19) | as `pq-resp-tag` | the client opens sealed key-exchange frames and answers them sealed; passed on to its peers as the peer cap of the same name | above; [06 §6.4, §7.11](06-suite-and-keyx.md) |
  | `pq-wg-port` (v0.5.19) | as `pq-resp-tag`; only by a client whose WireGuard socket is its own (upstream: the userspace datapath) | the client takes key-exchange frames at its WireGuard port; passed on to its peers as the peer cap of the same name | above; [06 §7.12](06-suite-and-keyx.md) |
  | `map-delta` (v0.5.19) | `SyncRequest.caps` and `Subspace-Sync-Caps` | the client reads a map that comes as what changed in the one it names in `map_hash`. It may send both at once, without having seen the name in the header: a coordinator that doesn't know them answers with a whole map | [03 §5.8](03-node-api.md) |
  | `compact-deliver` (v0.5.19) | `RelayRegister.caps` (node → relay); `RelayRegistered.caps` (relay → node) | the relay may deliver in the compact form, which names the sender by its place in the node's ticket bundle. Granted only together with `bind-check` (`relay/engine/engine.go:692-702`); the node still takes the full form | [07 §3.16, §5.6](07-relay-protocol.md) |

  The coordinator lists `kem-hash, report-hash, map-delta` on every answer to a sync that reaches
  the handler (not on a 401 or 409, nor on the 429 of the per-node limit;
  `master/coord/nodeapi.go:192-202`). The client sends `kem-hash`, `pq-resp-tag`,
  `pq-sealed-frames`, then `pq-wg-port` if its datapath is the userspace one, then `report-hash` and
  `map-delta` in `caps`, in that order (three names in v0.5.18, two up to v0.6.0-next; the list is
  part of the report that `report_hash` stands for, [03](03-node-api.md))
  (`client/daemon/sync.go:234-238,246-251`, `client/control/control.go:433-438`). To relays it sends
  `bind-check`, and after it `compact-deliver` if it could read the ticket bundle it registers with,
  whose order of destinations the compact form refers to (`client/relaynet/relaynet.go:633-637`). A
  compatible client MUST send `bind-check` when it registers with a relay if it wants deliveries
  over UDP.
- **Fields added without a capability (v0.5.18).** Three optional fields came with v0.5.18 (v0.5.19 added
  one field to the wire, `map_hash` of the sync request, which belongs to `map-delta`).
  None of the three is negotiated: each is `omitempty`, a party that does not know it ignores it as
  an unknown JSON field (§7), and nothing breaks when either side lacks it. What then differs:

  | Field | Sent by | A receiver that knows it | A receiver that does not | Where |
  |---|---|---|---|---|
  | `peers[].call_mapped_only` (network map) | coordinator, for a gate host that may only answer the node | the client lists only its relay-observed mappings in punch calls to that peer | lists its interface addresses too, as before v0.5.18; a coordinator before v0.5.18 never sends the field | [04 §5, §8.3, §12.10](04-netmap-and-policy.md); [07 §10.2](07-relay-protocol.md) |
  | `key_changes` (sync request) | client, while it holds a map taken without a peer whose keys changed | the coordinator logs it for its operator; it answers nothing | nothing is logged; the client's own status still shows the peers | [03 §5.1, §5.3](03-node-api.md); [04 §10.2](04-netmap-and-policy.md) |
  | `commit`, `go` (release manifest) | the release tool | `Verify` checks their form; `subspace update` prints them | they are unknown fields of a manifest whose signatures cover its exact bytes: it verifies as before | [10 §1.1, §3](10-release-and-update.md) |

  The daemon's control socket gained `Status.key_changes` and `ReleaseInfo.sequence`, and the
  client's state file `pins` and `exit_node_id` ([12](12-local-interfaces.md)); the store gained
  `held_names` on node and tombstone rows and `owner_user_id` on tombstones
  ([13](13-coordinator-internals.md)). In v0.5.19 the control socket gained `pq_path` on a peer and
  `delta` on `ReleaseInfo` ([12 §12.2.5, §12.2.6](12-local-interfaces.md)), and the store
  `node_names` on the policy row ([13 §13.2.14](13-coordinator-internals.md)). All are optional and
  ignored by an older reader.
- **Session token.** `SyncRequest.instance` is a random token the client makes each time it
  brings the tunnel up; the coordinator keeps it only if it is 1–32 bytes of `a-z 0-9`
  (`master/coord/enroll.go:184-191`, `master/coord/nodeapi.go:476`) and passes it on as
  `Peer.instance` to the peers that may open connections to the node (and to a node that may
  use the peer as its exit). Between two nodes that both send a token, and always with
  `-withhold-from-old-clients` (the live setting), the coordinator trims the map entry of a peer
  the node may only answer to node id, keys and mesh addresses
  (`master/coord/netmap.go:176-216`, `master/cmd/master/main.go:290`;
  [04](04-netmap-and-policy.md)). A client MUST send a token, MUST cope with such trimmed
  peers and MUST re-key a peer whose token changed ([04](04-netmap-and-policy.md),
  [06](06-suite-and-keyx.md)).

### 9.3 Compatibility with v0.6.0-next

v0.5.16 is the same network as v0.6.0-next: the suite, the map format, enrollment, every node
endpoint v0.6.0-next had, the keyx messages and relayproto frames it had, tickets, and what the
store and the state files held are carried over, and components of the two
releases mix freely **except a coordinator and a gate** (below). What v0.5.16 adds is either
announced by name (§9.2) or sent only to a peer known to take it, and nothing else is
negotiated. The first four differences below came between v0.6.0-next and the draft of this
contract; the rest came with round 9, v0.5.15 and v0.5.16, as marked:

- **Coordinator ↔ gate.** The sign-in path (`/midway/authorize`), the callback path
  (`/_midway/callback`), the assertion's signing context (`subspace-midway-assertion-v1\x00`) and
  the gate's cookies were renamed on both sides at once. A coordinator and a gate of different
  releases still exchange route configuration and serve public routes, but no sign-in to a `user`
  route completes between them ([11 §9.1](11-midway.md)). Upgrade the two together.
- **Reserved labels.** `midway` and `_midway` are reserved, `zeropoint` and `_zp` no longer are
  (§5.2, with the note on rows already stored under `midway`).
- **`gate_domain`** can change after init, on the coordinator; clients are not involved
  ([11 §2.4](11-midway.md)).
- **Exit nodes, client side.** A client on a datapath that can't use an exit no longer adds
  `0.0.0.0/0` to the chosen exit peer, and the kernel datapath never routes a `/0`
  ([04 §12.7](04-netmap-and-policy.md), [05 §12](05-datapath.md)). Maps are unchanged; a
  v0.6.0-next and a v0.5.16 node interoperate as exit and client in either role. Round 9 went
  further on the client, again without a change to maps: the exit peer is never given
  `0.0.0.0/0` but IPv4 without the mesh ranges and the ranges an exit does not forward; a chosen
  exit holds the node's internet traffic while the exit is unavailable unless the user asked
  for `--fallback`; and the name given to `subspace exit` must be an exit in the current map
  ([05 §12](05-datapath.md), [12](12-local-interfaces.md)).
- **Version strings (v0.5.15).** Released clients report a release version (`v0.5.15`,
  `v0.5.16`) where every v0.6.0-next build reported a build version. `punch2` and `pq-large-fragments` do
  not hang on it between nodes that send session tokens, which clients of both do (§9.2); punch calls do
  (below).
- **Node names (round 9).** A v0.5.16 coordinator refuses new node names that are top-level
  domains, outside the relay tranche; nodes that hold one keep it (§5.7).
- **Renaming (v0.5.15).** A new node endpoint, `POST /api/v1/node/rename`, and two web
  endpoints. A v0.5.16 client that asks a v0.6.0-next coordinator gets 404 and says so; a
  v0.6.0-next client whose node is renamed for it (by an admin, or by its owner on the account
  page) is answered 409 and renews into the new name, as after any other change of its
  identity (§5.7).
- **Key exchange (round 9).** Init2 and Resp2 are used only towards a peer whose map entry
  lists `pq-resp-tag`, which takes a client that reports it and a coordinator that passes it
  on. With a v0.6.0-next coordinator no entry lists it; a v0.6.0-next client ignores the name
  on a peer's entry and is itself never listed. In each of those cases the pair uses Init and
  Resp, which v0.5.16 still sends, answers and accepts (§9.2, [06](06-suite-and-keyx.md)).
- **Punch calls (v0.5.16).** Sent only to a peer that reports a release ≥ `v0.5.16`, so both
  ends of a pair must be v0.5.16 for a call to be sent and acted on; the coordinator and the
  relay may be of any version (the coordinator must only pass on the peer's version, which
  v0.6.0-next does on full entries). A v0.5.15 or v0.6.0-next peer is never called, and a pair
  with one in it finds direct paths as before or stays on its relay (§9.2,
  [07](07-relay-protocol.md)). v0.5.16 also picks, among the addresses of a peer that answer,
  the best one instead of the last ([07](07-relay-protocol.md)); that is local to each node.
- **Relays (round 9).** A v0.5.16 relay, unless configured otherwise, gives a session
  registered without `bind-check` no UDP binding and refuses a ticket bundle that names no
  relay. v0.6.0-next clients send `bind-check` and register with the bundle made for the relay,
  so they are served as before; a client that did neither is served over TLS only, or not at
  all ([07](07-relay-protocol.md), [08](08-relay-coordinator.md)).
- **Coordinator limits (round 9).** `enroll/poll` is rate limited per client address (429),
  `enroll/start` and `enroll/poll` take smaller bodies, a longer node request body is refused
  instead of cut off, an unread HTTP/1.1 request body ends the connection, the node pool has
  a share per owner and is checked again every 30 s, and a full pool makes room by allocation
  (§8.1, §8.3, §8.4). A v0.6.0-next client meets all of them (it polls on through a 429); a
  relay of either release ends `relay enroll` at a 429. Mesh addresses are not handed out
  again for 24 hours (§5.3).
- **Coordinator set-up (round 9).** `master init` requires its three names (§5.1), and the
  hardware-key rule for superadmins and admins is recorded in the store, `enforce` on a new
  network (§3, §5.1; [02](02-enrollment-and-web.md)). Neither reaches a node.
- **SSH, the gate, mesh DNS (round 9).** `SSHCertRequest` gained the optional field
  `requester`, and a touch approval answers only for the key and local user it was asked for
  ([09](09-ssh.md)); the gate refuses route targets that are not private addresses
  ([11](11-midway.md)); the client bounds the answers of outside resolvers and, on a system that
  searches the mesh's zones, answers no service name under a node named like a top-level
  domain ([04](04-netmap-and-policy.md)).
- Clients and relays of either release work with a coordinator of either. Against
  v0.6.0-next, v0.5.16 has one more node endpoint (`rename`), one more capability name in
  `SyncRequest.caps` and in `Peer.caps` (`pq-resp-tag`), two more keyx message types (`0x15`,
  `0x16`), one more relayproto frame type (`0x33`) and one more optional request field
  (`SSHCertRequest.requester`); no field of the network map or of any other answer was added,
  removed or changed (`core/api/api.go`, compared between the two commits).
- **v0.5.17 to v0.6.0** are later releases of the same network and mix with v0.5.16 and with
  each other in every combination, coordinator and gate included. v0.5.17 changed no wire form.
  v0.5.18 adds one optional field to a map's peer entry (`call_mapped_only`), one to the sync
  request (`key_changes`) and two to the release manifest (`commit`, `go`), none negotiated
  (§9.2). v0.5.19 adds five optional things, each used only with a party that said it has it (§9.4), and
  compresses some answers for a client that accepts it (§8.4). v0.5.20 to v0.6.0 changed no wire
  form. What a mixed pair does differently is in
  the README (§4.3).

### 9.4 The capabilities of v0.5.19

v0.5.20 to v0.6.0 have the same ones and add none.

v0.5.19 adds five optional things to the wire. **None is required**: a client that implements none
of them, and says so by not naming them, works with every v0.6.0 component exactly as a v0.5.18
client does.

| Name | Said where, by whom | Who must have seen it before using it | If only one side has it | Spec |
|---|---|---|---|---|
| `map-delta` | client, in `SyncRequest.caps`, together with `map_hash`; coordinator, in `Subspace-Sync-Caps` | the coordinator sends changes only in answer to a request that names a map it holds. The client needs to see nothing first: an older coordinator ignores both | whole maps, as before | [03 §5.8](03-node-api.md) |
| `pq-sealed-frames` | client, in `SyncRequest.caps`; the coordinator copies it into `caps` of that node's entry in its peers' maps | a node seals what it starts only if the **peer's map entry** lists it; it answers sealed only what came sealed | the pair uses frames in the clear, in both directions | [06 §6.4, §7.11](06-suite-and-keyx.md) |
| `pq-wg-port` | the same way; only by a client whose WireGuard socket is its own | a node starts an exchange at a peer's WireGuard port only if the **peer's map entry** lists it, or the peer's own messages last came from there; it answers there what came from there | the pair uses the exchange's own ports and the relay | [06 §7.12](06-suite-and-keyx.md) |
| `compact-deliver` | node, in `RelayRegister.caps`; relay, in `RelayRegistered.caps` | the relay sends compact frames only in a session in which **both** named it, and grants it only together with `bind-check` | full Delivers | [07 §3.16, §5.6](07-relay-protocol.md) |
| header `Subspace-Delta-From` (no name in any list) | client, in the request for a release file; coordinator, in the answer | the client applies a delta only if the **answer** has the header with the hash it sent | the whole file | [10 §4.4](10-release-and-update.md) |

Three more things a client may meet, without a new name: large answers of the node API are
gzip-encoded for a client whose request accepts it ([03 §5.9](03-node-api.md)); after a restart of
the coordinator a client that lists `kem-hash` gets most KEM keys by hash, where they came in full
before, and asks with `need_kem` for one it lacks ([03 §5.1.3](03-node-api.md)); and a relay sends
fewer Status frames than it refuses frames ([07 §7](07-relay-protocol.md)).

**Rules that hold for all of them.**

- A client MUST list a capability only if it has all of what the named section asks. The names
  `pq-sealed-frames` and `pq-wg-port` change what **other** nodes send to this one at once: a client
  that lists one and can't read what follows breaks its key exchange with v0.6.0 peers: with
  `pq-sealed-frames`, none that they start succeeds, and there is no falling back to the clear; with
  `pq-wg-port`, theirs reach it only by the other ways.
- Nothing is inferred from a version. No component of v0.6.0 uses any of these because of
  `client_version`, nor because of the deployment's `-withhold-from-old-clients`: only a peer's own
  word counts, as it does for `pq-resp-tag` (`master/coord/netmap.go:332-367`). What
  `client_version` does decide is in §9.2, and none of it distinguishes v0.6.0 from v0.5.18: a
  client that reports `v0.6.0` is not assumed to have any of the five.
- Every list may contain names the reader does not know. A reader MUST ignore them: a v0.5.18 client
  is sent peer entries with `pq-sealed-frames` and `pq-wg-port` in `caps`.
- They are independent of each other: a client may have any subset. (The coordinator, a relay and a
  peer each use only what the client named to them.)

**What a client that has none of them must still do:** everything v0.5.18 asks for. In particular:
send and accept frames in the clear (06 §6.1), accept the full Deliver (07 §3.8), answer to whole
maps (03 §5.6), check downloads against the manifest (10 §3), ignore unknown names in `caps`, and
drop, without an answer, datagrams it does not know at its WireGuard port (first byte `0x53` that is
no relay frame, or `0x80` to `0x8f`) and key-exchange frames of version 2. None of these is sent to
it by a correct peer or relay whose knowledge of it is up to date; after a rollback, a peer that still
has the old map can send version-2 frames, or `SQ` frames to the WireGuard port, for a while.

## 10. Differences from the design documents

- `docs/spec.md` at `3724ec6` describes the system this contract describes: `master`,
  `relay`, `midway`, the sx1 suite, the `keyx` exchange, the four roles and exit nodes; its §9
  lists what is built and what is only planned. The differences that remain are in the "Docs
  vs code" section of each chapter, and the ones that cut across chapters are below. This
  contract follows the code. (Code comments lag in places. The package comment of `master/ca` called
  the identity key Ed25519 up to v0.5.22 and says sx1 now, `master/ca/ca.go:18`; `core/crypto/suite` still names the
  master's identity among the keys meant for the root signature,
  `core/crypto/suite/suite.go:52-58`, while `ca.NewSuiteKey` uses the everyday signature,
  `master/ca/ca.go:231-246`. docs/spec.md §2 says the root signature is "not used yet".)
- docs/spec.md §0 agrees with the code on the reserved labels
  (`core/validate/validate.go:16-18`), on the names a new node can't take (the reserved node
  names, names that answer for an operator's DNS record: §5.2; outside the relay tranche, top-level
  domains: §5.7), on what `config set` may
  change after init (of the deployment variables only
  `relay_domain` and `gate_domain`, `master/db/db.go:431-468`; and the setting `hardware_keys`,
  §5.1) and on IPv6: the data model has
  IPv6 mesh addresses and per-tranche IPv6 subnets, "but nothing assigns them yet".
- docs/spec.md §6 speaks of a "master-pushed denylist": it exists as `revoked_serials` and is enforced by relays, the
  gate and (for relay certificates) clients, not by the coordinator's own TLS listener
  ([01 §7](01-pki.md)).
- (v0.6.0) `docs/spec.md`, `docs/relay.md`, `docs/operations.md`, `docs/setup.md`, `docs/deploy-next.md` and
  `docs/cost-aws.md` changed with the code. Of what cuts across chapters, the operations document has a new section on CAA
  records that name the ACME accounts of the coordinator and the gate ([01 §3.7](01-pki.md)), and says what a restore ends
  and brings back ([13 §13.3](13-coordinator-internals.md)). The other points are in the chapters.
- (v0.5.22) `docs/spec.md`, `docs/relay.md`, `docs/operations.md`, `docs/setup.md` and
  `docs/deploy-next.md` changed with the code. Of what cuts across chapters they agree with it on the limits on renames
  (§5.7), on the certificates a node and an owner may have on record, and on which commits a release is built from
  ([10 §7](10-release-and-update.md)). The other points are in the chapters.
- (v0.5.21) `docs/spec.md`, `docs/relay.md` and `docs/operations.md` changed with the code. The spec
  has a new entry in its §10, "The mesh's time" ([03 §5.10](03-node-api.md)), and says in §2, §3a,
  §3e, §3g, §7, §8 and §10 what the chapters say of the key exchange, attestation certificates,
  certificate requests, an exit's limits, SSH, releases and the certificates a peer may present; the
  relay document has the times of probes and the rotation of the ticket key; the operations document
  two symptoms of a wrong clock. They agree with the code but for two details: `localhost` as an ACME host
  ([13 §13.12](13-coordinator-internals.md)), and `meshtime`, which isn't written before the daemon runs itself
  anew ([12 §12.5.1](12-local-interfaces.md)). What they leave out is in the chapters.
- (v0.5.20) One of the 8 commits (`ff9f1b8`) corrected `docs/spec.md`, `docs/relay.md` and `docs/operations.md` where they and the
  code disagreed; the code was right each time and was not changed. Of what cuts across chapters: what a client gets
  of the deployment variables, and when (§0; [02 §11](02-enrollment-and-web.md)); which values carry the suite id (§2;
  [06 §2.1](06-suite-and-keyx.md)); owner and tranche as `OU` attributes of the node certificate (§6;
  [01 §3.4](01-pki.md)); the answer for a taken name, 409 on the account page and 403 for the node's own call, and the pace of
  renames (§3a; §5.7 here); what a node reports at enrollment and what with each
  sync (§5). The other points are in the chapters.
- (v0.5.18) `docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md` and `docs/operations.md`
  changed with this release, each to describe what the code now does: the spec in its §0, §0a,
  §2, §3, §3a, §3d–§3g, §7, §8 and §10; the relay document in two sentences on the relay's sync
  and renewal; the deployment document on the instance-metadata guard, the gate node's default
  name, the Go toolchain and the fingerprint the install scripts pass; the operations document
  with a section on host operating-system updates and one on what to do when the master host is
  compromised (which tells the operator to look for `LEFT OUT (keys changed)` on nodes,
  [04 §10.2](04-netmap-and-policy.md), and to rebuild as a new network). The chapters' "Docs vs
  code" sections say where each agrees and what each leaves out; no contradiction between the
  new text and the code was found.
- (v0.5.19) `docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`, `docs/operations.md`,
  `docs/setup.md`, `docs/deploy-aws.md` and `docs/cost-aws.md` changed with this release. The spec's
  new text agrees with the code on the names held for the operator's DNS records (its §0; §5.2
  above), the limit on names asked for on the account page (its §3a; §5.7 above), sealed frames and
  WireGuard's path (§2), release deltas (§8) and maps as changes and compression (§10). Where it
  does not say what the code does:
  - docs/relay.md says that a node sends punch calls only to a peer "on v0.5.16 or later"; what that
    means for a version string that is no release is in the code only (§9.2).
- docs/spec.md §5 describes the coordinator fingerprint as "128 bits of SHA-256 over the mesh
  root and the master's identity key"; the code also hashes a context string and length
  prefixes ([01 §8.6](01-pki.md)).

## 11. Open questions

1. `EnrollStartResponse.expires_at` and some other timestamps are encoded in the coordinator
   host's local time zone; whether any client depends on `Z` is unverified (Go clients do not).
2. `ProtocolVersion` is unused; how a future v2 API will be negotiated is undefined.
3. The suite tag would let a client tell a key of another suite from an sx1 key, but nothing
   specifies how a network would move to a second suite (a new pinned key means enrolling
   again, [01 §8.1](01-pki.md)).
4. The coordinator still answers node endpoints under the public certificate unless an operator
   sets `-node-api-mesh-only`, which the live deployment does not set
   (`deploy/next/install-master.sh:200`); no client or relay of v0.5.16 to v0.6.0 uses that path after
   enrollment ([01 §5.1](01-pki.md)).
5. Punch calls are sent by the peer's release version (placed at or after `v0.5.16`), with no
   capability name for them, unlike everything v0.5.19 added. A client built elsewhere is sent calls
   only if it reports a version of upstream's numbering (§9.2 says which); whether a capability will
   be added is undecided upstream.
6. The list of top-level domains a new node can't be named like (§5.7) is compiled into each
   binary and nothing says which copy a component has; coordinators with different copies
   refuse different names. IANA's terms for the file itself are not stated where it is published.
