<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 00 — Overview, conventions and common rules (subspace v0.5.18)

This is the entry point of the subspace v0.5.18 interface contract. It defines the
components, the trust model, the key inventory, deployment variables and naming rules,
identifier formats, wire-encoding conventions, common HTTP behavior and versioning. Everything
else builds on it.

## 1. Scope and conventions

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). §3: a client holds each peer to the keys its node id was first seen with, and refuses a release manifest signed before one it was offered. §5.1: a `relay_domain` being set may not lie inside the WebAuthn RP ID. §5.2: a node name freed by a rename or a deletion is kept from other owners' nodes for 24 hours; the reference deployment's gate node is no longer named `midway` by default. §9.2: the optional fields v0.5.18 adds (`call_mapped_only`, `key_changes`, the manifest's `commit` and `go`) and what a peer that does not know them does. The module's `go` line is `go 1.27.5`.

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). §5.2: a node keeps a reserved name it already holds through every change of its row, its certificate renewal included; reserved names are refused only where a node takes a name. §9.2: every "release ≥ …" rule now uses `release.Since`, so a build version `vX.Y.Z-N-g<hex>` (or `-dirty`) counts as its release, on the client and the coordinator.

- **Release:** v0.5.18, upstream commit `531a0a2` (annotated tag `v0.5.18`, branch `main`),
  released on 2026-12-21 with a signed manifest for `subspace` on darwin/arm64, linux/amd64 and
  linux/arm64 ([10](10-release-and-update.md)); 65 commits after v0.5.17 (`3819414`), whose
  contract is [`../v0.5.17/`](../v0.5.17/README.md). Citations are
  `path:LINE` relative to commit `531a0a2` (tag `v0.5.18`). The system described is the redesign
  upstream calls `next` (developed on branch `next`, which became `main`; "a `next` build" below means a
  build of it). It replaced the network of v0.5.14 and earlier outright and has **no compatibility
  with v0.5.14 or anything older** (§9.1): the tags `v0.5.15` (upstream `519639f`) and `v0.5.16` are
  the first two on the redesign's line, so "v0.5.x" no longer names one generation, and this
  contract says "v0.5.14 and earlier" where it means the old one. The
  previous contract is v0.6.0-next (upstream `fded081`; a working name, for a commit that has no tag
  and whose builds report `v0.5.14-16-gfded081`), with which this release is compatible except
  between coordinator and gate and with the differences of §9.3; what changed since is listed in the
  [README](README.md) §4. That covers the commits up to `2b5e305` (the gate's renaming to
  `midway` among them) and four later steps, which this contract names where it matters to a
  mixed network: **round 9**, the untagged hardening commits `2b5e305..83679e0`, never released
  to clients under a version of their own (a build of the last one reports
  `v0.5.14-38-g83679e0`); **v0.5.15**, in which a node is renamed by its owner; **v0.5.16**,
  which adds punch calls; **v0.5.17**, fixes to key ages, path selection, version gates and
  reserved names; and **v0.5.18**, upstream's "round-11 fixes": peers' keys pinned by node id, a
  packet filter that holds an exit's client to its tunnel, a release manifest that names its
  commit and toolchain and is refused when older than one seen, and coordinator rules for the
  endpoints a node reports and the names it frees (README §4). The contract before
  v0.6.0-next is v0.5.12 (tag `v0.5.12`); v0.5.13 and v0.5.14 were
  released without a contract, and their changes are folded in here. Statements about what "v0.5.8" or older
  peers do come from version cut-offs that are still compiled into `531a0a2` (§9). Where the
  code and the upstream documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`)
  disagree, the documents describe the code and say so (§10).
- **RFC 2119** keywords (MUST, MUST NOT, SHOULD, MAY) are normative, and each names the component
  it binds: *client* (`subspace`), *coordinator* (the role; binary `master`), *relay* (`relay`),
  *gate* (`midway`).
- Sections marked **(informative)** describe how v0.5.18 happens to work and are not needed for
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
| [03-node-api.md](03-node-api.md) | every node-facing `/api/v1/...` endpoint |
| [04-netmap-and-policy.md](04-netmap-and-policy.md) | NetMap construction and application, policy, inbound rules, exit nodes, mesh DNS, versions and leases |
| [05-datapath.md](05-datapath.md) | WireGuard usage, kernel/userspace datapaths, OS integration, exit nodes on the client |
| [06-suite-and-keyx.md](06-suite-and-keyx.md) | the crypto suite sx1 and the `keyx` post-quantum PSK exchange |
| [07-relay-protocol.md](07-relay-protocol.md) | relayproto, node↔relay TLS/UDP, tickets, NAT classification, path selection |
| [08-relay-coordinator.md](08-relay-coordinator.md) | relay tranche, relay enrollment, relay sync, relay CLI/state |
| [09-ssh.md](09-ssh.md) | SSH CAs, certificates, managed sshd, touch approval |
| [10-release-and-update.md](10-release-and-update.md) | release manifest, signatures, update flow |
| [11-midway.md](11-midway.md) | the gate (`midway`): configuration, assertions, `/midway/authorize` |
| [12-local-interfaces.md](12-local-interfaces.md) | CLIs, daemon control socket, state files, env vars, service units |
| [13-coordinator-internals.md](13-coordinator-internals.md) | data model, store, host commands, init/migrations, ACME, background jobs |

## 2. Architecture

### 2.1 Components

| Component | Binary | Runs on | Responsibilities |
|---|---|---|---|
| **Client** | `subspace` (daemon + CLI) | every mesh node | Generates and holds the node's keys; enrolls via device code (checking the coordinator fingerprint); long-polls its signed network map over TLS pinned to the mesh root; configures WireGuard (kernel or userspace) and the packet filter; runs the `keyx` PSK exchange with each peer; resolves mesh DNS; registers with relays (refusing revoked relay certificates) and chooses direct or relayed paths, calling a peer it reaches only through a relay to probe it back (punch calls, v0.5.16; [07](07-relay-protocol.md)); sends its internet traffic through an exit node when its user chose one, or acts as an exit; renews its node certificate; issues service certificates and SSH certificates on request; self-updates from signed releases; optionally runs a managed sshd. |
| **Coordinator** | `master` (server + host CLI) | one dedicated host (not a mesh node) | User directory (roles `superadmin`, `admin`, `user`, `service`) and WebAuthn sign-in; tranches; node registry; policy, pinholes, routes, exit nodes; the internal CA hierarchy, all signing keys and its own mesh TLS certificate; enrollment approval; certificate revocation lists; NetMap construction and signing; relay configuration and ticket signing; SSH certificate issuance; gate route tables and user assertions; release distribution; audit log, backup and restore. |
| **Relay** | `relay` | dedicated hosts in the built-in `relay` tranche | Enrolls like a node (into tranche `relay`); accepts mTLS connections from nodes; forwards WireGuard and PQ-exchange datagrams between registered nodes that hold valid coordinator-signed tickets; answers UDP echo for NAT discovery; enforces a daily egress cap (with per-node quotas), the coordinator's denylist, its revoked certificate serials and the tranches the coordinator says it serves; reports usage to the coordinator. It is not a mesh peer: no mesh IP, no WireGuard peers, no DNS records. |
| **Gate** | `midway` (formerly `zeropoint`) | hosts in a gate tranche, next to a normal `subspace` daemon | Public HTTPS entry point for published routes under `gate_domain`; gets its route table from the coordinator through the local daemon; enforces per-route rules; verifies coordinator-signed user assertions; proxies to mesh targets over the mesh interface. Only the contracts the client and coordinator must honor for it are specified ([11](11-midway.md)). |

All four binaries share the module `github.com/team-mirae/subspace`; `core/` holds the shared
wire types and algorithms (public-key cryptography of the new design only through
`core/crypto/suite`), and `client/`, `master/`, `relay/`, `midway/` never import each other
(`core/core.go:3-8`, `scripts/check.sh:6-11,44-47`).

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
| client ↔ client | WireGuard over UDP; `keyx` PSK exchange over UDP | [05](05-datapath.md), [06](06-suite-and-keyx.md) |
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
| client | peer WireGuard and static KEM public keys | signed NetMap; from v0.5.18 only the keys each node id was **first** seen with (their SHA-256 kept in the node's state, [04 §10.2](04-netmap-and-policy.md)) | datapath ([05](05-datapath.md), [06](06-suite-and-keyx.md)); punch-probe and PQ-Init MACs and, from v0.5.16, the seal of punch calls (X25519 static-static, [07](07-relay-protocol.md), [06](06-suite-and-keyx.md)) |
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
  (`core/api/coordtls.go:188-220`, `client/daemon/daemon.go:1254-1256`,
  `relay/cmd/relay/main.go:155-157`). The client also refuses to store an approved enrollment
  whose certificate is not for the identity key it holds now, or that was approved after it
  dropped the request (`client/daemon/daemon.go:1276-1295,1329-1362`). It does not verify the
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
| Coordinator identity key | **sx1 signature**: ECDSA P-521 (SHA-512) + ML-DSA-87, both must verify; public key 2725 bytes, carried suite-tagged (2727 bytes) | coordinator, init (`ca.NewSuiteKey`, `master/ca/ca.go:229-244`) | coordinator (sealed, suite-tagged) | `EnrollResult.coordinator_key` (tagged); covered by the coordinator fingerprint | clients (NetMap, context `subspace netmap`, [01 §8.1](01-pki.md)) |
| Relay ticket key | Ed25519 | coordinator (init / migration; also `master relay rotate-ticket-key`) | coordinator | `RelaySyncResponse.ticket_key` (the newest key); during a rotation's overlap the one before it in `previous_ticket_keys` | relays |
| Route-assertion key | Ed25519 | coordinator (init / migration) | coordinator | `GateConfig.assertion_key` | gate |
| SSH user CA, SSH host CA (per non-relay tranche) | Ed25519 | coordinator, with tranche | coordinator | SSH responses ([09](09-ssh.md)) | sshd (`TrustedUserCAKeys`), ssh (`@cert-authority`) |
| Node identity key | ECDSA P-256 | client / relay | node state (PKCS#8) | `EnrollStart.identity_key` → node cert | coordinator, relays (mTLS); enrollment PoP |
| Node WireGuard static key | X25519 | client | node state | `EnrollStart.wg_pubkey` → NetMap peers | peers; relays (ticket subjects); also the X25519 static-static input of the punch and PQ-Init MAC keys (below) |
| Node static KEM key | **sx1 KEM**: ML-KEM-1024 + P-521 ECDH; public key 1701 bytes (ML-KEM-1024 encapsulation key 1568 ‖ P-521 uncompressed point 133), untagged; private key 130 bytes (ML-KEM seed 64 ‖ P-521 scalar 66), state field `kem_key` | client | node state | `EnrollStart.mlkem_static_pubkey` → NetMap `Peer.mlkem_static_pubkey` (the JSON names kept their ML-KEM wording) | peers (`keyx` PSK exchange, [06](06-suite-and-keyx.md)) |
| Relay throwaway WG / KEM keys | X25519 / sx1 KEM | relay at enrollment (`relay/cmd/relay/main.go:130-143`) | discarded | `EnrollStart` | none (format requirement only) |
| Service certificate keys | ECDSA (the client generates P-256) or Ed25519 | client on request | the requesting process | service cert | gate, mesh TLS clients |
| Relay registration MAC key | 32 random bytes | relay, per registration | relay + node | `RelayRegistered.key` over TLS | relay and node (counters and MACs on UDP frames in both directions, [07](07-relay-protocol.md)) |
| Punch MAC key, PQ-Init MAC key | 32 bytes, HKDF-SHA256 over X25519(own WG static, peer WG static), salt = both WG public keys sorted, info `subspace-punch` / `subspace-pq-init-auth` | each node, per peer | both peers | never | peers (hole-punch probes, [07](07-relay-protocol.md); every PQ Init, [06](06-suite-and-keyx.md)) |
| Punch call key (new in v0.5.16) | 32 bytes, HMAC-SHA-256 keyed with the pair's punch MAC key over `subspace-punch-call` ‖ the sender's 32-byte WireGuard public key: one key per direction (`relayproto.PunchCallKey`, `core/relayproto/relayproto.go:766-773`) | each node, per peer | both peers | never | peers (ChaCha20-Poly1305 seal of the addresses in a punch call, [07](07-relay-protocol.md)) |
| `keyx` response tag key (round 9) | 32 bytes, derived per exchange from that exchange's `ss_R` and session id under the label `keyx resp auth` (`core/keyx/keyx.go:242-252`) | both nodes of one exchange | both, for that exchange | never | the initiator (tag of a Resp2, checked before any KEM work, [06](06-suite-and-keyx.md)) |
| PQ PSKs | 32 bytes | per peer pair, derived by `keyx`, rotated every 30 s | both peers | never | WireGuard PSK slot |
| SSH ephemeral user key | Ed25519 | `subspace ssh` per login | client process | `SSHCertRequest.public_key` | sshd via user cert |
| Managed sshd host key | Ed25519 | client | node | `SSHHostRequest.public_key` | ssh via host cert |
| WebAuthn credentials | ES256 (COSE −7), EdDSA (COSE −8) or the PQ algorithms of [02 §6](02-enrollment-and-web.md) | user's authenticator | authenticator | registration ceremony | coordinator |
| Release signing keys | Ed25519 + ML-DSA-65 | release operator (KMS) | outside the mesh | compiled into clients | clients (both MUST verify) |
| ACME account keys | ECDSA P-256 | coordinator, gate | their data dirs | ACME server | ACME server |
| Session, registration, device codes | random tokens | coordinator | coordinator (hashed where stored) | browser / client | coordinator ([02](02-enrollment-and-web.md)) |

The suite also defines a *root signature* (adding SLH-DSA-SHAKE-256s); nothing on the wire uses
it at v0.5.16 ([06 §2.6](06-suite-and-keyx.md)). Signing contexts for every signature are
listed in [01 §8.5](01-pki.md).

## 5. Deployment variables and naming rules

### 5.1 Deployment variables

Set at `master init` and stored in the coordinator's store (`core/validate/validate.go:144-156`,
`master/cmd/master/main.go:118-151`). Only `relay_domain` and, from v0.5.16 (not in v0.6.0-next), `gate_domain` can
change after init (`master config set`; `master/db/db.go:343-380`, `master/hostctl/relay.go:330-378`).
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
enforce|warn`; it can't be unset once recorded; `master/db/db.go:265-285,373-377`,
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
`master/db/db.go:1009-1024`), and for **tranche, group and route rows** every time the row is
changed (`core/model/model.go:276,324,726`, run by the store for every row a commit changes,
`master/store/schema.go:160-171,415-441`). A **node's own row** is checked for the form of its
name only (`validate.LabelSyntax`, `core/model/model.go:544-551`,
`core/validate/validate.go:77-94`), so a node that holds a name reserved after it took it keeps
it: its certificate renewal ([03 §7](03-node-api.md)), `master node disable`, `quarantine`,
`transfer` and every other change of its row succeed. **At v0.5.16** every such change was
refused with an error ending `node name "midway" is reserved` (HTTP 403 on renewal); the
reference deployment enrolled its gate node under the name `midway` unless told otherwise
(`MIDWAY_NAME`; from v0.5.18 the default is `midway-1`, `scripts/deploy-next.sh:41`), so a gate node enrolled before the label was
reserved could not renew, its certificate expired, and the gate failed closed on every route once
its configuration lease ran out ([11](11-midway.md)). A compatible coordinator MUST let a node
keep a name it holds through every change of its row, renewal included, and MUST refuse a
reserved name wherever a node takes one (enrolling or renaming a node as `midway` is refused with
400 `name "midway" is reserved`).

**A freed node name is held for a day (v0.5.18;** `db.NameHeld`, `master/db/db.go:1037-1077`;
`coord.NameHold`, `master/coord/coord.go:499-503`**).** When a node is renamed, or deleted, the
name it gives up can be taken at once only by a node of the **same owner** (and by the node
itself, back). From every node of another owner it is kept for **24 hours** (a map lease):
enrollment under it, the owner's rename and an admin's `master node rename` are refused. The
host that had the name may answer to it that long: peers hold it in the map of their lease, and
its sshd accepts certificates for `<login>@<old FQDN>` until its daemon has heard of the change,
while whoever holds a name is who such certificates are issued to ([09 §3.6](09-ssh.md)). The
refusal is the one a taken name gets, so that it tells nobody whose the name was: 403 `the name
"<name>" is taken; pick another` from the node API ([03 §12.2](03-node-api.md)) and the account
page ([02 §7.8](02-enrollment-and-web.md)), the generic refusal at an enrollment approval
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
name, and from v0.5.15 a node's owner can rename it: §5.7.

**Domain** (`core/validate/validate.go:115-132`): 1–253 bytes, no trailing dot, at least two
dot-separated labels, each of which passes Label **or** is a reserved label (so
`subspace.example.net` and `master.example.net` are valid).
**Interop note:** the reserved-label exemption is case-insensitive while Label is lowercase-only,
so e.g. `WWW.example.net` and `_midway.example.net` pass Domain (and `_zp.example.net`, which
passed in v0.6.0-next, no longer does).

**Usernames** (`core/model/model.go:97-111`): `^[a-z][a-z0-9._-]{0,31}$` (1–32 bytes; also a
valid SSH principal). Reserved service user: `svc-relay` (owns every relay; cannot sign in or
hold credentials, `master/db/db.go:138-140,430-431,524-525`). Every user has exactly one role:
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
  free /16 inside the IPv4 mesh prefix in ascending order (`master/db/db.go:1175-1209`).
- A node's `mesh_ip4` (at enrollment approval and at `master node demote`) is allocated
  **round robin** (`AllocIP4`, `master/coord/coord.go:521-596`): starting after the tranche's
  `last_ip4` (the address handed out last, stored in the tranche row), the next host address of
  the tranche subnet not used by any node, wrapping from the broadcast address to the first host
  address; network and broadcast addresses are skipped; subnets longer than /30 have no host
  addresses. On a tranche without `last_ip4` the search starts after the highest address in use
  in the subnet. A deleted node's address is therefore not reused until the subnet wraps around.
  **Changed in round 9:** nor is it reused within 24 hours (`AddrHold` = the map lease,
  `master/coord/coord.go:494-519`), even when the subnet wraps: the address of a deleted node
  (kept in its tombstone) and the address a node gave up at `master node demote` (kept in the
  node's row, `held_ip4`) are skipped for 24 h from that moment, because a peer may go on using
  a map that still gives the address to the old node for that long
  ([04](04-netmap-and-policy.md)). When only such addresses are free the allocation is refused,
  not served from them (`tranche "X" has no free addresses: N given up in the last 24h0m0s are
  kept out of use (the first until <RFC 3339 time, UTC>); wait, or use a tranche with room`), so an
  enrollment approval into a full tranche fails for up to a day after a node was deleted from it
  ([13](13-coordinator-internals.md)).
- v0.5.16 assigns no IPv6 mesh addresses (`mesh_ip6` and `subnet6` are always absent), even
  if an IPv6 prefix is configured.
- Relays have no mesh address.

### 5.4 Mesh names

| Object | Name | Source |
|---|---|---|
| tranche zone | `<tranche>.<mesh_domain>` | `master/coord/coord.go:321` |
| node | `<node>.<tranche>.<mesh_domain>` | `master/coord/netmap.go:35-37` |
| relay identity | `<relay>.relay.<mesh_domain>` | same rule, tranche `relay` |
| service | `<service>.<node>.<tranche>.<mesh_domain>` | `master/coord/nodeapi.go:567` |
| coordinator (mesh TLS server name; SNI only, no DNS record) | `master.<mesh_domain>` | `core/api/coordtls.go:31-39` |
| route (public) | `<route host>.<gate_domain>` | `master/coord/gate.go:48` |
| relay endpoint (public) | `<anything>.<relay_domain>` or IP literal | §5.2 |

Node names are unique mesh-wide (all tranches), enforced at enrollment approval
(`master/coord/enroll.go:629-634`) and at every rename (§5.7; `master/db/db.go:1079-1099`). The apexes `<mesh_domain>` and `<tranche>.<mesh_domain>`
never get records or certificates. `master.<mesh_domain>` gets a certificate (issued by the
root) but no DNS record: clients connect to `control_host` and only send this name as SNI.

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
`validate.NodeName` (`core/validate/validate.go:32-46`) now refuses, after Label and the
reserved node names of §5.2, every name for which `validate.IsTLD` is true
(`core/validate/tld.go:11-42`):

- a top-level domain of the DNS root zone, as IANA lists them in
  `https://data.iana.org/TLD/tlds-alpha-by-domain.txt`, lower-cased. Upstream compiles in
  version 2026121000 of that list (`core/validate/tlds.txt`: 1435 names, 151 of them `xn--`
  labels, which pass Label like any other);
- one of 14 labels that are in no root zone but end names all the same: `internal`, `lan`,
  `home`, `corp`, `intranet`, `private`, `local`, `localdomain`, `localhost`, `test`, `example`,
  `invalid`, `onion`, `alt`.

The error is `name "X" is a top-level domain, and names under it would lead to this node: pick
another, such as X-1`. So `com`, `dev`, `web`, `app`, `io`, `lan` and `internal` are refused, and
`web1`, `laptop`, `db`, `exit-1` and `com-1` are accepted (`core/validate/validate_test.go:138-151`);
many short machine names are top-level domains (`box`, `studio`, `mini`, `zip`, `aws`, every
two-letter country code). The reason is how a node's name is used (§5.4): on a system that has
the mesh's zones as search domains, a lookup of `x.com` that did not resolve as given is tried
again as `x.com.<tranche>.<mesh_domain>`, which has the shape of a service name of a node named
`com`.

Where it is checked:

1. **Coordinator, `POST /api/v1/enroll/start`.** A request whose `tranche` is not `relay` is
   checked with `NodeName`, one that asks for the tranche `relay` with `RelayNodeName` (Label and
   the reserved node names only: `core/validate/validate.go:48-62`); a refusal is 400 with the
   error above as its message (`master/coord/enroll.go:219-228`,
   `master/coord/nodeapi.go:132-135`).
2. **Coordinator store, whenever a node row is created or its name changes** (enrollment
   approval, every rename): by the tranche the node is really in, `RelayNodeName` in the relay
   tranche and `NodeName` in every other (`master/db/db.go:904-913,1009-1024`). So a request
   that asked for the tranche `relay` under the name `aws` can be started and can't be approved
   into another tranche. A relay has no name in the mesh's DNS and is in no node's map, and a
   node can't move into or out of the relay tranche, which is why a relay may be named `aws`.
3. **Client, `subspace rename <new-name>`** checks `NodeName` before it asks the coordinator, in
   the CLI and again in the daemon (`client/cmd/subspace/main.go:374-386`,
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
of the IANA list: the list decides only which new names are refused. A client MUST NOT assume
that a name its own copy allows will be accepted, and SHOULD show the coordinator's message.

**Mixed networks.** A v0.6.0-next coordinator accepts such names; a v0.5.16 client enrolls under
one there without complaint and refuses only to `subspace rename` to one. A v0.6.0-next client
is refused by a v0.5.16 coordinator with the 400 above, which it shows.

**Renaming a node (v0.5.15).** A node's name could change only by the host command `master node
rename`. From v0.5.15 its owner can change it too: on the node, with `subspace rename
<new-name>`, which calls the new node endpoint `POST /api/v1/node/rename` under the node's own
certificate ([03](03-node-api.md), [12](12-local-interfaces.md)); or on the account page of the
web UI, with a key touch made for that node and that name (`POST /api/nodes/rename/begin`,
`POST /api/nodes/rename`; [02](02-enrollment-and-web.md)). All three do the same thing
(`coord.RenameNode`, `master/coord/rename.go:51-76`; audit action `node.rename`,
[13](13-coordinator-internals.md)):

- the new name is checked as a new node's name is (item 2 above, §5.2, and unique mesh-wide,
  §5.4); renaming a node to the name it has changes nothing;
- the node id, keys, mesh address, tranche and owner stay; the FQDN and every name under it
  change (§5.4), in the maps of its peers and in mesh DNS with the next map
  ([04](04-netmap-and-policy.md));
- every certificate issued to the node that is still valid is revoked at once (its node
  certificates, superseded ones included, and its service certificates:
  `core/model/model.go:524-537`), because they name the old FQDN, which another node may take
  right away: every node call but a renewal is answered 409 until the node has renewed into
  the new name (§8.4; [01 §5.2](01-pki.md), [01 §7](01-pki.md), [01 §9](01-pki.md)). The client
  renews right after its own rename; after a rename made elsewhere it renews at its next call.
  Service certificates are asked for again under the new name ([03](03-node-api.md)); what a
  rename means for SSH certificates and the managed sshd is in [09](09-ssh.md).

An owner's rename (from the node or the account page, counted together) is limited to 2 at
once and then one more every 2 hours per node (`master/coord/limits.go:85-89`), and is refused
for a node in the relay tranche or a gate tranche, for a node that is not active, and for a
name that is taken. On the node endpoint these are 429 with `Retry-After`, and 403 for the
other three; a name no node may have is 400 (`master/coord/rename.go:78-107,144-159`). The web
API words and numbers its refusals differently ([02](02-enrollment-and-web.md)). `master node
rename` has neither the limit nor the refusals by tranche and state; a taken name is refused
for everyone.
A client asking a coordinator that has no such endpoint (v0.6.0-next and every build before
v0.5.15) gets 404 and says that the coordinator can't rename nodes yet
(`client/daemon/rename.go:40-42`).

## 6. Identifier formats

| Identifier | Format | Source |
|---|---|---|
| Store ids: user, node, tranche, credential, key, pinhole, route, … | 16 CSPRNG bytes, RFC 4648 base32 **without padding**, lowercased: 26 chars of `[a-z2-7]`, e.g. `k5xq3m7c2vbn4yhz6wq2r3t4ua` | `master/db/db.go:315-321` |
| Singleton row ids | `policy`, `deployment`, `host` | `master/db/db.go:252,302,312` |
| Node id in certificates | subject `serialNumber` attribute = node store id | [01 §3.4](01-pki.md) |
| Certificate serial (text) | lowercase hex, no leading zeros | [01 §2](01-pki.md) |
| Device code | 32 CSPRNG bytes, base64url unpadded (43 chars) | `master/coord/enroll.go:350-352` |
| User code | 8 letters from `BCDFGHJKLMNPQRSTVWXZ`, hyphen after the 4th: `WDJB-MJHT`; input is normalized (trim, drop spaces, upper-case, insert hyphen if 8 chars without one) | `master/coord/enroll.go:143-158,209-215` |
| Coordinator fingerprint | 32 upper-case hex digits in eight groups of four joined by `-`, e.g. `3F9A-0C21-…` (39 chars) | [01 §8.6](01-pki.md), `core/api/coordtls.go:234-258` |
| SSH approval id | 12 CSPRNG bytes, base64url unpadded (16 chars) | `master/coord/ssh.go:192-196` |
| Assertion `jti` | 18 CSPRNG bytes, base64url unpadded (24 chars) | `master/coord/gate.go:223-231` |
| Session / registration tokens | CSPRNG, base64url unpadded; stored as hex SHA-256 | `master/auth/auth.go:173-184` |
| WireGuard public key | 32 bytes; standard base64 (padded) in JSON | `core/model/model.go:562-563` |
| Static KEM public key (sx1) | 1701 bytes, untagged; standard base64 in JSON (2268 chars) | `core/model/model.go:539-542` |
| Coordinator identity public key | 2727 bytes, suite-tagged (`00 01` ‖ 2725-byte sx1 signature key); standard base64 in JSON (3636 chars) | `master/ca/ca.go:431-434` |
| Versions | a release `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`; what a v0.5.16 release build reports: `v0.5.16`), a build version `vX.Y.Z-N-g<hex>[-dirty]` (what a build made N commits after a tag reports, e.g. `v0.5.16-2-g1a2b3c4`), or a non-release string such as `dev` | §9 |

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
| `uint64`, `uint32`, `uint16`, `int` | JSON numbers; versions are `uint64` and may exceed 2^53 in principle (node-map versions are about 1.8×10^12, since the live-state counter starts at Unix milliseconds, 03 §5.5; still below 2^53). `RelaySyncResponse.version` and `GateConfig.version` are digests of the content, not counters: any 64-bit value except 0, to be compared for equality only and never ordered (`core/api/api.go:475-479,792-797`); a JSON parser that reads numbers as IEEE doubles corrupts them |
| nil slice / map | `null` (not `[]`). Fields that the coordinator always initializes (e.g. NetMap `peers`, `inbound`, `dns`, `search_domains`) are `[]` when empty. |
| struct field order | declaration order (matters only for signed bytes: [01 §8.4](01-pki.md)) |

- `omitempty` omits `false`, `0`, `""`, nil/empty slices and maps; it never omits structs
  (`time.Time`, `netip.*`). `omitzero` omits a value equal to its zero value (or whose
  `IsZero()` is true): this is how optional `time.Time` and `netip.Addr` fields disappear.
  Field tables in each document state which applies.
- **Unknown fields are ignored** by every decoder on the wire. The only strict decoder is the
  coordinator's named-policy JSON (host command input, `master/coord/policynames.go:222-236`).
  This is what lets the coordinator add fields (v0.6.0-next added `Self.exit`,
  `Peer.exit`, `NetMap.exit_clients`, [04](04-netmap-and-policy.md)) without breaking clients
  that don't know them. Where an absent field would be misread, the new form is negotiated
  first (§9).
- Duplicate keys: last wins (Go). Field-name matching on decode is case-insensitive in Go; senders
  MUST use the exact names given.
- Signed payloads (`SignedNetMap.payload`, `SignedTickets.payload`, release `manifest`) are JSON
  documents carried as base64 `[]byte`; verifiers MUST check the signature over the decoded bytes
  as received, never over a re-encoding.

**Suite-tagged values (new in v0.6.0-next).** A public value of the crypto suite that is pinned
or must be told apart from other suites travels *tagged*: a 2-byte big-endian suite id followed
by the suite's encoding (`suite.Tag`, `core/crypto/suite/suite.go:157-174`). Suite id 0 is
never valid; the only registered suite is sx1 = 1 (`core/crypto/suite/suite.go:29-35`), so a
tagged sx1 value starts with the bytes `00 01`. A reader MUST check the tag
(`suite.ParsePublicKey`, `core/crypto/suite/suite.go:188-199`) and MUST NOT strip it before
hashing or comparing. At v0.5.16:

| Value | Tagged? | Size |
|---|---|---|
| coordinator identity public key (`EnrollResult.coordinator_key`, state `coordinator_key`, fingerprint input, key record `public_key`) | **yes** | 2 + 2725 = 2727 bytes |
| coordinator identity private key, sealed at rest ([01 §4](01-pki.md)) | **yes** | 2 + 98 = 100 bytes |
| NetMap signature (`SignedNetMap.sig`) | no | at most 4772 bytes (`u16be(len(ECDSA DER))` ‖ ECDSA DER ‖ 4627-byte ML-DSA-87 signature) |
| static KEM public keys (`mlkem_static_pubkey`; `mlkem_static_sha256` is the SHA-256 of these untagged bytes) | no | 1701 bytes |
| client state `kem_key` (static KEM private key) | no | 130 bytes |
| `keyx` messages | the suite id is a header field of every message ([06 §3](06-suite-and-keyx.md)) | — |

The algorithms, encodings and byte layouts of sx1 are specified in [06 §2](06-suite-and-keyx.md).

## 8. Common HTTP conventions (coordinator)

### 8.1 Transport

- HTTPS only on `https://<control_host>` (port 443 by default); TLS and client certificates per
  [01 §5.1](01-pki.md). **TLS 1.3 only** (`master/cmd/master/listen.go:53-58`): a client, relay
  or browser that offers at most TLS 1.2 can't connect. A client and a relay MUST offer
  TLS 1.3; the client refuses anything lower on every coordinator connection
  (`core/api/coordtls.go:182-185`, `client/control/control.go:97-98`), the relay on its pinned
  connection (its first-contact connection still allows 1.2,
  `relay/coordclient/coordclient.go:65-66`). HTTP/2 (at most 32 concurrent streams per
  connection) and HTTP/1.1. Port 80 only redirects (301) and serves ACME HTTP-01.
- **Connection pools** (reworked in v0.5.13 and v0.5.14, and again in round 9: what round 9
  changed is marked; `core/ratelimit/conn.go:15-89,1015-1082`,
  `master/cmd/master/listen.go:60-166`, `master/cmd/master/main.go:285-288,387-398`,
  `master/coord/renew.go:91-119`). Every listener (443, and 80 in ACME mode) sorts its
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
    (`core/ratelimit/conn.go:471-579`). An allocation has no limit of its own.
  - *Node*: at its first request, a connection whose TLS handshake carried a client
    certificate that is the node's **current** certificate (unexpired, on record, not retired,
    node not deleted: standing *current* of [01 §5.2](01-pki.md)): at most `-max-conns`
    (default 1024) per listener, `-max-conns-per-client` (default 64) per client address and 8
    per node; never displaced, with the 2-minute idle timeout. **Round 9** added three things
    (`master/cmd/master/listen.go:82-109`, `core/ratelimit/conn.go:988-996,1164-1228`):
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
    (`core/ratelimit/conn.go:378-469`).
  - **Unread request bodies (round 9; every pool, HTTP/1.1 only).** When a request is answered
    without its body having been read to the end (a refusal, a 429, a 404), what is left of the
    body has 2 s to arrive and may be at most 256 KiB; otherwise the answer is sent with
    `Connection: close` and the connection is closed. No time is given to a body sent under
    `Expect: 100-continue` that was never asked for, or to one that was read and failed (too
    long, too late: §8.3) (`core/ratelimit/stall.go:34-165`,
    `master/cmd/master/listen.go:120-126`). A client that sends a body MUST send it right
    behind its headers, and MUST be ready for the connection to close after such an answer. On
    HTTP/2 the stream is reset instead and the connection stays.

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
- One listener and one Go `http.ServeMux` serve both the web UI and the node API
  (`master/web/web.go:138-215`, `master/coord/nodeapi.go:29-46`).

### 8.2 Endpoint map

| Method + path | Auth | Spec |
|---|---|---|
| `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll` | none | [02](02-enrollment-and-web.md) |
| `GET /api/v1/root.pem` | none; returns the root as PEM, `Content-Type: application/x-pem-file` | [03](03-node-api.md) |
| `POST /api/v1/node/sync`, `/renew`, `/service-cert`, `/ssh-cert`, `/ssh-host-cert`, `/gate`, `/release`, `/rename` (new in v0.5.15: the calling node renames itself, §5.7); `GET /api/v1/node/release/{version}/{platform}/{name}` | node mTLS ([01 §5.2](01-pki.md)) | [03](03-node-api.md), [09](09-ssh.md), [10](10-release-and-update.md), [11](11-midway.md) |
| `POST /api/v1/relay/sync` | node mTLS, active relay only | [08](08-relay-coordinator.md) |
| `GET /device`, `GET /ssh-approve`, `GET /midway/authorize`, `GET /`, `GET /home`, `GET /register/{token}`, `POST /api/{register,login,keys,device,ssh,logout}/…`, `POST /api/nodes/rename/begin` and `POST /api/nodes/rename` (new in v0.5.15), `GET /static/…` | browser session / WebAuthn | [02](02-enrollment-and-web.md), [09](09-ssh.md), [11](11-midway.md) |
| `GET /healthz` | none; `200`, body `ok\n`; `503`, body `unhealthy\n`, when the store doesn't answer within 2 s or the coordinator reports a problem (`master/web/web.go:275-299`) | [13](13-coordinator-internals.md) |

Paths and methods are matched by Go 1.22+ `ServeMux` patterns: a `GET` pattern also matches
`HEAD`; an existing path with the wrong method gets **405** (`Allow` header, plain-text body
`Method Not Allowed\n`); an unknown path gets **404** (plain text `404 page not found\n`);
non-canonical paths (e.g. `//`, `/./`) get a 301 to the cleaned path. Clients MUST NOT expect JSON
bodies on 404/405.

### 8.3 Requests

- Node API requests: method `POST` (except the two `GET`s above), body JSON. Clients send
  `Content-Type: application/json`; the node API does not check it. Endpoints with no request
  fields accept `{}` (the client sends `{}`).
- **Body limit (node API):** the coordinator reads at most `MaxRequestBody` = 1 MiB (1048576
  bytes) (`core/api/api.go:49`, `master/coord/nodeapi.go:58-96`, `core/ratelimit/body.go:19-50`).
  A longer body is refused with 400 `malformed request`. (Up to v0.6.0-next it was cut off at
  the limit and then failed to parse, with the same answer; since round 9 it is refused as too
  long, nothing of it is read further, and an HTTP/1.1 connection is closed after the answer.)
  **Since round 9 the two calls anyone can make have smaller limits:** 16 KiB (16384 bytes) for
  `enroll/start`, whose body is about 3 KiB with an sx1 key in it, and 4 KiB (4096 bytes) for `enroll/poll`, whose
  body is under 100 bytes; over them, 400 `malformed request` as well
  (`master/coord/nodeapi.go:64-72,117,145`; [02](02-enrollment-and-web.md)). An implementation
  MUST keep its enrollment requests under these sizes: no optional or unknown field may make
  them grow. The body MUST arrive within 15 s
  of the handler starting to read it; a body that doesn't is also answered 400 `malformed
  request`.
- **Body limit (web JSON API):** 64 KiB, exceeding it → 413 `{"error":"request too large"}`;
  these endpoints also require `Origin` = `https://<control_host>` exactly and a `Content-Type`
  starting with `application/json`, else 403 `{"error":"cross-origin or non-JSON request
  refused"}` (`master/web/web.go:50,483-500`). The body has 15 s to arrive, else 408
  `{"error":"the request did not arrive in time"}`. Since round 9 the changes a signed-in user
  makes through these endpoints are also bounded per day: past the account's budget a change is
  answered 429 `{"error":"this account has made too many changes today; try again later"}`
  (`master/web/web.go:99,503-508`, `master/db/budget.go:16-43`; [02](02-enrollment-and-web.md),
  [13](13-coordinator-internals.md)). What a node does under its own certificate is not
  counted there.
- No custom request headers, no API version header, no auth header: node authentication is the
  TLS client certificate only. `User-Agent` is Go's default.

### 8.4 Responses

- JSON responses: `Content-Type: application/json`, body = Go `json.Encoder` output, i.e. the
  JSON value followed by a single `\n` (`master/coord/nodeapi.go:48-52`).
- **Error body:** `{"error":"<human-readable message>"}` (`core/api/api.go:643-646`). Messages are
  informative, not stable identifiers; clients MUST branch on the status code only (the client
  and relay show the message to the user). If the body is missing or not JSON, clients use the
  HTTP status text (`client/control/control.go:239-244`).
- **Internal failures.** A node API failure that is not the caller's own (a store constraint, a
  failed commit, a CA failure) is answered with the generic message `the coordinator could not
  complete this request; try again later` and the detail is logged (`publicErr`,
  `master/coord/nodeapi.go:582-613`). The status code is the one the failure would have had.
- Headers on **every** coordinator response (`master/web/web.go:256-269`; the content-hashed files under `/static/` replace `Cache-Control` with `public, max-age=31536000, immutable`, `master/web/static.go:86`):
  `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
  `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy: publickey-credentials-get=(self), publickey-credentials-create=(self)`,
  and `Strict-Transport-Security: max-age=63072000` when the origin is `https://`.
  `GET /midway/authorize` overrides `Referrer-Policy` with `origin`, so that the browser's POST to
  the gate carries the coordinator's origin (`master/web/web.go:1121`; 11); the page that posts
  to the gate also replaces the `Content-Security-Policy` by `default-src 'none'; script-src
  'self'; style-src 'self'; form-action https://<host>; frame-ancestors 'none'; base-uri
  'none'`, `<host>` being the route's public name from the request's `host` parameter
  (`master/web/web.go:1089,1116-1117`; 11).
- **Status codes used by the node API** (exact per-endpoint lists in each document):

| Code | Meaning on the node API |
|---|---|
| 200 | success, JSON body |
| 202 | enrollment still pending; body is an error JSON (`waiting for approval`) — clients MUST treat 202 as "poll again", not as success |
| 204 | long-poll ended with no change (sync, relay sync, and the gate configuration when asked as a long-poll, [11](11-midway.md)); empty body |
| 400 | malformed JSON or invalid field (e.g. `bad static KEM public key` on enroll/start, or a node name that is refused, §5.2 and §5.7); a body that didn't arrive in time or is longer than the endpoint's limit (§8.3) |
| 401 | node certificate missing, invalid, or one that will never be accepted (node deleted, or the certificate is not on record for the node, [01 §5.2](01-pki.md)); the client MUST fail closed (remove all peers). The client keeps asking with a growing, jittered pause (30 s up to 15 min, or `Retry-After` if longer), and first retries once with a newer certificate if a renewal finished meanwhile (`client/daemon/sync.go:349-376`) |
| 403 | refused by policy or state (inactive node, wrong tranche for the endpoint, enrollment denied, a rename its owner may not make or to a name that is taken, …); `enroll/start` with an `Origin` header other than the coordinator's own (`master/coord/nodeapi.go:105-112`) |
| 404 | release file not found; also what a coordinator from before v0.5.15 answers `rename` with (no such path: plain text, §8.2) |
| 409 | the certificate is good for renewing only: its identity (owner, tranche, name) differs from the store, or it is expired or superseded by one already in use. Renew, then repeat the call ([01 §5.2](01-pki.md), [01 §9](01-pki.md)). This is what every call but a renewal gets after the node was renamed, until it has renewed (§5.7); `rename` itself never answers 409 for a name that is taken (that is 403), because a client takes any 409 as "renew first". On `enroll/start`: the same signed request was sent already ([02 §3.4](02-enrollment-and-web.md)) |
| 410 | enrollment code unknown or expired |
| 421 | only with `master serve -node-api-mesh-only`: a node endpoint (`/api/v1/node/…`, `/api/v1/relay/sync`) reached without SNI `master.<mesh_domain>`; body `{"error":"the node API is served only under the mesh certificate (master.<mesh_domain>); update this client"}` (`master/coord/meshtls.go:93-109`). Checked before node authentication. |
| 428 | on `ssh-cert`: the certificate needs a security-key touch; body carries the approval URL ([09](09-ssh.md)). On `sync` (`SyncReportNeeded`): the request carried only a `report_hash` the coordinator holds no report for; repeat it with the full report ([03](03-node-api.md)) |
| 429 | rate limited, with `Retry-After: <seconds>` and body `{"error":"too many requests; try again in <n>s"}`: per node on **every** authenticated node endpoint (`rename` included: 2 at once, then one every 2 hours, §5.7), per client address and network on enroll/start and, since round 9, on enroll/poll, before the body is read (from an address not seen lately 20 polls at once, then one more every 125 ms, at most 40 saved up; a /56 twice that, a /48 or an IPv4 /24 four times: far above a device that polls every 3 s as it is told) (`master/coord/limits.go:45-90,230-324`, `master/coord/nodeapi.go:33-45,139-143`; [02 §3.6](02-enrollment-and-web.md)). The client polls on through a 429 on enroll/poll; `relay enroll` ends at any answer but 200 and 202, so also at this one (`relay/coordclient/coordclient.go:180-195`; [08](08-relay-coordinator.md)); also renew while the node certificate is not yet due ([01 §9](01-pki.md)); also, with `Retry-After: 1` and `{"error":"replaced by a newer sync from this node"}`, a sync that was waiting when the same node sent another one (one sync per node at a time, `master/coord/nodeapi.go:231-238`). Clients SHOULD wait at least `Retry-After`. The client does (since v0.5.13): it reads `Retry-After` as seconds or an HTTP date, caps it at 2 h, and waits the longer of it and its own backoff, on sync and on enrollment polling (`client/control/control.go:143-182`, `client/daemon/sync.go:239-250`, [03 §6.1](03-node-api.md)). |
| 500 | internal error |
| 503 | a signing key the endpoint needs does not exist yet (route key, ticket key); `enroll/start` when a pending-request cap is reached and nothing old enough can make room, with `Retry-After: 30` ([02 §3.5](02-enrollment-and-web.md)) |

### 8.5 Timeouts and long polling

| Parameter | Value | Bound by | Source |
|---|---|---|---|
| Long-poll hold (sync, relay sync) | 55 s (`DefaultLongPoll`), then 204 | coordinator | `core/api/api.go:50`, `master/coord/coord.go:218` |
| Client total request timeout | 75 s (long poll + 20 s); release downloads: 30 min | client, relay | `client/control/control.go:129-141,61-63`, `relay/coordclient/coordclient.go:97-116` |
| Client response-header timeout | 70 s (long poll + 15 s) | client, relay | same |
| Idle connection timeout | 90 s client; 2 min server (node connections; anonymous ones §8.1) | both | same; `master/cmd/master/listen.go:39-43` |
| Server read-header timeout | 10 s (headers at most 64 KiB) | coordinator | `master/cmd/master/listen.go:39-43` |
| Request body | 15 s to arrive | coordinator | §8.3 |
| TCP keep-alive | 60 s idle (coordinator listener and client); client sends an HTTP/2 ping after 60 s without data and drops the connection if unanswered for 10 s | coordinator, client | `master/cmd/master/listen.go:26-30`, `client/control/control.go:33-54` |
| Client sync retry after a failure | decorrelated jitter: a random wait from 1 s to 3 × the previous one, at most 60 s, or `Retry-After` if longer; after a 401 the same from 30 s to 15 min | client | `client/daemon/sync.go:24-79`; [03 §6.1](03-node-api.md) |
| Client response body read limit | 64 MiB, 1 MiB for SSH cert; a larger answer is an error, not a truncation | client (the relay reads at most 4 MiB, `relay/coordclient/coordclient.go:141`) | `client/control/control.go:56-60,190-201,490` |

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
rest of this section) and a v0.5.16 one:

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
  so they keep the random placeholder PSK (`client/daemon/daemon.go:694-704`) and no WireGuard
  handshake between them succeeds ([06 §10](06-suite-and-keyx.md)).
- **Client state.** A v0.5.16 client that loads a state file without `kem_key` (as v0.5.14 and
  earlier wrote them) discards it: fresh keys, `server` cleared, the node must enroll again
  (`client/state/state.go:120-128`).
- **Coordinator store.** The identity key record of an old store holds an Ed25519 seed, which
  `master` can't load as a suite key (`master/ca/ca.go:246-261,338-343`); a new network starts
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
  `vX.Y.Z`, others (e.g. `dev`) are non-release (`core/core.go:10-12`). Commit `531a0a2` carries
  the tag `v0.5.18`, and the released `subspace` binaries report exactly `v0.5.18`, a release
  version: `scripts/publish.sh v0.5.18` takes only a `vX.Y.Z` argument and has
  `scripts/release.sh` link it in (`scripts/publish.sh:126-146,517`,
  `scripts/release.sh:171,189-191`). A build made without a version argument reports what `git
  describe --tags --always --dirty` prints (`scripts/release.sh:171`,
  `scripts/deploy-next.sh:48`, which is how the reference deployment builds `master`, `relay` and
  `midway`): `v0.5.18` from an unmodified tree at the tag, and from anywhere else a build
  version such as `v0.5.18-2-g1a2b3c4` or `v0.5.18-dirty`, which is **not** a release version
  (though from v0.5.17 the version gates place it at its release, below).
  **Changed against v0.6.0-next**, whose commit had no tag: every build of it reported a build
  version (`v0.5.14-16-gfded081`), so upstream's own clients never took the "release ≥ …"
  branches below; v0.5.15 and v0.5.16 clients do.
  Clients send it as `client_version` in `EnrollStart` and every `SyncRequest`; relays send it
  in enrollment (with `datapath` `relay`) and `RelaySyncRequest.version`.
- **Version sanitizing (coordinator):** a reported version is kept only if, lower-cased, it is
  1–64 bytes of `a-z 0-9 . - + _` (`master/coord/enroll.go:175-182`). At enrollment anything else
  (when non-empty) is refused with 400 `bad client version`; on sync and relay sync it is
  recorded as `""` (unknown), which every version gate below treats as "older"
  (`master/coord/nodeapi.go:422-424`, `master/coord/relay.go:383`).
- **The version string of a client built elsewhere** (a client not built from the upstream
  tree; this contract did not say before v0.5.16). It chooses its own string, under these
  rules, which follow from what the coordinator and peers do with it:
  - it MUST pass the sanitizer above (or be empty), or enrollment is refused;
  - it MUST NOT be a plain release `vX.Y.Z` unless the client does everything a peer or
    coordinator infers from an upstream release of that number: a release ≥ `v0.5.8` is taken to
    send and accept Punch2 and 1200-byte `keyx` fragments (the bullets below), a release ≥
    `v0.5.16` is taken to act on punch calls and is sent them (new in v0.5.16; "Punch calls go
    by version" below), and a release
    below `v0.5.8` is listed by `master status` among the old clients that keep
    `-withhold-from-old-clients` from being turned on (`OldClients`,
    `master/coord/netmap.go:358-383`). Any other string (for example `<name>-<its own version>`)
    counts as "no release": the coordinator gives its peers `punch2` and `pq-large-fragments`
    for it only under
    `-withhold-from-old-clients` or on bare entries, and peers that go by version treat it as old:
    among other things they send it no punch call, however well it would answer one. **Changed in
    v0.5.17:** a *build version* `vX.Y.Z-N-g<hex>` (or with `-dirty`) is now placed at or after
    its release by every such rule (`release.Since`, below): a string of that form counts as that
    release, so the same MUST applies to it. A string that `Order` cannot place (`dev`,
    `<name>-<version>`, a bare hash) still counts as "no release";
  - it MUST stay the same for as long as the installed program is the same, and SHOULD change
    when the program is updated: peers take a **changed** `client_version` of a peer as a sign
    that its daemon started over and replace the PSK with it at once
    ([04 §12.5](04-netmap-and-policy.md); `client/daemon/apply.go:399-404`);
  - it is shown to operators (`master node list`) and to the peers that get a full entry
    (`Peer.client_version`), so it SHOULD name the implementation.

  Since every client MUST accept both forms of each pair anyway, the string decides only which
  form its peers send first, never whether a pair works. From v0.5.16 it also decides whether
  the client is sent punch calls: a pair that only a call would move to a direct path stays on
  its relay when the called side reports no release ≥ `v0.5.16`, and works there as before.
  A client built elsewhere that acts on punch calls exactly as [07](07-relay-protocol.md)
  specifies, and does everything else inferred from a release of that number, MAY report
  `v0.5.16` to be sent them; no capability name stands for them at v0.5.16.
- **Version comparison** (`core/release/release.go:240-355`). Three forms:
  - `ParseVersion`: exactly `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`); the only form a release
    manifest may carry.
  - `Order(a, b)`: both must be *build versions*, `vX.Y.Z`, `vX.Y.Z-N-g<4–40 hex>`, either
    optionally followed by `-dirty` (what `git describe --tags --dirty` prints). They compare
    by X, Y, Z, then N (commits after the release; absent = 0), then dirty after clean. So
    `v0.5.15-3-g1a2b3c4` is newer than `v0.5.15` and older than `v0.5.16`, `v0.5.16-dirty` is
    newer than `v0.5.16`, and the v0.6.0-next build `v0.5.14-16-gfded081` is older than both
    tags. The exact pattern is
    `^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-(\d{1,9})-g[0-9a-f]{4,40})?(-dirty)?$`: at most nine
    digits a number, lower-case hex only (`core/release/release.go:266`). Anything else
    (`dev`, a bare commit hash) is an error (`ErrUnordered`), not "older than every release".
  - `Compare(a, b)`: `Order`, except that a version that can't be ordered sorts below every
    one that can, and two such compare equal.
  - `Since(v, since)` (new in v0.5.17, `core/release/release.go:326-335`): `Order(v, since) ≥ 0`
    without an error. It is the test every "a release ≥ …" rule below now uses, on the client
    (`peerSince`) and the coordinator (`versionSince`): `v0.5.16`, `v0.5.17`, `v0.5.16-3-g1a2b3c4`
    and `v0.5.16-dirty` all pass `Since(·, "v0.5.16")`; `v0.5.15-9-g1a2b3c4`, `dev` and the empty
    string do not.
  The client's update decision uses `Order`: a running version that can't be ordered MUST NOT
  be updated unless the operator allowed it ([10](10-release-and-update.md);
  `client/daemon/update.go:147-170`). A v0.6.0-next or round-9 client reports a build version
  after `v0.5.14`, which orders below `v0.5.15` and `v0.5.16`: to it either release is newer
  than what it runs.
- **Feature selection per peer: capabilities first, then version.** Wire forms are chosen
  per peer by the client. The coordinator states them in the map as `Peer.caps`
  (`core/api/api.go:546-585`), with three names (two up to v0.6.0-next; `pq-resp-tag` is new in
  round 9):

  | Peer cap | Form used with the peer | Otherwise |
  |---|---|---|
  | `punch2` | hole-punch probes are sent as Punch2, and the old Punch from that peer is not answered ([07](07-relay-protocol.md)) | probes are sent as the old Punch, and it is answered (Punch2 is answered from any peer) |
  | `pq-large-fragments` | the first Init of a `keyx` exchange goes in fragments of 1200 bytes, three of them under sx1 ([06 §6](06-suite-and-keyx.md)) | fragments of 1100 bytes, four under sx1 (retries always; both sizes are accepted from anyone; a response takes the form its Init came in) |
  | `pq-resp-tag` (round 9) | every `keyx` exchange with the peer is started with an Init2 (type `0x15`), and only a Resp2 (`0x16`: a Resp followed by a 32-byte tag, which the initiator checks before any KEM work) is taken in answer; the peer, when it is the pair's designated initiator, makes way for the other side's exchange when its own ends unfinished ([06](06-suite-and-keyx.md)) | exchanges are started with an Init (`0x11`) and answered with a Resp (`0x12`), as in v0.6.0-next. A client that lists the capability still answers an Init with a Resp; one that doesn't have it ignores an Init2 |

  The coordinator gives a peer the first two names, `punch2` and `pq-large-fragments`, when it
  runs with `-withhold-from-old-clients`, when
  the entry is a bare reply-only one (made only between two nodes that send session tokens),
  or when the peer itself sent a session token and reports a version that `Since` places at or
  after v0.5.8 (v0.5.17; before, only a **release** `vX.Y.Z` ≥ v0.5.8); otherwise neither
  (`peerCaps`, `master/coord/netmap.go:216,332-389`). The client decides
  by `caps` when **any** peer of the map carries a cap (a peer with none then gets the old
  forms), and otherwise by `Peer.client_version`: a version `Since` places at or after v0.5.8
  gets the new forms — a build version such as `v0.5.16-2-g1a2b3c4` included from v0.5.17 on —
  and empty, `dev` and other unordered strings get the old ones
  (`capsAware`, `peerHas`, `peerSince`, `client/daemon/apply.go:95-130,437`). Unknown cap
  names MUST be ignored. Sources for the forms: `client/relaynet/magicsock.go:274-282,639-684`,
  `client/pq/pq.go:124-131`.

  **`pq-resp-tag` follows another rule** (`master/coord/netmap.go:340-355`,
  `master/coord/nodeapi.go:422-424`, `client/daemon/apply.go:132-137,437-438`,
  `client/daemon/sync.go:199-203`): it is in a peer's entry only on the peer's own word, never
  for a deployment as a whole and never by version. A client that answers an Init2 says so by
  listing the sync capability `pq-resp-tag` in `SyncRequest.caps` (table below); the
  coordinator puts the peer cap on that node's entry in its peers' maps for as long as the
  report it holds for the node lists it, whatever `-withhold-from-old-clients` says and
  whether the entry is bare or full. A node the coordinator has not heard from since it
  started is without it until its first report, and its pairs use Init and Resp meanwhile. The
  client goes by the entry alone: Init2 to a peer whose `caps` contain `pq-resp-tag`, Init to
  every other, with no falling back to `client_version`. The name counts as "a cap" for the
  "any peer carries a cap" rule above. A compatible coordinator MUST NOT put `pq-resp-tag` on
  the entry of a node that did not list it: a client without it never answers an Init2, so every
  exchange its peers start with it would go unanswered. A compatible client MUST NOT list it
  unless it answers an Init2 with a Resp2 as [06](06-suite-and-keyx.md) specifies, and whether
  or not it lists it MUST go on answering an Init with a Resp.

  **The live deployment** runs `master serve -withhold-from-old-clients`
  (`deploy/next/install-master.sh:183-191`), so every peer of every map carries `punch2` and
  `pq-large-fragments` and
  every pair uses Punch2 and the 1200-byte fragments. Without the flag, a release build gets
  both wherever it sent a session token (it reports a release ≥ v0.5.8; a v0.6.0-next build
  never did, §9.2 above); a build that reports a build version such as `v0.5.17-2-g1a2b3c4`
  gets them there too from a v0.5.17 coordinator on, but only on bare entries from an older
  one.
  **Interop note:** a compatible client MUST accept and send both forms of each pair (it can't
  know what a coordinator will say), and SHOULD choose by `Peer.caps` as the client does.

  **Punch calls go by version, not by a capability (new in v0.5.16).** While a v0.5.16 client
  reaches a peer through a relay, it sends the peer a punch call (relayproto type `0x33`, on
  the WireGuard channel, through the relay) with each round of punch probes, once the relay has
  delivered something from that peer, asking the peer
  to probe the caller's addresses from its own side ([07](07-relay-protocol.md), punch calls).
  It does so only for a peer whose `Peer.client_version` `Since` places at or after `v0.5.16`
  (`peerSince(p.ClientVersion, "v0.5.16")`, `client/daemon/apply.go:95-103,415-417`;
  `client/relaynet/paths.go:143-146`), whatever `Peer.caps` say and whether or not the map
  carries caps at all: a release ≥ `v0.5.16`, or (from a v0.5.17 caller on) a build made after
  one, such as `v0.5.16-3-g1a2b3c4`. So no call goes to a peer that reports `v0.5.15`, a build
  after it (`v0.5.15-9-g…`) or `dev`, nor to a peer whose entry carries no version: a bare
  entry, or a node the coordinator has not heard from since it started. A v0.5.16 client still
  sends calls only to releases. No capability names punch calls, neither in `Peer.caps`
  nor between node and relay: the relay carries a call as it carries any payload on that
  channel, and relays of every version do. Frame types added after v0.5.7 are used only with
  a peer that is known to understand them, and a receiver ignores a type it doesn't know, which
  is never an error (`core/relayproto/relayproto.go:20-25`). A client that reports a release ≥
  `v0.5.16` MUST take a relay delivery on the WireGuard channel that begins with the relayproto
  magic as a relayproto frame, never as a WireGuard datagram, and act on a punch call as
  [07](07-relay-protocol.md) specifies.
- **Not gated any more.** Every Init is sent authenticated (InitAuth envelope) to every peer, and
  an Init without the envelope is not handled at all (`client/pq/pq.go:118-123,1233-1246`); a
  compatible client MUST send authenticated Inits only and MUST NOT act on an unauthenticated
  one ([06](06-suite-and-keyx.md)). SSH user certificates carry only the target-bound principal
  `<login>@<target fqdn>`, whatever the target reports (`master/coord/ssh.go:374-378`;
  [09](09-ssh.md)).
- **Feature selection by capability.** Optional behavior is negotiated by name; unknown names
  MUST be ignored by every party (`core/api/api.go:144-215,404-429`):

  | Name | Sent in | Meaning | Where |
  |---|---|---|---|
  | `kem-hash` | `SyncRequest.caps` (client → coordinator); `Subspace-Sync-Caps` response header (coordinator → client) | the client keeps peers' static KEM keys by node id; the coordinator may then send `Peer.mlkem_static_sha256` in place of a key it sent before, and the client asks again with `need_kem` when it lacks one | [03](03-node-api.md), [04](04-netmap-and-policy.md) |
  | `report-hash` | same | the client may send `report_hash` in place of an unchanged report. It MUST do so only when the sync before this one was answered 200 or 204 with `report-hash` listed in `Subspace-Sync-Caps`. The coordinator answers 428 when it holds no report under the hash | [03](03-node-api.md) |
  | `bind-check` | `RelayRegister.caps` (node → relay); `RelayRegistered.caps` (relay → node, the ones it will use) | UDP bindings are confirmed (BindAck with a nonce, echoed by the node) before the relay delivers to them. **Since round 9 a relay requires it unless told otherwise** (`RELAY_REQUIRE_BIND_CHECK`, now `true` by default): a session registered without `bind-check` gets no UDP binding and is served on its TLS stream only. By the same change a relay refuses a registration whose ticket bundle names no relay (`RELAY_REFUSE_ANY_RELAY_TICKETS`, now `true` by default) (`relay/cmd/relay/main.go:199-221`, `relay/engine/engine.go:128-140`) | [07](07-relay-protocol.md), [08](08-relay-coordinator.md) |
  | `pq-resp-tag` (round 9) | `SyncRequest.caps` only (client → coordinator). It is **not** listed in `Subspace-Sync-Caps` and asks nothing of the sync itself | the client's word about its own key exchange: it answers an Init2 with a Resp2. A coordinator that knows the name puts the peer cap `pq-resp-tag` on this node's entry in its peers' maps for as long as the node's report lists it; one that doesn't know it ignores it, and the node's peers go on with Init and Resp | above; [03](03-node-api.md), [04](04-netmap-and-policy.md), [06](06-suite-and-keyx.md) |

  The coordinator lists `kem-hash, report-hash` on every answer to a sync
  (`master/coord/nodeapi.go:182-184`); the client sends `kem-hash`, `pq-resp-tag` and
  `report-hash` in `caps`, in that order (two names up to v0.6.0-next; the list is part of the
  report that `report_hash` stands for, [03](03-node-api.md))
  (`client/daemon/sync.go:199-203`, `client/control/control.go:346-349`) and `bind-check` to
  relays (`client/relaynet/relaynet.go:563`). A compatible client MUST send `bind-check`
  when it registers with a relay if it wants deliveries over UDP.
- **Fields added without a capability (v0.5.18).** Three optional fields are new on the wire.
  None is negotiated: each is `omitempty`, a party that does not know it ignores it as an unknown
  JSON field (§7), and nothing breaks when either side lacks it. What then differs:

  | Field | Sent by | A receiver that knows it | A receiver that does not | Where |
  |---|---|---|---|---|
  | `peers[].call_mapped_only` (network map) | coordinator, for a gate host that may only answer the node | the client lists only its relay-observed mappings in punch calls to that peer | lists its interface addresses too, as before v0.5.18; a coordinator before v0.5.18 never sends the field | [04 §5, §8.3, §12.10](04-netmap-and-policy.md); [07 §10.2](07-relay-protocol.md) |
  | `key_changes` (sync request) | client, while it holds a map taken without a peer whose keys changed | the coordinator logs it for its operator; it answers nothing | nothing is logged; the client's own status still shows the peers | [03 §5.1, §5.3](03-node-api.md); [04 §10.2](04-netmap-and-policy.md) |
  | `commit`, `go` (release manifest) | the release tool | `Verify` checks their form; `subspace update` prints them | they are unknown fields of a manifest whose signatures cover its exact bytes: it verifies as before | [10 §1.1, §3](10-release-and-update.md) |

  The daemon's control socket gained `Status.key_changes` and `ReleaseInfo.sequence`, and the
  client's state file `pins` and `exit_node_id` ([12](12-local-interfaces.md)); the store gained
  `held_names` on node and tombstone rows and `owner_user_id` on tombstones
  ([13](13-coordinator-internals.md)). All are optional and ignored by an older reader.
- **Session token.** `SyncRequest.instance` is a random token the client makes each time it
  brings the tunnel up; the coordinator keeps it only if it is 1–32 bytes of `a-z 0-9`
  (`master/coord/enroll.go:184-191`, `master/coord/nodeapi.go:423`) and passes it on as
  `Peer.instance` to the peers that may open connections to the node (and to a node that may
  use the peer as its exit). Between two nodes that both send a token, and always with
  `-withhold-from-old-clients` (the live setting), the coordinator trims the map entry of a peer
  the node may only answer to node id, keys and mesh addresses
  (`master/coord/netmap.go:176-216`, `master/cmd/master/main.go:284`;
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
  `v0.5.16`) where every v0.6.0-next build reported a build version. A coordinator without
  `-withhold-from-old-clients` therefore gives such a client `punch2` and `pq-large-fragments`
  on full entries too, and peers that go by version give it the new forms (§9.2). Both forms
  of each pair are accepted by everyone, so nothing breaks either way.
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
- **v0.5.17 and v0.5.18** are later releases of the same network and mix with v0.5.16 and with
  each other in every combination, coordinator and gate included. v0.5.17 changed no wire form.
  v0.5.18 adds one optional field to a map's peer entry (`call_mapped_only`), one to the sync
  request (`key_changes`) and two to the release manifest (`commit`, `go`), none negotiated
  (§9.2). What a mixed pair does differently is in the README (§4.3).

## 10. Differences from the design documents

- `docs/spec.md` at `531a0a2` describes the system this contract describes: `master`,
  `relay`, `midway`, the sx1 suite, the `keyx` exchange, the four roles and exit nodes; its §9
  lists what is built and what is only planned. The differences that remain are in the "Docs
  vs code" section of each chapter, and the ones that cut across chapters are below. This
  contract follows the code. (Code comments lag in places: the package comment of `master/ca`
  still calls the identity key Ed25519, `master/ca/ca.go:18`, and `core/crypto/suite` names the
  master's identity among the keys meant for the root signature,
  `core/crypto/suite/suite.go:52-58`, while `ca.NewSuiteKey` uses the everyday signature,
  `master/ca/ca.go:229-244`. docs/spec.md §2 says the root signature is "not used yet".)
- docs/spec.md §0 agrees with the code on the reserved labels
  (`core/validate/validate.go:16-18`), on the names a new node can't take (the reserved node
  names and, outside the relay tranche, top-level domains: §5.7), on what `config set` may
  change after init (of the deployment variables only
  `relay_domain` and `gate_domain`, `master/db/db.go:343-380`; and the setting `hardware_keys`,
  §5.1) and on IPv6: the data model has
  IPv6 mesh addresses and per-tranche IPv6 subnets, "but nothing assigns them yet".
- docs/spec.md §0 says each deployment variable is "handed to clients during enrollment". The
  enrollment result carries the node id, FQDN, certificate chain, root and coordinator key
  only (`core/api/api.go:105-112`); a client keeps the URL it enrolled with and learns
  `mesh_domain` and the mesh ranges from its network map ([02 §11](02-enrollment-and-web.md)).
- docs/spec.md §2 says "Encoded values travel tagged with their suite id (2 bytes)". Only the
  coordinator identity key is tagged; a node's static KEM key and a map signature travel
  untagged, and keyx messages carry the suite id in their header
  ([06 §2.1](06-suite-and-keyx.md)).
- docs/spec.md §6 says of the node certificate that "extensions encode the owner and
  tranche"; the code puts them in subject `OU` attributes ([01 §3.4](01-pki.md)). Its
  "master-pushed denylist" exists as `revoked_serials` and is enforced by relays, the gate and
  (for relay certificates) clients, not by the coordinator's own TLS listener
  ([01 §7](01-pki.md)).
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
   (`deploy/next/install-master.sh:190`); no v0.5.16 client or relay uses that path after
   enrollment ([01 §5.1](01-pki.md)).
5. Punch calls are sent by the peer's release version (≥ `v0.5.16`), with no capability name
   for them, unlike `punch2` and `pq-resp-tag`. A client built elsewhere is sent calls only if
   it reports a release version of upstream's numbering (§9.2); whether a capability will be
   added is undecided upstream.
6. The list of top-level domains a new node can't be named like (§5.7) is compiled into each
   binary and nothing says which copy a coordinator has; coordinators with different copies
   refuse different names.
