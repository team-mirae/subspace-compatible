<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 00 — Overview, conventions and common rules (subspace v0.5.8)

This is the entry point of the subspace v0.5.8 interface contract. It defines the components,
the trust model, the key inventory, deployment variables and naming rules, identifier formats,
wire-encoding conventions, common HTTP behavior and versioning. Everything else builds on it.

## 1. Scope and conventions

- **Release:** v0.5.8 (tag `v0.5.8`, source commit f90ed2f). Source paths cited as
  `path/file.go:LINE` are relative to that tree. The previous contract is v0.5.7 (commit
  a622154). The releases v0.3.0–v0.3.2 have no contract (the one before v0.3.3 is v0.2.1,
  commit 0193685); statements about "v0.3.0+" peers come from the version cut-off that
  releases up to v0.5.7 compiled in (v0.5.8 removed it, §9). Where the code and
  `docs/spec.md` / `docs/relay.md` disagree, the documents describe the code and say so.
- **RFC 2119** keywords (MUST, MUST NOT, SHOULD, MAY) are normative, and each names the component
  it binds: *client* (`subspace`), *coordinator* (`hyperspace`), *relay* (`relay`), *zeropoint*.
- Sections marked **(informative)** describe how v0.5.8 happens to work and are not needed for
  interop. **Interop note:** marks a quirk that a compatible implementation must reproduce or
  tolerate.
- Examples use `example.net` names: `control_host` = `control.example.net`, `mesh_domain` =
  `mesh.example.net`, `gate_domain` = `gate.example.net`, `relay_domain` = `relays.example.net`.

### 1.1 Document set

| File | Contents |
|---|---|
| 00-overview.md | this file |
| [01-pki.md](01-pki.md) | CA hierarchy, certificate profiles, every TLS connection, node identity, revocation, signing keys and contexts |
| [02-enrollment-and-web.md](02-enrollment-and-web.md) | device-code enrollment (nodes, relays), WebAuthn sign-in, approval pages, sessions |
| [03-node-api.md](03-node-api.md) | every node-facing `/api/v1/...` endpoint |
| [04-netmap-and-policy.md](04-netmap-and-policy.md) | NetMap construction and application, policy, inbound rules, mesh DNS, versions and leases |
| [05-datapath.md](05-datapath.md) | WireGuard usage, kernel/userspace datapaths, OS integration |
| [06-pq-psk.md](06-pq-psk.md) | post-quantum PSK exchange |
| [07-relay-protocol.md](07-relay-protocol.md) | relayproto, node↔relay TLS/UDP, tickets, NAT classification, path selection |
| [08-relay-coordinator.md](08-relay-coordinator.md) | relay tranche, relay enrollment, relay sync, relay CLI/state |
| [09-ssh.md](09-ssh.md) | SSH CAs, certificates, managed sshd, touch approval |
| [10-release-and-update.md](10-release-and-update.md) | release manifest, signatures, update flow |
| [11-zeropoint.md](11-zeropoint.md) | gate configuration, assertions, `/zp/authorize` |
| [12-local-interfaces.md](12-local-interfaces.md) | CLIs, daemon control socket, state files, env vars, service units |
| [13-coordinator-internals.md](13-coordinator-internals.md) | data model, store, host commands, init/migrations, ACME, background jobs |

## 2. Architecture

### 2.1 Components

| Component | Binary | Runs on | Responsibilities |
|---|---|---|---|
| **Client** | `subspace` (daemon + CLI) | every mesh node | Generates and holds the node's keys; enrolls via device code (checking the coordinator fingerprint); long-polls its signed network map over TLS pinned to the mesh root; configures WireGuard (kernel or userspace) and the packet filter; runs the PQ PSK exchange with each peer; resolves mesh DNS; registers with relays (refusing revoked relay certificates) and chooses direct or relayed paths; renews its node certificate; issues service certificates and SSH certificates on request; self-updates from signed releases; optionally runs a managed sshd. |
| **Coordinator** | `hyperspace` (server + host CLI) | one dedicated host (not a mesh node) | User directory and WebAuthn sign-in; tranches; node registry; policy, pinholes, routes; the internal CA hierarchy, all signing keys and its own mesh TLS certificate; enrollment approval; certificate revocation lists; NetMap construction and signing; relay configuration and ticket signing; SSH certificate issuance; zeropoint route tables and user assertions; release distribution; audit log, backup and restore. |
| **Relay** | `relay` | dedicated hosts in the built-in `relay` tranche | Enrolls like a node (into tranche `relay`); accepts mTLS connections from nodes; forwards WireGuard and PQ-exchange datagrams between registered nodes that hold valid coordinator-signed tickets; answers UDP echo for NAT discovery; enforces a daily egress cap (with per-node quotas), the coordinator's denylist and its revoked certificate serials; reports usage to the coordinator. It is not a mesh peer: no mesh IP, no WireGuard peers, no DNS records. |
| **zeropoint** | `zeropoint` | hosts in a gate tranche, next to a normal `subspace` daemon | Public HTTPS entry point for published routes under `gate_domain`; gets its route table from the coordinator through the local daemon; enforces per-route rules; verifies coordinator-signed user assertions; proxies to mesh targets over the mesh interface. Only the contracts the client and coordinator must honor for it are specified ([11](11-zeropoint.md)). |

All four binaries share the module `github.com/team-mirae/subspace`; `core/` holds the shared
wire types and algorithms, and `client/`, `server/`, `relay/`, `zeropoint/` never import each
other (`core/core.go:3-8`, `docs/spec.md` §0a).

**New in v0.5.8.** Every wire change is optional and negotiated or tolerated by v0.5.7
counterparts (§9, "Mixed deployments"). Each item is specified in the chapter named; this list
only says where to look.

- **A node certificate no longer locks its node out.** The coordinator records every node
  certificate it issues. The certificate a renewal was asked with keeps authenticating every
  call until the new one is first used (and one minute longer); a renewal asked again with
  the same certificate returns the same chain; a node's current or previous certificate
  renews up to **30 days after it expired**; any other recorded, unexpired certificate of the
  node renews; and for 7 days after `hyperspace restore` a newer certificate the restored
  record does not know is adopted at renewal. A certificate good for renewing only gets
  **409** on every other call; **401** now means the certificate will never be accepted. The
  TLS layer lets a node certificate expired by up to 30 days through the handshake
  ([01](01-pki.md) §5.1, §5.2, §9; [03](03-node-api.md)).
- **Every certificate of a node is revoked with it.** Demotion, transfer, rename and deletion
  list all of the node's unexpired node and service certificates in `revoked_serials`; a rename
  does so at once ([01](01-pki.md) §7).
- **Node keys can be extended.** `hyperspace node reauthorize <node> [-days N]`; `hyperspace
  status`, `node list` and the client's status warn from 30 days before a node's keys end
  ([01](01-pki.md) §9, [12](12-local-interfaces.md), [13](13-coordinator-internals.md)).
- **The coordinator listener speaks TLS 1.3 only**, holds at most 1024 connections and 64
  per client address (more for wider prefixes), at most 32 concurrent HTTP/2 streams per
  connection, and gives a request body 15 s to arrive (§8.1, §8.3; [01](01-pki.md) §5.1).
  Enrolled v0.5.8 clients also require TLS 1.3 of the coordinator.
- **The client's sync never ends.** A v0.5.8 client answers 401 by failing closed and asking
  again (30 s doubling to 15 min), 409 by renewing; it renews 3 days before the end, one
  renewal at a time ([03](03-node-api.md), [04](04-netmap-and-policy.md)).
- **Enrollment.** `enroll/start` refuses a request whose `Origin` is another site's (403) and
  no longer says whether a tranche exists; approval gives one refusal for an unknown or
  forbidden tranche and a name held by another user; a user owns at most 100 nodes. The client
  ends a pending enrollment on `logout`, compares a repeated `up` with the pending one,
  refuses another `--fingerprint` once enrolled, and stores no certificate that is not for its
  own key ([02](02-enrollment-and-web.md)).
- **Sign-in and the web surface.** Limits per address prefix and per user, caps on pending
  ceremonies, a step-up replaces the session, at most 10 keys per user and 5 added per day,
  a new registration link voids the user's older ones, SSH touch approval is a ceremony bound
  to its request (`POST /api/ssh/approve/begin`), static assets are served under content
  hashes ([02](02-enrollment-and-web.md) §§6–8, [09](09-ssh.md)).
- **Sync capabilities.** `SyncRequest.caps` (`kem-hash`) and the `Subspace-Sync-Caps`
  response header (`kem-hash`, `report-hash`); peers' ML-KEM keys by hash; the report by hash,
  with 428 asking for it in full ([03](03-node-api.md), [04](04-netmap-and-policy.md)).
- **Reply-only peers and restarts.** A session token `instance` in the sync report; between
  two nodes that both send one, a peer that may only answer comes as keys and mesh addresses;
  a token that changes makes the peer re-key at once. `hyperspace serve
  -withhold-from-old-clients` trims the entry for every pair ([03](03-node-api.md),
  [04](04-netmap-and-policy.md), [06](06-pq-psk.md)).
- **PQ exchange.** Unauthenticated Inits are refused (the v0.3.0 cut-off is gone, §9); Inits
  and responses to v0.5.8 peers may come in two fragments; either side may rotate
  ([06](06-pq-psk.md)).
- **Datapath.** Tunnel MTU 1280 on every platform ([05](05-datapath.md)).
- **Relays.** The `bind-check` capability, Punch2 probes, per-relay ticket bundles
  (`relay_tickets`) and `serves` ([07](07-relay-protocol.md), [08](08-relay-coordinator.md)).
- **Gate configuration** is a long-poll; routes gain `cross_origin` and `compress`
  ([11](11-zeropoint.md)).
- **Releases.** Builds `vX.Y.Z-N-g<commit>` are ordered after `vX.Y.Z` (§9,
  [10](10-release-and-update.md)).
- **Store and backups.** Backups carry a sealed header (`SSBK2`); a v0.5.7 coordinator neither
  opens a v0.5.8 store nor restores a v0.5.8 backup ([13](13-coordinator-internals.md)).

**Changed in v0.5.7** (the previous release; kept because v0.5.6 and older components may
still meet v0.5.8 ones). Unlike v0.5.6, that release changed what one component sees of
another.

- **Enrollment needs the coordinator fingerprint.** A client or relay refuses to enroll with a
  coordinator whose `enroll/start` response carries no `fingerprint`, and `subspace up
  --fingerprint F` and `relay enroll --fingerprint F` enroll only with the coordinator that
  shows `F` ([02](02-enrollment-and-web.md); §3).
- **Every node call is rate limited per node.** Sync, gate config, the release manifest and
  release files join the calls that already had a limit; over it the coordinator answers 429
  ([03](03-node-api.md); §8.4).
- **One sync long-poll per node.** A node's new sync ends its previous one, which is answered
  429 ([03](03-node-api.md)).
- **A version that changes nothing in a node's map is not sent to it.** The coordinator
  remembers the map it last sent each node and holds back a version whose map for that node is
  the same, until the lease of the map the node holds is half over; then it sends a map again,
  also when nothing changed. A node can therefore see versions skip, and can be sent a map
  with the version it already holds ([03](03-node-api.md), [04](04-netmap-and-policy.md)).
- **New map field `mesh_ranges`.** Every map, a quarantined node's included, carries the
  deployment's `mesh_cidr` (§5.1) as `mesh_ranges`, and the client routes those ranges to the
  mesh interface for as long as the tunnel is up ([04](04-netmap-and-policy.md),
  [05](05-datapath.md)).
- **Failing closed keeps mesh traffic and names inside.** When its map lease runs out, when a
  sync is answered 401, and at daemon start from a cached map whose lease is over, a client
  keeps its address, the routes to the mesh ranges and to its peers, and the mesh domain in its
  DNS stub, and drops its peers, inbound rules, DNS records, relays and tickets: traffic to a
  mesh address is dropped in the tunnel instead of leaving by another route, and mesh names
  answer NXDOMAIN instead of going to another resolver ([04](04-netmap-and-policy.md),
  [05](05-datapath.md)).
- **Addresses that cannot be WireGuard endpoints are dropped on both sides.** From what a node
  reports, the coordinator now also drops an address with an IPv6 zone and one inside
  `mesh_cidr`; and the client, which used every endpoint a map gave it, now leaves out those
  it cannot send to, addresses inside `mesh_ranges` included ([03](03-node-api.md),
  [04](04-netmap-and-policy.md), [05](05-datapath.md)).
- **PQ exchange retries back off.** A peer that does not answer is tried three times 5 s
  apart, then at doubling intervals up to 5 min ([06](06-pq-psk.md)).
- **The relay client bounds what a relay can cost a node.** Status frames count only for a
  peer the node has just sent to through that relay, frames for a relay's TLS stream go
  through a bounded queue, and a relay that brings a peer no handshake is passed over for a
  time ([07](07-relay-protocol.md)).
- **A relay reconnects to the coordinator after renewing its certificate.** Relays up to
  v0.5.6 kept the connection opened with the old certificate and were answered 401 from their
  first renewal on ([08](08-relay-coordinator.md)).
- **SSH user certificates carry `<login>@<target fqdn>` only,** and a node's sshd never runs
  without that binding ([09](09-ssh.md)).

### 2.2 Connections

```
          HTTPS: WebPKI cert for control_host (enrollment) or, by SNI, the
          mesh-root cert for hyperspace.<mesh_domain> (enrolled nodes, mTLS)
   ┌──────────┐  ───────────────────────────────────────────────►  ┌─────────────┐
   │  client  │   /api/v1/enroll/*, /api/v1/node/*                  │ coordinator │
   │(subspace)│                                                     │ (hyperspace)│
   └──┬───┬───┘                                                     └──────▲──────┘
      │   │ WireGuard UDP (+ PQ PSK exchange UDP)  ┌──────────┐            │ HTTPS mTLS
      │   └───────────── peer-to-peer ────────────►│  client  │            │ /api/v1/relay/sync,
      │                                            └──────────┘            │ /api/v1/node/renew
      │  TLS 1.3 mTLS (mesh PKI) + UDP relayproto  ┌──────────┐            │
      └───────────────────────────────────────────►│  relay   │────────────┘
                                                   └──────────┘
   browser ──HTTPS──► coordinator web UI (sign-in, /device approval, /ssh-approve, /zp/authorize)
   internet ──HTTPS──► zeropoint ──(mesh, via local subspace daemon)──► mesh service
```

| Connection | Transport | Specified in |
|---|---|---|
| client/relay/zeropoint-host → coordinator | HTTPS (TLS 1.3 only since v0.5.8), JSON, long-poll; enrollment under the public certificate; everything else, for nodes and relays since v0.3.3, under the mesh TLS certificate (SNI) | [01 §5.1](01-pki.md), [02](02-enrollment-and-web.md), [03](03-node-api.md), [08](08-relay-coordinator.md) |
| client ↔ client | WireGuard over UDP; PQ PSK exchange over UDP | [05](05-datapath.md), [06](06-pq-psk.md) |
| client ↔ relay | TLS 1.3 stream + UDP relayproto | [01 §5.3](01-pki.md), [07](07-relay-protocol.md) |
| browser → coordinator | HTTPS, HTML + JSON | [02](02-enrollment-and-web.md) |
| CLI ↔ local daemon; zeropoint ↔ local daemon | Unix sockets (CLI socket; gate-only socket) | [12](12-local-interfaces.md) |

## 3. Trust model

The coordinator host (and whoever controls its cloud account) is the root of trust for the
whole mesh (`docs/spec.md` §3d). It can issue any certificate, change policy and enroll nodes.
It cannot decrypt past traffic: WireGuard and PQ PSK keys are negotiated node-to-node.
It cannot push client updates: release keys are held elsewhere.

What each component trusts, and how it learned it:

| Component | Trust anchor | Learned | Used for |
|---|---|---|---|
| client | public WebPKI roots (+ optional `--ca` file) | OS / build | TLS to `control_host` during enrollment only (first contact, nothing pinned yet) |
| client, relay | coordinator fingerprint | `EnrollStartResponse.fingerprint`, printed by `subspace up` and `relay enroll` next to the code; shown on the approval page; optionally given by the operator (`--fingerprint`, v0.5.7) | the person compares them; the client or relay refuses to pin a root and key that don't match ([01 §8.6](01-pki.md)) and, since v0.5.7, refuses to enroll when the coordinator sends none or shows another than the one given ([02](02-enrollment-and-web.md)) |
| client | coordinator identity key (Ed25519) | `EnrollResult.coordinator_key`, pinned | NetMap signature ([01 §8.1](01-pki.md)) |
| client | mesh root certificate | `EnrollResult.root_ca` (DER), pinned | every node-endpoint TLS connection to the coordinator (server name `hyperspace.<mesh_domain>`, [01 §5.1](01-pki.md)); relay server certificates; installable into the OS trust store on request |
| client | `NetMap.revoked_serials` | signed NetMap | refusing revoked relay certificates ([01 §7](01-pki.md)) |
| client | release keys (Ed25519 + ML-DSA-65) | compiled in | signed release manifests ([10](10-release-and-update.md)) |
| client | peer WireGuard and ML-KEM public keys | signed NetMap | datapath ([05](05-datapath.md), [06](06-pq-psk.md)); punch-probe and PQ-Init MACs (X25519 static-static, [07](07-relay-protocol.md), [06](06-pq-psk.md)) |
| coordinator | its own root CA | generated at init | node and relay client certificates (mTLS); issues its own mesh TLS certificate |
| coordinator | WebAuthn credentials | user registration | admin and user sign-in, approvals |
| relay | public WebPKI roots (+ optional `--ca` file) | OS | TLS to `control_host` during `relay enroll` only |
| relay | mesh root certificate | `EnrollResult.root_ca`, pinned | node client certificates; TLS to the coordinator (server name `hyperspace.<mesh_domain>`), hence the ticket key, denylist and revoked serials |
| relay | relay ticket key (Ed25519) | `RelaySyncResponse.ticket_key`, replaced when the coordinator sends another | node tickets |
| zeropoint | route-assertion key, mesh root, revoked serials | `GateConfig` via the local daemon's gate socket (the daemon's mesh-root-pinned mTLS connection to the coordinator; not separately signed) | user assertions; upstream service certificates |

Normative consequences:
- A client MUST NOT apply a NetMap whose signature does not verify under the pinned key, and a
  v0.5.8 client (as every client since v0.3.0) also discards a verified map issued before the
  one it holds ([01 §8.1](01-pki.md)).
  The test is on the map's `issued` time, not on its version: since v0.5.7 a coordinator can
  send a node a map with the version the node already holds ([03](03-node-api.md)).
- A client MUST verify relay certificates against the pinned mesh root only.
- An enrolled client or relay authenticates the coordinator by the pinned mesh root only, under
  the name `hyperspace.<mesh_domain>`, never by public roots ([01 §5.1](01-pki.md)). A
  compatible client and relay MUST do the same: it is what makes certificates, SSH CAs,
  `GateConfig`, tickets, the ticket key and revocation lists trustworthy without a separate
  signature. (A coordinator still answers node endpoints under the public certificate for older
  clients unless `-node-api-mesh-only` is set, [01 §5.1](01-pki.md).)
- Enrollment is trust-on-first-use over WebPKI-authenticated TLS: the client MUST obtain
  `coordinator_key` and `root_ca` only from `EnrollResult` over a verified HTTPS connection to
  `control_host`. A coordinator MUST send `EnrollStartResponse.fingerprint`; every coordinator
  after v0.2.x does (02 §3.7; upstream's own comment says "since v0.5.0", which is late). The client MUST refuse to pin a root and key whose fingerprint differs
  from it, and SHOULD show the fingerprint to the user next to the code. **Changed in v0.5.7:**
  a client or relay refuses to enroll when the response has no fingerprint (`the coordinator
  sent no fingerprint to compare with the approval page: not enrolling`), and when the operator
  gave an expected one and the coordinator shows another (`core/api/coordtls.go:69-101`;
  [02](02-enrollment-and-web.md)). Up to v0.5.6 a response without a fingerprint switched both
  the display and the comparison off. v0.5.8 clients still do not verify the returned
  certificate chain against the returned root; a mismatch shows up only as failing TLS
  afterwards. **New in v0.5.8:** the client does check that the returned leaf certifies its
  own identity key, and stores nothing otherwise (`client/daemon/daemon.go:1061-1076,1129-1149`;
  [02](02-enrollment-and-web.md) §4.3).
- Data other than NetMaps (certificates, SSH material, `GateConfig`, relay configuration) is
  trusted because it arrived over TLS authenticated by the pinned mesh root (by public roots
  for v0.2.x clients and relays, see §9).

## 4. Key inventory

| Key / secret | Algorithm | Generated by | Held by | Public part distributed via | Verified / used by |
|---|---|---|---|---|---|
| KEK | AES-256 (32 bytes, hex file) | `hyperspace init` | coordinator host file (mode 0400); escrowed by host tooling | — | coordinator (seals all private keys, [01 §4](01-pki.md)) |
| Root CA key | ECDSA P-256 | coordinator, init | coordinator (sealed; unsealed only to sign intermediates and the coordinator mesh TLS certificate) | root cert: `EnrollResult.root_ca`, `GET /api/v1/root.pem`, `GateConfig.mesh_root` | clients, relays, zeropoint, coordinator |
| Coordinator mesh TLS key | ECDSA P-256 | coordinator, at every start and at each reissue (≤ 10 days left) | coordinator **memory only** (never stored) | its certificate (`hyperspace.<mesh_domain>`, chain `[leaf]`) in the TLS handshake | clients and relays since v0.3.3 ([01 §3.8](01-pki.md)) |
| Tranche intermediate keys (incl. relay) | ECDSA P-256 | coordinator, per tranche, rotated | coordinator (online) | in every issued chain | all verifiers |
| Coordinator identity key | Ed25519 | coordinator, init | coordinator | `EnrollResult.coordinator_key`; covered by the coordinator fingerprint | clients (NetMap) |
| Relay ticket key | Ed25519 | coordinator (init / migration) | coordinator | `RelaySyncResponse.ticket_key` | relays |
| Route-assertion key | Ed25519 | coordinator (init / migration) | coordinator | `GateConfig.assertion_key` | zeropoint |
| SSH user CA, SSH host CA (per non-relay tranche) | Ed25519 | coordinator, with tranche | coordinator | SSH responses ([09](09-ssh.md)) | sshd (`TrustedUserCAKeys`), ssh (`@cert-authority`) |
| Node identity key | ECDSA P-256 | client / relay | node state | `EnrollStart.identity_key` → node cert | coordinator, relays (mTLS); enrollment PoP |
| Node WireGuard static key | X25519 | client | node state | `EnrollStart.wg_pubkey` → NetMap peers | peers; relays (ticket subjects); also the X25519 static-static input of the punch and PQ-Init MAC keys (below) |
| Node ML-KEM-768 static key | ML-KEM-768 (stored as seed) | client | node state | `EnrollStart.mlkem_static_pubkey` (1184 bytes) → NetMap peers | peers (PQ PSK exchange, [06](06-pq-psk.md)) |
| Relay throwaway WG / ML-KEM keys | X25519 / ML-KEM-768 | relay at enrollment | discarded | `EnrollStart` | none (format requirement only) |
| Service certificate keys | ECDSA (v0.5.8 client: P-256) or Ed25519 | client on request | the requesting process | service cert | zeropoint, mesh TLS clients |
| Relay registration MAC key | 32 random bytes | relay, per registration | relay + node | `RelayRegistered.key` over TLS | relay and node (counters and MACs on UDP frames in both directions, [07](07-relay-protocol.md)) |
| Punch MAC key, PQ-Init MAC key | 32 bytes, HKDF-SHA256 over X25519(own WG static, peer WG static), salt = both WG public keys sorted, info `subspace-punch` / `subspace-pq-init-auth` | each node, per peer | both peers | never | peers (hole-punch probes, [07](07-relay-protocol.md); authenticated PQ Inits with v0.3.0+ peers, [06](06-pq-psk.md)) |
| PQ PSKs | 32 bytes | per peer pair, derived | both peers | never | WireGuard PSK slot |
| SSH ephemeral user key | Ed25519 | `subspace ssh` per login | client process | `SSHCertRequest.public_key` | sshd via user cert |
| Managed sshd host key | Ed25519 | client | node | `SSHHostRequest.public_key` | ssh via host cert |
| WebAuthn credentials | ES256 (COSE −7) or EdDSA (COSE −8) | user's authenticator | authenticator | registration ceremony | coordinator |
| Release signing keys | Ed25519 + ML-DSA-65 | release operator (KMS) | outside the mesh | compiled into clients | clients (both MUST verify) |
| ACME account keys | ECDSA P-256 | coordinator, zeropoint | their data dirs | ACME server | ACME server |
| Session, registration, device codes | random tokens | coordinator | coordinator (hashed where stored) | browser / client | coordinator ([02](02-enrollment-and-web.md)) |
| Sign-in decoy secret (new in v0.5.8) | 32 bytes, HMAC-SHA256 derived from the KEK (label `sign-in decoys`) | coordinator, at every start | coordinator memory only | never | coordinator (made-up credential ids of unknown usernames, [02 §6.3](02-enrollment-and-web.md); `server/ca/kek.go:68-93`, `server/cmd/hyperspace/main.go:240-244`) |

Signing contexts for every signature are listed in [01 §8.5](01-pki.md).

## 5. Deployment variables and naming rules

### 5.1 Deployment variables

Set at `hyperspace init` and stored in the coordinator's store (`core/validate/validate.go:91-103`,
`server/cmd/hyperspace/main.go:108-130`). Only `relay_domain` can change after init
(`server/db/db.go:293-303`, `server/hostctl/relay.go:299-322`).

| Variable (JSON) | Init flag (default) | Meaning |
|---|---|---|
| `control_host` | `-control-host` (`hyperspace.teammirae.dev`) | public hostname of the coordinator (web UI, enrollment, node API); coordinator origin is `https://<control_host>` |
| `webauthn_rp_id` | `-rp-id` (= `control_host`) | WebAuthn relying-party ID |
| `mesh_domain` | `-mesh-domain` (`subspace.teammirae.dev`) | internal DNS suffix; root CA name constraint |
| `mesh_cidr` | `-mesh-cidr` (required, comma-separated) | mesh address space; since v0.5.7 sent to every node as the map's `mesh_ranges` (`server/coord/netmap.go:141`; [04](04-netmap-and-policy.md)) |
| `gate_domain` | `-gate-domain` (`zeropoint.teammirae.dev`) | public zone for zeropoint routes |
| `relay_domain` | `hyperspace config set relay_domain <d>` (unset) | zone for relay endpoint names; omitempty |

`Deployment.Check` (`core/validate/validate.go:105-156`) — the coordinator MUST refuse a
deployment unless all of the following hold (no override exists):

1. `control_host`, `webauthn_rp_id`, `mesh_domain`, `gate_domain` each pass **Domain** (§5.2).
2. `control_host` is within `webauthn_rp_id` (equal or a subdomain).
3. Neither `control_host` nor `webauthn_rp_id` is within `mesh_domain` or within `gate_domain`.
4. Neither `mesh_domain` nor `gate_domain` is within `webauthn_rp_id`.
5. `gate_domain` and `mesh_domain` are not within each other.
6. `mesh_cidr` passes **MeshCIDR** (§5.3).
7. If `relay_domain` is set: it passes Domain; it does not overlap (either direction of
   "within") `mesh_domain` or `gate_domain`; and `control_host` is not within it.

"Within(name, domain)": case-insensitive; `name == domain` or `name` ends with `"." + domain`
(`core/validate/validate.go:81-85`).

### 5.2 Labels, domains, reserved names

**Reserved labels** (case-insensitive): `www`, `api`, `relay`, `_acme-challenge`, `_zp`,
`hyperspace`, `subspace`, `zeropoint`, `localhost` (`core/validate/validate.go:16-21`).
Note: docs/spec.md §0 lists only the first five. `hyperspace` is also the label of the
coordinator's mesh TLS name `hyperspace.<mesh_domain>` (`core/api/coordtls.go:27-35`); being
reserved, no node, tranche or service name can collide with it, and no tranche intermediate can
issue it (§5.4, [01 §3.8](01-pki.md)).

**Label** (`core/validate/validate.go:23-41`) — used for node names (incl. relay names), tranche
names, group names, route hosts and service-certificate names:
- 1–63 bytes; only `a-z`, `0-9`, `-`; `-` not first or last (consecutive hyphens allowed);
  digits may lead. Equivalent regex: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
- MUST NOT be a reserved label.
- Errors: `name "X": must be 1-63 characters`, `name "X": only lowercase letters, digits and
  inner hyphens are allowed`, `name "X" is reserved`.

**Domain** (`core/validate/validate.go:62-79`): 1–253 bytes, no trailing dot, at least two
dot-separated labels, each of which passes Label **or** is a reserved label (so
`subspace.teammirae.dev` is valid).
**Interop note:** the reserved-label exemption is case-insensitive while Label is lowercase-only,
so e.g. `WWW.example.net` and `_zp.example.net` pass Domain.

**Usernames** (`core/model/model.go:78-92`): `^[a-z][a-z0-9._-]{0,31}$` (1–32 bytes; also a
valid SSH principal). Reserved service user: `svc-relay` (owns every relay; cannot sign in or
hold credentials, `server/db/db.go:138-140,355-356`).

**Relay endpoint host** (`core/validate/validate.go:158-175`): an IP literal, or a Domain that is
strictly under `relay_domain` (not equal to it). With `relay_domain` unset only IP literals are
accepted.

### 5.3 Address space

**MeshCIDR** (`core/validate/validate.go:177-207`): every prefix canonical (no host bits),
private (IPv4 RFC 1918 `10/8`, `172.16/12`, `192.168/16`; IPv6 ULA `fc00::/7`), not overlapping
`100.64.0.0/10`, not overlapping each other; **exactly one** IPv4 prefix and **at most one**
IPv6 prefix.

- Each tranche (except the relay tranche) has a canonical IPv4 `subnet4`; default: the first
  free /16 inside the IPv4 mesh prefix in ascending order (`server/db/db.go:976-1010`).
- A node's `mesh_ip4` (at enrollment approval and at `hyperspace node demote`) is allocated
  **round robin** (`AllocIP4`, `server/coord/coord.go:446-489`): starting after the tranche's
  `last_ip4` (the address handed out last, stored in the tranche row), the next host address of
  the tranche subnet not used by any node, wrapping from the broadcast address to the first host
  address; network and broadcast addresses are skipped; subnets longer than /30 have no host
  addresses. On tranches without `last_ip4` (stores from v0.2.x) the search starts after the
  highest address in use in the subnet. A deleted node's address is therefore not reused until the
  subnet wraps around. (v0.2.1 handed out the lowest free address.)
- v0.5.8 assigns no IPv6 mesh addresses (`mesh_ip6` and `subnet6` are always absent), even if an
  IPv6 prefix is configured.
- Relays have no mesh address.

### 5.4 Mesh names

| Object | Name | Source |
|---|---|---|
| tranche zone | `<tranche>.<mesh_domain>` | `server/coord/coord.go:274` |
| node | `<node>.<tranche>.<mesh_domain>` | `server/coord/netmap.go:33-35` |
| relay identity | `<relay>.relay.<mesh_domain>` | same rule, tranche `relay` |
| service | `<service>.<node>.<tranche>.<mesh_domain>` | `server/coord/nodeapi.go:474` |
| coordinator (mesh TLS server name; SNI only, no DNS record) | `hyperspace.<mesh_domain>` | `core/api/coordtls.go:31-35` |
| route (public) | `<route host>.<gate_domain>` | `server/coord/gate.go:48` |
| relay endpoint (public) | `<anything>.<relay_domain>` or IP literal | §5.2 |

Node names are unique mesh-wide (all tranches), enforced at enrollment approval
(`server/coord/enroll.go:321-326`; since v0.5.8 a name held by another user's node is refused
with the same message as a tranche the approver may not use, [02 §5.3](02-enrollment-and-web.md)). The apexes `<mesh_domain>` and `<tranche>.<mesh_domain>`
never get records or certificates. `hyperspace.<mesh_domain>` gets a certificate (issued by the
root) but no DNS record: clients connect to `control_host` and only send this name as SNI.

### 5.5 Tranches

Tranche constraints (`core/model/model.go:259-320`): `level` 0–1000 (0 = most trusted); a
level-0 tranche is never `routable`; a `gate` tranche is `exposed` and not `routable`. The
built-in relay tranche: name `relay`, level 1000, `exposed`, not routable, not gate, no subnet
(`server/coord/relay.go:22-23,79-80`). Semantics are in [04](04-netmap-and-policy.md).

### 5.6 Coordinator host environment (informative)

`.env` on the coordinator host (own parser: `KEY=VALUE`, `#` comments, no expansion):
`HYPERSPACE_CLASSICAL_AUTH_SUNSET` (`YYYY-MM-DD`, default `2027-06-30`) and
`HYPERSPACE_KEK_FILE` (default `/etc/hyperspace/kek`) (`server/hostenv/hostenv.go:20-21`). See
[13](13-coordinator-internals.md).

## 6. Identifier formats

| Identifier | Format | Source |
|---|---|---|
| Store ids: user, node, tranche, credential, key, pinhole, route, … | 16 CSPRNG bytes, RFC 4648 base32 **without padding**, lowercased: 26 chars of `[a-z2-7]`, e.g. `k5xq3m7c2vbn4yhz6wq2r3t4ua` | `server/db/db.go:270-276` |
| Singleton row ids | `policy`, `deployment`, `host` | `server/db/db.go:237,257,267` |
| Node id in certificates | subject `serialNumber` attribute = node store id | [01 §3.4](01-pki.md) |
| Certificate serial (text) | lowercase hex, no leading zeros | [01 §2](01-pki.md) |
| Device code | 32 CSPRNG bytes, base64url unpadded (43 chars) | `server/coord/enroll.go:205-207` |
| User code | 8 letters from `BCDFGHJKLMNPQRSTVWXZ`, hyphen after the 4th: `WDJB-MJHT`; input is normalized (trim, drop spaces, upper-case, insert hyphen if 8 chars without one) | `server/coord/enroll.go:77-92,143-149` |
| Coordinator fingerprint | 32 upper-case hex digits in eight groups of four joined by `-`, e.g. `3F9A-0C21-…` (39 chars). One typed by the operator (`--fingerprint`, v0.5.7) is compared by its hex digits alone, upper-cased, so other separators and lower case are accepted | [01 §8.6](01-pki.md), `core/api/coordtls.go:103-139` |
| SSH approval id | 12 CSPRNG bytes, base64url unpadded (16 chars) | `server/coord/ssh.go:58-62` |
| Assertion `jti` | 18 CSPRNG bytes, base64url unpadded (24 chars) | `server/coord/gate.go:220-228` |
| Session / registration tokens | CSPRNG, base64url unpadded; stored as hex SHA-256 | `server/auth/auth.go:119-130` |
| WireGuard public key | 32 bytes; standard base64 (padded) in JSON | `core/model/model.go:484` |
| ML-KEM-768 encapsulation key | 1184 bytes; standard base64 in JSON | `core/model/model.go:466-467` |
| Versions | `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`); since v0.5.8 also ordered: a build after a release, `vX.Y.Z-N-g<hex>` with an optional `-dirty`; anything else (e.g. `dev`) is a non-release string | §9 |

Ids are opaque: a component MUST NOT parse them, and SHOULD accept any non-empty string.

## 7. Wire encoding conventions

All control-plane bodies are JSON as produced and consumed by Go `encoding/json`. A compatible
implementation MUST accept everything Go produces and SHOULD produce exactly what Go produces.

| Go type | JSON form |
|---|---|
| `[]byte` | standard base64 (RFC 4648 §4) **with** padding. On decode, padding is required and URL-safe characters are rejected (`\r`, `\n` are ignored). `nil` → `null`; empty non-nil → `""`. `null` decodes to nil. |
| `[][]byte` | array of base64 strings |
| `string` | UTF-8; Go escapes `<` `>` `&` as `\u003c` `\u003e` `\u0026`, U+2028/U+2029 as `\u2028`/`\u2029`, and replaces invalid UTF-8 with U+FFFD |
| `time.Time` | RFC 3339 with up to 9 fractional digits, trailing zeros removed (`2026-11-20T01:02:03.0000045Z`). The offset is whatever the producer's time carries: most coordinator times are UTC (`Z`), but some (e.g. `EnrollStartResponse.expires_at`) use the host's local zone, e.g. `+09:00`. Receivers MUST accept any offset. Zero time = `0001-01-01T00:00:00Z`. |
| `netip.Addr` | `10.96.0.5`, `fd00::5`, IPv4-mapped `::ffff:10.0.0.1`, zone `fe80::1%eth0`; zero value ↔ `""` |
| `netip.AddrPort` | `10.96.0.5:51820`, `[fd00::5]:51820`; zero ↔ `""` |
| `netip.Prefix` | `10.96.0.0/16`; zero ↔ `""` |
| `uint64`, `uint32`, `uint16`, `int` | JSON numbers; versions are `uint64` and may exceed 2^53 in principle (v0.5.8 node-map versions are about 1.8×10^12, since the live-state counter starts at Unix milliseconds, 03 §5.5; still below 2^53) |
| nil slice / map | `null` (not `[]`). Fields that the coordinator always initializes (e.g. NetMap `peers`, `inbound`, `dns`, `search_domains`) are `[]` when empty. |
| struct field order | declaration order (matters only for signed bytes: [01 §8.4](01-pki.md)) |

- `omitempty` omits `false`, `0`, `""`, nil/empty slices and maps; it never omits structs
  (`time.Time`, `netip.*`). `omitzero` omits a value equal to its zero value (or whose
  `IsZero()` is true): this is how optional `time.Time` and `netip.Addr` fields disappear.
  Field tables in each document state which applies.
- **Unknown fields are ignored** by every decoder on the wire. The only strict decoder in v0.5.8
  is the coordinator's named-policy JSON (host command input, `server/coord/policynames.go:204-213`).
  This is what lets a release add fields (`fingerprint`, `revoked_serials` in relay sync and
  `GateConfig`, `ssh_host_legacy`, `SSHHostResponse.fqdn`, …, in v0.5.7 the map's
  `mesh_ranges`, and in v0.5.8 `SyncRequest.caps`, `report_hash`, `need_kem` and `instance`,
  the peer fields `mlkem_static_sha256` and `instance`, the map's `relay_tickets`, and more in
  03, 07, 08 and 11) without breaking older peers. A compatible implementation MUST likewise
  ignore fields it does not know. Ignoring a field is not the same as not needing it: §9 lists
  the fields a v0.5.8 component refuses to work without.
- Duplicate keys: last wins (Go). Field-name matching on decode is case-insensitive in Go; senders
  MUST use the exact names given.
- Signed payloads (`SignedNetMap.payload`, `SignedTickets.payload`, release `manifest`) are JSON
  documents carried as base64 `[]byte`; verifiers MUST check the signature over the decoded bytes
  as received, never over a re-encoding.

## 8. Common HTTP conventions (coordinator)

### 8.1 Transport

- HTTPS only on `https://<control_host>` (port 443 by default); TLS and client certificates per
  [01 §5.1](01-pki.md). **TLS 1.3 only since v0.5.8** (up to v0.5.7: TLS 1.2 or later;
  `server/cmd/hyperspace/listen.go:51-56`): a client whose TLS stack offers only TLS 1.2 fails
  the handshake. HTTP/2 and HTTP/1.1; at most 32 concurrent streams per HTTP/2 connection,
  request headers at most 64 KiB (`listen.go:19-41`). Port 80 only redirects (301) and serves
  ACME HTTP-01.
- **Connection limits (new in v0.5.8;** `hyperspace serve -max-conns`, `-max-conns-per-client`,
  `server/cmd/hyperspace/listen.go:58-87`, `server/ratelimit/conn.go:24-89`**):** each public
  listener (443, and 80 in ACME mode) holds at most 1024 connections at once, and at most 64
  from one client, where a client is an IPv4 address or an IPv6 /64; an IPv6 /56 may hold
  twice that and an IPv6 /48 or an IPv4 /24 four times. A connection over a limit is closed as
  soon as it is accepted, before the TLS handshake; nothing is queued. Every node behind one
  NAT address counts against that address. TCP keep-alive probes start after 60 s of silence.
- The same listener presents two server certificates, chosen by SNI: the public certificate for
  `control_host` (browsers, enrollment, v0.2.x clients and relays) and the mesh TLS certificate
  for `hyperspace.<mesh_domain>` (clients and relays since v0.3.3, for everything except
  enrollment). Clients always connect to `control_host` and send `Host: <control_host>`; only
  the SNI and the trusted root differ ([01 §5.1](01-pki.md)).
- One listener and one Go `http.ServeMux` serve both the web UI and the node API
  (`server/web/web.go:124-195`).

### 8.2 Endpoint map

| Method + path | Auth | Spec |
|---|---|---|
| `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll` | none | [02](02-enrollment-and-web.md) |
| `GET /api/v1/root.pem` | none; returns the root as PEM, `Content-Type: application/x-pem-file` | [03](03-node-api.md) |
| `POST /api/v1/node/sync`, `/renew`, `/service-cert`, `/ssh-cert`, `/ssh-host-cert`, `/gate`, `/release`; `GET /api/v1/node/release/{version}/{platform}/{name}` | node mTLS ([01 §5.2](01-pki.md)) | [03](03-node-api.md), [09](09-ssh.md), [10](10-release-and-update.md), [11](11-zeropoint.md) |
| `POST /api/v1/relay/sync` | node mTLS, active relay only | [08](08-relay-coordinator.md) |
| `GET /device`, `GET /ssh-approve`, `GET /zp/authorize`, `GET /`, `GET /home`, `GET /register/{token}`, `POST /api/{register,login,keys,device,ssh,logout}/…` (v0.5.8 adds `POST /api/ssh/approve/begin`), `GET /static/{file}` | browser session / WebAuthn | [02](02-enrollment-and-web.md), [09](09-ssh.md), [11](11-zeropoint.md) |
| `GET /healthz` | none; `200`, body `ok\n`; **since v0.5.8** `503`, body `unhealthy\n`, when the store does not answer a read and the writer lock within 2 s or refuses commits, or the coordinator reports a problem of its own (`server/web/web.go:253-278`) | — |

Paths and methods are matched by Go 1.22+ `ServeMux` patterns: a `GET` pattern also matches
`HEAD`; an existing path with the wrong method gets **405** (`Allow` header, plain-text body
`Method Not Allowed\n`); an unknown path gets **404** (plain text `404 page not found\n`);
non-canonical paths (e.g. `//`, `/./`) get a 301 to the cleaned path. Clients MUST NOT expect JSON
bodies on 404/405.

### 8.3 Requests

- Node API requests: method `POST` (except the two `GET`s above), body JSON. Clients send
  `Content-Type: application/json`; the node API does not check it. Endpoints with no request
  fields accept `{}` (v0.5.8 clients send `{}`).
- **Body limit (node API):** the coordinator reads at most `MaxRequestBody` = 1 MiB (1048576
  bytes) (`core/api/api.go:47`, `server/coord/nodeapi.go:58-90`). Longer bodies are silently
  truncated and then fail to parse → 400 `malformed request`. **New in v0.5.8:** the body has
  15 s to arrive; one that does not is answered as malformed (400).
- **Body limit (web JSON API):** 64 KiB, exceeding it → 413 `{"error":"request too large"}`;
  since v0.5.8 the body has 15 s to arrive, else 408 `{"error":"the request did not arrive in
  time"}`. These endpoints also require `Origin` = `https://<control_host>` exactly and a
  `Content-Type` starting with `application/json`, else 403 `{"error":"cross-origin or non-JSON
  request refused"}` (`server/web/web.go:38-42,407-451`).
- **`enroll/start` and `Origin` (new in v0.5.8):** a start request that carries an `Origin`
  header other than `https://<control_host>` is refused with 403 `{"error":"enrollment can't be
  started from another site's page"}`, before the rate limit (`server/coord/nodeapi.go:98-106`).
  Native clients send no `Origin` and are not affected.
- No custom request headers, no API version header, no auth header: node authentication is the
  TLS client certificate only. `User-Agent` is Go's default.

### 8.4 Responses

- JSON responses: `Content-Type: application/json`, body = Go `json.Encoder` output, i.e. the
  JSON value followed by a single `\n` (`server/coord/nodeapi.go:48-52`).
- **Error body:** `{"error":"<human-readable message>"}` (`core/api/api.go:547-550`). Messages are
  informative, not stable identifiers; clients MUST branch on the status code only (the v0.5.8
  client and relay show the message to the user). If the body is missing or not JSON, clients
  use the HTTP status text (`client/control/control.go:202-207`).
- Headers on **every** coordinator response (`server/web/web.go:237-250`; the only exception,
  new in v0.5.8, is `Cache-Control: public, max-age=31536000, immutable` on a static asset
  requested under its content-hashed name, `server/web/static.go:71-89`):
  `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
  `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy: publickey-credentials-get=(self), publickey-credentials-create=(self)`,
  and `Strict-Transport-Security: max-age=63072000` when the origin is `https://`.
- **Status codes used by the node API** (exact per-endpoint lists in each document):

| Code | Meaning on the node API |
|---|---|
| 200 | success, JSON body |
| 202 | enrollment still pending; body is an error JSON (`waiting for approval`) — clients MUST treat 202 as "poll again", not as success |
| 204 | long-poll ended with no change (sync, relay sync); empty body. Since v0.5.7 a sync also ends this way when the versions that passed changed nothing in the caller's map ([03](03-node-api.md)) |
| 400 | malformed JSON or invalid field |
| 401 | node certificate missing, not chaining to the root, not a certificate the coordinator has on record for that node, or the node deleted: **since v0.5.8 a certificate the coordinator will never accept** ([01 §5.2](01-pki.md)). v0.5.8 client, on a sync: fails closed ([04](04-netmap-and-policy.md)) and keeps asking: at once, once, if its state holds another certificate than the one refused, otherwise after 30 s doubling to 15 min (`client/daemon/sync.go:31-34,278-301`). v0.5.7 client: ended its sync loop, failed closed and asked the user to re-enroll (up to v0.5.6 it removed all peers, the routes to them went with them, and its DNS stub kept the names it had). v0.5.7 and v0.5.8 relay, on a relay sync: tries once more on a new connection before reporting the error ([08](08-relay-coordinator.md)) |
| 403 | refused by policy or state (inactive node, wrong tranche for the endpoint, enrollment denied, a renewal refused, `enroll/start` from another site's page, …) |
| 404 | release file not found |
| 409 | renew first ([01 §5.2](01-pki.md)): the certificate's identity (owner or tranche) differs from the store, or (**new in v0.5.8**) the certificate is good for renewing only — expired by up to 30 days, superseded, retired, or another recorded certificate of the node — and the endpoint is not renew: body `{"error":"this node certificate is expired or superseded; renew the node certificate"}`. Clients since v0.2 answer 409 by renewing |
| 410 | enrollment code unknown or expired |
| 421 | only with `hyperspace serve -node-api-mesh-only`: a node endpoint (`/api/v1/node/…`, `/api/v1/relay/sync`) reached without SNI `hyperspace.<mesh_domain>`; body `{"error":"the node API is served only under the mesh certificate (hyperspace.<mesh_domain>); update this client"}` (`server/coord/meshtls.go:93-109`). Checked before node authentication. |
| 428 | SSH certificate needs a security-key touch; body carries the approval URL ([09](09-ssh.md)). **New in v0.5.8:** a sync whose `report_hash` names no report on record (`api.SyncReportNeeded`): send the report in full ([03](03-node-api.md)) |
| 429 | rate limited, with `Retry-After: <seconds>` (the wait, rounded up) and body `{"error":"too many requests; try again in <n>s"}`. **Since v0.5.7 every node call has a limit per node id,** taken after node authentication and before the request body is read: sync, renew, service-cert, ssh-cert, ssh-host-cert, gate, release, the release-file `GET` and relay/sync; enroll/start has one per client address (`server/coord/limits.go:43-66`, `server/coord/nodeapi.go:34-46,107-109,150-157`; the values are in [03](03-node-api.md)). The limits on sync, gate, release and the release file are new in v0.5.7; relay/sync has had one since v0.5.6. Two 429s have other bodies: a sync ended by a newer sync from the same node (`Retry-After: 1`, `{"error":"replaced by a newer sync from this node"}`, new in v0.5.7, `server/coord/nodeapi.go:217-220`; [03](03-node-api.md)), and renew while the node certificate is not yet due ([01 §9](01-pki.md)). Up to v0.5.6 a sync was never answered 429. Still held back rather than refused: the maps sent to one node, and a node's changes to its own report ([03](03-node-api.md)). Clients SHOULD wait at least `Retry-After`; v0.5.8 clients and relays don't read it: the client's sync loop treats a 429 like any other failure (it retries after 1 s, doubling to 1 min, `client/daemon/sync.go:24-29,190-193,302-304`), and other calls are retried on their normal schedule. |
| 500 | internal error |
| 503 | a signing key the endpoint needs does not exist yet (route key, ticket key); `enroll/start` while the pending table holds only approved requests (02 §3.5, new in v0.4.1), with `Retry-After`; `/healthz` of an unhealthy coordinator (§8.2, new in v0.5.8) |

### 8.5 Timeouts and long polling

| Parameter | Value | Bound by | Source |
|---|---|---|---|
| Long-poll hold (sync, relay sync) | 55 s (`DefaultLongPoll`), then 204 | coordinator | `core/api/api.go:48`, `server/coord/coord.go:171` |
| Client total request timeout | 75 s (long poll + 20 s) | client, relay | `client/control/control.go:127-139`, `relay/coordclient/coordclient.go:109-114` |
| Client response-header timeout | 70 s (long poll + 15 s) | client, relay | same |
| Idle connection timeout | 90 s client; 2 min server | both | same; `server/cmd/hyperspace/listen.go:37-41` |
| Server read-header timeout | 10 s (port 80: 5 s, and 10 s for the whole request and the answer) | coordinator | `server/cmd/hyperspace/listen.go:37-49` |
| Request body arrival (new in v0.5.8) | 15 s, node API and web JSON API (§8.3) | coordinator | `server/coord/nodeapi.go:58-90`, `server/web/web.go:38-42` |
| Client response body read limit | v0.5.8 client: 64 MiB, a longer answer is an error, not cut (v0.5.7: 4 MiB, cut); 1 MiB for an SSH certificate; relay: 4 MiB | client, relay | `client/control/control.go:54-58,153-165,418`, `relay/coordclient/coordclient.go:141` |

A coordinator MUST answer a long poll within 55 s ± a few seconds so that clients (70 s header
timeout, every release since v0.2.x) do not abort; a client MUST allow at least 60 s. A v0.5.8
client takes a 204 that comes back within 5 s as a failure and waits before the next sync
([03](03-node-api.md)). Retry/backoff rules per endpoint are in [03](03-node-api.md) and
[08](08-relay-coordinator.md).

## 9. Versioning

- **API path version:** all node-facing endpoints live under `/api/v1/`. There is no version
  negotiation header. `api.ProtocolVersion = 1` exists in `core/api/api.go:46` but is never sent.
- **Signing contexts** carry their own versions (`subspace-enroll-v1`, `subspace-netmap-v1`,
  `subspace-zeropoint-assertion-v1`, `subspace-pq-psk-v1`); see [01 §8.5](01-pki.md).
- **Software versions:** each binary reports `core.Version`, set at link time; release builds are
  `vX.Y.Z`, others (e.g. `dev`) are non-release (`core/core.go:10-12`). Clients send it as
  `client_version` in `EnrollStart` and every `SyncRequest`; relays send it in enrollment (with
  `datapath` `relay`) and `RelaySyncRequest.version`.
- **Version sanitizing (coordinator):** a reported version is kept only if, lower-cased, it is
  1–64 bytes of `a-z 0-9 . - + _` (`server/coord/enroll.go:97-116`). At enrollment anything else
  (when non-empty) is refused with 400 `bad client version`; on sync and relay sync it is
  recorded as `""` (unknown); what the version gates do with an unknown version is in the table
  below (`server/coord/nodeapi.go:374`, `server/coord/relay.go:258`).
- **Version comparison** (`core/release/release.go:160-249`). **Changed in v0.5.8.** `Order`
  places *builds*: `vX.Y.Z`, and `vX.Y.Z-N-g<4–40 hex digits>` (a build N commits after
  `vX.Y.Z`, as `git describe` prints it), either optionally followed by `-dirty`; each number
  has 1–9 digits. Builds compare by X, Y, Z, then N (a release has N = 0), then `-dirty` after
  the same build without it; so `v0.5.7 < v0.5.7-3-gabc1234 < v0.5.7-3-gabc1234-dirty < v0.5.8`.
  Anything else (`dev`, a bare hash) cannot be ordered: `Order` reports an error, and `Compare`,
  for callers that cannot handle one, sorts it below every build and equal to another such
  string. Up to v0.5.7 only `vX.Y.Z` was ordered and every other string sorted below every
  release. What `subspace update` does with this is in [10](10-release-and-update.md).
- **Feature selection by peer version:** the coordinator copies each peer's last reported
  `client_version` into `Peer.client_version` (empty if the peer has not synced since the
  coordinator started, and, since v0.5.8, in an entry trimmed to keys and mesh addresses,
  [04](04-netmap-and-policy.md)). **Changed in v0.5.8:** the client gates **one** behavior on
  it, with the cut-off `v0.5.8`, and the gate that v0.5.7 had (`v0.3.0`, below) is gone. Other
  gates gone before: the coordinator's gate on SSH principals (**removed in v0.5.7**, below),
  and the client's gate that chose the v1 PQ exchange for a peer on a release below `v0.2.0`
  (**removed in v0.5.5** with that exchange; [06](06-pq-psk.md) §10). The v0.5.8 gate counts a
  peer as new only when its version is exactly a release `vX.Y.Z` (no build suffix) at least
  the cut-off; an empty, unknown, `dev` or build version gets the old forms
  (`peerSince`, `client/daemon/apply.go:94-105`):

  | Who decides | Cut-off | Behavior for a release ≥ cut-off | Behavior otherwise (a lower release, not a `vX.Y.Z` release, empty) | Where |
  |---|---|---|---|---|
  | client, per peer | `v0.5.8` | sends its PQ Init and response in two fragments of 1200 bytes ([06](06-pq-psk.md)); sends Punch2 hole-punch probes and answers the old Punch only from peers not known to be on v0.5.8 ([07](07-relay-protocol.md)) | three fragments of 1100 bytes; the old Punch probes | `client/daemon/apply.go:334-348` |

  The client also reads the version for one more thing (new in v0.5.8): a peer whose
  `client_version` in the map changes from one non-empty value to another is taken to have
  started over, and is re-keyed at once ([06](06-pq-psk.md); `client/daemon/apply.go:305-327`).

  **Removed in v0.5.8: the client's `v0.3.0` gate.** Up to v0.5.7 a node sent authenticated PQ
  Inits to a peer on a release at least `v0.3.0` and, since v0.5.4, to a peer whose version was
  not a release, and unauthenticated Inits to a peer on an older release; as responder it
  accepted either kind except, from a peer at or past the cut-off, the unauthenticated one. A
  v0.5.8 node sends only authenticated Inits and **refuses every unauthenticated Init**
  (`client/pq/pq.go:95-109,1018-1031`; [06](06-pq-psk.md)). So a v0.5.8 node completes no PQ
  exchange with a client before v0.3.0 at all, whatever the map says of its version; see
  "Mixed deployments".

  **Removed in v0.5.7: the coordinator's SSH principal gate.** Coordinators v0.3.0 – v0.5.6
  compared an SSH target's reported version with the cut-off `v0.3.0` (constant
  `SSHBoundSince`): for a release at or above it, and for exactly `dev`, a user certificate
  carried only the target-bound principal `<login>@<target fqdn>`; for a lower release, for any
  other value that is not a release, for a target with no report since the coordinator started,
  and for a target reporting `ssh_host_legacy` while running no managed sshd, the plain
  `<login>` was added. A v0.5.7 coordinator reads no version when it issues a certificate:
  every user certificate carries `<login>@<target fqdn>` and nothing else
  (`server/coord/ssh.go:188-192`). The binding first shipped in v0.3.0, not v0.2.1 (upstream
  commit 5bdfc8d), so what a v0.5.7 coordinator's certificates no longer open are the managed
  sshds of clients before v0.3.0 and system sshds set up by a `subspace ssh setup-host` before
  v0.3.0 ([09](09-ssh.md) §3.1.1, §8).
- **Selected by what the other side sends.** These behaviors depend on a field the counterpart
  sends or omits, not on its version (the first three since v0.5.7, the rest new in v0.5.8):

  | Who decides | Field | Present | Absent | First sent by | Where |
  |---|---|---|---|---|---|
  | client and relay, at enrollment | `EnrollStartResponse.fingerprint` | shown to the user, compared with `--fingerprint` if given, and with the root and key about to be pinned | **refuses to enroll** (new in v0.5.7; up to v0.5.6: enrolled without the comparison) | coordinator v0.5.0 | `core/api/coordtls.go:69-101`; [02](02-enrollment-and-web.md) |
  | client, per map | `NetMap.mesh_ranges` | routes the ranges it accepts (canonical, private, no wider than a /8, at most 8) to the mesh interface until the tunnel goes down; leaves out of a peer's endpoints any address inside the ranges | no such routes: when the node fails closed only the routes to its peers remain | coordinator v0.5.7 | `client/daemon/daemon.go:671,755-790`, `client/daemon/apply.go:231-249`; [04](04-netmap-and-policy.md), [05](05-datapath.md) |
  | client, per host-certificate response | `SSHHostResponse.fqdn` | binds its sshd's principals to it | **no sshd is started or configured** (new in v0.5.7; v0.3.0 – v0.5.6: an sshd that matches the plain login) | coordinator v0.3.0 | `client/sshd/sshd.go:344,355-360`, `client/cmd/subspace/ssh.go:223-226`; [09](09-ssh.md) §4.3 |
  | coordinator, per sync | `SyncRequest.caps` holding `kem-hash` | the ML-KEM keys of peers the node was sent in the map it holds come as `mlkem_static_sha256` | every key in full | client v0.5.8 | `server/coord/nodeapi.go:177,332-335`; [03](03-node-api.md), [04](04-netmap-and-policy.md) |
  | client, per sync answer | response header `Subspace-Sync-Caps` holding `report-hash` | may send an unchanged report as `report_hash` | sends the report in full | coordinator v0.5.8 | `server/coord/nodeapi.go:168-170`, `core/api/api.go:160-184`; [03](03-node-api.md) |
  | coordinator, per pair of nodes | `SyncRequest.instance` from **both** nodes | a peer that may only answer is sent as node id, keys and mesh addresses only | the entry as v0.5.7 sent it (name, FQDN, tranche, endpoints, ports, version), unless `hyperspace serve -withhold-from-old-clients` | client v0.5.8 | `server/coord/netmap.go:143-149,186-207`; [04](04-netmap-and-policy.md) |
  | client, per peer | `Peer.instance` (sent only for peers the node may open connections to) | a changed token re-keys the peer at once | nothing (a change of `client_version` still counts, above) | coordinator v0.5.8, from client v0.5.8 | `client/daemon/apply.go:305-327`; [06](06-pq-psk.md) |
  | client, per map | `NetMap.relay_tickets`, relay `serves` | a ticket bundle per relay; a relay offered for a peer only if it serves the peer's tranche | the single legacy `tickets` bundle for every relay | coordinator v0.5.8 | [07](07-relay-protocol.md), [08](08-relay-coordinator.md) |
  | relay and node, per registration | `caps` holding `bind-check` | UDP bindings confirmed by BindCheck/BindAck | served as in v0.5.7 (unless the relay runs with `RELAY_REQUIRE_BIND_CHECK=true`) | client and relay v0.5.8 | [07](07-relay-protocol.md) |

  Clients before v0.5.7 ignore `mesh_ranges`, and clients and coordinators before v0.5.8 the
  fields of the v0.5.8 rows (§7).
- **Not version-gated** (wire changes that simply don't interoperate with older peers):
  relayproto frames are wire version 2 (`"SR\x02"`), which v0.2.x nodes and relays (`"SR\x01"`)
  drop and vice versa ([07](07-relay-protocol.md)); hole-punch probes are authenticated, so
  v0.5.8 nodes ignore v0.2.x probes ([07](07-relay-protocol.md)); enrolled clients and relays
  since v0.3.3 reach the coordinator only under the mesh TLS certificate ([01 §5.1](01-pki.md));
  **new in v0.5.8:** v0.5.8 nodes refuse unauthenticated PQ Inits (above), and the coordinator
  and enrolled v0.5.8 clients speak TLS 1.3 only (§8.1).
- **Mixed deployments.** Releases add control-plane data only as new JSON fields; old decoders
  ignore them and new decoders treat their absence as zero, except where the table above says a
  v0.5.8 component refuses to go on. Between versions:
  - *v0.5.8 coordinator, v0.5.7 clients and relays* (**new in v0.5.8**; the sibling Windows and
    Android clients built from the v0.5.7 contract are such clients): works, in any order of
    upgrade. What they meet:
    - **TLS 1.3 only.** Go-built clients and relays offer TLS 1.3 and are not affected. A
      client whose TLS stack cannot do TLS 1.3 cannot reach the coordinator at all, for
      enrollment or anything else (§8.1).
    - **409 where they got 401.** A certificate expired by up to 30 days, the previous one
      after its overlap, or one retired by a rename, demotion or transfer is answered 409, which
      clients since v0.2 answer by renewing; the renewal succeeds ([01](01-pki.md) §5.2, §9). So
      a v0.5.7 node that was off for up to 30 days after its certificate's end comes back by
      itself, and a renamed node gets 409 on its next sync instead of 200. A renewal asked again
      with the same certificate returns the same chain. A v0.5.7 client that does get 401 (a
      certificate the coordinator never accepts) still ends its sync loop until it restarts.
    - **Connection limits** of §8.1: every node holds at least one connection, so more than 64
      nodes behind one NAT address (or 256 in one IPv4 /24) get connections closed on arrival.
    - Peers' ML-KEM keys always in full, and full entries for every reply-only peer they get or
      appear in (unless `-withhold-from-old-clients`: then a v0.5.7 node that may only answer a
      peer can be without a tunnel to it for minutes after either restarts,
      [04](04-netmap-and-policy.md)). Maps are paced per node and resent at most once a minute
      to a node that says it lacks one ([03](03-node-api.md)).
  - *v0.5.8 client, v0.5.7 coordinator*: works. No `Subspace-Sync-Caps` header, so the client
    sends its report in full; keys come in full; no `instance` reaches peers, so a restarted node
    is not re-keyed at once by its peers; legacy `tickets` only. The coordinator accepts only
    the certificate it issued last: the v0.5.8 client renews one renewal at a time and holds its
    syncs while a renewal is under way so as not to be refused, and answers a 401 by asking again
    rather than stopping. Rolling the coordinator back from v0.5.8 needs a backup from before the
    upgrade: a v0.5.7 coordinator refuses a store written by v0.5.8 and cannot open a v0.5.8
    backup ([13](13-coordinator-internals.md)).
  - *v0.5.8 and v0.5.7 nodes and relays*: interoperate. A v0.5.8 node sends a v0.5.7 peer the
    three-fragment PQ messages and the old Punch probes, and takes either form from it; a v0.5.7
    node sends no `instance`, so its pairs keep the full map entries and it starts its PQ
    exchanges itself, as before. A v0.5.7 peer holding the lower WireGuard key still sends its
    rotations through whichever path answered last ([06](06-pq-psk.md)). A v0.5.8 relay serves
    v0.5.7 nodes without `bind-check` unless `RELAY_REQUIRE_BIND_CHECK=true`, which leaves them
    the TLS stream only ([07](07-relay-protocol.md)).
  - *v0.5.8 nodes and clients before v0.3.0 (v0.2.x, v0.1.x):* **no traffic** (**changed in
    v0.5.8** for v0.2.x). Those clients send and answer only unauthenticated PQ Inits, which a
    v0.5.8 node refuses, and cannot answer its authenticated ones, so the pair never has a PSK
    and no WireGuard handshake between them completes. Up to v0.5.7 a node still ran the
    unauthenticated exchange with a v0.2.x peer once its map showed that peer's version.

  The items below compare earlier releases; where they name v0.5.7 they hold for v0.5.8 as well,
  except as said above.
  - *v0.5.7 coordinator, v0.2.x clients and relays:* works, except SSH into them. They reach
    the node API under the public certificate (SNI `control_host`), which the coordinator still
    serves unless it runs with `-node-api-mesh-only`; with that flag every v0.2.x sync and relay
    sync gets 421, which v0.2.x software treats as a transient error and retries forever (no
    re-enrollment prompt). They ignore `fingerprint`, every `revoked_serials` list, the SSH host
    `fqdn` and `mesh_ranges`; their own service certificates are still subject to the list at
    zeropoint, which v0.5.7 does not change. **Changed in v0.5.7:** their sshds expect the plain login, which no
    certificate carries any more, so `subspace ssh` to them is refused ([09](09-ssh.md) §8).
  - *v0.2.x coordinator, v0.5.7 clients or relays:* does **not** work. **Changed in v0.5.7:**
    enrollment already fails, because a v0.2.x coordinator sends no `fingerprint` (up to v0.5.6
    it succeeded, with no fingerprint shown or checked). A node or relay enrolled earlier does
    not work either: a v0.2.x coordinator has no mesh TLS certificate, so every TLS connection
    the node or relay makes to it (SNI `hyperspace.<mesh_domain>`, pinned root only) fails
    verification; the node never gets a 401, retries with backoff, and fails closed when its
    map lease expires (24 h). Upgrade the coordinator first, and do not publish a v0.5.7 client
    release on a v0.2.x coordinator ([10 §6](10-release-and-update.md)).
  - *v0.2.x and v0.5.7 nodes and relays:* relayed paths work only between a node and a relay of
    the same generation (relayproto v1 vs v2); hole punching does not work between generations.
    Direct WireGuard paths to reachable endpoints, and the PQ exchange (unauthenticated Init),
    keep working between v0.2.x and v0.5.7 peers, the PQ exchange only while the v0.5.7 node's
    map shows the v0.2.x peer's version ([06](06-pq-psk.md) §7.2). **Not with v0.5.8:** see
    "v0.5.8 nodes and clients before v0.3.0" above.
  - *v0.1.x clients and v0.5.7 nodes:* **no traffic** (**changed in v0.5.5**). A client before
    v0.2.0 speaks only the v1 PQ exchange, which v0.5.5 removed, so the pair never has a PSK
    and no WireGuard handshake between them completes; the old client must be updated. Up to
    v0.5.4 a node spoke v1 with such a peer once its map showed the peer's version. The
    coordinator treats such a client like any other node; since v0.5.7 that includes issuing no
    plain-login SSH certificate for it ([06](06-pq-psk.md) §10.2, [09](09-ssh.md) §8).
  - *v0.5.7 and v0.5.4 – v0.5.6 nodes:* interoperate without limits; toward every client from
    v0.2.0 on, v0.5.7 sends and accepts on the wire what v0.5.4 does. What v0.5.7 changes
    between nodes is timing and choice, not messages: when it retries the PQ exchange and where
    it sends a retry ([06](06-pq-psk.md)), which of a peer's endpoints it uses
    ([04](04-netmap-and-policy.md)), and which relay it tries ([07](07-relay-protocol.md)).
  - *v0.5.7 components with components of other kinds on v0.5.6 or earlier* (**new in
    v0.5.7**): with a coordinator on v0.5.0 or later any mix works and no order of upgrade is
    required, with these differences.
    - *v0.5.7 coordinator, clients up to v0.5.6.* The clients ignore `mesh_ranges`, so they fail
      closed as their own version does. They are sent fewer maps: a long-poll that would have
      returned an unchanged map ends 204. They can be sent a map with the version they hold, and
      a v0.5.6 client accepts it, because its test is on `issued` (§3). A node's second
      concurrent sync ends its first with 429, and sync, gate, release and release-file calls
      over the new limits get 429; a v0.5.6 client's sync loop takes a 429 as any other failure
      and retries with backoff ([03](03-node-api.md)). SSH logins to a target whose sshd expects
      the plain login are refused by that sshd ([09](09-ssh.md) §8).
    - *v0.5.7 client, coordinator v0.5.0 – v0.5.6.* Works. The maps have no `mesh_ranges`, so the
      client adds no routes for the mesh ranges, and of what failing closed keeps, the routes to
      its peers are all there is ([04](04-netmap-and-policy.md), [05](05-datapath.md)).
    - *v0.5.7 client or relay, v0.2.x coordinator.* Cannot enroll: such a coordinator
      sends no `fingerprint` ([02](02-enrollment-and-web.md)). A node or relay enrolled earlier
      is not affected by that check.
    - *Relays and coordinators.* Nothing differs in the messages. A relay up to v0.5.6 keeps the
      connection it opened with its old certificate, and a coordinator that accepts only the
      certificate it issued last answers 401 to every relay sync after the relay's first
      renewal, until the relay process restarts or the connection is replaced; a v0.5.7 relay
      opens new connections after a renewal ([08](08-relay-coordinator.md)). A v0.5.8
      coordinator accepts the previous certificate until the new one is first used, so such a
      relay goes on until that old certificate expires; from then on every relay sync on that
      connection is answered 409, and the renewal it makes in reply returns the chain it already
      holds ([01](01-pki.md) §5.1).
    - *v0.5.7 nodes and relays with older nodes and relays.* Nothing on the wire differs; see
      the item above.
  - *Components on v0.5.6 or later with components of other kinds on v0.5.5 or earlier*
    (since v0.5.6): every v0.5.6 change is made by one component alone and none changes a
    message. What an older counterpart can notice of one on v0.5.6 or later: from the
    coordinator, a relay can get 429, or 400 for its `day`, on relay sync
    ([08](08-relay-coordinator.md) §4.2); a node asking for an SSH certificate for a target
    it has no grant to or from gets the answer of a node that does not exist
    ([09](09-ssh.md) §4.1); a node's changed report can wait for a later sync
    ([03](03-node-api.md) §5.3); a peer's observation counts only at an address the observed
    node is known at ([04](04-netmap-and-policy.md) §6.2); and new maps arrive when a pinhole,
    a route's review date or a node's keys expire ([03](03-node-api.md) §5.5). A relay closes
    its oldest unfinished TLS handshake when 256 are open ([07](07-relay-protocol.md) §5.1). A
    Linux node keeps cut connections cut and answers for its mesh address only on the mesh
    interface ([04](04-netmap-and-policy.md) §13.1, §13.3).
  - *v0.5.7 and v0.3.0 – v0.5.3 nodes and relays:* interoperate. Two things differ between
    them: older nodes run the PQ exchange's tie-break and unknown-version rule as they were
    ([06](06-pq-psk.md) §7.2, §7.3), and older relays and clients stop on a relay frame whose
    counter is 2⁶⁴−1 ([07](07-relay-protocol.md) §3.12).
  Per-feature compatibility notes are in each document.

## 10. Differences from the design documents

- Reserved labels: code adds `hyperspace`, `subspace`, `zeropoint`, `localhost` to spec §0's list.
- docs/spec.md §0 says `hyperspace config set` may change deployment variables; v0.5.8 allows only
  `relay_domain` after init.
- docs/spec.md §3c/§6 describe a ULA IPv6 range per tranche; v0.5.8 assigns no IPv6 mesh addresses.
- docs/spec.md §6 puts the owner and tranche in certificate extensions; v0.5.8 puts them in
  subject `OU` attributes ([01 §3.4](01-pki.md)). Its "coordinator-pushed denylist" now exists
  as `revoked_serials` and is enforced by relays, zeropoint and (for relay certificates) clients,
  not by the coordinator's own TLS listener ([01 §7](01-pki.md)).
- docs/spec.md §5 describes the coordinator fingerprint as "SHA-256 over the mesh root and
  coordinator identity key, 128 bits"; the code also hashes a context string and length prefixes
  ([01 §8.6](01-pki.md)).
- docs/spec.md §10 ("v0.5.8: what the round-4 fixes changed") says "Every wire change is
  optional and negotiated, so v0.5.7 nodes, relays and coordinators … keep working". Two v0.5.8
  changes are not negotiated: the coordinator listener and enrolled clients require TLS 1.3
  (§8.1), and v0.5.8 nodes refuse unauthenticated PQ Inits, which ends the PQ exchange with
  v0.2.x clients (§9). Neither affects a Go-built v0.5.7 component; the first affects any
  client whose TLS stack lacks TLS 1.3.

## 11. Open questions

1. `EnrollStartResponse.expires_at` and some other timestamps are encoded in the coordinator
   host's local time zone; whether any client depends on `Z` is unverified (v0.5.8 Go clients do not).
2. `ProtocolVersion` is unused; how a future v2 API will be negotiated is undefined.
3. The coordinator answers v0.2.x clients under the public certificate until an operator sets
   `-node-api-mesh-only`, and keeps full entries for reply-only peers until it is started with
   `-withhold-from-old-clients`. Since v0.5.8 `hyperspace node list` shows each node's last
   reported client version (`-` for a node not heard from since the coordinator started), which
   is what an operator has to go by; nothing tells them when the last old node is gone.
