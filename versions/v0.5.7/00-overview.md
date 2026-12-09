<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 00 — Overview, conventions and common rules (subspace v0.5.7)

This is the entry point of the subspace v0.5.7 interface contract. It defines the components,
the trust model, the key inventory, deployment variables and naming rules, identifier formats,
wire-encoding conventions, common HTTP behavior and versioning. Everything else builds on it.

## 1. Scope and conventions

- **Release:** v0.5.7 (source commit a622154). Source paths cited as `path/file.go:LINE` are
  relative to that tree. The previous contract is v0.5.6 (commit 8f16cec). The releases
  v0.3.0–v0.3.2 have no contract (the one before v0.3.3 is v0.2.1, commit 0193685); statements
  about "v0.3.0+" peers come from the version cut-off compiled into v0.5.7 and from the one
  v0.5.6 still had (§9). Where the code and `docs/spec.md` / `docs/relay.md` disagree, the
  documents describe the code and say so.
- **RFC 2119** keywords (MUST, MUST NOT, SHOULD, MAY) are normative, and each names the component
  it binds: *client* (`subspace`), *coordinator* (`hyperspace`), *relay* (`relay`), *zeropoint*.
- Sections marked **(informative)** describe how v0.5.7 happens to work and are not needed for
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

**New in v0.5.7.** Unlike v0.5.6, this release changes what one component sees of another.
Each item is specified in the chapter named; this list only says where to look.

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
| client/relay/zeropoint-host → coordinator | HTTPS, JSON, long-poll; enrollment under the public certificate; everything else, for v0.5.7 nodes and relays, under the mesh TLS certificate (SNI) | [01 §5.1](01-pki.md), [02](02-enrollment-and-web.md), [03](03-node-api.md), [08](08-relay-coordinator.md) |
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
  v0.5.7 client also discards a verified map issued before the one it holds ([01 §8.1](01-pki.md)).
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
  gave an expected one and the coordinator shows another (`core/api/coordtls.go:66-98`;
  [02](02-enrollment-and-web.md)). Up to v0.5.6 a response without a fingerprint switched both
  the display and the comparison off. v0.5.7 clients still do not verify the returned
  certificate chain against the returned root (`client/daemon/daemon.go:1050-1058`); a mismatch
  shows up only as failing TLS afterwards.
- Data other than NetMaps (certificates, SSH material, `GateConfig`, relay configuration) is
  trusted because it arrived over TLS authenticated by the pinned mesh root (by public roots
  for v0.2.x clients and relays, see §9).

## 4. Key inventory

| Key / secret | Algorithm | Generated by | Held by | Public part distributed via | Verified / used by |
|---|---|---|---|---|---|
| KEK | AES-256 (32 bytes, hex file) | `hyperspace init` | coordinator host file (mode 0400); escrowed by host tooling | — | coordinator (seals all private keys, [01 §4](01-pki.md)) |
| Root CA key | ECDSA P-256 | coordinator, init | coordinator (sealed; unsealed only to sign intermediates and the coordinator mesh TLS certificate) | root cert: `EnrollResult.root_ca`, `GET /api/v1/root.pem`, `GateConfig.mesh_root` | clients, relays, zeropoint, coordinator |
| Coordinator mesh TLS key | ECDSA P-256 | coordinator, at every start and at each reissue (≤ 10 days left) | coordinator **memory only** (never stored) | its certificate (`hyperspace.<mesh_domain>`, chain `[leaf]`) in the TLS handshake | v0.5.7 clients and relays ([01 §3.8](01-pki.md)) |
| Tranche intermediate keys (incl. relay) | ECDSA P-256 | coordinator, per tranche, rotated | coordinator (online) | in every issued chain | all verifiers |
| Coordinator identity key | Ed25519 | coordinator, init | coordinator | `EnrollResult.coordinator_key`; covered by the coordinator fingerprint | clients (NetMap) |
| Relay ticket key | Ed25519 | coordinator (init / migration) | coordinator | `RelaySyncResponse.ticket_key` | relays |
| Route-assertion key | Ed25519 | coordinator (init / migration) | coordinator | `GateConfig.assertion_key` | zeropoint |
| SSH user CA, SSH host CA (per non-relay tranche) | Ed25519 | coordinator, with tranche | coordinator | SSH responses ([09](09-ssh.md)) | sshd (`TrustedUserCAKeys`), ssh (`@cert-authority`) |
| Node identity key | ECDSA P-256 | client / relay | node state | `EnrollStart.identity_key` → node cert | coordinator, relays (mTLS); enrollment PoP |
| Node WireGuard static key | X25519 | client | node state | `EnrollStart.wg_pubkey` → NetMap peers | peers; relays (ticket subjects); also the X25519 static-static input of the punch and PQ-Init MAC keys (below) |
| Node ML-KEM-768 static key | ML-KEM-768 (stored as seed) | client | node state | `EnrollStart.mlkem_static_pubkey` (1184 bytes) → NetMap peers | peers (PQ PSK exchange, [06](06-pq-psk.md)) |
| Relay throwaway WG / ML-KEM keys | X25519 / ML-KEM-768 | relay at enrollment | discarded | `EnrollStart` | none (format requirement only) |
| Service certificate keys | ECDSA (v0.5.7 client: P-256) or Ed25519 | client on request | the requesting process | service cert | zeropoint, mesh TLS clients |
| Relay registration MAC key | 32 random bytes | relay, per registration | relay + node | `RelayRegistered.key` over TLS | relay and node (counters and MACs on UDP frames in both directions, [07](07-relay-protocol.md)) |
| Punch MAC key, PQ-Init MAC key | 32 bytes, HKDF-SHA256 over X25519(own WG static, peer WG static), salt = both WG public keys sorted, info `subspace-punch` / `subspace-pq-init-auth` | each node, per peer | both peers | never | peers (hole-punch probes, [07](07-relay-protocol.md); authenticated PQ Inits with v0.3.0+ peers, [06](06-pq-psk.md)) |
| PQ PSKs | 32 bytes | per peer pair, derived | both peers | never | WireGuard PSK slot |
| SSH ephemeral user key | Ed25519 | `subspace ssh` per login | client process | `SSHCertRequest.public_key` | sshd via user cert |
| Managed sshd host key | Ed25519 | client | node | `SSHHostRequest.public_key` | ssh via host cert |
| WebAuthn credentials | ES256 (COSE −7) or EdDSA (COSE −8) | user's authenticator | authenticator | registration ceremony | coordinator |
| Release signing keys | Ed25519 + ML-DSA-65 | release operator (KMS) | outside the mesh | compiled into clients | clients (both MUST verify) |
| ACME account keys | ECDSA P-256 | coordinator, zeropoint | their data dirs | ACME server | ACME server |
| Session, registration, device codes | random tokens | coordinator | coordinator (hashed where stored) | browser / client | coordinator ([02](02-enrollment-and-web.md)) |

Signing contexts for every signature are listed in [01 §8.5](01-pki.md).

## 5. Deployment variables and naming rules

### 5.1 Deployment variables

Set at `hyperspace init` and stored in the coordinator's store (`core/validate/validate.go:72-84`,
`server/cmd/hyperspace/main.go:109-131`). Only `relay_domain` can change after init
(`server/db/db.go:226-236`, `server/hostctl/relay.go:295-318`).

| Variable (JSON) | Init flag (default) | Meaning |
|---|---|---|
| `control_host` | `-control-host` (`hyperspace.teammirae.dev`) | public hostname of the coordinator (web UI, enrollment, node API); coordinator origin is `https://<control_host>` |
| `webauthn_rp_id` | `-rp-id` (= `control_host`) | WebAuthn relying-party ID |
| `mesh_domain` | `-mesh-domain` (`subspace.teammirae.dev`) | internal DNS suffix; root CA name constraint |
| `mesh_cidr` | `-mesh-cidr` (required, comma-separated) | mesh address space; since v0.5.7 sent to every node as the map's `mesh_ranges` (`server/coord/netmap.go:61`; [04](04-netmap-and-policy.md)) |
| `gate_domain` | `-gate-domain` (`zeropoint.teammirae.dev`) | public zone for zeropoint routes |
| `relay_domain` | `hyperspace config set relay_domain <d>` (unset) | zone for relay endpoint names; omitempty |

`Deployment.Check` (`core/validate/validate.go:86-137`) — the coordinator MUST refuse a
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
(`core/validate/validate.go:62-66`).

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

**Domain** (`core/validate/validate.go:43-60`): 1–253 bytes, no trailing dot, at least two
dot-separated labels, each of which passes Label **or** is a reserved label (so
`subspace.teammirae.dev` is valid).
**Interop note:** the reserved-label exemption is case-insensitive while Label is lowercase-only,
so e.g. `WWW.example.net` and `_zp.example.net` pass Domain.

**Usernames** (`core/model/model.go:76-90`): `^[a-z][a-z0-9._-]{0,31}$` (1–32 bytes; also a
valid SSH principal). Reserved service user: `svc-relay` (owns every relay; cannot sign in or
hold credentials, `server/db/db.go:128-130,191-196`).

**Relay endpoint host** (`core/validate/validate.go:139-156`): an IP literal, or a Domain that is
strictly under `relay_domain` (not equal to it). With `relay_domain` unset only IP literals are
accepted.

### 5.3 Address space

**MeshCIDR** (`core/validate/validate.go:158-188`): every prefix canonical (no host bits),
private (IPv4 RFC 1918 `10/8`, `172.16/12`, `192.168/16`; IPv6 ULA `fc00::/7`), not overlapping
`100.64.0.0/10`, not overlapping each other; **exactly one** IPv4 prefix and **at most one**
IPv6 prefix.

- Each tranche (except the relay tranche) has a canonical IPv4 `subnet4`; default: the first
  free /16 inside the IPv4 mesh prefix in ascending order (`server/db/db.go:831-865`).
- A node's `mesh_ip4` (at enrollment approval and at `hyperspace node demote`) is allocated
  **round robin** (`AllocIP4`, `server/coord/coord.go:332-375`): starting after the tranche's
  `last_ip4` (the address handed out last, stored in the tranche row), the next host address of
  the tranche subnet not used by any node, wrapping from the broadcast address to the first host
  address; network and broadcast addresses are skipped; subnets longer than /30 have no host
  addresses. On tranches without `last_ip4` (stores from v0.2.x) the search starts after the
  highest address in use in the subnet. A deleted node's address is therefore not reused until the
  subnet wraps around. (v0.2.1 handed out the lowest free address.)
- v0.5.7 assigns no IPv6 mesh addresses (`mesh_ip6` and `subnet6` are always absent), even if an
  IPv6 prefix is configured.
- Relays have no mesh address.

### 5.4 Mesh names

| Object | Name | Source |
|---|---|---|
| tranche zone | `<tranche>.<mesh_domain>` | `server/coord/coord.go:164` |
| node | `<node>.<tranche>.<mesh_domain>` | `server/coord/netmap.go:33-35` |
| relay identity | `<relay>.relay.<mesh_domain>` | same rule, tranche `relay` |
| service | `<service>.<node>.<tranche>.<mesh_domain>` | `server/coord/nodeapi.go:452` |
| coordinator (mesh TLS server name; SNI only, no DNS record) | `hyperspace.<mesh_domain>` | `core/api/coordtls.go:31-35` |
| route (public) | `<route host>.<gate_domain>` | `server/coord/gate.go:44` |
| relay endpoint (public) | `<anything>.<relay_domain>` or IP literal | §5.2 |

Node names are unique mesh-wide (all tranches), enforced at enrollment approval
(`server/coord/enroll.go:303-305`). The apexes `<mesh_domain>` and `<tranche>.<mesh_domain>`
never get records or certificates. `hyperspace.<mesh_domain>` gets a certificate (issued by the
root) but no DNS record: clients connect to `control_host` and only send this name as SNI.

### 5.5 Tranches

Tranche constraints (`core/model/model.go:257-318`): `level` 0–1000 (0 = most trusted); a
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
| Store ids: user, node, tranche, credential, key, pinhole, route, … | 16 CSPRNG bytes, RFC 4648 base32 **without padding**, lowercased: 26 chars of `[a-z2-7]`, e.g. `k5xq3m7c2vbn4yhz6wq2r3t4ua` | `server/db/db.go:203-209` |
| Singleton row ids | `policy`, `deployment`, `host` | `server/db/db.go:170,101,111` |
| Node id in certificates | subject `serialNumber` attribute = node store id | [01 §3.4](01-pki.md) |
| Certificate serial (text) | lowercase hex, no leading zeros | [01 §2](01-pki.md) |
| Device code | 32 CSPRNG bytes, base64url unpadded (43 chars) | `server/coord/enroll.go:195-197` |
| User code | 8 letters from `BCDFGHJKLMNPQRSTVWXZ`, hyphen after the 4th: `WDJB-MJHT`; input is normalized (trim, drop spaces, upper-case, insert hyphen if 8 chars without one) | `server/coord/enroll.go:76-91,133-139` |
| Coordinator fingerprint | 32 upper-case hex digits in eight groups of four joined by `-`, e.g. `3F9A-0C21-…` (39 chars). One typed by the operator (`--fingerprint`, v0.5.7) is compared by its hex digits alone, upper-cased, so other separators and lower case are accepted | [01 §8.6](01-pki.md), `core/api/coordtls.go:100-136` |
| SSH approval id | 12 CSPRNG bytes, base64url unpadded (16 chars) | `server/coord/ssh.go:57-61` |
| Assertion `jti` | 18 CSPRNG bytes, base64url unpadded (24 chars) | `server/coord/gate.go:137-145` |
| Session / registration tokens | CSPRNG, base64url unpadded; stored as hex SHA-256 | `server/auth/auth.go:82-93` |
| WireGuard public key | 32 bytes; standard base64 (padded) in JSON | `core/model/model.go:426` |
| ML-KEM-768 encapsulation key | 1184 bytes; standard base64 in JSON | `core/model/model.go:408-409` |
| Versions | `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`) or a non-release string such as `dev` | §9 |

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
| `uint64`, `uint32`, `uint16`, `int` | JSON numbers; versions are `uint64` and may exceed 2^53 in principle (v0.5.7 node-map versions are about 1.8×10^12, since the live-state counter starts at Unix milliseconds, 03 §5.5; still below 2^53) |
| nil slice / map | `null` (not `[]`). Fields that the coordinator always initializes (e.g. NetMap `peers`, `inbound`, `dns`, `search_domains`) are `[]` when empty. |
| struct field order | declaration order (matters only for signed bytes: [01 §8.4](01-pki.md)) |

- `omitempty` omits `false`, `0`, `""`, nil/empty slices and maps; it never omits structs
  (`time.Time`, `netip.*`). `omitzero` omits a value equal to its zero value (or whose
  `IsZero()` is true): this is how optional `time.Time` and `netip.Addr` fields disappear.
  Field tables in each document state which applies.
- **Unknown fields are ignored** by every decoder on the wire. The only strict decoder in v0.5.7
  is the coordinator's named-policy JSON (host command input, `server/coord/policynames.go:169-177`).
  This is what lets a release add fields (`fingerprint`, `revoked_serials` in relay sync and
  `GateConfig`, `ssh_host_legacy`, `SSHHostResponse.fqdn`, …, and in v0.5.7 the map's
  `mesh_ranges`) without breaking older peers. A compatible implementation MUST likewise ignore
  fields it does not know. Ignoring a field is not the same as not needing it: §9 lists the
  fields a v0.5.7 component refuses to work without.
- Duplicate keys: last wins (Go). Field-name matching on decode is case-insensitive in Go; senders
  MUST use the exact names given.
- Signed payloads (`SignedNetMap.payload`, `SignedTickets.payload`, release `manifest`) are JSON
  documents carried as base64 `[]byte`; verifiers MUST check the signature over the decoded bytes
  as received, never over a re-encoding.

## 8. Common HTTP conventions (coordinator)

### 8.1 Transport

- HTTPS only on `https://<control_host>` (port 443 by default); TLS and client certificates per
  [01 §5.1](01-pki.md). HTTP/2 and HTTP/1.1. Port 80 only redirects (301) and serves ACME HTTP-01.
- The same listener presents two server certificates, chosen by SNI: the public certificate for
  `control_host` (browsers, enrollment, v0.2.x clients and relays) and the mesh TLS certificate
  for `hyperspace.<mesh_domain>` (v0.5.7 clients and relays, for everything except enrollment).
  Clients always connect to `control_host` and send `Host: <control_host>`; only the SNI and
  the trusted root differ ([01 §5.1](01-pki.md)).
- One listener and one Go `http.ServeMux` serve both the web UI and the node API
  (`server/web/web.go:72-123`).

### 8.2 Endpoint map

| Method + path | Auth | Spec |
|---|---|---|
| `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll` | none | [02](02-enrollment-and-web.md) |
| `GET /api/v1/root.pem` | none; returns the root as PEM, `Content-Type: application/x-pem-file` | [03](03-node-api.md) |
| `POST /api/v1/node/sync`, `/renew`, `/service-cert`, `/ssh-cert`, `/ssh-host-cert`, `/gate`, `/release`; `GET /api/v1/node/release/{version}/{platform}/{name}` | node mTLS ([01 §5.2](01-pki.md)) | [03](03-node-api.md), [09](09-ssh.md), [10](10-release-and-update.md), [11](11-zeropoint.md) |
| `POST /api/v1/relay/sync` | node mTLS, active relay only | [08](08-relay-coordinator.md) |
| `GET /device`, `GET /ssh-approve`, `GET /zp/authorize`, `GET /`, `GET /home`, `GET /register/{token}`, `POST /api/{register,login,keys,device,ssh,logout}/…`, `GET /static/…` | browser session / WebAuthn | [02](02-enrollment-and-web.md), [09](09-ssh.md), [11](11-zeropoint.md) |
| `GET /healthz` | none; `200`, body `ok\n` | — |

Paths and methods are matched by Go 1.22+ `ServeMux` patterns: a `GET` pattern also matches
`HEAD`; an existing path with the wrong method gets **405** (`Allow` header, plain-text body
`Method Not Allowed\n`); an unknown path gets **404** (plain text `404 page not found\n`);
non-canonical paths (e.g. `//`, `/./`) get a 301 to the cleaned path. Clients MUST NOT expect JSON
bodies on 404/405.

### 8.3 Requests

- Node API requests: method `POST` (except the two `GET`s above), body JSON. Clients send
  `Content-Type: application/json`; the node API does not check it. Endpoints with no request
  fields accept `{}` (v0.5.7 clients send `{}`).
- **Body limit (node API):** the coordinator reads at most `MaxRequestBody` = 1 MiB (1048576
  bytes) (`core/api/api.go:45`, `server/coord/nodeapi.go:61-67`). Longer bodies are silently
  truncated and then fail to parse → 400 `malformed request`.
- **Body limit (web JSON API):** 64 KiB, exceeding it → 413 `{"error":"request too large"}`;
  these endpoints also require `Origin` = `https://<control_host>` exactly and a `Content-Type`
  starting with `application/json`, else 403 `{"error":"cross-origin or non-JSON request
  refused"}` (`server/web/web.go:39,325-360`).
- No custom request headers, no API version header, no auth header: node authentication is the
  TLS client certificate only. `User-Agent` is Go's default.

### 8.4 Responses

- JSON responses: `Content-Type: application/json`, body = Go `json.Encoder` output, i.e. the
  JSON value followed by a single `\n` (`server/coord/nodeapi.go:51-55`).
- **Error body:** `{"error":"<human-readable message>"}` (`core/api/api.go:379-382`). Messages are
  informative, not stable identifiers; clients MUST branch on the status code only (the v0.5.7
  client and relay show the message to the user). If the body is missing or not JSON, clients
  use the HTTP status text (`client/control/control.go:117-122`).
- Headers on **every** coordinator response (`server/web/web.go:168-181`):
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
| 401 | node certificate missing, invalid, revoked or node deleted; the client MUST stop using its identity. v0.5.7 client, on a sync: ends its sync loop, fails closed ([04](04-netmap-and-policy.md)) and asks the user to re-enroll (up to v0.5.6 it removed all peers, the routes to them went with them, and its DNS stub kept the names it had). v0.5.7 relay, on a relay sync: tries once more on a new connection before reporting the error ([08](08-relay-coordinator.md)) |
| 403 | refused by policy or state (inactive node, wrong tranche for the endpoint, enrollment denied, …) |
| 404 | release file not found |
| 409 | certificate identity (owner or tranche) differs from the store: renew first ([01 §5.2](01-pki.md)) |
| 410 | enrollment code unknown or expired |
| 421 | only with `hyperspace serve -node-api-mesh-only`: a node endpoint (`/api/v1/node/…`, `/api/v1/relay/sync`) reached without SNI `hyperspace.<mesh_domain>`; body `{"error":"the node API is served only under the mesh certificate (hyperspace.<mesh_domain>); update this client"}` (`server/coord/meshtls.go:93-109`). Checked before node authentication. |
| 428 | SSH certificate needs a security-key touch; body carries the approval URL ([09](09-ssh.md)) |
| 429 | rate limited, with `Retry-After: <seconds>` (the wait, rounded up) and body `{"error":"too many requests; try again in <n>s"}`. **Since v0.5.7 every node call has a limit per node id,** taken after node authentication and before the request body is read: sync, renew, service-cert, ssh-cert, ssh-host-cert, gate, release, the release-file `GET` and relay/sync; enroll/start has one per client address (`server/coord/limits.go:42-65,161-171`, `server/coord/nodeapi.go:37-49,76-78,161-168`; the values are in [03](03-node-api.md)). The limits on sync, gate, release and the release file are **new in v0.5.7**; relay/sync has had one since v0.5.6. Two 429s have other bodies: a sync ended by a newer sync from the same node (`Retry-After: 1`, `{"error":"replaced by a newer sync from this node"}`, **new in v0.5.7**, `server/coord/nodeapi.go:230-237`; [03](03-node-api.md)), and renew while the node certificate is not yet due ([01 §9](01-pki.md)). Up to v0.5.6 a sync was never answered 429. Still held back rather than refused: the maps sent to one node, and a node's changes to its own report ([03](03-node-api.md)). Clients SHOULD wait at least `Retry-After`; v0.5.7 clients and relays don't read it: the client's sync loop treats a 429 like any other failure (it retries after 1 s, doubling to 1 min, `client/daemon/daemon.go:469-475`), and other calls are retried on their normal schedule. |
| 500 | internal error |
| 503 | a signing key the endpoint needs does not exist yet (route key, ticket key); `enroll/start` while the pending table holds only approved requests (02 §3.5, new in v0.4.1), with `Retry-After` |

### 8.5 Timeouts and long polling

| Parameter | Value | Bound by | Source |
|---|---|---|---|
| Long-poll hold (sync, relay sync) | 55 s (`DefaultLongPoll`), then 204 | coordinator | `core/api/api.go:46`, `server/coord/coord.go:100` |
| Client total request timeout | 75 s (long poll + 20 s) | client, relay | `client/control/control.go:74-82`, `relay/coordclient/coordclient.go:104-108` |
| Client response-header timeout | 70 s (long poll + 15 s) | client, relay | same |
| Idle connection timeout | 90 s client; 2 min server | both | same; `server/cmd/hyperspace/main.go:327` |
| Server read-header timeout | 10 s | coordinator | `server/cmd/hyperspace/main.go:327` |
| Client response body read limit | 4 MiB (1 MiB for SSH cert) | client, relay | `client/control/control.go:107,211` |

A coordinator MUST answer a long poll within 55 s ± a few seconds so that v0.5.7 and v0.2.x clients (70 s
header timeout) do not abort; a client MUST allow at least 60 s. Retry/backoff rules per endpoint
are in [03](03-node-api.md) and [08](08-relay-coordinator.md).

## 9. Versioning

- **API path version:** all node-facing endpoints live under `/api/v1/`. There is no version
  negotiation header. `api.ProtocolVersion = 1` exists in `core/api/api.go:44` but is never sent.
- **Signing contexts** carry their own versions (`subspace-enroll-v1`, `subspace-netmap-v1`,
  `subspace-zeropoint-assertion-v1`, `subspace-pq-psk-v1`); see [01 §8.5](01-pki.md).
- **Software versions:** each binary reports `core.Version`, set at link time; release builds are
  `vX.Y.Z`, others (e.g. `dev`) are non-release (`core/core.go:10-12`). Clients send it as
  `client_version` in `EnrollStart` and every `SyncRequest`; relays send it in enrollment (with
  `datapath` `relay`) and `RelaySyncRequest.version`.
- **Version sanitizing (coordinator):** a reported version is kept only if, lower-cased, it is
  1–64 bytes of `a-z 0-9 . - + _` (`server/coord/enroll.go:96-115`). At enrollment anything else
  (when non-empty) is refused with 400 `bad client version`; on sync and relay sync it is
  recorded as `""` (unknown); what the one remaining version gate does with an unknown version
  is in the table below (`server/coord/nodeapi.go:195-196`, `server/coord/relay.go:243`).
- **Version comparison** (`core/release/release.go:145-182`): `vX.Y.Z` compares numerically
  field by field; a non-release string sorts below every release; two non-release strings compare
  equal.
- **Feature selection by peer version:** the coordinator copies each peer's last reported
  `client_version` into `Peer.client_version` (empty if the peer has not synced since the
  coordinator started). v0.5.7 gates **one** behavior on it, in the client. Two other gates are
  gone: the coordinator's gate on SSH principals (**removed in v0.5.7**, below), and the
  client's second gate, which chose the v1 PQ exchange for a peer on a release below `v0.2.0`
  (**removed in v0.5.5** with that exchange; [06](06-pq-psk.md) §10). A release `vX.Y.Z` at
  least the cut-off gets the current behavior and a lower release the older one. For a value
  that is **not** a `vX.Y.Z` release (empty = unknown, `dev`, any other string) the client gate
  has, since v0.5.4, kept the old form for peers the map positively shows on an old release and
  given every other peer the current one (up to v0.5.3 it treated every such value except
  exactly `dev` as older than every release):

  | Who decides | Cut-off | Behavior for a release ≥ cut-off | Behavior for a release < cut-off | Not a `vX.Y.Z` release (empty, `dev`, other) | Where |
  |---|---|---|---|---|---|
  | client, per peer | `v0.3.0` | sends authenticated PQ Inits (timestamped; clocks must agree within 2 min), and as responder refuses unauthenticated Inits from that peer | sends unauthenticated Inits; accepts either kind | **authenticated** (v0.3.0 – v0.5.3: unauthenticated, except `dev`) | `client/daemon/daemon.go:604,712-725`; [06](06-pq-psk.md) §7.2 |

  A consequence of the client gate: a v0.5.7 node completes no PQ exchange with a peer on
  v0.2.0 or v0.2.1 until its map shows that peer's version, and none at all with a pre-v0.3.0
  build that reports a non-release version ([06](06-pq-psk.md) §7.2). And nothing in the map
  makes a v0.5.7 node speak the v1 exchange: toward a peer shown on a release below `v0.2.0`
  this gate selects unauthenticated Inits of the one exchange there is, which a client of that
  age cannot answer, so the two have no PSK and exchange no traffic
  ([06](06-pq-psk.md) §10.2).

  **Removed in v0.5.7: the coordinator's SSH principal gate.** Coordinators v0.3.0 – v0.5.6
  compared an SSH target's reported version with the cut-off `v0.3.0` (constant
  `SSHBoundSince`): for a release at or above it, and for exactly `dev`, a user certificate
  carried only the target-bound principal `<login>@<target fqdn>`; for a lower release, for any
  other value that is not a release, for a target with no report since the coordinator started,
  and for a target reporting `ssh_host_legacy` while running no managed sshd, the plain
  `<login>` was added. A v0.5.7 coordinator reads no version when it issues a certificate:
  every user certificate carries `<login>@<target fqdn>` and nothing else
  (`server/coord/ssh.go:183-187`). The binding first shipped in v0.3.0, not v0.2.1 (upstream
  commit 5bdfc8d), so what a v0.5.7 coordinator's certificates no longer open are the managed
  sshds of clients before v0.3.0 and system sshds set up by a `subspace ssh setup-host` before
  v0.3.0 ([09](09-ssh.md) §3.1.1, §8).
- **Selected by what the other side sends (v0.5.7).** v0.5.7 adds no gate on a reported
  version. Three of its behaviors depend on a field the counterpart sends or omits:

  | Who decides | Field | Present | Absent | First sent by | Where |
  |---|---|---|---|---|---|
  | client and relay, at enrollment | `EnrollStartResponse.fingerprint` | shown to the user, compared with `--fingerprint` if given, and with the root and key about to be pinned | **refuses to enroll** (new in v0.5.7; up to v0.5.6: enrolled without the comparison) | coordinator v0.5.0 | `core/api/coordtls.go:66-98`; [02](02-enrollment-and-web.md) |
  | client, per map | `NetMap.mesh_ranges` | routes the ranges it accepts (canonical, private, no wider than a /8, at most 8) to the mesh interface until the tunnel goes down; leaves out of a peer's endpoints any address inside the ranges | no such routes: when the node fails closed only the routes to its peers remain | coordinator v0.5.7 | `client/daemon/daemon.go:565-570,592,676-710`; [04](04-netmap-and-policy.md), [05](05-datapath.md) |
  | client, per host-certificate response | `SSHHostResponse.fqdn` | binds its sshd's principals to it | **no sshd is started or configured** (new in v0.5.7; v0.3.0 – v0.5.6: an sshd that matches the plain login) | coordinator v0.3.0 | `client/sshd/sshd.go:261-263,288-294`, `client/cmd/subspace/ssh.go:221-224`; [09](09-ssh.md) §4.3 |

  Clients before v0.5.7 ignore `mesh_ranges` (§7).
- **Not version-gated** (wire changes that simply don't interoperate with v0.2.x): relayproto
  frames are wire version 2 (`"SR\x02"`), which v0.2.x nodes and relays (`"SR\x01"`) drop and
  vice versa ([07](07-relay-protocol.md)); hole-punch probes are authenticated, so v0.5.7 nodes
  ignore v0.2.x probes ([07](07-relay-protocol.md)); enrolled v0.5.7 clients and relays reach the
  coordinator only under the mesh TLS certificate ([01 §5.1](01-pki.md)).
- **Mixed deployments.** Releases add control-plane data only as new JSON fields; old decoders
  ignore them and new decoders treat their absence as zero, except where the table above says a
  v0.5.7 component refuses to go on. Between versions:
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
    map shows the v0.2.x peer's version ([06](06-pq-psk.md) §7.2).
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
      opens new connections after a renewal ([08](08-relay-coordinator.md)).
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
- docs/spec.md §0 says `hyperspace config set` may change deployment variables; v0.5.7 allows only
  `relay_domain` after init.
- docs/spec.md §3c/§6 describe a ULA IPv6 range per tranche; v0.5.7 assigns no IPv6 mesh addresses.
- docs/spec.md §6 puts the owner and tranche in certificate extensions; v0.5.7 puts them in
  subject `OU` attributes ([01 §3.4](01-pki.md)). Its "coordinator-pushed denylist" now exists
  as `revoked_serials` and is enforced by relays, zeropoint and (for relay certificates) clients,
  not by the coordinator's own TLS listener ([01 §7](01-pki.md)).
- docs/spec.md §5 describes the coordinator fingerprint as "SHA-256 over the mesh root and
  coordinator identity key, 128 bits"; the code also hashes a context string and length prefixes
  ([01 §8.6](01-pki.md)).

## 11. Open questions

1. `EnrollStartResponse.expires_at` and some other timestamps are encoded in the coordinator
   host's local time zone; whether any client depends on `Z` is unverified (v0.5.7 Go clients do not).
2. `ProtocolVersion` is unused; how a future v2 API will be negotiated is undefined.
3. The coordinator answers v0.2.x clients under the public certificate until an operator sets
   `-node-api-mesh-only`; nothing in v0.5.7 tells the operator when every node has updated
   (`hyperspace node list` does not show node versions; `hyperspace relay list` shows relays').
