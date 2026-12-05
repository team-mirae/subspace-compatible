<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 00 — Overview, conventions and common rules (subspace v0.5.12)

This is the entry point of the subspace v0.5.12 interface contract. It defines the components,
the trust model, the key inventory, deployment variables and naming rules, identifier formats,
wire-encoding conventions, common HTTP behavior and versioning. Everything else builds on it.

## 1. Scope and conventions

- **Release:** v0.5.12 (source commit c0f35a3). Source paths cited as `path/file.go:LINE` are
  relative to that tree. The previous contract is v0.5.11 (commit 133602a), before it
  v0.5.10 (commit c1d59c4) and v0.5.0 (commit 9ecae3c); the intermediate releases v0.5.1–v0.5.9 have no contract of their own, and statements about what "v0.5.8"
  or older peers do come from the version cut-offs and capability names compiled into
  v0.5.12 (§9). Where the code and `docs/spec.md` / `docs/relay.md` disagree, the
  documents describe the code and say so.
- **RFC 2119** keywords (MUST, MUST NOT, SHOULD, MAY) are normative, and each names the component
  it binds: *client* (`subspace`), *coordinator* (`hyperspace`), *relay* (`relay`), *zeropoint*.
- Sections marked **(informative)** describe how v0.5.12 happens to work and are not needed for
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
| [06-pq-psk.md](06-pq-psk.md) | post-quantum PSK exchange (v2; v1 was removed in v0.5.5) |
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
| **Relay** | `relay` | dedicated hosts in the built-in `relay` tranche | Enrolls like a node (into tranche `relay`); accepts mTLS connections from nodes; forwards WireGuard and PQ-exchange datagrams between registered nodes that hold valid coordinator-signed tickets; answers UDP echo for NAT discovery; enforces a daily egress cap (with per-node quotas), the coordinator's denylist, its revoked certificate serials and (v0.5.8) the tranches the coordinator says it serves; reports usage to the coordinator. It is not a mesh peer: no mesh IP, no WireGuard peers, no DNS records. |
| **zeropoint** | `zeropoint` | hosts in a gate tranche, next to a normal `subspace` daemon | Public HTTPS entry point for published routes under `gate_domain`; gets its route table from the coordinator through the local daemon; enforces per-route rules; verifies coordinator-signed user assertions; proxies to mesh targets over the mesh interface. Only the contracts the client and coordinator must honor for it are specified ([11](11-zeropoint.md)). |

All four binaries share the module `github.com/team-mirae/subspace`; `core/` holds the shared
wire types and algorithms, and `client/`, `server/`, `relay/`, `zeropoint/` never import each
other (`core/core.go:3-8`, `docs/spec.md` §0a).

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
| client/relay/zeropoint-host → coordinator | HTTPS, JSON, long-poll; enrollment under the public certificate; everything else, for nodes and relays from v0.3.0 on, under the mesh TLS certificate (SNI); TLS 1.3 only (v0.5.8, §8.1) | [01 §5.1](01-pki.md), [02](02-enrollment-and-web.md), [03](03-node-api.md), [08](08-relay-coordinator.md) |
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
| client | coordinator fingerprint | printed by `subspace up` next to the code; shown on the approval page; optionally given beforehand (`--fingerprint`) | the person compares them; the client refuses to enroll without one (v0.5.7) and refuses to pin a root and key that don't match ([01 §8.6](01-pki.md)) |
| client | coordinator identity key (Ed25519) | `EnrollResult.coordinator_key`, pinned | NetMap signature ([01 §8.1](01-pki.md)) |
| client | mesh root certificate | `EnrollResult.root_ca` (DER), pinned | every node-endpoint TLS connection to the coordinator (server name `hyperspace.<mesh_domain>`, [01 §5.1](01-pki.md)); relay server certificates; installable into the OS trust store on request |
| client | `NetMap.revoked_serials` | signed NetMap | refusing revoked relay certificates ([01 §7](01-pki.md)) |
| client | release keys (Ed25519 + ML-DSA-65) | compiled in | signed release manifests ([10](10-release-and-update.md)) |
| client | peer WireGuard and ML-KEM public keys | signed NetMap | datapath ([05](05-datapath.md), [06](06-pq-psk.md)); punch-probe and PQ-Init MACs (X25519 static-static, [07](07-relay-protocol.md), [06](06-pq-psk.md)) |
| coordinator | its own root CA | generated at init | node and relay client certificates (mTLS); issues its own mesh TLS certificate |
| coordinator | WebAuthn credentials | user registration | admin and user sign-in, approvals |
| relay | public WebPKI roots (+ optional `--ca` file) | OS | TLS to `control_host` during `relay enroll` only |
| relay | mesh root certificate | `EnrollResult.root_ca`, pinned | node client certificates; TLS to the coordinator (server name `hyperspace.<mesh_domain>`), hence the ticket key, denylist and revoked serials |
| relay | relay ticket key (Ed25519), and from v0.5.11 the retired keys a rotation still overlaps with | `RelaySyncResponse.ticket_key` and `previous_ticket_keys`, replaced when the coordinator sends others | node tickets |
| zeropoint | route-assertion key, mesh root, revoked serials | `GateConfig` via the local daemon's gate socket (the daemon's mesh-root-pinned mTLS connection to the coordinator; not separately signed) | user assertions; upstream service certificates |

Normative consequences:
- A client MUST NOT apply a NetMap whose signature does not verify under the pinned key, and a
  v0.5.12 client also discards a verified map issued before the one it holds ([01 §8.1](01-pki.md)).
- A client MUST verify relay certificates against the pinned mesh root only.
- An enrolled client or relay authenticates the coordinator by the pinned mesh root only, under
  the name `hyperspace.<mesh_domain>`, never by public roots ([01 §5.1](01-pki.md)). A
  compatible client and relay MUST do the same: it is what makes certificates, SSH CAs,
  `GateConfig`, tickets, the ticket key and revocation lists trustworthy without a separate
  signature. (A coordinator still answers node endpoints under the public certificate for older
  clients unless `-node-api-mesh-only` is set, [01 §5.1](01-pki.md).)
- Enrollment is trust-on-first-use over WebPKI-authenticated TLS: the client MUST obtain
  `coordinator_key` and `root_ca` only from `EnrollResult` over a verified HTTPS connection to
  `control_host`. The client and the relay MUST refuse to enroll when
  `EnrollStartResponse.fingerprint` is empty (v0.5.7; until then an empty fingerprint switched
  the check off, so whoever answered at first contact could leave it out), MUST refuse when
  the operator gave a fingerprint beforehand and it differs, MUST refuse to pin a root and
  key whose fingerprint differs from the one shown, and SHOULD show the fingerprint to the
  user next to the code (`core/api/coordtls.go:66-101`, `client/daemon/daemon.go:1049-1051`,
  `relay/cmd/relay/main.go:151-153`). A v0.5.12 client also refuses to store an approved
  enrollment whose certificate is not for the identity key it holds now, or that was approved
  after it dropped the request (`client/daemon/daemon.go:1071-1089,1126-1157`). It still
  does not verify the returned certificate chain against the returned root; a mismatch shows
  up only as failing TLS afterwards.
- Data other than NetMaps (certificates, SSH material, `GateConfig`, relay configuration) is
  trusted because it arrived over TLS authenticated by the pinned mesh root (by public roots
  for v0.2.x clients and relays, see §9).

## 4. Key inventory

| Key / secret | Algorithm | Generated by | Held by | Public part distributed via | Verified / used by |
|---|---|---|---|---|---|
| KEK | AES-256 (32 bytes, hex file) | `hyperspace init` | coordinator host file (mode 0400); escrowed by host tooling | — | coordinator (seals all private keys, [01 §4](01-pki.md)) |
| Root CA key | ECDSA P-256 | coordinator, init | coordinator (sealed; unsealed only to sign intermediates and the coordinator mesh TLS certificate) | root cert: `EnrollResult.root_ca`, `GET /api/v1/root.pem`, `GateConfig.mesh_root` | clients, relays, zeropoint, coordinator |
| Coordinator mesh TLS key | ECDSA P-256 | coordinator, at every start and at each reissue (≤ 10 days left) | coordinator **memory only** (never stored) | its certificate (`hyperspace.<mesh_domain>`, chain `[leaf]`) in the TLS handshake | clients and relays from v0.3.0 on ([01 §3.8](01-pki.md)) |
| Tranche intermediate keys (incl. relay) | ECDSA P-256 | coordinator, per tranche, rotated | coordinator (online) | in every issued chain | all verifiers |
| Coordinator identity key | Ed25519 | coordinator, init | coordinator | `EnrollResult.coordinator_key`; covered by the coordinator fingerprint | clients (NetMap) |
| Relay ticket key | Ed25519 | coordinator (init / migration; from v0.5.11 also `hyperspace relay rotate-ticket-key`) | coordinator | `RelaySyncResponse.ticket_key` (the newest key); during a rotation's overlap the one before it in `previous_ticket_keys` | relays |
| Route-assertion key | Ed25519 | coordinator (init / migration) | coordinator | `GateConfig.assertion_key` | zeropoint |
| SSH user CA, SSH host CA (per non-relay tranche) | Ed25519 | coordinator, with tranche | coordinator | SSH responses ([09](09-ssh.md)) | sshd (`TrustedUserCAKeys`), ssh (`@cert-authority`) |
| Node identity key | ECDSA P-256 | client / relay | node state | `EnrollStart.identity_key` → node cert | coordinator, relays (mTLS); enrollment PoP |
| Node WireGuard static key | X25519 | client | node state | `EnrollStart.wg_pubkey` → NetMap peers | peers; relays (ticket subjects); also the X25519 static-static input of the punch and PQ-Init MAC keys (below) |
| Node ML-KEM-768 static key | ML-KEM-768 (stored as seed) | client | node state | `EnrollStart.mlkem_static_pubkey` (1184 bytes) → NetMap peers | peers (PQ PSK exchange, [06](06-pq-psk.md)) |
| Relay throwaway WG / ML-KEM keys | X25519 / ML-KEM-768 | relay at enrollment | discarded | `EnrollStart` | none (format requirement only) |
| Service certificate keys | ECDSA (v0.5.12 client: P-256) or Ed25519 | client on request | the requesting process | service cert | zeropoint, mesh TLS clients |
| Relay registration MAC key | 32 random bytes | relay, per registration | relay + node | `RelayRegistered.key` over TLS | relay and node (counters and MACs on UDP frames in both directions, [07](07-relay-protocol.md)) |
| Punch MAC key, PQ-Init MAC key | 32 bytes, HKDF-SHA256 over X25519(own WG static, peer WG static), salt = both WG public keys sorted, info `subspace-punch` / `subspace-pq-init-auth` | each node, per peer | both peers | never | peers (hole-punch probes, [07](07-relay-protocol.md); every PQ Init, [06](06-pq-psk.md)) |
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

Set at `hyperspace init` and stored in the coordinator's store (`core/validate/validate.go:113-125`,
`server/cmd/hyperspace/main.go:106-131`). Only `relay_domain` can change after init
(`server/db/db.go:299-309`, `server/hostctl/relay.go:326-349`).

| Variable (JSON) | Init flag (default) | Meaning |
|---|---|---|
| `control_host` | `-control-host` (`hyperspace.teammirae.dev`) | public hostname of the coordinator (web UI, enrollment, node API); coordinator origin is `https://<control_host>` |
| `webauthn_rp_id` | `-rp-id` (= `control_host`) | WebAuthn relying-party ID |
| `mesh_domain` | `-mesh-domain` (`subspace.teammirae.dev`) | internal DNS suffix; root CA name constraint |
| `mesh_cidr` | `-mesh-cidr` (required, comma-separated) | mesh address space |
| `gate_domain` | `-gate-domain` (`zeropoint.teammirae.dev`) | public zone for zeropoint routes |
| `relay_domain` | `hyperspace config set relay_domain <d>` (unset) | zone for relay endpoint names; omitempty |

`Deployment.Check` (`core/validate/validate.go:127-178`) — the coordinator MUST refuse a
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
(`core/validate/validate.go:103-107`).

### 5.2 Labels, domains, reserved names

**Reserved labels** (case-insensitive): `www`, `api`, `relay`, `_acme-challenge`, `_zp`,
`hyperspace`, `subspace`, `zeropoint`, `localhost` (`core/validate/validate.go:16-21`).
Note: docs/spec.md §0 lists only the first five. `hyperspace` is also the label of the
coordinator's mesh TLS name `hyperspace.<mesh_domain>` (`core/api/coordtls.go:27-35`); being
reserved, no node, tranche or service name can collide with it, and no tranche intermediate can
issue it (§5.4, [01 §3.8](01-pki.md)).

**Label** (`core/validate/validate.go:45-63`) — used for node names (incl. relay names), tranche
names, group names, route hosts and service-certificate names:
- 1–63 bytes; only `a-z`, `0-9`, `-`; `-` not first or last (consecutive hyphens allowed);
  digits may lead. Equivalent regex: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
- MUST NOT be a reserved label.
- Errors: `name "X": must be 1-63 characters`, `name "X": only lowercase letters, digits and
  inner hyphens are allowed`, `name "X" is reserved`.

**Node names (v0.5.11)** (`validate.NodeName`, `core/validate/validate.go:23-43`): a *new* node
name (enrollment, `node rename`) must also not be one of `wpad`, `isatap`, `autodiscover`,
`autoconfig`, `local`, `localdomain`, `broadcasthost`, `ip6-localhost`, `ip6-loopback`,
`ip6-localnet`, `ip6-allnodes`, `ip6-allrouters` (names resolvers and browsers look up on their
own, or that hosts files give the machine; error `name "X" is reserved for nodes`), nor any
tranche's name; and a new tranche can't take a node's name. Nodes that hold such a name already
keep it ([02 §3.4](02-enrollment-and-web.md), [13 §13.2.8](13-coordinator-internals.md)).

**Domain** (`core/validate/validate.go:84-101`): 1–253 bytes, no trailing dot, at least two
dot-separated labels, each of which passes Label **or** is a reserved label (so
`subspace.teammirae.dev` is valid).
**Interop note:** the reserved-label exemption is case-insensitive while Label is lowercase-only,
so e.g. `WWW.example.net` and `_zp.example.net` pass Domain.

**Usernames** (`core/model/model.go:78-92`): `^[a-z][a-z0-9._-]{0,31}$` (1–32 bytes; also a
valid SSH principal). Reserved service user: `svc-relay` (owns every relay; cannot sign in or
hold credentials, `server/db/db.go:138-140,361-362,455-456`).

**Relay endpoint host** (`core/validate/validate.go:180-197`): an IP literal, or a Domain that is
strictly under `relay_domain` (not equal to it). With `relay_domain` unset only IP literals are
accepted.

### 5.3 Address space

**MeshCIDR** (`core/validate/validate.go:199-229`): every prefix canonical (no host bits),
private (IPv4 RFC 1918 `10/8`, `172.16/12`, `192.168/16`; IPv6 ULA `fc00::/7`), not overlapping
`100.64.0.0/10`, not overlapping each other; **exactly one** IPv4 prefix and **at most one**
IPv6 prefix.

- Each tranche (except the relay tranche) has a canonical IPv4 `subnet4`; default: the first
  free /16 inside the IPv4 mesh prefix in ascending order (`server/db/db.go:1000-1034`).
- A node's `mesh_ip4` (at enrollment approval and at `hyperspace node demote`) is allocated
  **round robin** (`AllocIP4`, `server/coord/coord.go:473-516`): starting after the tranche's
  `last_ip4` (the address handed out last, stored in the tranche row), the next host address of
  the tranche subnet not used by any node, wrapping from the broadcast address to the first host
  address; network and broadcast addresses are skipped; subnets longer than /30 have no host
  addresses. On tranches without `last_ip4` (stores from v0.2.x) the search starts after the
  highest address in use in the subnet. A deleted node's address is therefore not reused until the
  subnet wraps around. (v0.2.1 handed out the lowest free address.)
- v0.5.12 assigns no IPv6 mesh addresses (`mesh_ip6` and `subnet6` are always absent), even if an
  IPv6 prefix is configured.
- Relays have no mesh address.

### 5.4 Mesh names

| Object | Name | Source |
|---|---|---|
| tranche zone | `<tranche>.<mesh_domain>` | `server/coord/coord.go:301` |
| node | `<node>.<tranche>.<mesh_domain>` | `server/coord/netmap.go:35-37` |
| relay identity | `<relay>.relay.<mesh_domain>` | same rule, tranche `relay` |
| service | `<service>.<node>.<tranche>.<mesh_domain>` | `server/coord/nodeapi.go:524` |
| coordinator (mesh TLS server name; SNI only, no DNS record) | `hyperspace.<mesh_domain>` | `core/api/coordtls.go:31-35` |
| route (public) | `<route host>.<gate_domain>` | `server/coord/gate.go:48` |
| relay endpoint (public) | `<anything>.<relay_domain>` or IP literal | §5.2 |

Node names are unique mesh-wide (all tranches), enforced at enrollment approval
(`server/coord/enroll.go:455-460`). The apexes `<mesh_domain>` and `<tranche>.<mesh_domain>`
never get records or certificates. `hyperspace.<mesh_domain>` gets a certificate (issued by the
root) but no DNS record: clients connect to `control_host` and only send this name as SNI.

### 5.5 Tranches

Tranche constraints (`core/model/model.go:259-320`): `level` 0–1000 (0 = most trusted); a
level-0 tranche is never `routable`; a `gate` tranche is `exposed` and not `routable`. The
built-in relay tranche: name `relay`, level 1000, `exposed`, not routable, not gate, no subnet
(`server/coord/relay.go:24-25,81-82`). Semantics are in [04](04-netmap-and-policy.md).

### 5.6 Coordinator host environment (informative)

`.env` on the coordinator host (own parser: `KEY=VALUE`, `#` comments, no expansion):
`HYPERSPACE_CLASSICAL_AUTH_SUNSET` (`YYYY-MM-DD`, default `2027-06-30`) and
`HYPERSPACE_KEK_FILE` (default `/etc/hyperspace/kek`) (`server/hostenv/hostenv.go:20-21`). See
[13](13-coordinator-internals.md).

## 6. Identifier formats

| Identifier | Format | Source |
|---|---|---|
| Store ids: user, node, tranche, credential, key, pinhole, route, … | 16 CSPRNG bytes, RFC 4648 base32 **without padding**, lowercased: 26 chars of `[a-z2-7]`, e.g. `k5xq3m7c2vbn4yhz6wq2r3t4ua` | `server/db/db.go:276-282` |
| Singleton row ids | `policy`, `deployment`, `host` | `server/db/db.go:243,263,273` |
| Node id in certificates | subject `serialNumber` attribute = node store id | [01 §3.4](01-pki.md) |
| Certificate serial (text) | lowercase hex, no leading zeros | [01 §2](01-pki.md) |
| Device code | 32 CSPRNG bytes, base64url unpadded (43 chars) | `server/coord/enroll.go:283-285` |
| User code | 8 letters from `BCDFGHJKLMNPQRSTVWXZ`, hyphen after the 4th: `WDJB-MJHT`; input is normalized (trim, drop spaces, upper-case, insert hyphen if 8 chars without one) | `server/coord/enroll.go:119-134,185-191` |
| Coordinator fingerprint | 32 upper-case hex digits in eight groups of four joined by `-`, e.g. `3F9A-0C21-…` (39 chars) | [01 §8.6](01-pki.md), `core/api/coordtls.go:115-139` |
| SSH approval id | 12 CSPRNG bytes, base64url unpadded (16 chars) | `server/coord/ssh.go:173-177` |
| Assertion `jti` | 18 CSPRNG bytes, base64url unpadded (24 chars) | `server/coord/gate.go:220-228` |
| Session / registration tokens | CSPRNG, base64url unpadded; stored as hex SHA-256 | `server/auth/auth.go:120-131` |
| WireGuard public key | 32 bytes; standard base64 (padded) in JSON | `core/model/model.go:484` |
| ML-KEM-768 encapsulation key | 1184 bytes; standard base64 in JSON | `core/model/model.go:466-467` |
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
| `uint64`, `uint32`, `uint16`, `int` | JSON numbers; versions are `uint64` and may exceed 2^53 in principle (node-map versions are about 1.8×10^12, since the live-state counter starts at Unix milliseconds, 03 §5.5; still below 2^53). Since v0.5.8 `RelaySyncResponse.version` and `GateConfig.version` are digests of the content, not counters: any 64-bit value except 0, to be compared for equality only and never ordered (`core/api/api.go:452-456,719-724`); a JSON parser that reads numbers as IEEE doubles corrupts them |
| nil slice / map | `null` (not `[]`). Fields that the coordinator always initializes (e.g. NetMap `peers`, `inbound`, `dns`, `search_domains`) are `[]` when empty. |
| struct field order | declaration order (matters only for signed bytes: [01 §8.4](01-pki.md)) |

- `omitempty` omits `false`, `0`, `""`, nil/empty slices and maps; it never omits structs
  (`time.Time`, `netip.*`). `omitzero` omits a value equal to its zero value (or whose
  `IsZero()` is true): this is how optional `time.Time` and `netip.Addr` fields disappear.
  Field tables in each document state which applies.
- **Unknown fields are ignored** by every decoder on the wire. The only strict decoder in v0.5.12
  is the coordinator's named-policy JSON (host command input, `server/coord/policynames.go:204-212`).
  This is what lets releases add fields (`fingerprint`, `revoked_serials` in relay sync and
  `GateConfig`, `ssh_host_legacy`, `SSHHostResponse.fqdn`; since v0.5.0: `mesh_ranges`,
  `relay_tickets`, `caps`, `report_hash`, `instance`, `mlkem_static_sha256`, `serves`, …)
  without breaking older peers. Where an absent field would be misread by an older peer, the
  new form is negotiated first (§9).
- Duplicate keys: last wins (Go). Field-name matching on decode is case-insensitive in Go; senders
  MUST use the exact names given.
- Signed payloads (`SignedNetMap.payload`, `SignedTickets.payload`, release `manifest`) are JSON
  documents carried as base64 `[]byte`; verifiers MUST check the signature over the decoded bytes
  as received, never over a re-encoding.

## 8. Common HTTP conventions (coordinator)

### 8.1 Transport

- HTTPS only on `https://<control_host>` (port 443 by default); TLS and client certificates per
  [01 §5.1](01-pki.md). **TLS 1.3 only** since v0.5.8 (`server/cmd/hyperspace/listen.go:51-56`;
  v0.5.0 accepted 1.2): a client, relay or browser that offers at most TLS 1.2 can't connect.
  A client and a relay MUST offer TLS 1.3; v0.5.12 clients refuse anything lower on every
  coordinator connection (`core/api/coordtls.go:63-66`, `client/control/control.go:95`), the
  v0.5.12 relay on its pinned connection (its first-contact connection still allows 1.2,
  `relay/coordclient/coordclient.go:66`). HTTP/2 (at most 32 concurrent streams per
  connection) and HTTP/1.1. Port 80 only redirects (301) and serves ACME HTTP-01.
- Connection pools (v0.5.8, reworked in v0.5.11; `server/ratelimit/conn.go:14-43`,
  `server/cmd/hyperspace/listen.go:58-84`, `server/cmd/hyperspace/main.go:264-267`). A
  connection whose TLS handshake showed a client certificate that verifies (01 §5.2) is a *node*
  connection: at most `-max-conns` (default 1024) per listener and `-max-conns-per-client`
  (default 64) per client address, never displaced, with the 2-minute idle timeout. Every other
  connection is *anonymous*: at most `-max-anon-conns` (1024) and `-max-anon-conns-per-client`
  (8) per client address, closed after 15 s idle, at its first idle moment after 60 s and after
  5 min whatever it is doing; a full pool makes room by closing the connection idle longest.
  Per-client limits count an IPv4 address or IPv6 /64, twice that per /56, four times per /48
  or IPv4 /24 (so 32 anonymous connections per /24). Details in [02 §8.5](02-enrollment-and-web.md)
  and 13 §13.8. Every node behind one public address needs one connection, so an implementation
  SHOULD keep to one connection per node (HTTP/2), MUST present its node certificate in the TLS
  handshake of every connection it holds open (not only where a request needs it), and MUST
  retry a request on a new connection when an anonymous one is closed under it.
- The same listener presents two server certificates, chosen by SNI: the public certificate for
  `control_host` (browsers, enrollment, v0.2.x clients and relays) and the mesh TLS certificate
  for `hyperspace.<mesh_domain>` (clients and relays from v0.3.0 on, for everything except enrollment).
  Clients always connect to `control_host` and send `Host: <control_host>`; only the SNI and
  the trusted root differ ([01 §5.1](01-pki.md)).
- One listener and one Go `http.ServeMux` serve both the web UI and the node API
  (`server/web/web.go:126-193`, `server/coord/nodeapi.go:29-45`).

### 8.2 Endpoint map

| Method + path | Auth | Spec |
|---|---|---|
| `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll` | none | [02](02-enrollment-and-web.md) |
| `GET /api/v1/root.pem` | none; returns the root as PEM, `Content-Type: application/x-pem-file` | [03](03-node-api.md) |
| `POST /api/v1/node/sync`, `/renew`, `/service-cert`, `/ssh-cert`, `/ssh-host-cert`, `/gate`, `/release`; `GET /api/v1/node/release/{version}/{platform}/{name}` | node mTLS ([01 §5.2](01-pki.md)) | [03](03-node-api.md), [09](09-ssh.md), [10](10-release-and-update.md), [11](11-zeropoint.md) |
| `POST /api/v1/relay/sync` | node mTLS, active relay only | [08](08-relay-coordinator.md) |
| `GET /device`, `GET /ssh-approve`, `GET /zp/authorize`, `GET /`, `GET /home`, `GET /register/{token}`, `POST /api/{register,login,keys,device,ssh,logout}/…`, `GET /static/…` | browser session / WebAuthn | [02](02-enrollment-and-web.md), [09](09-ssh.md), [11](11-zeropoint.md) |
| `GET /healthz` | none; `200`, body `ok\n`; since v0.5.8 `503`, body `unhealthy\n`, when the store doesn't answer within 2 s or the coordinator reports a problem (`server/web/web.go:256-280`) | [13](13-coordinator-internals.md) |

Paths and methods are matched by Go 1.22+ `ServeMux` patterns: a `GET` pattern also matches
`HEAD`; an existing path with the wrong method gets **405** (`Allow` header, plain-text body
`Method Not Allowed\n`); an unknown path gets **404** (plain text `404 page not found\n`);
non-canonical paths (e.g. `//`, `/./`) get a 301 to the cleaned path. Clients MUST NOT expect JSON
bodies on 404/405.

### 8.3 Requests

- Node API requests: method `POST` (except the two `GET`s above), body JSON. Clients send
  `Content-Type: application/json`; the node API does not check it. Endpoints with no request
  fields accept `{}` (v0.5.12 clients send `{}`).
- **Body limit (node API):** the coordinator reads at most `MaxRequestBody` = 1 MiB (1048576
  bytes) (`core/api/api.go:47`, `server/coord/nodeapi.go:57-89`). Longer bodies are silently
  truncated and then fail to parse → 400 `malformed request`. Since v0.5.8 the body MUST
  arrive within 15 s of the handler starting to read it; a body that doesn't is also answered
  400 `malformed request`.
- **Body limit (web JSON API):** 64 KiB, exceeding it → 413 `{"error":"request too large"}`;
  these endpoints also require `Origin` = `https://<control_host>` exactly and a `Content-Type`
  starting with `application/json`, else 403 `{"error":"cross-origin or non-JSON request
  refused"}` (`server/web/web.go:41,451-468`). Since v0.5.8 the body has 15 s to arrive, else
  408 `{"error":"the request did not arrive in time"}`.
- No custom request headers, no API version header, no auth header: node authentication is the
  TLS client certificate only. `User-Agent` is Go's default.

### 8.4 Responses

- JSON responses: `Content-Type: application/json`, body = Go `json.Encoder` output, i.e. the
  JSON value followed by a single `\n` (`server/coord/nodeapi.go:47-51`).
- **Error body:** `{"error":"<human-readable message>"}` (`core/api/api.go:580-583`). Messages are
  informative, not stable identifiers; clients MUST branch on the status code only (the v0.5.12
  client and relay show the message to the user). If the body is missing or not JSON, clients
  use the HTTP status text (`client/control/control.go:202-206`).
- **Internal failures (v0.5.11).** A node API failure that is not the caller's own (a store
  constraint, a failed commit, a CA failure) is answered with the generic message `the
  coordinator could not complete this request; try again later` and the detail is logged
  (`publicErr`, `server/coord/nodeapi.go:539-570`); until v0.5.10 the store's or CA's text was
  returned, which could name rows, ids and keys. The status codes are unchanged.
- Headers on **every** coordinator response (`server/web/web.go:238-251`; since v0.5.8 the content-hashed files under `/static/` replace `Cache-Control` with `public, max-age=31536000, immutable`, `server/web/static.go:86`):
  `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
  `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy: publickey-credentials-get=(self), publickey-credentials-create=(self)`,
  and `Strict-Transport-Security: max-age=63072000` when the origin is `https://`. From v0.5.11
  `GET /zp/authorize` overrides `Referrer-Policy` with `origin`, so that the browser's POST to
  the gate carries the coordinator's origin (`server/web/web.go:934`; 11).
- **Status codes used by the node API** (exact per-endpoint lists in each document):

| Code | Meaning on the node API |
|---|---|
| 200 | success, JSON body |
| 202 | enrollment still pending; body is an error JSON (`waiting for approval`) — clients MUST treat 202 as "poll again", not as success |
| 204 | long-poll ended with no change (sync, relay sync, and since v0.5.8 the gate configuration when asked as a long-poll, [11](11-zeropoint.md)); empty body |
| 400 | malformed JSON or invalid field; a body that didn't arrive in time |
| 401 | node certificate missing, invalid, or one that will never be accepted (node deleted, or the certificate is not on record for the node, [01 §5.2](01-pki.md)); the client MUST fail closed (remove all peers). Since v0.5.8 the client keeps asking with a growing pause instead of stopping for good, and first retries once with a newer certificate if a renewal finished meanwhile (`client/daemon/sync.go:278-302`) |
| 403 | refused by policy or state (inactive node, wrong tranche for the endpoint, enrollment denied, …); `enroll/start` with an `Origin` header other than the coordinator's own (v0.5.8, `server/coord/nodeapi.go:98-105`) |
| 404 | release file not found |
| 409 | the certificate is good for renewing only: its identity (owner, tranche, and since v0.5.8 name) differs from the store, or (v0.5.8) it is expired or superseded by one already in use. Renew, then repeat the call ([01 §5.2](01-pki.md), [01 §9](01-pki.md)). On `enroll/start` (v0.5.11): the same signed request was sent already ([02 §3.4](02-enrollment-and-web.md)) |
| 410 | enrollment code unknown or expired |
| 421 | only with `hyperspace serve -node-api-mesh-only`: a node endpoint (`/api/v1/node/…`, `/api/v1/relay/sync`) reached without SNI `hyperspace.<mesh_domain>`; body `{"error":"the node API is served only under the mesh certificate (hyperspace.<mesh_domain>); update this client"}` (`server/coord/meshtls.go:93-109`). Checked before node authentication. |
| 428 | on `ssh-cert`: the certificate needs a security-key touch; body carries the approval URL ([09](09-ssh.md)). On `sync` (v0.5.8, `SyncReportNeeded`): the request carried only a `report_hash` the coordinator holds no report for; repeat it with the full report ([03](03-node-api.md)) |
| 429 | rate limited, with `Retry-After: <seconds>` and body `{"error":"too many requests; try again in <n>s"}`: per node on **every** authenticated node endpoint (v0.5.6 added relay sync, v0.5.7 sync, gate, release and release files, to renew, service-cert, ssh-cert and ssh-host-cert), per client address and (v0.5.11) network on enroll/start (`server/coord/limits.go:42-74,182-235`, `server/coord/nodeapi.go:33-44`; [02 §3.6](02-enrollment-and-web.md)); also renew while the node certificate is not yet due ([01 §9](01-pki.md)); also, with `Retry-After: 1` and `{"error":"replaced by a newer sync from this node"}`, a sync that was waiting when the same node sent another one (one sync per node at a time, `server/coord/nodeapi.go:219-226`). Clients SHOULD wait at least `Retry-After`; v0.5.12 clients don't read it and simply retry on their normal schedule. |
| 500 | internal error |
| 503 | a signing key the endpoint needs does not exist yet (route key, ticket key); `enroll/start` when a pending-request cap is reached and nothing old enough can make room (v0.5.11; until v0.5.10 only when the table held 1000 approved requests), with `Retry-After: 30` ([02 §3.5](02-enrollment-and-web.md)) |

### 8.5 Timeouts and long polling

| Parameter | Value | Bound by | Source |
|---|---|---|---|
| Long-poll hold (sync, relay sync) | 55 s (`DefaultLongPoll`), then 204 | coordinator | `core/api/api.go:48`, `server/coord/coord.go:198` |
| Client total request timeout | 75 s (long poll + 20 s); release downloads: 30 min (v0.5.8) | client, relay | `client/control/control.go:127-139,60-62`, `relay/coordclient/coordclient.go:97-116` |
| Client response-header timeout | 70 s (long poll + 15 s) | client, relay | same |
| Idle connection timeout | 90 s client; 2 min server | both | same; `server/cmd/hyperspace/listen.go:37-41` |
| Server read-header timeout | 10 s (headers at most 64 KiB, v0.5.8) | coordinator | `server/cmd/hyperspace/listen.go:37-41` |
| Request body | 15 s to arrive (v0.5.8) | coordinator | §8.3 |
| TCP keep-alive | 60 s idle (coordinator listener and client, v0.5.8); client sends an HTTP/2 ping after 60 s without data and drops the connection if unanswered for 10 s | coordinator, client | `server/cmd/hyperspace/listen.go:25-29`, `client/control/control.go:31-46` |
| Client response body read limit | 64 MiB (v0.5.8; 4 MiB until then, which cut maps of about 1,300 peers), 1 MiB for SSH cert; a larger answer is an error, not a truncation | client (the v0.5.12 relay reads at most 4 MiB, `relay/coordclient/coordclient.go:141`) | `client/control/control.go:54-58,152-163,418` |

A coordinator MUST answer a long poll within 55 s ± a few seconds so that v0.5.12 and older clients (70 s
header timeout) do not abort; a client MUST allow at least 60 s. Retry/backoff rules per endpoint
are in [03](03-node-api.md) and [08](08-relay-coordinator.md).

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
  1–64 bytes of `a-z 0-9 . - + _` (`server/coord/enroll.go:151-158`). At enrollment anything else
  (when non-empty) is refused with 400 `bad client version`; on sync and relay sync it is
  recorded as `""` (unknown), which every version gate below treats as "older"
  (`server/coord/nodeapi.go:380-381`, `server/coord/relay.go:382`).
- **Version comparison** (`core/release/release.go:188-292`). Since v0.5.8 there are three
  forms:
  - `ParseVersion`: exactly `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`); the only form a release
    manifest may carry.
  - `Order(a, b)`: both must be *build versions*, `vX.Y.Z`, `vX.Y.Z-N-g<4–40 hex>`, either
    optionally followed by `-dirty` (what `git describe --tags --dirty` prints). They compare
    by X, Y, Z, then N (commits after the release; absent = 0), then dirty after clean. So
    `v0.5.7-3-gabc1234` is newer than `v0.5.7` and older than `v0.5.8`. Anything else (`dev`,
    a bare commit hash) is an error (`ErrUnordered`), not "older than every release".
  - `Compare(a, b)`: `Order`, except that a version that can't be ordered sorts below every
    one that can, and two such compare equal (the v0.5.0 behavior for non-release strings).
  The client's update decision uses `Order`: a running version that can't be ordered MUST NOT
  be updated (it used to accept the oldest signed release as an upgrade) unless the operator
  allowed it ([10](10-release-and-update.md); `client/daemon/update.go:143-166`).
- **Feature selection per peer: capabilities first, then version.** Two wire forms are chosen
  per peer by the client. From v0.5.11 the coordinator states them in the map as
  `Peer.caps` (`core/api/api.go:520-537`), with two names:

  | Peer cap | Form used with the peer | Otherwise |
  |---|---|---|
  | `punch2` | hole-punch probes are sent as Punch2, and the old Punch from that peer is not answered ([07](07-relay-protocol.md)) | probes are sent as the old Punch, and it is answered (Punch2 is answered from any peer) |
  | `pq-large-fragments` | the first Init of a PQ exchange goes in two fragments of 1200 bytes ([06](06-pq-psk.md)) | three fragments of 1100 bytes (retries always; both sizes are accepted from anyone; a response takes the form its Init came in) |

  A v0.5.12 coordinator gives a peer both names when it runs with
  `-withhold-from-old-clients`, when the entry is a bare reply-only one (made only between two
  nodes that send session tokens), or when the peer itself sent a session token and reports a
  release version `vX.Y.Z` ≥ v0.5.8; otherwise none (`peerCaps`,
  `server/coord/netmap.go:214,330-350`). A v0.5.12 client decides by `caps` when **any** peer
  of the map carries a cap (the map is then from a caps-aware coordinator, and a peer with none
  gets the old forms), and otherwise by `Peer.client_version` as before (`capsAware`,
  `peerHas`, `client/daemon/apply.go:107-132,389,399`). Unknown cap names MUST be ignored.

  The version fallback (all clients before v0.5.11, and v0.5.12 against a coordinator before
  v0.5.11): the coordinator copies each peer's last reported `client_version` into
  `Peer.client_version` (empty if the peer has not synced since the coordinator started, and
  since v0.5.8 always empty for a peer the node may only answer, see below). The cut-off is
  `v0.5.8` for both forms (`peerSince`, `client/daemon/apply.go:94-105`). It holds only when the
  peer's version is exactly a release `vX.Y.Z` at or above the cut-off; empty (unknown), `dev`,
  build versions such as `v0.5.8-3-gabc1234` and lower releases get the older behavior.
  **Changed from v0.5.0**, where `dev` counted as new. Sources for the forms:
  `client/relaynet/magicsock.go:232-240,424-463`, `client/pq/pq.go:107-113`.

  **Interop note:** a compatible client SHOULD choose these forms by `Peer.caps` when the map
  carries any, as v0.5.12 does: it lets bare reply-only peers (which carry no version) and
  `dev` builds get the newer forms. A client that reports a release version of v0.5.8 or later
  together with a session token is given both caps toward it by a v0.5.12 coordinator, so it
  MUST accept two-fragment PQ messages and speak Punch2 (unchanged from v0.5.8, 07 §10.1).

  The three cut-offs of v0.5.0 are gone:
  - *PQ exchange v1* (peers below v0.2.0) was removed in v0.5.5 (`core/pqpsk/pqpsk.go:45-47`):
    every peer gets the v2 exchange whatever its version, and message types 1 and 2 are
    never sent or handled. A v0.1.x peer gets no PSK, and so no tunnel (below).
  - *Authenticated Init* (cut-off v0.3.0): every Init is sent authenticated to every peer,
    and since v0.5.8 an unauthenticated Init (type 3 on the wire, as clients below v0.3.0
    send) is not handled at all (`client/pq/pq.go:101-106,1050-1063`). A client below v0.3.0
    can therefore not complete an exchange with a v0.5.12 client, and because a peer without
    an exchanged PSK holds a random placeholder PSK (`client/daemon/daemon.go:648-658`), no
    WireGuard handshake between them succeeds: there is no tunnel at all between a v0.5.12
    node and a node below v0.3.0. A compatible client MUST send authenticated Inits only and
    MUST NOT act on an unauthenticated one ([06](06-pq-psk.md)).
  - *SSH principals* (`SSHBoundSince`, v0.3.0): since v0.5.7 user certificates carry only the
    target-bound principal `<login>@<target fqdn>` for every target; the plain `<login>` is
    never issued, whatever the target's version or `ssh_host_legacy` report
    (`server/coord/ssh.go:317-321`; [09](09-ssh.md)). Hosts that only accept the plain login
    (clients below v0.3.0, an sshd set up by an old `setup-host`) can no longer be reached
    with mesh SSH certificates.
- **Feature selection by capability (v0.5.8).** New optional behavior is negotiated by name
  rather than by version; unknown names MUST be ignored by every party
  (`core/api/api.go:142-203,381-406`):

  | Name | Sent in | Meaning | Where |
  |---|---|---|---|
  | `kem-hash` | `SyncRequest.caps` (client → coordinator); `Subspace-Sync-Caps` response header (coordinator → client) | the client keeps peers' ML-KEM keys by node id; the coordinator may then send `Peer.mlkem_static_sha256` in place of a key it sent before, and the client asks again with `need_kem` when it lacks one | [03](03-node-api.md), [04](04-netmap-and-policy.md) |
  | `report-hash` | same | the client may send `report_hash` in place of an unchanged report. It MUST do so only when the sync before this one was answered 200 or 204 with `report-hash` listed in `Subspace-Sync-Caps`: a coordinator from before v0.5.8 ignores the field and would take the request as an empty report. The coordinator answers 428 when it holds no report under the hash | [03](03-node-api.md) |
  | `bind-check` | `RelayRegister.caps` (node → relay); `RelayRegistered.caps` (relay → node, the ones it will use) | UDP bindings are confirmed (BindAck with a nonce, echoed by the node) before the relay delivers to them | [07](07-relay-protocol.md) |

  A v0.5.12 coordinator lists `kem-hash, report-hash` on every answer to a sync
  (`server/coord/nodeapi.go:171-173`); a v0.5.12 client sends both in `caps`
  (`client/daemon/sync.go:163`, `client/control/control.go:285-288`) and `bind-check` to
  relays (`client/relaynet/relaynet.go:560`).
- **Session token (v0.5.8).** `SyncRequest.instance` is a random token the client makes each
  time it brings the tunnel up; the coordinator keeps it only if it is 1–32 bytes of
  `a-z 0-9` (`server/coord/enroll.go:160-167`, `server/coord/nodeapi.go:381`) and passes it on as `Peer.instance` to the
  peers that may open connections to the node. It doubles as a marker of a v0.5.8+ client:
  between two nodes that both send a token, the coordinator trims the map entry of a peer
  the node may only answer to node id, keys and mesh addresses; a pair with a client that
  sends none gets the full entry as in v0.5.0, unless the coordinator runs with
  `-withhold-from-old-clients` (`server/coord/netmap.go:177-216`,
  `server/cmd/hyperspace/main.go:263`; [04](04-netmap-and-policy.md)). A third-party client
  that sends a token MUST cope with such trimmed peers and MUST re-key a peer whose token
  changed ([04](04-netmap-and-policy.md), [06](06-pq-psk.md)).
- **Not version-gated** (wire changes that simply don't interoperate with older peers):
  relayproto frames are wire version 2 (`"SR\x02"`), which v0.2.x nodes and relays
  (`"SR\x01"`) drop and vice versa ([07](07-relay-protocol.md)); hole-punch probes are
  authenticated, so nodes from v0.3.0 on ignore v0.2.x probes ([07](07-relay-protocol.md));
  enrolled clients and relays from v0.3.0 on reach the coordinator only under the mesh TLS
  certificate ([01 §5.1](01-pki.md)); since v0.5.8 the coordinator and its clients speak
  TLS 1.3 only (§8.1); PQ v1 and unauthenticated Inits are gone (above).
- **Mixed deployments.** Control-plane data is added only as new JSON fields; old decoders
  ignore them and new decoders treat their absence as zero. Between versions:
  - *v0.5.12 coordinator, v0.5.0–v0.5.11 clients and relays:* works. Clients that list no
    capabilities get full ML-KEM keys and send full reports; clients that send no session
    token get untrimmed peers (above). Both directions of the relay protocol fall back to
    the v0.5.0 forms without `bind-check` ([07](07-relay-protocol.md)). Clients before v0.5.11
    ignore `Peer.caps` and choose wire forms by version; relays before v0.5.11 ignore
    `previous_ticket_keys` (01 §8.2). Anonymous connections are short-lived (§8.1): clients
    and relays already retry on a new connection.
  - *v0.5.0–v0.5.10 coordinator, v0.5.12 clients:* as with v0.5.10 clients; the map carries
    no `caps`, so a v0.5.12 client chooses wire forms by `Peer.client_version` (§9).
  - *v0.5.0–v0.5.7 coordinator, v0.5.12 clients:* works. The coordinator lists no sync
    capabilities, so the client sends full reports and receives full keys; `mesh_ranges`,
    `relay_tickets` and `instance` are absent and the client behaves as v0.5.0 did in those
    respects (per-chapter notes). Enrollment needs a coordinator that sends a fingerprint
    (v0.3.0 or later), and every connection needs TLS 1.3 (all upstream coordinators offer it).
  - *v0.5.12 coordinator, v0.2.x clients and relays:* they reach the node API under the
    public certificate (SNI `control_host`), which the coordinator still serves unless it runs
    with `-node-api-mesh-only`; with that flag every v0.2.x sync and relay sync gets 421, which
    v0.2.x software treats as a transient error and retries forever (no re-enrollment prompt).
    They ignore `fingerprint`, every `revoked_serials` list and the SSH host `fqdn`; their own
    service certificates are still subject to the list at current zeropoints. They have no
    tunnel to v0.5.8+ nodes (their unauthenticated Inits are not answered, so no PSK; upstream
    tests this with a v0.2.0 client, `test/mesh/run.sh:378-380`) and can't be reached with
    mesh SSH certificates (no plain login).
  - *v0.2.x coordinator, v0.5.12 clients or relays:* does **not** work. A v0.5.12 client
    refuses to enroll (no fingerprint). An already enrolled node or relay can't verify the
    coordinator (no mesh TLS certificate); it never gets a 401, retries with backoff, and
    fails closed when its map lease expires (24 h). Upgrade the coordinator first
    ([10 §6](10-release-and-update.md)).
  - *v0.2.x and current nodes and relays:* relayed paths work only between a node and a relay
    of the same generation (relayproto v1 vs v2); hole punching does not work between
    generations, and since v0.5.8 no tunnel comes up between them in any case (no PSK, above).
  - v0.1.x clients likewise get no PSK (v1 removed in v0.5.5) and so no tunnel.
  Per-feature compatibility notes are in each document.

## 10. Differences from the design documents

- Reserved labels: code adds `hyperspace`, `subspace`, `zeropoint`, `localhost` to spec §0's list.
- docs/spec.md §0 says `hyperspace config set` may change deployment variables; v0.5.12 allows only
  `relay_domain` after init.
- docs/spec.md §3c/§6 describe a ULA IPv6 range per tranche; v0.5.12 assigns no IPv6 mesh addresses.
- docs/spec.md §6 puts the owner and tranche in certificate extensions; v0.5.12 puts them in
  subject `OU` attributes ([01 §3.4](01-pki.md)). Its "coordinator-pushed denylist" now exists
  as `revoked_serials` and is enforced by relays, zeropoint and (for relay certificates) clients,
  not by the coordinator's own TLS listener ([01 §7](01-pki.md)).
- docs/spec.md §5 describes the coordinator fingerprint as "SHA-256 over the mesh root and
  coordinator identity key, 128 bits"; the code also hashes a context string and length prefixes
  ([01 §8.6](01-pki.md)).

## 11. Open questions

1. `EnrollStartResponse.expires_at` and some other timestamps are encoded in the coordinator
   host's local time zone; whether any client depends on `Z` is unverified (v0.5.11 Go clients do not).
2. `ProtocolVersion` is unused; how a future v2 API will be negotiated is undefined.
3. The coordinator answers v0.2.x clients under the public certificate until an operator sets
   `-node-api-mesh-only`, and gives untrimmed reply-only peers to pairs with a client older
   than v0.5.8 until an operator sets `-withhold-from-old-clients` (§9). Both are for the
   operator to decide from the versions nodes report (`hyperspace node list` shows them,
   `server/hostctl/commands.go:1034-1037`).
