<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 00 — Overview, conventions and common rules (subspace v0.6.0-next)

This is the entry point of the subspace v0.6.0-next interface contract. It defines the
components, the trust model, the key inventory, deployment variables and naming rules,
identifier formats, wire-encoding conventions, common HTTP behavior and versioning. Everything
else builds on it.

## 1. Scope and conventions

- **Release:** v0.6.0-next, upstream commit `fded081` on branch `next` (no tag). Citations are
  `path:LINE` relative to commit `fded081` (branch `next`). Branch `next` is a redesign that
  replaced the v0.5.x network outright: it has **no compatibility with v0.5.x** (§9.1). The
  previous contract is v0.5.12 (tag `v0.5.12`); v0.5.13 and v0.5.14 were released without a
  contract, and their changes are folded in here. Statements about what "v0.5.8" or older
  peers do come from version cut-offs that are still compiled into `fded081` (§9). Where the
  code and the upstream documents (`docs/spec.md`, `docs/relay.md`, `docs/deploy-next.md`)
  disagree, the documents describe the code and say so (§10).
- **RFC 2119** keywords (MUST, MUST NOT, SHOULD, MAY) are normative, and each names the component
  it binds: *client* (`subspace`), *coordinator* (the role; binary `master`), *relay* (`relay`),
  *gate* (`midway`).
- Sections marked **(informative)** describe how v0.6.0-next happens to work and are not needed for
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
| [11-midway.md](11-midway.md) | the gate (`midway`): configuration, assertions, `/zp/authorize` |
| [12-local-interfaces.md](12-local-interfaces.md) | CLIs, daemon control socket, state files, env vars, service units |
| [13-coordinator-internals.md](13-coordinator-internals.md) | data model, store, host commands, init/migrations, ACME, background jobs |

## 2. Architecture

### 2.1 Components

| Component | Binary | Runs on | Responsibilities |
|---|---|---|---|
| **Client** | `subspace` (daemon + CLI) | every mesh node | Generates and holds the node's keys; enrolls via device code (checking the coordinator fingerprint); long-polls its signed network map over TLS pinned to the mesh root; configures WireGuard (kernel or userspace) and the packet filter; runs the `keyx` PSK exchange with each peer; resolves mesh DNS; registers with relays (refusing revoked relay certificates) and chooses direct or relayed paths; sends its internet traffic through an exit node when its user chose one, or acts as an exit; renews its node certificate; issues service certificates and SSH certificates on request; self-updates from signed releases; optionally runs a managed sshd. |
| **Coordinator** | `master` (server + host CLI) | one dedicated host (not a mesh node) | User directory (roles `superadmin`, `admin`, `user`, `service`) and WebAuthn sign-in; tranches; node registry; policy, pinholes, routes, exit nodes; the internal CA hierarchy, all signing keys and its own mesh TLS certificate; enrollment approval; certificate revocation lists; NetMap construction and signing; relay configuration and ticket signing; SSH certificate issuance; gate route tables and user assertions; release distribution; audit log, backup and restore. |
| **Relay** | `relay` | dedicated hosts in the built-in `relay` tranche | Enrolls like a node (into tranche `relay`); accepts mTLS connections from nodes; forwards WireGuard and PQ-exchange datagrams between registered nodes that hold valid coordinator-signed tickets; answers UDP echo for NAT discovery; enforces a daily egress cap (with per-node quotas), the coordinator's denylist, its revoked certificate serials and the tranches the coordinator says it serves; reports usage to the coordinator. It is not a mesh peer: no mesh IP, no WireGuard peers, no DNS records. |
| **Gate** | `midway` (formerly `zeropoint`) | hosts in a gate tranche, next to a normal `subspace` daemon | Public HTTPS entry point for published routes under `gate_domain`; gets its route table from the coordinator through the local daemon; enforces per-route rules; verifies coordinator-signed user assertions; proxies to mesh targets over the mesh interface. Only the contracts the client and coordinator must honor for it are specified ([11](11-midway.md)). |

All four binaries share the module `github.com/team-mirae/subspace`; `core/` holds the shared
wire types and algorithms (public-key cryptography of the new design only through
`core/crypto/suite`), and `client/`, `master/`, `relay/`, `midway/` never import each other
(`core/core.go:3-8`, `scripts/check.sh:6-11,41-44`).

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
   browser ──HTTPS──► coordinator web UI (sign-in, /device approval, /ssh-approve, /zp/authorize)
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
It cannot push client updates: release keys are held elsewhere.

What each component trusts, and how it learned it:

| Component | Trust anchor | Learned | Used for |
|---|---|---|---|
| client | public WebPKI roots (+ optional `--ca` file) | OS / build | TLS to `control_host` during enrollment only (first contact, nothing pinned yet) |
| client | coordinator fingerprint | printed by `subspace up` next to the code; shown on the approval page; optionally given beforehand (`--fingerprint`) | the person compares them; the client refuses to enroll without one and refuses to pin a root and key that don't match ([01 §8.6](01-pki.md)) |
| client | coordinator identity key (sx1 hybrid signature key: ECDSA P-521 + ML-DSA-87, suite-tagged, 2727 bytes) | `EnrollResult.coordinator_key`, pinned | NetMap signature ([01 §8.1](01-pki.md)) |
| client | mesh root certificate | `EnrollResult.root_ca` (DER), pinned | every node-endpoint TLS connection to the coordinator (server name `master.<mesh_domain>`, [01 §5.1](01-pki.md)); relay server certificates; installable into the OS trust store on request |
| client | `NetMap.revoked_serials` | signed NetMap | refusing revoked relay certificates ([01 §7](01-pki.md)) |
| client | release keys (Ed25519 + ML-DSA-65) | compiled in | signed release manifests ([10](10-release-and-update.md)) |
| client | peer WireGuard and static KEM public keys | signed NetMap | datapath ([05](05-datapath.md), [06](06-suite-and-keyx.md)); punch-probe and PQ-Init MACs (X25519 static-static, [07](07-relay-protocol.md), [06](06-suite-and-keyx.md)) |
| coordinator | its own root CA | generated at init | node and relay client certificates (mTLS); issues its own mesh TLS certificate |
| coordinator | WebAuthn credentials (with `-attestation-roots`, only keys whose attestation chains to a configured root) | user registration | sign-in, approvals |
| relay | public WebPKI roots (+ optional `--ca` file) | OS | TLS to `control_host` during `relay enroll` only |
| relay | mesh root certificate | `EnrollResult.root_ca`, pinned | node client certificates; TLS to the coordinator (server name `master.<mesh_domain>`), hence the ticket key, denylist and revoked serials |
| relay | relay ticket key (Ed25519), and the retired keys a rotation still overlaps with | `RelaySyncResponse.ticket_key` and `previous_ticket_keys`, replaced when the coordinator sends others | node tickets |
| gate (`midway`) | route-assertion key, mesh root, revoked serials | `GateConfig` via the local daemon's gate socket (the daemon's mesh-root-pinned mTLS connection to the coordinator; not separately signed) | user assertions; upstream service certificates |

Normative consequences:
- A client MUST NOT apply a NetMap whose signature does not verify under the pinned key, and it
  discards a verified map issued before the one it holds ([01 §8.1](01-pki.md)).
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
  (`core/api/coordtls.go:69-101`, `client/daemon/daemon.go:1228-1230`,
  `relay/cmd/relay/main.go:152-154`). The client also refuses to store an approved enrollment
  whose certificate is not for the identity key it holds now, or that was approved after it
  dropped the request (`client/daemon/daemon.go:1250-1269,1303-1336`). It does not verify the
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
| Relay throwaway WG / KEM keys | X25519 / sx1 KEM | relay at enrollment (`relay/cmd/relay/main.go:127-140`) | discarded | `EnrollStart` | none (format requirement only) |
| Service certificate keys | ECDSA (the client generates P-256) or Ed25519 | client on request | the requesting process | service cert | gate, mesh TLS clients |
| Relay registration MAC key | 32 random bytes | relay, per registration | relay + node | `RelayRegistered.key` over TLS | relay and node (counters and MACs on UDP frames in both directions, [07](07-relay-protocol.md)) |
| Punch MAC key, PQ-Init MAC key | 32 bytes, HKDF-SHA256 over X25519(own WG static, peer WG static), salt = both WG public keys sorted, info `subspace-punch` / `subspace-pq-init-auth` | each node, per peer | both peers | never | peers (hole-punch probes, [07](07-relay-protocol.md); every PQ Init, [06](06-suite-and-keyx.md)) |
| PQ PSKs | 32 bytes | per peer pair, derived by `keyx`, rotated every 30 s | both peers | never | WireGuard PSK slot |
| SSH ephemeral user key | Ed25519 | `subspace ssh` per login | client process | `SSHCertRequest.public_key` | sshd via user cert |
| Managed sshd host key | Ed25519 | client | node | `SSHHostRequest.public_key` | ssh via host cert |
| WebAuthn credentials | ES256 (COSE −7), EdDSA (COSE −8) or the PQ algorithms of [02 §6](02-enrollment-and-web.md) | user's authenticator | authenticator | registration ceremony | coordinator |
| Release signing keys | Ed25519 + ML-DSA-65 | release operator (KMS) | outside the mesh | compiled into clients | clients (both MUST verify) |
| ACME account keys | ECDSA P-256 | coordinator, gate | their data dirs | ACME server | ACME server |
| Session, registration, device codes | random tokens | coordinator | coordinator (hashed where stored) | browser / client | coordinator ([02](02-enrollment-and-web.md)) |

The suite also defines a *root signature* (adding SLH-DSA-SHAKE-256s); nothing on the wire uses
it at `fded081` ([06 §2.6](06-suite-and-keyx.md)). Signing contexts for every signature are
listed in [01 §8.5](01-pki.md).

## 5. Deployment variables and naming rules

### 5.1 Deployment variables

Set at `master init` and stored in the coordinator's store (`core/validate/validate.go:113-125`,
`master/cmd/master/main.go:106-135`). Only `relay_domain` can change after init
(`master/db/db.go:299-309`, `master/hostctl/relay.go:326-349`).

| Variable (JSON) | Init flag (default) | Meaning |
|---|---|---|
| `control_host` | `-control-host` (a built-in default naming an upstream deployment; always set it) | public hostname of the coordinator (web UI, enrollment, node API); coordinator origin is `https://<control_host>` |
| `webauthn_rp_id` | `-rp-id` (= `control_host`) | WebAuthn relying-party ID |
| `mesh_domain` | `-mesh-domain` (built-in upstream default; always set it) | internal DNS suffix; root CA name constraint |
| `mesh_cidr` | `-mesh-cidr` (required, comma-separated) | mesh address space |
| `gate_domain` | `-gate-domain` (built-in upstream default; always set it) | public zone for gate routes |
| `relay_domain` | `master config set relay_domain <d>` (unset) | zone for relay endpoint names; omitempty |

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
`master`, `subspace`, `zeropoint`, `localhost` (`core/validate/validate.go:16-18`). `master`
replaced `hyperspace` in this list; `midway` is **not** reserved (so a node, tranche or route
may be called `midway`), while the old gate name `zeropoint` still is. Note: docs/spec.md §0
lists only the first five. `master` is also the label of the coordinator's mesh TLS name
`master.<mesh_domain>` (`core/api/coordtls.go:27-35`); being reserved, no node, tranche or
service name can collide with it, and no tranche intermediate can issue it (§5.4,
[01 §3.8](01-pki.md)).

**Label** (`core/validate/validate.go:45-63`) — used for node names (incl. relay names), tranche
names, group names, route hosts and service-certificate names:
- 1–63 bytes; only `a-z`, `0-9`, `-`; `-` not first or last (consecutive hyphens allowed);
  digits may lead. Equivalent regex: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.
- MUST NOT be a reserved label.
- Errors: `name "X": must be 1-63 characters`, `name "X": only lowercase letters, digits and
  inner hyphens are allowed`, `name "X" is reserved`.

**Node names** (`validate.NodeName`, `core/validate/validate.go:23-43`): a *new* node name
(enrollment, `node rename`) must also not be one of `wpad`, `isatap`, `autodiscover`,
`autoconfig`, `local`, `localdomain`, `broadcasthost`, `ip6-localhost`, `ip6-loopback`,
`ip6-localnet`, `ip6-allnodes`, `ip6-allrouters` (names resolvers and browsers look up on their
own, or that hosts files give the machine; error `name "X" is reserved for nodes`), nor any
tranche's name; and a new tranche can't take a node's name. Nodes that hold such a name already
keep it ([02 §3.4](02-enrollment-and-web.md), [13 §13.2.8](13-coordinator-internals.md)).

**Domain** (`core/validate/validate.go:84-101`): 1–253 bytes, no trailing dot, at least two
dot-separated labels, each of which passes Label **or** is a reserved label (so
`subspace.example.net` and `master.example.net` are valid).
**Interop note:** the reserved-label exemption is case-insensitive while Label is lowercase-only,
so e.g. `WWW.example.net` and `_zp.example.net` pass Domain.

**Usernames** (`core/model/model.go:97-111`): `^[a-z][a-z0-9._-]{0,31}$` (1–32 bytes; also a
valid SSH principal). Reserved service user: `svc-relay` (owns every relay; cannot sign in or
hold credentials, `master/db/db.go:138-140,361-362,455-456`). Every user has exactly one role:
`superadmin`, `admin`, `user` or `service` (service accounts never sign in;
`core/model/model.go:31-38,74-76`; rules in [02](02-enrollment-and-web.md) and
[13](13-coordinator-internals.md)).

**Relay endpoint host** (`core/validate/validate.go:180-197`): an IP literal, or a Domain that is
strictly under `relay_domain` (not equal to it). With `relay_domain` unset only IP literals are
accepted.

### 5.3 Address space

**MeshCIDR** (`core/validate/validate.go:199-229`): every prefix canonical (no host bits),
private (IPv4 RFC 1918 `10/8`, `172.16/12`, `192.168/16`; IPv6 ULA `fc00::/7`), not overlapping
`100.64.0.0/10`, not overlapping each other; **exactly one** IPv4 prefix and **at most one**
IPv6 prefix.

- Each tranche (except the relay tranche) has a canonical IPv4 `subnet4`; default: the first
  free /16 inside the IPv4 mesh prefix in ascending order (`master/db/db.go:1000-1034`).
- A node's `mesh_ip4` (at enrollment approval and at `master node demote`) is allocated
  **round robin** (`AllocIP4`, `master/coord/coord.go:473-516`): starting after the tranche's
  `last_ip4` (the address handed out last, stored in the tranche row), the next host address of
  the tranche subnet not used by any node, wrapping from the broadcast address to the first host
  address; network and broadcast addresses are skipped; subnets longer than /30 have no host
  addresses. On a tranche without `last_ip4` the search starts after the highest address in use
  in the subnet. A deleted node's address is therefore not reused until the subnet wraps around.
- v0.6.0-next assigns no IPv6 mesh addresses (`mesh_ip6` and `subnet6` are always absent), even
  if an IPv6 prefix is configured.
- Relays have no mesh address.

### 5.4 Mesh names

| Object | Name | Source |
|---|---|---|
| tranche zone | `<tranche>.<mesh_domain>` | `master/coord/coord.go:301` |
| node | `<node>.<tranche>.<mesh_domain>` | `master/coord/netmap.go:35-37` |
| relay identity | `<relay>.relay.<mesh_domain>` | same rule, tranche `relay` |
| service | `<service>.<node>.<tranche>.<mesh_domain>` | `master/coord/nodeapi.go:524` |
| coordinator (mesh TLS server name; SNI only, no DNS record) | `master.<mesh_domain>` | `core/api/coordtls.go:27-35` |
| route (public) | `<route host>.<gate_domain>` | `master/coord/gate.go:48` |
| relay endpoint (public) | `<anything>.<relay_domain>` or IP literal | §5.2 |

Node names are unique mesh-wide (all tranches), enforced at enrollment approval
(`master/coord/enroll.go:597-602`). The apexes `<mesh_domain>` and `<tranche>.<mesh_domain>`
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

## 6. Identifier formats

| Identifier | Format | Source |
|---|---|---|
| Store ids: user, node, tranche, credential, key, pinhole, route, … | 16 CSPRNG bytes, RFC 4648 base32 **without padding**, lowercased: 26 chars of `[a-z2-7]`, e.g. `k5xq3m7c2vbn4yhz6wq2r3t4ua` | `master/db/db.go:276-282` |
| Singleton row ids | `policy`, `deployment`, `host` | `master/db/db.go:243,263,273` |
| Node id in certificates | subject `serialNumber` attribute = node store id | [01 §3.4](01-pki.md) |
| Certificate serial (text) | lowercase hex, no leading zeros | [01 §2](01-pki.md) |
| Device code | 32 CSPRNG bytes, base64url unpadded (43 chars) | `master/coord/enroll.go:331-333` |
| User code | 8 letters from `BCDFGHJKLMNPQRSTVWXZ`, hyphen after the 4th: `WDJB-MJHT`; input is normalized (trim, drop spaces, upper-case, insert hyphen if 8 chars without one) | `master/coord/enroll.go:138-153,204-210` |
| Coordinator fingerprint | 32 upper-case hex digits in eight groups of four joined by `-`, e.g. `3F9A-0C21-…` (39 chars) | [01 §8.6](01-pki.md), `core/api/coordtls.go:115-139` |
| SSH approval id | 12 CSPRNG bytes, base64url unpadded (16 chars) | `master/coord/ssh.go:172-176` |
| Assertion `jti` | 18 CSPRNG bytes, base64url unpadded (24 chars) | `master/coord/gate.go:220-228` |
| Session / registration tokens | CSPRNG, base64url unpadded; stored as hex SHA-256 | `master/auth/auth.go:125-136` |
| WireGuard public key | 32 bytes; standard base64 (padded) in JSON | `core/model/model.go:513-514` |
| Static KEM public key (sx1) | 1701 bytes, untagged; standard base64 in JSON (2268 chars) | `core/model/model.go:493-496` |
| Coordinator identity public key | 2727 bytes, suite-tagged (`00 01` ‖ 2725-byte sx1 signature key); standard base64 in JSON (3636 chars) | `master/ca/ca.go:431-434` |
| Versions | `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`), a build version `vX.Y.Z-N-g<hex>[-dirty]` (what `fded081` builds report), or a non-release string such as `dev` | §9 |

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
| `uint64`, `uint32`, `uint16`, `int` | JSON numbers; versions are `uint64` and may exceed 2^53 in principle (node-map versions are about 1.8×10^12, since the live-state counter starts at Unix milliseconds, 03 §5.5; still below 2^53). `RelaySyncResponse.version` and `GateConfig.version` are digests of the content, not counters: any 64-bit value except 0, to be compared for equality only and never ordered (`core/api/api.go:462-466,736-741`); a JSON parser that reads numbers as IEEE doubles corrupts them |
| nil slice / map | `null` (not `[]`). Fields that the coordinator always initializes (e.g. NetMap `peers`, `inbound`, `dns`, `search_domains`) are `[]` when empty. |
| struct field order | declaration order (matters only for signed bytes: [01 §8.4](01-pki.md)) |

- `omitempty` omits `false`, `0`, `""`, nil/empty slices and maps; it never omits structs
  (`time.Time`, `netip.*`). `omitzero` omits a value equal to its zero value (or whose
  `IsZero()` is true): this is how optional `time.Time` and `netip.Addr` fields disappear.
  Field tables in each document state which applies.
- **Unknown fields are ignored** by every decoder on the wire. The only strict decoder is the
  coordinator's named-policy JSON (host command input, `master/coord/policynames.go:204-212`).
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
hashing or comparing. At `fded081`:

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
  [01 §5.1](01-pki.md). **TLS 1.3 only** (`master/cmd/master/listen.go:51-56`): a client, relay
  or browser that offers at most TLS 1.2 can't connect. A client and a relay MUST offer
  TLS 1.3; the client refuses anything lower on every coordinator connection
  (`core/api/coordtls.go:63-66`, `client/control/control.go:97-98`), the relay on its pinned
  connection (its first-contact connection still allows 1.2,
  `relay/coordclient/coordclient.go:65-66`). HTTP/2 (at most 32 concurrent streams per
  connection) and HTTP/1.1. Port 80 only redirects (301) and serves ACME HTTP-01.
- **Connection pools** (reworked in v0.5.13 and v0.5.14; `core/ratelimit/conn.go:15-72,830-895`,
  `master/cmd/master/listen.go:58-129`, `master/cmd/master/main.go:264-267,365-376`,
  `master/coord/renew.go:91-119`). Every listener (443, and 80 in ACME mode) sorts its
  connections into three pools:
  - *Pending*: every accepted connection, until its first HTTP request. At most a quarter of
    `-max-anon-conns` (at least 16; 256 by default), per client address
    `max(-max-anon-conns-per-client, -max-conns-per-client)` (64 by default); a quarter of the
    pending room is kept for client addresses that held a node connection within the last hour
    (remembered across restarts). A pending connection that has made no request after 15 s is
    closed. New connections are also paced per client address: a burst of 64 (at least
    `-max-conns-per-client`), then one per 125 ms; one over the pace is closed on arrival.
  - *Node*: at its first request, a connection whose TLS handshake carried a client
    certificate that is the node's **current** certificate (unexpired, on record, not retired,
    node not deleted: standing *current* of [01 §5.2](01-pki.md)): at most `-max-conns`
    (default 1024) per listener, `-max-conns-per-client` (default 64) per client address and 8
    per node; never displaced, with the 2-minute idle timeout.
  - *Anonymous*: every other connection, **including one with a certificate that is good for
    renewing only**, revoked, unknown, or over the node pool's limits: at most
    `-max-anon-conns` (1024) and `-max-anon-conns-per-client` (8) per client address; closed
    after 15 s idle, at its first idle moment after 60 s, after 5 min whatever it is doing,
    and when one write of a response makes no progress for 15 s. A full pool makes room by
    closing the connection idle longest, or with none idle one of the network holding the most.

  Per-client limits count an IPv4 address or IPv6 /64, twice that per /56, four times per /48
  or IPv4 /24 (so 32 anonymous connections per /24); a 6to4 (`2002::/16`) or NAT64
  (`64:ff9b::/96`) address counts as the IPv4 address it carries
  (`core/ratelimit/ratelimit.go:111-178`). Details in [02 §8.5](02-enrollment-and-web.md) and
  13 §13.8. Every node behind one public address needs one connection, so an implementation
  SHOULD keep to one connection per node (HTTP/2), MUST present its node certificate in the TLS
  handshake of every connection it holds open (not only where a request needs it), MUST send
  its first request within 15 s of connecting, MUST open new connections after a renewal
  ([01 §5.1](01-pki.md)), and MUST retry a request on a new connection when an anonymous one is
  closed under it.
- The same listener presents two server certificates, chosen by SNI: the public certificate for
  `control_host` (browsers, enrollment) and the mesh TLS certificate for `master.<mesh_domain>`
  (enrolled clients and relays, for everything except enrollment). Clients always connect to
  `control_host` and send `Host: <control_host>`; only the SNI and the trusted root differ
  ([01 §5.1](01-pki.md)).
- One listener and one Go `http.ServeMux` serve both the web UI and the node API
  (`master/web/web.go:126-195`, `master/coord/nodeapi.go:29-45`).

### 8.2 Endpoint map

| Method + path | Auth | Spec |
|---|---|---|
| `POST /api/v1/enroll/start`, `POST /api/v1/enroll/poll` | none | [02](02-enrollment-and-web.md) |
| `GET /api/v1/root.pem` | none; returns the root as PEM, `Content-Type: application/x-pem-file` | [03](03-node-api.md) |
| `POST /api/v1/node/sync`, `/renew`, `/service-cert`, `/ssh-cert`, `/ssh-host-cert`, `/gate`, `/release`; `GET /api/v1/node/release/{version}/{platform}/{name}` | node mTLS ([01 §5.2](01-pki.md)) | [03](03-node-api.md), [09](09-ssh.md), [10](10-release-and-update.md), [11](11-midway.md) |
| `POST /api/v1/relay/sync` | node mTLS, active relay only | [08](08-relay-coordinator.md) |
| `GET /device`, `GET /ssh-approve`, `GET /zp/authorize`, `GET /`, `GET /home`, `GET /register/{token}`, `POST /api/{register,login,keys,device,ssh,logout}/…`, `GET /static/…` | browser session / WebAuthn | [02](02-enrollment-and-web.md), [09](09-ssh.md), [11](11-midway.md) |
| `GET /healthz` | none; `200`, body `ok\n`; `503`, body `unhealthy\n`, when the store doesn't answer within 2 s or the coordinator reports a problem (`master/web/web.go:259-283`) | [13](13-coordinator-internals.md) |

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
  bytes) (`core/api/api.go:48`, `master/coord/nodeapi.go:57-89`). Longer bodies are silently
  truncated and then fail to parse → 400 `malformed request`. The body MUST arrive within 15 s
  of the handler starting to read it; a body that doesn't is also answered 400 `malformed
  request`.
- **Body limit (web JSON API):** 64 KiB, exceeding it → 413 `{"error":"request too large"}`;
  these endpoints also require `Origin` = `https://<control_host>` exactly and a `Content-Type`
  starting with `application/json`, else 403 `{"error":"cross-origin or non-JSON request
  refused"}` (`master/web/web.go:41,455-472`). The body has 15 s to arrive, else 408
  `{"error":"the request did not arrive in time"}`.
- No custom request headers, no API version header, no auth header: node authentication is the
  TLS client certificate only. `User-Agent` is Go's default.

### 8.4 Responses

- JSON responses: `Content-Type: application/json`, body = Go `json.Encoder` output, i.e. the
  JSON value followed by a single `\n` (`master/coord/nodeapi.go:47-51`).
- **Error body:** `{"error":"<human-readable message>"}` (`core/api/api.go:597-600`). Messages are
  informative, not stable identifiers; clients MUST branch on the status code only (the client
  and relay show the message to the user). If the body is missing or not JSON, clients use the
  HTTP status text (`client/control/control.go:239-244`).
- **Internal failures.** A node API failure that is not the caller's own (a store constraint, a
  failed commit, a CA failure) is answered with the generic message `the coordinator could not
  complete this request; try again later` and the detail is logged (`publicErr`,
  `master/coord/nodeapi.go:539-570`). The status code is the one the failure would have had.
- Headers on **every** coordinator response (`master/web/web.go:240-253`; the content-hashed files under `/static/` replace `Cache-Control` with `public, max-age=31536000, immutable`, `master/web/static.go:86`):
  `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`,
  `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy: publickey-credentials-get=(self), publickey-credentials-create=(self)`,
  and `Strict-Transport-Security: max-age=63072000` when the origin is `https://`.
  `GET /zp/authorize` overrides `Referrer-Policy` with `origin`, so that the browser's POST to
  the gate carries the coordinator's origin (`master/web/web.go:1001`; 11).
- **Status codes used by the node API** (exact per-endpoint lists in each document):

| Code | Meaning on the node API |
|---|---|
| 200 | success, JSON body |
| 202 | enrollment still pending; body is an error JSON (`waiting for approval`) — clients MUST treat 202 as "poll again", not as success |
| 204 | long-poll ended with no change (sync, relay sync, and the gate configuration when asked as a long-poll, [11](11-midway.md)); empty body |
| 400 | malformed JSON or invalid field (e.g. `bad static KEM public key` on enroll/start); a body that didn't arrive in time |
| 401 | node certificate missing, invalid, or one that will never be accepted (node deleted, or the certificate is not on record for the node, [01 §5.2](01-pki.md)); the client MUST fail closed (remove all peers). The client keeps asking with a growing, jittered pause (30 s up to 15 min, or `Retry-After` if longer), and first retries once with a newer certificate if a renewal finished meanwhile (`client/daemon/sync.go:344-371`) |
| 403 | refused by policy or state (inactive node, wrong tranche for the endpoint, enrollment denied, …); `enroll/start` with an `Origin` header other than the coordinator's own (`master/coord/nodeapi.go:98-105`) |
| 404 | release file not found |
| 409 | the certificate is good for renewing only: its identity (owner, tranche, name) differs from the store, or it is expired or superseded by one already in use. Renew, then repeat the call ([01 §5.2](01-pki.md), [01 §9](01-pki.md)). On `enroll/start`: the same signed request was sent already ([02 §3.4](02-enrollment-and-web.md)) |
| 410 | enrollment code unknown or expired |
| 421 | only with `master serve -node-api-mesh-only`: a node endpoint (`/api/v1/node/…`, `/api/v1/relay/sync`) reached without SNI `master.<mesh_domain>`; body `{"error":"the node API is served only under the mesh certificate (master.<mesh_domain>); update this client"}` (`master/coord/meshtls.go:93-109`). Checked before node authentication. |
| 428 | on `ssh-cert`: the certificate needs a security-key touch; body carries the approval URL ([09](09-ssh.md)). On `sync` (`SyncReportNeeded`): the request carried only a `report_hash` the coordinator holds no report for; repeat it with the full report ([03](03-node-api.md)) |
| 429 | rate limited, with `Retry-After: <seconds>` and body `{"error":"too many requests; try again in <n>s"}`: per node on **every** authenticated node endpoint, per client address and network on enroll/start (`master/coord/limits.go:42-74,182-235`, `master/coord/nodeapi.go:33-44`; [02 §3.6](02-enrollment-and-web.md)); also renew while the node certificate is not yet due ([01 §9](01-pki.md)); also, with `Retry-After: 1` and `{"error":"replaced by a newer sync from this node"}`, a sync that was waiting when the same node sent another one (one sync per node at a time, `master/coord/nodeapi.go:219-226`). Clients SHOULD wait at least `Retry-After`. The client does (since v0.5.13): it reads `Retry-After` as seconds or an HTTP date, caps it at 2 h, and waits the longer of it and its own backoff, on sync and on enrollment polling (`client/control/control.go:143-182`, `client/daemon/sync.go:234-245`, [03 §6.1](03-node-api.md)). |
| 500 | internal error |
| 503 | a signing key the endpoint needs does not exist yet (route key, ticket key); `enroll/start` when a pending-request cap is reached and nothing old enough can make room, with `Retry-After: 30` ([02 §3.5](02-enrollment-and-web.md)) |

### 8.5 Timeouts and long polling

| Parameter | Value | Bound by | Source |
|---|---|---|---|
| Long-poll hold (sync, relay sync) | 55 s (`DefaultLongPoll`), then 204 | coordinator | `core/api/api.go:49`, `master/coord/coord.go:198` |
| Client total request timeout | 75 s (long poll + 20 s); release downloads: 30 min | client, relay | `client/control/control.go:129-141,61-63`, `relay/coordclient/coordclient.go:97-116` |
| Client response-header timeout | 70 s (long poll + 15 s) | client, relay | same |
| Idle connection timeout | 90 s client; 2 min server (node connections; anonymous ones §8.1) | both | same; `master/cmd/master/listen.go:37-41` |
| Server read-header timeout | 10 s (headers at most 64 KiB) | coordinator | `master/cmd/master/listen.go:37-41` |
| Request body | 15 s to arrive | coordinator | §8.3 |
| TCP keep-alive | 60 s idle (coordinator listener and client); client sends an HTTP/2 ping after 60 s without data and drops the connection if unanswered for 10 s | coordinator, client | `master/cmd/master/listen.go:25-29`, `client/control/control.go:33-54` |
| Client sync retry after a failure | decorrelated jitter: a random wait from 1 s to 3 × the previous one, at most 60 s, or `Retry-After` if longer; after a 401 the same from 30 s to 15 min | client | `client/daemon/sync.go:24-79`; [03 §6.1](03-node-api.md) |
| Client response body read limit | 64 MiB, 1 MiB for SSH cert; a larger answer is an error, not a truncation | client (the relay reads at most 4 MiB, `relay/coordclient/coordclient.go:141`) | `client/control/control.go:56-60,190-201,480` |

A coordinator MUST answer a long poll within 55 s ± a few seconds so that clients (70 s header
timeout) do not abort; a client MUST allow at least 60 s. Retry/backoff rules per endpoint are
in [03](03-node-api.md) and [08](08-relay-coordinator.md).

## 9. Versioning

### 9.1 No compatibility with v0.5.x

v0.6.0-next is a new network that replaced the v0.5.x network outright: every device enrolls
again and every user registers their keys again (`docs/deploy-next.md`). Nothing negotiates
between the two generations. Concretely, between a v0.5.x component and a v0.6.0-next one:

- **Enrollment.** A v0.5.x client or relay sends a 1184-byte ML-KEM-768 key in
  `mlkem_static_pubkey`; `master` refuses it with 400 `bad static KEM public key`
  (`master/coord/enroll.go:221-228`). A v0.6.0-next client sends a 1701-byte sx1 key, which a
  v0.5.x coordinator refuses by size.
- **Pinned coordinator key and map signature.** v0.5.x pins a raw 32-byte Ed25519 key and
  verifies Ed25519 over `subspace-netmap-v1\x00` ‖ payload; `master` hands out a 2727-byte
  suite-tagged sx1 key and signs maps with sx1 under the context `subspace netmap`
  ([01 §8.1](01-pki.md)). Neither side verifies the other's maps, and the fingerprints differ.
- **Mesh TLS name.** Enrolled components send and verify the SNI `master.<mesh_domain>`; a
  v0.5.x coordinator serves `hyperspace.<mesh_domain>` (and has another root), so every pinned
  connection fails TLS verification, in both directions.
- **PSK exchange.** `keyx` (Init `0x11`, Resp `0x12`, Conf `0x13`, Ack `0x14`, sx1 KEM) replaced
  the v2 ML-KEM-768 exchange; a v0.5.x node and a v0.6.0-next node never complete an exchange,
  so they keep the random placeholder PSK (`client/daemon/daemon.go:677-687`) and no WireGuard
  handshake between them succeeds ([06 §10](06-suite-and-keyx.md)).
- **Client state.** A v0.6.0-next client that loads a state file without `kem_key` (as v0.5.x
  wrote them) discards it: fresh keys, `server` cleared, the node must enroll again
  (`client/state/state.go:95-103`).
- **Coordinator store.** The identity key record of a v0.5.x store holds an Ed25519 seed, which
  `master` can't load as a suite key (`master/ca/ca.go:246-261,338-343`); a new network starts
  with `master init` ([01 §10](01-pki.md)).

Formats the redesign did not touch (relayproto, tickets, SSH certificates, gate assertions,
release manifests) are still specified in their chapters, but a component of one network can't
take part in the other because of the points above.

### 9.2 Versions and capabilities

- **API path version:** all node-facing endpoints live under `/api/v1/`. There is no version
  negotiation header. `api.ProtocolVersion = 1` exists in `core/api/api.go:47` but is never sent.
- **Signing contexts** carry their own names (`subspace-enroll-v1`, `subspace netmap`,
  `subspace-zeropoint-assertion-v1`, and the sx1 and `keyx` labels); see [01 §8.5](01-pki.md).
- **Software versions:** each binary reports `core.Version`, set at link time; release builds are
  `vX.Y.Z`, others (e.g. `dev`) are non-release (`core/core.go:10-12`). `fded081` has no tag:
  its builds report what `git describe --tags --always --dirty` prints, a build version such as
  `v0.5.14-16-gfded081` (`scripts/deploy-next.sh:43`), which is **not** a release version.
  Clients send it as `client_version` in `EnrollStart` and every `SyncRequest`; relays send it
  in enrollment (with `datapath` `relay`) and `RelaySyncRequest.version`.
- **Version sanitizing (coordinator):** a reported version is kept only if, lower-cased, it is
  1–64 bytes of `a-z 0-9 . - + _` (`master/coord/enroll.go:170-177`). At enrollment anything else
  (when non-empty) is refused with 400 `bad client version`; on sync and relay sync it is
  recorded as `""` (unknown), which every version gate below treats as "older"
  (`master/coord/nodeapi.go:380-381`, `master/coord/relay.go:382`).
- **Version comparison** (`core/release/release.go:188-292`). Three forms:
  - `ParseVersion`: exactly `vX.Y.Z` (regex `^v(\d+)\.(\d+)\.(\d+)$`); the only form a release
    manifest may carry.
  - `Order(a, b)`: both must be *build versions*, `vX.Y.Z`, `vX.Y.Z-N-g<4–40 hex>`, either
    optionally followed by `-dirty` (what `git describe --tags --dirty` prints). They compare
    by X, Y, Z, then N (commits after the release; absent = 0), then dirty after clean. So
    `v0.5.14-16-gfded081` is newer than `v0.5.14` and older than `v0.5.15`. Anything else
    (`dev`, a bare commit hash) is an error (`ErrUnordered`), not "older than every release".
  - `Compare(a, b)`: `Order`, except that a version that can't be ordered sorts below every
    one that can, and two such compare equal.
  The client's update decision uses `Order`: a running version that can't be ordered MUST NOT
  be updated unless the operator allowed it ([10](10-release-and-update.md);
  `client/daemon/update.go:143-166`).
- **Feature selection per peer: capabilities first, then version.** Two wire forms are chosen
  per peer by the client. The coordinator states them in the map as `Peer.caps`
  (`core/api/api.go:533-554`), with two names:

  | Peer cap | Form used with the peer | Otherwise |
  |---|---|---|
  | `punch2` | hole-punch probes are sent as Punch2, and the old Punch from that peer is not answered ([07](07-relay-protocol.md)) | probes are sent as the old Punch, and it is answered (Punch2 is answered from any peer) |
  | `pq-large-fragments` | the first Init of a `keyx` exchange goes in fragments of 1200 bytes, three of them under sx1 ([06 §6](06-suite-and-keyx.md)) | fragments of 1100 bytes, four under sx1 (retries always; both sizes are accepted from anyone; a response takes the form its Init came in) |

  The coordinator gives a peer both names when it runs with `-withhold-from-old-clients`, when
  the entry is a bare reply-only one (made only between two nodes that send session tokens),
  or when the peer itself sent a session token and reports a **release** version `vX.Y.Z` ≥
  v0.5.8; otherwise none (`peerCaps`, `master/coord/netmap.go:222,338-386`). The client decides
  by `caps` when **any** peer of the map carries a cap (a peer with none then gets the old
  forms), and otherwise by `Peer.client_version`: a release `vX.Y.Z` ≥ v0.5.8 gets the new
  forms; empty, `dev` and build versions such as `v0.5.14-16-gfded081` get the old ones
  (`capsAware`, `peerHas`, `peerSince`, `client/daemon/apply.go:94-132,394,413`). Unknown cap
  names MUST be ignored. Sources for the forms: `client/relaynet/magicsock.go:232-240,424-463`,
  `client/pq/pq.go:111-118`.

  **The live deployment** runs `master serve -withhold-from-old-clients`
  (`deploy/next/install-master.sh:47-54`), so every peer of every map carries both caps and
  every pair uses Punch2 and the 1200-byte fragments. Without the flag, a `fded081` build
  (reporting a build version, not a release) would get both caps only on bare entries.
  **Interop note:** a compatible client MUST accept and send both forms of each pair (it can't
  know what a coordinator will say), and SHOULD choose by `Peer.caps` as the client does.
- **Not gated any more.** Every Init is sent authenticated (InitAuth envelope) to every peer, and
  an Init without the envelope is not handled at all (`client/pq/pq.go:105-110,1059-1072`); a
  compatible client MUST send authenticated Inits only and MUST NOT act on an unauthenticated
  one ([06](06-suite-and-keyx.md)). SSH user certificates carry only the target-bound principal
  `<login>@<target fqdn>`, whatever the target reports (`master/coord/ssh.go:323-327`;
  [09](09-ssh.md)).
- **Feature selection by capability.** Optional behavior is negotiated by name; unknown names
  MUST be ignored by every party (`core/api/api.go:143-204,391-416`):

  | Name | Sent in | Meaning | Where |
  |---|---|---|---|
  | `kem-hash` | `SyncRequest.caps` (client → coordinator); `Subspace-Sync-Caps` response header (coordinator → client) | the client keeps peers' static KEM keys by node id; the coordinator may then send `Peer.mlkem_static_sha256` in place of a key it sent before, and the client asks again with `need_kem` when it lacks one | [03](03-node-api.md), [04](04-netmap-and-policy.md) |
  | `report-hash` | same | the client may send `report_hash` in place of an unchanged report. It MUST do so only when the sync before this one was answered 200 or 204 with `report-hash` listed in `Subspace-Sync-Caps`. The coordinator answers 428 when it holds no report under the hash | [03](03-node-api.md) |
  | `bind-check` | `RelayRegister.caps` (node → relay); `RelayRegistered.caps` (relay → node, the ones it will use) | UDP bindings are confirmed (BindAck with a nonce, echoed by the node) before the relay delivers to them | [07](07-relay-protocol.md) |

  The coordinator lists `kem-hash, report-hash` on every answer to a sync
  (`master/coord/nodeapi.go:171-173`); the client sends both in `caps`
  (`client/daemon/sync.go:199-201`, `client/control/control.go:346-349`) and `bind-check` to
  relays (`client/relaynet/relaynet.go:563`).
- **Session token.** `SyncRequest.instance` is a random token the client makes each time it
  brings the tunnel up; the coordinator keeps it only if it is 1–32 bytes of `a-z 0-9`
  (`master/coord/enroll.go:179-186`, `master/coord/nodeapi.go:381`) and passes it on as
  `Peer.instance` to the peers that may open connections to the node (and to a node that may
  use the peer as its exit). Between two nodes that both send a token, and always with
  `-withhold-from-old-clients` (the live setting), the coordinator trims the map entry of a peer
  the node may only answer to node id, keys and mesh addresses
  (`master/coord/netmap.go:185-222`, `master/cmd/master/main.go:263`;
  [04](04-netmap-and-policy.md)). A client MUST send a token, MUST cope with such trimmed
  peers and MUST re-key a peer whose token changed ([04](04-netmap-and-policy.md),
  [06](06-suite-and-keyx.md)).

## 10. Differences from the design documents

- `docs/spec.md` at `fded081` still describes the v0.5.x system: the coordinator as
  `hyperspace`, the gate as `zeropoint`, Ed25519 map signatures, static ML-KEM-768 keys and the
  v2 PQ exchange. The new system is described only in `docs/deploy-next.md` and in code
  comments. This contract follows the code. (Code comments lag too: the package comment of
  `master/ca` still calls the identity key Ed25519, `master/ca/ca.go:18`, and `core/crypto/suite`
  names the master's identity among the keys meant for the root signature,
  `core/crypto/suite/suite.go:52-58`, while `ca.NewSuiteKey` uses the everyday signature.)
- Reserved labels: code adds `master`, `subspace`, `zeropoint`, `localhost` to spec §0's list.
- docs/spec.md §0 says `config set` may change deployment variables; the code allows only
  `relay_domain` after init.
- docs/spec.md §3c/§6 describe a ULA IPv6 range per tranche; v0.6.0-next assigns no IPv6 mesh
  addresses.
- docs/spec.md §6 puts the owner and tranche in certificate extensions; the code puts them in
  subject `OU` attributes ([01 §3.4](01-pki.md)). Its "coordinator-pushed denylist" exists as
  `revoked_serials` and is enforced by relays, the gate and (for relay certificates) clients,
  not by the coordinator's own TLS listener ([01 §7](01-pki.md)).
- docs/spec.md §5 describes the coordinator fingerprint as "SHA-256 over the mesh root and
  coordinator identity key, 128 bits"; the code also hashes a context string and length prefixes
  ([01 §8.6](01-pki.md)).

## 11. Open questions

1. `EnrollStartResponse.expires_at` and some other timestamps are encoded in the coordinator
   host's local time zone; whether any client depends on `Z` is unverified (Go clients do not).
2. `ProtocolVersion` is unused; how a future v2 API will be negotiated is undefined.
3. The suite tag would let a client tell a key of another suite from an sx1 key, but nothing
   specifies how a network would move to a second suite (a new pinned key means enrolling
   again, [01 §8.1](01-pki.md)).
4. The coordinator still answers node endpoints under the public certificate unless an operator
   sets `-node-api-mesh-only`, which the live deployment does not set
   (`deploy/next/install-master.sh:53`); no v0.6.0-next client or relay uses that path after
   enrollment ([01 §5.1](01-pki.md)).
