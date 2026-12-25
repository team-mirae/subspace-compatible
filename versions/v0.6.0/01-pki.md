<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 01 — PKI, TLS and signing keys (subspace v0.6.0)

This document specifies the internal X.509 hierarchy, every certificate profile the coordinator
issues, every TLS connection in the system, how node identity is read from a certificate,
revocation, and every non-X.509 signing key with its exact signing input.

Citations are `path:LINE` relative to commit `3724ec6` (tag `v0.6.0`, branch `main`). "Go" means Go
1.27.5 or later (`go.mod:3`), whose `crypto/x509` defaults are part of the profile below.

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No
certificate profile, key, signature or signing context changed. §3.7: a certificate from the public CA
that can't be stored is served all the same, and the ACME account is logged, for a CAA record. §5.1: how
the coordinator counts the HTTP/2 requests of a connection, and the pace at which it reads from
connections without a node certificate. §5.3: who makes room when a relay's pre-handshake budget is full.

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). No
certificate profile, key, signature or signing context changed. §3.6, §7.2 (new): how many unexpired
certificates a node, and all nodes of one owner together, may have on record; past that a service
certificate is refused with 429. §7.1: the limits on renames by a node or its owner, and that such a
rename waits until the certificates it revokes can be issued again. §5.1: request headers of 16 KiB at
most, four HTTP/2 requests at once and a pace of requests on a connection without a current node
certificate; clients and relays follow no redirect. §5.3: a source that holds its share of a relay's
pre-handshake budget makes room with its own oldest connection. §3.7: which certificate the ACME
client goes on serving.

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). No
certificate profile, key, signature or signing context changed. §5.1: the coordinator, a relay and
the gate accept at most four certificates from a peer and follow a chain through intermediates with
ECDSA P-256 keys only; no node of this network sends anything else. §5, §5.1: a relay enrolls over
TLS 1.3 only. §5.3: a client certificate that fails a relay's checks always gets the same alert. §3.7: the ACME
client takes an `https` directory only, refuses a certificate that lacks a name it asked for, and
waits before it replaces one that is due already when issued. §8.2: what a rotation of the relay
ticket key with no overlap stores, and that the new key is always the newest.

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). Nothing in this chapter changed.

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`, 112 commits, 14 of them merges;
README §4). No certificate profile, TLS connection, signing key or signing context changed. §3.4, §7.1: a
node can't newly take a name that answers for the short name of an operator's DNS record. §7.1: the
account page answers for a limited number of names, and the commit of a rename asks again whether
its approver still counts. §8.1: a network map may arrive as what changed in the map the client
holds; what is verified is the same signed payload. §8.2: the order of `dsts` in a ticket bundle now
has a meaning for compact deliveries. §8.5: one new HKDF label, `subspace-pq-frames`, for sealed
key-exchange frames. Corrected from the last contract: who may take a freed name, and when (§7,
§7.1).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). No certificate profile, key or signing context changed. §3.5: a relay keeps a renewed chain only if the chain is one it can use. §8.1: the coordinator signs maps with a low ECDSA `s`; verifiers still accept either. §8.3: the coordinator signs a gate assertion for `user` routes only. §8.6: the fingerprint can be read on the master host with `master fingerprint`. "Go" below is Go 1.27.5 or later (`go.mod`).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). Nothing in this chapter changed.

Terminology: `mesh_domain`, `control_host`, `gate_domain`, `relay_domain` are the deployment
variables of [00-overview.md §5](00-overview.md). Examples use `mesh.example.net`,
`control.example.net`, `gate.example.net`. The coordinator binary is `master`; the gate binary
is `midway`.

**What v0.5.16 changes here** (against v0.6.0-next): the signing context of gate user
assertions is `subspace-midway-assertion-v1\x00` (was `subspace-zeropoint-assertion-v1\x00`;
§8.3, §8.5), and `gate_domain` can change after init while the root certificate keeps the value
it was made with among its excluded names (§3.1). On top of that, from the hardening commits
that follow (called *round-9* below: on upstream `main` after `2b5e305`, never released under
a version of their own), from v0.5.15 and from v0.5.16:

- *v0.5.15:* a node is renamed by an admin, by itself (`POST /api/v1/node/rename`) or by its
  owner on the account page; all three retire its certificates in the same way, and the node
  renews into the new name (§5.2 step 7, §7, §7.1);
- *round-9:* the coordinator judges the connections of its node pool again every 30 s and
  bounds the node connections of one owner's nodes together (§5.1, §6);
- *round-9:* a client checks the name constraints of the pinned root before it puts the root
  in the system trust store (§3.9);
- *round-9:* a new node name can't be a top-level domain's; relay names can (§3.4, §3.5, §8.4);
- *round-9:* `master init` has no built-in `control_host`, `mesh_domain` or `gate_domain`
  (§3.1);
- *round-9:* a relay refuses a ticket bundle that names no relay unless it is told otherwise
  (§8.2);
- *round-9, v0.5.16:* new labels in the registry of §8.5 (`keyx resp auth`, `keyx resp tag`,
  `subspace-punch-call`, `subspace managed sshd cache v1`); what they are for is in 06, 07
  and 09.

No certificate profile, key, TLS name or signature format changed, and no signing context
other than the gate assertion's.

**What v0.6.0-next changed here** (against v0.5.12): the coordinator's mesh TLS name is
`master.<mesh_domain>` (was `hyperspace.<mesh_domain>`, §3.8, §5.1); the coordinator identity
key is an sx1 hybrid signature key, pinned and fingerprinted in its suite-tagged form, and
network maps are signed with it under the context `subspace netmap` (§4, §8.1, §8.6); a
connection whose certificate is good for renewing only is served from the anonymous connection
pool (§5.1); ACME clients send requests only to the directory's origin (§3.7). X.509 profiles,
the relay ticket key, the route-assertion key and the SSH CAs are unchanged. There is no
compatibility with v0.5.14 and earlier (§10): v0.5.15 is the first version tag on the network
that v0.6.0-next described, and where the v0.6.0-next contract says "v0.5.x" it means the
releases up to v0.5.14.

---

## 1. Hierarchy

```
subspace root CA (mesh_domain)                    ECDSA P-256, 3650 d, pathlen 1
│   permitted DNS: mesh_domain;  permitted IP: mesh_cidr prefixes
│   excluded  DNS: control_host, gate_domain
│
├── coordinator mesh TLS cert  master.<mesh_domain>                    30 d, serverAuth   (key in memory only)
│
├── subspace <tranche>.<mesh_domain>              ECDSA P-256, 90 d, pathlen 0   (one or more per tranche)
│   │   permitted DNS: <tranche>.<mesh_domain>;  excluded IP: all
│   ├── node identity cert   <node>.<tranche>.<mesh_domain>            7 d, clientAuth+serverAuth
│   └── service cert         <svc>.<node>.<tranche>.<mesh_domain>      7 d, serverAuth
│
└── subspace relay.<mesh_domain>                  ECDSA P-256, 90 d, pathlen 0   (built-in relay tranche)
    │   permitted DNS: relay.<mesh_domain>;  excluded IP: all
    └── relay identity cert  <name>.relay.<mesh_domain>                7 d, clientAuth+serverAuth
```

- There is exactly one root per deployment, created by `master init`
  (`master/coord/coord.go:284-310`). It is never re-keyed.
- Every tranche (including the built-in relay tranche) has its own intermediate(s). Several
  intermediates of one tranche coexist during rotation (§3.3).
- No other X.509 CAs exist in the mesh. SSH CAs are raw Ed25519 keys (see [09-ssh.md](09-ssh.md)).
  (The WebAuthn attestation roots of `master serve -attestation-roots` are X.509 too, but they
  are the security key vendors' certificates and vouch for nothing in the mesh. They are read
  at one moment only, the registration of a security key, to decide whether the key is a
  *hardware key*: its `packed` attestation chains to one of them, its attestation certificate
  names an approved model, and it is not backup-eligible. Since round-9 any other key is a
  *passkey* (its registration is no longer refused for lack of attestation alone), and which
  accounts may register and sign in with one is the network's `hardware_keys` rule:
  [02 §6.5, §6.12](02-enrollment-and-web.md).)
- The coordinator's public HTTPS certificate for `control_host` is **not** part of this
  hierarchy; it is publicly trusted (ACME or operator-supplied, §3.7) and nodes use it only to
  enroll. Its **mesh TLS certificate** for `master.<mesh_domain>` is issued directly by the
  root (§3.8) and is what enrolled nodes and relays authenticate it by (§5.1).

Source: `master/ca/ca.go:1-27`, `master/ca/ca.go:127-229,511-545`, `master/coord/relay.go:54-98`.

## 2. Common issuance rules (all X.509 certificates issued by the coordinator)

| Item | Value | Source |
|---|---|---|
| Version | v3 | Go default |
| Signature algorithm | `ecdsa-with-SHA256` (1.2.840.10045.4.3.2): every issuer key is ECDSA P-256 | `master/ca/ca.go:135,201` |
| Serial number | 16 bytes from a CSPRNG with the top bit of the first byte cleared (`b[0] &= 0x7f`), read as a big-endian unsigned integer. So 0 < serial < 2^127; DER length 1–16 content bytes (leading zero bytes vanish). | `master/ca/ca.go:88-93` |
| Serial text form | lowercase hexadecimal without leading zeros and without separators (`big.Int.Text(16)`), e.g. `64614468c877fec23383deeb9139e8e4`. Used in the store (`node_cert_serial`, `prev_cert_serial`, `node_certs`, `service_certs`, `revoked_certs`) and in every `revoked_serials` list (§7). Consumers lower-case listed serials before matching. | `master/coord/renew.go:169,341,440`, `master/coord/nodeapi.go:637`, `master/coord/enroll.go:696`, `core/api/api.go:878-893` |
| notBefore | issuance time − 5 minutes (clock-skew allowance, `backdate`) | `master/ca/ca.go:72` |
| Validity encoding | UTCTime for dates before 2050 (Go default) | Go |
| Subject Key Identifier | present **only on CA certificates** (root, intermediates): Go's default, the first 20 bytes of SHA-256 over the subjectPublicKey BIT STRING contents (RFC 7093 §2 method 1). Leaves carry no SKID. | Go (Open question 1) |
| Authority Key Identifier | on every non-self-signed certificate: keyIdentifier = issuer's SKID | Go |
| Basic Constraints | CA certs only, **critical**. Leaves have **no** basicConstraints extension. | `master/ca/ca.go:145-147,215-217` |
| Key Usage | always present and **critical** | Go |
| Extended Key Usage | leaves only, non-critical | Go |
| Name Constraints | CA certs only, **critical**; dNSName subtrees and iPAddress subtrees (§3.1, §3.2). Within each of permitted/excluded, Go encodes dNSName entries before iPAddress entries. | `master/ca/ca.go:148-158,218-222` |
| Subject string type | PrintableString when every character is in the PrintableString set, else UTF8String (Go `pkix` default). All identifiers the coordinator issues are printable. | Go |
| Extensions not present | CRL distribution points, AIA/OCSP, certificate policies, SCTs. There is no CRL or OCSP. | — |

A coordinator implementation MUST produce certificates that satisfy the profiles below. Byte
equality with Go is not required (serials and signatures are random), but every field listed
as present/critical MUST match, because verifiers (Go `crypto/x509` in clients, relays and
the gate) enforce them.

**Interop note:** `x509.CreateCertificate` does not check name constraints at issuance. A
coordinator bug that issues a name outside its intermediate's subtree yields a certificate that
every verifier rejects (issuing `x.cloud.<mesh>` from the `core` intermediate succeeds,
verification fails). A from-scratch coordinator SHOULD check
`validate.Within(name, "<tranche>.<mesh_domain>")` before signing.

## 3. Certificate profiles

### 3.1 Root CA

| Field | Value |
|---|---|
| Key | ECDSA P-256 (`prime256v1`), generated by the coordinator at `master init` |
| Issuer = Subject | `O=subspace, CN=subspace root CA (<mesh_domain>)` — two RDNs, in this order: O, CN |
| Validity | notBefore = now − 5 min; notAfter = now + 3650 × 24 h (exactly 3650 days, not calendar years) |
| Key Usage (critical) | keyCertSign, cRLSign |
| Basic Constraints (critical) | CA:TRUE, pathLenConstraint = 1 |
| Name Constraints (critical) | permittedSubtrees: dNSName `<mesh_domain>`, then one iPAddress per `mesh_cidr` prefix in configured order (IPv4: 4-byte address + 4-byte mask; IPv6: 16 + 16; host bits cleared); excludedSubtrees: dNSName `<control_host>`, dNSName `<gate_domain>` (in that order) |
| SKID | yes; no AKID |
| SAN / EKU | none |

Source: `master/ca/ca.go:127-174`; excluded list and permitted IP prefixes from
`master/coord/coord.go:287`.

- The constraints are fixed at init. `relay_domain` is **not** excluded (it must lie
  outside `mesh_domain` anyway, `core/validate/validate.go:195-207`).
- **No built-in names (round-9).** `master init` has no default for `control_host`,
  `mesh_domain` or `gate_domain`: `-control-host`, `-mesh-domain`, `-gate-domain`, `-mesh-cidr`
  and `-admin` are all required, and without one of them it stops with `init: -control-host,
  -mesh-domain, -gate-domain, -mesh-cidr and -admin are required` before anything is created
  (`master/cmd/master/main.go:118-134`). Through `2b5e305` the three names defaulted to the
  upstream operator's own. The root's subject and name constraints therefore carry only names
  the operator gave; the profile itself is unchanged.
- **`gate_domain` changed after init** (`master config set gate_domain`, new since v0.6.0-next;
  [11 §2.4](11-midway.md)): the root certificate is not reissued, so its excluded subtree
  still names the `gate_domain` given to `master init`, not the current one. Nothing depends on
  the exclusion: the root permits DNS names under `mesh_domain` only, and the coordinator
  refuses a `gate_domain` inside `mesh_domain` or containing it
  (`master/db/db.go:434-439`, `core/validate/validate.go:189-191`). A verifier MUST NOT expect
  the excluded name to equal the deployment's current `gate_domain`.
- **IP constraints.** `master init` requires `mesh_cidr`, so the root permits IP SANs only
  inside it. (`NewRoot` still has a branch that excludes every IP address when no prefix is
  given, and `master ca status` still reports roots with DNS constraints only, which stores
  from before v0.3.3 had; neither occurs in a network made by `master init`.) No leaf carries
  an IP SAN, and intermediates exclude all IP addresses (§3.2).
- dNSName constraint semantics (RFC 5280 / Go): `mesh.example.net` matches the name itself and
  every subdomain. Verifiers MUST apply the root's own name constraints (Go does; so do current
  OpenSSL and browsers).
- The root private key is unsealed only while signing an intermediate or the coordinator's mesh
  TLS certificate (§3.8), and is wiped afterwards; the running server's `Authority` holds only
  the sealed root (`master/ca/ca.go:189-203,326-374,518-529`).

### 3.2 Tranche intermediate CA (including the relay intermediate)

| Field | Value |
|---|---|
| Key | fresh ECDSA P-256 per intermediate (rotation re-keys) |
| Issuer | root subject |
| Subject | `O=subspace, CN=subspace <zone>` where `<zone>` = `<tranche name>.<mesh_domain>`; for the relay tranche `<zone>` = `relay.<mesh_domain>` |
| Validity | notBefore = now − 5 min; notAfter = min(now + 90 d, root notAfter) |
| Key Usage (critical) | keyCertSign, cRLSign |
| Basic Constraints (critical) | CA:TRUE, pathLenConstraint = 0 |
| Name Constraints (critical) | permittedSubtrees: dNSName `<zone>` only; excludedSubtrees: iPAddress `0.0.0.0/0` (8 zero bytes) and `::/0` (32 zero bytes), in that order |
| SKID / AKID | both present |
| SAN / EKU | none |

Source: `master/ca/ca.go:189-229`; zone strings `master/coord/coord.go:339,404`,
`master/coord/relay.go:77`.

Because the excluded-IP subtrees make every IP SAN fail, a compatible coordinator MUST NOT put
IP SANs in node, relay or service certificates. Verifiers SHOULD also accept an intermediate
without excludedSubtrees (the form before v0.3.3); none exists in a network made by
`master init`.

### 3.3 Intermediate lifecycle

- Created with the tranche (`master/coord/coord.go:333-380`); the relay intermediate is created by
  `EnsureRelay` at init and, idempotently, at every `master serve` start
  (`master/coord/relay.go:50-98`, `master/cmd/master/main.go:342-346`).
- **Rotation:** at start and then every hour, for every tranche whose newest intermediate expires
  in less than 30 days (or that has none), a new intermediate is created
  (`master/coord/coord.go:387-440`, `master/ca/ca.go:464-477`). Old intermediates are kept in the
  store (keys are immutable, `master/db/db.go:648-655`) and remain usable for verification of
  leaves they signed until those leaves expire.
- **Selection for signing:** the intermediate with the latest notAfter among those valid at the
  signing instant (`notBefore < now < notAfter`, strict) (`master/ca/ca.go:451-462`,
  sort at `master/ca/ca.go:388`).
- Leaves are capped at their issuer's notAfter (`master/ca/ca.go:504,558`). With 30-day early
  rotation this cap never binds in normal operation.

### 3.4 Node identity certificate

Issued at enrollment approval and at every renewal (`master/coord/enroll.go:686`,
`master/coord/renew.go:421`).

| Field | Value |
|---|---|
| Subject public key | the node's **identity key**: ECDSA P-256 (enforced at enrollment, `master/coord/enroll.go:240-247`); renewal reuses the key of the presented certificate and refuses to hand out a certificate for any other key (`master/coord/renew.go:421-427`) |
| Issuer | the node's tranche intermediate (current, §3.3) |
| Subject | RDN sequence, in this order (`core/api/api.go:718-726`, Go `pkix.Name` order): 1. `O=subspace node`; 2. one **multi-valued** RDN holding two `OU` attributes `owner=<owner user id>` and `tranche=<tranche id>` (DER SET OF, sorted by encoding, so the shorter value comes first); 3. `CN=<fqdn>`; 4. `serialNumber=<node id>` (OID 2.5.4.5) |
| SAN | exactly one dNSName: `<fqdn>` = `<node name>.<tranche name>.<mesh_domain>` (`master/coord/netmap.go:35-37`) |
| Validity | notBefore = now − 5 min; notAfter = min(now + 7 d, issuer notAfter) |
| Key Usage (critical) | digitalSignature only |
| EKU | id-kp-clientAuth, id-kp-serverAuth (in that order) |
| Basic Constraints | absent |
| AKID | present; no SKID |

Example (decoded): `Subject: O=subspace node, OU=owner=<uid> + OU=tranche=<tid>,
CN=laptop.core.mesh.example.net, serialNumber=<node id>`.

Notes:
- The identity rides in subject attributes, which name constraints do not cover.
- The coordinator records every issuance on the node's row: the new serial and its notAfter
  become the node's *current* certificate (`node_cert_serial`, `node_cert_not_after`), the
  certificate the renewal was asked with becomes its *previous* one (`prev_cert_serial`,
  `prev_cert_not_after`, `prev_cert_until`), and every unexpired node certificate issued to the
  node is kept in `node_certs`. Which of them authenticates what is in §5.2; revocation in §7.
- The certificate is not capped at the node's `key_expires_at` (90 or 180 days,
  `master/coord/netmap.go:577-582`). A node whose key has expired is inactive and cannot renew
  (403 `node is not active`, `master/coord/renew.go:381-383`) until an operator moves the date
  with `master node reauthorize` (`master/hostctl/commands.go:1213-1252`;
  [13](13-coordinator-internals.md)).
- The client accepts a renewal only if the chain is non-empty, the new leaf carries its own
  identity key, and the leaf has not expired (`client/daemon/sync.go:536-555`); otherwise it
  keeps its certificate and reports the error. It saves the new certificate **before** its
  first use, because the first use is what ends the previous certificate's standing (§5.2),
  and it runs one renewal at a time (`client/daemon/sync.go:500-529,556-577`). The same check
  applies at enrollment: a certificate that is not for the node's current identity key is not
  stored (`client/daemon/daemon.go:1359-1378,1436-1445`). A compatible client MUST do all
  three. (The relay checks none of this.)
- **The node name in the certificate.** `<node name>` is the node's name on its row when the
  certificate is issued, so after a rename the next certificate carries the new name and every
  earlier one is retired (§7.1). A name is checked when it is given, at enrollment and at a
  rename, never when a certificate is issued (`validate.NodeName`,
  `core/validate/validate.go:32-47`): a label ([00 §5.2](00-overview.md)) that is none of the
  reserved node names and, **since round-9**, no top-level domain: no label of the DNS root
  zone (the list upstream embeds is IANA's, version 2026121000, 1435 names) and none of
  `internal`, `lan`, `home`, `corp`, `intranet`, `private`, `local`, `localdomain`,
  `localhost`, `test`, `example`, `invalid`, `onion`, `alt` (`core/validate/tld.go:11-42`,
  compared in lower case). Such a name is refused with `name "<name>" is a top-level domain,
  and names under it would lead to this node: pick another, such as <name>-1`. The relay tranche
  is exempt from the rule on top-level domains (§3.5). The store then refuses a name that is
  taken: a tranche's, another node's, one held for another owner (§7.1), the full name of a DNS
  record, and, **since v0.5.19**, one that would answer for the short name of an operator's DNS
  record (`master/db/db.go:992-1009`; [00 §5.2](00-overview.md)). A node that already holds a name
  a new one couldn't take keeps it and goes on getting certificates for it, so a verifier
  MUST NOT refuse a node certificate for its first label.

docs/spec.md §6 says the same since v0.5.20 (up to v0.5.19 it had the owner and the tranche in extensions, which
they never were).

### 3.5 Relay identity certificate

A relay is a node in the built-in relay tranche; its certificate is a node identity certificate
(§3.4) with:

- issuer: the relay intermediate (`relay.<mesh_domain>`);
- SAN / CN: `<relay name>.relay.<mesh_domain>` (relay names are validated labels; the tranche
  label `relay` is reserved, so no other tranche can produce such a name). A relay's name is
  checked with `validate.RelayNodeName` (`core/validate/validate.go:48-62`): a label that is
  none of the reserved node names. The top-level-domain rule of §3.4 does not apply to it, so
  a relay may be named `aws` or `com`: a relay has no name in the mesh's DNS and nodes can't
  move into or out of the relay tranche. Which check an enrollment gets follows the tranche
  it asks for (§8.4), and the store checks the name again against the tranche the node is
  really created in (`master/db/db.go:992-997,1100-1115`);
- `owner=` the id of the service user `svc-relay` (`master/coord/enroll.go:622-634`; only an
  admin or superadmin may approve a relay);
- identity key: ECDSA P-256 generated by `relay enroll` (`relay/cmd/relay/main.go:126`).

(v0.5.18; `relay/state/state.go:79-130`) A relay that renews this certificate keeps the answer
only if its leaf is for the relay's own identity key, chains to the pinned mesh root for TLS
client **and** server use, and names `<label>.<the relay's present domain>`; otherwise it goes on
with the certificate it has ([08 §4.6](08-relay-coordinator.md)). A coordinator's renewal
answers MUST satisfy all three, as upstream's always did.

Source: `master/coord/enroll.go:683-686`.

### 3.6 Service certificate

Issued by `POST /api/v1/node/service-cert` (see [03-node-api.md](03-node-api.md)) for the calling
node only (`master/coord/nodeapi.go:594-657`).

| Field | Value |
|---|---|
| Subject public key | the PKIX key in the request: ECDSA (any curve Go can encode: P-224/256/384/521) or Ed25519. Any other type (e.g. RSA) is refused with 403 `ca: subject key must be ECDSA or Ed25519` (`master/ca/ca.go:565-570`). The client sends a fresh P-256 key (`client/daemon/daemon.go:1820`). |
| Issuer | the calling node's tranche intermediate |
| Subject | `CN=<svc>.<node fqdn>` only |
| SAN | exactly one dNSName `<svc>.<node>.<tranche>.<mesh_domain>`; `<svc>` passes `validate.Label` (§00-overview 5.2) |
| Validity | notBefore = now − 5 min; notAfter = min(now + 7 d, issuer notAfter) |
| Key Usage (critical) | digitalSignature only (also for Ed25519 keys) |
| EKU | id-kp-serverAuth only |
| Basic Constraints | absent |
| AKID | present; no SKID |

Relay-tranche nodes are refused (403 `relays get no service certificates`). Each issuance is a
store commit that records `{serial, not_after}` in the node's `service_certs` (expired entries
are pruned on the next issuance or renewal), so service certificates are revoked with their
node (§7). A node may hold at most 64 unexpired service certificates; the 65th request gets
403 `the node already holds 64 unexpired service certificates`. Requests are also rate limited
per node (burst 10, then one per 5 minutes; 429, [00 §8.4](00-overview.md))
(`master/coord/nodeapi.go:582-584,626-629`, `master/coord/limits.go:67`). **Since v0.5.22** a request
gets 429 as well while the unexpired certificates on record, the revoked ones counted, are at their
bound (§7.2: 256 for the node, 2048 for all nodes of its owner), or when its owner's nodes have used up
their share of the journal for the day ([03 §8.1](03-node-api.md)).

The client accepts the response only if the chain is non-empty, the leaf parses, has a
dNSName and carries the key it generated (`client/daemon/daemon.go:1835-1844`).

**Interop note:** CN may exceed the RFC 5280 upper bound of 64 characters for long names; Go
neither checks nor truncates. Verifiers MUST NOT rely on CN; use the SAN.

### 3.7 Coordinator public serving certificate (`control_host`)

Not issued by the internal CA. Either:

- operator-supplied PEM pair (`master serve -tls-cert -tls-key`), any type Go TLS accepts; or
- ACME (default directory: Let's Encrypt): fresh ECDSA P-256 key per order, CSR with
  `DNSNames=[control_host]` and `CN=control_host` when ≤ 64 characters; renewed 30 days before
  expiry, or a third of the certificate's lifetime before expiry if that is less
  (`core/acme/manager.go:356-358`); validated by TLS-ALPN-01 on the HTTPS listener (ALPN
  `acme-tls/1`) with HTTP-01 on port 80 as fallback (`master/cmd/master/main.go:430-464`,
  `core/acme/client.go:325-333`, `core/acme/manager.go:128-133,247-252`). The TLS-ALPN-01 challenge
  certificate follows RFC 8737 (`core/acme/solver.go:132-169`). **Since v0.5.14** the ACME
  client (shared with the gate) sends every request, and follows every redirect, only to the
  directory URL's origin (same scheme and host:port, no userinfo); a URL the server names
  elsewhere fails the order (`acme: server sent a URL outside …`;
  `core/acme/client.go:98-149,568-570`). **Since v0.5.21** that URL has to be `https`, unless its
  host is a loopback address or `localhost` (a test's server); a certificate the CA issues that
  lacks one of the names asked for is refused, and the one held stays in use; and one that is due
  for renewal the moment it is issued is served, with the next asked for only after a back-off
  (`core/acme/manager.go:261-265,319-326`; [13 §13.8](13-coordinator-internals.md)). **Since v0.5.22** a
  certificate from the CA that has ended or not begun is refused too while the one held is valid; the
  next is then asked for in 12 h, or when the one held ends if that is sooner. And a stored certificate
  that is due for renewal but still valid is served until there is another
  (`core/acme/manager.go:230-238,266-271,313-317`). **Since v0.6.0** a certificate that can't be
  stored (a full disk) is served all the same; the write is tried again after 1 min, doubling to 1 h,
  and the CA isn't asked for another (`core/acme/manager.go:272-297,327-329`). Coordinator and gate also
  log the URL of their ACME account (`acme: account <URL>`), which an operator can name in the
  `accounturi` of a CAA record (RFC 8657; `docs/operations.md`). None of it is seen by a client or a relay.

It is selected for every ClientHello whose SNI is not `master.<mesh_domain>` (§5.1).
Clients and relays MUST verify it against the platform's public roots (optionally plus one
extra CA file, §5.1) when they enroll. It is never pinned, and enrolled nodes and relays
don't use it.

### 3.8 Coordinator mesh TLS certificate (`master.<mesh_domain>`)

Issued by `IssueCoordinatorTLS` (`master/ca/ca.go:511-545`) and managed by `EnsureMeshTLS`
(`master/coord/meshtls.go:19-54`).

| Field | Value |
|---|---|
| Key | fresh ECDSA P-256 per issuance, generated by the coordinator and held **in memory only** (never stored or sealed); the CA refuses non-ECDSA keys |
| Issuer | the **root** directly (no intermediate) |
| Subject | `O=subspace, CN=master.<mesh_domain>` |
| SAN | exactly one dNSName: `master.<mesh_domain>` (`api.CoordinatorServerName`: `"master."` + `mesh_domain` with any trailing dot removed, `core/api/coordtls.go:31-39`) |
| Validity | notBefore = now − 5 min; notAfter = min(now + 30 d, root notAfter) |
| Key Usage (critical) | digitalSignature only |
| EKU | id-kp-serverAuth only |
| Basic Constraints | absent |
| AKID | present (root SKID); no SKID |
| Chain sent in the handshake | `[leaf]` only |

Lifecycle: issued by `master serve` before it listens (start fails if issuance fails), and
reissued by the hourly maintenance job when 10 days (a third of its lifetime) or less remain
(`master/cmd/master/main.go:413-415`, `master/coord/coord.go:419-440`). Since the key is
never stored, **every coordinator start issues a new certificate with a new key**; clients must
not pin the leaf. Its serial is not recorded and it cannot be revoked; it is never in any
`revoked_serials`. (`-dev` mode serves plain HTTP, so the certificate goes unused there.)

Security properties a replacement coordinator MUST preserve: the name is in the reserved label
`master` (`core/validate/validate.go:16-18`), so no tranche intermediate (constrained to
`<tranche>.<mesh_domain>`) can issue a certificate that verifies for it, and only the root can;
node certificates carry the `serverAuth` EKU but never this name.

### 3.9 Root scope check before system-wide trust (round-9)

The root a node pins is whatever the coordinator sent in `EnrollResult.root_ca`. Pinning uses
it for two things only, the coordinator's mesh name (§5.1) and relay names (§5.3).
`subspace trust install` ([12 §12.1.7](12-local-interfaces.md)) puts the same certificate in
the operating system's trust store, where every program on the host believes it for whatever
its name constraints allow. Since round-9 the client reads those constraints first
(`api.CheckMeshRoot`, `core/api/coordtls.go:50-163`; `client/cmd/subspace/tools.go:161-193`)
and installs nothing unless they hold the root to the mesh the node is enrolled in.

Input: the pinned root and the node's own FQDN (from the daemon's status; a node without one
gets `this node has no mesh name yet: enroll first (subspace up)`). The checks run in this
order and the first that fails is the reason given:

| # | The root MUST | Reason when it does not |
|---|---|---|
| 1 | be a CA certificate with valid basic constraints | `it is not a CA certificate` |
| 2 | carry no critical extension the client's X.509 parser does not handle | `it has a critical extension this version does not know` |
| 3 | have exactly one permitted dNSName subtree | `it permits <n> DNS domains, not exactly one` |
| 4 | mark its name constraints extension critical | `its name constraints are not critical, so software may ignore them` |
| 5 | permit a domain that, in lower case, is a Domain ([00 §5.2](00-overview.md): at least two labels, 253 characters at most) | `its permitted domain is not a mesh domain: <why>` |
| 6 | permit the domain the node is in: the FQDN, in lower case and without a trailing dot, is exactly `<label>.<label>.<domain>`, two non-empty labels before the permitted domain | `it permits names under "<domain>", which is not the mesh domain of this node ("<fqdn>")` |
| 7 | have no permitted rfc822Name and no permitted URI subtree | `it permits e-mail or URI names, which a mesh root never does` |
| 8 | limit IP addresses, in one of two ways. **(a)** No permitted iPAddress subtree, and among the excluded iPAddress subtrees one that is an IPv4 prefix of length 0 and one that is an IPv6 prefix of length 0. **(b)** One or more permitted iPAddress subtrees, each with a contiguous mask of its address's length and each lying wholly inside one of `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`. With (b) the excluded subtrees are not looked at. | (a) `it does not limit the IP addresses it may vouch for`; (b) `its permitted address range <range> is malformed` or `it permits addresses in <prefix>, which is not private address space` |

A refusal is reported as `not installing the root "<subject CN>": <reason>. A mesh root is
limited to its mesh domain and addresses by critical name constraints; this one is not, so
trusting it system-wide would let it vouch for names outside the mesh. Nothing was changed`,
and neither the trust store nor the record of the installed root is touched. On success the
command prints what it read from the certificate: `Trusted "<subject CN>" system-wide for TLS.
Its name constraints let it vouch only for names under <domain> and addresses in <prefix>,
<prefix>.` (or `… names under <domain> and no IP address.` in case 8a).

What this means for the other side:

- A root made as in §3.1 passes: its name constraints are critical, its one permitted domain
  is `mesh_domain`, node and relay names are `<name>.<tranche>.<mesh_domain>`, and its
  permitted address ranges are the `mesh_cidr` prefixes, which the coordinator accepts only
  inside private address space (RFC 1918 or `fc00::/7`; `core/validate/validate.go:244-274`).
  The excluded dNSName subtrees (`control_host`, `gate_domain`) are not looked at. A
  coordinator implementation MUST issue a root that passes all eight checks, or its nodes
  cannot use `subspace trust install`.
- A root in the form from before v0.3.3 (DNS constraints only, §3.1) fails check 8. Pinning
  is unaffected: the check is made by `trust install` alone, not at enrollment and not when
  the pinned root is used for the coordinator or a relay, where the only requirement on the
  root stays the one in §5.1 (a CA with exactly one non-empty permitted DNS domain).
- A replacement client that offers to put the mesh root into a trust store shared with other
  programs MUST make these checks first and MUST NOT install a root that fails one. One that
  never does so needs none of this.

## 4. Key records and sealing at rest (coordinator)

Every coordinator private key except the mesh TLS key (§3.8, memory only) is stored sealed in
the `key` table (`master/ca/ca.go:75-86`):

| JSON | Type | Meaning |
|---|---|---|
| `id` | string | key id (26-char id, [00-overview §6](00-overview.md)) |
| `purpose` | string | `root`, `intermediate`, `ssh-user-ca`, `ssh-host-ca`, `coordinator-identity`, `route-assertion`, `relay-ticket` (`master/ca/ca.go:51-63`) |
| `tranche_id` | string, omitempty | for `intermediate`, `ssh-user-ca`, `ssh-host-ca` (required for those, `master/db/db.go:630-638`) |
| `cert` | base64 DER, omitempty | X.509 keys only |
| `public_key` | base64 | PKIX SubjectPublicKeyInfo DER (X.509 keys); raw 32-byte Ed25519 (SSH CAs, route assertion, relay tickets); for `coordinator-identity` the **suite-tagged** sx1 signature public key (2727 bytes: `00 01` ‖ 2725 bytes, [00 §7](00-overview.md)). (The field comment still says "PKIX DER or raw Ed25519".) |
| `sealed` | base64 | sealed private key (below) |
| `not_before`, `not_after` | RFC 3339, omitzero | X.509 keys; also `not_before` of a rotated `relay-ticket` key (end of the previous key's overlap, §8.2) |
| `created_at` | RFC 3339 | |

Sealing (`master/ca/kek.go:94-122`): AES-256-GCM with the 32-byte KEK, random 12-byte nonce,
AAD = ASCII `subspace-key:` ‖ key id. Blob = nonce(12) ‖ ciphertext ‖ tag(16). Plaintext by
purpose (`master/ca/ca.go:95-125,231-275`):

| Purpose | Sealed plaintext |
|---|---|
| `root`, `intermediate` | PKCS#8 DER of the ECDSA P-256 key |
| `ssh-user-ca`, `ssh-host-ca`, `route-assertion`, `relay-ticket` | the raw 32-byte Ed25519 seed |
| `coordinator-identity` (**new**) | the suite-tagged sx1 signature private key: `00 01` ‖ P-521 private scalar (66 bytes) ‖ ML-DSA-87 seed (32 bytes) = 100 bytes, made by `ca.NewSuiteKey` and read back by `unsealSuite`, which looks up the suite from the tag ([06 §2.5](06-suite-and-keyx.md)) |

KEK file: 64 hex characters (+ optional newline, surrounding whitespace trimmed), created mode
0400 (`master/ca/kek.go:36-65`); `master serve` refuses to start unless the file is a regular
file of mode exactly 0400 owned by the user it runs as (`master/hostenv/hostenv.go:116-135`,
`master/cmd/master/hostcheck.go:24-45`; also every directory above it, 13 §13.5). The KEK file
format and the sealing are unchanged from v0.5.14 and earlier; the identity record is not
(§10).

Backups (`master/ca/kek.go:125-216`). Two file formats; the coordinator writes the second and
opens both:

```
"SSBK1\n" ‖ seal(AAD = "subspace-key:backup", data)                     (written by v0.5.7 and older)
"SSBK2\n" ‖ uint32_be(len(header)) ‖ header ‖ seal(AAD = "subspace-backup:2\n" ‖ header, data)
```

`header` is the JSON `{"format":2,"seq":<store sequence>,"time":"<snapshot time, UTC>"}`, at
most 4096 bytes, readable without the KEK and bound to the content by the AAD. A header with a
`format` other than 2 is refused. A blob with neither magic is refused with `ca: not a master
backup`. Details in [13-coordinator-internals.md](13-coordinator-internals.md).

**Derived secrets.** `KEK.Derive(label)` = HMAC-SHA256(key = HMAC-SHA256(key = KEK,
`subspace-kek-derive-v1`), `label`): a 32-byte secret that is the same at every start and
after a restore and is never stored (`master/ca/kek.go:80-92`). The coordinator uses one
label, `sign-in decoys` (`master/cmd/master/main.go:271`; [02](02-enrollment-and-web.md)).
*(informative: nothing derived leaves the coordinator, so a replacement coordinator need not
reproduce it.)*

## 5. TLS connections

| # | Client | Server | TLS min | ALPN | Server cert verified against | Client cert |
|---|---|---|---|---|---|---|
| 1a | node daemon / relay enrolling (`subspace up`, `relay enroll`) | coordinator `control_host:443`, SNI `control_host` | **1.3** (both sides) | `h2`, `http/1.1` (+ `acme-tls/1` server side) | public roots (+ optional extra CA file), name `control_host` | none |
| 1b | enrolled node daemon (incl. gate hosts) / relay | coordinator `control_host:443`, SNI `master.<mesh_domain>` | **1.3** (both sides) | same | **pinned mesh root only**, name `master.<mesh_domain>` | node chain (required by node endpoints) |
| 2 | node daemon | relay TLS endpoint | 1.3 | none | **pinned mesh root only**, ServerName = `Relay.identity` (which the relay requires as SNI); leaf serial not in the map's `revoked_serials` | **required** (node cert) |
| 3 | gate (`midway`) | mesh target service (upstream `https`) | 1.2 | default | mesh root from `GateConfig.mesh_root` + custom name rule; leaf serial not in `GateConfig.revoked_serials` | none |
| 4 | internet clients / browsers | coordinator web UI (same listener as #1) | **1.3** | `h2`, `http/1.1` | public roots | requested only from holders of mesh certs |
| 5 | internet clients | gate public listener | 1.2 | `h2`, `http/1.1`, `acme-tls/1` | public (ACME per route) | none |
| 6 | coordinator / gate | ACME server | Go default | — | public roots; requests only to the directory's origin (§3.7) | none |

#5 and #6 are specified in [11-midway.md](11-midway.md) and
[13-coordinator-internals.md](13-coordinator-internals.md); #3 is summarized here because it
consumes service certificates.

### 5.1 Coordinator listener (#1a, #1b, #4)

Server side (`master/cmd/master/main.go:390-467`, `master/cmd/master/listen.go:23-393`,
`master/coord/renew.go:68-143`, `master/coord/meshtls.go:56-109`):

- `MinVersion` **TLS 1.3** (under TLS 1.2 the node certificate, with the node's name, owner
  and tranche, would cross the network in clear); Go defaults otherwise (cipher suites,
  curves, including the hybrid X25519MLKEM768 key share). A ClientHello that offers at most
  TLS 1.2 gets a `protocol_version` alert.
- `NextProtos = ["h2", "http/1.1"]`, plus `acme-tls/1` when ACME is used.
- **Certificate selection by SNI:** if the ClientHello's server name equals
  `master.<mesh_domain>` (ASCII case-insensitive) the coordinator presents the mesh TLS
  certificate (§3.8); for every other name, or none, it presents the public certificate (§3.7:
  the ACME manager, after the TLS-ALPN-01 challenge check, or the `-tls-cert` pair). The mesh
  name is checked first, so an `acme-tls/1` hello for the mesh name still gets the mesh
  certificate.
- `ClientAuth = RequestClientCert` with `ClientCAs` = {root} and a `VerifyPeerCertificate`
  callback, under both certificates. The CertificateRequest lists the root's subject DN as the
  only acceptable CA, so browsers are not prompted.
- If a client sends a certificate, the callback verifies it **during the handshake**
  (`TLSClientAuth`, `verifyNodeChain`, `master/coord/renew.go:68-95,127-143`): more than **four**
  certificates are refused before any of them is verified (new in v0.5.21; "Length of a chain"
  below); then the first certificate against {root}, with those of the others that have an ECDSA
  P-256 key as intermediates, EKU clientAuth, name constraints, and it must carry a
  node identity (§6). Time is judged **with the renewal grace**: a chain that fails at the
  current time is accepted if the leaf's notAfter is at most 30 days in the past
  (`model.RenewGrace`, `core/model/model.go:472-475`) and the chain verifies as of one second
  before that notAfter. Such a certificate completes the handshake and is then good for
  renewing only (§5.2). On any other failure the handshake is aborted with the
  `bad_certificate` alert.
- HTTP server: `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min, request headers at most 16 KiB
  (v0.5.22; 64 KiB before), no read or write timeout (long polls; request
  bodies have their own deadline, 15 s on the node API and 20 s on the web API, [00 §8.3](00-overview.md)), TCP keep-alive after 60 s
  of silence, and per-listener connection pools ([00 §8.1](00-overview.md),
  [02 §8.5](02-enrollment-and-web.md)). **HTTP/2 (changed in v0.5.22):** the settings a connection
  gets depend on the certificate shown in its handshake, by the rule for the node pool below: with the
  node's *current* certificate 32 concurrent requests and a window of 1 MiB for request bodies, with
  any other or none 4 requests and 64 KiB; frames of at most 16 KiB for both
  (`master/cmd/master/listen.go:23-58,86-145`, `core/ratelimit/conn.go:1128-1141`). Requests on
  anonymous connections are also paced per client address, and since v0.6.0 so is what is read from them; a
  request counts towards the 32 or 4 until the coordinator is done with it, given up or not
  (`master/cmd/master/h2conn.go:18-237`, `master/cmd/master/listen.go:221-233`). What a client meets past each of these, and
  what it has to do, is in [03 §2.1](03-node-api.md). **Which pool a connection joins depends on its
  certificate** (`ConnNode`, `master/coord/renew.go:97-125`, since v0.5.13): at its first
  request, a connection whose handshake carried the node's *current* certificate (standing
  *current* in §5.2: the current one, or the previous one while it still stands; unexpired; the
  node exists) is a node connection (its own pool, which anonymous connections can't take
  places in). Every other connection is
  anonymous and short-lived (15 s idle, 60 s at its first idle moment, 5 min at most):
  browsers, enrolling clients, and also a connection presenting a certificate that is good for
  renewing only, retired, revoked or unknown. A node or relay MUST therefore present its
  certificate in the handshake of every connection it keeps open, and after a renewal MUST
  open new connections with the new certificate. **Since round-9 the place is not kept for
  the life of the connection:** every 30 s (`nodeRecheck`) the coordinator judges the
  certificate of each node connection again, by the same rule, and a connection whose
  certificate no longer has standing *current* (its node deleted; the certificate retired by a
  rename, transfer or demotion; expired; or superseded a minute after its successor's first
  use, §5.2) leaves the node pool. It is not closed for that: from then on it is an anonymous
  connection, its age counted from that moment, under the anonymous pool's limits and
  expiry, and it is closed only if that pool has no room for it, so the renewal that replaces
  a retired certificate can still be made on it
  (`master/cmd/master/listen.go:249-254`, `core/ratelimit/conn.go:1187-1287`). Requests were and
  are judged one by one where they are served (§5.2); the recheck is about the place only.
  Also since round-9, the node connections of all the nodes of one owner together are bounded
  (`nodePerOwner`: a quarter of `-max-conns`, and at least 200 or all of it if that is less;
  256 at the default of 1024), next to the 8 per node; one over either bound is served as an
  anonymous connection (`master/cmd/master/listen.go:235-247`,
  `core/ratelimit/conn.go:1032-1040`; [00 §8.1](00-overview.md)). A write of a response on a
  node connection that makes no progress for 2 minutes closes it (`nodeWriteStall`,
  `master/cmd/master/listen.go:256-262`). Error-log lines are escaped (control bytes,
  invalid UTF-8, U+2028/U+2029), since they carry what the peer sent, e.g. the server name of a
  failed handshake.
- In ACME mode only (`-http-listen`, default `:80`, empty disables), plain HTTP serves only
  `/.well-known/acme-challenge/` and otherwise answers 301 to
  `https://<control_host><request URI>`; with `-tls-cert` there is no plain listener. `-dev`
  mode serves plain HTTP on loopback with no usable node API (node endpoints require TLS).
- **`-node-api-mesh-only`** (default off; upstream's own install script does not set it
  either, `deploy/next/install-master.sh:200`): every request for
  `/api/v1/node/…` or `/api/v1/relay/sync` whose TLS SNI is not `master.<mesh_domain>`
  (case-insensitive) gets **421** with a JSON error ([00 §8.4](00-overview.md)), before node
  authentication. Enrollment, `root.pem` and the web UI are unaffected
  (`master/coord/meshtls.go:86-109`). Clients and relays of this release never call node
  endpoints under the public certificate, so the flag changes nothing for them.

Client side (`client/control/control.go:101-151`, `relay/coordclient/coordclient.go:60-145`):

- **Enrollment** (`control.New`, `coordclient.New`): `MinVersion` TLS 1.3 in both (in the relay's
  since v0.5.21; it allowed 1.2 before, which no coordinator of this network speaks); server name
  from the
  configured URL (`https://<control_host>`); system roots, or system roots plus the PEM file
  given with `--ca` (testing/private deployments); no client certificate.
- **Enrolled** (`control.NewPinned`, `coordclient.NewPinned`, via
  `api.PinnedCoordinatorTLS`, `core/api/coordtls.go:165-186`): `MinVersion` TLS 1.3; the client
  still dials the configured URL (`https://<control_host>`, `Host: <control_host>`) but sets
  `RootCAs` = a pool holding only the pinned root and `ServerName` = `master.<mesh_domain>`,
  where `mesh_domain` is read from the pinned root itself: the root MUST be a CA with exactly
  one non-empty permitted DNS domain, else the client refuses to start (`api: pinned root is
  not a subspace root CA (no single permitted mesh domain)`). An empty pinned root gives `no
  pinned mesh root in state; enroll again (subspace logout, then subspace up)`. The `--ca` file
  is not used after enrollment. Go's standard verification applies: chain to the pinned root,
  name, time, EKU serverAuth, name constraints.
- **No redirects (v0.5.22).** Both take a 3xx as the answer it is, an error, and don't follow it, with
  the public certificate's name and with the pinned one alike: the coordinator sends none on these
  paths, and what a node says is for the host it was told to ask. Slashes at the end of the configured
  URL are dropped before a path is added to it (`client/control/control.go:149-160`,
  `relay/coordclient/coordclient.go:114-123`; [03 §3](03-node-api.md)).
- HTTP/2 attempted (`ForceAttemptHTTP2`). *(informative)* The node client probes an idle
  connection with TCP keep-alive after 60 s and an HTTP/2 ping after 60 s without data (10 s
  to answer), so a connection that died silently is given up instead of reused; the relay
  client uses a 45 s TCP keep-alive. The node client's sockets are dialed through
  `bypass.Control`, which pins them to the physical interface while the node sends its
  internet traffic through an exit node (`client/control/control.go:143-144`;
  [05 §12](05-datapath.md)). Since round-9, while the sockets are pinned the daemon also
  resolves `control_host` itself, with queries sent over pinned sockets to the system's own
  resolvers and then the map's, and through the machine's resolver only if none of them
  answers; it tries each address it gets in turn (`bypass.DialContext`,
  `client/control/control.go:146`, `client/bypass/lookup.go:16-64,135-171`; details in
  05 §12). Neither changes the TLS configuration: server name, roots and client certificate
  are as above.
- **After a renewal** the old connection still carries the old certificate. The node daemon
  makes a new control client (new connections) for the renewed certificate
  (`client/daemon/sync.go:579-581`), and the relay closes its idle connections and dials anew
  (`Reconnect`, `relay/cmd/relay/main.go:338-342`, `relay/coordclient/coordclient.go:46-58`).
  A compatible client or relay MUST use new connections after a renewal: the old certificate
  stops authenticating a minute after the new one is first used (§5.2), and a connection
  presenting it is an anonymous one.
- Client certificate: the node chain `[leaf, intermediate]` and its identity key. The node daemon
  sets it as `Certificates` (Go sends it only if one of its issuers matches the server's
  acceptable-CA list); the relay supplies it per handshake via `GetClientCertificate` (sends an
  empty Certificate message when it has none). Enrollment requests are made without a client
  certificate.

Normative:
- A client MUST send the **full chain `[leaf, intermediate]`**; the coordinator's pool holds only
  the root (`master/ca/ca.go:589-597`).
- **Length of a chain (new in v0.5.21; `core/api/peerchain.go:14-54`).** A client, a relay and a
  mesh service (§5.4) MUST NOT present more than **4** certificates, its own included. The
  coordinator, relays and the gate refuse a longer chain (`<n> certificates presented, at most 4 are
  accepted`, in their logs; the peer gets the `bad_certificate` alert). Of the certificates after
  the first they use as intermediates only those whose key is **ECDSA P-256**; one with another key
  is left out without an error of its own, and a chain that needs it fails like one that lacks its
  intermediate. The root and every intermediate of this PKI have such keys (§3.1, §3.2), and the
  `cert_chain` a node is given holds two certificates: whoever presents `cert_chain` as it came, as
  this contract has always asked, needs no change. A replacement coordinator, relay or gate SHOULD
  keep both rules: a verifier's work grows with the number and the kind of the certificates the peer
  chooses to send, before it is known who the peer is. The limits are the verifier's of a **peer's**
  chain only: a client checks the certificates of the coordinator (above) and of relays (§5.3) as
  before.
- An enrolled client or relay MUST authenticate the coordinator by the pinned root under
  `master.<mesh_domain>` (#1b) and MUST NOT fall back to public roots (#1a) after enrollment.
  A coordinator MUST therefore present a certificate for that name, chaining to the root, to any
  ClientHello carrying it.
- The coordinator MUST accept connections without a client certificate (enrollment,
  `root.pem`, web UI).
- The coordinator MUST negotiate TLS 1.3 and SHOULD refuse earlier versions as it does;
  clients and relays MUST support TLS 1.3.
- The coordinator MUST send a CertificateRequest in **every** full handshake
  (Go clients do not support TLS 1.3 post-handshake authentication for this), whose `certificate_authorities` list either contains the root's
  subject DN or is empty, and whose signature algorithms include `ecdsa_secp256r1_sha256`.
  **Interop note:** the node daemon configures its chain as a static
  `tls.Config.Certificates` entry; Go then sends it only if the CertificateRequest's
  signature algorithms admit a P-256 key and some certificate in the chain was issued by a
  listed CA (the intermediate's issuer is the root DN); otherwise it sends an empty Certificate
  message and every node endpoint answers 401 `node certificate required`, which the daemon
  treats as a refused certificate (fail closed; it keeps asking, from 30 s up to 15 min with
  jitter, 03 §6.1). The relay uses `GetClientCertificate` and sends its chain whatever the CA
  list says. A coordinator that terminates TLS behind a proxy MUST still see the client chain
  and the SNI (the coordinator reads `r.TLS.PeerCertificates`, the handshake state for its
  connection pools and, for `-node-api-mesh-only`, `r.TLS.ServerName`; no header-based
  forwarding exists).
- **Interop note:** because verification happens in the handshake, a client that presents a
  foreign certificate, or one expired for more than 30 days, cannot reach *any* endpoint,
  including enrollment: it gets a TLS error on every sync, retries with backoff (1 s up to
  60 s, jittered, `client/daemon/sync.go:24-31,278-289`), and never sees a 401. A client MUST
  NOT present its node certificate on enrollment connections.
- **Expired certificates.** A client whose node certificate expired at most 30 days ago MUST
  still present it: the handshake succeeds, every call but renew answers 409, and renew issues
  a new certificate if the node is still there and active (§5.2, §9). A node or relay that was
  off for a week therefore comes back by itself.

### 5.2 Node authentication on node endpoints (coordinator)

`master/coord/renew.go:23-272`. A node has a *current* certificate, a *previous* one, and
certificates that are good for renewing only, so that a renewal whose answer was lost, a week
switched off, a coordinator restored from a backup, or a request sent with the old certificate
just as the new one was issued doesn't lock the node out.

Every node endpoint (all `/api/v1/node/*` paths and `/api/v1/relay/sync`) runs `nodeAuth`;
`/api/v1/node/renew` runs `renewAuth`, which differs only in step 6:

1. No TLS or no peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify the chain as in the handshake (§5.1): at most four certificates, `PeerCertificates[0]`
   against {root} with those of `PeerCertificates[1:]` that have an ECDSA P-256 key as
   intermediates, EKU clientAuth, at the current time, or, for a
   leaf that expired at most 30 days ago, as of one second before its notAfter (the
   certificate is then *expired*) → on failure **401** `node certificate not valid`. The
   check is made per request, so a certificate that expires while its connection stays open
   becomes *expired* on the next request.
3. Extract the identity (§6) → failure also **401** `node certificate not valid`.
4. Look up the node by `node_id`; if there is none → **401** `node certificate revoked or
   node deleted`.
5. Judge the leaf serial (lowercase hex, §2) against the node's row (`standing`,
   `master/coord/renew.go:165-193`). *Retired* means the serial is in the node's
   `revoked_certs` (§7):

   | The serial is | Standing |
   |---|---|
   | `node_cert_serial` (the current certificate), not expired, not retired | **current** |
   | `node_cert_serial`, but expired or retired | renew-only |
   | `prev_cert_serial` (the certificate the last renewal was asked with), not expired, not retired, and now < `prev_cert_until` | **current** |
   | `prev_cert_serial` otherwise | renew-only |
   | any other unexpired serial in the node's `node_certs` | renew-only |
   | unknown to the row, but *adoptable* (below) | renew-only |
   | anything else | **401** `node certificate revoked or node deleted` |

6. A renew-only certificate on any endpoint but renew → **409** `this node certificate is
   expired or superseded; renew the node certificate`. On renew it is accepted.
7. `strict` := stored owner == certificate owner AND stored tranche == certificate tranche.
   Endpoints that need the current identity (sync, service-cert, ssh-cert, ssh-host-cert, gate,
   relay sync and, since v0.5.15, rename) answer **409** when not strict; renew and the release
   endpoints do not check it. The text is `node identity changed; renew the node certificate`
   on sync, relay sync and rename and `node identity changed; renew first` on the others;
   clients act on the status alone. On rename the order is: steps 1–6, then the rate limit of
   the call (429), then this check, then the request body
   (`master/coord/nodeapi.go:48,183-189`, `master/coord/rename.go:156-169`).
8. *First use.* When a call arrives with the current certificate (`node_cert_serial`) while
   `prev_cert_until` is more than 1 minute away, the coordinator commits `prev_cert_until` :=
   now + 1 minute (audit action `node.renew.used`, `master/coord/renew.go:280-304`): the
   previous certificate stops authenticating a minute after the node is seen with the new
   one.

The same standing decides the connection pool (§5.1): only a *current* certificate gets a node
connection; a renew-only one is served, but on an anonymous connection.

*Adoptable* (`master/coord/renew.go:199-218`): the store was restored from a backup at most
7 days ago, the node row records a `node_cert_not_after`, the presented leaf's notAfter is
later than it, and the leaf names the node as the row does (owner, tranche, and exactly one
dNSName equal to the node's current FQDN). Such a certificate was issued after the backup was
taken; the next renewal with it records it in `node_certs` (audit action `node.renew.adopt`).

Client rules:
- A client or relay that receives **409** on any call MUST call renew and then repeat the
  call with the new certificate (`client/daemon/sync.go:384-393,591-618`,
  `relay/cmd/relay/main.go:358-363`). 409 covers a changed identity as well as expired and
  superseded certificates.
- **401** means the certificate will never be accepted. The client fails closed, makes a new
  control client from the certificate in its state, retries at once (once) if that is another
  certificate than the one refused, and otherwise asks again after a jittered wait from 30 s
  up to 15 min (or `Retry-After` if longer), for as long as the tunnel is up
  (`client/daemon/sync.go:32-36,394-421`). The relay retries a 401 once on new connections
  (`relay/cmd/relay/main.go:364-370`).
- Renew issues a certificate with the current owner, tranche and FQDN for the same key and,
  when the presented certificate was not strict or named another FQDN, revokes the
  certificates issued for the old identity (§7).
- A client MUST (a) save a renewed certificate before using it, (b) run one renewal at a
  time, and (c) treat a renewal answer it could not save as in use all the same
  (`client/daemon/sync.go:556-577`).

The node's status is not checked by `nodeAuth`; inactive nodes still authenticate and receive a
quarantined map (see [04-netmap-and-policy.md](04-netmap-and-policy.md)), and renew refuses them
(403 `node is not active`). `nodeAuth` does not consult `revoked_serials`; a certificate
retired on the node's own row is renew-only (step 5). With `-node-api-mesh-only`, the 421
check (§5.1) runs before `nodeAuth`.

Whoever presents a certificate that passes steps 1–5 holds the node's identity key (the TLS
handshake proves it) and a certificate this CA issued to this node for that key; the rules
decide which of a node's own certificates are in use, never whether another party gets in.

### 5.3 Node → relay (#2)

Client (`client/relaynet/relaynet.go:584-618`):
- TLS 1.3 minimum, no ALPN, `ServerName = Relay.identity` from the NetMap
  (`<name>.relay.<mesh_domain>`), `RootCAs` = a pool with only the mesh root pinned at
  enrollment (`client/daemon/wiring.go:266-270`). Standard Go verification: chain, hostname
  (SAN), EKU serverAuth, name constraints. The dialed address comes from the relay's `tls`
  endpoint host (resolved, since round-9 by the daemon's own lookup of §5.1,
  `client/relaynet/relaynet.go:242-247`; every address it resolves to is tried in turn), not from the
  identity; the socket is dialed through `bypass.Control` like the coordinator's. The
  ClientHello MUST carry `Relay.identity` as SNI: the relay fails the handshake otherwise
  (below).
- Then (`VerifyConnection`): the connection is refused (`relay certificate is revoked`)
  if the relay's leaf serial is in the current NetMap's `revoked_serials`
  (`client/daemon/wiring.go:271-278`). Before the first map there is no list and nothing is
  refused.
- Client certificate: node chain `[leaf, intermediate]` + identity key.

Relay (`relay/engine/engine.go:349-386,757-790,926-947`):
- TLS 1.3 minimum, no ALPN, server certificate = its relay identity chain
  `[leaf, relay intermediate]`, swapped on renewal.
- **SNI required.** The relay presents its certificate only to a ClientHello whose
  server name (lower-cased, trailing dot removed) is one of the dNSNames of its own leaf;
  for any other name, or none, the handshake fails before the certificate or the
  CertificateRequest is sent, so a scanner of the port learns neither the relay's name nor
  the mesh root's (`relay/engine/engine.go:366-384`).
- A client certificate is required, and requested with the pinned mesh root as the only acceptable
  CA. The relay verifies it in the handshake, that of a resumed session too: at most four
  certificates, of the others only those with an ECDSA P-256 key as intermediates (§5.1), chain to
  the root, current time, EKU clientAuth. (Changed in v0.5.21: the check is the relay's own,
  `ClientAuth = RequireAnyClientCert` with `VerifyConnection`, `relay/engine/engine.go:358-365`.)
  A certificate that fails any of these checks gets the alert `bad_certificate`, whichever it was; none
  at all gets `certificate_required`, one that doesn't parse `decode_error`, a leaf key TLS doesn't
  support `unsupported_certificate`. The reason is in the relay's log, at debug level
  (`relay/engine/engine.go:931-934`). A client MUST NOT tell reasons apart by the alert.
- Connection budgets: until the handshake completes a connection holds a slot of a
  pre-handshake budget of 256, at most 8 per source (IPv4 address or IPv6 /64) and at most 32
  per IPv6 /48. A new connection from a source or a /48 that holds its share takes the place of the
  oldest pre-handshake one there (in a /48: of the source that holds the most), if that one is at least
  1 s old, and is closed at once if not (changed in v0.5.22; it was always closed before). When the
  whole budget is in use a new connection is not refused either: the oldest pre-handshake connection
  of the source holding the most slots is closed to make room, and since v0.6.0 that source is looked
  for in the allocation (an IPv4 /16 or an IPv6 /32) that holds the most slots, if those are more than
  16 (`relay/engine/engine.go:65-79,801-871`).
  New connections are also paced per source (4 a second, burst 32) and per IPv6 /48 (16 a second,
  burst 128); those over the pace are closed at once. Handshake deadline 3 s (`relay/engine/engine.go:47-50`). After a
  successful handshake the connection moves to the main budget: at most 4096 connections, at
  most 4 per node id, and 5 s to send its registration (`relay/engine/engine.go:47-50,60-87`).
  Details and the node's side of it are in [07-relay-protocol.md](07-relay-protocol.md).
- After the handshake the relay extracts the identity with the same rules as §6; failure closes
  the connection silently. The relay does **not** check node status: authorization comes
  from the signed tickets and the denylist ([07-relay-protocol.md](07-relay-protocol.md)).
  It checks the leaf serial against the `revoked_serials` of its last relay sync: a
  registration from a revoked certificate is refused (`certificate revoked`), and live
  registrations whose serial appears in a new list are dropped. It also reads the **tranche
  id** of the certificate (§6): when the coordinator's `RelaySyncResponse.serves` is
  non-empty, a node whose certificate names a tranche not in it is refused (`this relay
  doesn't serve the node's tranche`) and live registrations of tranches no longer served are
  dropped (`relay/engine/engine.go:409-487,704-716`;
  [08-relay-coordinator.md](08-relay-coordinator.md)). The node certificate's tranche
  attribute is thereby an authorization input at relays, not only at the coordinator.
- The relay verifies node certificates at the current time with Go's standard verification:
  the coordinator's 30-day renewal grace (§5.1) does **not** apply at relays, and an expired
  node certificate fails the handshake.

A relay MUST reject connections without a verifiable client certificate. A client MUST verify the
relay certificate against the pinned mesh root and the exact `identity` name, never against
public roots, and SHOULD refuse a relay certificate listed in its map's `revoked_serials`.

### 5.4 Gate → mesh service (#3)

`midway/gate/proxy.go:197-285`: TLS 1.2 minimum, a TLS session cache per upstream transport;
Go's standard verification is disabled and replaced by a `VerifyConnection` check, which also
runs when a session is resumed: refuse more than four certificates (new in v0.5.21); verify
`certs[0]` against {`GateConfig.mesh_root`} with those of `certs[1:]` that have an ECDSA P-256 key
as intermediates (§5.1; EKU serverAuth, current time; `midway/gate/proxy.go:268-285`); refuse it if
its serial
is in `GateConfig.revoked_serials`; then accept iff some dNSName SAN equals the route's
`target_fqdn` or ends with `.` + `target_fqdn`. So a node certificate or any unrevoked service
certificate of the target node is accepted. A mesh service published with `upstream_scheme:
https` MUST present a chain `[leaf, intermediate]` issued by this PKI.

A route keeps its transport (and its open connections) across configuration refreshes while
scheme, target address, `target_fqdn` and, for `https`, the mesh root stay the same
(`midway/gate/proxy.go:45-195`). A new revocation list does not by itself replace the
transport (since v0.5.13): new handshakes are checked against the new list at once, and the
transport, with its connections and WebSockets, is replaced only if a certificate it accepted
is on the new list, or if it accepted more than 64 certificates (`admit`,
`midway/gate/proxy.go:243-266`). Details in [11-midway.md](11-midway.md).

## 6. Node identity extraction

`core/api/api.go:728-745`. Input: a leaf that has already passed chain verification.

1. `Subject.Organization` MUST be exactly one value, equal to `subspace node`; else "not a node
   identity certificate".
2. `node_id` := value of the subject `serialNumber` attribute (2.5.4.5). If several are present,
   the last one in RDN order wins (Go `pkix` behavior).
3. For each `OU` value in order: prefix `owner=` sets `owner_id` to the rest; prefix `tranche=`
   sets `tranche_id` to the rest; others are ignored; later values overwrite earlier ones.
4. All three MUST be non-empty; else "certificate carries no node identity".

The SAN/CN (FQDN) is not part of the identity. The X.509 serial number (not the subject
`serialNumber` attribute) is used only for revocation checks (§5.2 step 4, §7).

Clients learn their FQDN from `EnrollResult.fqdn` and, after renewal, from the first dNSName of
the new leaf (`client/daemon/sync.go:559-563`, `relay/state/state.go:120-128`, called from
`relay/cmd/relay/main.go:330-337`).

Consumers of the identity: the coordinator (`nodeAuth`, §5.2: node id, owner, tranche; and the
connection pools, §5.1: node id, and the owner, by whom it bounds the addresses kept for nodes
and, since round-9, the node connections of that owner's nodes together; for the pools the
owner is read from the node's row, not from the certificate, `master/coord/renew.go:106-125`)
and relays (node id against the ticket's `src_node`, and the tranche id against `serves`,
§5.3).

## 7. Revocation

There are no CRLs and no OCSP. Mechanisms:

| Mechanism | Enforced by | Effect |
|---|---|---|
| Current and previous certificate per node (`node_cert_serial`, `prev_cert_serial`, §5.2) | coordinator `nodeAuth` | Only the current certificate, and the previous one until the new one is first used (+1 min) or it expires, authenticate calls. Other certificates of the node get 409 (renew-only) or 401. Deleting a node ends all of them (401). |
| Short lifetime (7 d) | every verifier | Retired or leaked certificates stop working everywhere within 7 days. At the coordinator an expired current or previous certificate can still *renew* for 30 days (§5.2), which needs the node's identity key and an active node. |
| Revocation list `revoked_serials` (below), in `NetMap`, `RelaySyncResponse` and `GateConfig` | relays (node client certificates), clients (relay server certificates), the gate (upstream certificates) | Listed certificates are refused before they expire. |
| Relay `denylist` (WireGuard public keys) | relays | Registrations of quarantined/disabled/suspended nodes, and of nodes deleted less than a map lease (24 h) ago, are dropped and refused; a relay is sent only the keys of nodes in tranches it serves (tombstones that carry no tranche go to every relay); see [08-relay-coordinator.md](08-relay-coordinator.md). |
| Relay `serves` (tranche ids) | relays | Registrations by certificates of tranches the relay doesn't serve are refused (§5.3). |
| Node status / quarantine | coordinator NetMap construction | Inactive nodes get no peers, relays or tickets ([04](04-netmap-and-policy.md)). |

**The revocation list** (`revokedSerials`, `master/coord/netmap.go:595-632`). The coordinator
computes one list per view of the store (`master/coord/mesh.go:189`) and sends the same list in
every node's map (`master/coord/netmap.go:158`) and in every gate config
(`master/coord/gate.go:152`), and in every relay sync (`master/coord/relay.go:271`) — there
less the live certificates of inactive nodes in tranches a relay with a non-empty `serves`
doesn't serve, unless they are also in some node's `revoked_certs`
(`master/coord/relay.go:258-312`; 08). It contains, as lowercase hex (§2), sorted
lexicographically, with duplicates removed:

1. for every node that is not active (status ≠ active, key expired, or owner not active),
   including the receiving node itself: **every unexpired certificate on record for it**
   (`LiveCerts`, `core/model/model.go:498-521`): its current certificate, its previous one,
   every other entry of `node_certs`, and every entry of `service_certs`. A current
   certificate whose `node_cert_not_after` was never recorded is listed regardless;
2. for every node, active or not: every unexpired serial in its `revoked_certs`;
3. every unexpired serial in the `retiredcerts` table: the certificates of deleted nodes
   (13 §13.2.15).

"Unexpired" means `now < not_after`. The field is omitted when the list is empty. The relay
configuration version and the gate configuration version are digests that cover the list, so
a changed list is a new version of both (`master/coord/relay.go:330-367`,
`master/coord/gate.go:180-186`; these versions are to be compared for equality only,
[00 §7](00-overview.md)). An entry leaves the list at its notAfter; the coordinator sends new
maps and configurations at that instant.

`revoked_certs` is filled by `RetireCerts` (`core/model/model.go:524-537`): **every**
unexpired certificate on record for the node (as in item 1: current, previous, the rest of
`node_certs`, and all service certificates) moves there, and `service_certs` is emptied. The
coordinator retires a node's certificates when its identity or name changes:

- `master node transfer` to another owner and `master node demote` to another tranche
  (`master/hostctl/commands.go:459,494`);
- a rename to another name, whoever makes it: `master node rename`, the node itself or its
  owner on the account page (since v0.5.15 all three run `RenameNode`,
  `master/coord/rename.go:56-81`, `master/hostctl/commands.go:341-345`; §7.1). Another node of
  the same owner may take the old name at once, a node of another owner only after 24 h;
- any renewal by a non-strict certificate or by a certificate whose single dNSName is not the
  node's current FQDN (§5.2, `master/coord/renew.go:399-417`).

In the host-command and rename cases the node's current certificate is listed while it is
still the one on record. A certificate in the node's own `revoked_certs` is renew-only at the coordinator
(§5.2): the node's next call gets 409, it renews, and it gets a certificate that is not on the
list. This also holds when the change was undone before the node noticed (a rename and back):
the certificate names the node correctly again but stays retired, and the 409 is what makes the
node renew. Until the node has renewed, relays refuse it.

Consumers: a relay refuses registrations by a listed certificate and drops live ones
(§5.3); a client refuses a relay whose certificate is listed in its current map (§5.3);
the gate refuses an upstream presenting a listed certificate (§5.4). Each matches the leaf's
serial (`SerialNumber.Text(16)`) against the lower-cased list (`core/api/api.go:878-893`). The
coordinator's own TLS listener does not use the list (§5.2 covers node certificates).

Consequences implementers MUST preserve:
- A relay still completes a TLS handshake with a revoked-but-unexpired node certificate and
  refuses it at registration.
- Deleting a node (`master node delete`) first records its unexpired certificates (node
  certificates including superseded ones, service certificates and `revoked_certs`) in the
  `retiredcerts` table (`RetireNodeCerts`, `master/coord/netmap.go:676-702`), so they stay on
  the list until they expire, removes its kept renewal answer, and (unless it is a relay)
  records a tombstone that keeps its WireGuard key on every relay's denylist for one map lease
  (`RetireNode`, `master/coord/netmap.go:634-674`). Since round-9 the same tombstone also
  keeps the mesh addresses the node leaves out of use for that long (`held_ip4`; 13). A node
  row without a recorded `node_cert_not_after` gets `now` + 7 days for its node certificate.
- Renaming a node retires its certificates at once (above, §7.1). The client notices the new
  `self.fqdn` and renews at once (`client/daemon/maintain.go:149-172`); the 409 it gets on its
  next call has the same effect on any client. A client that asked for the rename itself
  renews right after the answer (§7.1).

Note: docs/spec.md §6 describes revocation as "a master-pushed denylist plus expiry"; the
code implements the denylist as `revoked_serials`, covering node and service certificates.

### 7.1 Rename: what happens to a node's certificates (v0.5.15)

A node's name is the first label of the CN and of the dNSName of its node certificates, and
of the names of its service certificates, so a rename is a certificate event. v0.5.15 added
two ways for an owner to rename a node, next to the admin's `master node rename`: the node's
own call `POST /api/v1/node/rename` ([03](03-node-api.md)) and the account page, with a key
touch made for that rename ([02](02-enrollment-and-web.md)). This section is the certificate
side, which is the same for all three.

**The rename commit** (`RenameNode`, `master/coord/rename.go:56-81`): one store commit under
the audit action `node.rename`.

1. The node does not exist: refused (`no such node`).
2. The new name equals the node's current name: the node's row is left as it is, and **no
   certificate is retired**. (The node's call is answered 200 with `old_name` equal to
   `name`.)
3. The name is checked as the store checks a new name (`db.CheckNodeName`,
   `master/db/db.go:1257-1280`), in this order: `validate.NodeName`, or `validate.RelayNodeName`
   for a node of the relay tranche (§3.4, §3.5); no tranche has the name; no DNS record is named
   `<name>.<tranche>.<mesh_domain>`; **(v0.5.19)** the name would not answer for the short name of
   an operator's DNS record, unless this node is the record's only target
   ([00 §5.2](00-overview.md)); no other node has the name; and the name was not, within the last
   24 h, that of a node of **another** owner (v0.5.18; `NameHeld`,
   `master/db/db.go:1215-1255`). A refused rename changes nothing.
4. `RetireCerts(now, now + 7 d)` (§7): every unexpired certificate on record for the node is
   added to `revoked_certs` with its notAfter: the current node certificate (with `now` + 7
   days where no `node_cert_not_after` was recorded), the previous one, every other entry of
   `node_certs`, and every service certificate. `service_certs` is emptied.
   `node_cert_serial`, `prev_cert_serial`, `prev_cert_until` and `node_certs` stay as they
   are.
5. The old name is noted on the row as held for 24 h, and the row gets the new name
   (`master/coord/rename.go:77-80`).

An owner (from the node or on the account page) can't rename a relay, a gate host or a node
that is not active, and an owner's renames are limited (**changed in v0.5.22**; up to v0.5.21 two of one
node, then one every 2 hours). `master node rename` has none of these restrictions.

- **Renames that go through**, from the node and on the account page together: of one node 2, then one
  every 24 h (`limitRenamed`); of all nodes of one owner together 120, then one every 2 h
  (`limitRenamedOwner`: the 100 nodes a user may have, and 20) (`master/coord/limits.go:115-125`,
  `master/coord/rename.go:115-139`). A rename refused for another reason takes nothing from either, and
  neither does one to the name the node has. That is well below the renewal limit of §9 (burst 3, then
  one an hour), so every rename can be followed by the renewal it needs.
- **The node's own calls**, whatever is answered: 2, then one every 2 h (`limitRename`,
  `master/coord/limits.go:112-114`), since a refusal says that a name is taken.
- **Room for the certificates it revokes** (`roomToRename`, `master/coord/certroom.go:100-130`; §7.2). The
  rename is refused while the node has more than 10 unexpired node certificates on record (the renewal
  into the new name and the next one have to fit into the 12 of §9), or while its *n* valid service
  certificates could not all be issued again: with *n* more, more than 256 would be on record for the
  node or more than 2048 for its owner's nodes. The commit checks it again.

Each is answered 429 ([03 §12.2](03-node-api.md) for the node's call, [02 §7.8](02-enrollment-and-web.md) for
the page).

**On the account page (v0.5.19)** two more rules hold. The page says before any key touch whether a
name can be had, so each user may ask for 20 names, then one more every 5 minutes, over all
their nodes, free names counted too (429 past that; `limitNameAsk`, `master/coord/limits.go:126-129`,
`master/coord/rename.go:229-236`). And the commit asks again whether the approval still counts: the
user is active and the key they touched is one they could sign in with now; if not, nothing is
renamed (`Stands`, `master/auth/auth.go:671-684`, `master/coord/rename.go:269-272`).
Neither changes the node's own call.

**From that commit on:**

- The node's FQDN is `<new name>.<tranche>.<mesh_domain>`. The old name is free at once for another
  node of the same owner, and after 24 h for anyone else's, an admin's rename included: the host may
  answer to the old name that long (`master/coord/rename.go:56-64`; [00 §5.2](00-overview.md)).
- Every retired serial is in `revoked_serials` until its notAfter, and the coordinator sends
  new maps, relay configurations and gate configurations (§7). Relays drop the node's live
  registrations and refuse new ones made with a retired certificate (§5.3); the gate refuses
  the node's earlier node and service certificates on an upstream connection (§5.4).
- At the coordinator every certificate the node holds is renew-only (§5.2 step 5): each call
  but renew is answered 409, and within 30 s the node's connections leave the node pool
  (§5.1).
- The node has no service certificate on record. The coordinator issues none by itself: the
  node asks for new ones, which carry the new name (§3.6).

**The renewal that follows** is an ordinary `POST /api/v1/node/renew` (§9) made with the
retired current certificate, which still names the old FQDN:

- it is not answered as *asked again* (§9 step 2: the certificate the last renewal issued is
  now retired) and not as *not due* (step 3: the presented certificate is retired and names
  another FQDN), however much of its lifetime is left;
- step 4 issues a certificate for the same identity key with the node's owner and tranche
  and the **new** FQDN as CN and only dNSName. The presented certificate becomes the previous
  one with `prev_cert_until` unset, so it stays renew-only until it expires and never
  authenticates another call;
- if the answer is lost and the node asks again with the same certificate, step 2 applies
  now and answers with the same chain;
- retired node certificates stay in `node_certs` until they expire and count toward the 12
  unexpired node certificates of step 4. A node that renews when due holds two; each rename
  followed by its renewal adds one for up to 7 days, and while 12 are on record a renewal is
  refused (403 `the node already holds 12 unexpired node certificates`). Renames by a node or its owner
  leave room for it (above; v0.5.22); an admin's are not held to that.

**Client** (`client/daemon/rename.go:20-59`, `client/control/control.go:577-585`). On
`subspace rename <new-name>` ([12](12-local-interfaces.md)) the daemon checks the name itself
(`validate.NodeName`), makes the call with a 20 s timeout through the wrapper every call goes
through (a 409 first renews, then repeats the call, §5.2), and on a 200 whose `old_name`
differs from `name` it records the new name in its state (the name it would enroll with
again) and renews at once, on the control client that made the call, with up to 60 s for it.
The renewed leaf's first dNSName becomes its FQDN (§6), a new control client is made, and the
relays are registered with again (§5.1). If that renewal fails, the rename stands and the
socket answer says the certificate was not renewed: the next call to the coordinator is
answered 409 and renews. A node renamed by someone else learns it the same way as before
v0.5.15: from the 409 on its next call, or from `self.fqdn` in its next map (§9), whichever
comes first. A coordinator that does not know the call answers 404 or 405, which the client
reports as `the coordinator can't rename nodes yet (it is older than this client); ask an
admin (master node rename)`.

Normative:

- A coordinator MUST retire every unexpired certificate of a node in the commit that changes
  its name, MUST list them in `revoked_serials` until they expire, and MUST accept a renewal
  made with the retired current certificate.
- A coordinator MUST NOT answer the rename call's own refusals with 409: that status tells a
  node to renew and repeat the call (§5.2), whatever the call. Upstream answers them 400
  (a name no node may have), 403 or, when it is too soon, 429 with `Retry-After`
  (`master/coord/rename.go:179-205`; [03 §12.2](03-node-api.md)).
- A client MUST take its FQDN from the renewed leaf (or the map's `self.fqdn`), not from the
  name it asked for, and MUST NOT use a service certificate issued before the rename.
- What a rename means for the node's SSH host certificate and its managed sshd is in
  [09](09-ssh.md).

### 7.2 How many certificates are on record (new in v0.5.22)

A retired certificate is in every network map, relay configuration and gate configuration until it
expires, and any certificate may be retired at any time. So that this list stays of a bounded size, the
coordinator bounds how many unexpired certificates are **on record**: node and service certificates, those
in `revoked_certs` included, each serial counted once (`master/coord/certroom.go:16-85`).

| Counted for | Most on record | Constant |
|---|---|---|
| one node | 256 | `maxCertsPerNode` |
| all nodes of one owner together | 2048 | `maxCertsPerOwner` |

The numbers are read from the store at each request, so a restart of the coordinator changes nothing. The
certificates of a deleted node count for nobody. SSH certificates, user and host, are not counted: they are in
no such list.

**What is refused at a bound:** a further **service certificate** (§3.6), with **429**, a `Retry-After` of
the seconds until the first of the certificates counted expires (rounded up; it can be days), and one of these
texts, *n* being the number on record (`roomForCert`, `master/coord/certroom.go:45-54,87-98`,
`master/coord/nodeapi.go:630-648`):

- `this node has <n> unexpired certificates on record, revoked ones included, and gets no more until some
  expire; the first of them expires at <RFC 3339 UTC>`
- `the nodes of this node's owner together have <n> unexpired certificates on record, revoked ones included,
  and get no more until some expire; the first of them expires at <RFC 3339 UTC>`

A rename by the node or its owner is refused earlier, while the certificates it revokes could not be issued
again (§7.1).

**What is never refused for them:** a renewal (it has the bound of 12 node certificates of §9 and no other), an
enrollment, an SSH certificate, and whatever retires certificates: an admin's rename, a transfer, a demotion.
Those always retire all of a node's certificates, even if more are on record afterwards than a bound allows.

- A node MUST go on using the certificates it has when it is answered so: nothing about them changed. It MUST
  NOT ask again before `Retry-After` is over, nor take the answer for a loss of its enrollment.
- A node that asks for a certificate for each of a few services once a week stays far below both. An
  implementation SHOULD keep a service certificate until it is due for renewal and not ask for a new one at every
  start.
- A coordinator built elsewhere SHOULD bound the list too; the numbers are upstream's choice.

## 8. Non-X.509 signing keys

All are generated by the coordinator, sealed as in §4, and unsealed at startup.

| Key | Purpose string | Algorithm | Created | Public half distributed via | Verified by |
|---|---|---|---|---|---|
| Coordinator identity key | `coordinator-identity` | **sx1 signature** (ECDSA P-521 + ML-DSA-87, [06 §2.5](06-suite-and-keyx.md)) | `master init` (`ca.NewSuiteKey`) | `EnrollResult.coordinator_key`: the **suite-tagged** public key, 2727 bytes, base64 | clients (NetMap) |
| Relay ticket key | `relay-ticket` | Ed25519 | `EnsureRelay` (init, or first start on a store without one); also `master relay rotate-ticket-key` | `RelaySyncResponse.ticket_key` (raw 32 bytes); the previous key, while a rotation overlaps, in `previous_ticket_keys` | relays |
| Route-assertion key | `route-assertion` | Ed25519 | `master init`, or `EnsureRouteKey` at start on a store without one | `GateConfig.assertion_key` (raw 32 bytes) | gate |
| SSH user CA / host CA (per tranche) | `ssh-user-ca`, `ssh-host-ca` | Ed25519 | with each non-relay tranche | SSH responses ([09-ssh.md](09-ssh.md)) | sshd / ssh |
| Release keys | — (not on the coordinator) | Ed25519 + ML-DSA-65 | offline (AWS KMS) | compiled into clients | clients ([10](10-release-and-update.md)) |

The identity key is the only one that moved to the suite; the others keep Ed25519 because
their formats or verifiers need it (`master/ca/ca.go:265-275`). None of these keys is rotated
automatically; the relay ticket key can be rotated by hand (§8.2). Sources:
`master/coord/coord.go:284-310`, `master/coord/relay.go:54-67,100-151`,
`master/coord/gate.go:31-46`, `master/coord/coord.go:343-350`.

### 8.1 Coordinator identity key — NetMap signature

- Signature: the sx1 everyday hybrid signature of the identity key with the **context
  `subspace netmap`** over `payload`, the exact JSON bytes of the NetMap carried in
  `SignedNetMap.payload` (`core/api/api.go:286-305`). Both halves sign the digest
  `m = SHA-512(lp("subspace-sx1 sig") ‖ lp("subspace netmap") ‖ lp(payload))`, where
  `lp(x) = u32be(len(x)) ‖ x`: ECDSA P-521 signs `m` directly, ML-DSA-87 signs `m` with the
  FIPS 204 context `subspace netmap`. `SignedNetMap.sig` (untagged) =
  `u16be(len(ecdsa)) ‖ ecdsa (ASN.1 DER) ‖ ml-dsa (4627 bytes)`, at most 4772 bytes. The exact
  algorithm definitions are in [06 §2.2, §2.5](06-suite-and-keyx.md). (v0.5.14 and earlier signed
  Ed25519 over `subspace-netmap-v1\x00` ‖ payload.) **(v0.5.18)** The signer emits the ECDSA
  half with `s` in the lower half of the group order; a verifier MUST still accept either `s`
  (maps signed by a coordinator up to v0.5.17 carry both; [06 §2.5](06-suite-and-keyx.md)).
- Verification (client, `core/api/api.go:310-321`, `client/daemon/sync.go:438-445`): parse the
  pinned key as a tagged suite public key (`suite.ParsePublicKey`: tag `00 01`, then 2725
  bytes, the P-521 uncompressed point and the ML-DSA-87 public key); verify with context
  `subspace netmap` over `payload` exactly as received (no re-encoding); **both** halves MUST
  verify and the signature length MUST be exactly `2 + len(ecdsa) + 4627`; then decode the
  payload. Any failure is `api: network map signature invalid`. The client additionally
  requires `self.node_id` = its own node id and otherwise discards the map (`received a network
  map not signed by the pinned coordinator key; ignoring it`). A cached map is used at startup
  only if it still verifies under the pinned key; if its `lease_expires` has passed (or it names
  static KEM keys by hash that are not stored beside it) it is applied in its closed form, without
  peers (`applyStored`, `client/daemon/daemon.go:642-677`; [04](04-netmap-and-policy.md)).
- **A map sent as changes (new in v0.5.19)** is signed no differently. To a client that lists
  `map-delta` the coordinator may send what changed in the payload the client named, with the
  signature over the **new payload** ([03 §5.8](03-node-api.md); `core/api/mapdelta.go:15-43`). The
  client MUST rebuild that payload byte for byte, and then do with payload and signature everything
  above, exactly as for a map that came whole. The two SHA-256 values in the answer only show whether
  the changes fit; they are not signed and prove nothing. If the payload can't be rebuilt, the
  client asks again for a whole map (`ApplyMapDelta`, `core/api/mapdelta.go:68-93`). A client MUST
  therefore keep the payload of the map it holds as the bytes that were signed, not re-encoded.
- **What the signature covers.** A map sent to a client that lists `kem-hash` may carry
  `Peer.mlkem_static_sha256` (SHA-256 of the peer's 1701-byte static KEM key) in place of
  `mlkem_static_pubkey`. The signature then covers the hash, not the key: the client MUST
  use a key it holds for that node id only if its SHA-256 equals the signed hash, and MUST
  NOT apply the map while any named key is missing (`ResolveKEM`,
  `core/api/api.go:266-284`). The keys it holds came from earlier signed maps.
- **No going back:** a verified map whose `issued` is strictly earlier than the `issued` of
  the map the client currently holds is discarded, **unless** the held map was issued more
  than 5 minutes in the future by the client's clock and the new map's `issued` is within 5
  minutes of the client's clock (either side) (`newerMap`, `client/daemon/sync.go:486-498`).
  The held map includes the cached map loaded at startup. A discarded map is reported as
  `received a network map issued <time>, older than the current one (<time>); ignoring it (is
  the coordinator's clock wrong?)`, so a replayed map can't undo a quarantine or a revocation
  within its lease (a replay can't be fresher than its original). Equal `issued` is accepted.
  The comparison uses `issued`, not `version`.
  **Interop note:** a coordinator whose clock steps backwards (or a restored coordinator on a
  slower clock) has its maps ignored by clients until its clock passes the last `issued`
  they saw, until the tunnel restarts after the cached map's lease has run out, or until the
  current map's lease expires while it lists peers (the empty map the client then applies has a
  zero `issued`); clients retry with the error backoff meanwhile (03 §6.1). A clock that
  ran ahead and was corrected recovers at once (the exception above). A coordinator MUST issue
  maps with non-decreasing `issued` per node.
- The key is pinned at enrollment (trust on first use over the WebPKI-authenticated TLS
  connection, checked against the coordinator fingerprint, §8.6), stored in the client state as
  `coordinator_key` (the tagged bytes as received), and never changes for the life of the
  enrollment. Changing `control_host` does not require re-enrollment (the mesh TLS name
  does not contain it); changing this key or the root does.

### 8.2 Relay ticket key — SignedTickets

- Signing input: the exact JSON bytes of `Tickets` in `SignedTickets.payload`, **with no context
  prefix** (`master/ca/ca.go:625-636`, `core/api/api.go:399-429`). The payload may carry
  `relay` (the node id of the one relay the bundle is for; omitted = any relay), which is
  covered by the signature like every other field; a relay MUST refuse a bundle that names
  another relay (`relay/engine/engine.go:668-672`; [07](07-relay-protocol.md)). The **order** of
  `dsts` means something since v0.5.19: compact deliveries name a sender by its place in it
  (`core/relayproto/compact.go:78-106`; [07 §3.16](07-relay-protocol.md)), so a client that lists
  `compact-deliver` MUST keep the order, repeated or unreadable entries included, and reads it from
  the very bundle it registered with. **Since round-9** a relay also refuses a bundle that names no
  relay (`tickets name no relay; update the client`) unless it runs with
  `RELAY_REFUSE_ANY_RELAY_TICKETS=false`: the setting's default went from false to true, and a relay
  started with it false says so in a warning at start (`relay/engine/engine.go:673-674`,
  `relay/cmd/relay/main.go:199-221,301-303`; [08](08-relay-coordinator.md)). The signature, the key
  and the payload format are unchanged; a client MUST register with the bundle its map carries for
  that relay (07).
- Signature: Ed25519, 64 bytes. Verification: key MUST be 32 bytes; expiry is checked by the
  caller (relay).
- **Interop note:** unlike every other signature in the system there is no domain-separation
  prefix. Implementations MUST NOT add one. Because this key signs nothing else, no
  cross-protocol confusion exists; a future version adding a prefix is a breaking change.
- Trust: relays accept whatever 32-byte key the coordinator returns over relay sync and replace
  their cached key when it changes (`relay/engine/engine.go:409-426`); the key is not signed by
  the coordinator identity key. A relay receives it over TLS authenticated by the pinned
  mesh root (#1b, §5.1).
  Note: docs/relay.md says relays "pin" the ticket key; relays follow the coordinator.
- **Rotation.** `master relay rotate-ticket-key [--overlap D]` (default and maximum: one map
  lease, 24 h; `0` allowed) stores a new `relay-ticket` key whose `not_before` is `now + D` and
  which signs every bundle from then on; the coordinator holds all ticket keys and signs with
  the newest by `created_at` (`master/ca/ca.go:304-318`, `master/coord/relay.go:100-151`,
  `master/hostctl/relay.go:273-292`). Until the newest key's `not_before`, the key before it is
  sent in `RelaySyncResponse.previous_ticket_keys` (`master/ca/ca.go:613-623`). (Since v0.5.21 a
  rotation with `--overlap 0` stores no `not_before`: the key before is never sent again, also if
  the coordinator's clock is set back; and the new key's `created_at` is put after that of every
  ticket key before it, so that it signs also if one of those was made while the clock ran ahead.
  `master/coord/relay.go:120-130`.) Every node is
  sent a new map at once (the ticket key is part of the map digest,
  `master/coord/limits.go:299`). The relay accepts bundles signed with `ticket_key` or any key
  in `previous_ticket_keys`, and drops registrations whose bundle was signed with a key in
  neither (`relay/engine/engine.go:409-483`; 07, 08). With a retired key goes what the relay
  remembers of the bundles it signed (which one was the newest it registered; v0.5.21, 08). A client
  MUST register with the tickets
  of its newest map (07).

### 8.3 Route-assertion key — gate user assertions

- Token format: `base64url(payload) "." base64url(sig)`, both unpadded (RFC 4648 §5 without `=`).
- Signing input: ASCII `subspace-midway-assertion-v1` ‖ 0x00 ‖ payload JSON bytes (29 bytes of
  context; `core/api/api.go:911`). **Changed since v0.6.0-next** (before round-9, at `2b5e305`
  already): through v0.6.0-next the context was
  `subspace-zeropoint-assertion-v1` ‖ 0x00, so coordinator and gate must change together
  ([11 §9.1](11-midway.md)). The key itself is unchanged: a coordinator upgraded in place keeps
  its route-assertion key.
- Verification rules (aud, lifetime ≤ 60 s, 1 minute clock skew on `iat`, non-empty jti/nonce/sub)
  are in `core/api/api.go:895-952` and specified in [11-midway.md](11-midway.md).
- **(v0.5.18)** The coordinator signs an assertion only for a route whose access mode is `user`
  (`master/coord/gate.go:212-217`); for a `mesh` or `public` route it answers as for a route that
  does not exist ([11 §4](11-midway.md)). Up to v0.5.17 it signed for `mesh` routes too, which
  no gate takes an assertion for.
- `GateConfig` itself is **not** signed; the gate trusts it through the local daemon's gate
  socket and the daemon's mTLS connection to the coordinator, which the daemon
  authenticates by the pinned mesh root (#1b).

### 8.4 Node identity key — enrollment proof of possession

Not a coordinator key, but its signature is part of the PKI contract (`core/api/api.go:60-84`,
`client/control/control.go:298-309`, `master/coord/enroll.go:240-255`):

- Key: ECDSA P-256, generated by the node (client: once per state, `client/state/state.go:132-151`;
  relay: at `relay enroll`). Sent as `EnrollStart.identity_key` = PKIX SubjectPublicKeyInfo DER.
- Signing input: SHA-256 of ASCII `subspace-enroll-v1` ‖ 0x00 ‖ `json(EnrollStart with sig = null)`.
- Signature: ASN.1 DER `ECDSA-Sig-Value` in `EnrollStart.sig`.
- **The coordinator re-marshals the request it decoded** and verifies against those bytes. A
  client in another language MUST therefore sign exactly the bytes Go would produce from the
  decoded values: fields in this order — `name`, `tranche`, `os`, `arch`, `client_version`,
  `datapath`, `wg_pubkey`, `mlkem_static_pubkey`, `identity_key`, `sig` — with `"sig":null`, no
  whitespace, `[]byte` as padded standard base64, and Go's string escaping (`<`, `>`, `&` as
  `<`, `>`, `&`; U+2028/U+2029 as ` `/` `; invalid UTF-8 replaced by
  U+FFFD). Unknown request fields are dropped before re-marshalling. `mlkem_static_pubkey` is
  now the 1701-byte sx1 static KEM public key ([00 §4](00-overview.md)). Example signing-input
  JSON:
  `{"name":"laptop","tranche":"core","os":"linux","arch":"amd64","client_version":"v0.6.0","datapath":"kernel","wg_pubkey":"<44 chars>","mlkem_static_pubkey":"<2268 chars>","identity_key":"<124 chars>","sig":null}`.
- Checks, in order (`master/coord/enroll.go:219-255`): the name (since round-9 with
  `validate.RelayNodeName` when `tranche` is `relay` and with `validate.NodeName`, which
  refuses a top-level domain's name, for any other tranche: §3.4, §3.5; 400 with the
  validator's text), then `os`/`arch`/`datapath`/
  `client_version` ([02](02-enrollment-and-web.md)), then the WireGuard key (32 bytes, else
  400 `bad WireGuard public key`), the static KEM key (it must decode as an sx1 encapsulation
  key, `keyx.ValidPublic`, else 400 `bad static KEM public key`), the identity key (400 `bad
  identity key`, or `identity key must be ECDSA P-256` for another type or curve), and last the
  signature (400 `identity key proof-of-possession failed`).

The identity key is also the TLS client key for connections #1b and #2. (The API comment
mentions "mesh-access assertions"; the gate's `mesh` mode is not implemented and fails closed,
`midway/gate/gate.go:667`.)

### 8.5 Signing-context registry

| Context (bytes before the payload) | Key | Hash/scheme |
|---|---|---|
| `subspace-enroll-v1\x00` | node identity key (P-256) | ECDSA-SHA256, DER |
| `subspace netmap` (sx1 signature context, inside the sx1 digest: §8.1) | coordinator identity key | sx1: ECDSA P-521 + ML-DSA-87 over `SHA-512(lp("subspace-sx1 sig"), lp(context), lp(payload))` ([06 §2.5](06-suite-and-keyx.md)) |
| `subspace-midway-assertion-v1\x00` (v0.6.0-next and before: `subspace-zeropoint-assertion-v1\x00`) | route-assertion key | Ed25519 |
| *(none)* | relay ticket key | Ed25519 |
| *(none)*, raw manifest bytes | release Ed25519 + ML-DSA-65 (empty ML-DSA context) | both MUST verify (`core/release/release.go:176-194`) |
| `subspace-key:<id>` (AEAD AAD, not a signature) | KEK | AES-256-GCM |
| `subspace-backup:2\n` ‖ header JSON (AEAD AAD of SSBK2 backups) | KEK | AES-256-GCM (§4) |
| `subspace-kek-derive-v1`, then a label (HMAC inputs) | KEK | HMAC-SHA256 (§4) |
| `subspace coordinator fingerprint v1\x00` (hash prefix, not a signature) | — (covers root DER and the tagged coordinator identity key) | SHA-256, truncated to 128 bits (§8.6) |
| `subspace-sx1 ` + label (KDF info), `subspace-sx1 kem`, `subspace-sx1 sig` (hash labels); `keyx identity`, `keyx psk`, `keyx transcript`; **new in round-9:** `keyx resp auth` (KDF label) and `keyx resp tag` (hash label and KDF label), for the tag on key-exchange responses (`pq-resp-tag`; `core/keyx/keyx.go:247,258`) | — | the suite's labels and the `keyx` key schedule: see [06 §2, §4](06-suite-and-keyx.md) |
| `subspace-pq-init-auth` (HKDF info; salt = both WireGuard public keys, sorted) | X25519 static-static of the two WireGuard keys | HMAC-SHA256/128 over PQ Inits (every Init); see [06 §3.4](06-suite-and-keyx.md) (`client/pq/seal.go:91-115`, `client/pq/auth.go:234-240`) |
| `subspace-pq-frames` (HKDF info; same salt; **new in v0.5.19**) | X25519 static-static of the two WireGuard keys | 128 bytes: for each direction a ChaCha20-Poly1305 key and an AES-256 key for the hints, the direction of the lower WireGuard key first. They seal key-exchange frames between two nodes that list `pq-sealed-frames`; see [06 §6.4](06-suite-and-keyx.md) (`client/pq/seal.go:116-133`) |
| `subspace-punch` (HKDF info; same salt) | X25519 static-static of the two WireGuard keys | MAC on hole-punch probes; see [07-relay-protocol.md](07-relay-protocol.md) (`core/relayproto/relayproto.go:707-731`) |
| `subspace-punch-tag` (HMAC input) | the punch key above | tags of Punch2 probes; see [07-relay-protocol.md](07-relay-protocol.md) (`core/relayproto/relayproto.go:645-647,670-684`) |
| `subspace-punch-call` (HMAC input, followed by the sender's 32-byte WireGuard public key; **new in v0.5.16**) | the punch key above | HMAC-SHA256; the 32-byte result is the ChaCha20-Poly1305 key that seals the punch calls that node sends, so each direction of a pair has its own; see [07-relay-protocol.md](07-relay-protocol.md), punch calls (`core/relayproto/relayproto.go:805-812`) |
| `subspace managed sshd cache v1` (hash prefix, not a signature; **new in round-9**) | — (covers the label, the pinned root DER, the tagged coordinator identity key and the node id, in that order, each preceded by its length as `uint64_be`) | SHA-256, lower-case hex. Never sent: the client's name for the enrollment that the cached trust of its managed sshd came from; see [09-ssh.md](09-ssh.md) (`client/daemon/sshcache.go:16-33`) |

### 8.6 Coordinator fingerprint (enrollment)

`core/api/coordtls.go:188-258`. It identifies the two things a node pins at enrollment, for a
person to compare before anything is pinned. (v0.5.18) The host command `master fingerprint`
prints it on the coordinator host, for scripts that enroll a host with `--fingerprint`
([12 §12.3.6](12-local-interfaces.md)):

```
h   = SHA-256( "subspace coordinator fingerprint v1" ‖ 0x00
               ‖ uint32_be(len(root_der)) ‖ root_der
               ‖ uint32_be(len(coordinator_key)) ‖ coordinator_key )
fp  = upper-case hex of h[0:16], split into eight groups of four digits joined by "-"
```

`root_der` is the root certificate DER exactly as sent in `EnrollResult.root_ca`;
`coordinator_key` is `EnrollResult.coordinator_key` exactly as sent: the **suite-tagged** sx1
public key, 2727 bytes (`00 01` ‖ 2725), so `uint32_be(len(coordinator_key))` is
`00 00 0a a7` (`master/coord/enroll.go:136-141`, `master/ca/ca.go:433-436`). The function is
unchanged from v0.5.14 and earlier; only its input grew (it was the raw 32-byte Ed25519 key).
Example shape:
`3F9A-0C21-77D4-…` (39 characters).

- The coordinator puts it in `EnrollStartResponse.fingerprint` (omitempty) and shows the
  same value on the approval page (`master/coord/enroll.go:136-141,356,514`). A coordinator
  MUST send it: clients don't enroll without.
- **Required** (`CheckShownFingerprint`, `core/api/coordtls.go:188-207`,
  `client/daemon/daemon.go:1337-1339`, `relay/cmd/relay/main.go:155-157`). Right after
  `enroll/start` the client and the relay MUST stop, before showing a code or polling, if
  the response's fingerprint is empty (`the coordinator sent no fingerprint to compare with
  the approval page: not enrolling`), or if the operator supplied an expected fingerprint
  (`subspace up --fingerprint`, `relay enroll --fingerprint`; [12](12-local-interfaces.md))
  and it differs (`the coordinator's fingerprint is <shown>, not the expected <given>: not
  enrolling`). The expected value is compared after normalizing both sides to their hex
  digits in upper case (`NormalizeFingerprint`, `core/api/coordtls.go:222-232`), so lower
  case and other separators are accepted from the operator.
- `subspace up` and `relay enroll` print it next to the user code. After a successful poll the
  client recomputes it from `EnrollResult` and refuses to pin if it differs from the one
  shown (`enrollment: coordinator fingerprint changed during enrollment (shown …, got …): not
  pinning`), or if none was shown (`CheckEnrollFingerprint`, `core/api/coordtls.go:209-220`,
  `client/daemon/daemon.go:1430-1435`, `relay/cmd/relay/main.go:167-169`).
- That second comparison is exact string equality with the coordinator's value, so a
  compatible coordinator MUST produce exactly this format (upper-case, hyphenated).
- Neither the client nor the relay checks at enrollment that `coordinator_key` parses as a
  suite key; a key that doesn't makes every later map fail verification (§8.1).

## 9. Lifetimes and renewal summary

| Object | Lifetime | Renewed / rotated | Source |
|---|---|---|---|
| Root | 3650 d | never | `master/ca/ca.go:68` |
| Intermediate | 90 d (capped at root) | new one when < 30 d left; checked at start + hourly | `master/ca/ca.go:69-70`, `master/coord/coord.go:419-440` |
| Coordinator mesh TLS cert | 30 d (capped at root) | new key and certificate at every start, and when ≤ 10 d left (checked hourly) | `master/ca/ca.go:511-513`, `master/coord/meshtls.go:33-54` |
| Node / relay cert | 7 d (capped at intermediate) | client: at 3 d before notAfter (at half its life if shorter than 6 d), or at once when the map's `self.fqdn` is not a dNSName of the leaf; a failed renewal is retried after 1 min, doubling to 1 h, or after the answer's `Retry-After` if that is longer; relay: checked hourly, < 3 d; both also renew on 409; the client also right after a rename it asked for (§7.1) | `client/daemon/maintain.go:14-24,104-126,149-172`, `relay/cmd/relay/main.go:402-419`, `client/daemon/rename.go:52-57` |
| Service cert | 7 d | on request only (no automatic renewal in the daemon) | `client/daemon/daemon.go:1815-1851` |
| Node key (`key_expires_at`) | 180 d (90 d in exposed tranches, incl. relay) | `master node reauthorize` moves the date, at most one key lifetime from now; else re-enrollment | `master/coord/netmap.go:577-582`, `master/hostctl/commands.go:1217-1236` |
| NetMap lease | 24 h | each map | `core/api/api.go:51` |
| Relay tickets | ≤ map lease | each map | `core/api/api.go:360-363` |
| Route assertion | ≤ 60 s | per sign-in | `core/api/api.go:913-914` |
| Coordinator identity key, ticket key, route key, SSH CAs | no expiry | identity, route key, SSH CAs never; ticket key by hand (§8.2) | §8 |

**Renewal (coordinator,** `master/coord/renew.go:332-468`, `master/coord/limits.go:58`**).**
`POST /api/v1/node/renew` accepts every certificate that is current or renew-only (§5.2) and
proceeds in this order:

1. Rate limit per node: burst 3, then one per hour (429 with `Retry-After`). The limiter is
   in memory and resets when the coordinator restarts.
2. **Asked again.** If the node is active, and the presented serial is the one the node's last
   renewal was asked with, and the certificate issued then is still the node's current one,
   unexpired, not retired, and names the node as the store does now: **200** with that same
   chain. No new certificate is issued. A renewal whose answer was lost, or two renewals that
   cross, therefore end with one certificate.
3. **Not due.** **429** (`Retry-After` = seconds until due, body `the node certificate is not
   due for renewal until <RFC 3339 UTC>`) while the presented certificate has more than half
   its lifetime left (notAfter − 3.5 days is still in the future), **unless** the request is
   non-strict (owner or tranche changed, §5.2), the certificate's single dNSName differs from
   the node's current FQDN (rename), or the presented certificate is not the node's current
   one or is retired. Clients and relays renew only below 3 days, on 409, or on a name
   change, so they never hit this in normal operation.
4. In one store commit: the node MUST exist and be active (else **403** `node not found` /
   `node is not active`); the certificate is judged again (**403** `node certificate revoked
   or superseded` if it no longer stands); step 2 is checked again; expired entries are
   pruned; an adoptable certificate is recorded; if the request is non-strict or names
   another FQDN, every certificate of the node is retired (§7); a node with 12 unexpired
   node certificates on record is refused (**403** `the node already holds 12 unexpired node
   certificates`); the new certificate is issued for the presented key with the current
   owner, tranche and FQDN and becomes the current one; the presented certificate becomes
   the previous one, with `prev_cert_until` = its notAfter if it was strict, named the
   current FQDN, was not retired and not expired, else unset (renew-only); the answer is
   kept for step 2 until the node's next renewal.

A component SHOULD renew a leaf before 3 days remain (and MUST NOT expect a renewal of its
current certificate earlier than 3.5 days before expiry to succeed); it MUST NOT rely on a
certificate past its notAfter anywhere but at the coordinator's renew endpoint (relays, peers
and the gate check time strictly). A coordinator MUST answer a repeated renewal with the
certificate it already issued (step 2) or otherwise keep the node's earlier certificate
usable until the new one has been used: clients rely on it when an answer is lost.

## 10. Compatibility

v0.6.0, like every release since v0.5.15, has **no compatibility with v0.5.14 and earlier**
([00 §9.1](00-overview.md)): the network this contract describes replaced that one outright, and
v0.5.15 is its first version tag. Below, "the old network" means v0.5.14 and every release before it
(what the v0.6.0-next contract calls v0.5.x). For this chapter:

- **TLS name.** Enrolled clients and relays send and verify `master.<mesh_domain>`; an old
  network's coordinator has a mesh certificate for `hyperspace.<mesh_domain>`, and its nodes
  send that name, which `master` answers with its public certificate. Every pinned connection
  across the two generations fails verification (it would anyway: the roots differ).
- **Pinned key and fingerprint.** `coordinator_key` is a 2727-byte tagged sx1 key where the
  old network pinned 32 Ed25519 bytes, so the fingerprint of a `master` differs from any
  earlier one, a client of the old network can't verify `master`'s maps (its key check wants
  32 bytes), and a client of this network can't verify Ed25519 maps (`suite.ParsePublicKey` refuses an
  untagged key).
- **Enrollment.** `master` refuses a 1184-byte ML-KEM-768 static key (400 `bad static KEM
  public key`, §8.4); a coordinator of the old network refuses a 1701-byte one.
- **Store.** The sealing, the KEK file and the backup formats are unchanged, but `master`
  can't load a store of the old network: its `coordinator-identity` record holds a raw
  Ed25519 seed, which `unsealSuite` rejects (no valid suite tag), and `NewAuthority` fails
  (`master/ca/ca.go:248-263,340-345,370-372`). A new network starts with `master init`.
  (A store written by `master` at `2b5e305` is opened by later releases and carried forward, which
  upstream tests, `master/cmd/master/upgrade_test.go:177-219`; its key records need no
  change. See 13.)
- **Unchanged in format** (but bound to one network's root): X.509 profiles (root,
  intermediates, node, relay, service certificates), the node identity key and its proof of
  possession, relay tickets and the ticket key, route assertions, SSH CAs, release signatures.
- **Version gates that remain in code** (`peerCaps`, the client's `capsAware`/`peerSince`,
  `-withhold-from-old-clients`, `-node-api-mesh-only`, and the relay's
  `RELAY_REQUIRE_BIND_CHECK` and `RELAY_REFUSE_ANY_RELAY_TICKETS`) are described in
  [00 §9.2](00-overview.md), §5.1 and §8.2; they concern v0.5.8-era client behavior and the
  public certificate path, which no component of this network needs.

### 10.1 Components of this network at different versions

Between a component at this contract (all of the table but the marked parts holds from v0.5.16 on)
and one at v0.6.0-next (`fded081`) or at `2b5e305`, for what this chapter covers. Certificates,
keys, the fingerprint, the TLS names and the map and ticket signatures are the same at all three, so
every pinned connection and every signature verifies across them; the differences are these.

| Change | Newer component, older peer | Older component, newer peer |
|---|---|---|
| Gate assertion context (§8.3; changed between `fded081` and `2b5e305`) | A gate at this contract refuses every assertion of a coordinator at v0.6.0-next. | A gate at v0.6.0-next refuses every assertion of a coordinator at this contract. Coordinator and gate change together. From `2b5e305` on there is no difference. |
| Rename (§7.1; v0.5.15) | A client that calls `/api/v1/node/rename` on a coordinator from before v0.5.15 gets 404 or 405 and reports that the coordinator can't rename nodes; nothing changes. | A client or relay from before v0.5.15 that is renamed (by an admin, or by its owner on the account page of a newer coordinator) is answered 409, renews and comes back under the new name: that rule is in the v0.6.0-next contract already. |
| Node pool recheck and per-owner bound (§5.1; round-9) | Coordinator only. A client or relay of any version that keeps a connection open with a certificate that has lost its standing is moved to the anonymous pool within 30 s; one that follows the v0.6.0-next rule (new connections after a renewal) sees no difference. | None: an older coordinator judges a connection once, at its first request, and keeps its place in the node pool for the life of the connection. |
| Root scope check (§3.9; round-9) | Client only. Roots made by `master init` at v0.6.0-next and `2b5e305` pass, the root profile being unchanged. | An older client installs the root without the check. |
| Node names (§3.4; round-9) | A coordinator at this contract refuses a new node, or a rename, whose name is a top-level domain's (400), whatever the client's version; since v0.5.18 also one held for another owner, and since v0.5.19 one that answers for the short name of an operator's DNS record (both 403 from the node API). Nodes that hold such a name keep it and renew as before. | An older coordinator accepts such names. A newer client refuses one in `subspace rename` before asking. |
| Any-relay ticket bundles (§8.2; round-9) | A relay at this contract with default settings refuses a registration whose bundle names no relay. Clients at v0.6.0-next and later register with the bundle made for the relay and are not affected. | An older relay has the setting off unless told otherwise and accepts both. |
| `master init` without built-in names (§3.1; round-9) | Operator-facing only: an init command line that relied on the defaults stops with the error of §3.1. | — |
| Maps as changes (§8.1; v0.5.19) | A client that names its map to an older coordinator gets whole maps. | A client that doesn't list `map-delta` is sent whole maps. |
| At most four certificates, intermediates with P-256 keys only (§5.1; v0.5.21) | The coordinator, relays and the gate refuse a peer that sends more. No component of this network does. | None: every component sends the two certificates it was given. |
| Relay enrolls over TLS 1.3 only (§5.1; v0.5.21) | None: every coordinator of this network speaks TLS 1.3 only. | None. |
| Request headers, HTTP/2 settings and pace of the coordinator (§5.1; v0.5.22) | None. | None: every client and relay from v0.5.16 on stays within them ([03 §9.1](03-node-api.md)). |
| Certificates on record, limits on renames (§7.1, §7.2; v0.5.22) | None: an older coordinator has the older limits. | An older client that is over one shows the coordinator's text and the status 429, as for every other 429. |
| HTTP/2 requests counted until they are over, pace of reading, 224 header fields (§5.1; v0.6.0) | None. | None: every client and relay from v0.5.16 on stays within them ([03 §2.1](03-node-api.md)). |
| No redirects (§5.1; v0.5.22) | None: no coordinator redirects a node endpoint. | An older client or relay follows a redirect; a coordinator sends it none. |
| New labels (§8.5) | In 06 (`pq-resp-tag`; `pq-sealed-frames`, v0.5.19), 07 (punch calls), 09 (the managed sshd's cache). | In the same chapters. |

## 11. Open questions

1. The SKID method (truncated SHA-256) is Go ≥ 1.25 behavior; certificates issued by a
   coordinator built with an older Go may carry SHA-1 SKIDs. Neither is checked by any
   verifier, so either is acceptable.
2. Whether a client that *always* sends its client certificate (e.g. non-Go TLS stacks) could
   lock itself out of enrollment after expiry: yes per §5.1; the client spec should mandate a
   certificate-free connection for enrollment.
3. Root expiry (3650 days after `master init`) has no rollover procedure. Because clients pin
   the root for coordinator TLS, a root rollover would cut every node off from the coordinator,
   not only from relays.
4. The mesh TLS certificate is reissued with a new key at every coordinator start and is never
   revocable; a leaked in-memory key stays usable for up to 30 days against nodes that can be
   redirected to an attacker's address.
5. Clients do not verify `EnrollResult.cert_chain` against `EnrollResult.root_ca` at enrollment
   (§3 of [00](00-overview.md)); the fingerprint covers the root and key but not the chain.
   They do check that the leaf is for their own identity key (§3.4).
6. The 30-day renewal grace and the adoption of certificates after a restore are coordinator
   policy constants (`model.RenewGrace`, `restoreAdoptFor`); nothing tells a client their
   values, and a client needs none of them: it presents what it has and follows 409/401.
7. The X.509 PKI (root, intermediates, leaves, the mesh TLS certificate) stays classical
   ECDSA P-256, and so do the TLS handshakes' certificate signatures, while the map signature
   moved to sx1; the TLS key exchange is hybrid (X25519MLKEM768) by Go default. Whether the
   PKI will move to the suite (the suite's root signature is unused at `v0.6.0`) is not stated
   upstream.
8. A code comment still describes the `public_key` field as "PKIX DER (X.509 keys) or raw Ed25519"
   (`master/ca/ca.go:81`); the code stores and sends the tagged sx1 key of the identity as above. (The
   package comment, `master/ca/ca.go:18`, says sx1 since v0.6.0.) The suite package names the master's identity among the
   keys meant for the root signature (`core/crypto/suite/suite.go:52-58`), but `NewSuiteKey`
   uses the everyday signature.
9. The root scope check of §3.9 is made by `subspace trust install` only. At enrollment and
   for pinning, the client asks of the root only what §5.1 says (a CA with exactly one
   non-empty permitted DNS domain) and uses it for the coordinator's and the relays' names
   alone. Whether a client should refuse at enrollment a root that fails §3.9 is not stated
   upstream; a replacement client MAY.
