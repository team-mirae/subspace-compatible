<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 01 — PKI, TLS and signing keys (subspace v0.5.7)

This document specifies the internal X.509 hierarchy, every certificate profile the coordinator
issues, every TLS connection in the system, how node identity is read from a certificate,
revocation, and every non-X.509 signing key with its exact signing input.

Source paths are relative to the v0.5.7 snapshot root (commit a622154). "Go" means Go 1.27
(`go.mod:3`), whose `crypto/x509` defaults are part of the profile below.

Terminology: `mesh_domain`, `control_host`, `gate_domain`, `relay_domain` are the deployment
variables of [00-overview.md §5](00-overview.md). Examples use `mesh.example.net`,
`control.example.net`, `gate.example.net`.

---

## 1. Hierarchy

```
subspace root CA (mesh_domain)                    ECDSA P-256, 3650 d, pathlen 1
│   permitted DNS: mesh_domain;  permitted IP: mesh_cidr prefixes (roots from v0.3.3 init only)
│   excluded  DNS: control_host, gate_domain
│
├── coordinator mesh TLS cert  hyperspace.<mesh_domain>                30 d, serverAuth   (key in memory only)
│
├── subspace <tranche>.<mesh_domain>              ECDSA P-256, 90 d, pathlen 0   (one or more per tranche)
│   │   permitted DNS: <tranche>.<mesh_domain>;  excluded IP: all (v0.5.7-made intermediates)
│   ├── node identity cert   <node>.<tranche>.<mesh_domain>            7 d, clientAuth+serverAuth
│   └── service cert         <svc>.<node>.<tranche>.<mesh_domain>      7 d, serverAuth
│
└── subspace relay.<mesh_domain>                  ECDSA P-256, 90 d, pathlen 0   (built-in relay tranche)
    │   permitted DNS: relay.<mesh_domain>;  excluded IP: all
    └── relay identity cert  <name>.relay.<mesh_domain>                7 d, clientAuth+serverAuth
```

- There is exactly one root per deployment, created by `hyperspace init`
  (`server/coord/coord.go:109-135`). It is never re-keyed in v0.5.7.
- Every tranche (including the built-in relay tranche) has its own intermediate(s). Several
  intermediates of one tranche coexist during rotation (§3.3).
- No other X.509 CAs exist in the mesh. SSH CAs are raw Ed25519 keys (see [09-ssh.md](09-ssh.md)).
- The coordinator's public HTTPS certificate for `control_host` is **not** part of this
  hierarchy; it is publicly trusted (ACME or operator-supplied, §3.7) and v0.5.7 nodes use it
  only to enroll. Its **mesh TLS certificate** for `hyperspace.<mesh_domain>` is issued directly
  by the root (§3.8) and is what enrolled v0.5.7 nodes and relays authenticate it by (§5.1).

Source: `server/ca/ca.go:1-25`, `server/ca/ca.go:122-224,454-488`, `server/coord/relay.go:52-96`.

## 2. Common issuance rules (all X.509 certificates issued by the coordinator)

| Item | Value | Source |
|---|---|---|
| Version | v3 | Go default |
| Signature algorithm | `ecdsa-with-SHA256` (1.2.840.10045.4.3.2): every issuer key is ECDSA P-256 | `server/ca/ca.go:130,196` |
| Serial number | 16 bytes from a CSPRNG with the top bit of the first byte cleared (`b[0] &= 0x7f`), read as a big-endian unsigned integer. So 0 < serial < 2^127; DER length 1–16 content bytes (leading zero bytes vanish). | `server/ca/ca.go:83-88` |
| Serial text form | lowercase hexadecimal without leading zeros and without separators (`big.Int.Text(16)`), e.g. `64614468c877fec23383deeb9139e8e4`. Used in the store (`node_cert_serial`, `service_certs`, `revoked_certs`) and in every `revoked_serials` list (§7). v0.5.7 consumers lower-case listed serials before matching. | `server/coord/nodeapi.go:147,398,456`, `server/coord/enroll.go:332`, `core/api/api.go:502-517` |
| notBefore | issuance time − 5 minutes (clock-skew allowance, `backdate`) | `server/ca/ca.go:67` |
| Validity encoding | UTCTime for dates before 2050 (Go default) | Go |
| Subject Key Identifier | present **only on CA certificates** (root, intermediates): Go's default, the first 20 bytes of SHA-256 over the subjectPublicKey BIT STRING contents (RFC 7093 §2 method 1). Leaves carry no SKID. | Go; verified with the snapshot (Open question 1) |
| Authority Key Identifier | on every non-self-signed certificate: keyIdentifier = issuer's SKID | Go |
| Basic Constraints | CA certs only, **critical**. Leaves have **no** basicConstraints extension. | `server/ca/ca.go:140-142,210-212` |
| Key Usage | always present and **critical** | Go |
| Extended Key Usage | leaves only, non-critical | Go |
| Name Constraints | CA certs only, **critical**; dNSName subtrees, and iPAddress subtrees on CAs created by v0.5.7 (§3.1, §3.2). Within each of permitted/excluded, Go encodes dNSName entries before iPAddress entries. | `server/ca/ca.go:143-153,213-217` |
| Subject string type | PrintableString when every character is in the PrintableString set, else UTF8String (Go `pkix` default). All v0.5.7 identifiers are printable. | Go |
| Extensions not present | CRL distribution points, AIA/OCSP, certificate policies, SCTs. There is no CRL or OCSP. | — |

A coordinator implementation MUST produce certificates that satisfy the profiles below. Byte
equality with Go is not required (serials and signatures are random), but every field listed
as present/critical MUST match, because verifiers (Go `crypto/x509` in clients, relays and
zeropoint) enforce them.

**Interop note:** `x509.CreateCertificate` does not check name constraints at issuance. A
coordinator bug that issues a name outside its intermediate's subtree yields a certificate that
every verifier rejects (verified in the snapshot: issuing `x.cloud.<mesh>` from the `core`
intermediate succeeds, verification fails). A from-scratch coordinator SHOULD check
`validate.Within(name, "<tranche>.<mesh_domain>")` before signing.

## 3. Certificate profiles

### 3.1 Root CA

| Field | Value |
|---|---|
| Key | ECDSA P-256 (`prime256v1`), generated by the coordinator at `hyperspace init` |
| Issuer = Subject | `O=subspace, CN=subspace root CA (<mesh_domain>)` — two RDNs, in this order: O, CN |
| Validity | notBefore = now − 5 min; notAfter = now + 3650 × 24 h (exactly 3650 days, not calendar years) |
| Key Usage (critical) | keyCertSign, cRLSign |
| Basic Constraints (critical) | CA:TRUE, pathLenConstraint = 1 |
| Name Constraints (critical) | permittedSubtrees: dNSName `<mesh_domain>`, then one iPAddress per `mesh_cidr` prefix in configured order (IPv4: 4-byte address + 4-byte mask; IPv6: 16 + 16; host bits cleared); excludedSubtrees: dNSName `<control_host>`, dNSName `<gate_domain>` (in that order) |
| SKID | yes; no AKID |
| SAN / EKU | none |

Source: `server/ca/ca.go:122-169`; excluded list and permitted IP prefixes from
`server/coord/coord.go:112`.

- The constraints are fixed at init. `relay_domain` is **not** excluded (it must lie
  outside `mesh_domain` anyway, `core/validate/validate.go:123-135`).
- **IP constraints by root age.** A root created by a v0.5.7 `hyperspace init` permits IP SANs
  only inside `mesh_cidr` (which init requires, so the `NewRoot` branch that instead excludes
  every IP address when no prefix is given is not reached). A root created by an earlier init has
  DNS constraints only and keeps them (a root can't change without re-enrolling every node);
  `hyperspace ca status` reports which kind is in use. Either way no leaf carries an IP SAN, and
  v0.5.7 intermediates exclude all IP addresses (§3.2).
- dNSName constraint semantics (RFC 5280 / Go): `mesh.example.net` matches the name itself and
  every subdomain. Verifiers MUST apply the root's own name constraints (Go does; so do current
  OpenSSL and browsers).
- The root private key is unsealed only while signing an intermediate or the coordinator's mesh
  TLS certificate (§3.8), and is wiped afterwards; the running server's `Authority` holds only
  the sealed root (`server/ca/ca.go:186-198,269-317,461-472`).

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

Source: `server/ca/ca.go:184-224`; zone strings `server/coord/coord.go:164,229`,
`server/coord/relay.go:75`.

**Interop note:** intermediates created before v0.3.3 have no excludedSubtrees and stay in use
until rotation replaces them (up to 60 days after the upgrade, §3.3). Verifiers MUST accept
both forms. Because the excluded-IP subtrees make every IP SAN fail, a compatible coordinator
MUST NOT put IP SANs in node, relay or service certificates.

### 3.3 Intermediate lifecycle

- Created with the tranche (`server/coord/coord.go:158-205`); the relay intermediate is created by
  `EnsureRelay` at init and, as a migration, at every `hyperspace serve` start on stores that
  predate relays (`server/coord/relay.go:48-96`, `server/cmd/hyperspace/main.go:284-288`).
- **Rotation:** at start and then every hour, for every tranche whose newest intermediate expires
  in less than 30 days (or that has none), a new intermediate is created
  (`server/coord/coord.go:212-265`, `server/ca/ca.go:407-420`). Old intermediates are kept in the
  store (keys are immutable, `server/db/db.go:411-418`) and remain usable for verification of
  leaves they signed until those leaves expire.
- **Selection for signing:** the intermediate with the latest notAfter among those valid at the
  signing instant (`notBefore < now < notAfter`, strict) (`server/ca/ca.go:394-405`,
  sort at `server/ca/ca.go:331`).
- Leaves are capped at their issuer's notAfter (`server/ca/ca.go:447,501`). With 30-day early
  rotation this cap never binds in normal operation.

### 3.4 Node identity certificate

Issued at enrollment approval and at every renewal (`server/coord/enroll.go:328`,
`server/coord/nodeapi.go:394`).

| Field | Value |
|---|---|
| Subject public key | the node's **identity key**: ECDSA P-256 (enforced at enrollment, `server/coord/enroll.go:152-159`); renewal reuses the key of the presented certificate (`server/coord/nodeapi.go:394`) |
| Issuer | the node's tranche intermediate (current, §3.3) |
| Subject | RDN sequence, in this order (`core/api/api.go:394-402`, Go `pkix.Name` order): 1. `O=subspace node`; 2. one **multi-valued** RDN holding two `OU` attributes `owner=<owner user id>` and `tranche=<tranche id>` (DER SET OF, sorted by encoding, so the shorter value comes first); 3. `CN=<fqdn>`; 4. `serialNumber=<node id>` (OID 2.5.4.5) |
| SAN | exactly one dNSName: `<fqdn>` = `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:33-35`) |
| Validity | notBefore = now − 5 min; notAfter = min(now + 7 d, issuer notAfter) |
| Key Usage (critical) | digitalSignature only |
| EKU | id-kp-clientAuth, id-kp-serverAuth (in that order) |
| Basic Constraints | absent |
| AKID | present; no SKID |

Example (decoded): `Subject: O=subspace node, OU=owner=<uid> + OU=tranche=<tid>,
CN=laptop.core.mesh.example.net, serialNumber=<node id>`.

Notes:
- The identity rides in subject attributes, which name constraints do not cover.
- The coordinator records the new serial (and its notAfter, `node_cert_not_after`) as the node's
  only valid serial on every issuance; this is the coordinator's own revocation mechanism (§7).
- The certificate is not capped at the node's `key_expires_at` (90 or 180 days,
  `server/coord/netmap.go:294-299`). A node whose key has expired is inactive and cannot renew
  (`server/coord/nodeapi.go:379-381`).
- A v0.5.7 client accepts a renewal only if the chain is non-empty and the new leaf carries the
  same public key as its current leaf (`client/daemon/daemon.go:907-918`); otherwise it keeps
  its certificate and reports the error. (The relay does not check this.)

Note: docs/spec.md §6 says "extensions encode the owner's user ID and the tranche"; v0.5.7
encodes them as subject `OU` attributes, not extensions.

### 3.5 Relay identity certificate

A relay is a node in the built-in relay tranche; its certificate is a node identity certificate
(§3.4) with:

- issuer: the relay intermediate (`relay.<mesh_domain>`);
- SAN / CN: `<relay name>.relay.<mesh_domain>` (relay names are validated labels; the tranche
  label `relay` is reserved, so no other tranche can produce such a name);
- `owner=` the id of the service user `svc-relay` (`server/coord/enroll.go:289-300`);
- identity key: ECDSA P-256 generated by `relay enroll` (`relay/cmd/relay/main.go:121`).

Source: `server/coord/enroll.go:325-328`.

### 3.6 Service certificate

Issued by `POST /api/v1/node/service-cert` (see [03-node-api.md](03-node-api.md)) for the calling
node only (`server/coord/nodeapi.go:413-465`).

| Field | Value |
|---|---|
| Subject public key | the PKIX key in the request: ECDSA (any curve Go can encode: P-224/256/384/521) or Ed25519. Any other type (e.g. RSA) is refused with 403 `ca: subject key must be ECDSA or Ed25519` (`server/ca/ca.go:508-513`). v0.5.7 clients send a fresh P-256 key (`client/daemon/daemon.go:1285`). |
| Issuer | the calling node's tranche intermediate |
| Subject | `CN=<svc>.<node fqdn>` only |
| SAN | exactly one dNSName `<svc>.<node>.<tranche>.<mesh_domain>`; `<svc>` passes `validate.Label` (§00-overview 5.2) |
| Validity | notBefore = now − 5 min; notAfter = min(now + 7 d, issuer notAfter) |
| Key Usage (critical) | digitalSignature only (also for Ed25519 keys) |
| EKU | id-kp-serverAuth only |
| Basic Constraints | absent |
| AKID | present; no SKID |

Relay-tranche nodes are refused (403 `relays get no service certificates`). Since v0.3.3 each
issuance is a store commit that records `{serial, not_after}` in the node's `service_certs`
(expired entries are pruned on the next issuance or renewal), so service certificates are
revoked with their node (§7). A node may hold at most 64 unexpired service certificates; the
65th request gets 403 `the node already holds 64 unexpired service certificates`. Requests are
also rate limited per node (burst 10, then one per 5 minutes; 429, [00 §8.4](00-overview.md))
(`server/coord/nodeapi.go:413-414,437-458`, `server/coord/limits.go:42-48`). v0.5.7 leaves this
limit as it was; the limits it adds on other node endpoints are in
[03-node-api.md](03-node-api.md) §3.1.

A v0.5.7 client accepts the response only if the chain is non-empty, the leaf parses, has a
dNSName and carries the key it generated (`client/daemon/daemon.go:1299-1308`).

**Interop note:** CN may exceed the RFC 5280 upper bound of 64 characters for long names; Go
neither checks nor truncates. Verifiers MUST NOT rely on CN; use the SAN.

### 3.7 Coordinator public serving certificate (`control_host`)

Not issued by the internal CA. Either:

- operator-supplied PEM pair (`hyperspace serve -tls-cert -tls-key`), any type Go TLS accepts; or
- ACME (default directory: Let's Encrypt): fresh ECDSA P-256 key per order, CSR with
  `DNSNames=[control_host]` and `CN=control_host` when ≤ 64 characters; renewed 30 days before
  expiry; validated by TLS-ALPN-01 on the HTTPS listener (ALPN `acme-tls/1`) with HTTP-01 on
  port 80 as fallback (`server/cmd/hyperspace/main.go:356-391`, `core/acme/client.go:276-284`,
  `core/acme/manager.go:101-140`). The TLS-ALPN-01 challenge certificate follows RFC 8737
  (`core/acme/solver.go:103-140`).

It is selected for every ClientHello whose SNI is not `hyperspace.<mesh_domain>` (§5.1).
Clients and relays MUST verify it against the platform's public roots (optionally plus one
extra CA file, §5.1) when they enroll. It is never pinned. v0.5.7 nodes and relays use it only
for enrollment; v0.2.x nodes and relays use it for everything.

### 3.8 Coordinator mesh TLS certificate (`hyperspace.<mesh_domain>`)

New in v0.3.3. Issued by `IssueCoordinatorTLS` (`server/ca/ca.go:454-488`) and managed by
`EnsureMeshTLS` (`server/coord/meshtls.go:19-54`).

| Field | Value |
|---|---|
| Key | fresh ECDSA P-256 per issuance, generated by the coordinator and held **in memory only** (never stored or sealed); the CA refuses non-ECDSA keys |
| Issuer | the **root** directly (no intermediate) |
| Subject | `O=subspace, CN=hyperspace.<mesh_domain>` |
| SAN | exactly one dNSName: `hyperspace.<mesh_domain>` (`api.CoordinatorServerName`: `"hyperspace."` + `mesh_domain` with any trailing dot removed, `core/api/coordtls.go:27-35`) |
| Validity | notBefore = now − 5 min; notAfter = min(now + 30 d, root notAfter) |
| Key Usage (critical) | digitalSignature only |
| EKU | id-kp-serverAuth only |
| Basic Constraints | absent |
| AKID | present (root SKID); no SKID |
| Chain sent in the handshake | `[leaf]` only |

Lifecycle: issued by `hyperspace serve` before it listens (start fails if issuance fails), and
reissued by the hourly maintenance job when 10 days (a third of its lifetime) or less remain
(`server/cmd/hyperspace/main.go:339-341`, `server/coord/coord.go:244-265`). Since the key is
never stored, **every coordinator start issues a new certificate with a new key**; clients must
not pin the leaf. Its serial is not recorded and it cannot be revoked; it is never in any
`revoked_serials`. (`-dev` mode serves plain HTTP, so the certificate goes unused there.)

Security properties a replacement coordinator MUST preserve: the name is in the reserved label
`hyperspace`, so no tranche intermediate (constrained to `<tranche>.<mesh_domain>`) can issue a
certificate that verifies for it, and only the root can; node certificates carry the
`serverAuth` EKU but never this name.

## 4. Key records and sealing at rest (coordinator)

Every coordinator private key except the mesh TLS key (§3.8, memory only) is stored sealed in
the `key` table (`server/ca/ca.go:70-81`):

| JSON | Type | Meaning |
|---|---|---|
| `id` | string | key id (26-char id, [00-overview §6](00-overview.md)) |
| `purpose` | string | `root`, `intermediate`, `ssh-user-ca`, `ssh-host-ca`, `coordinator-identity`, `route-assertion`, `relay-ticket` (`server/ca/ca.go:48-58`) |
| `tranche_id` | string, omitempty | for `intermediate`, `ssh-user-ca`, `ssh-host-ca` (required for those, `server/db/db.go:393-401`) |
| `cert` | base64 DER, omitempty | X.509 keys only |
| `public_key` | base64 | PKIX SubjectPublicKeyInfo DER (X.509 keys) or raw 32-byte Ed25519 |
| `sealed` | base64 | sealed private key (below) |
| `not_before`, `not_after` | RFC 3339, omitzero | X.509 keys only |
| `created_at` | RFC 3339 | |

Sealing (`server/ca/kek.go:75-96`): AES-256-GCM with the 32-byte KEK, random 12-byte nonce,
AAD = ASCII `subspace-key:` ‖ key id. Blob = nonce(12) ‖ ciphertext ‖ tag(16). Plaintext is
PKCS#8 DER for ECDSA keys, and the raw 32-byte Ed25519 seed for Ed25519 purposes
(`server/ca/ca.go:90-120,226-235`). KEK file: 64 hex characters (+ optional newline, surrounding
whitespace trimmed), created mode 0400 (`server/ca/kek.go:28-57`). Backups:
`SSBK1\n` ‖ seal(name=`backup`, data) (`server/ca/kek.go:98-111`). Details of the store belong
to [13-coordinator-internals.md](13-coordinator-internals.md); a coordinator that must open a
v0.2.x or v0.5.7 store MUST use exactly this format (v0.5.7 did not change it).

## 5. TLS connections

| # | Client | Server | TLS min | ALPN | Server cert verified against | Client cert |
|---|---|---|---|---|---|---|
| 1a | node daemon / relay enrolling (`subspace up`, `relay enroll`); v0.2.x nodes and relays for everything | coordinator `control_host:443`, SNI `control_host` | 1.2 | `h2`, `http/1.1` (+ `acme-tls/1` server side) | public roots (+ optional extra CA file), name `control_host` | none when enrolling; v0.2.x: node chain |
| 1b | enrolled v0.5.7 node daemon (incl. zeropoint hosts) / relay | coordinator `control_host:443`, SNI `hyperspace.<mesh_domain>` | 1.2 | same | **pinned mesh root only**, name `hyperspace.<mesh_domain>` | node chain (required by node endpoints) |
| 2 | node daemon | relay TLS endpoint | 1.3 | none | **pinned mesh root only**, ServerName = `Relay.identity`; leaf serial not in the map's `revoked_serials` | **required** (node cert) |
| 3 | zeropoint | mesh target service (upstream `https`) | 1.2 | default | mesh root from `GateConfig.mesh_root` + custom name rule; leaf serial not in `GateConfig.revoked_serials` | none |
| 4 | internet clients / browsers | coordinator web UI (same listener as #1) | 1.2 | `h2`, `http/1.1` | public roots | requested only from holders of mesh certs |
| 5 | internet clients | zeropoint public listener | 1.2 | `h2`, `http/1.1`, `acme-tls/1` | public (ACME per route) | none |
| 6 | coordinator / zeropoint | ACME server | Go default | — | public roots | none |

#5 and #6 are specified in [11-zeropoint.md](11-zeropoint.md) and
[13-coordinator-internals.md](13-coordinator-internals.md); #3 is summarized here because it
consumes service certificates.

### 5.1 Coordinator listener (#1a, #1b, #4)

Server side (`server/cmd/hyperspace/main.go:327-396`, `server/coord/pem.go:14-21`,
`server/coord/meshtls.go:56-109`):

- `MinVersion` TLS 1.2; Go defaults otherwise (cipher suites, curves, including the hybrid
  X25519MLKEM768 key share in TLS 1.3).
- `NextProtos = ["h2", "http/1.1"]`, plus `acme-tls/1` when ACME is used.
- **Certificate selection by SNI:** if the ClientHello's server name equals
  `hyperspace.<mesh_domain>` (ASCII case-insensitive) the coordinator presents the mesh TLS
  certificate (§3.8); for every other name, or none, it presents the public certificate (§3.7:
  the ACME manager, after the TLS-ALPN-01 challenge check, or the `-tls-cert` pair). The mesh
  name is checked first, so an `acme-tls/1` hello for the mesh name still gets the mesh
  certificate.
- `ClientAuth = VerifyClientCertIfGiven`, `ClientCAs` = {root}, under both certificates. The
  CertificateRequest therefore lists the root's subject DN as the only acceptable CA, so
  browsers are not prompted.
- If a client sends a certificate, Go verifies it **during the handshake**: chain to the root,
  intermediates taken from the client's Certificate message, current time, EKU clientAuth,
  name constraints. On failure the handshake is aborted with a TLS alert (`unknown_ca`,
  `certificate_expired` or `bad_certificate`).
- HTTP server: `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min, no write timeout (long polls).
- In ACME mode only (`-http-listen`, default `:80`, empty disables), plain HTTP serves only
  `/.well-known/acme-challenge/` and otherwise answers 301 to
  `https://<control_host><request URI>`; with `-tls-cert` there is no plain listener. `-dev`
  mode serves plain HTTP on loopback with no usable node API (node endpoints require TLS).
- **`-node-api-mesh-only`** (default off): every request for `/api/v1/node/…` or
  `/api/v1/relay/sync` whose TLS SNI is not `hyperspace.<mesh_domain>` (case-insensitive) gets
  **421** with a JSON error ([00 §8.4](00-overview.md)), before node authentication. Enrollment,
  `root.pem` and the web UI are unaffected. It is meant to be turned on once no v0.2.x node or
  relay remains (`server/coord/meshtls.go:86-109`).

Client side (`client/control/control.go:37-82`, `relay/coordclient/coordclient.go:57-110`):

- **Enrollment** (`control.New`, `coordclient.New`): `MinVersion` TLS 1.2; server name from the
  configured URL (`https://<control_host>`); system roots, or system roots plus the PEM file
  given with `--ca` (testing/private deployments); no client certificate.
- **Enrolled** (`control.NewPinned`, `coordclient.NewPinned`, via
  `api.PinnedCoordinatorTLS`, `core/api/coordtls.go:37-64`): the client still dials the
  configured URL (`https://<control_host>`, `Host: <control_host>`) but sets `RootCAs` = a pool
  holding only the pinned root and `ServerName` = `hyperspace.<mesh_domain>`, where
  `mesh_domain` is read from the pinned root itself: the root MUST be a CA with exactly one
  non-empty permitted DNS domain, else the client refuses to start (`api: pinned root is not a
  subspace root CA (no single permitted mesh domain)`). An empty pinned root gives `no pinned
  mesh root in state; enroll again (subspace logout, then subspace up)`. The `--ca` file is
  not used after enrollment. Go's standard verification applies: chain to the pinned root, name,
  time, EKU serverAuth, name constraints.
- HTTP/2 attempted (`ForceAttemptHTTP2`).
- Client certificate: the node chain `[leaf, intermediate]` and its identity key. The node daemon
  sets it as `Certificates` (Go sends it only if one of its issuers matches the server's
  acceptable-CA list); the relay supplies it per handshake via `GetClientCertificate` (sends an
  empty Certificate message when it has none). Enrollment requests are made without a client
  certificate.
- Connections and renewal: a client certificate is presented once per TLS connection, in its
  handshake, and both HTTP clients keep connections open (HTTP/2, idle connections for 90 s).
  The node daemon builds a new HTTP client, with an empty connection pool, from the saved chain
  after every renewal (`client/daemon/daemon.go:930`, `337-353`; so did every earlier version).
  The relay does the equivalent **since v0.5.7**: `Reconnect` replaces its HTTP client after
  every renewal and closes the old one's idle connections, and requests already in flight
  finish on the old connection (`relay/coordclient/coordclient.go:43-55,104-109`,
  `relay/cmd/relay/main.go:287-312`). See "Connections after a renewal" below.

Normative:
- A client MUST send the **full chain `[leaf, intermediate]`**; the coordinator's pool holds only
  the root (`server/ca/ca.go:532-548`).
- An enrolled client or relay MUST authenticate the coordinator by the pinned root under
  `hyperspace.<mesh_domain>` (#1b) and MUST NOT fall back to public roots (#1a) after enrollment.
  A coordinator MUST therefore present a certificate for that name, chaining to the root, to any
  ClientHello carrying it.
- The coordinator MUST accept connections without a client certificate (enrollment,
  `root.pem`, web UI), and MUST keep answering node endpoints under the public certificate for
  as long as v0.2.x nodes or relays must be served.
- The coordinator MUST send a CertificateRequest in **every** full handshake (TLS 1.2 and 1.3;
  v0.5.7 Go clients do not support TLS 1.3 post-handshake authentication or TLS 1.2
  renegotiation for this), whose `certificate_authorities` list either contains the root's
  subject DN or is empty, and whose signature algorithms include `ecdsa_secp256r1_sha256`.
  **Interop note:** the v0.5.7 node daemon configures its chain as a static
  `tls.Config.Certificates` entry; Go then sends it only if the CertificateRequest's
  signature algorithms admit a P-256 key and some certificate in the chain was issued by a
  listed CA (the intermediate's issuer is the root DN); otherwise it sends an empty Certificate
  message and every node endpoint answers 401 `node certificate required`, which the daemon
  treats as revocation (fail closed, sync loop stops; 03 §6.1). The relay uses
  `GetClientCertificate` and sends its chain whatever the CA list says. A coordinator that
  terminates TLS behind a proxy MUST still see the client chain and the SNI (v0.5.7 reads
  `r.TLS.PeerCertificates` and, for `-node-api-mesh-only`, `r.TLS.ServerName`; no header-based
  forwarding exists).
- **Interop note:** because verification happens in the handshake, a client that presents an
  expired or foreign certificate cannot reach *any* endpoint, including enrollment. A client
  MUST NOT present its node certificate on enrollment connections and SHOULD NOT present an
  expired one. v0.5.7 clients with an expired node certificate (offline > 7 days) get a TLS
  error on every sync, retry with backoff (1 s doubling to 60 s, `client/daemon/daemon.go:469-475`),
  and never see the 401 that would tell them to re-enroll.
- **Interop note:** a v0.5.7 node or relay talking to a coordinator without the mesh TLS
  certificate (v0.2.x) fails the same way: the handshake for `hyperspace.<mesh_domain>` gets the
  public certificate (or none) and verification fails, every sync is a TLS error, and there is no
  401. The coordinator must be upgraded before its nodes and relays. (Only a node or relay
  enrolled by an earlier version can be in this position: v0.5.7 refuses to enroll with a
  coordinator that sends no fingerprint, §8.6, and the coordinators without the mesh TLS
  certificate are the ones that send none.)
- **Connections after a renewal (requirement stated here for v0.5.7; the coordinator's side is
  unchanged).** The coordinator authenticates every node-endpoint request by the client
  certificate of the TLS connection the request arrives on, and accepts only the certificate it
  issued last for that node (§5.2 step 4, §7); a renewal replaces that certificate the moment
  it commits. After a successful renewal a node or relay MUST therefore send its later
  node-endpoint requests on a connection whose handshake presented the new chain. A request on
  a connection opened with the previous certificate gets **401** `node certificate revoked or
  node deleted`, on that connection for as long as it lives. Requests in flight when the
  renewal commits are not affected: the check is made once, when a request arrives, and a
  long-poll that is already waiting is answered as usual (`server/coord/nodeapi.go:132-157`,
  `server/coord/relay.go:219-279`). A coordinator MUST NOT accept a superseded certificate to
  spare a client this.
  **Interop note (relays up to v0.5.6):** they kept the one HTTP/2 connection opened with the
  certificate they started with, which a long-polling relay never lets go idle. From its first
  renewal on (due when fewer than 3 days of the 7-day certificate remain, so about 4 days after
  the certificate was issued) such a relay got 401 on every relay sync and every further
  renewal, until its process restarted or the connection broke for another reason; it went on
  forwarding on its cached configuration meanwhile. The consequences, and what a coordinator
  may do for such relays, are in [08-relay-coordinator.md](08-relay-coordinator.md) §4.6. A
  v0.5.7 relay opens new connections after each renewal (above) and, when a relay sync is
  answered 401, makes that one request once more on a new connection before treating it as an
  error (`relay/cmd/relay/main.go:331-337`; upstream's reason: the connection may have been
  opened with a certificate that has since been replaced). If the relay does not hold the
  current certificate the second attempt gets 401 as well. The node daemon has no such retry:
  a 401 on sync makes it fail closed (03 §6.1).

### 5.2 Node authentication on node endpoints (coordinator)

Every node endpoint (all `/api/v1/node/*` paths and `/api/v1/relay/sync`) runs `nodeAuth`
(`server/coord/nodeapi.go:128-157`):

1. No TLS or no peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against {root} with `PeerCertificates[1:]` as intermediates,
   current time, EKU clientAuth (`server/ca/ca.go:532-548`) → on failure **401**
   `node certificate not valid`.
3. Extract the identity (§6) → failure also **401** `node certificate not valid`.
4. Look up the node by `node_id`. It MUST exist and its stored `node_cert_serial` MUST equal the
   leaf serial in lowercase hex (§2) → else **401** `node certificate revoked or node deleted`.
   The certificate is the one of the connection the request arrived on, so this binds a client
   to open new connections after it renews (§5.1, "Connections after a renewal").
5. `strict` := stored owner == certificate owner AND stored tranche == certificate tranche.
   Endpoints that need the current identity (sync, service-cert, ssh-cert, ssh-host-cert, gate,
   relay sync) answer **409** when not strict; renew and the release endpoints do not check it.
   A client receiving 409 MUST call renew, which issues a certificate with the current owner,
   tranche and FQDN for the same key and, being non-strict, revokes the certificates issued for
   the old identity (§7) (`client/daemon/daemon.go:445-458`, `relay/cmd/relay/main.go:325-330`).

The node's status is not checked by `nodeAuth`; inactive nodes still authenticate and receive a
quarantined map (see [04-netmap-and-policy.md](04-netmap-and-policy.md)), and renew refuses them
(403 `node is not active`). `nodeAuth` does not consult `revoked_serials`: step 4 already
rejects every certificate but the current one. With `-node-api-mesh-only`, the 421 check (§5.1)
runs before `nodeAuth`. Since v0.5.7 every node endpoint takes a token from a per-node rate limit
right after `nodeAuth` and before its handler reads the request (up to v0.5.6 only renew,
service-cert, ssh-cert, ssh-host-cert and relay sync did): a caller that fails `nodeAuth` gets
its 401, never a 429 (`server/coord/nodeapi.go:37-48,161-168`; classes and values in
[03-node-api.md](03-node-api.md) §3.1).

### 5.3 Node → relay (#2)

Client (`client/relaynet/relaynet.go:349-360`):
- TLS 1.3 minimum, no ALPN, `ServerName = Relay.identity` from the NetMap
  (`<name>.relay.<mesh_domain>`), `RootCAs` = a pool with only the mesh root pinned at
  enrollment (`client/daemon/daemon.go:1373-1376`). Standard Go verification: chain, hostname
  (SAN), EKU serverAuth, name constraints. The dialed address comes from the relay's `tls`
  endpoint host (resolved), not from the identity.
- Then (`VerifyConnection`, v0.5.7): the connection is refused (`relay certificate is revoked`)
  if the relay's leaf serial is in the current NetMap's `revoked_serials`
  (`client/daemon/daemon.go:1378-1385`). Before the first map there is no list and nothing is
  refused.
- Client certificate: node chain `[leaf, intermediate]` + identity key.
- Closing (**changed in v0.5.7**): when the client gives a relay connection up because a write
  to it failed or timed out, because the relay answered `BadSession`, or because it stops
  using the relay (the relay left the map or its entry changed, the map has no tickets, or the
  tunnel is taken down), it closes the TCP socket without sending the TLS `close_notify` alert
  (the alert is itself a write, which can block on a relay that stopped reading;
  `client/relaynet/relaynet.go:176-183,205-209,245-256,451-470,725-731`). Up to v0.5.6 every
  close by the client was an ordinary TLS close. A relay sees the stream end without the alert
  and has to treat that as a closed connection, as the upstream relay does. When and why the
  client gives a connection up is in [07-relay-protocol.md](07-relay-protocol.md).

Relay (`relay/engine/engine.go:201-215,444-466,544-563`):
- TLS 1.3 minimum, no ALPN, server certificate = its relay identity chain
  `[leaf, relay intermediate]`, swapped on renewal.
- `ClientAuth = RequireAndVerifyClientCert`, `ClientCAs` = {pinned mesh root}: chain to root,
  current time, EKU clientAuth.
- Connection budgets (v0.5.7): until the handshake completes a connection holds a slot of a
  pre-handshake budget of 256, at most 8 per source (IPv4 address or IPv6 /64); a connection
  from a source that already holds 8 is closed at once, and one that arrives when all 256
  are held takes the slot of the oldest, which is closed (changed in v0.5.6, unchanged in
  v0.5.7; up to v0.5.5 the new one was closed;
  [07-relay-protocol.md](07-relay-protocol.md) §5.1). Handshake deadline 3 s
  (`relay/engine/engine.go:42-44`; v0.2.1: 10 s). After a successful handshake the connection
  moves to the main budget: at most 4096 connections, at most 4 per node id, and 5 s to send
  its registration (`relay/engine/engine.go:55-65`).
- After the handshake the relay extracts the identity with the same rules as §6; failure closes
  the connection silently. The relay does **not** check node status or the certificate's
  tranche: authorization comes from the signed tickets and the denylist
  ([07-relay-protocol.md](07-relay-protocol.md)). Since v0.3.3 it does check the leaf serial
  against the `revoked_serials` of its last relay sync: a registration from a revoked
  certificate is refused (`certificate revoked`), and live registrations whose serial appears in
  a new list are dropped (`relay/engine/engine.go:237-268,421-424`).

A relay MUST reject connections without a verifiable client certificate. A client MUST verify the
relay certificate against the pinned mesh root and the exact `identity` name, never against
public roots, and SHOULD refuse a relay certificate listed in its map's `revoked_serials`.

### 5.4 zeropoint → mesh service (#3)

`zeropoint/gate/gate.go:161-201`: TLS 1.2 minimum; Go's standard verification is disabled and
replaced by: parse all presented certificates; verify `certs[0]` against {`GateConfig.mesh_root`}
with `certs[1:]` as intermediates (default EKU serverAuth, current time); refuse it if its serial
is in `GateConfig.revoked_serials` (v0.5.7); then accept iff some dNSName SAN equals the route's
`target_fqdn` or ends with `.` + `target_fqdn`. So a node certificate or any unrevoked service
certificate of the target node is accepted. A mesh service published with `upstream_scheme:
https` MUST present a chain `[leaf, intermediate]` issued by this PKI.

## 6. Node identity extraction

`core/api/api.go:404-421`. Input: a leaf that has already passed chain verification.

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
the new leaf (`client/daemon/daemon.go:921-923`, `relay/cmd/relay/main.go:298-300`).

## 7. Revocation

There are no CRLs and no OCSP. Mechanisms in v0.5.7:

| Mechanism | Enforced by | Effect |
|---|---|---|
| Single current serial per node (`node_cert_serial`) | coordinator `nodeAuth` | Re-enrollment and every renewal retire all earlier node certificates for coordinator access immediately (401). Deleting a node retires its certificate. |
| Short lifetime (7 d) | every verifier | Retired or leaked certificates stop working everywhere within 7 days. |
| Revocation list `revoked_serials` (below), in `NetMap`, `RelaySyncResponse` and `GateConfig` | v0.5.7 relays (node client certificates), v0.5.7 clients (relay server certificates), v0.5.7 zeropoint (upstream certificates) | Listed certificates are refused before they expire. |
| Relay `denylist` (WireGuard public keys) | relays | Registrations of quarantined/disabled/suspended nodes are dropped and refused; see [08-relay-coordinator.md](08-relay-coordinator.md). |
| Node status / quarantine | coordinator NetMap construction | Inactive nodes get no peers, relays or tickets ([04](04-netmap-and-policy.md)). |

**The revocation list** (`revokedSerials`, `server/coord/netmap.go:312-345`). The coordinator
computes one list and sends the same list in every node's map (`server/coord/netmap.go:69`), in
every relay sync (`server/coord/relay.go:177`) and in every gate config
(`server/coord/gate.go:77`). It contains, as lowercase hex (§2), sorted lexicographically, with
duplicates removed:

1. for every node that is not active (status ≠ active, key expired, or owner not active),
   including the receiving node itself: its current `node_cert_serial` (if any) and every
   unexpired serial in its `service_certs`;
2. for every node, active or not: every unexpired serial in its `revoked_certs`;
3. (new in v0.4.0) every unexpired serial in the `retiredcerts` table: the certificates of
   deleted nodes (13 §13.2.15).

"Unexpired" means `now < not_after`. The field is omitted when the list is empty. The relay
configuration version is derived from a hash that also covers the list, so a changed list is a
new relay configuration version (`server/coord/relay.go:178-188`).

`revoked_certs` is filled by `RetireCerts` (`core/model/model.go:392-406`): the node's current
certificate (with its recorded `node_cert_not_after`; for rows written before v0.3.3, which have
none, the presented certificate's notAfter on renewal or now + 7 days from host commands) and all
its service certificates move there. The coordinator retires
a node's certificates when its identity changes: `hyperspace node transfer` to another owner,
`hyperspace node demote` to another tranche (`server/hostctl/commands.go:299-303,322-326`), and
any renewal by a non-strict certificate or (new in v0.4.1) by a certificate whose SAN is not the
node's current FQDN (§5.2, `server/coord/nodeapi.go:382-392`). In the first
two cases the node's current certificate is listed while it is still the one the coordinator
accepts; its next sync gets 409 and it renews, and until then v0.5.7 relays refuse it.

Consumers: a v0.5.7 relay refuses registrations by a listed certificate and drops live ones
(§5.3); a v0.5.7 client refuses a relay whose certificate is listed in its current map (§5.3);
zeropoint refuses an upstream presenting a listed certificate (§5.4). Each matches the leaf's
serial (`SerialNumber.Text(16)`) against the lower-cased list (`core/api/api.go:502-517`). The
coordinator's own TLS listener does not use the list (§5.2 step 4 covers node certificates).

Consequences implementers MUST preserve:
- A relay still completes a TLS handshake with a revoked-but-unexpired node certificate and
  refuses it at registration.
- Deleting a node (`hyperspace node delete`, new in v0.4.0) first records its unexpired node
  certificate, service certificates and `revoked_certs` in the `retiredcerts` table
  (`RetireNodeCerts`, `server/coord/netmap.go:347-379`), so they stay on the list until they
  expire. A node row from before `node_cert_not_after` was recorded gets `now` + 7 days for its
  node certificate. **Interop note:** a v0.3.x coordinator dropped a deleted node's serials from
  the list, leaving its certificates usable toward relays and zeropoint until they expired
  (≤ 7 days).
- Renaming a node (`hyperspace node rename`) retires nothing by itself. A v0.5.7 client notices
  the new `self.fqdn` and renews within 30 s; that renewal retires the node and service
  certificates naming the old FQDN. **Interop note:** v0.4.0 and earlier clients keep the old-name
  certificate until their scheduled renewal (§9), and v0.4.0 and earlier coordinators never
  retire certificates on a rename.
- v0.2.x relays, clients and zeropoint ignore the lists; a v0.2.x coordinator sends only the
  NetMap list, holding just the inactive nodes' current serials.

Note: docs/spec.md §6 describes revocation as expiry "plus a coordinator-pushed denylist"; v0.5.7
implements it as `revoked_serials`, covering node and service certificates.

## 8. Non-X.509 signing keys

All are generated by the coordinator, sealed as in §4, and unsealed at startup.

| Key | Purpose string | Algorithm | Created | Public half distributed via | Verified by |
|---|---|---|---|---|---|
| Coordinator identity key | `coordinator-identity` | Ed25519 | `hyperspace init` | `EnrollResult.coordinator_key` (raw 32 bytes, base64) | clients (NetMap) |
| Relay ticket key | `relay-ticket` | Ed25519 | `EnsureRelay` (init, or first start on older stores) | `RelaySyncResponse.ticket_key` (raw 32 bytes) | relays |
| Route-assertion key | `route-assertion` | Ed25519 | `hyperspace init`, or `EnsureRouteKey` at start on older stores | `GateConfig.assertion_key` (raw 32 bytes) | zeropoint |
| SSH user CA / host CA (per tranche) | `ssh-user-ca`, `ssh-host-ca` | Ed25519 | with each non-relay tranche | SSH responses ([09-ssh.md](09-ssh.md)) | sshd / ssh |
| Release keys | — (not on the coordinator) | Ed25519 + ML-DSA-65 | offline (AWS KMS) | compiled into clients | clients ([10](10-release-and-update.md)) |

None of these keys is rotated automatically in v0.5.7. Sources: `server/coord/coord.go:109-135`,
`server/coord/relay.go:52-65`, `server/coord/gate.go:27-42`, `server/coord/coord.go:168-175`.

### 8.1 Coordinator identity key — NetMap signature

- Signing input: ASCII `subspace-netmap-v1` ‖ 0x00 ‖ `payload`, where `payload` is the exact JSON
  bytes of the NetMap carried in `SignedNetMap.payload` (`core/api/api.go:134-149`).
- Signature: pure Ed25519 (RFC 8032), 64 bytes, in `SignedNetMap.sig`.
- Verification (client, `core/api/api.go:155-164`, `client/daemon/daemon.go:406-409`): pinned key
  MUST be 32 bytes; verify over context ‖ payload exactly as received (no re-encoding); then
  decode the payload; the client additionally requires `self.node_id` = its own node id and
  otherwise discards the map. A cached map is used at startup only if it still verifies: as it
  is while its `lease_expires` is in the future, and (**changed in v0.5.7**) with the lease
  over as the *closed map* made from it, which keeps `self`, the mesh domain, the search
  domains, the DNS upstreams and the mesh ranges and has no peers, inbound rules, DNS records,
  relays or tickets, version 0 and a zero `issued` (`client/daemon/daemon.go:317-328,668-674`;
  03 §6.2, §6.3). Up to v0.5.6 a cached map whose lease was over was not applied at all.
- **No going back** (new in v0.3.0; clock exception new in v0.4.0): a verified map whose `issued` is strictly earlier than the `issued` of the map the client
  currently holds is discarded, **unless** the held map was issued more than 5 minutes in the
  future by the client's clock and the new map's `issued` is within 5 minutes of the client's
  clock (either side) (`newerMap`, `client/daemon/daemon.go:531-543`). The held
  map includes the cached map loaded at startup. A discarded map is reported as `received a
  network map issued <time>, older than the current one (<time>); ignoring it (is the
  coordinator's clock wrong?)`, so a replayed map can't undo a quarantine or a revocation within
  its lease (a replay can't be fresher than its original). Equal `issued` is accepted. The
  comparison uses `issued`, not `version`.
  **Interop note:** a coordinator whose clock steps backwards (or a restored coordinator on a
  slower clock) has its maps ignored by v0.5.7 clients until its clock passes the last `issued`
  they saw, until the tunnel restarts after the cached map's lease has run out, or until the
  current map's lease expires (the closed map the client then applies has a zero `issued`,
  like the cached map applied at a start after its lease; `client/daemon/daemon.go:879-882`.
  Up to v0.5.6 this happened only while the map listed peers; v0.5.7 also does it while the
  map lists DNS records, which every map built by the coordinator does); v0.5.7 clients retry
  with the error backoff meanwhile (03 §6.1). A clock that
  ran ahead and was corrected recovers at once (the exception above). A coordinator MUST issue
  maps with non-decreasing `issued` per node.
- The key is pinned at enrollment (trust on first use over the WebPKI-authenticated TLS
  connection, checked against the coordinator fingerprint, §8.6; with `--fingerprint`, new in
  v0.5.7, against a fingerprint the operator obtained out of band) and never changes for the
  life of the enrollment. Changing `control_host` does not require re-enrollment (the mesh TLS name
  does not contain it); changing this key or the root does.

### 8.2 Relay ticket key — SignedTickets

- Signing input: the exact JSON bytes of `Tickets` in `SignedTickets.payload`, **with no context
  prefix** (`server/ca/ca.go:564-575`, `core/api/api.go:225-252`).
- Signature: Ed25519, 64 bytes. Verification: key MUST be 32 bytes; expiry is checked by the
  caller (relay).
- **Interop note:** unlike every other signature in the system there is no domain-separation
  prefix. Implementations MUST NOT add one. Because this key signs nothing else, no
  cross-protocol confusion exists in v0.5.7; a future version adding a prefix is a breaking change.
- Trust: relays accept whatever 32-byte key the coordinator returns over relay sync and replace
  their cached key when it changes (`relay/engine/engine.go:237-244`); the key is not signed by
  the coordinator identity key. A v0.5.7 relay receives it over TLS authenticated by the pinned
  mesh root (#1b, §5.1); a v0.2.x relay over WebPKI.
  Note: docs/relay.md says relays "pin" the ticket key; v0.5.7 relays follow the coordinator.

### 8.3 Route-assertion key — zeropoint user assertions

- Token format: `base64url(payload) "." base64url(sig)`, both unpadded (RFC 4648 §5 without `=`).
- Signing input: ASCII `subspace-zeropoint-assertion-v1` ‖ 0x00 ‖ payload JSON bytes.
- Verification rules (aud, lifetime ≤ 60 s, 1 minute clock skew on `iat`, non-empty jti/nonce/sub)
  are in `core/api/api.go:519-576` and specified in [11-zeropoint.md](11-zeropoint.md).
- `GateConfig` itself is **not** signed; zeropoint trusts it through the local daemon's gate
  socket and the daemon's mTLS connection to the coordinator, which a v0.5.7 daemon
  authenticates by the pinned mesh root (#1b).

### 8.4 Node identity key — enrollment proof of possession

Not a coordinator key, but its signature is part of the PKI contract (`core/api/api.go:50-74`,
`client/control/control.go:125-136`, `server/coord/enroll.go:152-163`):

- Key: ECDSA P-256, generated by the node (client: once per state, `client/state/state.go:81-98`;
  relay: at `relay enroll`). Sent as `EnrollStart.identity_key` = PKIX SubjectPublicKeyInfo DER.
- Signing input: SHA-256 of ASCII `subspace-enroll-v1` ‖ 0x00 ‖ `json(EnrollStart with sig = null)`.
- Signature: ASN.1 DER `ECDSA-Sig-Value` in `EnrollStart.sig`.
- **The coordinator re-marshals the request it decoded** and verifies against those bytes. A
  client in another language MUST therefore sign exactly the bytes Go would produce from the
  decoded values: fields in this order — `name`, `tranche`, `os`, `arch`, `client_version`,
  `datapath`, `wg_pubkey`, `mlkem_static_pubkey`, `identity_key`, `sig` — with `"sig":null`, no
  whitespace, `[]byte` as padded standard base64, and Go's string escaping (`<`, `>`, `&` as
  `\u003c`, `\u003e`, `\u0026`; U+2028/U+2029 as `\u2028`/`\u2029`; invalid UTF-8 replaced by
  U+FFFD). Unknown request fields are dropped before re-marshalling. Example signing-input JSON:
  `{"name":"laptop","tranche":"core","os":"linux","arch":"amd64","client_version":"v0.5.7","datapath":"kernel","wg_pubkey":"<44 chars>","mlkem_static_pubkey":"<1580 chars>","identity_key":"<124 chars>","sig":null}`.
- Failure → 400 `identity key proof-of-possession failed`; non-P-256 key → 400
  `identity key must be ECDSA P-256`. (v0.5.7 checks the name, then `os`/`arch`/`datapath`/
  `client_version` ([02](02-enrollment-and-web.md)), then the key sizes, before the signature.)

The identity key is also the TLS client key for connections #1a (v0.2.x), #1b and #2. (The API comment
mentions "mesh-access assertions"; zeropoint's `mesh` mode is not implemented in v0.5.7 and fails
closed, `zeropoint/gate/gate.go:363`.)

### 8.5 Signing-context registry

| Context (bytes before the payload) | Key | Hash/scheme |
|---|---|---|
| `subspace-enroll-v1\x00` | node identity key (P-256) | ECDSA-SHA256, DER |
| `subspace-netmap-v1\x00` | coordinator identity key | Ed25519 |
| `subspace-zeropoint-assertion-v1\x00` | route-assertion key | Ed25519 |
| *(none)* | relay ticket key | Ed25519 |
| *(none)*, raw manifest bytes | release Ed25519 + ML-DSA-65 (empty ML-DSA context) | both MUST verify (`core/release/release.go:86-104`) |
| `subspace-key:<id>` (AEAD AAD, not a signature) | KEK | AES-256-GCM |
| `subspace coordinator fingerprint v1\x00` (hash prefix, not a signature) | — (covers root DER and coordinator identity key) | SHA-256, truncated to 128 bits (§8.6) |
| `subspace-pq-psk-v1 …` (HKDF labels) | — | see [06-pq-psk.md](06-pq-psk.md) |
| `subspace-pq-init-auth` (HKDF info; salt = both WireGuard public keys, sorted) | X25519 static-static of the two WireGuard keys | HMAC-SHA256/128 over authenticated PQ Inits; see [06-pq-psk.md](06-pq-psk.md) (`client/pq/pq.go:819-867`) |
| `subspace-punch` (HKDF info; same salt) | X25519 static-static of the two WireGuard keys | MAC on hole-punch probes; see [07-relay-protocol.md](07-relay-protocol.md) (`core/relayproto/relayproto.go:413-437`) |

### 8.6 Coordinator fingerprint (enrollment)

New in v0.3.3; the checks an enrolling party makes changed in v0.5.7
(`core/api/coordtls.go:66-136`). It identifies the two things a node pins at enrollment, for a
person to compare before anything is pinned:

```
h   = SHA-256( "subspace coordinator fingerprint v1" ‖ 0x00
               ‖ uint32_be(len(root_der)) ‖ root_der
               ‖ uint32_be(len(coordinator_key)) ‖ coordinator_key )
fp  = upper-case hex of h[0:16], split into eight groups of four digits joined by "-"
```

`root_der` is the root certificate DER exactly as sent in `EnrollResult.root_ca`;
`coordinator_key` is the raw 32-byte Ed25519 key of `EnrollResult.coordinator_key`. Example
shape: `3F9A-0C21-77D4-…` (39 characters). The definition is unchanged in v0.5.7
(`CoordinatorFingerprint`, `core/api/coordtls.go:112-136`); test vectors are in
[02-enrollment-and-web.md](02-enrollment-and-web.md) §3.7.

Where it appears:

- The coordinator (v0.5.7, unchanged) puts it in `EnrollStartResponse.fingerprint` and shows
  the same value on the approval page (`server/coord/enroll.go:69-74,200-203`,
  `server/web/web.go:601`). The JSON field keeps its `omitempty` tag, but the coordinator
  never sends it empty.
- `subspace up` and `relay enroll` print it next to the user code (02 §3.8, §9; 12 §12.1.3,
  §12.4.3).
- **New in v0.5.7:** an enrolled node's daemon recomputes it from the root and coordinator
  key it pinned and reports it as `coordinator_fingerprint` in its status
  (`client/daemon/daemon.go:1098-1101,1166-1168`; 12 §12.2.5). That is the value to give
  `--fingerprint` on another machine. The relay has no command that shows it.

Checks by the enrolling party (`subspace up`, made by the daemon, and `relay enroll`):

1. **At start (new in v0.5.7;** `CheckShownFingerprint`, `core/api/coordtls.go:73-85`;
   `client/daemon/daemon.go:999-1001`, `relay/cmd/relay/main.go:150-152`**).** Right after the
   start response, before anything is printed or polled:
   - a response whose `fingerprint` is absent or empty is refused with
     `the coordinator sent no fingerprint to compare with the approval page: not enrolling`
     (`ErrNoFingerprint`, `core/api/coordtls.go:66-71`);
   - if the operator gave an expected fingerprint `F` (`subspace up --fingerprint F`,
     `relay enroll --fingerprint F`), both it and the received one are normalized and the
     results must be equal, else
     `the coordinator's fingerprint is <received>, not the expected <F>: not enrolling`, where
     both values are printed as they came, not normalized. Without `--fingerprint` there is
     no such comparison.

   *Normalization* (`NormalizeFingerprint`, `core/api/coordtls.go:100-110`): upper-case the
   string and keep only the characters `0`–`9` and `A`–`F`; everything else (hyphens, spaces,
   colons, other letters) is dropped. The whole results are compared, so a shortened
   fingerprint does not match, and neither does one with extra hex digits (a `0x` prefix
   leaves a `0`).
2. **Before pinning** (`CheckEnrollFingerprint`, `core/api/coordtls.go:87-98`;
   `client/daemon/daemon.go:1050-1055`, `relay/cmd/relay/main.go:162-164`). After a
   successful poll the fingerprint is recomputed from `EnrollResult` and must equal the
   `fingerprint` of the start response **as a string, without normalization**; otherwise
   nothing is pinned: `enrollment: coordinator fingerprint changed during enrollment (shown …,
   got …): not pinning`. An empty start fingerprint is refused here as well, with the
   `ErrNoFingerprint` text (it cannot be reached through check 1; before v0.5.7 an empty one
   passed).

Consequences:

- A compatible coordinator MUST send `fingerprint` in every start response, in exactly the
  format above (upper-case, hyphenated): check 2 is exact string equality, whatever
  `--fingerprint` tolerates in check 1.
- **Interop note (clients and relays up to v0.5.6):** they accepted a start response without
  a fingerprint, printed none, and skipped check 2, so whoever answered the first contact,
  which is authenticated by the public web PKI only, could switch both the human comparison
  and the check off by leaving the field out (upstream finding #29). They have no
  `--fingerprint`.
- **Interop note (coordinators without a fingerprint):** a v0.5.7 node or relay cannot enroll
  with one. Those are the coordinators before the mesh TLS certificate (v0.2.x), whose node
  API an enrolled v0.5.7 node could not use anyway (§5.1). Upstream's comment at
  `core/api/coordtls.go:66-70` says every coordinator "since v0.5.0" sends one; in fact the
  coordinator has sent it for as long as it has had the mesh TLS certificate (the v0.3.3
  contract already requires it), so nothing between v0.3.3 and v0.5.0 is shut out.

## 9. Lifetimes and renewal summary

| Object | Lifetime | Renewed / rotated | Source |
|---|---|---|---|
| Root | 3650 d | never (v0.5.7) | `server/ca/ca.go:63` |
| Intermediate | 90 d (capped at root) | new one when < 30 d left; checked at start + hourly | `server/ca/ca.go:64-65`, `server/coord/coord.go:244-265` |
| Coordinator mesh TLS cert | 30 d (capped at root) | new key and certificate at every start, and when ≤ 10 d left (checked hourly) | `server/ca/ca.go:454-456`, `server/coord/meshtls.go:33-54` |
| Node / relay cert | 7 d (capped at intermediate) | client: checked every 30 s, renew when < 3 d left or (v0.5.7) the map's FQDN differs from the SAN; relay: checked hourly, < 3 d; both also renew on 409. After a renewal both make their next coordinator requests on new connections (§5.1; the relay only since v0.5.7) | `client/daemon/daemon.go:883-889,930`, `relay/cmd/relay/main.go:287-312,369-388` |
| Service cert | 7 d | on request only (no automatic renewal in the daemon) | `client/daemon/daemon.go:1278-1315` |
| Node key (`key_expires_at`) | 180 d (90 d in exposed tranches, incl. relay) | re-enrollment only | `server/coord/netmap.go:294-299` |
| NetMap lease | 24 h | each map. Since v0.5.7 the coordinator sends a node its map again once the lease of the map it last sent that node has 12 h or less left, also when nothing changed, and no longer sends a map for a version that changes nothing in that node's map (03 §5); before, a lease was renewed only by a change somewhere in the mesh | `core/api/api.go:47`, `server/coord/nodeapi.go:247-253,291-307` |
| Relay tickets | ≤ map lease | each map | `core/api/api.go:202-205` |
| Route assertion | ≤ 60 s | per sign-in | `core/api/api.go:537-538` |

**Renewal limits (coordinator; unchanged in v0.5.7,** `server/coord/nodeapi.go:352-372`,
`server/coord/limits.go:42-46`**):**
- `renew` is refused with **429** (`Retry-After` = seconds until due, body
  `the node certificate is not due for renewal until <RFC 3339 UTC>`) while the presented
  certificate has more than half its lifetime left (notAfter − 3.5 days is still in the future),
  **unless** the request is non-strict (owner or tranche changed, §5.2) or the certificate's
  single dNSName differs from the node's current FQDN (rename). v0.5.7 and v0.2.x clients and
  relays renew only below 3 days or on 409, so they never hit this in normal operation.
- `renew` is also rate limited per node: burst 3, then one per hour (429 with `Retry-After`).
  The limiter is in memory and resets when the coordinator restarts.
- Every successful renewal is a store commit that records the new serial and notAfter and prunes
  expired `service_certs` / `revoked_certs` entries.

A component SHOULD renew a leaf before 3 days remain (and MUST NOT expect a renewal earlier than
3.5 days before expiry to succeed); it MUST NOT rely on a certificate past its notAfter (all
verifiers check time).

## 10. Backward compatibility

- Stores created before relays existed get the relay ticket key, relay tranche and relay
  intermediate at the next `hyperspace serve` start (`server/coord/relay.go:48-96`); stores
  without a route key get one (`server/coord/gate.go:27-42`). No existing certificate changes.
- A v0.1.x client already holds the same root, coordinator key and certificate profile; v0.2.0
  did not change any certificate profile or signing context. (A v0.1.x coordinator lacks the
  relay intermediate and ticket key; v0.2.0 relays and relay-aware clients need a v0.2.0
  coordinator.)
- **v0.2.x → v0.5.7 coordinator:** the root, its key, the coordinator identity key and every
  issued certificate are kept; roots stay without IP constraints (§3.1). New intermediates
  (from the next rotation on) exclude all IP addresses (§3.2). The mesh TLS certificate needs no
  stored state. Node rows gain `node_cert_not_after`, `service_certs` and `revoked_certs`
  (absent in old rows; see [13](13-coordinator-internals.md)). Leaf profiles (node, relay,
  service) are unchanged, so v0.2.x clients and relays keep working (over the public
  certificate, §5.1).
- **v0.5.7 nodes and relays need a coordinator that serves the mesh TLS certificate** (§3.8,
  §5.1) **and, to enroll, one that sends the coordinator fingerprint** (§8.6). With a v0.2.x
  coordinator a v0.5.7 node or relay refuses to enroll (changed in v0.5.7: up to v0.5.6 it
  enrolled, and every later request then failed TLS verification); one that was enrolled
  earlier and then updated fails TLS verification on every request. They pin nothing new: the
  root and coordinator key they already hold from a v0.2.x enrollment are what they use, so
  updating them does not require re-enrollment.
- **v0.5.6 → v0.5.7:** no certificate profile, signing context, key or stored format of this
  document changes; the fingerprint is computed as before. What changes is on the client and
  relay side: enrollment needs the fingerprint and can be held to an expected one (§8.6), an
  enrolled node reports the fingerprint of what it pinned (§8.6), a cached map whose lease is
  over is applied as the closed map at startup (§8.1), the relay opens new connections to the
  coordinator after renewing (§5.1), and the client may end a relay connection without
  `close_notify` (§5.3). On the coordinator every node endpoint is now rate limited per node
  (§5.2). Nothing in this document keeps a v0.5.7 coordinator from serving v0.5.6 and older
  nodes and relays, or a v0.5.7 node or relay from working with a v0.5.6 coordinator; what
  does differ between such pairs (rate limits, which maps are sent, SSH principals) is in 03,
  04 and 09.
- **Relays up to v0.5.6, with any coordinator version:** lose contact with the coordinator
  at their first certificate renewal and until they restart (§5.1, 08 §4.6).

## 11. Open questions

1. The SKID method (truncated SHA-256) is Go ≥ 1.25 behavior; certificates already issued by an
   older coordinator build may carry SHA-1 SKIDs. Neither is checked by any verifier, so either
   is acceptable.
2. Whether a client that *always* sends its client certificate (e.g. non-Go TLS stacks) could
   lock itself out of enrollment after expiry: yes per §5.1; the client spec should mandate a
   certificate-free connection for enrollment.
3. Root expiry (2036 for current deployments) has no rollover procedure in v0.5.7. Because
   v0.5.7 also pins the root for coordinator TLS, a root rollover would now cut every node off
   from the coordinator, not only from relays.
4. The mesh TLS certificate is reissued with a new key at every coordinator start and is never
   revocable; a leaked in-memory key stays usable for up to 30 days against nodes that can be
   redirected to an attacker's address.
5. Clients do not verify `EnrollResult.cert_chain` against `EnrollResult.root_ca` at enrollment
   (§3 of [00](00-overview.md)); the fingerprint covers the root and key but not the chain.
6. A renewal commits the new serial before its answer is written
   (`server/coord/nodeapi.go:374-406`). If the answer is lost, the node or relay keeps a
   certificate the coordinator no longer accepts: every later request gets 401, on any
   connection, and nothing short of a new enrollment recovers it. This predates v0.5.7; the
   relay's reconnecting (§5.1) does not change it.
