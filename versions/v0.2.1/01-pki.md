<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 01 — PKI, TLS and signing keys (subspace v0.2.1)

This document specifies the internal X.509 hierarchy, every certificate profile the coordinator
issues, every TLS connection in the system, how node identity is read from a certificate,
revocation, and every non-X.509 signing key with its exact signing input.

Source paths are relative to the v0.2.1 snapshot root (commit 0193685). "Go" means Go 1.27
(`go.mod:3`), whose `crypto/x509` defaults are part of the profile below.

Terminology: `mesh_domain`, `control_host`, `gate_domain`, `relay_domain` are the deployment
variables of [00-overview.md §5](00-overview.md). Examples use `mesh.example.net`,
`control.example.net`, `gate.example.net`.

---

## 1. Hierarchy

```
subspace root CA (mesh_domain)                    ECDSA P-256, 3650 d, pathlen 1
│   permitted DNS: mesh_domain
│   excluded  DNS: control_host, gate_domain
│
├── subspace <tranche>.<mesh_domain>              ECDSA P-256, 90 d, pathlen 0   (one or more per tranche)
│   │   permitted DNS: <tranche>.<mesh_domain>
│   ├── node identity cert   <node>.<tranche>.<mesh_domain>            7 d, clientAuth+serverAuth
│   └── service cert         <svc>.<node>.<tranche>.<mesh_domain>      7 d, serverAuth
│
└── subspace relay.<mesh_domain>                  ECDSA P-256, 90 d, pathlen 0   (built-in relay tranche)
    │   permitted DNS: relay.<mesh_domain>
    └── relay identity cert  <name>.relay.<mesh_domain>                7 d, clientAuth+serverAuth
```

- There is exactly one root per deployment, created by `hyperspace init`
  (`server/coord/coord.go:90-114`). It is never re-keyed in v0.2.1.
- Every tranche (including the built-in relay tranche) has its own intermediate(s). Several
  intermediates of one tranche coexist during rotation (§3.3).
- No other X.509 CAs exist in the mesh. SSH CAs are raw Ed25519 keys (see [09-ssh.md](09-ssh.md)).
- The coordinator's own HTTPS certificate for `control_host` is **not** part of this hierarchy;
  it is publicly trusted (ACME or operator-supplied, §5.1).

Source: `server/ca/ca.go:1-20`, `server/ca/ca.go:117-192`, `server/coord/relay.go:47-91`.

## 2. Common issuance rules (all X.509 certificates issued by the coordinator)

| Item | Value | Source |
|---|---|---|
| Version | v3 | Go default |
| Signature algorithm | `ecdsa-with-SHA256` (1.2.840.10045.4.3.2): every issuer key is ECDSA P-256 | `server/ca/ca.go:118,167` |
| Serial number | 16 bytes from a CSPRNG with the top bit of the first byte cleared (`b[0] &= 0x7f`), read as a big-endian unsigned integer. So 0 < serial < 2^127; DER length 1–16 content bytes (leading zero bytes vanish). | `server/ca/ca.go:76-81` |
| Serial text form | lowercase hexadecimal without leading zeros and without separators (`big.Int.Text(16)`), e.g. `64614468c877fec23383deeb9139e8e4`. Used in the store (`node_cert_serial`) and in `NetMap.revoked_serials`. | `server/coord/nodeapi.go:128,262`, `server/coord/enroll.go:246` |
| notBefore | issuance time − 5 minutes (clock-skew allowance, `backdate`) | `server/ca/ca.go:60` |
| Validity encoding | UTCTime for dates before 2050 (Go default) | Go |
| Subject Key Identifier | present **only on CA certificates** (root, intermediates): Go's default, the first 20 bytes of SHA-256 over the subjectPublicKey BIT STRING contents (RFC 7093 §2 method 1). Leaves carry no SKID. | Go; verified with the snapshot (Open question 1) |
| Authority Key Identifier | on every non-self-signed certificate: keyIdentifier = issuer's SKID | Go |
| Basic Constraints | CA certs only, **critical**. Leaves have **no** basicConstraints extension. | `server/ca/ca.go:128-130,181-183` |
| Key Usage | always present and **critical** | Go |
| Extended Key Usage | leaves only, non-critical | Go |
| Name Constraints | CA certs only, **critical**, dNSName subtrees only | `server/ca/ca.go:131-133,184-185` |
| Subject string type | PrintableString when every character is in the PrintableString set, else UTF8String (Go `pkix` default). All v0.2.1 identifiers are printable. | Go |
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
| Name Constraints (critical) | permittedSubtrees: dNSName `<mesh_domain>`; excludedSubtrees: dNSName `<control_host>`, dNSName `<gate_domain>` (in that order) |
| SKID | yes; no AKID |
| SAN / EKU | none |

Source: `server/ca/ca.go:117-140`; excluded list from `server/coord/coord.go:91`.

- The excluded subtrees are fixed at init. `relay_domain` is **not** excluded (it must lie
  outside `mesh_domain` anyway, `core/validate/validate.go:123-135`).
- dNSName constraint semantics (RFC 5280 / Go): `mesh.example.net` matches the name itself and
  every subdomain. Verifiers MUST apply the root's own name constraints (Go does; so do current
  OpenSSL and browsers).
- The root private key is unsealed only while signing an intermediate and is never held by the
  running server's `Authority` (`server/ca/ca.go:155-166,237-285`).

### 3.2 Tranche intermediate CA (including the relay intermediate)

| Field | Value |
|---|---|
| Key | fresh ECDSA P-256 per intermediate (rotation re-keys) |
| Issuer | root subject |
| Subject | `O=subspace, CN=subspace <zone>` where `<zone>` = `<tranche name>.<mesh_domain>`; for the relay tranche `<zone>` = `relay.<mesh_domain>` |
| Validity | notBefore = now − 5 min; notAfter = min(now + 90 d, root notAfter) |
| Key Usage (critical) | keyCertSign, cRLSign |
| Basic Constraints (critical) | CA:TRUE, pathLenConstraint = 0 |
| Name Constraints (critical) | permittedSubtrees: dNSName `<zone>` only; no excludedSubtrees |
| SKID / AKID | both present |
| SAN / EKU | none |

Source: `server/ca/ca.go:157-192`; zone strings `server/coord/coord.go:143,208`,
`server/coord/relay.go:70`.

### 3.3 Intermediate lifecycle

- Created with the tranche (`server/coord/coord.go:139-184`); the relay intermediate is created by
  `EnsureRelay` at init and, as a migration, at every `hyperspace serve` start on stores that
  predate relays (`server/coord/relay.go:43-91`, `server/cmd/hyperspace/main.go:283-287`).
- **Rotation:** at start and then every hour, for every tranche whose newest intermediate expires
  in less than 30 days (or that has none), a new intermediate is created
  (`server/coord/coord.go:191-241`, `server/ca/ca.go:375-388`). Old intermediates are kept in the
  store (keys are immutable, `server/db/db.go:321-328`) and remain usable for verification of
  leaves they signed until those leaves expire.
- **Selection for signing:** the intermediate with the latest notAfter among those valid at the
  signing instant (`notBefore < now < notAfter`, strict) (`server/ca/ca.go:362-373`,
  sort at `server/ca/ca.go:299`).
- Leaves are capped at their issuer's notAfter (`server/ca/ca.go:415,433`). With 30-day early
  rotation this cap never binds in normal operation.

### 3.4 Node identity certificate

Issued at enrollment approval and at every renewal (`server/coord/enroll.go:242`,
`server/coord/nodeapi.go:258`).

| Field | Value |
|---|---|
| Subject public key | the node's **identity key**: ECDSA P-256 (enforced at enrollment, `server/coord/enroll.go:97-104`); renewal reuses the key of the presented certificate (`server/coord/nodeapi.go:258`) |
| Issuer | the node's tranche intermediate (current, §3.3) |
| Subject | RDN sequence, in this order (`core/api/api.go:372-379`, Go `pkix.Name` order): 1. `O=subspace node`; 2. one **multi-valued** RDN holding two `OU` attributes `owner=<owner user id>` and `tranche=<tranche id>` (DER SET OF, sorted by encoding, so the shorter value comes first); 3. `CN=<fqdn>`; 4. `serialNumber=<node id>` (OID 2.5.4.5) |
| SAN | exactly one dNSName: `<fqdn>` = `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:29-31`) |
| Validity | notBefore = now − 5 min; notAfter = min(now + 7 d, issuer notAfter) |
| Key Usage (critical) | digitalSignature only |
| EKU | id-kp-clientAuth, id-kp-serverAuth (in that order) |
| Basic Constraints | absent |
| AKID | present; no SKID |

Example (decoded): `Subject: O=subspace node, OU=owner=<uid> + OU=tranche=<tid>,
CN=laptop.core.mesh.example.net, serialNumber=<node id>`.

Notes:
- The identity rides in subject attributes, which name constraints do not cover.
- The coordinator records the new serial as the node's only valid serial on every issuance;
  this is the revocation mechanism (§7).
- The certificate is not capped at the node's `key_expires_at` (90 or 180 days,
  `server/coord/netmap.go:237-242`). A node whose key has expired is inactive and cannot renew
  (`server/coord/nodeapi.go:255-257`).

Note: docs/spec.md §6 says "extensions encode the owner's user ID and the tranche"; v0.2.1
encodes them as subject `OU` attributes, not extensions.

### 3.5 Relay identity certificate

A relay is a node in the built-in relay tranche; its certificate is a node identity certificate
(§3.4) with:

- issuer: the relay intermediate (`relay.<mesh_domain>`);
- SAN / CN: `<relay name>.relay.<mesh_domain>` (relay names are validated labels; the tranche
  label `relay` is reserved, so no other tranche can produce such a name);
- `owner=` the id of the service user `svc-relay` (`server/coord/enroll.go:199-210`);
- identity key: ECDSA P-256 generated by `relay enroll` (`relay/cmd/relay/main.go:118`).

Source: `server/coord/enroll.go:238-242`.

### 3.6 Service certificate

Issued by `POST /api/v1/node/service-cert` (see [03-node-api.md](03-node-api.md)) for the calling
node only (`server/coord/nodeapi.go:278-322`).

| Field | Value |
|---|---|
| Subject public key | the PKIX key in the request: ECDSA (any curve Go can encode: P-224/256/384/521) or Ed25519. Any other type (e.g. RSA) is refused with 403 `ca: subject key must be ECDSA or Ed25519` (`server/ca/ca.go:441-445`). v0.2.1 clients send a fresh P-256 key (`client/daemon/daemon.go:985`). |
| Issuer | the calling node's tranche intermediate |
| Subject | `CN=<svc>.<node fqdn>` only |
| SAN | exactly one dNSName `<svc>.<node>.<tranche>.<mesh_domain>`; `<svc>` passes `validate.Label` (§00-overview 5.2) |
| Validity | notBefore = now − 5 min; notAfter = min(now + 7 d, issuer notAfter) |
| Key Usage (critical) | digitalSignature only (also for Ed25519 keys) |
| EKU | id-kp-serverAuth only |
| Basic Constraints | absent |
| AKID | present; no SKID |

Relay-tranche nodes are refused (403 `relays get no service certificates`). Service certificate
serials are not recorded anywhere (no revocation, §7).

**Interop note:** CN may exceed the RFC 5280 upper bound of 64 characters for long names; Go
neither checks nor truncates. Verifiers MUST NOT rely on CN; use the SAN.

### 3.7 Coordinator serving certificate (`control_host`)

Not issued by the internal CA. Either:

- operator-supplied PEM pair (`hyperspace serve -tls-cert -tls-key`), any type Go TLS accepts; or
- ACME (default directory: Let's Encrypt): fresh ECDSA P-256 key per order, CSR with
  `DNSNames=[control_host]` and `CN=control_host` when ≤ 64 characters; renewed 30 days before
  expiry; validated by TLS-ALPN-01 on the HTTPS listener (ALPN `acme-tls/1`) with HTTP-01 on
  port 80 as fallback (`server/cmd/hyperspace/main.go:333-371`, `core/acme/client.go:276-284`,
  `core/acme/manager.go:101-140`). The TLS-ALPN-01 challenge certificate follows RFC 8737
  (`core/acme/solver.go:103-140`).

Clients and relays MUST verify it against the platform's public roots (optionally plus one
extra CA file, §5.1). It is never pinned; the coordinator's Ed25519 identity key is (§8.1).

## 4. Key records and sealing at rest (coordinator)

Every coordinator private key is stored sealed in the `key` table (`server/ca/ca.go:63-74`):

| JSON | Type | Meaning |
|---|---|---|
| `id` | string | key id (26-char id, [00-overview §6](00-overview.md)) |
| `purpose` | string | `root`, `intermediate`, `ssh-user-ca`, `ssh-host-ca`, `coordinator-identity`, `route-assertion`, `relay-ticket` (`server/ca/ca.go:42-52`) |
| `tranche_id` | string, omitempty | for `intermediate`, `ssh-user-ca`, `ssh-host-ca` (required for those, `server/db/db.go:303-311`) |
| `cert` | base64 DER, omitempty | X.509 keys only |
| `public_key` | base64 | PKIX SubjectPublicKeyInfo DER (X.509 keys) or raw 32-byte Ed25519 |
| `sealed` | base64 | sealed private key (below) |
| `not_before`, `not_after` | RFC 3339, omitzero | X.509 keys only |
| `created_at` | RFC 3339 | |

Sealing (`server/ca/kek.go:75-96`): AES-256-GCM with the 32-byte KEK, random 12-byte nonce,
AAD = ASCII `subspace-key:` ‖ key id. Blob = nonce(12) ‖ ciphertext ‖ tag(16). Plaintext is
PKCS#8 DER for ECDSA keys, and the raw 32-byte Ed25519 seed for Ed25519 purposes
(`server/ca/ca.go:83-113,195-203`). KEK file: 64 hex characters (+ optional newline, surrounding
whitespace trimmed), created mode 0400 (`server/ca/kek.go:28-57`). Backups:
`SSBK1\n` ‖ seal(name=`backup`, data) (`server/ca/kek.go:98-111`). Details of the store belong
to [13-coordinator-internals.md](13-coordinator-internals.md); a coordinator that must open a
v0.2.0 or v0.2.1 store MUST use exactly this format.

## 5. TLS connections

| # | Client | Server | TLS min | ALPN | Server cert verified against | Client cert |
|---|---|---|---|---|---|---|
| 1 | node daemon / relay / zeropoint-host daemon | coordinator `control_host:443` | 1.2 | `h2`, `http/1.1` (+ `acme-tls/1` server side) | public roots (+ optional extra CA file) | optional at TLS layer; required by node endpoints |
| 2 | node daemon | relay TLS endpoint | 1.3 | none | **pinned mesh root only**, ServerName = `Relay.identity` | **required** (node cert) |
| 3 | zeropoint | mesh target service (upstream `https`) | 1.2 | default | mesh root from `GateConfig.mesh_root` + custom name rule | none |
| 4 | internet clients / browsers | coordinator web UI (same listener as #1) | 1.2 | `h2`, `http/1.1` | public roots | requested only from holders of mesh certs |
| 5 | internet clients | zeropoint public listener | 1.2 | `h2`, `http/1.1`, `acme-tls/1` | public (ACME per route) | none |
| 6 | coordinator / zeropoint | ACME server | Go default | — | public roots | none |

#5 and #6 are specified in [11-zeropoint.md](11-zeropoint.md) and
[13-coordinator-internals.md](13-coordinator-internals.md); #3 is summarized here because it
consumes service certificates.

### 5.1 Coordinator listener (#1, #4)

Server side (`server/cmd/hyperspace/main.go:332-372`, `server/coord/pem.go:14-21`):

- `MinVersion` TLS 1.2; Go defaults otherwise (cipher suites, curves, including the hybrid
  X25519MLKEM768 key share in TLS 1.3).
- `NextProtos = ["h2", "http/1.1"]`, plus `acme-tls/1` when ACME is used.
- `ClientAuth = VerifyClientCertIfGiven`, `ClientCAs` = {root}. The CertificateRequest therefore
  lists the root's subject DN as the only acceptable CA, so browsers are not prompted.
- If a client sends a certificate, Go verifies it **during the handshake**: chain to the root,
  intermediates taken from the client's Certificate message, current time, EKU clientAuth,
  name constraints. On failure the handshake is aborted with a TLS alert (`unknown_ca`,
  `certificate_expired` or `bad_certificate`).
- HTTP server: `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min, no write timeout (long polls).
- In ACME mode only (`-http-listen`, default `:80`, empty disables), plain HTTP serves only
  `/.well-known/acme-challenge/` and otherwise answers 301 to
  `https://<control_host><request URI>`; with `-tls-cert` there is no plain listener. `-dev`
  mode serves plain HTTP on loopback with no usable node API (node endpoints require TLS).

Client side, node daemon (`client/control/control.go:40-63`) and relay
(`relay/coordclient/coordclient.go:36-63`):

- `MinVersion` TLS 1.2; server name from the configured URL (`https://<control_host>`); system
  roots, or system roots plus the PEM file given with `--ca` (testing/private deployments).
- HTTP/2 attempted (`ForceAttemptHTTP2`).
- Client certificate: the node chain `[leaf, intermediate]` and its identity key. The node daemon
  sets it as `Certificates` (Go sends it only if one of its issuers matches the server's
  acceptable-CA list); the relay supplies it per handshake via `GetClientCertificate` (sends an
  empty Certificate message when it has none). Enrollment requests are made without a client
  certificate.

Normative:
- A client MUST send the **full chain `[leaf, intermediate]`**; the coordinator's pool holds only
  the root (`server/ca/ca.go:466-480`).
- The coordinator MUST accept connections without a client certificate (enrollment,
  `root.pem`, web UI).
- The coordinator MUST send a CertificateRequest in **every** full handshake (TLS 1.2 and 1.3;
  v0.2.1 Go clients do not support TLS 1.3 post-handshake authentication or TLS 1.2
  renegotiation for this), whose `certificate_authorities` list either contains the root's
  subject DN or is empty, and whose signature algorithms include `ecdsa_secp256r1_sha256`.
  **Interop note:** the v0.2.1 node daemon configures its chain as a static
  `tls.Config.Certificates` entry; Go then sends it only if the CertificateRequest's
  signature algorithms admit a P-256 key and some certificate in the chain was issued by a
  listed CA (the intermediate's issuer is the root DN); otherwise it sends an empty Certificate
  message and every node endpoint answers 401 `node certificate required`, which the daemon
  treats as revocation (fail closed, sync loop stops; 03 §6.1). The relay uses
  `GetClientCertificate` and sends its chain whatever the CA list says. A coordinator that
  terminates TLS behind a proxy MUST still see the client chain (v0.2.1 reads
  `r.TLS.PeerCertificates`; no header-based forwarding exists).
- **Interop note:** because verification happens in the handshake, a client that presents an
  expired or foreign certificate cannot reach *any* endpoint, including enrollment. A client
  MUST NOT present its node certificate on enrollment connections and SHOULD NOT present an
  expired one. v0.2.1 clients with an expired node certificate (offline > 7 days) get a TLS
  error on every sync, retry with backoff (1 s doubling to 60 s, `client/daemon/daemon.go:370-376`),
  and never see the 401 that would tell them to re-enroll.

### 5.2 Node authentication on node endpoints (coordinator)

Every node endpoint (all `/api/v1/node/*` paths and `/api/v1/relay/sync`) runs `nodeAuth`
(`server/coord/nodeapi.go:109-137`):

1. No TLS or no peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify `PeerCertificates[0]` against {root} with `PeerCertificates[1:]` as intermediates,
   current time, EKU clientAuth (`server/ca/ca.go:466-476`) → on failure **401**
   `node certificate not valid`.
3. Extract the identity (§6) → failure also **401** `node certificate not valid`.
4. Look up the node by `node_id`. It MUST exist and its stored `node_cert_serial` MUST equal the
   leaf serial in lowercase hex (§2) → else **401** `node certificate revoked or node deleted`.
5. `strict` := stored owner == certificate owner AND stored tranche == certificate tranche.
   Endpoints that need the current identity (sync, service-cert, ssh-cert, ssh-host-cert, gate,
   relay sync) answer **409** when not strict; renew and the release endpoints do not check it.
   A client receiving 409 MUST call renew, which issues a certificate with the current owner,
   tranche and FQDN for the same key (`client/daemon/daemon.go:359-363`,
   `relay/cmd/relay/main.go:306-309`).

The node's status is not checked by `nodeAuth`; inactive nodes still authenticate and receive a
quarantined map (see [04-netmap-and-policy.md](04-netmap-and-policy.md)), and renew refuses them
(403 `node is not active`).

### 5.3 Node → relay (#2)

Client (`client/relaynet/relaynet.go:275-279`):
- TLS 1.3 minimum, no ALPN, `ServerName = Relay.identity` from the NetMap
  (`<name>.relay.<mesh_domain>`), `RootCAs` = a pool with only the mesh root pinned at
  enrollment (`client/daemon/daemon.go:1058-1062`). Standard Go verification: chain, hostname
  (SAN), EKU serverAuth, name constraints. The dialed address comes from the relay's `tls`
  endpoint host (resolved), not from the identity.
- Client certificate: node chain `[leaf, intermediate]` + identity key.

Relay (`relay/engine/engine.go:134-149,383-398`):
- TLS 1.3 minimum, no ALPN, server certificate = its relay identity chain
  `[leaf, relay intermediate]`, swapped on renewal.
- `ClientAuth = RequireAndVerifyClientCert`, `ClientCAs` = {pinned mesh root}: chain to root,
  current time, EKU clientAuth.
- Handshake deadline 10 s (`relay/engine/engine.go:42`); at most 4096 concurrent connections.
- After the handshake the relay extracts the identity with the same rules as §6; failure closes
  the connection silently. The relay does **not** check certificate serials, node status or the
  certificate's tranche: authorization comes from the signed tickets and the denylist
  ([07-relay-protocol.md](07-relay-protocol.md)).

A relay MUST reject connections without a verifiable client certificate. A client MUST verify the
relay certificate against the pinned mesh root and the exact `identity` name, never against
public roots.

### 5.4 zeropoint → mesh service (#3)

`zeropoint/gate/gate.go:139-176`: TLS 1.2 minimum; Go's standard verification is disabled and
replaced by: parse all presented certificates; verify `certs[0]` against {`GateConfig.mesh_root`}
with `certs[1:]` as intermediates (default EKU serverAuth, current time); then accept iff some
dNSName SAN equals the route's `target_fqdn` or ends with `.` + `target_fqdn`. So a node
certificate or any service certificate of the target node is accepted. A mesh service published
with `upstream_scheme: https` MUST present a chain `[leaf, intermediate]` issued by this PKI.

## 6. Node identity extraction

`core/api/api.go:381-398`. Input: a leaf that has already passed chain verification.

1. `Subject.Organization` MUST be exactly one value, equal to `subspace node`; else "not a node
   identity certificate".
2. `node_id` := value of the subject `serialNumber` attribute (2.5.4.5). If several are present,
   the last one in RDN order wins (Go `pkix` behavior).
3. For each `OU` value in order: prefix `owner=` sets `owner_id` to the rest; prefix `tranche=`
   sets `tranche_id` to the rest; others are ignored; later values overwrite earlier ones.
4. All three MUST be non-empty; else "certificate carries no node identity".

The SAN/CN (FQDN) is not part of the identity. The X.509 serial number (not the subject
`serialNumber` attribute) is used only for the revocation check (§5.2 step 4).

Clients learn their FQDN from `EnrollResult.fqdn` and, after renewal, from the first dNSName of
the new leaf (`client/daemon/daemon.go:671-673`, `relay/cmd/relay/main.go:282-284`).

## 7. Revocation

There are no CRLs and no OCSP. Mechanisms in v0.2.1:

| Mechanism | Enforced by | Effect |
|---|---|---|
| Single current serial per node (`node_cert_serial`) | coordinator `nodeAuth` | Re-enrollment and every renewal retire all earlier node certificates for coordinator access immediately (401). Deleting a node retires its certificate. |
| Short lifetime (7 d) | every verifier | Retired or leaked certificates stop working everywhere within 7 days. |
| `NetMap.revoked_serials` | **nobody in v0.2.1** | Sorted (lexicographic) lowercase-hex current serials of every node that is not active (status ≠ active, key expired, or owner not active) and has a recorded serial, including the receiving node itself; omitted when empty (`server/coord/netmap.go:64-69`). v0.2.1 clients ignore it. |
| Relay `denylist` (WireGuard public keys) | relays | Registrations of quarantined/disabled/suspended nodes are dropped and refused; see [08-relay-coordinator.md](08-relay-coordinator.md). |
| Node status / quarantine | coordinator NetMap construction | Inactive nodes get no peers, relays or tickets ([04](04-netmap-and-policy.md)). |

Consequences implementers MUST preserve: a relay will still complete a TLS handshake with a
revoked-but-unexpired node certificate (it relies on ticket expiry ≤ map lease (24 h) and the
denylist). Service certificates cannot be revoked before expiry.

Note: docs/spec.md §6 and the `RevokedSerials` comment describe a "coordinator-pushed denylist"
of node/service serials; v0.2.1 pushes node serials only and no component consumes them.

## 8. Non-X.509 signing keys

All are generated by the coordinator, sealed as in §4, and unsealed at startup.

| Key | Purpose string | Algorithm | Created | Public half distributed via | Verified by |
|---|---|---|---|---|---|
| Coordinator identity key | `coordinator-identity` | Ed25519 | `hyperspace init` | `EnrollResult.coordinator_key` (raw 32 bytes, base64) | clients (NetMap) |
| Relay ticket key | `relay-ticket` | Ed25519 | `EnsureRelay` (init, or first start on older stores) | `RelaySyncResponse.ticket_key` (raw 32 bytes) | relays |
| Route-assertion key | `route-assertion` | Ed25519 | `hyperspace init`, or `EnsureRouteKey` at start on older stores | `GateConfig.assertion_key` (raw 32 bytes) | zeropoint |
| SSH user CA / host CA (per tranche) | `ssh-user-ca`, `ssh-host-ca` | Ed25519 | with each non-relay tranche | SSH responses ([09-ssh.md](09-ssh.md)) | sshd / ssh |
| Release keys | — (not on the coordinator) | Ed25519 + ML-DSA-65 | offline (AWS KMS) | compiled into clients | clients ([10](10-release-and-update.md)) |

None of these keys is rotated automatically in v0.2.1. Sources: `server/coord/coord.go:90-114`,
`server/coord/relay.go:47-60`, `server/coord/gate.go:27-42`, `server/coord/coord.go:147-154`.

### 8.1 Coordinator identity key — NetMap signature

- Signing input: ASCII `subspace-netmap-v1` ‖ 0x00 ‖ `payload`, where `payload` is the exact JSON
  bytes of the NetMap carried in `SignedNetMap.payload` (`core/api/api.go:125-140`).
- Signature: pure Ed25519 (RFC 8032), 64 bytes, in `SignedNetMap.sig`.
- Verification (client, `core/api/api.go:146-155`, `client/daemon/daemon.go:341-345`): pinned key
  MUST be 32 bytes; verify over context ‖ payload exactly as received (no re-encoding); then
  decode the payload; the client additionally requires `self.node_id` = its own node id and
  otherwise discards the map. A cached map is reused at startup only if it still verifies and
  its `lease_expires` is in the future (`client/daemon/daemon.go:262`).
- The key is pinned at enrollment (trust on first use over the WebPKI-authenticated TLS
  connection) and never changes for the life of the enrollment. Changing `control_host` does not
  require re-enrollment; changing this key does.

### 8.2 Relay ticket key — SignedTickets

- Signing input: the exact JSON bytes of `Tickets` in `SignedTickets.payload`, **with no context
  prefix** (`server/ca/ca.go:496-507`, `core/api/api.go:205-232`).
- Signature: Ed25519, 64 bytes. Verification: key MUST be 32 bytes; expiry is checked by the
  caller (relay).
- **Interop note:** unlike every other signature in the system there is no domain-separation
  prefix. Implementations MUST NOT add one. Because this key signs nothing else, no
  cross-protocol confusion exists in v0.2.1; a future version adding a prefix is a breaking change.
- Trust: relays accept whatever 32-byte key the coordinator returns over relay sync (TLS to
  `control_host`, WebPKI) and replace their cached key when it changes
  (`relay/engine/engine.go:171-180`); the key is not signed by the coordinator identity key.
  Note: docs/relay.md says relays "pin" the ticket key; v0.2.1 relays follow the coordinator.

### 8.3 Route-assertion key — zeropoint user assertions

- Token format: `base64url(payload) "." base64url(sig)`, both unpadded (RFC 4648 §5 without `=`).
- Signing input: ASCII `subspace-zeropoint-assertion-v1` ‖ 0x00 ‖ payload JSON bytes.
- Verification rules (aud, lifetime ≤ 60 s, 1 minute clock skew on `iat`, non-empty jti/nonce/sub)
  are in `core/api/api.go:470-527` and specified in [11-zeropoint.md](11-zeropoint.md).
- `GateConfig` itself is **not** signed; zeropoint trusts it through the daemon's mTLS connection
  to the coordinator.

### 8.4 Node identity key — enrollment proof of possession

Not a coordinator key, but its signature is part of the PKI contract (`core/api/api.go:50-74`,
`client/control/control.go:106-117`, `server/coord/enroll.go:97-108`):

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
  `{"name":"laptop","tranche":"core","os":"linux","arch":"amd64","client_version":"v0.2.0","datapath":"kernel","wg_pubkey":"<44 chars>","mlkem_static_pubkey":"<1580 chars>","identity_key":"<124 chars>","sig":null}`.
- Failure → 400 `identity key proof-of-possession failed`; non-P-256 key → 400
  `identity key must be ECDSA P-256`.

The identity key is also the TLS client key for connections #1 and #2. (The API comment
mentions "mesh-access assertions"; zeropoint's `mesh` mode is not implemented in v0.2.1 and fails
closed, `zeropoint/gate/gate.go:269`.)

### 8.5 Signing-context registry

| Context (bytes before the payload) | Key | Hash/scheme |
|---|---|---|
| `subspace-enroll-v1\x00` | node identity key (P-256) | ECDSA-SHA256, DER |
| `subspace-netmap-v1\x00` | coordinator identity key | Ed25519 |
| `subspace-zeropoint-assertion-v1\x00` | route-assertion key | Ed25519 |
| *(none)* | relay ticket key | Ed25519 |
| *(none)*, raw manifest bytes | release Ed25519 + ML-DSA-65 (empty ML-DSA context) | both MUST verify (`core/release/release.go:86-104`) |
| `subspace-key:<id>` (AEAD AAD, not a signature) | KEK | AES-256-GCM |
| `subspace-pq-psk-v1 …` (HKDF labels) | — | see [06-pq-psk.md](06-pq-psk.md) |

## 9. Lifetimes and renewal summary

| Object | Lifetime | Renewed / rotated | Source |
|---|---|---|---|
| Root | 3650 d | never (v0.2.1) | `server/ca/ca.go:56` |
| Intermediate | 90 d (capped at root) | new one when < 30 d left; checked at start + hourly | `server/ca/ca.go:57-58`, `server/coord/coord.go:225-241` |
| Node / relay cert | 7 d (capped at intermediate) | client: checked every 30 s, renew when < 3 d left; relay: checked hourly, same threshold; both also renew on 409 | `client/daemon/daemon.go:644-648`, `relay/cmd/relay/main.go:343-356` |
| Service cert | 7 d | on request only (no automatic renewal in the daemon) | `client/daemon/daemon.go:976-1001` |
| Node key (`key_expires_at`) | 180 d (90 d in exposed tranches, incl. relay) | re-enrollment only | `server/coord/netmap.go:237-242` |
| NetMap lease | 24 h | each map | `core/api/api.go:47` |
| Relay tickets | ≤ map lease | each map | `core/api/api.go:182-185` |
| Route assertion | ≤ 60 s | per sign-in | `core/api/api.go:488-489` |

A component SHOULD renew a leaf before 3 days remain; it MUST NOT rely on a certificate past its
notAfter (all verifiers check time).

## 10. Backward compatibility

- Stores created before relays existed get the relay ticket key, relay tranche and relay
  intermediate at the next `hyperspace serve` start (`server/coord/relay.go:43-91`); stores
  without a route key get one (`server/coord/gate.go:27-42`). No existing certificate changes.
- A v0.1.x client already holds the same root, coordinator key and certificate profile; v0.2.0
  did not change any certificate profile or signing context. (A v0.1.x coordinator lacks the
  relay intermediate and ticket key; v0.2.0 relays and relay-aware clients need a v0.2.0
  coordinator.)

## 11. Open questions

1. The SKID method (truncated SHA-256) is Go ≥ 1.25 behavior; certificates already issued by an
   older coordinator build may carry SHA-1 SKIDs. Neither is checked by any verifier, so either
   is acceptable.
2. Whether a client that *always* sends its client certificate (e.g. non-Go TLS stacks) could
   lock itself out of enrollment after expiry: yes per §5.1; the client spec should mandate a
   certificate-free connection for enrollment.
3. Root expiry (2036 for current deployments) has no rollover procedure in v0.2.1.
