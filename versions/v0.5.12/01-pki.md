<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 01 — PKI, TLS and signing keys (subspace v0.5.12)

This document specifies the internal X.509 hierarchy, every certificate profile the coordinator
issues, every TLS connection in the system, how node identity is read from a certificate,
revocation, and every non-X.509 signing key with its exact signing input.

Source paths are relative to the v0.5.12 snapshot root (commit c0f35a3). "Go" means Go 1.27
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
│   │   permitted DNS: <tranche>.<mesh_domain>;  excluded IP: all (intermediates made by v0.3.3 or later)
│   ├── node identity cert   <node>.<tranche>.<mesh_domain>            7 d, clientAuth+serverAuth
│   └── service cert         <svc>.<node>.<tranche>.<mesh_domain>      7 d, serverAuth
│
└── subspace relay.<mesh_domain>                  ECDSA P-256, 90 d, pathlen 0   (built-in relay tranche)
    │   permitted DNS: relay.<mesh_domain>;  excluded IP: all
    └── relay identity cert  <name>.relay.<mesh_domain>                7 d, clientAuth+serverAuth
```

- There is exactly one root per deployment, created by `hyperspace init`
  (`server/coord/coord.go:246-272`). It is never re-keyed in v0.5.12.
- Every tranche (including the built-in relay tranche) has its own intermediate(s). Several
  intermediates of one tranche coexist during rotation (§3.3).
- No other X.509 CAs exist in the mesh. SSH CAs are raw Ed25519 keys (see [09-ssh.md](09-ssh.md)).
- The coordinator's public HTTPS certificate for `control_host` is **not** part of this
  hierarchy; it is publicly trusted (ACME or operator-supplied, §3.7) and nodes from v0.3.0 on use it
  only to enroll. Its **mesh TLS certificate** for `hyperspace.<mesh_domain>` is issued directly
  by the root (§3.8) and is what enrolled nodes and relays authenticate it by (§5.1).

Source: `server/ca/ca.go:1-25`, `server/ca/ca.go:124-226,473-507`, `server/coord/relay.go:54-98`.

## 2. Common issuance rules (all X.509 certificates issued by the coordinator)

| Item | Value | Source |
|---|---|---|
| Version | v3 | Go default |
| Signature algorithm | `ecdsa-with-SHA256` (1.2.840.10045.4.3.2): every issuer key is ECDSA P-256 | `server/ca/ca.go:132,198` |
| Serial number | 16 bytes from a CSPRNG with the top bit of the first byte cleared (`b[0] &= 0x7f`), read as a big-endian unsigned integer. So 0 < serial < 2^127; DER length 1–16 content bytes (leading zero bytes vanish). | `server/ca/ca.go:85-90` |
| Serial text form | lowercase hexadecimal without leading zeros and without separators (`big.Int.Text(16)`), e.g. `64614468c877fec23383deeb9139e8e4`. Used in the store (`node_cert_serial`, `prev_cert_serial`, `node_certs`, `service_certs`, `revoked_certs`) and in every `revoked_serials` list (§7). Consumers lower-case listed serials before matching. | `server/coord/renew.go:133,305,404`, `server/coord/nodeapi.go:528`, `server/coord/enroll.go:507`, `core/api/api.go:743-758` |
| notBefore | issuance time − 5 minutes (clock-skew allowance, `backdate`) | `server/ca/ca.go:69` |
| Validity encoding | UTCTime for dates before 2050 (Go default) | Go |
| Subject Key Identifier | present **only on CA certificates** (root, intermediates): Go's default, the first 20 bytes of SHA-256 over the subjectPublicKey BIT STRING contents (RFC 7093 §2 method 1). Leaves carry no SKID. | Go; verified with the snapshot (Open question 1) |
| Authority Key Identifier | on every non-self-signed certificate: keyIdentifier = issuer's SKID | Go |
| Basic Constraints | CA certs only, **critical**. Leaves have **no** basicConstraints extension. | `server/ca/ca.go:142-144,212-214` |
| Key Usage | always present and **critical** | Go |
| Extended Key Usage | leaves only, non-critical | Go |
| Name Constraints | CA certs only, **critical**; dNSName subtrees, and iPAddress subtrees on CAs created by v0.3.3 or later (§3.1, §3.2). Within each of permitted/excluded, Go encodes dNSName entries before iPAddress entries. | `server/ca/ca.go:145-155,215-219` |
| Subject string type | PrintableString when every character is in the PrintableString set, else UTF8String (Go `pkix` default). All v0.5.12 identifiers are printable. | Go |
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

Source: `server/ca/ca.go:124-171`; excluded list and permitted IP prefixes from
`server/coord/coord.go:249`.

- The constraints are fixed at init. `relay_domain` is **not** excluded (it must lie
  outside `mesh_domain` anyway, `core/validate/validate.go:164-176`).
- **IP constraints by root age.** A root created by a `hyperspace init` of v0.3.3 or later permits IP SANs
  only inside `mesh_cidr` (which init requires, so the `NewRoot` branch that instead excludes
  every IP address when no prefix is given is not reached). A root created by an earlier init has
  DNS constraints only and keeps them (a root can't change without re-enrolling every node);
  `hyperspace ca status` reports which kind is in use. Either way no leaf carries an IP SAN, and
  current intermediates exclude all IP addresses (§3.2).
- dNSName constraint semantics (RFC 5280 / Go): `mesh.example.net` matches the name itself and
  every subdomain. Verifiers MUST apply the root's own name constraints (Go does; so do current
  OpenSSL and browsers).
- The root private key is unsealed only while signing an intermediate or the coordinator's mesh
  TLS certificate (§3.8), and is wiped afterwards; the running server's `Authority` holds only
  the sealed root (`server/ca/ca.go:188-200,288-336,480-491`).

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

Source: `server/ca/ca.go:186-226`; zone strings `server/coord/coord.go:301,366`,
`server/coord/relay.go:77`.

**Interop note:** intermediates created before v0.3.3 have no excludedSubtrees and stay in use
until rotation replaces them (up to 60 days after the upgrade, §3.3). Verifiers MUST accept
both forms. Because the excluded-IP subtrees make every IP SAN fail, a compatible coordinator
MUST NOT put IP SANs in node, relay or service certificates.

### 3.3 Intermediate lifecycle

- Created with the tranche (`server/coord/coord.go:295-342`); the relay intermediate is created by
  `EnsureRelay` at init and, as a migration, at every `hyperspace serve` start on stores that
  predate relays (`server/coord/relay.go:50-98`, `server/cmd/hyperspace/main.go:308-312`).
- **Rotation:** at start and then every hour, for every tranche whose newest intermediate expires
  in less than 30 days (or that has none), a new intermediate is created
  (`server/coord/coord.go:349-402`, `server/ca/ca.go:426-439`). Old intermediates are kept in the
  store (keys are immutable, `server/db/db.go:491-498`) and remain usable for verification of
  leaves they signed until those leaves expire.
- **Selection for signing:** the intermediate with the latest notAfter among those valid at the
  signing instant (`notBefore < now < notAfter`, strict) (`server/ca/ca.go:413-424`,
  sort at `server/ca/ca.go:350`).
- Leaves are capped at their issuer's notAfter (`server/ca/ca.go:466,520`). With 30-day early
  rotation this cap never binds in normal operation.

### 3.4 Node identity certificate

Issued at enrollment approval and at every renewal (`server/coord/enroll.go:497`,
`server/coord/renew.go:385`).

| Field | Value |
|---|---|
| Subject public key | the node's **identity key**: ECDSA P-256 (enforced at enrollment, `server/coord/enroll.go:210-217`); renewal reuses the key of the presented certificate and refuses to hand out a certificate for any other key (`server/coord/renew.go:385-391`) |
| Issuer | the node's tranche intermediate (current, §3.3) |
| Subject | RDN sequence, in this order (`core/api/api.go:595-603`, Go `pkix.Name` order): 1. `O=subspace node`; 2. one **multi-valued** RDN holding two `OU` attributes `owner=<owner user id>` and `tranche=<tranche id>` (DER SET OF, sorted by encoding, so the shorter value comes first); 3. `CN=<fqdn>`; 4. `serialNumber=<node id>` (OID 2.5.4.5) |
| SAN | exactly one dNSName: `<fqdn>` = `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:35-37`) |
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
  node is kept in `node_certs` (v0.5.8; until v0.5.7 only the newest serial was kept and was
  the only one accepted). Which of them authenticates what is in §5.2; revocation in §7.
- The certificate is not capped at the node's `key_expires_at` (90 or 180 days,
  `server/coord/netmap.go:471-476`). A node whose key has expired is inactive and cannot renew
  (403 `node is not active`, `server/coord/renew.go:345-347`) until an operator moves the date
  with `hyperspace node reauthorize` (v0.5.8, `server/hostctl/commands.go:976-1015`;
  [13](13-coordinator-internals.md)).
- A v0.5.12 client accepts a renewal only if the chain is non-empty, the new leaf carries its
  own identity key, and the leaf has not expired (`client/daemon/sync.go:410-429`); otherwise
  it keeps its certificate and reports the error. It saves the new certificate **before** its
  first use, because the first use is what ends the previous certificate's standing (§5.2),
  and it runs one renewal at a time (`client/daemon/sync.go:374-403,430-451`). The same check
  applies at enrollment (v0.5.8): a certificate that is not for the node's current identity
  key is not stored (`client/daemon/daemon.go:1071-1089,1149-1157`). A compatible client MUST
  do all three. (The relay checks none of this.)

Note: docs/spec.md §6 says "extensions encode the owner's user ID and the tranche"; v0.5.12
encodes them as subject `OU` attributes, not extensions.

### 3.5 Relay identity certificate

A relay is a node in the built-in relay tranche; its certificate is a node identity certificate
(§3.4) with:

- issuer: the relay intermediate (`relay.<mesh_domain>`);
- SAN / CN: `<relay name>.relay.<mesh_domain>` (relay names are validated labels; the tranche
  label `relay` is reserved, so no other tranche can produce such a name);
- `owner=` the id of the service user `svc-relay` (`server/coord/enroll.go:440-452`);
- identity key: ECDSA P-256 generated by `relay enroll` (`relay/cmd/relay/main.go:122`).

Source: `server/coord/enroll.go:494-497`.

### 3.6 Service certificate

Issued by `POST /api/v1/node/service-cert` (see [03-node-api.md](03-node-api.md)) for the calling
node only (`server/coord/nodeapi.go:488-537`).

| Field | Value |
|---|---|
| Subject public key | the PKIX key in the request: ECDSA (any curve Go can encode: P-224/256/384/521) or Ed25519. Any other type (e.g. RSA) is refused with 403 `ca: subject key must be ECDSA or Ed25519` (`server/ca/ca.go:527-532`). v0.5.12 clients send a fresh P-256 key (`client/daemon/daemon.go:1456`). |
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
(`server/coord/nodeapi.go:485-486,520-523`, `server/coord/limits.go:48-51`).

A v0.5.12 client accepts the response only if the chain is non-empty, the leaf parses, has a
dNSName and carries the key it generated (`client/daemon/daemon.go:1471-1480`).

**Interop note:** CN may exceed the RFC 5280 upper bound of 64 characters for long names; Go
neither checks nor truncates. Verifiers MUST NOT rely on CN; use the SAN.

### 3.7 Coordinator public serving certificate (`control_host`)

Not issued by the internal CA. Either:

- operator-supplied PEM pair (`hyperspace serve -tls-cert -tls-key`), any type Go TLS accepts; or
- ACME (default directory: Let's Encrypt): fresh ECDSA P-256 key per order, CSR with
  `DNSNames=[control_host]` and `CN=control_host` when ≤ 64 characters; renewed 30 days before
  expiry, or (v0.5.8) a third of the certificate's lifetime before expiry if that is less
  (`core/acme/manager.go:280-282`); validated by TLS-ALPN-01 on the HTTPS listener (ALPN `acme-tls/1`) with HTTP-01 on
  port 80 as fallback (`server/cmd/hyperspace/main.go:387-427`, `core/acme/client.go:276-284`,
  `core/acme/manager.go:113-163`). The TLS-ALPN-01 challenge certificate follows RFC 8737
  (`core/acme/solver.go:132-169`).

It is selected for every ClientHello whose SNI is not `hyperspace.<mesh_domain>` (§5.1).
Clients and relays MUST verify it against the platform's public roots (optionally plus one
extra CA file, §5.1) when they enroll. It is never pinned. Nodes and relays from v0.3.0 on use it only
for enrollment; v0.2.x nodes and relays use it for everything.

### 3.8 Coordinator mesh TLS certificate (`hyperspace.<mesh_domain>`)

New in v0.3.3. Issued by `IssueCoordinatorTLS` (`server/ca/ca.go:473-507`) and managed by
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
(`server/cmd/hyperspace/main.go:370-372`, `server/coord/coord.go:381-402`). Since the key is
never stored, **every coordinator start issues a new certificate with a new key**; clients must
not pin the leaf. Its serial is not recorded and it cannot be revoked; it is never in any
`revoked_serials`. (`-dev` mode serves plain HTTP, so the certificate goes unused there.)

Security properties a replacement coordinator MUST preserve: the name is in the reserved label
`hyperspace`, so no tranche intermediate (constrained to `<tranche>.<mesh_domain>`) can issue a
certificate that verifies for it, and only the root can; node certificates carry the
`serverAuth` EKU but never this name.

## 4. Key records and sealing at rest (coordinator)

Every coordinator private key except the mesh TLS key (§3.8, memory only) is stored sealed in
the `key` table (`server/ca/ca.go:72-83`):

| JSON | Type | Meaning |
|---|---|---|
| `id` | string | key id (26-char id, [00-overview §6](00-overview.md)) |
| `purpose` | string | `root`, `intermediate`, `ssh-user-ca`, `ssh-host-ca`, `coordinator-identity`, `route-assertion`, `relay-ticket` (`server/ca/ca.go:48-60`) |
| `tranche_id` | string, omitempty | for `intermediate`, `ssh-user-ca`, `ssh-host-ca` (required for those, `server/db/db.go:473-481`) |
| `cert` | base64 DER, omitempty | X.509 keys only |
| `public_key` | base64 | PKIX SubjectPublicKeyInfo DER (X.509 keys) or raw 32-byte Ed25519 |
| `sealed` | base64 | sealed private key (below) |
| `not_before`, `not_after` | RFC 3339, omitzero | X.509 keys; from v0.5.11 also `not_before` of a rotated `relay-ticket` key (end of the previous key's overlap, §8.2) |
| `created_at` | RFC 3339 | |

Sealing (`server/ca/kek.go:94-122`): AES-256-GCM with the 32-byte KEK, random 12-byte nonce,
AAD = ASCII `subspace-key:` ‖ key id. Blob = nonce(12) ‖ ciphertext ‖ tag(16). Plaintext is
PKCS#8 DER for ECDSA keys, and the raw 32-byte Ed25519 seed for Ed25519 purposes
(`server/ca/ca.go:92-122,228-237`). KEK file: 64 hex characters (+ optional newline, surrounding
whitespace trimmed), created mode 0400 (`server/ca/kek.go:36-65`); since v0.5.8
`hyperspace serve` refuses to start unless the file is a regular file of mode exactly 0400
owned by the user it runs as (`server/hostenv/hostenv.go:116-135`,
`server/cmd/hyperspace/hostcheck.go:24-45`; from v0.5.11 also every directory above it, 13 §13.5). A coordinator that must open a v0.2.x–v0.5.12 store
MUST use exactly this key format (unchanged since v0.2.0).

Backups (`server/ca/kek.go:125-216`). Two file formats; a v0.5.12 coordinator writes the second
and opens both:

```
"SSBK1\n" ‖ seal(AAD = "subspace-key:backup", data)                     until v0.5.7
"SSBK2\n" ‖ uint32_be(len(header)) ‖ header ‖ seal(AAD = "subspace-backup:2\n" ‖ header, data)
```

`header` is the JSON `{"format":2,"seq":<store sequence>,"time":"<snapshot time, UTC>"}`, at
most 4096 bytes, readable without the KEK and bound to the content by the AAD (v0.5.8: every
SSBK1 backup was sealed with the same AAD, so only the file name said which backup a file
was). A header with a `format` other than 2 is refused. A v0.5.7 or older coordinator can't
open an SSBK2 file. Details in [13-coordinator-internals.md](13-coordinator-internals.md).

**Derived secrets (v0.5.8).** `KEK.Derive(label)` = HMAC-SHA256(key = HMAC-SHA256(key = KEK,
`subspace-kek-derive-v1`), `label`): a 32-byte secret that is the same at every start and
after a restore and is never stored (`server/ca/kek.go:80-92`). v0.5.12 uses one label,
`sign-in decoys` (`server/cmd/hyperspace/main.go:244`; [02](02-enrollment-and-web.md)).
*(informative: nothing derived leaves the coordinator, so a replacement coordinator need not
reproduce it.)*

## 5. TLS connections

| # | Client | Server | TLS min | ALPN | Server cert verified against | Client cert |
|---|---|---|---|---|---|---|
| 1a | node daemon / relay enrolling (`subspace up`, `relay enroll`); v0.2.x nodes and relays for everything | coordinator `control_host:443`, SNI `control_host` | **1.3** (server, v0.5.8; node client 1.3; the relay's enrolling client still offers 1.2+) | `h2`, `http/1.1` (+ `acme-tls/1` server side) | public roots (+ optional extra CA file), name `control_host` | none when enrolling; v0.2.x: node chain |
| 1b | enrolled node daemon (incl. zeropoint hosts) / relay, v0.3.0 and later | coordinator `control_host:443`, SNI `hyperspace.<mesh_domain>` | **1.3** (both sides, v0.5.8) | same | **pinned mesh root only**, name `hyperspace.<mesh_domain>` | node chain (required by node endpoints) |
| 2 | node daemon | relay TLS endpoint | 1.3 | none | **pinned mesh root only**, ServerName = `Relay.identity` (which the relay requires as SNI since v0.5.8); leaf serial not in the map's `revoked_serials` | **required** (node cert) |
| 3 | zeropoint | mesh target service (upstream `https`) | 1.2 | default | mesh root from `GateConfig.mesh_root` + custom name rule; leaf serial not in `GateConfig.revoked_serials` | none |
| 4 | internet clients / browsers | coordinator web UI (same listener as #1) | **1.3** (v0.5.8) | `h2`, `http/1.1` | public roots | requested only from holders of mesh certs |
| 5 | internet clients | zeropoint public listener | 1.2 | `h2`, `http/1.1`, `acme-tls/1` | public (ACME per route) | none |
| 6 | coordinator / zeropoint | ACME server | Go default | — | public roots | none |

#5 and #6 are specified in [11-zeropoint.md](11-zeropoint.md) and
[13-coordinator-internals.md](13-coordinator-internals.md); #3 is summarized here because it
consumes service certificates.

### 5.1 Coordinator listener (#1a, #1b, #4)

Server side (`server/cmd/hyperspace/main.go:352-430`, `server/cmd/hyperspace/listen.go:19-124`,
`server/coord/renew.go:65-109`, `server/coord/meshtls.go:56-109`):

- `MinVersion` **TLS 1.3** (v0.5.8; TLS 1.2 until v0.5.7, under which the node certificate,
  with the node's name, owner and tranche, crossed the network in clear); Go defaults
  otherwise (cipher suites, curves, including the hybrid X25519MLKEM768 key share). A
  ClientHello that offers at most TLS 1.2 gets a `protocol_version` alert.
- `NextProtos = ["h2", "http/1.1"]`, plus `acme-tls/1` when ACME is used.
- **Certificate selection by SNI:** if the ClientHello's server name equals
  `hyperspace.<mesh_domain>` (ASCII case-insensitive) the coordinator presents the mesh TLS
  certificate (§3.8); for every other name, or none, it presents the public certificate (§3.7:
  the ACME manager, after the TLS-ALPN-01 challenge check, or the `-tls-cert` pair). The mesh
  name is checked first, so an `acme-tls/1` hello for the mesh name still gets the mesh
  certificate.
- `ClientAuth = RequestClientCert` with `ClientCAs` = {root} and a `VerifyPeerCertificate`
  callback, under both certificates (v0.5.8; `VerifyClientCertIfGiven` until v0.5.7). The
  CertificateRequest still lists the root's subject DN as the only acceptable CA, so
  browsers are not prompted.
- If a client sends a certificate, the callback verifies it **during the handshake**
  (`verifyNodeChain`, `server/coord/renew.go:91-109`): the first certificate against {root}
  with the others as intermediates, EKU clientAuth, name constraints, and it must carry a
  node identity (§6). Time is judged **with the renewal grace**: a chain that fails at the
  current time is accepted if the leaf's notAfter is at most 30 days in the past
  (`model.RenewGrace`, `core/model/model.go:399-402`) and the chain verifies as of one second
  before that notAfter. Such a certificate completes the handshake and is then good for
  renewing only (§5.2). On any other failure the handshake is aborted with the
  `bad_certificate` alert. (Until v0.5.7 an expired certificate could not complete the
  handshake at all, so a node switched off for more than 7 days had to be enrolled again.)
- HTTP server: `ReadHeaderTimeout` 10 s, `IdleTimeout` 2 min, headers at most 64 KiB, at most
  32 concurrent HTTP/2 streams per connection, no read or write timeout (long polls; request
  bodies have their own 15 s deadline, [00 §8.3](00-overview.md)), TCP keep-alive after 60 s
  of silence, and per-listener connection pools ([00 §8.1](00-overview.md),
  [02 §8.5](02-enrollment-and-web.md)). **From v0.5.11 a connection whose handshake carried a
  client certificate that passed this callback counts as a node connection** (its own pool,
  never displaced; the expired-but-renewable certificates above count too); every other
  connection is anonymous and short-lived. A node or relay MUST therefore present its
  certificate in the handshake of every connection it keeps open. Error-log
  lines are escaped (control bytes, invalid UTF-8, U+2028/U+2029), since they carry what the
  peer sent, e.g. the server name of a failed handshake.
- In ACME mode only (`-http-listen`, default `:80`, empty disables), plain HTTP serves only
  `/.well-known/acme-challenge/` and otherwise answers 301 to
  `https://<control_host><request URI>`; with `-tls-cert` there is no plain listener. `-dev`
  mode serves plain HTTP on loopback with no usable node API (node endpoints require TLS).
- **`-node-api-mesh-only`** (default off): every request for `/api/v1/node/…` or
  `/api/v1/relay/sync` whose TLS SNI is not `hyperspace.<mesh_domain>` (case-insensitive) gets
  **421** with a JSON error ([00 §8.4](00-overview.md)), before node authentication. Enrollment,
  `root.pem` and the web UI are unaffected. It is meant to be turned on once no v0.2.x node or
  relay remains (`server/coord/meshtls.go:86-109`).

Client side (`client/control/control.go:89-139`, `relay/coordclient/coordclient.go:59-116`):

- **Enrollment** (`control.New`, `coordclient.New`): `MinVersion` TLS 1.3 in the node client
  (v0.5.8), TLS 1.2 in the relay's (a v0.5.8+ coordinator negotiates 1.3 with both); server name from the
  configured URL (`https://<control_host>`); system roots, or system roots plus the PEM file
  given with `--ca` (testing/private deployments); no client certificate.
- **Enrolled** (`control.NewPinned`, `coordclient.NewPinned`, via
  `api.PinnedCoordinatorTLS`, `core/api/coordtls.go:37-67`): `MinVersion` TLS 1.3 (v0.5.8); the client still dials the
  configured URL (`https://<control_host>`, `Host: <control_host>`) but sets `RootCAs` = a pool
  holding only the pinned root and `ServerName` = `hyperspace.<mesh_domain>`, where
  `mesh_domain` is read from the pinned root itself: the root MUST be a CA with exactly one
  non-empty permitted DNS domain, else the client refuses to start (`api: pinned root is not a
  subspace root CA (no single permitted mesh domain)`). An empty pinned root gives `no pinned
  mesh root in state; enroll again (subspace logout, then subspace up)`. The `--ca` file is
  not used after enrollment. Go's standard verification applies: chain to the pinned root, name,
  time, EKU serverAuth, name constraints.
- HTTP/2 attempted (`ForceAttemptHTTP2`). *(informative)* Since v0.5.8 the node client probes
  an idle connection with TCP keep-alive after 60 s and an HTTP/2 ping after 60 s without
  data (10 s to answer), so a connection that died silently is given up instead of reused;
  the relay client uses a 45 s TCP keep-alive.
- **After a renewal** the old connection still carries the old certificate. The node daemon
  makes a new control client (new connections) for the renewed certificate
  (`client/daemon/sync.go:453-455`), and since v0.5.7 the relay closes its idle connections
  and dials anew (`Reconnect`, `relay/cmd/relay/main.go:317-323`,
  `relay/coordclient/coordclient.go:44-57`). **Interop note:** a v0.5.0–v0.5.6 relay kept
  presenting the retired certificate on its pooled connection after its first renewal and
  got 401 until restarted. A v0.5.8+ coordinator accepts the old certificate until the new one
  is first used or the old one expires (§5.2), so such a relay now runs on until its old
  certificate expires (at most 3 days after the renewal) or its connection is reopened; a
  compatible relay MUST use new connections after a renewal.
- Client certificate: the node chain `[leaf, intermediate]` and its identity key. The node daemon
  sets it as `Certificates` (Go sends it only if one of its issuers matches the server's
  acceptable-CA list); the relay supplies it per handshake via `GetClientCertificate` (sends an
  empty Certificate message when it has none). Enrollment requests are made without a client
  certificate.

Normative:
- A client MUST send the **full chain `[leaf, intermediate]`**; the coordinator's pool holds only
  the root (`server/ca/ca.go:551-567`).
- An enrolled client or relay MUST authenticate the coordinator by the pinned root under
  `hyperspace.<mesh_domain>` (#1b) and MUST NOT fall back to public roots (#1a) after enrollment.
  A coordinator MUST therefore present a certificate for that name, chaining to the root, to any
  ClientHello carrying it.
- The coordinator MUST accept connections without a client certificate (enrollment,
  `root.pem`, web UI), and MUST keep answering node endpoints under the public certificate for
  as long as v0.2.x nodes or relays must be served.
- The coordinator MUST negotiate TLS 1.3 (v0.5.8+ clients refuse less) and SHOULD refuse
  earlier versions as v0.5.12 does; clients and relays MUST support TLS 1.3.
- The coordinator MUST send a CertificateRequest in **every** full handshake
  (Go clients do not support TLS 1.3 post-handshake authentication for this), whose `certificate_authorities` list either contains the root's
  subject DN or is empty, and whose signature algorithms include `ecdsa_secp256r1_sha256`.
  **Interop note:** the v0.5.12 node daemon configures its chain as a static
  `tls.Config.Certificates` entry; Go then sends it only if the CertificateRequest's
  signature algorithms admit a P-256 key and some certificate in the chain was issued by a
  listed CA (the intermediate's issuer is the root DN); otherwise it sends an empty Certificate
  message and every node endpoint answers 401 `node certificate required`, which the daemon
  treats as a refused certificate (fail closed; since v0.5.8 it keeps asking, every 30 s
  doubling to 15 min, instead of stopping the sync loop; 03 §6.1). The relay uses
  `GetClientCertificate` and sends its chain whatever the CA list says. A coordinator that
  terminates TLS behind a proxy MUST still see the client chain and the SNI (v0.5.12 reads
  `r.TLS.PeerCertificates` and, for `-node-api-mesh-only`, `r.TLS.ServerName`; no header-based
  forwarding exists).
- **Interop note:** because verification happens in the handshake, a client that presents a
  foreign certificate, or one expired for more than 30 days, cannot reach *any* endpoint,
  including enrollment: it gets a TLS error on every sync, retries with backoff (1 s doubling
  to 60 s, `client/daemon/sync.go:23-29,190-193`), and never sees a 401. A client MUST NOT
  present its node certificate on enrollment connections.
- **Expired certificates (changed in v0.5.8).** A client whose node certificate expired at
  most 30 days ago MUST still present it: the handshake succeeds, every call but renew
  answers 409, and renew issues a new certificate if the node is still there and active
  (§5.2, §9). A node or relay that was off for a week therefore comes back by itself.
  Against a v0.5.7 or older coordinator the same client gets a TLS error as before and must
  be enrolled again.
- **Interop note:** a current node or relay talking to a coordinator without the mesh TLS
  certificate (v0.2.x) fails the same way: the handshake for `hyperspace.<mesh_domain>` gets the
  public certificate (or none) and verification fails, every sync is a TLS error, and there is no
  401. The coordinator must be upgraded before its nodes and relays.

### 5.2 Node authentication on node endpoints (coordinator)

**Rewritten in v0.5.8** (`server/coord/renew.go:23-235`). Until v0.5.7 a node had exactly one
acceptable certificate, the one issued last, on every call including renew; a renewal whose
answer was lost, a week switched off, a coordinator restored from a backup, or a request sent
with the old certificate just as the new one was issued each locked the node out for good.
Now a node has a *current* certificate, a *previous* one, and certificates that are good for
renewing only.

Every node endpoint (all `/api/v1/node/*` paths and `/api/v1/relay/sync`) runs `nodeAuth`;
`/api/v1/node/renew` runs `renewAuth`, which differs only in step 6:

1. No TLS or no peer certificate → **401** `{"error":"node certificate required"}`.
2. Verify the chain as in the handshake (§5.1): `PeerCertificates[0]` against {root} with
   `PeerCertificates[1:]` as intermediates, EKU clientAuth, at the current time, or, for a
   leaf that expired at most 30 days ago, as of one second before its notAfter (the
   certificate is then *expired*) → on failure **401** `node certificate not valid`. The
   check is made per request, so a certificate that expires while its connection stays open
   becomes *expired* on the next request.
3. Extract the identity (§6) → failure also **401** `node certificate not valid`.
4. Look up the node by `node_id`; if there is none → **401** `node certificate revoked or
   node deleted`.
5. Judge the leaf serial (lowercase hex, §2) against the node's row (`standing`,
   `server/coord/renew.go:129-157`). *Retired* means the serial is in the node's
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
   relay sync) answer **409** when not strict; renew and the release endpoints do not check it.
8. *First use.* When a call arrives with the current certificate (`node_cert_serial`) while
   `prev_cert_until` is more than 1 minute away, the coordinator commits `prev_cert_until` :=
   now + 1 minute (audit action `node.renew.used`, `server/coord/renew.go:244-268`): the
   previous certificate stops authenticating a minute after the node is seen with the new
   one.

*Adoptable* (`server/coord/renew.go:163-182`): the store was restored from a backup at most
7 days ago, the node row records a `node_cert_not_after`, the presented leaf's notAfter is
later than it, and the leaf names the node as the row does (owner, tranche, and exactly one
dNSName equal to the node's current FQDN). Such a certificate was issued after the backup was
taken; the next renewal with it records it in `node_certs` (audit action `node.renew.adopt`).

Client rules:
- A client or relay that receives **409** on any call MUST call renew and then repeat the
  call with the new certificate (`client/daemon/sync.go:268-277,465-492`,
  `relay/cmd/relay/main.go:339-344`). This is unchanged from v0.2; what is new is that 409
  also covers expired and superseded certificates.
- **401** means the certificate will never be accepted. The v0.5.12 client fails closed, makes
  a new control client from the certificate in its state, retries at once (once) if that is
  another certificate than the one refused, and otherwise asks again after 30 s, doubling to
  15 min, for as long as the tunnel is up (`client/daemon/sync.go:30-34,278-302`); until
  v0.5.7 it stopped its sync loop at the first 401. The v0.5.12 relay retries a 401 once on
  new connections (`relay/cmd/relay/main.go:345-351`).
- Renew issues a certificate with the current owner, tranche and FQDN for the same key and,
  when the presented certificate was not strict or named another FQDN, revokes the
  certificates issued for the old identity (§7).

The node's status is not checked by `nodeAuth`; inactive nodes still authenticate and receive a
quarantined map (see [04-netmap-and-policy.md](04-netmap-and-policy.md)), and renew refuses them
(403 `node is not active`). `nodeAuth` does not consult `revoked_serials`; a certificate
retired on the node's own row is renew-only (step 5). With `-node-api-mesh-only`, the 421
check (§5.1) runs before `nodeAuth`.

Whoever presents a certificate that passes steps 1–5 holds the node's identity key (the TLS
handshake proves it) and a certificate this CA issued to this node for that key; the rules
decide which of a node's own certificates are in use, never whether another party gets in.

**Interop note (mixed versions).** A v0.5.7 or older coordinator accepts only the serial it
issued last and aborts the handshake for an expired certificate. A client built for v0.5.12
therefore MUST still (a) save a renewed certificate before using it, (b) run one renewal at a
time, and (c) treat a renewal answer it could not save as in use all the same
(`client/daemon/sync.go:430-451`). A v0.5.0–v0.5.7 client works unchanged against a v0.5.12
coordinator.

### 5.3 Node → relay (#2)

Client (`client/relaynet/relaynet.go:511-545`):
- TLS 1.3 minimum, no ALPN, `ServerName = Relay.identity` from the NetMap
  (`<name>.relay.<mesh_domain>`), `RootCAs` = a pool with only the mesh root pinned at
  enrollment (`client/daemon/wiring.go:248-252`). Standard Go verification: chain, hostname
  (SAN), EKU serverAuth, name constraints. The dialed address comes from the relay's `tls`
  endpoint host (resolved; since v0.5.8 every address it resolves to is tried in turn), not
  from the identity. The ClientHello MUST carry `Relay.identity` as SNI: a v0.5.8+ relay
  fails the handshake otherwise (below).
- Then (`VerifyConnection`): the connection is refused (`relay certificate is revoked`)
  if the relay's leaf serial is in the current NetMap's `revoked_serials`
  (`client/daemon/wiring.go:253-260`). Before the first map there is no list and nothing is
  refused.
- Client certificate: node chain `[leaf, intermediate]` + identity key.

Relay (`relay/engine/engine.go:326-363,716-749,849-870`):
- TLS 1.3 minimum, no ALPN, server certificate = its relay identity chain
  `[leaf, relay intermediate]`, swapped on renewal.
- **SNI required (v0.5.8).** The relay presents its certificate only to a ClientHello whose
  server name (lower-cased, trailing dot removed) is one of the dNSNames of its own leaf;
  for any other name, or none, the handshake fails before the certificate or the
  CertificateRequest is sent, so a scanner of the port learns neither the relay's name nor
  the mesh root's (`relay/engine/engine.go:336-355`). v0.5.0–v0.5.7 relays answered any name.
- `ClientAuth = RequireAndVerifyClientCert`, `ClientCAs` = {pinned mesh root}: chain to root,
  current time, EKU clientAuth.
- Connection budgets: until the handshake completes a connection holds a slot of a
  pre-handshake budget of 256, at most 8 per source (IPv4 address or IPv6 /64) and (v0.5.8)
  at most 32 per IPv6 /48; a connection over its source's or site's share is closed at once.
  Since v0.5.6, when the whole budget is in use a new connection is not refused: the oldest
  pre-handshake connection of the source holding the most slots is closed to make room.
  Since v0.5.8 new connections are also paced per source (4 a second, burst 32) and per
  IPv6 /48 (16 a second, burst 128); those over the pace are closed at once. Handshake
  deadline 3 s (`relay/engine/engine.go:45-48`; v0.2.1: 10 s). After a successful handshake
  the connection moves to the main budget: at most 4096 connections, at most 4 per node id,
  and 5 s to send its registration (`relay/engine/engine.go:58-78,759-797`). Details and the
  node's side of it are in [07-relay-protocol.md](07-relay-protocol.md).
- After the handshake the relay extracts the identity with the same rules as §6; failure closes
  the connection silently. The relay does **not** check node status: authorization comes
  from the signed tickets and the denylist ([07-relay-protocol.md](07-relay-protocol.md)).
  Since v0.3.3 it checks the leaf serial against the `revoked_serials` of its last relay
  sync: a registration from a revoked certificate is refused (`certificate revoked`), and
  live registrations whose serial appears in a new list are dropped. Since v0.5.8 it also
  reads the **tranche id** of the certificate (§6): when the coordinator's
  `RelaySyncResponse.serves` is non-empty, a node whose certificate names a tranche not in
  it is refused (`this relay doesn't serve the node's tranche`) and live registrations of
  tranches no longer served are dropped (`relay/engine/engine.go:380-451,661-674`;
  [08-relay-coordinator.md](08-relay-coordinator.md)). The node certificate's tranche
  attribute is thereby an authorization input at relays, not only at the coordinator.
- The relay verifies node certificates at the current time with Go's standard verification:
  the coordinator's 30-day renewal grace (§5.1) does **not** apply at relays, and an expired
  node certificate fails the handshake.

A relay MUST reject connections without a verifiable client certificate. A client MUST verify the
relay certificate against the pinned mesh root and the exact `identity` name, never against
public roots, and SHOULD refuse a relay certificate listed in its map's `revoked_serials`.

### 5.4 zeropoint → mesh service (#3)

`zeropoint/gate/proxy.go:87-129`: TLS 1.2 minimum; Go's standard verification is disabled and
replaced by a `VerifyConnection` check (v0.5.8: it also runs when a TLS session is resumed,
and zeropoint now keeps a session cache per upstream transport, so the check below applies
to resumed connections too; a transport is tied to one root and one list of revoked serials,
and a changed list makes a new transport, `zeropoint/gate/proxy.go:27-76`): verify `certs[0]` against {`GateConfig.mesh_root`}
with `certs[1:]` as intermediates (default EKU serverAuth, current time); refuse it if its serial
is in `GateConfig.revoked_serials`; then accept iff some dNSName SAN equals the route's
`target_fqdn` or ends with `.` + `target_fqdn`. So a node certificate or any unrevoked service
certificate of the target node is accepted. A mesh service published with `upstream_scheme:
https` MUST present a chain `[leaf, intermediate]` issued by this PKI.

## 6. Node identity extraction

`core/api/api.go:605-622`. Input: a leaf that has already passed chain verification.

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
the new leaf (`client/daemon/sync.go:433-437`, `relay/cmd/relay/main.go:312-314`).

Consumers of the identity in v0.5.12: the coordinator (`nodeAuth`, §5.2: node id, owner,
tranche) and relays (node id against the ticket's `src_node`, and since v0.5.8 the tranche id
against `serves`, §5.3).

## 7. Revocation

There are no CRLs and no OCSP. Mechanisms in v0.5.12:

| Mechanism | Enforced by | Effect |
|---|---|---|
| Current and previous certificate per node (`node_cert_serial`, `prev_cert_serial`, §5.2) | coordinator `nodeAuth` | Only the current certificate, and the previous one until the new one is first used (+1 min) or it expires, authenticate calls. Other certificates of the node get 409 (renew-only) or 401. Deleting a node ends all of them (401). (Until v0.5.7: exactly one serial per node.) |
| Short lifetime (7 d) | every verifier | Retired or leaked certificates stop working everywhere within 7 days. At the coordinator an expired current or previous certificate can still *renew* for 30 days (§5.2), which needs the node's identity key and an active node. |
| Revocation list `revoked_serials` (below), in `NetMap`, `RelaySyncResponse` and `GateConfig` | relays (node client certificates), clients (relay server certificates), zeropoint (upstream certificates), all since v0.3.3 | Listed certificates are refused before they expire. |
| Relay `denylist` (WireGuard public keys) | relays | Registrations of quarantined/disabled/suspended nodes, and since v0.5.8 of nodes deleted less than a map lease (24 h) ago, are dropped and refused; from v0.5.11 a relay is sent only the keys of nodes in tranches it serves (tombstones from before v0.5.11, which carry no tranche, go to every relay); see [08-relay-coordinator.md](08-relay-coordinator.md). |
| Relay `serves` (tranche ids, v0.5.8) | relays | Registrations by certificates of tranches the relay doesn't serve are refused (§5.3). |
| Node status / quarantine | coordinator NetMap construction | Inactive nodes get no peers, relays or tickets ([04](04-netmap-and-policy.md)). |

**The revocation list** (`revokedSerials`, `server/coord/netmap.go:489-522`). The coordinator
computes one list per view of the store (`server/coord/mesh.go:68`) and sends the same list in
every node's map (`server/coord/netmap.go:158`) and in every gate config
(`server/coord/gate.go:148`), and in every relay sync (`server/coord/relay.go:259`) — from
v0.5.11 less the live certificates of inactive nodes in tranches a relay with a non-empty
`serves` doesn't serve, unless they are also in some node's `revoked_certs`
(`server/coord/relay.go:246-300`; 08). It contains, as lowercase hex (§2), sorted lexicographically, with duplicates removed:

1. for every node that is not active (status ≠ active, key expired, or owner not active),
   including the receiving node itself: **every unexpired certificate on record for it**
   (`LiveCerts`, `core/model/model.go:425-448`): its current certificate, its previous one,
   every other entry of `node_certs`, and every entry of `service_certs`. (Until v0.5.7 only
   the current node certificate and the service certificates were listed, so a superseded
   node certificate of a quarantined node stayed usable at relays until it expired.) A
   current certificate whose `node_cert_not_after` was never recorded (rows from before
   v0.3.3) is listed regardless;
2. for every node, active or not: every unexpired serial in its `revoked_certs`;
3. (since v0.4.0) every unexpired serial in the `retiredcerts` table: the certificates of
   deleted nodes (13 §13.2.15).

"Unexpired" means `now < not_after`. The field is omitted when the list is empty. The relay
configuration version and the gate configuration version are digests that cover the list, so
a changed list is a new version of both (`server/coord/relay.go:318-355`, `server/coord/gate.go:176-182`; since v0.5.8 these
versions are digests to be compared for equality only, [00 §7](00-overview.md)). An entry
leaves the list at its notAfter; the coordinator sends new maps and configurations at that
instant.

`revoked_certs` is filled by `RetireCerts` (`core/model/model.go:451-464`): **every**
unexpired certificate on record for the node (as in item 1: current, previous, the rest of
`node_certs`, and all service certificates) moves there, and `service_certs` is emptied. The
coordinator retires a node's certificates when its identity or name changes:

- `hyperspace node transfer` to another owner and `hyperspace node demote` to another tranche
  (`server/hostctl/commands.go:350,376`);
- `hyperspace node rename` to another name (v0.5.8, `server/hostctl/commands.go:283-288`: the
  old FQDN may be taken by another node at once; until v0.5.7 a rename retired nothing until
  the node renewed);
- any renewal by a non-strict certificate or by a certificate whose single dNSName is not the
  node's current FQDN (§5.2, `server/coord/renew.go:363-381`).

In the host-command cases the node's current certificate is listed while it is still the one
on record. Since v0.5.8 a certificate in the node's own `revoked_certs` is renew-only at the
coordinator (§5.2): the node's next call gets 409, it renews, and it gets a certificate that
is not on the list. This also holds when the change was undone before the node noticed (a
rename and back): the certificate names the node correctly again but stays retired, and the
409 is what makes the node renew. Until the node has renewed, relays refuse it.

Consumers: a relay refuses registrations by a listed certificate and drops live ones
(§5.3); a client refuses a relay whose certificate is listed in its current map (§5.3);
zeropoint refuses an upstream presenting a listed certificate (§5.4). Each matches the leaf's
serial (`SerialNumber.Text(16)`) against the lower-cased list (`core/api/api.go:743-758`). The
coordinator's own TLS listener does not use the list (§5.2 covers node certificates).

Consequences implementers MUST preserve:
- A relay still completes a TLS handshake with a revoked-but-unexpired node certificate and
  refuses it at registration.
- Deleting a node (`hyperspace node delete`) first records its unexpired certificates (node
  certificates including superseded ones, service certificates and `revoked_certs`) in the
  `retiredcerts` table (`RetireNodeCerts`, `server/coord/netmap.go:556-582`), so they stay on
  the list until they expire, removes its kept renewal answer, and (v0.5.8, unless it is a
  relay) records a tombstone that keeps its WireGuard key on every relay's denylist for one
  map lease (`RetireNode`, `server/coord/netmap.go:527-554`). A node row from before
  `node_cert_not_after` was recorded gets `now` + 7 days for its node certificate.
  **Interop note:** a v0.3.x coordinator dropped a deleted node's serials from the list,
  leaving its certificates usable toward relays and zeropoint until they expired (≤ 7 days).
- Renaming a node retires its certificates at once (above). A client from v0.4.1 on notices
  the new `self.fqdn` and renews at once (`client/daemon/maintain.go:146-169`); the 409 it
  now gets on its next call has the same effect on any client. **Interop note:** v0.4.0 and
  earlier coordinators never retire certificates on a rename, and v0.4.1–v0.5.7 coordinators
  only when the node renews.
- v0.2.x relays, clients and zeropoint ignore the lists; a v0.2.x coordinator sends only the
  NetMap list, holding just the inactive nodes' current serials.

Note: docs/spec.md §6 describes revocation as expiry "plus a coordinator-pushed denylist"; v0.5.12
implements it as `revoked_serials`, covering node and service certificates.

## 8. Non-X.509 signing keys

All are generated by the coordinator, sealed as in §4, and unsealed at startup.

| Key | Purpose string | Algorithm | Created | Public half distributed via | Verified by |
|---|---|---|---|---|---|
| Coordinator identity key | `coordinator-identity` | Ed25519 | `hyperspace init` | `EnrollResult.coordinator_key` (raw 32 bytes, base64) | clients (NetMap) |
| Relay ticket key | `relay-ticket` | Ed25519 | `EnsureRelay` (init, or first start on older stores); from v0.5.11 also `hyperspace relay rotate-ticket-key` | `RelaySyncResponse.ticket_key` (raw 32 bytes); the previous key, while a rotation overlaps, in `previous_ticket_keys` | relays |
| Route-assertion key | `route-assertion` | Ed25519 | `hyperspace init`, or `EnsureRouteKey` at start on older stores | `GateConfig.assertion_key` (raw 32 bytes) | zeropoint |
| SSH user CA / host CA (per tranche) | `ssh-user-ca`, `ssh-host-ca` | Ed25519 | with each non-relay tranche | SSH responses ([09-ssh.md](09-ssh.md)) | sshd / ssh |
| Release keys | — (not on the coordinator) | Ed25519 + ML-DSA-65 | offline (AWS KMS) | compiled into clients | clients ([10](10-release-and-update.md)) |

None of these keys is rotated automatically in v0.5.12. From v0.5.11 the relay ticket key can be
rotated by hand (§8.2). Sources: `server/coord/coord.go:246-272`,
`server/coord/relay.go:54-67,100-139`, `server/coord/gate.go:31-46`, `server/coord/coord.go:305-312`.

### 8.1 Coordinator identity key — NetMap signature

- Signing input: ASCII `subspace-netmap-v1` ‖ 0x00 ‖ `payload`, where `payload` is the exact JSON
  bytes of the NetMap carried in `SignedNetMap.payload` (`core/api/api.go:240-255`).
- Signature: pure Ed25519 (RFC 8032), 64 bytes, in `SignedNetMap.sig`.
- Verification (client, `core/api/api.go:261-270`, `client/daemon/sync.go:319-326`): pinned key
  MUST be 32 bytes; verify over context ‖ payload exactly as received (no re-encoding); then
  decode the payload; the client additionally requires `self.node_id` = its own node id and
  otherwise discards the map. A cached map is used at startup only if it still verifies; if
  its `lease_expires` has passed (or, v0.5.8, it names ML-KEM keys by hash that are not
  stored beside it) it is applied in its closed form, without peers
  (`client/daemon/daemon.go:560-582`; [04](04-netmap-and-policy.md)).
- **What the signature covers since v0.5.8.** A map sent to a client that lists `kem-hash`
  may carry `Peer.mlkem_static_sha256` (SHA-256 of the peer's ML-KEM key) in place of
  `mlkem_static_pubkey`. The signature then covers the hash, not the key: the client MUST
  use a key it holds for that node id only if its SHA-256 equals the signed hash, and MUST
  NOT apply the map while any named key is missing (`ResolveKEM`,
  `core/api/api.go:220-238`). The keys it holds came from earlier signed maps.
- **No going back** (new in v0.3.0; clock exception new in v0.4.0): a verified map whose `issued` is strictly earlier than the `issued` of the map the client
  currently holds is discarded, **unless** the held map was issued more than 5 minutes in the
  future by the client's clock and the new map's `issued` is within 5 minutes of the client's
  clock (either side) (`newerMap`, `client/daemon/sync.go:354-372`). The held
  map includes the cached map loaded at startup. A discarded map is reported as `received a
  network map issued <time>, older than the current one (<time>); ignoring it (is the
  coordinator's clock wrong?)`, so a replayed map can't undo a quarantine or a revocation within
  its lease (a replay can't be fresher than its original). Equal `issued` is accepted. The
  comparison uses `issued`, not `version`.
  **Interop note:** a coordinator whose clock steps backwards (or a restored coordinator on a
  slower clock) has its maps ignored by clients until its clock passes the last `issued`
  they saw, until the tunnel restarts after the cached map's lease has run out, or until the
  current map's lease expires while it lists peers (the empty map the client then applies has a
  zero `issued`); clients from v0.4.0 on retry with the error backoff meanwhile (03 §6.1). A clock that
  ran ahead and was corrected recovers at once (the exception above). A coordinator MUST issue
  maps with non-decreasing `issued` per node.
- The key is pinned at enrollment (trust on first use over the WebPKI-authenticated TLS
  connection, checked against the coordinator fingerprint, §8.6) and never changes for the life
  of the enrollment. Changing `control_host` does not require re-enrollment (the mesh TLS name
  does not contain it); changing this key or the root does.

### 8.2 Relay ticket key — SignedTickets

- Signing input: the exact JSON bytes of `Tickets` in `SignedTickets.payload`, **with no context
  prefix** (`server/ca/ca.go:595-606`, `core/api/api.go:342-373`). Since v0.5.8 the payload
  may carry `relay` (the node id of the one relay the bundle is for; omitted = any relay),
  which is covered by the signature like every other field; a relay MUST refuse a bundle
  that names another relay (`relay/engine/engine.go:632-636`; [07](07-relay-protocol.md)).
- Signature: Ed25519, 64 bytes. Verification: key MUST be 32 bytes; expiry is checked by the
  caller (relay).
- **Interop note:** unlike every other signature in the system there is no domain-separation
  prefix. Implementations MUST NOT add one. Because this key signs nothing else, no
  cross-protocol confusion exists in v0.5.12; a future version adding a prefix is a breaking change.
- Trust: relays accept whatever 32-byte key the coordinator returns over relay sync and replace
  their cached key when it changes (`relay/engine/engine.go:380-397`); the key is not signed by
  the coordinator identity key. A relay from v0.3.0 on receives it over TLS authenticated by the pinned
  mesh root (#1b, §5.1); a v0.2.x relay over WebPKI.
  Note: docs/relay.md says relays "pin" the ticket key; v0.5.12 relays follow the coordinator.
- **Rotation (new in v0.5.11).** `hyperspace relay rotate-ticket-key [--overlap D]` (default and
  maximum: one map lease, 24 h; `0` allowed) stores a new `relay-ticket` key whose `not_before`
  is `now + D` and which signs every bundle from then on; the coordinator holds all ticket keys
  and signs with the newest by `created_at` (`server/ca/ca.go:266-280`,
  `server/coord/relay.go:100-139`, `server/hostctl/relay.go:272-291`). Until the newest key's
  `not_before`, the key before it is sent in `RelaySyncResponse.previous_ticket_keys`
  (`server/ca/ca.go:583-593`). Every node is sent a new map at once (the ticket key is part of
  the map digest, `server/coord/limits.go:163`). A v0.5.12 relay accepts bundles signed with
  `ticket_key` or any key in `previous_ticket_keys`, and drops registrations whose bundle was
  signed with a key in neither (`relay/engine/engine.go:380-447`; 07, 08). A relay before
  v0.5.11 ignores `previous_ticket_keys`: on a rotation it accepts only the new key and keeps
  existing registrations until they end otherwise, so nodes must register again with the new
  map's tickets. A client MUST register with the tickets of its newest map (07).

### 8.3 Route-assertion key — zeropoint user assertions

- Token format: `base64url(payload) "." base64url(sig)`, both unpadded (RFC 4648 §5 without `=`).
- Signing input: ASCII `subspace-zeropoint-assertion-v1` ‖ 0x00 ‖ payload JSON bytes.
- Verification rules (aud, lifetime ≤ 60 s, 1 minute clock skew on `iat`, non-empty jti/nonce/sub)
  are in `core/api/api.go:760-817` and specified in [11-zeropoint.md](11-zeropoint.md).
- `GateConfig` itself is **not** signed; zeropoint trusts it through the local daemon's gate
  socket and the daemon's mTLS connection to the coordinator, which the daemon
  authenticates by the pinned mesh root (#1b).

### 8.4 Node identity key — enrollment proof of possession

Not a coordinator key, but its signature is part of the PKI contract (`core/api/api.go:58-82`,
`client/control/control.go:210-221`, `server/coord/enroll.go:210-221`):

- Key: ECDSA P-256, generated by the node (client: once per state, `client/state/state.go:90-107`;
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
  `{"name":"laptop","tranche":"core","os":"linux","arch":"amd64","client_version":"v0.5.12","datapath":"kernel","wg_pubkey":"<44 chars>","mlkem_static_pubkey":"<1580 chars>","identity_key":"<124 chars>","sig":null}`.
- Failure → 400 `identity key proof-of-possession failed`; non-P-256 key → 400
  `identity key must be ECDSA P-256`. (v0.5.12 checks the name, then `os`/`arch`/`datapath`/
  `client_version` ([02](02-enrollment-and-web.md)), then the key sizes, before the signature.)

The identity key is also the TLS client key for connections #1a (v0.2.x), #1b and #2. (The API comment
mentions "mesh-access assertions"; zeropoint's `mesh` mode is not implemented in v0.5.12 and fails
closed, `zeropoint/gate/gate.go:577`.)

### 8.5 Signing-context registry

| Context (bytes before the payload) | Key | Hash/scheme |
|---|---|---|
| `subspace-enroll-v1\x00` | node identity key (P-256) | ECDSA-SHA256, DER |
| `subspace-netmap-v1\x00` | coordinator identity key | Ed25519 |
| `subspace-zeropoint-assertion-v1\x00` | route-assertion key | Ed25519 |
| *(none)* | relay ticket key | Ed25519 |
| *(none)*, raw manifest bytes | release Ed25519 + ML-DSA-65 (empty ML-DSA context) | both MUST verify (`core/release/release.go:126-144`) |
| `subspace-key:<id>` (AEAD AAD, not a signature) | KEK | AES-256-GCM |
| `subspace-backup:2\n` ‖ header JSON (AEAD AAD of SSBK2 backups, v0.5.8) | KEK | AES-256-GCM (§4) |
| `subspace-kek-derive-v1`, then a label (HMAC inputs, v0.5.8) | KEK | HMAC-SHA256 (§4) |
| `subspace coordinator fingerprint v1\x00` (hash prefix, not a signature) | — (covers root DER and coordinator identity key) | SHA-256, truncated to 128 bits (§8.6) |
| `subspace-pq-psk-v1 …` (HKDF labels) | — | see [06-pq-psk.md](06-pq-psk.md) |
| `subspace-pq-init-auth` (HKDF info; salt = both WireGuard public keys, sorted) | X25519 static-static of the two WireGuard keys | HMAC-SHA256/128 over PQ Inits (every Init since v0.5.8); see [06-pq-psk.md](06-pq-psk.md) (`client/pq/auth.go:141-164`) |
| `subspace-punch` (HKDF info; same salt) | X25519 static-static of the two WireGuard keys | MAC on hole-punch probes; see [07-relay-protocol.md](07-relay-protocol.md) (`core/relayproto/relayproto.go:639-663`) |
| `subspace-punch-tag` (HMAC input, v0.5.8) | the punch key above | tags of Punch2 probes; see [07-relay-protocol.md](07-relay-protocol.md) (`core/relayproto/relayproto.go:580-615`) |

### 8.6 Coordinator fingerprint (enrollment)

New in v0.3.3 (`core/api/coordtls.go:69-139`). It identifies the two things a node pins at
enrollment, for a person to compare before anything is pinned:

```
h   = SHA-256( "subspace coordinator fingerprint v1" ‖ 0x00
               ‖ uint32_be(len(root_der)) ‖ root_der
               ‖ uint32_be(len(coordinator_key)) ‖ coordinator_key )
fp  = upper-case hex of h[0:16], split into eight groups of four digits joined by "-"
```

`root_der` is the root certificate DER exactly as sent in `EnrollResult.root_ca`;
`coordinator_key` is the raw 32-byte Ed25519 key of `EnrollResult.coordinator_key`. Example
shape: `3F9A-0C21-77D4-…` (39 characters).

- The coordinator puts it in `EnrollStartResponse.fingerprint` (omitempty) and shows the
  same value on the approval page (`server/coord/enroll.go:112-117,289,371`). A coordinator
  MUST send it: clients from v0.5.7 on don't enroll without.
- **Required since v0.5.7** (`CheckShownFingerprint`, `core/api/coordtls.go:69-88`,
  `client/daemon/daemon.go:1049-1051`, `relay/cmd/relay/main.go:151-153`). Right after
  `enroll/start` the client and the relay MUST stop, before showing a code or polling, if
  the response's fingerprint is empty (`the coordinator sent no fingerprint to compare with
  the approval page: not enrolling`), or if the operator supplied an expected fingerprint
  (`subspace up --fingerprint`, `relay enroll --fingerprint`; [12](12-local-interfaces.md))
  and it differs (`the coordinator's fingerprint is <shown>, not the expected <given>: not
  enrolling`). The expected value is compared after normalizing both sides to their hex
  digits in upper case (`NormalizeFingerprint`, `core/api/coordtls.go:103-113`), so lower
  case and other separators are accepted from the operator. Until v0.5.6 an empty fingerprint
  passed, which let whoever answered at first contact switch the check off by leaving it out.
- `subspace up` and `relay enroll` print it next to the user code. After a successful poll the
  client recomputes it from `EnrollResult` and refuses to pin if it differs from the one
  shown (`enrollment: coordinator fingerprint changed during enrollment (shown …, got …): not
  pinning`), or if none was shown (`CheckEnrollFingerprint`, `core/api/coordtls.go:90-101`,
  `client/daemon/daemon.go:1142-1147`, `relay/cmd/relay/main.go:163-165`).
- That second comparison is exact string equality with the coordinator's value, so a
  compatible coordinator MUST produce exactly this format (upper-case, hyphenated).

## 9. Lifetimes and renewal summary

| Object | Lifetime | Renewed / rotated | Source |
|---|---|---|---|
| Root | 3650 d | never (v0.5.11) | `server/ca/ca.go:65` |
| Intermediate | 90 d (capped at root) | new one when < 30 d left; checked at start + hourly | `server/ca/ca.go:66-67`, `server/coord/coord.go:381-402` |
| Coordinator mesh TLS cert | 30 d (capped at root) | new key and certificate at every start, and when ≤ 10 d left (checked hourly) | `server/ca/ca.go:473-475`, `server/coord/meshtls.go:33-54` |
| Node / relay cert | 7 d (capped at intermediate) | client: at 3 d before notAfter (at half its life if shorter than 6 d), or at once when the map's `self.fqdn` is not a dNSName of the leaf; a failed renewal is retried after 1 min, doubling to 1 h (v0.5.8; every 30 s until v0.5.7); relay: checked hourly, < 3 d; both also renew on 409 | `client/daemon/maintain.go:12-22,102-123,146-169`, `relay/cmd/relay/main.go:384-401` |
| Service cert | 7 d | on request only (no automatic renewal in the daemon) | `client/daemon/daemon.go:1451-1487` |
| Node key (`key_expires_at`) | 180 d (90 d in exposed tranches, incl. relay) | `hyperspace node reauthorize` (v0.5.8) moves the date, at most one key lifetime from now; else re-enrollment | `server/coord/netmap.go:471-476`, `server/hostctl/commands.go:980-999` |
| NetMap lease | 24 h | each map | `core/api/api.go:49` |
| Relay tickets | ≤ map lease | each map | `core/api/api.go:308-311` |
| Route assertion | ≤ 60 s | per sign-in | `core/api/api.go:778-779` |

**Renewal (coordinator, v0.5.12,** `server/coord/renew.go:296-431`,
`server/coord/limits.go:48`**).** `POST /api/v1/node/renew` accepts every certificate that
is current or renew-only (§5.2) and proceeds in this order:

1. Rate limit per node: burst 3, then one per hour (429 with `Retry-After`). The limiter is
   in memory and resets when the coordinator restarts.
2. **Asked again (v0.5.8).** If the node is active, and the presented serial is the one the
   node's last renewal was asked with, and the certificate issued then is still the node's
   current one, unexpired, not retired, and names the node as the store does now: **200**
   with that same chain. No new certificate is issued. A renewal whose answer was lost, or
   two renewals that cross, therefore end with one certificate.
3. **Not due.** **429** (`Retry-After` = seconds until due, body `the node certificate is not
   due for renewal until <RFC 3339 UTC>`) while the presented certificate has more than half
   its lifetime left (notAfter − 3.5 days is still in the future), **unless** the request is
   non-strict (owner or tranche changed, §5.2), the certificate's single dNSName differs from
   the node's current FQDN (rename), or (v0.5.8) the presented certificate is not the node's
   current one or is retired. Clients and relays renew only below 3 days, on 409, or on a
   name change, so they never hit this in normal operation.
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
and zeropoint check time strictly). A coordinator MUST answer a repeated renewal with the
certificate it already issued (step 2) or otherwise keep the node's earlier certificate
usable until the new one has been used: v0.5.8+ clients rely on it when an answer is lost.

## 10. Backward compatibility

- Stores created before relays existed get the relay ticket key, relay tranche and relay
  intermediate at the next `hyperspace serve` start (`server/coord/relay.go:50-98`); stores
  without a route key get one (`server/coord/gate.go:31-46`). No existing certificate changes.
- A v0.1.x client already holds the same root, coordinator key and certificate profile; v0.2.0
  did not change any certificate profile or signing context. (A v0.1.x coordinator lacks the
  relay intermediate and ticket key; v0.2.0 relays and relay-aware clients need a v0.2.0
  coordinator.)
- **v0.2.x → v0.5.12 coordinator:** the root, its key, the coordinator identity key and every
  issued certificate are kept; roots stay without IP constraints (§3.1). New intermediates
  (from the next rotation on) exclude all IP addresses (§3.2). The mesh TLS certificate needs no
  stored state. Node rows gain `node_cert_not_after`, `service_certs` and `revoked_certs`
  (absent in old rows; see [13](13-coordinator-internals.md)). Leaf profiles (node, relay,
  service) are unchanged, so v0.2.x clients and relays keep working (over the public
  certificate, §5.1).
- **Current nodes and relays need a coordinator that serves the mesh TLS certificate** (§3.8,
  §5.1) and sends a fingerprint (§8.6): with a v0.2.x coordinator a v0.5.7+ client refuses to
  enroll, and an already enrolled one fails TLS verification on every request. They pin
  nothing new: the root and coordinator key they already hold from a v0.2.x enrollment are
  what they use, so updating them does not require re-enrollment.
- **v0.5.0–v0.5.7 → v0.5.12 coordinator:** no key, certificate profile or signing context
  changes. Node rows gain `prev_cert_*` and `node_certs` (absent in old rows: such a node has
  only its current certificate until its next renewal, which behaves as before), and the
  store gains the tables for kept renewal answers and tombstones, which a v0.5.7 coordinator
  refuses to open: rolling back means restoring a backup from before the upgrade
  ([13](13-coordinator-internals.md)). Backups are written as SSBK2 (§4).
- **v0.5.12 coordinator, older clients and relays:** leaf profiles are unchanged. TLS 1.3 is
  required (every upstream client and relay offers it). Clients older than v0.5.8 still stop
  syncing at the first 401, but the cases that produced one (a lost renewal answer, a crossed
  renewal, a restore) now answer 200 or 409 instead.
- **Older coordinator (v0.5.0–v0.5.7), v0.5.12 clients:** one acceptable serial per node and
  no grace for expired certificates, as in the v0.5.0 contract; the client rules of §5.2
  (save before use, one renewal at a time) are what keep a node from locking itself out
  there.

## 11. Open questions

1. The SKID method (truncated SHA-256) is Go ≥ 1.25 behavior; certificates already issued by an
   older coordinator build may carry SHA-1 SKIDs. Neither is checked by any verifier, so either
   is acceptable.
2. Whether a client that *always* sends its client certificate (e.g. non-Go TLS stacks) could
   lock itself out of enrollment after expiry: yes per §5.1; the client spec should mandate a
   certificate-free connection for enrollment.
3. Root expiry (2036 for current deployments) has no rollover procedure in v0.5.12. Because
   v0.5.12 also pins the root for coordinator TLS, a root rollover would now cut every node off
   from the coordinator, not only from relays.
4. The mesh TLS certificate is reissued with a new key at every coordinator start and is never
   revocable; a leaked in-memory key stays usable for up to 30 days against nodes that can be
   redirected to an attacker's address.
5. Clients do not verify `EnrollResult.cert_chain` against `EnrollResult.root_ca` at enrollment
   (§3 of [00](00-overview.md)); the fingerprint covers the root and key but not the chain.
   Since v0.5.8 they do check that the leaf is for their own identity key (§3.4).
6. The 30-day renewal grace and the adoption of certificates after a restore are coordinator
   policy constants (`model.RenewGrace`, `restoreAdoptFor`); nothing tells a client their
   values, and a client needs none of them: it presents what it has and follows 409/401.
