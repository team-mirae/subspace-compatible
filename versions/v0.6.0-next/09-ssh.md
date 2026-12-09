<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 09. Safe SSH: SSH CAs, certificates, managed sshd, touch approval

Release: **v0.6.0-next** (upstream commit `fded081`, branch `next`, no tag). Citations are `path:LINE`
relative to commit `fded081` (branch `next`).

This document covers:

- the per-tranche SSH user and host CAs,
- the exact OpenSSH certificate profiles the coordinator (`master`) issues, including the binding of user
  certificates to their target and source (§3.1–§3.2),
- the two node endpoints `POST /api/v1/node/ssh-cert` and `POST /api/v1/node/ssh-host-cert`, who may get a
  certificate (the superadmin rule, gate nodes, §4.1.1), the HTTP 428 touch-approval flow and the 10-minute
  touch window (§4.2),
- the daemon's managed `sshd`, and its upkeep of a system sshd configured by `setup-host` (§5.6.1),
- the client `subspace ssh` flow, `subspace ssh setup-host` and `subspace evict-ssh`,
- what v0.6.0-next does not share with v0.5.x (§8).

Changes from v0.5.12 to v0.6.0-next in this chapter (v0.5.13 and v0.5.14 were released without a contract):

- **Superadmin rule (v0.6.0-next):** a node in a level-0, non-exposed, non-gate tranche whose owner is an active
  `superadmin` reaches tcp/22 on every node and gets a certificate for **any** login, with forwarding and
  **without a touch**, whatever the policy and the tranche ceiling say (§4.1.1). Roles are now `superadmin`,
  `admin`, `user`, `service`; `member` is gone.
- **Gate nodes get no user certificates (v0.5.13):** `ssh-cert` refuses a caller in a gate tranche before any
  other check, and gate routes no longer count toward SSH access (§4.1.1).
- **Managed sshd guard on macOS too (v0.5.14):** the managed sshd is not started, and a running one is stopped,
  while the mesh address is reachable from other interfaces on macOS as on Linux; the node's root can accept
  that with `subspace ssh server unguarded` (state `ssh_server_unguarded`); the guard is re-read every 5 s
  (§5.1).
- **System sshd upkeep (v0.5.13):** the daemon keeps a `setup-host` drop-in bound to the node's current name and
  tranche CA, renews its host certificate, and never points a `--mesh-only` sshd at an address the host lacks
  (§5.6.1).
- Names: the coordinator binary is `master` (mesh TLS name `master.<mesh_domain>`, 03); the gate is `midway`.
  The JSON of the two SSH endpoints did not change (one new 403 text, §4.1). The SSH CAs are still **Ed25519**.

Related documents:

- How `tcp/22` grants map onto the managed sshd port, and how peers learn `ssh_port`: `04-netmap-and-policy.md`.
- The policy rules (`ssh_as`, `require_touch`, `ssh_forwarding`): `04-netmap-and-policy.md`.
- Web sign-in and sessions: `02-enrollment-and-web.md`.
- The node API transport (mesh TLS name, per-node rate limits): `03-node-api.md`.
- The daemon socket framing and authorization: `12-local-interfaces.md`.

---

## 1. SSH certificate authorities

### 1.1 Inventory (normative)

Every tranche has **two** SSH CA keys, and both are **Ed25519**:

| Purpose string (key record) | Lookup kind | Signs |
|---|---|---|
| `ssh-user-ca` | `"user"` | user certificates for logins **to** nodes in this tranche |
| `ssh-host-ca` | `"host"` | host certificates for the sshd of nodes **in** this tranche |

Source: `master/ca/ca.go:53-54`, `master/ca/ca.go:441-447`.

- The coordinator MUST create both keys in the same store commit that creates the tranche, alongside the
  tranche's X.509 intermediate (`master/coord/coord.go:295-342`).
- The keys are sealed with the KEK like every other CA key: the sealed value is the 32-byte Ed25519 seed
  (`master/ca/ca.go:265-273`, `master/ca/ca.go:102-113`, `master/ca/ca.go:413-420`); see `01-pki.md`.
- A coordinator MUST NOT share an SSH CA key between tranches. A certificate from one tranche's CA is useless on
  another tranche's nodes, because each node trusts only its own tranche's user CA (spec §3c, §7).
- The built-in relay tranche has **no** SSH CAs. It is created by `master/coord/relay.go:81`, not by `AddTranche`
  (`core/model/model.go:292-297`). See `08-relay-coordinator.md`.
- A gate tranche (`Gate`, the tranche of `midway` nodes) is created by `AddTranche` like any other and has both
  CAs (`master/coord/coord.go:305-322`), but its nodes never get a user certificate (§4.1.1).
- The CA keys of the v0.5.x network are not carried over: a v0.6.0-next coordinator creates fresh ones with each
  tranche (§8).

**Interop note:** a tranche's user CA alone does not let a certificate log in to every node of the tranche:
every subspace sshd also requires the target-bound principal (§3.1.1), and the coordinator issues no
certificate without it. Trusting a tranche's user CA is still the root of SSH trust on a
node, which is why the daemon lets only root choose the coordinator (12 §12.2.4).

### 1.2 CA key format

Only Ed25519 CA keys are supported, both for signing and for parsing (`core/sshcert/cert.go:7`,
`core/sshcert/cert.go:419-422`). A CA public key is rendered in the standard OpenSSH one-line form:

```
ssh-ed25519 <base64(key blob)>[ <comment>]
```

- The base64 is standard base64 with padding (`core/sshcert/key.go:28`, `core/sshcert/key.go:143-152`).
- The key blob is `string "ssh-ed25519" || string pk(32)`, using RFC 4251 `string` encoding (uint32 big-endian
  length, then bytes) (`core/sshcert/wire.go`).

---

## 2. Certificate wire format (normative)

Certificates are OpenSSH certificates as defined in OpenSSH `PROTOCOL.certkeys`. The encoder is
`core/sshcert/cert.go:207-317`.

### 2.1 Supported types

| Subject key | Certificate type name |
|---|---|
| Ed25519 (`ssh-ed25519`) | `ssh-ed25519-cert-v01@openssh.com` |
| ECDSA P-256 (`ecdsa-sha2-nistp256`) | `ecdsa-sha2-nistp256-cert-v01@openssh.com` |

Source: `core/sshcert/key.go:18-23`.

- The coordinator MUST reject any other subject key type. `ParseAuthorizedKey` fails, and the endpoint returns
  HTTP 400.
- The signature is always `ssh-ed25519` (64-byte raw signature).

### 2.2 Blob layout

All integers are big-endian. `string` means a uint32 length followed by that many bytes.

| # | Field | Encoding | Value issued |
|---|---|---|---|
| 1 | type name | string | from §2.1 |
| 2 | nonce | string | 32 random bytes (parsers accept ≥ 16) |
| 3 | public key fields | Ed25519: `string pk(32)`; P-256: `string "nistp256"`, `string Q` (65-byte uncompressed point) | subject key |
| 4 | serial | uint64 | random (8 bytes from CSPRNG) |
| 5 | type | uint32 | 1 = user, 2 = host |
| 6 | key id | string | see §3 |
| 7 | valid principals | string containing a sequence of `string`s | see §3 |
| 8 | valid after | uint64 (Unix seconds) | |
| 9 | valid before | uint64 (Unix seconds) | |
| 10 | critical options | string containing (name, data) pairs | see §2.3 |
| 11 | extensions | string containing (name, data) pairs | see §2.3 |
| 12 | reserved | string | empty |
| 13 | signature key | string(CA key blob) | Ed25519 CA public key |
| 14 | signature | string(`string "ssh-ed25519"`, `string sig(64)`) | Ed25519 over fields 1–13 |

The signed message is the exact encoding of fields 1–13 (`core/sshcert/cert.go:207-243`).

### 2.3 Options and extensions

- Names are written in **ascending byte order**. Each name appears at most once.
- A flag option (empty value) is encoded with empty `data`.
- A non-empty value is encoded as `data = string(value)`, a nested string. The `source-address` critical option
  (§3.1.2) is such a value.

Source: `core/sshcert/cert.go:146-165`.

Byte order puts the upper-case `X` first, so a forwarding certificate's extensions are encoded in the order
`permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-pty`.

The parser is canonical and rejects:

- unsorted or duplicate names,
- an empty name,
- a nested empty value,
- trailing bytes,
- a nonce shorter than 16 bytes,
- an empty principal,
- a CA that is not Ed25519.

Source: `core/sshcert/cert.go:167-205`, `core/sshcert/cert.go:330-440`.

### 2.4 Text form

The `certificate` fields in the JSON responses below carry the one-line form:

```
<type name> <base64(blob)>
```

- The base64 is standard with padding.
- There is no comment and no trailing newline; the server applies `strings.TrimSpace` (`master/coord/ssh.go:371`,
  `master/coord/ssh.go:491`).
- Clients write the line plus `"\n"` to a `*-cert.pub` file.

---

## 3. Certificate profiles (normative)

### 3.1 User certificate (issued by `ssh-cert`)

Source: `master/coord/ssh.go:319-344`.

| Field | Value |
|---|---|
| CA | the **target** node's tranche `ssh-user-ca` |
| Subject key | the caller's ephemeral key from `public_key` |
| Type | 1 (user) |
| Serial | uniformly random uint64 |
| Key ID | `user=<owner username> node=<source node name> tranche=<target tranche name> target=<target node name> req=<reqID>`, followed for a certificate that needed a touch by ` cred=<credential id>` (the security key whose touch approved it) and, when a touch window covered it, ` window=1` (`sshUserKeyID`, `master/coord/ssh.go:379-392`). A certificate issued under the superadmin rule (§4.1.1) needs no touch and has neither. |
| Principals | exactly one: `<principal>@<target FQDN>` (§3.1.1). Never the plain `<principal>` |
| Valid after | `now − 60 s` (Unix seconds, truncated) |
| Valid before | `now + 300 s` (`SSHUserCertLifetime = 5 min`, `master/coord/ssh.go:31`) |
| Critical options | exactly one: `source-address` = the **source** node's mesh addresses (§3.1.2) |
| Extensions | `permit-pty` only; or `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding` when policy grants forwarding for the principal (§3.1.3). All are flags with empty values. Never `permit-user-rc`. |
| Reserved | empty |

In the key ID:

- `<reqID>` is 12 random bytes, base64url without padding (16 chars).
- `<owner username>` is the source node's owner.
- The same `reqID` is the audit row ID (`master/coord/ssh.go:320`, `master/coord/ssh.go:360-361`).

The key ID is free text to sshd (it is logged with each login); nothing parses it.

#### 3.1.1 Principal binding (target)

A coordinator MUST issue the target-bound principal `<login>@<target FQDN>` (`core/sshcert/cert.go:122-129`),
where `<target FQDN>` is `<node name>.<tranche name>.<mesh_domain>` (`master/coord/netmap.go:35-37`) and
`<login>` is the request's `principal`, and it MUST NOT put any other principal in a user
certificate: `ValidPrincipals` is exactly `[<login>@<target FQDN>]` for every target, whatever its version and
whatever it reported (`master/coord/ssh.go:323-327`, `master/coord/ssh.go:335`). Every subspace sshd
accepts a login `L` only with the principal `L@<its own FQDN>` (§5.4, §5.6), so a certificate issued for one node
is refused by every other node of the tranche. This holds for the superadmin rule too (§4.1.1): "any login"
means any `principal` the caller asks for, each certificate still bound to one login on one target.

`<login>` MUST be a login name (`core/validate/validate.go:65-82`): 1 to 32 bytes, each one of
`A-Z a-z 0-9 . _ -`, the first not `-`. The coordinator refuses any other `principal` with 400 before it looks at
policy (`master/coord/ssh.go:215-220`), and policy validation refuses such a value in `ssh_as`
(`rule N ssh_as: login name "<x>": …`, `core/policy/policy.go:77-81`; 04 §2.2). A login containing `@`, a space or a
control character could otherwise be read as another login on another host.

No certificate carries the plain `<login>`, whatever the target looks like. The coordinator stores the
target's `client_version` from its sync (`master/coord/nodeapi.go:379-381`), but nothing reads it for SSH, and it
does not keep `ssh_host_legacy` at all.

**Interop note:** an sshd that matches the plain login refuses every certificate: a system sshd whose drop-in
has no `AuthorizedPrincipalsCommand` (§5.6) must have `setup-host` re-run. A coordinator that adds the plain
login is not compatible with this contract: it opens every such host of the tranche to any certificate for that
login.

#### 3.1.2 `source-address` (source)

The value is the source node's mesh IPv4 and then its mesh IPv6, each only if valid, as a single-address prefix
(`/32`, `/128`), joined with `,` and no spaces, e.g. `10.96.0.5/32` (`sourceAddress`,
`master/coord/ssh.go:426-439`). OpenSSH sshd refuses the certificate from any other client address, so a
certificate can only be used over the mesh from the node that requested it.

- If the source node has no mesh address, the coordinator MUST NOT issue a certificate; it answers 409
  `calling node has no mesh address` (`master/coord/ssh.go:341-344`).
- `source-address` is a critical option: an sshd that does not understand it must refuse the certificate. OpenSSH
  has supported it since certificates were introduced.

#### 3.1.3 Extensions (forwarding)

`DefaultUserExtensions` is `{permit-pty}`; `ForwardingExtensions` adds `permit-agent-forwarding`,
`permit-port-forwarding` and `permit-X11-forwarding` (`core/sshcert/cert.go:104-120`). The coordinator uses the
forwarding set when `SSHGrant.AllowsForwarding(principal)` holds (`core/policy/policy.go:464-467`,
`master/coord/ssh.go:328-331`): the requested `principal` is in `SSHGrant.Forwarding`, which holds the principals
listed in `ssh_as` of any matching rule (the same rules that grant principals) that also has
`ssh_forwarding: true` (`core/policy/policy.go:503-522`), or `Forwarding` holds `"*"` (`AnyPrincipal`), which only
the superadmin rule sets (§4.1.1). A rule with `ssh_forwarding` and no `ssh_as` fails policy validation
(`rule N: ssh_forwarding needs ssh_as`, `core/policy/policy.go:74-76`).

**Interop note:** agent, X11 and port forwarding work only where policy sets `ssh_forwarding` or the superadmin
rule applies, and `~/.ssh/rc` is never run. Forwarding is not part of what a touch approves or of the touch
window's key (§4.2): it is read from policy at each issue.

### 3.2 Host certificate (issued by `ssh-host-cert`)

Source: `master/coord/ssh.go:476-491`.

| Field | Value |
|---|---|
| CA | the **caller's** tranche `ssh-host-ca` |
| Subject key | the caller's sshd host key from `public_key` |
| Type | 2 (host) |
| Serial | random uint64 |
| Key ID | `host=<fqdn>` |
| Principals | `[<fqdn>, <mesh IPv4 text form>]`, in that order |
| Valid after | `now − 60 s` |
| Valid before | `now + 30 days` (`SSHHostCertLifetime = 720 h`, `master/coord/ssh.go:32`) |
| Critical options | none (signing refuses critical options on host certificates, `core/sshcert/cert.go:272-274`) |
| Extensions | none |

`<fqdn>` is `<node name>.<tranche name>.<mesh_domain>` (`master/coord/netmap.go:35-37`). The response
also returns it as `fqdn` (§4.3): it is the name the node's user certificates are bound to.

**Interop note:** `subspace ssh` connects to the mesh IP with `HostKeyAlias=<fqdn>`, so OpenSSH checks the host
certificate's principals against the FQDN. A host certificate MUST therefore list the FQDN as a principal.

### 3.3 Signing preconditions

Any signer of either certificate type MUST refuse to sign a certificate that has:

- no principals (OpenSSH reads an empty list as "any principal"),
- an empty principal,
- `ValidAfter ≥ ValidBefore`,
- a type other than 1 or 2,
- critical options, if it is a host certificate.

Source: `core/sshcert/cert.go:249-289`.

### 3.4 Companion lines

| Line | Format | Source |
|---|---|---|
| known_hosts CA line (`known_hosts` in the `ssh-cert` response) | `@cert-authority *.<target tranche>.<mesh_domain>,<target mesh IPv4> ssh-ed25519 <base64>` (no comment) | `master/coord/ssh.go:350-352`, `core/sshcert/privkey.go:166-175` |
| TrustedUserCAKeys line (`user_ca` in the `ssh-host-cert` response) | `ssh-ed25519 <base64> subspace <tranche name> user CA` | `master/coord/ssh.go:488`, `core/sshcert/privkey.go:179-181` |

Example:

```
@cert-authority *.cloud.mesh.example.net,10.97.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... subspace cloud user CA
```

### 3.5 Verification semantics (informative)

`Certificate.Verify` (`core/sshcert/cert.go:442-493`) mirrors OpenSSH: a certificate is valid when
`ValidAfter ≤ now < ValidBefore`. It rejects:

- a certificate whose principal is not an exact match,
- unknown critical options (it knows only `force-command`, `source-address` and `verify-required`,
  `core/sshcert/cert.go:71-78`); it does not evaluate their values,
- critical options on a host certificate,
- a certificate signed by its own subject key.

At login time, OpenSSH `sshd` does the actual check, including `source-address` and the principal binding.

---

## 4. Endpoints

Both endpoints are on the coordinator's node API and use the common rules in `03-node-api.md`:

- mTLS with the node certificate (clients reach the coordinator under its mesh TLS name, see 03),
- a per-node rate limit, checked after node authentication and before the handler: `ssh-cert` allows a burst of
  30 calls and then one more every 2 s; `ssh-host-cert` a burst of 10 and then one more every 10 min. Over the
  limit the coordinator answers **429** `{"error":"too many requests; try again in <N>s"}` with a
  `Retry-After: <N>` header (`master/coord/limits.go:42-51`, `master/coord/limits.go:236-244`,
  `master/coord/nodeapi.go:39-40`, `master/coord/nodeapi.go:154-160`). The limits are kept in memory and reset on
  restart,
- JSON bodies of at most 1 MiB, which must arrive within 15 s of the handler starting to read
  them; a body that is late or cut short is answered like any body that does not parse, 400 `malformed request`
  (`master/coord/nodeapi.go:57-89`; 03 §3),
- unknown fields ignored (`encoding/json` without `DisallowUnknownFields`),
- errors returned as `{"error":"<text>"}`.

Source: `master/coord/nodeapi.go:29-55`, `master/coord/nodeapi.go:154-160`, `master/coord/renew.go:219-268`.

### 4.1 `POST /api/v1/node/ssh-cert`

**Authentication:** the node certificate (`nodeAuth`). The caller is the **source** node.

**Request: `SSHCertRequest`** (`core/api/api.go:641-652`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `target` | string | yes | Target node: the node name, the FQDN, or the mesh IPv4 in text form. Matching is case-insensitive and one trailing `.` is removed. |
| `principal` | string | yes | Login name to certify. MUST be a login name as in §3.1.1 |
| `public_key` | string | yes | Ephemeral public key as one authorized_keys line (`ssh-ed25519 AAAA… [comment]`). Ed25519 or P-256. |
| `approval` | string | omitempty | Approval ID from an earlier 428 response. A client MUST leave it out of the first request for a login: only a request without it can be served from the touch window (§4.2) |
| `window_token` | string | omitempty | The `window_token` an earlier touched certificate for this same login returned (§4.2.2). Without it the coordinator asks for a touch for every certificate that needs one. |

Target resolution (`master/coord/ssh.go:184-193`):

- The coordinator looks among **all** nodes for one where any of these holds:
  - `name == target`,
  - `fqdn == target`,
  - `mesh_ip4 == target` (when `target` parses as an IP address).
- Node names are globally unique (`master/db/db.go:415-416`), and so are FQDNs and mesh addresses; the order in
  which nodes are compared is not defined.
- A node that is found but that the caller is not shown in its map (policy grants nothing
  between the two, in either direction) is treated exactly as a node that does not exist
  (`master/coord/ssh.go:239-246`). A coordinator MUST give the same status and body in both cases, so that a node
  can't learn the tranche, level or status of nodes it can't see by asking for certificates by name or by
  sweeping mesh addresses. (A source under the superadmin rule is granted tcp/22 on every node, so every node is
  visible to it, §4.1.1.)

**Response: `SSHCertResponse`** (`core/api/api.go:654-669`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `certificate` | string | omitempty | Certificate line (§2.4) |
| `known_hosts` | string | omitempty | `@cert-authority` line (§3.4) |
| `fqdn` | string | omitempty | Target FQDN |
| `address` | string | omitempty | Target mesh IPv4 text |
| `port` | uint16 | omitempty | Target's managed sshd port as last reported on sync. 0 or absent means use 22 (the system sshd). |
| `valid_before` | time | omitzero, RFC 3339 with nanoseconds | `now + 5 min` (not truncated to seconds, unlike the certificate) |
| `approve_url` | string | omitempty | Touch-approval page (428 only) |
| `approval` | string | omitempty | Approval ID (428 only) |
| `window_token` | string | omitempty | Only with a certificate that a touch approved (not with one a window covered): 32 random bytes, base64url without padding (43 chars). Presented again in `window_token`, it covers the same login without a touch until 10 minutes after the touch (§4.2.2). A bearer secret: whoever holds it can use the window. |

The `port` value comes from the coordinator's **in-memory** sync state for the target (`master/coord/ssh.go:322`,
`master/coord/ssh.go:373-375`). After a coordinator restart it is 0 until the target syncs again.

**Processing order** (`master/coord/ssh.go:199-377`):

1. The coordinator checks that the caller's certificate identity strictly matches the store.
2. It parses the body and the `public_key`.
3. It checks that `principal` is a login name (§3.1.1).
4. It runs policy checks: the source node exists, the source is **not in a gate tranche** (§4.1.1), the target
   is found and visible to the caller, and `SSHAccess(src, dst)` succeeds. That check requires the flow
   `src → dst tcp/22` to be allowed with gate routes not counted, and at least one `ssh_as` grant, unless the
   superadmin rule applies (`core/policy/policy.go:486-527`, §4.1.1).
5. It checks that the grant allows `principal` (`SSHGrant.Allows`, `core/policy/policy.go:459-462`): `principal`
   is in the granted list, or the list is `["*"]` (superadmin rule).
6. If touch is required: the touch window (only with `window_token` and no `approval`), then the approval; an
   approved request whose approving key may no longer approve gets 403 (§4.2).
7. It computes the principal (§3.1.1), the extensions (§3.1.3) and `source-address` (§3.1.2). With no source
   mesh address it answers 409.
8. It signs, records the issuance (§4.4) and returns 200.

The policy checks are re-run on **every** call, including each poll of a pending approval. The rate limit counts
every call too, polls included.

**Statuses**

| Status | Body | When |
|---|---|---|
| 200 | `SSHCertResponse` with `certificate`, `known_hosts`, `fqdn`, `address`, `valid_before`, and `port` if known | issued |
| 400 | `{"error":"malformed request"}` | body is not JSON for the struct |
| 400 | `{"error":"bad SSH public key"}` | `public_key` unparseable or unsupported type |
| 400 | `{"error":"login name \"<p>\": must be 1-32 characters"}` or `{"error":"login name \"<p>\": only letters, digits, '.', '_' and '-' (not first) are allowed"}` | `principal` is not a login name (`<p>` is Go `%q` of the value) |
| 401 | `{"error":"node certificate required"}`, `"node certificate not valid"` or `"node certificate revoked or node deleted"` | `nodeAuth` |
| 403 | `{"error":"node not found"}` | source row vanished |
| 403 | `{"error":"gate nodes get no SSH certificates"}` | the source is in a gate tranche (checked before the target is looked up, §4.1.1) |
| 403 | `{"error":"no node \"<target>\" that this node can reach"}` | target not found, or found but with no grant between it and the caller in either direction (`<target>` is Go `%q` of the request's `target` as sent) |
| 403 | `{"error":"<policy reason>"}` | the target is visible but the flow check for tcp/22 is denied (the text comes from the policy engine) |
| 403 | `{"error":"no policy rule grants an SSH principal on this node"}` | no `ssh_as` grant |
| 403 | `{"error":"you may log in to <target node name> as <p1>, <p2> only"}` | principal not granted (list sorted) |
| 403 | `{"error":"the key that approved this login may no longer approve it; ask again"}` | the request was approved, but at issue the approving key is no longer an active, unflagged key of the source node's active owner, or it is a classical key and the classical cutoff has passed (§4.2). The approval is spent; the next request without `approval` starts a new one |
| 409 | `{"error":"node identity changed; renew first"}` | owner or tranche in the certificate ≠ store (`strict` false) |
| 409 | `{"error":"calling node has no mesh address"}` | the source has neither a mesh IPv4 nor a mesh IPv6 |
| 428 | `{"approve_url":"<origin>/ssh-approve?id=<id>","approval":"<id>"}` | touch required, not yet approved, and not covered by the touch window |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After` | per-node rate limit |
| 500 | `{"error":"no SSH user CA for the target tranche"}` or a signing error | |

Example 200:

```json
{"certificate":"ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t...",
 "known_hosts":"@cert-authority *.cloud.mesh.example.net,10.97.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...",
 "fqdn":"vps.cloud.mesh.example.net","address":"10.97.0.7","port":41822,
 "valid_before":"2026-11-21T09:15:03.123456789Z"}
```

Its certificate has the principals `["ec2-user@vps.cloud.mesh.example.net"]`, the critical options
`{"source-address":"10.96.0.5/32"}` and the extensions `{"permit-pty":""}`.

`<origin>` is `https://<control_host>`.

#### 4.1.1 Who may get a certificate: the superadmin rule and gate nodes (normative)

**Superadmin rule (new in v0.6.0-next).** A source node is a *superadmin's own device* when its tranche has
level 0 and is neither `exposed` nor a gate tranche, and its owner is an active user whose role is `superadmin`
(`superadminSSH`, `core/policy/policy.go:360-372`). For such a source a coordinator MUST:

- allow `src → dst tcp/22` for every target, past the tranche ceiling and the owner's scope, unless the source
  is restricted (`restrict_scope`) away from the target; the decision's reason is `superadmins reach every
  node's SSH` (`core/policy/policy.go:429-431`). The inactive, same-node and relay checks still come first, so a
  relay is never a target;
- add tcp/22 to the source's grants toward every node (`core/policy/policy.go:380-389`), which makes every node
  visible to it (§4.1) and puts tcp/22 (and the managed sshd port, 04) in its peers' inbound filters;
- return the grant `{Principals: ["*"], Forwarding: ["*"], Touch: false}` from `SSHAccess`
  (`core/policy/policy.go:499-502`), where `"*"` is `AnyPrincipal` (`core/policy/policy.go:456-467`): **any**
  login name, the forwarding extensions (§3.1.3) and **no touch**, also when the target's tranche is `exposed`
  and whatever `require_touch` rules match. No policy rule is read for such a source.

The certificate is otherwise as in §3.1: one principal `<login>@<target FQDN>`, `source-address` the source's
mesh addresses, a key ID without `cred=`. A superadmin's node in a cloud, edge or other level ≥ 1 or exposed
tranche gets no such grant and is subject to policy like any other node. Roles are `superadmin`, `admin`,
`user` and `service` (`core/model/model.go:31-38`); only `superadmin` has this rule.

**Gate nodes (v0.5.13).** A node in a gate tranche (the `midway` gate's nodes, 11) is an HTTP client on its
routed ports and nothing more. A coordinator MUST refuse it a user certificate: `ssh-cert` answers 403 `gate
nodes get no SSH certificates` before it looks up the target (`master/coord/ssh.go:232-238`), and `SSHAccess`
refuses such a source too (`node "<name>" is in a gate tranche; gate nodes get no SSH access`,
`core/policy/policy.go:493-495`). For SSH, gate routes do not lift the tranche ceiling or count as an owner
grant (`check` with routes left out, `core/policy/policy.go:413-454`, `core/policy/policy.go:496`), and `master
route add` refuses a route to port 22 (`routes carry HTTP, not SSH`, `master/hostctl/commands.go:715`). A gate
node may still get a **host** certificate for its own sshd (§4.3 has no gate check).

**Service accounts.** A node owned by a `service` account (which never signs in,
`master/identity/identity.go:29`) gets certificates where policy grants them without a touch; a touch can never
be approved for it, because only the source node's owner can approve (§4.2.1).

### 4.2 Touch approval (HTTP 428 flow) (normative)

Touch is required when either of these holds (`core/policy/policy.go:503-520`):

- any matching policy rule with `ssh_as` has `require_touch`,
- the **target's tranche is `exposed`** (this is always the case for `exposed` tranches; gate tranches are
  always exposed).

The superadmin rule (§4.1.1) overrides both: its grant never requires a touch.

Coordinator state is **in memory** only (`master/coord/ssh.go:54-77`); a coordinator restart drops all of it:

- pending approvals: `approval id → {src node, dst node, principal, owner user, expires, approved, approvedBy}`,
- touch windows (§4.2.2): `SHA-256(window token) → {src node, dst node, principal, approvedBy, until}`.

| Constant | Value |
|---|---|
| `sshTouchTTL` | 3 min from creation (`master/coord/ssh.go:33`) |
| `sshTouchWindow` | 10 min after the touch (the approval), not sliding (`master/coord/ssh.go:34-39`) |
| `maxSSHTouchesPerNode` | 16 pending entries per source node (`master/coord/ssh.go:40-43`) |
| `maxSSHWindowsPerNode` | 16 open windows per source node; opening a 17th ends the one that ends first (`master/coord/ssh.go:40-43`) |
| Approval ID | 12 random bytes, base64url without padding (16 chars) (`master/coord/ssh.go:172-176`) |

Coordinator behavior on an `ssh-cert` call when touch is required (`master/coord/ssh.go:261-313`):

0. If the request has **no** `approval` (absent or empty), carries a
   `window_token`, and the window of that token covers this login (§4.2.2), the coordinator issues the
   certificate without a 428. A request that carries an `approval` never uses a window; one without
   `window_token` never does either.
1. Otherwise the ID in `approval` is **valid** if all of these hold:
   - it exists,
   - its src, dst and principal equal this request's,
   - `now < expires`.
2. If it is valid **and approved**: the coordinator deletes it (single use). It then checks
   the approving key again (`approverUsable`, `master/coord/ssh.go:81-104`): the key MUST still be an active,
   unflagged key of the source node's owner, that owner an active user, and the key post-quantum or the
   classical cutoff not yet passed; otherwise 403 (§4.1) and no window. It opens a touch window for
   this login (§4.2.2), issues the certificate and returns the window's token in `window_token`. The audit actor
   is the approver: the user and the security key that signed the approval, with its auth class (§4.2.1). If the
   approver has a credential ID, the coordinator also sets the source node's `LastCredentialID` and
   `LastCredentialAt` (`master/coord/ssh.go:353-370`).
3. If it is valid but **not approved**: the coordinator returns 428 with the **same** ID.
4. If it is invalid, missing or expired: the coordinator purges every expired entry and counts this source
   node's unexpired entries. If there are 16 or more, it deletes the one that expires first (the oldest). It then
   creates a fresh entry with a new ID, `expires = now + 3 min`, and owner = the source node's owner, and returns
   428 with the new ID.

**Interop note:** with the per-node bound, a node that starts more than 16 approvals within 3 minutes silently
drops its oldest pending ones; a later poll with a dropped ID gets a fresh ID (step 4), and the user must approve
again.

#### 4.2.1 Approving (web)

Source: `master/web/web.go:884-966`, `master/coord/ssh.go:500-585`, `master/auth/bound.go:16-80`.

An approval is a WebAuthn assertion over a challenge the coordinator made for that one
pending request. A coordinator MUST NOT accept a signed-in session, however recent, as an approval, and MUST NOT
accept an assertion made for a sign-in or for another request. (Since v0.5.14 the same *bound ceremony* also
approves adding and removing a security key and approving an enrollment, with their own purposes and bindings;
see 02. Nothing about the SSH approval itself changed.)

- `GET /ssh-approve?id=<id>`:
  - Without a web session: 303 to `/?next=` + url.QueryEscape(`/ssh-approve?id=<id>`). `/ssh-approve` is one of
    the pages sign-in may return to (`master/web/web.go:207-226`; see `02-enrollment-and-web.md`).
  - With a session: it looks up the entry. The entry must exist, have owner == session user, not be expired and not
    be already approved. If so, it renders the approval page (source name, target name, principal, expiry), 200.
    Otherwise it renders the error page with 404.
- `POST /api/ssh/approve/begin` with body `{"id":"<id>"}` starts the ceremony. It answers
  200 `{"ceremony":"<ceremony id>","publicKey":<request options>}`: WebAuthn request options as for a sign-in
  (02), with `allowCredentials` listing the session user's keys and a `challenge` that commits to the request:

  ```
  binding   = for each of (approval id, source node ID, target node ID, principal):
                  uint32 big-endian length || bytes
  challenge = SHA-256( "subspace bound ceremony v1" || 0x00
                       || len32("ssh-approve") || "ssh-approve"
                       || len32(binding) || binding
                       || len32(nonce) || nonce )          nonce: 32 random bytes
  ```

  (`master/coord/ssh.go:519-534`, `master/auth/bound.go:23-31`). The browser only signs the challenge it is
  given; the construction matters to a coordinator, which MUST make the challenge unpredictable and tie the
  ceremony to exactly one pending request (its ID, source, target and principal) and to the session's user.
- `POST /api/ssh/approve` with body `{"id":"<id>","ceremony":"<ceremony id>","credential":<assertion>}`, the
  assertion encoded as for `/api/login/finish` (02). The coordinator:
  1. looks up the pending request `id` (owner == session user, not expired);
  2. takes the ceremony, which is spent whatever the outcome, and which must be an `ssh-approve` ceremony not
     older than 5 min (`ChallengeTTL`, `master/auth/auth.go:32`), started by this session's user for the same
     binding;
  3. verifies the assertion against the ceremony's challenge like a sign-in assertion (02): by an active key of
     that active user, not flagged, post-quantum once the classical sunset has passed, signature counter
     checked, counted against the user's limit on key uses; it commits the key's new counter with the audit
     action `auth.ssh-approve`;
  4. marks the request approved by that user and key, if it is still pending and unexpired.
- Both calls go through the web API wrapper: `Origin` MUST equal the coordinator origin and `Content-Type` MUST
  start with `application/json`, else 403 (02). Both need a web session (any age) and count against the
  session user's request limit (burst 60, then one per second, `master/web/web.go:83-84`, `master/web/web.go:117-123`).
- Responses of the two calls:

  | Status | Body | When |
  |---|---|---|
  | 200 | `{"ceremony":…,"publicKey":…}` (begin), `{"ok":true}` (approve) | started; approved |
  | 401 | `{"error":"not signed in"}` | no web session |
  | 429 | `{"error":"too many requests; wait a moment and try again"}` | the user's request limit |
  | 400 | `{"error":"malformed JSON"}` | body is not JSON |
  | 400 | `{"error":"unknown or expired SSH approval"}` | unknown or expired entry, or owner ≠ user (also when the entry expired or was replaced while the assertion was verified) |
  | 400 | `{"error":"this page is out of date; reload it and approve again"}` | approve without `ceremony` (a page of the old one-step flow) |
  | 400 | `{"error":"the request expired; please try again"}` | approve: ceremony unknown, expired, already used or of another kind |
  | 400 | `{"error":"this approval was made for another request; start it again"}` | approve: the ceremony was started by another user or for another request |
  | 400 | `{"error":"bad request"}` | approve: the assertion is not well-formed |
  | 403 | `{"error":"sign-in failed"}`, the flagged-key text or the classical-sunset text (02) | approve: the assertion does not verify, or its key may not be used |
  | 429 | `{"error":"too many sign-in attempts are in progress; wait a minute and try again"}` (begin), `{"error":"too many sign-ins and approvals in a short time; wait a minute and try again"}` (approve) | the sign-in service's caps on pending ceremonies and on key uses (02) |

  - Approving an already approved, unexpired entry (with a new ceremony) succeeds again.
- The page script (`master/web/static/app.js:248-265`) calls `/api/ssh/approve/begin`, then
  `navigator.credentials.get` with the returned options, then `/api/ssh/approve`. It does not sign in.
  The approval page (`master/web/templates/ssh.html`) describes the window: it ends 10 minutes after the touch,
  does not slide, and covers only the same local user on the same device, target and login (§4.2.2).
- The coordinator records when a request was approved (`approvedAt`, `master/coord/ssh.go:583`); the window
  opened on it runs from that instant (§4.2.2).

**Interop note:** a `POST /api/ssh/approve` without `ceremony` (a client of the old one-step flow) is refused. A
third-party approval UI MUST use the two-step flow.

#### 4.2.2 Touch window

Source: `master/coord/ssh.go:34-43`, `master/coord/ssh.go:62-170`, `master/coord/ssh.go:261-289`,
`core/api/api.go:642-669`; client side `client/daemon/sshwindow.go`.

One touch covers later certificates for **the same login** (the same source node by node ID, the same target node
by node ID, the same `principal`) **for the holder of the window token** the touched certificate came with. The
requesting key, the options and whether policy grants forwarding are not part of it.

- **Opened** when a certificate is issued on an approved request (step 2 above), with the approver (user, key,
  auth class) of that touch: the coordinator draws a token of 32 random bytes, keeps its SHA-256 with
  `until = approved_at + 10 min` (the instant the touch was approved; `now` if that is unknown or in the future),
  and returns the token in that response's `window_token`. Each touch opens a window of its own; a source node
  has at most 16 open, and opening another ends the one that ends first.
- **Used** by an `ssh-cert` call that requires touch, carries no `approval` and carries the token in
  `window_token` (step 0), when the token's window is for exactly this source node, target node and principal.
  All checks before the touch step run first, on every call: the node certificate, the rate limit, the login
  name, visibility, policy and the granted principals (§4.1). Using a window does **not** extend it, and the
  response to a windowed certificate carries no new token.
- **Ended** when `now ≥ until`: 10 minutes after the touch, however often it was used. It is also ended, at the
  next use, when the approving key is no longer an active, unflagged key of the source node's owner, that user
  is no longer active, or the key is classical and the classical cutoff has passed (`approverUsable`). A window whose approver
  is not the source node's current owner, or has no key recorded, covers nothing. A coordinator restart ends
  every window. There is no revocation call.
- A certificate issued from the window is recorded with `touch: true` and `touch_window: true`, and its key ID
  ends in ` cred=<id> window=1` (§3.1). Its audit actor is the requesting **node** (the
  key ID names the touch it rode on), and the source node's `LastCredentialID` / `LastCredentialAt` are not
  set again (§4.4).

Requirements:

- A coordinator MUST NOT issue a certificate for a touch-required login without either an approved request for
  exactly that login or a window opened by one. A coordinator that implements the window MUST bind it to a
  secret it hands only to the caller of the touched request, MUST key it by source node, target node and
  principal as well, MUST NOT keep it beyond 10 minutes after the touch, and MUST NOT carry it across a restart
  or to a key or owner that could not approve now. A coordinator MAY implement no window at all: clients then
  get a 428 for every login.
- A client that wants the window MUST send its first request for a login without `approval` and with the token
  it holds for that login, and MUST NOT assume a window exists: a 428 can come back for any request.
- A client daemon that serves several local users MUST keep each token for the local user it was issued to and
  MUST NOT hand it to callers of its socket (§6.2). A client that keeps no token gets a touch for every
  certificate, which is a correct, if less convenient, client.

**Interop note:** the coordinator ignores token-less requests for the window, so a client that keeps no
`window_token` is asked to touch for **every** certificate that needs a touch.

**Client obligations** (`client/cmd/subspace/ssh.go:58-83`, `client/control/control.go:465-487`):

- A client MUST treat both 200 and 428 as a decoded `SSHCertResponse`.
- If `certificate` is empty, it MUST show `approve_url` to the user and re-POST the same request with
  `approval` = the returned `approval`.
- `subspace ssh` polls every **2 s** and gives up after **3 min** (checked after each response). Any error, a 429
  included, ends the loop.
- A client SHOULD reuse the returned ID each time, because a new ID requires a new approval.
- `approve_url` and the target come from outside the terminal's trust: `subspace ssh` prints them
  with control and format characters escaped (`client/cmd/subspace/clean.go:22-28`).

---

### 4.3 `POST /api/v1/node/ssh-host-cert`

**Authentication:** the node certificate. The coordinator issues a host certificate for the caller's own sshd.

**Request: `SSHHostRequest`** (`core/api/api.go:671-674`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `public_key` | string | yes | Host public key line (`ssh-ed25519 AAAA… [comment]`) |

**Response: `SSHHostResponse`** (`core/api/api.go:676-687`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `certificate` | string | always present | Host certificate line (§2.4, §3.2) |
| `user_ca` | string | always present | TrustedUserCAKeys line for the caller's tranche (§3.4) |
| `valid_before` | time | always present, RFC 3339 with nanoseconds | `now + 30 days` |
| `fqdn` | string | omitempty | The caller's FQDN, the name its user certificates are bound to (§3.1.1). The coordinator always sets it. |

A coordinator MUST return `fqdn`, as a lowercase DNS name (§5.4). A client MUST treat an absent, empty or
invalid `fqdn` as a failed request and MUST NOT configure an sshd without the binding (§5.4, §5.6).

**Statuses** (`master/coord/ssh.go:439-492`)

| Status | Body |
|---|---|
| 200 | `SSHHostResponse` |
| 400 | `{"error":"malformed request"}` or `{"error":"bad SSH host key"}` |
| 401 | `nodeAuth` errors (as in §4.1) |
| 403 | `{"error":"node is not active"}`: the node is missing or not `Active` (quarantined, disabled, key-expired; see `04`). There is no gate check here: a gate node gets host certificates |
| 409 | `{"error":"node identity changed; renew first"}` |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After` (burst 10, then one per 10 min) |
| 500 | `{"error":"tranche SSH CAs missing"}` or a signing error |

### 4.4 Issuance record (informative)

Both endpoints insert an `SSHLogRow` (kind `user` or `host`, node, target, principals as put in the certificate,
key ID, `touch`, `touch_window` (no touch for this certificate itself, an earlier one covered
it), issued, expires) (`master/db/db.go:220-234`, `master/coord/ssh.go:353-370`, `master/coord/ssh.go:489-490`).
The audit actor is the approver for a touched certificate and the requesting node for one a window covered, or
that needed no touch (§4.2.2).
The SSH log is a journal table, kept outside memory and snapshots (13).

`recordSSH` (`master/coord/ssh.go:394-424`): when the store can't commit the record, the certificate is still issued (mesh SSH is how the hosts are repaired
while the store is down), the whole record is written to the process log at error level (`SSH CERTIFICATE
ISSUED WITHOUT A STORE RECORD: this line is its record`), and the coordinator reports itself unhealthy (problem
`ssh-log`) until it is restarted (13).

---

## 5. Managed sshd on the client

Source: `client/sshd/sshd.go`, `client/daemon/wiring.go:198-202`, `client/daemon/daemon.go:920-1139`.

### 5.1 Wanted state (normative for interop)

The daemon runs its own OpenSSH `sshd` instance. The managed instance never touches the system sshd (the daemon
only keeps up a drop-in that `setup-host` wrote, §5.6.1). The instance is **on** when all of these hold:

- the node setting is on (`subspace ssh server on|off|unguarded`, persisted as `ssh_server_off`; the default is
  on),
- a network map exists and is not `quarantined`,
- `now < lease_expires`,
- the node has a mesh address,
- the datapath's guard that keeps the mesh address from answering on the machine's other interfaces is in place
  (`datapath.GuardErr`, `client/datapath/datapath.go:100-128`; 05), **on every OS** (since v0.5.14; Linux only
  before), unless the operator accepted an unguarded address (below). On Linux the guard is the datapath's
  nftables rule (or the kernel datapath's policy table); on macOS it is the datapath's pf anchor, and without it
  the kernel's own `check_interface`, which XNU skips while IP forwarding is on (Internet Sharing, Docker, a
  virtual machine's shared network), so a Mac whose pf anchor is missing and that forwards is unguarded
  (`client/datapath/darwin.go:162-196`). sshd listens on the mesh address and mesh policy is applied only to
  what arrives through the tunnel, so without the guard hosts on the machine's other networks would reach sshd
  past the policy. While the guard is missing the daemon does not start sshd, **stops one that runs**, logs
  `not starting the ssh server`, and `status` shows `ssh_server.state: "error"` with
  `error: "not started: <reason> (sudo subspace ssh server unguarded runs it anyway)"`
  (`client/daemon/daemon.go:996-1053`, `client/daemon/daemon.go:1557-1560`). The daemon re-reads the guard every
  **5 s** and reconciles when it changes (`watchGuard`, `client/daemon/daemon.go:968-994`), so turning
  forwarding on or off takes effect without a map change.

**Accepting an unguarded address (new in v0.5.14).** `subspace ssh server unguarded` (root; socket command
`sshserver` with `name: "unguarded"`, 12) sets `ssh_server_off = false` and `ssh_server_unguarded = true` in the
state, and the managed sshd then runs whatever the guard says; `subspace ssh server on` clears
`ssh_server_unguarded`, and so does `off` (`SetSSHServer`, `client/daemon/daemon.go:1124-1139`;
`client/state/state.go:42-48`). A re-enrollment drops it (`State.Reset` keeps only `ssh_server_off`,
`client/state/state.go:128-134`). The status `guard_error` still shows the guard.

A client on an OS that answers for an address on any interface (the weak host model), or that may forward,
MUST NOT run an sshd on the mesh address unless something keeps packets for that address that arrive outside
the tunnel away from it, or the operator explicitly accepted that.

The wanted state also carries the tranche and the node's own FQDN from the current map (`Self.Tranche`,
`Self.FQDN`; `client/daemon/daemon.go:1019-1025`, `client/sshd/sshd.go:64-71`).

The daemon reconciles when something changed (`client/daemon/daemon.go:920-966`): `SetSSHServer`, a network map
applied (`client/daemon/apply.go:550`), a wake from sleep or a change of network
(`client/daemon/netwatch.go:194`), a change of the guard (above), the managed sshd exiting on its own
(child-process mode), and the time the manager names for its next look (`Manager.Next`,
`client/sshd/sshd.go:149-181`): the end of a restart backoff, 7 days before the host certificate expires (never
sooner than 1 min ahead), 5 min while no sshd binary is found, 1 min while wanted but not running, and, under
systemd, 45 s after the unit was last asked about (§5.5); and the system sshd's next retry or renewal
(§5.6.1), a time already past counting as 1 min from now. The wait is clamped to between 1 s and 1 h
(`maintainMax`, `client/daemon/maintain.go:29`).

When the managed sshd's port changes, the daemon immediately re-syncs (`client/daemon/daemon.go:1041-1045`). The
client MUST report the listening port as `ssh_port` in `SyncRequest`, or 0 or omitted when sshd is not running
(`core/api/api.go:119-122`, `client/daemon/sync.go:198`). The coordinator:

- adds this port to any grant that covers tcp/22,
- publishes it as the peer's `ssh_port`,
- returns it in `SSHCertResponse.port`.

The coordinator keeps a reported `ssh_port` only if it is 22, 822 (the managed sshd's fallback port, §5.2) or at
least 1024; any other value is stored as 0, "no managed sshd" (`cleanSSHPort`, `master/coord/nodeapi.go:457-465`;
03). A client MUST NOT expect a managed sshd port below 1024 other than 22 and 822 to be published. A coordinator
MUST keep 22, 822 and ports ≥ 1024.

The client also sends `ssh_host_legacy: true` (`SyncRequest`, bool, omitempty, `core/api/api.go:134-139`)
on every sync while the `setup-host` drop-in for the system sshd exists and contains no
`AuthorizedPrincipalsCommand ` directive (`client/sshd/sshd.go:677-687`, `client/daemon/sync.go:198`). The
coordinator does not keep it (§3.1.1). A client MAY send it; a coordinator MUST NOT widen a certificate because
of it.

### 5.2 Binary and port selection

- **sshd binary:** the first regular, executable file among `/usr/sbin/sshd`, `/usr/local/sbin/sshd` and
  `/opt/homebrew/sbin/sshd`. If none exists, the state is `unavailable` (`client/sshd/sshd.go:48-59`).
- **Port** (`client/sshd/sshd.go:521-547`): the daemon tries, in order, the previous port (if any), then
  `41822 … 41837` (`DefaultPort = 41822`, `portTries = 16`), then **822**
  (`FallbackPort`), which only root can bind on Linux: any local user can hold the high ports and keep the
  managed sshd from starting. It takes the first port that can be bound on `<mesh addr>:<port>` with TCP. If none
  can, it fails with `no free port in 41822-41837 or 822 on <addr> (another program, or a local user, holds
  them)`.

**Interop note (port 822):** the coordinator keeps 822 as `ssh_port` (§5.1): a node whose managed sshd
fell back to 822 is published with that port, the coordinator opens tcp/822 wherever policy grants tcp/22 toward
it (04 §2.8), and `SSHCertResponse.port` is 822, so `subspace ssh` connects there.

### 5.3 Files (`<StateDir>/sshd/`, directory mode 0700)

| File | Mode | Content |
|---|---|---|
| `ssh_host_ed25519_key` | 0600 | Ed25519 host key, unencrypted `openssh-key-v1` PEM (`OPENSSH PRIVATE KEY`), comment `subspace-managed-sshd`. Created once and reused. |
| `ssh_host_ed25519_key.pub` | 0644 | `ssh-ed25519 <b64> subspace-managed-sshd\n` |
| `ssh_host_ed25519_key-cert.pub` | 0644 | `SSHHostResponse.certificate + "\n"` |
| `user_ca.pub` | 0644 | `SSHHostResponse.user_ca + "\n"` |
| `fqdn` | 0644 | `SSHHostResponse.fqdn + "\n"` (just `"\n"` when the coordinator sent none) |
| `tranche` | 0644 | tranche name the certificate was fetched for, plus `"\n"` |
| `sshd_config` | 0600 | see §5.4; rewritten on every start |
| `sshd.pid` | — | written by sshd |

All writes go to `<name>.tmp` and are then renamed (`client/sshd/sshd.go:691-698`).

### 5.4 `sshd_config` (exact, `client/sshd/sshd.go:559-623`)

```
# Managed by the subspace daemon and rewritten on every start.
# This is not the system sshd: it listens only on the mesh address.
ListenAddress <mesh addr>:<port>
HostKey <dir>/ssh_host_ed25519_key
HostCertificate <dir>/ssh_host_ed25519_key-cert.pub
TrustedUserCAKeys <dir>/user_ca.pub
AuthorizedKeysFile none
AuthorizedPrincipalsFile none
AuthorizedPrincipalsCommand <echo> %u@<fqdn>
AuthorizedPrincipalsCommandUser nobody
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
UsePAM yes
PidFile <dir>/sshd.pid
LoginGraceTime 30
MaxAuthTries 3
ClientAliveInterval 30
ClientAliveCountMax 480
TCPKeepAlive yes
Subsystem sftp internal-sftp
```

- `ListenAddress` uses `net.JoinHostPort`, so an IPv6 mesh address would be bracketed.
- The two `AuthorizedPrincipalsCommand*` lines bind logins to `<fqdn>`, the *binding FQDN*: the
  `fqdn` that came with the host certificate in use. They are always present: the manager does
  not start sshd without a binding FQDN (§5.5). (`Config` itself still leaves them out for an empty FQDN,
  `client/sshd/sshd.go:574-576`; the manager never calls it that way.) A client MUST NOT run an sshd that trusts
  the tranche user CA without them: it would accept any certificate of the tranche for the login name.
- `<echo>` is the first of `/bin/echo`, `/usr/bin/echo` that is a regular file not writable by group or others
  (sshd requires a root-owned command path); if neither qualifies, `/bin/echo` (`client/sshd/sshd.go:597-610`).
  sshd runs the command without a shell, as `nobody`, and reads its output as the list of accepted principals;
  `%u` is the login name.
- The binding FQDN MUST be a lowercase DNS name: only `[a-z0-9.-]`, no leading, trailing or doubled dot, at most
  253 bytes (`client/sshd/sshd.go:657-668`). A host-certificate response whose `fqdn` fails this, an absent or
  empty one included, is treated as a failed fetch (`coordinator sent a bad host name "<fqdn>"`,
  `client/sshd/sshd.go:327-329`).
- With `ClientAliveInterval 30`, `ClientAliveCountMax 480` and `TCPKeepAlive yes`, sshd probes an
  idle client every 30 s and drops it after 480 unanswered probes (4 h) (`client/sshd/sshd.go:586-591`).

With the binding lines, OpenSSH accepts a user certificate for login `L` only if `L@<binding FQDN>` is one of its
principals. Together with `TrustedUserCAKeys` and the certificate's `source-address`, only certificates from the node's own
tranche user CA, issued for this node, and presented from the requesting node's mesh address can log in.

### 5.5 Lifecycle (informative)

- **Host certificate fetch:** the daemon fetches a host certificate (`ssh-host-cert`, 20 s timeout) when any of
  these holds (`client/sshd/sshd.go:321-353`):
  - the tranche changed,
  - the node's FQDN in the map differs from the one recorded at the last fetch (a rename or move),
  - fewer than **7 days** remain (`renewBefore`),
  - the certificate file is missing.

  A running sshd is restarted for the same reasons and when the mesh address changes
  (`client/sshd/sshd.go:244-246`). If the fetch fails, the daemon keeps serving with the cached certificate while
  it is still valid for the same tranche, with the binding FQDN it already had. After a daemon restart it reloads
  the cached tranche, expiry and binding FQDN (`fqdn` file) from disk (`client/sshd/sshd.go:475-491`); a missing or
  invalid `fqdn` file leaves the recorded FQDN empty, which forces a fetch on the next start.
- **Cached files and re-enrollment:** nothing in the daemon clears `<StateDir>/sshd/` when the node re-enrolls
  (also not when a state file from the v0.5.x network is reset on load, §8). A new enrollment whose map has the
  same tranche name and FQDN as the cached files finds them still current, so the managed sshd keeps presenting
  the cached host certificate and trusting the cached `user_ca.pub` until 7 days before that certificate ends
  (`client/sshd/sshd.go:318-323`, `client/sshd/sshd.go:475-491`). A client SHOULD discard the cached host
  certificate, `user_ca.pub`, `fqdn` and `tranche` files on re-enrollment (see §9).
- **No start without a binding:** when there is no binding FQDN after that (an empty `fqdn` file
  left by an older daemon, and the fetch failed), sshd is not started and the state is `error` with `no host name
  to bind SSH certificates to (the coordinator has not answered yet); not starting sshd`
  (`client/sshd/sshd.go:355-360`); the start is retried with the backoff below.
- **Startup checks:** before starting, the daemon runs `sshd -t -f <config>`. On Linux it creates `/run/sshd`
  (0755).
- **How sshd runs:**
  - Normally as a child: `sshd -D -e -f <config>`, with stderr logged. stderr is a
    plain pipe, read until the last process holding it closes it, and sshd's exit is awaited
    separately (`client/sshd/sshd.go:380-416`): session processes inherit that stderr and keep it
    open while their sessions last, so "stderr closed" does not mean "sshd exited", and a client that
    waits for it hangs while any session is open. This affects nodes whose daemon is not under systemd (macOS,
    and Linux run by hand); under systemd sshd runs as a separate unit. An exit the manager
    did not ask for is announced to the daemon, which reconciles at once (`Manager.Exited`,
    `client/sshd/sshd.go:137-147`, `client/sshd/sshd.go:405-416`) and restarts sshd after the backoff.
  - When the daemon itself runs under systemd (Linux with `INVOCATION_ID` set, `client/daemon/wiring.go:198-200`),
    as a transient unit instead: `systemctl reset-failed subspace-sshd`, then `systemd-run --unit=subspace-sshd
    --description="subspace mesh sshd" --collect --quiet --property=KillMode=process --property=Restart=no
    <sshd> -D -e -f <config>`. Stopping that unit leaves established sessions alone
    (`client/sshd/sshd.go:444-473`). `systemctl` and `systemd-run` are run by their path in
    the first of `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin` that has them, never looked up in `PATH`
    (`client/oshook/oshook.go:77-93`); `systemctl is-active --quiet subspace-sshd` is asked at most every
    **45 s** (`unitPoll`), not on every status call and reconcile, so a unit that died is noticed, and
    `ssh_port` withdrawn, up to 45 s later (`client/sshd/sshd.go:122-125`, `client/sshd/sshd.go:434-442`); and a
    unit left by an earlier daemon process is looked for once, at the first stop (`client/sshd/sshd.go:279-289`).
- **Restart backoff after a failure:** `min(2^min(n,6) × 5 s, 5 min)`. That is 10 s, 20 s, 40 s, 80 s, 160 s,
  then 300 s (`client/sshd/sshd.go:266-268`).
- **Stop:** SIGTERM, then SIGKILL after 5 s; open sessions are not ended and the daemon does not wait for them
  (see above). Under systemd: `systemctl stop subspace-sshd`
  (`client/sshd/sshd.go:279-304`).
- **Status `ssh_server.state`:** one of `off | running | starting | restarting | unavailable | error`
  (`client/sshd/sshd.go:73-80`, `client/sshd/sshd.go:183-202`, `client/daemon/daemon.go:1509-1517`,
  `client/daemon/daemon.go:1557-1572`).

### 5.6 `subspace ssh setup-host` (informative)

This command uses the **system** sshd instead of the managed one (`client/cmd/subspace/ssh.go:193-305`). It needs
root (the CLI checks, and the daemon's `sshhost` command is root-only, 12 §12.2.4), and it:

1. Reads `<host-key>.pub` (default `/etc/ssh/ssh_host_ed25519_key.pub`).
2. Asks the daemon (socket command `sshhost`, `key` = the line) to call `ssh-host-cert`.
3. Writes `<host-key>-cert.pub` and `/etc/ssh/subspace_user_ca.pub`.
4. Requires the response's `fqdn` to be a valid lowercase DNS name (§5.4); an absent or
   empty one fails the command like an invalid one (`coordinator returned a bad host name "<fqdn>"`), after the
   certificate and CA files are written but before the drop-in is.
5. Writes `/etc/ssh/sshd_config.d/50-subspace.conf` (`client/sshd/sshd.go:673-675`) as rendered by
   `SystemDropInContent` (`client/sshd/system.go:32-42`), so that the daemon can read it back (§5.6.1): the
   marker line, then `SystemDirectives` (`client/sshd/sshd.go:625-636`) in order:

   ```
   # Managed by subspace (subspace ssh setup-host)
   HostCertificate <cert file>
   TrustedUserCAKeys /etc/ssh/subspace_user_ca.pub
   AuthorizedPrincipalsFile none
   AuthorizedPrincipalsCommand <echo> %u@<fqdn>
   AuthorizedPrincipalsCommandUser nobody
   ```

   and, with `--mesh-only`, `ListenAddress <mesh IP>` (`--mesh-only needs the tunnel up` if the daemon reports
   no mesh address). `AuthorizedPrincipalsFile none` keeps a principals file configured elsewhere from also
   accepting plain logins.
6. Validates with `<sshd> -t`, where `<sshd>` is the binary of §5.2, by its path. On failure the drop-in is put
   back to what it was before the command, or removed if there was none.
7. Checks what is in effect (`client/cmd/subspace/ssh.go:270-297`, `client/cmd/subspace/ssh.go:307-440`). sshd
   takes the first value it reads for a setting, so a file read before the drop-in, or a `Match` block, can
   override it. The command runs `<sshd> -T`, and then `<sshd> -T -C
   user=<u>,host=<fqdn>,addr=<a>,laddr=<mesh IP>,lport=22` for root, `$SUDO_USER` and every account in
   `/etc/passwd` whose shell is not `nologin`, `false`, `sync`, `shutdown`, `halt` or empty (at most **128**
   names of `[A-Za-z0-9_.-]`, at most 64 bytes each), for each source address `<a>`: one peer mesh address per
   tranche from the daemon's peer list, at most four (`matchAddrs`), so `Match Address` blocks are evaluated as a
   mesh login sees them; the node's own mesh address when it has no peers; `127.0.0.1` stands in for the mesh IP
   when the tunnel is down. It compares each of the five directives above with the output. If one is not in
   effect, it restores the old drop-in and fails with `another sshd configuration file overrides these settings
   …` or `a Match block in the sshd configuration overrides these settings for logins as <user>[ from <addr>] …`,
   listing the lines. If sshd can't be asked, it warns (`warning: could not check the effective sshd
   configuration (…)`) and goes on. It warns `warning: <n> accounts were not checked for sshd Match blocks that
   override these settings: <names>` for login accounts left out (unsafe names, or past 128), and `warning:
   accounts also come from <sources>; only those in /etc/passwd were checked …` when `/etc/nsswitch.conf` names
   `passwd` sources other than local files (`sss`, `ldap`, …) (`client/cmd/subspace/ssh.go:275-287,349-401`).
8. Runs `systemctl reload sshd` (or `ssh`), with `systemctl` by its system path (§5.5), and prints `… Re-run
   before then to renew.` (`client/cmd/subspace/ssh.go:303`). That advice is stale: the daemon renews the host
   certificate itself (§5.6.1).

**Undone by `logout` and `uninstall`** (`removeHostSetup`, `client/cmd/subspace/hostclean.go:104-140`):
if `/etc/ssh/sshd_config.d/50-subspace.conf` begins with `# Managed by subspace`, it is removed together with the
absolute files its `HostCertificate` and `TrustedUserCAKeys` lines name, and the system sshd is reloaded; a
drop-in without that first line is left alone. The same step removes the mesh root `subspace trust install` put
in the system trust store (12). A re-enrollment without `logout` (including the automatic reset of a v0.5.x
state file, §8) leaves the drop-in in place.

A drop-in without `AuthorizedPrincipalsCommand ` (written by a pre-v0.3.0 `setup-host`) makes the daemon report
`ssh_host_legacy` (§5.1) until `setup-host` is re-run. Such a system sshd accepts only plain-login
certificates, which the coordinator does not issue: mesh SSH logins to it fail until then (§3.1.1).

A third-party client that configures a system sshd for mesh logins MUST write the binding
(`AuthorizedPrincipalsCommand` printing `%u@<fqdn>`, with `AuthorizedPrincipalsFile none`) and SHOULD verify it
is in effect for every login, as above.

Note: docs/spec.md §7 mentions `subspace ssh harden`. There is no such command; `setup-host --mesh-only` is
the nearest equivalent.

#### 5.6.1 Daemon upkeep of the system sshd (new in v0.5.13)

Source: `client/sshd/system.go`, `client/daemon/daemon.go:1055-1122`, `client/daemon/wiring.go:202`.

`setup-host` writes the node's FQDN and its tranche's user CA once. After a rename or a move to another tranche
the system sshd would go on accepting certificates for the old name from the old tranche's CA, which another node
can now hold; and host certificates last 30 days. The daemon therefore keeps the drop-in current (`SystemSync`,
Unix only, `client/sshd/system.go:109-137`). On every SSH reconcile (§5.1) that has a map with `Self.FQDN`, unless
it is waiting for a retry, it runs `Sync(fqdn, addr)` with a 30 s timeout, where `fqdn` is the map's `Self.FQDN`
and `addr` is the mesh address **configured on the interface** (not the map's, which may not be set)
(`client/daemon/daemon.go:1046-1052`, `client/daemon/daemon.go:1065-1071`):

1. **Read and parse** (`client/sshd/system.go:53-85`, `client/sshd/system.go:200-218`). Files are opened with
   `O_NOFOLLOW` and must be regular, owned by root and not group- or world-writable (at most 64 KiB read);
   directories written to must be root-owned and not group- or world-writable (`client/sshd/system.go:410-438`).
   A missing drop-in, or one that does not start with the marker line, has a line other than the five directives
   above and `ListenAddress`, has no `AuthorizedPrincipalsCommand … %u@<valid fqdn>`, or names a
   certificate or CA path that is not absolute and clean, is not managed: nothing is done.
2. **Current** when the drop-in's FQDN equals `fqdn` and the CA file reads non-empty
   (`client/sshd/system.go:219-225`): the host certificate is **renewed** if due, 7 days before it ends or at
   half its life if that is shorter (`hostCertDue`, `client/sshd/system.go:153-165`). The renewal asks
   `ssh-host-cert` for the key `<cert file minus -cert.pub>.pub` and keeps the answer only if its `fqdn` equals
   `fqdn`, it parses as a host certificate for the **same key**, and it ends **later** than the one in place;
   it then replaces the certificate, runs `sshd -t` (and puts the old one back if that fails) and reloads sshd.
   A failed renewal changes nothing (`client/sshd/system.go:314-380`).
3. **Otherwise refresh** (`client/sshd/system.go:226-300`): with `--mesh-only`, the `ListenAddress` becomes
   `addr`; if the host does not have that address, the drop-in is **not** rewritten and sshd not reloaded (an
   sshd told to listen on an address the host lacks exits at its reload), but the CA file is emptied. Otherwise
   the daemon fetches a host certificate for the host key, requires `fqdn` in the answer to equal the map's and
   no line breaks in the certificate or CA, **empties the CA file first**, writes the certificate and the drop-in
   for `fqdn`, runs `sshd -t`, reloads sshd (`systemctl reload sshd`, else `ssh`), and only then writes the new
   user CA. Every write goes to a temporary file in the same directory, renamed over the target.
4. **On any failure of a refresh** the CA file is emptied (sshd reads it at each login, so it then trusts no
   subspace user CA), the drop-in is rewritten for `fqdn` where possible (put back if `sshd -t` refuses it), and
   sshd reloaded: result `SystemDisabled`. If even the CA file can't be emptied, the result is
   `SystemStillTrusted` (`client/sshd/system.go:91-107`, `client/sshd/system.go:245-262`).

The daemon retries a failure after **10 min** (`sysSSHRetryAfter`), by the clock, also while the managed sshd
is off, and logs it once per distinct error; `SystemStillTrusted` is logged at error level at every try, saying
that the old user CA is still trusted and an administrator must empty it and re-run `setup-host`
(`client/daemon/daemon.go:1055-1109`). The installed systemd unit makes `/etc/ssh` writable for this
(`ReadWritePaths=… -/etc/ssh`, `client/cmd/subspace/install.go:55-58`).

A client that offers `setup-host` SHOULD keep the system sshd bound in this way, and MUST NOT leave a system
sshd trusting a tranche user CA for a name the node no longer has.

### 5.7 `subspace evict-ssh` (informative)

`subspace evict-ssh [-n] [--socket PATH]` ends every SSH session that came in over the mesh
(`client/cmd/subspace/evict.go:26-101`). It needs root unless `-n` (list only). It reads `status` for the node's
mesh addresses (`mesh_ip`, `mesh_ip6`), the managed sshd port and the peers, then finds the TCP sockets held by
processes whose name starts with `sshd` (Linux: `/proc/net/tcp`, `/proc/net/tcp6` and `/proc/<pid>/comm`; macOS:
`/usr/sbin/lsof -nP -a -c sshd -iTCP -F pfnT`; other OSes fail with `evict-ssh is not supported on this
platform`). A session qualifies when it is established, its local address is a mesh address, and its local port
is 22, the managed sshd port, or a port an `sshd*` process listens on (`client/cmd/subspace/evict.go:220-243`).
It prints `session from <peer fqdn> (<ip>) to port <p>` once per remote endpoint, sends SIGTERM to each owning
process, SIGKILL to those still alive after 2 s, and prints `ended <n> session(s); new logins are still accepted
(subspace ssh server off refuses them)`. Its own ancestor processes (the command was run over mesh ssh) come
last: `ending this session too`, then SIGTERM.

Pinning (`client/cmd/subspace/evict.go:105-166`): each process is *pinned* before it is signalled: its
pid together with its command name and start time (Linux: `/proc/<pid>/stat`, name and field 22; macOS:
`/bin/ps -o lstart=,comm= -p <pid>`). Pids whose identity can't be read or does not contain `sshd` are left out,
and a signal is sent only while the pid still has the pinned identity, so a pid reused between the listing and
the SIGKILL is not signalled.

**`subspace update` ends its own mesh ssh session** (`client/cmd/subspace/update.go:133-174`,
`client/cmd/subspace/evict.go:180-218`): the daemon restart that an update ends with cuts the connections into
the node, so when `update` runs inside an SSH session that came in over the mesh (found as above, among its own
ancestors) it prints the outcome, then `ending this ssh session: it came in over the mesh and doesn't survive the
daemon restart`, waits 300 ms and sends SIGTERM to that session's sshd processes (pinned). See
10 and 12 for the update flow.

---

## 6. Client `subspace ssh` flow

Source: `client/cmd/subspace/ssh.go:28-189`, `client/cmd/subspace/ssh.go:482-675`.

### 6.1 Command line

```
subspace ssh [options] [user@]node [options] [--] [command...]
```

- **Login:** taken from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`, and from `-l` at the end of a bundle of short options (`-vl USER`, `-vlUSER`). Two different values are
  an error. The default is the local username.
- **`--socket PATH`:** belongs to subspace. The default is `/var/run/subspace.sock`.
- **Other `-x` options:** passed to ssh. Options in `BbcDEeFIiJLlmOoPpQRSWw` take a value (`sshValueOpts`,
  `client/cmd/subspace/ssh.go:552`). A word is read as ssh's getopt reads it: a bundle
  of flags, then at most one option that takes a value, which is the rest of the word or else the next word
  (`-vp 2222`, `-vp2222`) (`client/cmd/subspace/ssh.go:615-650`).
- **Forwarding off by default:** `subspace ssh` passes, after the caller's options, `-o
  ForwardAgent=no -o ForwardX11=no -o ForwardX11Trusted=no -o ClearAllForwardings=yes -o
  GSSAPIDelegateCredentials=no -o Tunnel=no -o ControlPath=none`, each left out when the caller's own command line
  decides it (`-A`/`-a`, `-X`/`-x`/`-Y`, `-L`/`-R`/`-D`, `-K`/`-k`, `-w`, `-S`/`-M`, or the matching `-o`
  keywords, including `LocalForward`, `RemoteForward`, `DynamicForward`, `TunnelDevice`, `ControlMaster` and
  `ControlPersist`) (`sshSafeDefaults`, `client/cmd/subspace/ssh.go:489-550`). ssh keeps the first value it
  reads and reads the command line before any config file, so a `ForwardAgent yes` under `Host *` in the user's
  `ssh_config` does not hand a target the user's agent or display. Whether the certificate permits forwarding
  is unchanged (§3.1.3).
- **Remote command:** the first non-option after the node, or everything after `--`.
- **Subcommands:** `subspace ssh server on|off|unguarded|status` (changes need root; `unguarded` is §5.1) and
  `subspace ssh setup-host`.

`subspace ssh` does not need root: the daemon lets members of the CLI socket's group run `sshcert` and `status`
(12 §12.2.4).

### 6.2 Steps

1. The client generates a fresh **Ed25519** key in memory. Its public line has the comment `subspace-ephemeral`.
2. It calls the daemon over the local socket with
   `{"cmd":"sshcert","ssh":{"target":…,"principal":…,"public_key":…[,"approval":…]}}`. The daemon forwards the
   request to `POST /api/v1/node/ssh-cert` with a 20 s timeout and returns
   `{"status":{…},"ssh":<SSHCertResponse>}` or `{"status":{…},"error":"…"}`, where `status` is the Go zero
   `Status` (the daemon does not fill it for this command) (`client/daemon/socket.go:291-296`,
   `client/daemon/daemon.go:1708-1721`).
   - **Window tokens** (`SSHCertFor`, `client/daemon/sshwindow.go:92-114`): the daemon discards
     any `window_token` a socket caller sends. For a request without `approval` from a caller whose uid it can
     read (`SO_PEERCRED`/`getpeereid`, 12 §12.2.4), it adds the token it holds for that uid, `target` (as given)
     and `principal`. A `window_token` in the coordinator's answer is kept under that uid, target and principal
     for 10 minutes (at most 64 tokens; the one ending first goes) and is removed from the answer passed back,
     so no CLI caller ever sees one. A token that came back without a certificate is dropped. A caller whose
     uid can't be read gets no window. `logout` forgets every token. Tokens are in memory only: a daemon restart
     loses them.
   - The client returns errors from the coordinator as `coordinator: <msg> (HTTP <code>)`.
   - The first request carries no `approval`, so a login the touch window covers (§4.2.2) gets its certificate
     at once.
   - On a 428 it prints `"<target> requires a security-key touch (one also covers your own further logins as this user to this node for 10 minutes). Approve it here:\n\n  <approve_url>\n\nWaiting...\n"`
     to stderr once (target and URL escaped, §4.2). It then polls
     every 2 s for up to 3 min (§4.2).
3. It sends `status` and checks the coordinator-supplied parts of the ssh command line
   (`client/cmd/subspace/ssh.go:85-93`, `client/cmd/subspace/ssh.go:135-153`):
   - `address` MUST parse as an IP address with no zone, in canonical text form, else `coordinator returned a bad
     target address "<a>"`;
   - `fqdn` MUST be a lowercase DNS name as in §5.4, else `coordinator returned a bad target name "<f>"`;
   - `address` MUST equal the `mesh_ip` of a peer in the current map, else `target address <a> is not a mesh peer
     of this node (try again once the network map has the target)`.
4. It writes these files to a new temp directory `subspace-ssh-*`:
   - `id`: the private key, openssh-key-v1, 0600,
   - `id-cert.pub`: the certificate plus `\n`, 0600,
   - `known_hosts`: the `known_hosts` line plus `\n`, 0600.
5. It runs the system `ssh` (from `PATH`) as a child (`client/cmd/subspace/ssh.go:155-189`):

   ```
   ssh -i <dir>/id -o CertificateFile=<dir>/id-cert.pub -o IdentitiesOnly=yes
       -o UserKnownHostsFile=<dir>/known_hosts -o GlobalKnownHostsFile=/dev/null
       -o StrictHostKeyChecking=yes -o HostKeyAlias=<fqdn>
       -o UpdateHostKeys=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
       -l <login> [-p <port> if port != 0] <user ssh options...>
       [-o ForwardAgent=no -o ForwardX11=no … -o ControlPath=none, each unless the user's options set it (§6.1)]
       -o ServerAliveInterval=20 -o ServerAliveCountMax=90
       -- <address> [command...]
   ```

   - The keepalive options come after the caller's options; ssh keeps the first value
     it sees for an option, so a caller's `-o ServerAliveInterval=…` or `-o ServerAliveCountMax=…` wins. With the
     defaults ssh probes every 20 s and gives up after 90 unanswered probes (30 min).
   - The address follows `--`, so nothing the coordinator returns can be read as an option.
6. It deletes the temp directory and exits with ssh's exit status.

Interop consequences:

- The target MUST present a host certificate signed by its tranche host CA, with the FQDN as a principal.
  `known_hosts` matches because the FQDN is under `*.<tranche>.<mesh_domain>`.
- The target sshd MUST trust that tranche's user CA and accept the certificate's only principal for the login,
  `<login>@<its FQDN>` (§5.4, §5.6). An sshd that expects the plain `<login>` refuses it (§3.1.1).
- The connection comes from the source node's mesh address, which `source-address` requires: `subspace ssh`
  connects to the target's mesh IPv4, so the OS picks the mesh address as the source.
- A coordinator MUST return `address` as the target's mesh IPv4 in canonical form and `fqdn` in lowercase; any
  other value makes the client refuse to run ssh.

---

## 7. Docs vs. code

- spec §7: `subspace ssh harden`. There is no such command; `setup-host --mesh-only` is the nearest (§5.6).
- spec §7: touch is "the default for `exposed` tranches, including `gate`". In the code the target tranche being
  exposed **forces** touch for every source but a superadmin's own device, and policy cannot turn it off
  (`core/policy/policy.go:518-520`).
- spec §7 does not mention the superadmin rule (§4.1.1); only `docs/deploy-next.md` does ("from there, as a
  superadmin, `subspace ssh <login>@<node>` reaches every node without a touch"). The code is the contract.
- spec §7 still says the node "asks `hyperspace`" for a certificate; the coordinator is `master`.
- spec §7: every subspace sshd accepts only `<login>@<its own FQDN>` through `AuthorizedPrincipalsCommand /bin/echo
  %u@<fqdn>`. The echo binary may also be `/usr/bin/echo` (§5.4).
- The comment on `datapath.Guarded` (`client/datapath/datapath.go:101-117`) still gives "macOS: IP forwarding is
  on" as the cause of a guard error; since the pf anchor (v0.5.14) a Mac that forwards is guarded while the
  anchor holds its rules (`client/datapath/darwin.go:162-196`, §5.1). The `sshNeedsGuard` field comment
  (`client/daemon/daemon.go:318-321`) still says "(Linux …)"; it is set for every OS
  (`client/daemon/daemon.go:568`).
- `setup-host` still prints "Re-run before then to renew" (`client/cmd/subspace/ssh.go:303`); the daemon renews
  the host certificate (§5.6.1).
- `core/api/api.go:681-686` says an empty `fqdn` comes from "coordinators before v0.2.1", and
  `client/sshd/sshd.go:355-357` speaks of "a cached certificate from before v0.2.1". The first coordinator that
  sends `fqdn` is v0.3.0. Irrelevant on the v0.6.0-next network, where every coordinator sends it.
- The comment on `handleSSHCert` (`master/coord/ssh.go:195-198`) calls touch the "default for exposed tranches";
  see above. Comments in `core/policy/policy.go:413-414` and `core/policy/policy.go:486-491` still name the gate
  `zeropoint` (it is `midway`).

## 8. Compatibility with v0.5.x

v0.6.0-next has **no compatibility with v0.5.x**, and SSH has no version gate of its own. Concretely:

- **No v0.5.x node reaches the endpoints.** `ssh-cert` and `ssh-host-cert` are on the node API, which a v0.5.x
  client can't use against a v0.6.0-next coordinator: it pins an Ed25519 coordinator key where the coordinator
  now signs maps with an sx1 key (06 §2), expects the mesh TLS name `hyperspace.<mesh_domain>` where the
  coordinator presents `master.<mesh_domain>` (03), and enrolls with an ML-KEM-768 static key that the
  coordinator refuses (`bad static KEM public key`, 02). A v0.5.x node therefore gets no certificates, and its
  `subspace ssh` fails before any SSH.
- **Fresh SSH CAs.** The v0.6.0-next coordinator creates new tranche CAs (§1.1). A certificate from a v0.5.x
  coordinator is refused by every v0.6.0-next sshd (unknown CA), and vice versa; `known_hosts` lines for the old
  host CAs match nothing.
- **Leftovers on a node moved from the old network.** A v0.6.0-next client resets a state file without
  `kem_key` (the old network's) on load and enrolls again (`client/state/state.go:95-103`), but it does not clear the managed sshd's cached
  files (§5.5) or a `setup-host` drop-in (§5.6):
  - the managed sshd fetches a new host certificate when the new map's tranche name or FQDN differs from the
    cached ones; when both are the same (same node name, tranche name and mesh domain), it keeps presenting the
    old network's host certificate and trusting the old network's user CA until 7 days before that certificate
    ends, so mesh SSH to the node fails (host certificate not signed by the new host CA; user certificates from
    the new user CA refused) until then, or until `<StateDir>/sshd/` is cleared and the daemon restarted;
  - a `setup-host` drop-in for the same FQDN counts as current (§5.6.1 step 2) and keeps the old user CA; its
    host certificate is replaced by one from the new host CA when due, the user CA is not. Re-run
    `sudo subspace ssh setup-host` on such a node. A drop-in for another FQDN is refreshed automatically.
- **Unchanged in form:** the certificate wire format (Ed25519 CAs, Ed25519 or ECDSA P-256 subjects), the
  profiles, the JSON of both endpoints, the 428 flow and window token, and the managed sshd's files and port
  rules are as in v0.5.12 apart from what this chapter marks as changed. For SSH alone, a client written to the
  v0.5.12 version of this chapter needs only the changes listed at the top.

Live version gates elsewhere (map caps, `v0.5.8` checks, 04 and 06) do not touch SSH: the coordinator reads no
client version for SSH (§3.1.1). The behaviors a v0.5.x contract described for older clients (plain-login
principals, token-less windows, the v0.5.11 port 822 gap) do not occur on this network.

## 9. Open questions

- If a tranche's user CA exists but its host CA does not, `handleSSHCert` calls `.Public()` on a nil key
  (`master/coord/ssh.go:350-352`). This would panic. Both keys are created together, so it is not reachable in
  practice.
- There is no SSH CA key rotation procedure and no rotation command for SSH CAs.
- A touch approval is consumed, and its window opened (§4.2), before the user-CA lookup and the
  `source-address` check, so a source node without a mesh address would burn the user's approval and get 409
  (and a window token that is never returned). Nodes outside the relay tranche always have a mesh IPv4, so this
  is not reachable in practice.
- Whether a window should end when policy changes (for example `ssh_forwarding` added for the login) is not
  addressed: policy is re-read at each issue, and the window itself is untouched.
- The daemon keeps a token for 10 minutes from when it received it, which can be a little after the
  coordinator's window ends (that runs from the approval); a request with such a token simply gets a 428.
- Whether the managed sshd's cached files and a `setup-host` drop-in surviving a re-enrollment (§5.5, §8) are
  intended is not stated anywhere; the code does not clear them. A client SHOULD clear the managed sshd's
  cached certificate and CA on re-enrollment.
- The superadmin rule ignores `require_touch` and exposed targets entirely; no setting turns it off or narrows
  it (for example to certain logins).
