<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 09. Safe SSH: SSH CAs, certificates, managed sshd, touch approval

Release: **v0.5.6** (source snapshot commit `8f16cec`). Paths cited as `path:LINE` are relative to the
snapshot root.

This document covers:

- the per-tranche SSH user and host CAs,
- the exact OpenSSH certificate profiles the coordinator issues, including the binding of user certificates to
  their target and source (§3.1–§3.2),
- the two node endpoints `POST /api/v1/node/ssh-cert` and `POST /api/v1/node/ssh-host-cert`, including the
  HTTP 428 touch-approval flow,
- the daemon's managed `sshd`,
- the client `subspace ssh` flow, `subspace ssh setup-host` and `subspace evict-ssh`,
- how v0.5.6 behaves toward v0.2.x clients and coordinators (§8).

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

Source: `server/ca/ca.go:52-53`, `server/ca/ca.go:386-392`.

- The coordinator MUST create both keys in the same store commit that creates the tranche, alongside the
  tranche's X.509 intermediate (`server/coord/coord.go:153-200`).
- The keys are sealed with the KEK like every other CA key: the sealed value is the 32-byte Ed25519 seed
  (`server/ca/ca.go:227-235`, `server/ca/ca.go:99-110`, `server/ca/ca.go:358-365`); see `01-pki.md`.
- A coordinator MUST NOT share an SSH CA key between tranches. A certificate from one tranche's CA is useless on
  another tranche's nodes, because each node trusts only its own tranche's user CA (spec §3c, §7).
- The built-in relay tranche has **no** SSH CAs. It is created by `server/coord/relay.go:79`, not by `AddTranche`
  (`core/model/model.go:267-272`). See `08-relay-coordinator.md`.

**Interop note:** since v0.3.0 a tranche's user CA alone no longer lets a certificate log in to every node of the
tranche: each v0.3.0+ subspace sshd also requires the target-bound principal (§3.1.1). Trusting a tranche's user
CA is still the root of SSH trust on a node, which is why the v0.5.6 daemon lets only root choose the coordinator
(12 §12.2.4).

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

Certificates are OpenSSH certificates as defined in OpenSSH `PROTOCOL.certkeys`. v0.5.6's encoder is
`core/sshcert/cert.go:207-317`.

### 2.1 Supported types

| Subject key | Certificate type name |
|---|---|
| Ed25519 (`ssh-ed25519`) | `ssh-ed25519-cert-v01@openssh.com` |
| ECDSA P-256 (`ecdsa-sha2-nistp256`) | `ecdsa-sha2-nistp256-cert-v01@openssh.com` |

Source: `core/sshcert/key.go:19-24`.

- The coordinator MUST reject any other subject key type. `ParseAuthorizedKey` fails, and the endpoint returns
  HTTP 400.
- The signature is always `ssh-ed25519` (64-byte raw signature).

### 2.2 Blob layout

All integers are big-endian. `string` means a uint32 length followed by that many bytes.

| # | Field | Encoding | v0.5.6 value |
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

v0.5.6's parser is canonical and rejects:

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
- There is no comment and no trailing newline; the server applies `strings.TrimSpace` (`server/coord/ssh.go:226`,
  `server/coord/ssh.go:323`).
- Clients write the line plus `"\n"` to a `*-cert.pub` file.

---

## 3. Certificate profiles (normative)

### 3.1 User certificate (issued by `ssh-cert`)

Source: `server/coord/ssh.go:180-201`, `server/coord/ssh.go:234-267`.

| Field | Value |
|---|---|
| CA | the **target** node's tranche `ssh-user-ca` |
| Subject key | the caller's ephemeral key from `public_key` |
| Type | 1 (user) |
| Serial | uniformly random uint64 |
| Key ID | `user=<owner username> node=<source node name> tranche=<target tranche name> target=<target node name> req=<reqID>` |
| Principals | first `<principal>@<target FQDN>`; then, only in the cases of §3.1.1, the plain `<principal>` |
| Valid after | `now − 60 s` (Unix seconds, truncated) |
| Valid before | `now + 300 s` (`SSHUserCertLifetime = 5 min`, `server/coord/ssh.go:31`) |
| Critical options | exactly one: `source-address` = the **source** node's mesh addresses (§3.1.2) |
| Extensions | `permit-pty` only; or `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding` when policy grants forwarding for the principal (§3.1.3). All are flags with empty values. Never `permit-user-rc`. |
| Reserved | empty |

In the key ID:

- `<reqID>` is 12 random bytes, base64url without padding (16 chars).
- `<owner username>` is the source node's owner.
- The same `reqID` is the audit row ID (`server/coord/ssh.go:181`, `server/coord/ssh.go:223-224`).

Note: docs/spec.md §7 says the key ID records "user, node, tranche, credential and request ID". v0.5.6's key ID
also contains `target=`, and it does **not** contain the credential. The approving credential is recorded only in
the audit actor and on the source node row (`server/coord/ssh.go:210-222`).

#### 3.1.1 Principal binding (target)

A coordinator MUST issue the target-bound principal `<login>@<target FQDN>` (`core/sshcert/cert.go:122-129`),
where `<target FQDN>` is `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:33-35`) and
`<login>` is the request's `principal`. Every v0.3.0+ subspace sshd accepts a login `L` only with the principal
`L@<its own FQDN>` (§5.4, §5.6), so a certificate issued for one node is refused by every other node of the
tranche.

The coordinator appends the plain `<login>` as a second principal (compatibility for sshds that still match the
login name) when any of these holds (`sshPrincipalsFor`, `server/coord/ssh.go:238-254`):

| Condition | Why |
|---|---|
| the coordinator has no in-memory sync state for the target (no sync since the coordinator started) | its version is unknown |
| the target's last reported `client_version` is neither `dev` nor a release ≥ `v0.3.0` (`SSHBoundSince`, `server/coord/ssh.go:234-236`); this includes an empty or non-`vX.Y.Z` value | pre-v0.3.0 managed sshds match the plain login |
| the target reported `ssh_host_legacy: true` on its last sync **and** `ssh_port` 0 (no managed sshd running) | its system sshd was set up by a pre-v0.3.0 `setup-host` (§5.6) |

Versions are compared with `release.Compare` (`core/release/release.go:160-182`). The coordinator stores
`client_version` after `cleanVersion` (`server/coord/enroll.go:110-115`, `server/coord/nodeapi.go:192-193`).

**Interop note:** a certificate that carries the plain login opens **every** legacy host of the target tranche
that the source may reach on tcp/22 (any pre-v0.3.0 node, or a node whose system sshd still has a pre-v0.3.0
drop-in). Target-bound hosts refuse a plain-login-only certificate. The plain principal is decided per target at
issue time from the coordinator's in-memory state, so right after a coordinator restart every certificate carries
both principals until its target syncs.

#### 3.1.2 `source-address` (source)

The value is the source node's mesh IPv4 and then its mesh IPv6, each only if valid, as a single-address prefix
(`/32`, `/128`), joined with `,` and no spaces, e.g. `10.96.0.5/32` (`sourceAddress`,
`server/coord/ssh.go:256-267`). OpenSSH sshd refuses the certificate from any other client address, so a
certificate can only be used over the mesh from the node that requested it.

- If the source node has no mesh address, the coordinator MUST NOT issue a certificate; v0.5.6 answers 409
  `calling node has no mesh address` (`server/coord/ssh.go:198-201`).
- `source-address` is a critical option: an sshd that does not understand it must refuse the certificate. OpenSSH
  has supported it since certificates were introduced.

#### 3.1.3 Extensions (forwarding)

`DefaultUserExtensions` is `{permit-pty}`; `ForwardingExtensions` adds `permit-agent-forwarding`,
`permit-port-forwarding` and `permit-X11-forwarding` (`core/sshcert/cert.go:104-120`). The coordinator uses the
forwarding set when the requested `principal` is in `SSHGrant.Forwarding`: the principals listed in `ssh_as` of
any matching rule (the same rules that grant principals) that also has `ssh_forwarding: true`
(`core/policy/policy.go:336-382`, `server/coord/ssh.go:185-188`). A rule with `ssh_forwarding` and no `ssh_as`
fails policy validation (`rule N: ssh_forwarding needs ssh_as`, `core/policy/policy.go:72-74`).

**Interop note:** this applies to certificates for every target, v0.2.x nodes included: from a v0.5.6
coordinator, agent, X11 and port forwarding work only where policy sets `ssh_forwarding`, and `~/.ssh/rc` is
never run. v0.2.1 granted all five ssh-keygen default extensions to every certificate.

### 3.2 Host certificate (issued by `ssh-host-cert`)

Source: `server/coord/ssh.go:306-323`.

| Field | Value |
|---|---|
| CA | the **caller's** tranche `ssh-host-ca` |
| Subject key | the caller's sshd host key from `public_key` |
| Type | 2 (host) |
| Serial | random uint64 |
| Key ID | `host=<fqdn>` |
| Principals | `[<fqdn>, <mesh IPv4 text form>]`, in that order |
| Valid after | `now − 60 s` |
| Valid before | `now + 30 days` (`SSHHostCertLifetime = 720 h`, `server/coord/ssh.go:32`) |
| Critical options | none (signing refuses critical options on host certificates, `core/sshcert/cert.go:272-274`) |
| Extensions | none |

`<fqdn>` is `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:33-35`). Since v0.3.0 the response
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
| known_hosts CA line (`known_hosts` in the `ssh-cert` response) | `@cert-authority *.<target tranche>.<mesh_domain>,<target mesh IPv4> ssh-ed25519 <base64>` (no comment) | `server/coord/ssh.go:207-209`, `core/sshcert/privkey.go:166-175` |
| TrustedUserCAKeys line (`user_ca` in the `ssh-host-cert` response) | `ssh-ed25519 <base64> subspace <tranche name> user CA` | `server/coord/ssh.go:318`, `core/sshcert/privkey.go:179-181` |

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

- mTLS with the node certificate (v0.5.6 clients reach the coordinator under its mesh TLS name, see 03),
- a per-node rate limit, checked after node authentication and before the handler: `ssh-cert` allows a burst of
  30 calls and then one more every 2 s; `ssh-host-cert` a burst of 10 and then one more every 10 min. Over the
  limit the coordinator answers **429** `{"error":"too many requests; try again in <N>s"}` with a
  `Retry-After: <N>` header (`server/coord/limits.go:33-80`, `server/coord/nodeapi.go:37-41`,
  `server/coord/nodeapi.go:158-165`). The limits are kept in memory and reset on restart,
- JSON bodies of at most 1 MiB,
- unknown fields ignored (`encoding/json` without `DisallowUnknownFields`),
- errors returned as `{"error":"<text>"}`.

Source: `server/coord/nodeapi.go:32-64`, `server/coord/nodeapi.go:125-165`.

### 4.1 `POST /api/v1/node/ssh-cert`

**Authentication:** the node certificate (`nodeAuth`). The caller is the **source** node.

**Request: `SSHCertRequest`** (`core/api/api.go:417-423`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `target` | string | yes | Target node: the node name, the FQDN, or the mesh IPv4 in text form. Matching is case-insensitive and one trailing `.` is removed. |
| `principal` | string | yes | Login name to certify |
| `public_key` | string | yes | Ephemeral public key as one authorized_keys line (`ssh-ed25519 AAAA… [comment]`). Ed25519 or P-256. |
| `approval` | string | omitempty | Approval ID from an earlier 428 response |

Target resolution (`server/coord/ssh.go:70-80`):

- The coordinator scans **all** nodes in store order and picks the first node where any of these holds:
  - `name == target`,
  - `fqdn == target`,
  - `mesh_ip4 == target`.
- Node names are globally unique (`server/db/db.go:336-337`).

**Visible targets (new in v0.5.6;** `server/coord/ssh.go:111-120`**).** A target is *visible*
to the caller when `Grants(caller, target)` or `Grants(target, caller)` is non-empty at the
time of the request (`04-netmap-and-policy.md` §2.7). That is the condition under which the
target is a peer in the caller's map (04 §5 step 3), reply-only peers included, and it is
computed from the store, not from what the caller's last map held. It follows that a
target is never visible to a caller that is not active, that a node is not visible to
itself, and that relay-tranche nodes and nodes that are not active are visible to nobody.

The coordinator MUST give a target that is found but not visible **exactly the answer of a
target that does not exist**: status 403 and
`{"error":"no node \"<target>\" that this node can reach"}`, where `<target>` is the request's
`target` string as the caller sent it (Go `%q` quoting), not the resolved node's name. The
answer MUST be the same whether the caller named the node by name, by FQDN or by mesh
address, and MUST NOT depend on anything about the node found. Up to v0.5.5 only an unknown
target got the unknown-target answer (then worded
`no node "<target>" (or you may not see it)`), and every existing node went on to the policy
check, whose refusal names the target's tranche and level or its status. By upstream's
account "any enrolled node (a quarantined one too) could list names and mesh addresses in
every tranche" (commit 2358e75).

A target that **is** visible but that the caller may not log in to keeps a distinct answer:
the 403 of the flow check or of the principal checks in the table below. The first
discloses the tranche names and levels of both nodes, for example
`"edge" (level 2) can never open connections to more-trusted "core" (level 0); no pinhole or
route covers tcp/22` (`core/policy/policy.go:224-239,315-333`). Of that, the caller's map
already holds the visible target's name and tranche name (04 §8.3); the level of the
target's tranche is not in the map, and this answer still gives it.

**Response: `SSHCertResponse`** (`core/api/api.go:425-435`)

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

The `port` value comes from the coordinator's **in-memory** sync state for the target (`server/coord/ssh.go:183`,
`server/coord/ssh.go:228-230`). After a coordinator restart it is 0 until the target syncs again.

**Processing order** (`server/coord/ssh.go:86-232`):

1. The coordinator checks that the caller's certificate identity strictly matches the store.
2. It parses the body and the `public_key`.
3. It runs policy checks, in this order: the source node exists; the target is found and visible to the caller
   (above; one answer for both failures since v0.5.6); and `SSHAccess(src, dst)` succeeds. That
   check requires the flow `src → dst tcp/22` to be allowed and at least one `ssh_as` grant
   (`core/policy/policy.go:353-382`).
4. It checks that `principal` is in the granted list.
5. If touch is required: it handles the approval (§4.2).
6. It computes the principals (§3.1.1), the extensions (§3.1.3) and `source-address` (§3.1.2). With no source
   mesh address it answers 409.
7. It signs and audits, and returns 200.

The policy checks are re-run on **every** call, including each poll of a pending approval. The rate limit counts
every call too, polls included.

**Statuses**

| Status | Body | When |
|---|---|---|
| 200 | `SSHCertResponse` with `certificate`, `known_hosts`, `fqdn`, `address`, `valid_before`, and `port` if known | issued |
| 400 | `{"error":"malformed request"}` | body is not JSON for the struct |
| 400 | `{"error":"bad SSH public key"}` | `public_key` unparseable or unsupported type |
| 401 | `{"error":"node certificate required"}`, `"node certificate not valid"` or `"node certificate revoked or node deleted"` | `nodeAuth` |
| 403 | `{"error":"node not found"}` | source row vanished |
| 403 | `{"error":"no node \"<target>\" that this node can reach"}` | target not found, or found but not visible to the caller: no grant to it or from it (**changed in v0.5.6**: the text, and that it now covers invisible targets; up to v0.5.5 `no node \"<target>\" (or you may not see it)`, for a target not found only) |
| 403 | `{"error":"<policy reason>"}` | target visible, but the flow check for tcp/22 denied (the text comes from the policy engine). Since v0.5.6 the reasons left are the ceiling, owner-scope and restriction ones: the "not active", "is a relay" and "same node" reasons belong to targets that are not visible |
| 403 | `{"error":"no policy rule grants an SSH principal on this node"}` | no `ssh_as` grant |
| 403 | `{"error":"you may log in to <target node name> as <p1>, <p2> only"}` | principal not granted (list sorted) |
| 409 | `{"error":"node identity changed; renew first"}` | owner or tranche in the certificate ≠ store (`strict` false) |
| 409 | `{"error":"calling node has no mesh address"}` | the source has neither a mesh IPv4 nor a mesh IPv6 (**new in v0.3.0**) |
| 428 | `{"approve_url":"<origin>/ssh-approve?id=<id>","approval":"<id>"}` | touch required and not yet approved |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After` | per-node rate limit (**new in v0.3.0**) |
| 500 | `{"error":"no SSH user CA for the target tranche"}` or a signing error | |

Example 200 (target running v0.3.0 or later):

```json
{"certificate":"ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t...",
 "known_hosts":"@cert-authority *.cloud.mesh.example.net,10.97.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...",
 "fqdn":"vps.cloud.mesh.example.net","address":"10.97.0.7","port":41822,
 "valid_before":"2026-11-21T09:15:03.123456789Z"}
```

Its certificate has the principals `["ec2-user@vps.cloud.mesh.example.net"]`, the critical options
`{"source-address":"10.96.0.5/32"}` and the extensions `{"permit-pty":""}`.

`<origin>` is `https://<control_host>`.

### 4.2 Touch approval (HTTP 428 flow) (normative)

Touch is required when either of these holds (`core/policy/policy.go:358-375`):

- any matching policy rule with `ssh_as` has `require_touch`,
- the **target's tranche is `exposed`** (this is always the case for `exposed` tranches).

Coordinator state is an **in-memory** map, `approval id → {src node, dst node, principal, owner user, expires,
approved, approvedBy}` (`server/coord/ssh.go:46-56`). A coordinator restart drops all pending approvals.

| Constant | Value |
|---|---|
| `sshTouchTTL` | 3 min from creation (`server/coord/ssh.go:33`) |
| `maxSSHTouchesPerNode` | 16 pending entries per source node (`server/coord/ssh.go:34-35`, **new in v0.3.0**) |
| Approval ID | 12 random bytes, base64url without padding (16 chars) (`server/coord/ssh.go:58-62`) |

Coordinator behavior on an `ssh-cert` call when touch is required (`server/coord/ssh.go:136-174`):

1. The ID in `approval` is **valid** if all of these hold:
   - it exists,
   - its src, dst and principal equal this request's,
   - `now < expires`.
2. If it is valid **and approved**: the coordinator deletes it (single use) and issues the certificate. The audit
   actor is the approving user's session (user, credential, auth class). If the approver has a credential ID, the
   coordinator also sets the source node's `LastCredentialID` and `LastCredentialAt` (`server/coord/ssh.go:210-222`).
3. If it is valid but **not approved**: the coordinator returns 428 with the **same** ID.
4. If it is invalid, missing or expired: the coordinator purges every expired entry and counts this source
   node's unexpired entries. If there are 16 or more, it deletes the one that expires first (the oldest). It then
   creates a fresh entry with a new ID, `expires = now + 3 min`, and owner = the source node's owner, and returns
   428 with the new ID.

**Interop note:** with the per-node bound, a node that starts more than 16 approvals within 3 minutes silently
drops its oldest pending ones; a later poll with a dropped ID gets a fresh ID (step 4), and the user must approve
again.

Approval (web, `server/web/web.go:674-709`, `server/coord/ssh.go:332-364`):

- `GET /ssh-approve?id=<id>`:
  - Without a web session: 303 to `/?next=` + url.QueryEscape(`/ssh-approve?id=<id>`). `/ssh-approve` is one of
    the pages sign-in may return to (`server/web/web.go:135-154`; see `02-enrollment-and-web.md`).
  - With a session: it looks up the entry. The entry must exist, have owner == session user, not be expired and not
    be already approved. If so, it renders the approval page (source name, target name, principal, expiry), 200.
    Otherwise it renders the error page with 404.
- `POST /api/ssh/approve` with body `{"id":"<id>"}`:
  - It goes through the web API wrapper: `Origin` MUST equal the coordinator origin and `Content-Type` MUST be
    `application/json`, else 403. See `02-enrollment-and-web.md`.
  - It requires a session that is **fresh**, meaning issued ≤ `StepUpWindow` = 5 min ago
    (`server/auth/auth.go:32`, `server/auth/auth.go:588`).
  - Responses:

    | Status | Body | When |
    |---|---|---|
    | 200 | `{"ok":true}` | approved |
    | 401 | `{"error":"not signed in"}` | no web session |
    | 400 | `{"error":"malformed JSON"}` | body is not JSON |
    | 401 | `{"error":"please sign in again with your security key to continue"}` | session not fresh (checked before the ID) |
    | 400 | `{"error":"unknown or expired SSH approval"}` | unknown or expired entry, or owner ≠ user |

  - Approving an already approved, unexpired entry succeeds again.
- The page script (`server/web/static/app.js:247-262`) gets the fresh session by running a full WebAuthn sign-in
  (`/api/login/begin` → `navigator.credentials.get` → `/api/login/finish`) and then calling `/api/ssh/approve`.
  This is how the "hardware key touch" is enforced. After the classical sunset, the sign-in itself must be PQ (spec §3b).

**Client obligations** (`client/cmd/subspace/ssh.go:56-81`, `client/control/control.go:196-218`):

- A client MUST treat both 200 and 428 as a decoded `SSHCertResponse`.
- If `certificate` is empty, it MUST show `approve_url` to the user and re-POST the same request with
  `approval` = the returned `approval`.
- v0.5.6 polls every **2 s** and gives up after **3 min** (checked after each response). Any error, a 429
  included, ends the loop.
- A client SHOULD reuse the returned ID each time, because a new ID requires a new approval.

---

### 4.3 `POST /api/v1/node/ssh-host-cert`

**Authentication:** the node certificate. The coordinator issues a host certificate for the caller's own sshd.

**Request: `SSHHostRequest`** (`core/api/api.go:437-440`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `public_key` | string | yes | Host public key line (`ssh-ed25519 AAAA… [comment]`) |

**Response: `SSHHostResponse`** (`core/api/api.go:442-453`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `certificate` | string | always present | Host certificate line (§2.4, §3.2) |
| `user_ca` | string | always present | TrustedUserCAKeys line for the caller's tranche (§3.4) |
| `valid_before` | time | always present, RFC 3339 with nanoseconds | `now + 30 days` |
| `fqdn` | string | omitempty (**new in v0.3.0**) | The caller's FQDN, the name its user certificates are bound to (§3.1.1). v0.5.6 always sets it. |

A v0.3.0+ coordinator MUST return `fqdn`. A client MUST read an absent `fqdn` as "this coordinator issues
plain-login certificates" and then not bind principals (§5.4, §5.6, §8).

**Statuses** (`server/coord/ssh.go:269-324`)

| Status | Body |
|---|---|
| 200 | `SSHHostResponse` |
| 400 | `{"error":"malformed request"}` or `{"error":"bad SSH host key"}` |
| 401 | `nodeAuth` errors (as in §4.1) |
| 403 | `{"error":"node is not active"}`: the node is missing or not `Active` (quarantined, disabled, key-expired; see `04`) |
| 409 | `{"error":"node identity changed; renew first"}` |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After` (burst 10, then one per 10 min) |
| 500 | `{"error":"tranche SSH CAs missing"}` or a signing error |

**Audit (informative):** both endpoints insert an `SSHLogRow` (kind `user` or `host`, node, target, principals as
put in the certificate, key ID, touch flag, issued, expires) (`server/coord/ssh.go:223-224`,
`server/coord/ssh.go:319-322`). In v0.5.6 the SSH log is a journal table, kept outside memory and snapshots (13).

---

## 5. Managed sshd on the client

Source: `client/sshd/sshd.go`, `client/daemon/daemon.go:274-282`, `client/daemon/daemon.go:751-795`.

### 5.1 Wanted state (normative for interop)

The daemon runs its own OpenSSH `sshd` instance. It never edits the system sshd. The instance is **on** when all
of these hold:

- the node setting is on (`subspace ssh server on|off`, persisted as `SSHServerOff`; the default is on),
- a network map exists and is not `quarantined`,
- `now < lease_expires`,
- the node has a mesh address.

The wanted state also carries the tranche and the node's own FQDN from the current map (`Self.Tranche`,
`Self.FQDN`; `client/daemon/daemon.go:763-767`, `client/sshd/sshd.go:63-70`).

The daemon reconciles every **1 min**. It also reconciles at once on a poke, which `SetSSHServer` sends
(`client/daemon/daemon.go:751-795`).

When the managed sshd's port changes, the daemon immediately re-syncs. The client MUST report the listening port
as `ssh_port` in `SyncRequest`, or 0 or omitted when sshd is not running (`core/api/api.go:110-113`,
`client/daemon/daemon.go:381-382`). The coordinator:

- adds this port to any grant that covers tcp/22,
- publishes it as the peer's `ssh_port`,
- returns it in `SSHCertResponse.port`,
- uses `ssh_port == 0` together with `ssh_host_legacy` to decide whether to add the plain login (§3.1.1).

A v0.3.0+ client MUST also send `ssh_host_legacy: true` (`SyncRequest`, bool, omitempty, `core/api/api.go:124-128`)
on every sync while the `setup-host` drop-in for the system sshd exists and contains no
`AuthorizedPrincipalsCommand ` directive (`client/sshd/sshd.go:551-560`, `client/daemon/daemon.go:382`).

### 5.2 Binary and port selection

- **sshd binary:** the first regular, executable file among `/usr/sbin/sshd`, `/usr/local/sbin/sshd` and
  `/opt/homebrew/sbin/sshd`. If none exists, the state is `unavailable` (`client/sshd/sshd.go:47-58`).
- **Port** (`client/sshd/sshd.go:434-452`): the daemon tries, in order, the previous port (if any), then
  `41822 … 41837` (`DefaultPort = 41822`, `portTries = 16`). It takes the first port that can be bound on
  `<mesh addr>:<port>` with TCP. If none can, it fails with `no free port in 41822-41837 on <addr>`.

### 5.3 Files (`<StateDir>/sshd/`, directory mode 0700)

| File | Mode | Content |
|---|---|---|
| `ssh_host_ed25519_key` | 0600 | Ed25519 host key, unencrypted `openssh-key-v1` PEM (`OPENSSH PRIVATE KEY`), comment `subspace-managed-sshd`. Created once and reused. |
| `ssh_host_ed25519_key.pub` | 0644 | `ssh-ed25519 <b64> subspace-managed-sshd\n` |
| `ssh_host_ed25519_key-cert.pub` | 0644 | `SSHHostResponse.certificate + "\n"` |
| `user_ca.pub` | 0644 | `SSHHostResponse.user_ca + "\n"` |
| `fqdn` | 0644 | **New in v0.3.0.** `SSHHostResponse.fqdn + "\n"` (just `"\n"` when the coordinator sent none) |
| `tranche` | 0644 | tranche name the certificate was fetched for, plus `"\n"` |
| `sshd_config` | 0600 | see §5.4; rewritten on every start |
| `sshd.pid` | — | written by sshd |

All writes go to `<name>.tmp` and are then renamed (`client/sshd/sshd.go:564-571`).

### 5.4 `sshd_config` (exact, `client/sshd/sshd.go:465-529`)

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
- The two `AuthorizedPrincipals*` lines (**new in v0.3.0**) are present only when the host certificate in use came
  with a non-empty `fqdn` (the *binding FQDN*); otherwise they are left out and the rest is the same
  (`client/sshd/sshd.go:480-482`).
- `<echo>` is the first of `/bin/echo`, `/usr/bin/echo` that is a regular file not writable by group or others
  (sshd requires a root-owned command path); if neither qualifies, `/bin/echo` (`client/sshd/sshd.go:503-516`).
  sshd runs the command without a shell, as `nobody`, and reads its output as the list of accepted principals;
  `%u` is the login name.
- The binding FQDN MUST be a lowercase DNS name: only `[a-z0-9.-]`, no leading, trailing or doubled dot, at most
  253 bytes (`client/sshd/sshd.go:531-542`). A host-certificate response whose `fqdn` fails this is treated as a
  failed fetch (`coordinator sent a bad host name "<fqdn>"`, `client/sshd/sshd.go:261-263`).
- `ClientAliveInterval 30`, `ClientAliveCountMax 480` and `TCPKeepAlive yes` are **new in v0.3.3**: sshd probes an
  idle client every 30 s and drops it after 480 unanswered probes (4 h) (`client/sshd/sshd.go:492-497`).

With the binding lines, OpenSSH accepts a user certificate for login `L` only if `L@<binding FQDN>` is one of its
principals. Without them (`AuthorizedPrincipalsFile none` alone) it accepts it only if `L` itself is a principal.
Together with `TrustedUserCAKeys` and the certificate's `source-address`, only certificates from the node's own
tranche user CA, issued for this node, and presented from the requesting node's mesh address can log in.

### 5.5 Lifecycle (informative)

- **Host certificate fetch:** the daemon fetches a host certificate (`ssh-host-cert`, 20 s timeout) when any of
  these holds (`client/sshd/sshd.go:255-287`):
  - the tranche changed,
  - the node's FQDN in the map differs from the one recorded at the last fetch (a rename or move; **new in
    v0.3.0**),
  - fewer than **7 days** remain (`renewBefore`),
  - the certificate file is missing.

  A running sshd is restarted for the same reasons and when the mesh address changes
  (`client/sshd/sshd.go:180-182`). If the fetch fails, the daemon keeps serving with the cached certificate while
  it is still valid for the same tranche, with the binding FQDN it already had. After a daemon restart it reloads
  the cached tranche, expiry and binding FQDN (`fqdn` file) from disk (`client/sshd/sshd.go:388-404`); a missing or
  invalid `fqdn` file leaves the recorded FQDN empty, which forces a fetch on the next start.
- **Startup checks:** before starting, the daemon runs `sshd -t -f <config>`. On Linux it creates `/run/sshd`
  (0755).
- **How sshd runs:**
  - Normally as a child: `sshd -D -e -f <config>`, with stderr logged. **New in v0.4.2:** stderr is a
    plain pipe, read until the last process holding it closes it, and sshd's exit is awaited
    separately (`client/sshd/sshd.go:308-339`). Session processes inherit that stderr and keep it
    open while their sessions last, so in v0.4.1 and earlier the daemon took "stderr closed" as
    "sshd exited" and stopping sshd hung while any session was open. It held the daemon lock, so
    every CLI command, `down`, quarantine and the re-exec of `subspace update` hung with it, and
    the update then rolled back. This affects nodes whose daemon is not under systemd (macOS, and
    Linux run by hand); under systemd sshd runs as a separate unit.
  - When the daemon itself runs under systemd (Linux with `INVOCATION_ID` set, `client/daemon/daemon.go:274-277`),
    as a transient unit instead: `systemctl reset-failed subspace-sshd`, then `systemd-run --unit=subspace-sshd
    --description="subspace mesh sshd" --collect --quiet --property=KillMode=process --property=Restart=no
    <sshd> -D -e -f <config>`. Stopping that unit leaves established sessions alone
    (`client/sshd/sshd.go:360-386`). This is unchanged from v0.2.1.
- **Restart backoff after a failure:** `min(2^min(n,6) × 5 s, 5 min)`. That is 10 s, 20 s, 40 s, 80 s, 160 s,
  then 300 s (`client/sshd/sshd.go:202-204`).
- **Stop:** SIGTERM, then SIGKILL after 5 s; open sessions are not ended (v0.5.6 no longer waits for
  them, see above). Under systemd: `systemctl stop subspace-sshd`
  (`client/sshd/sshd.go:215-238`).
- **Status `ssh_server.state`:** one of `off | running | starting | restarting | unavailable | error`
  (`client/sshd/sshd.go:72-79`, `client/sshd/sshd.go:120-139`, `client/daemon/daemon.go:1088-1103`).

### 5.6 `subspace ssh setup-host` (informative)

This command uses the **system** sshd instead of the managed one (`client/cmd/subspace/ssh.go:184-255`). It needs
root (the CLI checks, and the daemon's `sshhost` command is root-only, 12 §12.2.4), and it:

1. Reads `<host-key>.pub` (default `/etc/ssh/ssh_host_ed25519_key.pub`).
2. Asks the daemon (socket command `sshhost`, `key` = the line) to call `ssh-host-cert`.
3. Writes `<host-key>-cert.pub` and `/etc/ssh/subspace_user_ca.pub`.
4. Writes `/etc/ssh/sshd_config.d/50-subspace.conf` (`client/sshd/sshd.go:547-549`) containing, in order:
   `# Managed by subspace (subspace ssh setup-host)`, `HostCertificate <cert file>`,
   `TrustedUserCAKeys /etc/ssh/subspace_user_ca.pub`; then, **new in v0.3.0**, when the response has an `fqdn`,
   `AuthorizedPrincipalsCommand <echo> %u@<fqdn>` and `AuthorizedPrincipalsCommandUser nobody` (as in §5.4); and,
   with `--mesh-only`, `ListenAddress <mesh IP>`.
   - An `fqdn` that is not a valid lowercase DNS name fails the command (`coordinator returned a bad host name
     "<fqdn>"`) after the certificate and CA files are written but before the drop-in is.
   - An absent `fqdn` prints `warning: the coordinator predates target-bound SSH certificates; re-run setup-host
     after it is upgraded` to stderr and writes no binding.
5. Validates with `sshd -t`, removing the drop-in on failure.
6. Runs `systemctl reload sshd` (or `ssh`).

There is no automatic renewal: the user must re-run it within 30 days.

A drop-in without `AuthorizedPrincipalsCommand ` (written by a pre-v0.3.0 `setup-host`, or against a coordinator
that sent no `fqdn`) makes the daemon report `ssh_host_legacy` (§5.1) until `setup-host` is re-run.

Note: docs/spec.md §7 mentions `subspace ssh harden`. v0.5.6 has no such command; `setup-host --mesh-only` is
the nearest equivalent.

### 5.7 `subspace evict-ssh` (informative, new in v0.3.3)

`subspace evict-ssh [-n] [--socket PATH]` ends every SSH session that came in over the mesh
(`client/cmd/subspace/evict.go:25-113`). It needs root unless `-n` (list only). It reads `status` for the node's
mesh addresses (`mesh_ip`, `mesh_ip6`), the managed sshd port and the peers, then finds the TCP sockets held by
processes whose name starts with `sshd` (Linux: `/proc/net/tcp`, `/proc/net/tcp6` and `/proc/<pid>/comm`; macOS:
`/usr/sbin/lsof -nP -a -c sshd -iTCP -F pfnT`; other OSes fail with `evict-ssh is not supported on this
platform`). A session qualifies when it is established, its local address is a mesh address, and its local port
is 22, the managed sshd port, or a port an `sshd*` process listens on (`client/cmd/subspace/evict.go:165-188`).
It prints `session from <peer fqdn> (<ip>) to port <p>` once per remote endpoint, sends SIGTERM to each owning
process (its own ancestor processes last), SIGKILL to those still alive after 2 s, and prints `ended <n>
session(s); new logins are still accepted (subspace ssh server off refuses them)`.

**Since v0.5.3** `subspace update` uses the same socket listing and the same test for a mesh session to find
the SSH session it runs in (the qualifying sessions whose `sshd*` process is one of its own ancestors,
`client/cmd/subspace/evict.go:115-163`), and ends that session, and only that one, with SIGTERM after it has
printed its result (12 §12.1.10). `evict-ssh` itself is unchanged.

---

## 6. Client `subspace ssh` flow

Source: `client/cmd/subspace/ssh.go:26-182`, `client/cmd/subspace/ssh.go:297-405`.

### 6.1 Command line

```
subspace ssh [options] [user@]node [options] [--] [command...]
```

- **Login:** taken from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`. Two different values are
  an error. The default is the local username.
- **`--socket PATH`:** belongs to subspace. The default is `/var/run/subspace.sock`.
- **Other `-x` options:** passed to ssh. Options in `BbcDEeFIiJLlmOoPpQRSWw` consume the next argument
  (`client/cmd/subspace/ssh.go:306-307`).
- **Remote command:** the first non-option after the node, or everything after `--`.
- **Subcommands:** `subspace ssh server on|off|status` and `subspace ssh setup-host`.

`subspace ssh` does not need root: the daemon lets members of the CLI socket's group run `sshcert` and `status`
(12 §12.2.4).

### 6.2 Steps

1. The client generates a fresh **Ed25519** key in memory. Its public line has the comment `subspace-ephemeral`.
2. It calls the daemon over the local socket with
   `{"cmd":"sshcert","ssh":{"target":…,"principal":…,"public_key":…[,"approval":…]}}`. The daemon forwards the
   request to `POST /api/v1/node/ssh-cert` with a 20 s timeout and returns
   `{"status":{…},"ssh":<SSHCertResponse>}` or `{"status":{…},"error":"…"}`, where `status` is the Go zero
   `Status` (the daemon does not fill it for this command) (`client/daemon/socket.go:169-174`,
   `client/daemon/daemon.go:1250-1259`).
   - The client returns errors from the coordinator as `coordinator: <msg> (HTTP <code>)`.
   - On a 428 it prints `"<target> requires a security-key touch for each login. Approve it here:\n\n  <approve_url>\n\nWaiting...\n"`
     to stderr once. It then polls every 2 s for up to 3 min (§4.2).
3. **New in v0.3.0:** it sends `status` and checks the coordinator-supplied parts of the ssh command line
   (`client/cmd/subspace/ssh.go:83-91`, `client/cmd/subspace/ssh.go:133-151`):
   - `address` MUST parse as an IP address with no zone, in canonical text form, else `coordinator returned a bad
     target address "<a>"`;
   - `fqdn` MUST be a lowercase DNS name as in §5.4, else `coordinator returned a bad target name "<f>"`;
   - `address` MUST equal the `mesh_ip` of a peer in the current map, else `target address <a> is not a mesh peer
     of this node (try again once the network map has the target)`.
4. It writes these files to a new temp directory `subspace-ssh-*`:
   - `id`: the private key, openssh-key-v1, 0600,
   - `id-cert.pub`: the certificate plus `\n`, 0600,
   - `known_hosts`: the `known_hosts` line plus `\n`, 0600.
5. It runs the system `ssh` (from `PATH`) as a child (`client/cmd/subspace/ssh.go:153-182`):

   ```
   ssh -i <dir>/id -o CertificateFile=<dir>/id-cert.pub -o IdentitiesOnly=yes
       -o UserKnownHostsFile=<dir>/known_hosts -o GlobalKnownHostsFile=/dev/null
       -o StrictHostKeyChecking=yes -o HostKeyAlias=<fqdn>
       -o UpdateHostKeys=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
       -l <login> [-p <port> if port != 0] <user ssh options...>
       -o ServerAliveInterval=20 -o ServerAliveCountMax=90
       -- <address> [command...]
   ```

   - The keepalive options are **new in v0.3.3**. They come after the caller's options; ssh keeps the first value
     it sees for an option, so a caller's `-o ServerAliveInterval=…` or `-o ServerAliveCountMax=…` wins. With the
     defaults ssh probes every 20 s and gives up after 90 unanswered probes (30 min).
   - The address follows `--` (**new in v0.3.0**), so nothing the coordinator returns can be read as an option.
6. It deletes the temp directory and exits with ssh's exit status.

Interop consequences:

- The target MUST present a host certificate signed by its tranche host CA, with the FQDN as a principal.
  `known_hosts` matches because the FQDN is under `*.<tranche>.<mesh_domain>`.
- The target sshd MUST trust that tranche's user CA and accept the certificate's principals for the login:
  `<login>@<its FQDN>` on v0.3.0+ sshds (§5.4, §5.6), the plain `<login>` on legacy ones (§3.1.1).
- The connection comes from the source node's mesh address, which `source-address` requires: `subspace ssh`
  connects to the target's mesh IPv4, so the OS picks the mesh address as the source.
- A coordinator MUST return `address` as the target's mesh IPv4 in canonical form and `fqdn` in lowercase; any
  other value makes a v0.3.0+ client refuse to run ssh.

---

## 7. Docs vs. code

- spec §7: the key ID includes "credential". v0.5.6 omits it and adds `target=` (§3.1).
- spec §7: `subspace ssh harden`. In v0.5.6 this is `setup-host --mesh-only` (§5.6).
- spec §7: touch is "the default for `exposed` tranches". In v0.5.6 the target tranche being exposed **forces**
  touch, and policy cannot turn it off (`core/policy/policy.go:373-375`).
- spec §7: every subspace sshd accepts only `<login>@<its own FQDN>` through `AuthorizedPrincipalsCommand /bin/echo
  %u@<fqdn>`. In v0.5.6 the echo binary may also be `/usr/bin/echo` (§5.4), and an sshd whose host certificate came
  without `fqdn` accepts the plain login instead.
- spec §7 compatibility: the plain login is added for "clients before v0.3.0". v0.5.6 also adds it for targets
  whose reported version is empty or not a `vX.Y.Z` release other than `dev` (§3.1.1).
- `core/api/api.go:447-452` and `client/sshd/sshd.go:459-462` say an empty `fqdn` comes from "coordinators before
  v0.2.1". The v0.2.1 coordinator sends none either; the first that sends it is v0.3.0 (commit `5bdfc8d` moved the
  cutoff without updating these comments).

## 8. Mixed-version interop

The binding cutoff is **v0.3.0** (`SSHBoundSince`). v0.3.0–v0.3.2 were never documented; their SSH behavior is
v0.5.6's without the keepalives (§5.4, §6.2), which are new in v0.3.3.

| Coordinator | Target sshd | Certificate principals | Result |
|---|---|---|---|
| v0.5.6 | v0.3.x managed sshd, or system sshd set up by a v0.3.x `setup-host` | `[L@fqdn]` (plus `L` while the coordinator hasn't seen the target since its restart) | Login works; the certificate opens only this node. |
| v0.5.6 | v0.2.x or v0.1.x managed sshd | `[L@fqdn, L]` | Login works; the certificate also opens every other legacy host of the tranche the source may reach on tcp/22 (§3.1.1). **Changed in v0.5.5:** a v0.1.x target is out of reach of a source node on v0.5.5 or later, whatever the certificate says, because the two have no PQ PSK and so no mesh traffic (06 §10.2); for such a target the row matters only to source nodes on v0.5.4 or earlier. |
| v0.5.6 | v0.3.x node using a system sshd with a pre-v0.3.0 drop-in, managed sshd off | `[L@fqdn, L]` (the node reports `ssh_host_legacy`) | Login works; re-run `setup-host` to bind. |

Further notes:

- **Source clients:** a v0.2.x `subspace ssh` against a v0.5.6 coordinator works unchanged; it does not check
  `address` against its peers, passes no keepalives, and puts the address after the user's options without a `--`.
- **Invisible targets (v0.5.6 coordinator, any client):** the change of §4.1 is in the coordinator alone. A
  client of any version shows the new answer as `coordinator: no node "<target>" that this node can reach
  (HTTP 403)` (§6.2), for a target it has no grant to or from as for one that does not exist; from a coordinator
  up to v0.5.5 it gets the policy reason for the former. No client parses the text. A v0.3.0 or later client
  could not have used a certificate for such a target anyway: it refuses an `address` that is not a peer in its
  map (§6.2 step 3).
- **Forwarding and `~/.ssh/rc`:** from a v0.5.6 coordinator every certificate, also for v0.2.x targets and
  sources, is terminal-only unless policy sets `ssh_forwarding` (§3.1.3). Tooling that relied on agent or port
  forwarding through `subspace ssh` needs a policy change.
- **`source-address`:** from a v0.5.6 coordinator every certificate, also one requested by a v0.2.x client, is
  usable only from the source node's mesh address. A certificate copied to another host, or used through a jump
  host, is refused.
- **v0.2.x coordinators:** an enrolled v0.3.x client reaches the coordinator only under its mesh TLS name, which
  v0.2.x coordinators don't serve (03), so v0.3.x nodes can't use a v0.2.x coordinator for SSH at all. The
  fallbacks for an absent `fqdn` (§4.3, §5.4, §5.6) matter for coordinators that omit it.
- **Stale binding (informative):** at each host-certificate fetch the managed sshd records the map's FQDN even
  when the response has no `fqdn`. A v0.3.x daemon that got its host certificate from a coordinator that sends no
  `fqdn` therefore keeps running without the binding, and refuses `[L@fqdn]`-only certificates, until the
  certificate is renewed (about 23 days after the fetch), the node is renamed or moved, or the daemon restarts (the
  empty `fqdn` file then forces a fetch, `client/sshd/sshd.go:388-404`). A coordinator that issues target-bound
  certificates MUST therefore always send `fqdn`.

## 9. Open questions

- If a tranche's user CA exists but its host CA does not, `handleSSHCert` calls `.Public()` on a nil key
  (`server/coord/ssh.go:207-209`). This would panic. Both keys are created together, so it is not reachable in
  practice.
- The SSH CA key rotation procedure is not in v0.5.6 code; there is no rotation command for SSH CAs.
- A touch approval is consumed (step 2 of §4.2) before the `source-address` check, so a source node without a mesh
  address would burn the user's approval and get 409. Nodes outside the relay tranche always have a mesh IPv4, so
  this is not reachable in practice.
