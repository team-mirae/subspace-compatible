<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 09. Safe SSH: SSH CAs, certificates, managed sshd, touch approval

Release: **v0.5.7** (source snapshot commit `a622154`). Paths cited as `path:LINE` are relative to the
snapshot root.

This document covers:

- the per-tranche SSH user and host CAs,
- the exact OpenSSH certificate profiles the coordinator issues, including the binding of user certificates to
  their target and source (§3.1–§3.2),
- the two node endpoints `POST /api/v1/node/ssh-cert` and `POST /api/v1/node/ssh-host-cert`, including the
  HTTP 428 touch-approval flow,
- the daemon's managed `sshd`,
- the client `subspace ssh` flow, `subspace ssh setup-host` and `subspace evict-ssh`,
- how v0.5.7 behaves toward older clients and coordinators (§8).

**Changed in v0.5.7** (everything else in this document is as in v0.5.6):

- User certificates carry exactly one principal, `<login>@<target FQDN>`. The compatibility path that added the
  plain login for targets that looked old is removed, and with it the version gate on SSH principals (§3.1.1, §8).
- `ssh_host_legacy` is still sent by clients and stored by the coordinator, and nothing reads it (§3.1.1, §5.1).
- The managed sshd never starts without the FQDN its principals are bound to, and a host-certificate response
  without a valid `fqdn` is an error (§4.3, §5.4, §5.5).
- `subspace ssh setup-host` requires the FQDN, writes `AuthorizedPrincipalsFile none` next to the principals
  command, checks the effective configuration with `sshd -T`, and puts the previous drop-in back when a check
  fails (§5.6).

The endpoints, their statuses and rate limits, every certificate field other than the principals, touch approval
and the `subspace ssh` flow are unchanged.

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
  tranche's X.509 intermediate (`server/coord/coord.go:158-205`).
- The keys are sealed with the KEK like every other CA key: the sealed value is the 32-byte Ed25519 seed
  (`server/ca/ca.go:227-235`, `server/ca/ca.go:99-110`, `server/ca/ca.go:358-365`); see `01-pki.md`.
- A coordinator MUST NOT share an SSH CA key between tranches. A certificate from one tranche's CA is useless on
  another tranche's nodes, because each node trusts only its own tranche's user CA (spec §3c, §7).
- The built-in relay tranche has **no** SSH CAs. It is created by `server/coord/relay.go:79`, not by `AddTranche`
  (`core/model/model.go:267-272`). See `08-relay-coordinator.md`.

**Interop note:** since v0.3.0 a tranche's user CA alone no longer lets a certificate log in to every node of the
tranche: each v0.3.0+ subspace sshd also requires the target-bound principal, and since v0.5.7 that is the only
principal the coordinator issues (§3.1.1). Trusting a tranche's user CA is still the root of SSH trust on a node,
which is why the v0.5.7 daemon lets only root choose the coordinator (12 §12.2.4).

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

Certificates are OpenSSH certificates as defined in OpenSSH `PROTOCOL.certkeys`. v0.5.7's encoder is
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

| # | Field | Encoding | v0.5.7 value |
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

v0.5.7's parser is canonical and rejects:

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
- There is no comment and no trailing newline; the server applies `strings.TrimSpace` (`server/coord/ssh.go:229`,
  `server/coord/ssh.go:304`).
- Clients write the line plus `"\n"` to a `*-cert.pub` file.

---

## 3. Certificate profiles (normative)

### 3.1 User certificate (issued by `ssh-cert`)

Source: `server/coord/ssh.go:179-204`, `server/coord/ssh.go:237-248`.

| Field | Value |
|---|---|
| CA | the **target** node's tranche `ssh-user-ca` |
| Subject key | the caller's ephemeral key from `public_key` |
| Type | 1 (user) |
| Serial | uniformly random uint64 |
| Key ID | `user=<owner username> node=<source node name> tranche=<target tranche name> target=<target node name> req=<reqID>` |
| Principals | exactly one: `<principal>@<target FQDN>` (§3.1.1). **Changed in v0.5.7:** up to v0.5.6 the plain `<principal>` followed as a second principal in the cases listed there |
| Valid after | `now − 60 s` (Unix seconds, truncated) |
| Valid before | `now + 300 s` (`SSHUserCertLifetime = 5 min`, `server/coord/ssh.go:30`) |
| Critical options | exactly one: `source-address` = the **source** node's mesh addresses (§3.1.2) |
| Extensions | `permit-pty` only; or `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding` when policy grants forwarding for the principal (§3.1.3). All are flags with empty values. Never `permit-user-rc`. |
| Reserved | empty |

In the key ID:

- `<reqID>` is 12 random bytes, base64url without padding (16 chars).
- `<owner username>` is the source node's owner.
- The same `reqID` is the audit row ID (`server/coord/ssh.go:180`, `server/coord/ssh.go:226-227`).

Note: docs/spec.md §7 says the key ID records "user, node, tranche, credential and request ID". v0.5.7's key ID
also contains `target=`, and it does **not** contain the credential. The approving credential is recorded only in
the audit actor and on the source node row (`server/coord/ssh.go:213-225`).

#### 3.1.1 Principal binding (target)

A coordinator MUST issue every user certificate with **exactly one** principal, the target-bound
`<login>@<target FQDN>` (`sshcert.TargetPrincipal`, `core/sshcert/cert.go:122-129`; `server/coord/ssh.go:183-187`),
where `<target FQDN>` is `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:33-35`) and
`<login>` is the request's `principal`. It MUST NOT add the plain `<login>`, or any other principal, for any
target: not for one on an old client version, not for one it has no report from, not for one that reports
`ssh_host_legacy`.
Every v0.3.0+ subspace sshd accepts a login `L` only with the principal `L@<its own FQDN>` (§5.4, §5.6), so a
certificate issued for one node is refused by every other node of the tranche.

**Changed in v0.5.7: the plain-login compatibility path is removed.** Up to v0.5.6 the coordinator appended the
plain `<login>` as a second principal, for sshds that still match the login name, when any of these held (the
function `sshPrincipalsFor` and the constant `SSHBoundSince = "v0.3.0"`; neither exists in the v0.5.7 source):

| Condition (coordinators v0.3.0 – v0.5.6 only) | Why it was there |
|---|---|
| the coordinator had no in-memory sync state for the target (no sync since the coordinator started) | its version was unknown |
| the target's last reported `client_version` was neither `dev` nor a release ≥ `v0.3.0`; this included an empty or non-`vX.Y.Z` value | pre-v0.3.0 managed sshds match the plain login |
| the target reported `ssh_host_legacy: true` on its last sync **and** `ssh_port` 0 (no managed sshd running) | its system sshd was set up by a pre-v0.3.0 `setup-host` (§5.6) |

Such a certificate opened **every** host of the target tranche whose sshd matches the plain login and that the
source could reach on tcp/22, and whether a target counted as one was the target's own report, or the absence of
any report after a coordinator restart (the comment at `server/coord/ssh.go:183-186`; upstream calls it
finding #31).

What a v0.5.7 coordinator does with the three inputs of that table:

- **No sync state for the target.** The certificate is the same. Only `port` in the response depends on the
  state (§4.1).
- **`client_version`.** Not read when a certificate is issued. v0.5.7 has no version gate on SSH principals
  (00 §9).
- **`ssh_host_legacy`.** The coordinator still accepts the field in `SyncRequest` and still stores it in the
  target's in-memory state (`server/coord/nodeapi.go:195-196`, `server/coord/coord.go:82-84`). Nothing reads it:
  it changes no certificate and no map, and a sync that differs from the node's previous one only in this field
  does not count as a change of the node's report (`server/coord/coord.go:390-391`).

**Interop note (targets that expect the plain login).** For these targets too a v0.5.7 coordinator answers 200
with a certificate whose only principal is `<login>@<target FQDN>`, and the target's sshd then refuses the login,
because it finds no principal it accepts:

- the managed sshd of a client before v0.3.0, whose configuration has `AuthorizedPrincipalsFile none` and no
  principals command: OpenSSH then accepts a certificate only if the login name itself is one of its principals;
- a system sshd whose `setup-host` drop-in has no principals command, written by a `setup-host` before v0.3.0 (or
  by a v0.3.0 – v0.5.6 one from a response without `fqdn`): `HostCertificate` and `TrustedUserCAKeys` only, to
  which the same OpenSSH rule applies.

The refusal happens at the target, at login; nothing in the coordinator's answer shows it. The remedy is on the
target: update its client to v0.3.0 or later (managed sshd), or re-run `sudo subspace ssh setup-host` there with
a client of v0.3.0 or later (§5.6). §8 lists the combinations.

**Interop note (coordinators up to v0.5.6).** A v0.5.7 node can be served by a coordinator of v0.3.0 – v0.5.6,
whose certificates carry the plain login as a second principal in the three cases above. A v0.5.7 sshd, managed
or set up by a v0.5.7 `setup-host`, accepts such a certificate through its `<login>@<FQDN>` principal only, and
only when that FQDN is its own.

#### 3.1.2 `source-address` (source)

The value is the source node's mesh IPv4 and then its mesh IPv6, each only if valid, as a single-address prefix
(`/32`, `/128`), joined with `,` and no spaces, e.g. `10.96.0.5/32` (`sourceAddress`,
`server/coord/ssh.go:237-248`). OpenSSH sshd refuses the certificate from any other client address, so a
certificate can only be used over the mesh from the node that requested it.

- If the source node has no mesh address, the coordinator MUST NOT issue a certificate; v0.5.7 answers 409
  `calling node has no mesh address` (`server/coord/ssh.go:201-204`).
- `source-address` is a critical option: an sshd that does not understand it must refuse the certificate. OpenSSH
  has supported it since certificates were introduced.

#### 3.1.3 Extensions (forwarding)

`DefaultUserExtensions` is `{permit-pty}`; `ForwardingExtensions` adds `permit-agent-forwarding`,
`permit-port-forwarding` and `permit-X11-forwarding` (`core/sshcert/cert.go:104-120`). The coordinator uses the
forwarding set when the requested `principal` is in `SSHGrant.Forwarding`: the principals listed in `ssh_as` of
any matching rule (the same rules that grant principals) that also has `ssh_forwarding: true`
(`core/policy/policy.go:336-382`, `server/coord/ssh.go:188-191`). A rule with `ssh_forwarding` and no `ssh_as`
fails policy validation (`rule N: ssh_forwarding needs ssh_as`, `core/policy/policy.go:72-74`).

**Interop note:** this applies to certificates for every target, v0.2.x nodes included: from a v0.5.7
coordinator, agent, X11 and port forwarding work only where policy sets `ssh_forwarding`, and `~/.ssh/rc` is
never run. v0.2.1 granted all five ssh-keygen default extensions to every certificate.

### 3.2 Host certificate (issued by `ssh-host-cert`)

Source: `server/coord/ssh.go:287-304`.

| Field | Value |
|---|---|
| CA | the **caller's** tranche `ssh-host-ca` |
| Subject key | the caller's sshd host key from `public_key` |
| Type | 2 (host) |
| Serial | random uint64 |
| Key ID | `host=<fqdn>` |
| Principals | `[<fqdn>, <mesh IPv4 text form>]`, in that order |
| Valid after | `now − 60 s` |
| Valid before | `now + 30 days` (`SSHHostCertLifetime = 720 h`, `server/coord/ssh.go:31`) |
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
| known_hosts CA line (`known_hosts` in the `ssh-cert` response) | `@cert-authority *.<target tranche>.<mesh_domain>,<target mesh IPv4> ssh-ed25519 <base64>` (no comment) | `server/coord/ssh.go:210-212`, `core/sshcert/privkey.go:166-175` |
| TrustedUserCAKeys line (`user_ca` in the `ssh-host-cert` response) | `ssh-ed25519 <base64> subspace <tranche name> user CA` | `server/coord/ssh.go:299`, `core/sshcert/privkey.go:179-181` |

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

- mTLS with the node certificate (v0.5.7 clients reach the coordinator under its mesh TLS name, see 03),
- a per-node rate limit, checked after node authentication and before the handler: `ssh-cert` allows a burst of
  30 calls and then one more every 2 s; `ssh-host-cert` a burst of 10 and then one more every 10 min. Over the
  limit the coordinator answers **429** `{"error":"too many requests; try again in <N>s"}` with a
  `Retry-After: <N>` header, `<N>` being the wait in seconds, rounded up (`server/coord/limits.go:42-65`,
  `server/coord/limits.go:161-171`, `server/coord/nodeapi.go:43-44`, `server/coord/nodeapi.go:161-168`). The
  limits are kept in memory and reset on restart. Both classes and their values are **unchanged in v0.5.7**;
  what v0.5.7 adds is a per-node limit on the node calls that had none (03),
- JSON bodies of at most 1 MiB,
- unknown fields ignored (`encoding/json` without `DisallowUnknownFields`),
- errors returned as `{"error":"<text>"}`.

Source: `server/coord/nodeapi.go:33-67`, `server/coord/nodeapi.go:128-168`.

### 4.1 `POST /api/v1/node/ssh-cert`

**Authentication:** the node certificate (`nodeAuth`). The caller is the **source** node.

**Request: `SSHCertRequest`** (`core/api/api.go:423-429`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `target` | string | yes | Target node: the node name, the FQDN, or the mesh IPv4 in text form. Matching is case-insensitive and one trailing `.` is removed. |
| `principal` | string | yes | Login name to certify |
| `public_key` | string | yes | Ephemeral public key as one authorized_keys line (`ssh-ed25519 AAAA… [comment]`). Ed25519 or P-256. |
| `approval` | string | omitempty | Approval ID from an earlier 428 response |

Target resolution (`server/coord/ssh.go:69-79`):

- The coordinator scans **all** nodes in store order and picks the first node where any of these holds:
  - `name == target`,
  - `fqdn == target`,
  - `mesh_ip4 == target`.
- Node names are globally unique (`server/db/db.go:336-337`).

**Visible targets (since v0.5.6, unchanged in v0.5.7;** `server/coord/ssh.go:110-119`**).** A target is *visible*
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

**Response: `SSHCertResponse`** (`core/api/api.go:431-441`)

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

The `port` value comes from the coordinator's **in-memory** sync state for the target (`server/coord/ssh.go:182`,
`server/coord/ssh.go:231-233`). After a coordinator restart it is 0 until the target syncs again.

**Processing order** (`server/coord/ssh.go:85-235`):

1. The coordinator checks that the caller's certificate identity strictly matches the store.
2. It parses the body and the `public_key`.
3. It runs policy checks, in this order: the source node exists; the target is found and visible to the caller
   (above; one answer for both failures since v0.5.6); and `SSHAccess(src, dst)` succeeds. That
   check requires the flow `src → dst tcp/22` to be allowed and at least one `ssh_as` grant
   (`core/policy/policy.go:353-382`).
4. It checks that `principal` is in the granted list.
5. If touch is required: it handles the approval (§4.2).
6. It sets the one principal (§3.1.1), the extensions (§3.1.3) and `source-address` (§3.1.2). With no source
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
| 403 | `{"error":"no node \"<target>\" that this node can reach"}` | target not found, or found but not visible to the caller: no grant to it or from it (changed in v0.5.6, unchanged in v0.5.7: the text, and that it covers invisible targets; up to v0.5.5 `no node \"<target>\" (or you may not see it)`, for a target not found only) |
| 403 | `{"error":"<policy reason>"}` | target visible, but the flow check for tcp/22 denied (the text comes from the policy engine). Since v0.5.6 the reasons left are the ceiling, owner-scope and restriction ones: the "not active", "is a relay" and "same node" reasons belong to targets that are not visible |
| 403 | `{"error":"no policy rule grants an SSH principal on this node"}` | no `ssh_as` grant |
| 403 | `{"error":"you may log in to <target node name> as <p1>, <p2> only"}` | principal not granted (list sorted) |
| 409 | `{"error":"node identity changed; renew first"}` | owner or tranche in the certificate ≠ store (`strict` false) |
| 409 | `{"error":"calling node has no mesh address"}` | the source has neither a mesh IPv4 nor a mesh IPv6 (**new in v0.3.0**) |
| 428 | `{"approve_url":"<origin>/ssh-approve?id=<id>","approval":"<id>"}` | touch required and not yet approved |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After` | per-node rate limit (**new in v0.3.0**) |
| 500 | `{"error":"no SSH user CA for the target tranche"}` or a signing error | |

Example 200:

```json
{"certificate":"ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t...",
 "known_hosts":"@cert-authority *.cloud.mesh.example.net,10.97.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...",
 "fqdn":"vps.cloud.mesh.example.net","address":"10.97.0.7","port":41822,
 "valid_before":"2026-11-21T09:15:03.123456789Z"}
```

Its certificate has the principals `["ec2-user@vps.cloud.mesh.example.net"]`, the critical options
`{"source-address":"10.96.0.5/32"}` and the extensions `{"permit-pty":""}`. Since v0.5.7 the principals have this
form for every target (§3.1.1).

`<origin>` is `https://<control_host>`.

### 4.2 Touch approval (HTTP 428 flow) (normative)

Touch is required when either of these holds (`core/policy/policy.go:358-375`):

- any matching policy rule with `ssh_as` has `require_touch`,
- the **target's tranche is `exposed`** (this is always the case for `exposed` tranches).

Coordinator state is an **in-memory** map, `approval id → {src node, dst node, principal, owner user, expires,
approved, approvedBy}` (`server/coord/ssh.go:45-55`). A coordinator restart drops all pending approvals.

| Constant | Value |
|---|---|
| `sshTouchTTL` | 3 min from creation (`server/coord/ssh.go:32`) |
| `maxSSHTouchesPerNode` | 16 pending entries per source node (`server/coord/ssh.go:33-34`, **new in v0.3.0**) |
| Approval ID | 12 random bytes, base64url without padding (16 chars) (`server/coord/ssh.go:57-61`) |

Coordinator behavior on an `ssh-cert` call when touch is required (`server/coord/ssh.go:135-173`):

1. The ID in `approval` is **valid** if all of these hold:
   - it exists,
   - its src, dst and principal equal this request's,
   - `now < expires`.
2. If it is valid **and approved**: the coordinator deletes it (single use) and issues the certificate. The audit
   actor is the approving user's session (user, credential, auth class). If the approver has a credential ID, the
   coordinator also sets the source node's `LastCredentialID` and `LastCredentialAt` (`server/coord/ssh.go:213-225`).
3. If it is valid but **not approved**: the coordinator returns 428 with the **same** ID.
4. If it is invalid, missing or expired: the coordinator purges every expired entry and counts this source
   node's unexpired entries. If there are 16 or more, it deletes the one that expires first (the oldest). It then
   creates a fresh entry with a new ID, `expires = now + 3 min`, and owner = the source node's owner, and returns
   428 with the new ID.

**Interop note:** with the per-node bound, a node that starts more than 16 approvals within 3 minutes silently
drops its oldest pending ones; a later poll with a dropped ID gets a fresh ID (step 4), and the user must approve
again.

Approval (web, `server/web/web.go:674-709`, `server/coord/ssh.go:313-345`):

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
- v0.5.7 polls every **2 s** and gives up after **3 min** (checked after each response). Any error, a 429
  included, ends the loop.
- A client SHOULD reuse the returned ID each time, because a new ID requires a new approval.

---

### 4.3 `POST /api/v1/node/ssh-host-cert`

**Authentication:** the node certificate. The coordinator issues a host certificate for the caller's own sshd.

**Request: `SSHHostRequest`** (`core/api/api.go:443-446`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `public_key` | string | yes | Host public key line (`ssh-ed25519 AAAA… [comment]`) |

**Response: `SSHHostResponse`** (`core/api/api.go:448-459`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `certificate` | string | always present | Host certificate line (§2.4, §3.2) |
| `user_ca` | string | always present | TrustedUserCAKeys line for the caller's tranche (§3.4) |
| `valid_before` | time | always present, RFC 3339 with nanoseconds | `now + 30 days` |
| `fqdn` | string | omitempty (**new in v0.3.0**) | The caller's FQDN, the name its user certificates are bound to (§3.1.1). v0.5.7 always sets it. |

A coordinator MUST return `fqdn`, as a lowercase DNS name (§5.4); every coordinator since v0.3.0 does.

**Changed in v0.5.7:** a response whose `fqdn` is absent, empty or not such a name is an error to a v0.5.7
client. The managed sshd treats it as a failed fetch and does not start on it (§5.4, §5.5), and `setup-host`
fails (§5.6). A client's sshd for mesh logins MUST be bound to this `fqdn` (§5.4, §5.6): an sshd without the
binding accepts none of a v0.5.7 coordinator's certificates, and it accepts every plain-login certificate that a
coordinator up to v0.5.6 issued for any host of the tranche. Up to v0.5.6 a client read an absent `fqdn` as "this
coordinator issues plain-login certificates" and ran its sshd without the binding (§8).

**Statuses** (`server/coord/ssh.go:250-305`)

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
put in the certificate, key ID, touch flag, issued, expires) (`server/coord/ssh.go:226-227`,
`server/coord/ssh.go:300-303`). In v0.5.7 the SSH log is a journal table, kept outside memory and snapshots (13).
Since v0.5.7 the principals of a `user` row are always the one target-bound principal.

---

## 5. Managed sshd on the client

Source: `client/sshd/sshd.go`, `client/daemon/daemon.go:274-282`, `client/daemon/daemon.go:824-868`.

### 5.1 Wanted state (normative for interop)

The daemon runs its own OpenSSH `sshd` instance. It never edits the system sshd. The instance is **on** when all
of these hold:

- the node setting is on (`subspace ssh server on|off`, persisted as `SSHServerOff`; the default is on),
- a network map exists and is not `quarantined`,
- `now < lease_expires`,
- the node has a mesh address.

The wanted state also carries the tranche and the node's own FQDN from the current map (`Self.Tranche`,
`Self.FQDN`; `client/daemon/daemon.go:836-840`, `client/sshd/sshd.go:63-70`).

The daemon reconciles every **1 min**. It also reconciles at once on a poke, which `SetSSHServer` sends
(`client/daemon/daemon.go:824-868`).

When the managed sshd's port changes, the daemon immediately re-syncs. The client MUST report the listening port
as `ssh_port` in `SyncRequest`, or 0 or omitted when sshd is not running (`core/api/api.go:110-113`,
`client/daemon/daemon.go:386-387`). The coordinator:

- adds this port to any grant that covers tcp/22,
- publishes it as the peer's `ssh_port`,
- returns it in `SSHCertResponse.port`.

Up to v0.5.6 the coordinator also used `ssh_port == 0` together with `ssh_host_legacy` to decide whether to add
the plain login to a certificate; v0.5.7 does not (§3.1.1).

A v0.5.7 client, like every client since v0.3.0, sends `ssh_host_legacy: true` (`SyncRequest`, bool, omitempty,
`core/api/api.go:124-128`) on every sync while the `setup-host` drop-in for the system sshd exists and contains
no `AuthorizedPrincipalsCommand ` directive (`client/sshd/sshd.go:588-598`, `client/daemon/daemon.go:387`).
**Changed in v0.5.7:** the coordinator stores the value and nothing reads it (§3.1.1), so toward a v0.5.7
coordinator the field has no effect and a client need not send it. A coordinator of v0.3.0 – v0.5.6 still acts
on it: there it is what adds the plain login that such a host's system sshd expects.

The map a v0.5.7 node holds after it fails closed (the lease ran out, or a sync was answered 401; 04) keeps the
node's address and has a lease that is over, so, as in earlier versions, the instance is off until a map with a
valid lease arrives (`client/daemon/daemon.go:668-674`, `client/daemon/daemon.go:838`).

### 5.2 Binary and port selection

- **sshd binary:** the first regular, executable file among `/usr/sbin/sshd`, `/usr/local/sbin/sshd` and
  `/opt/homebrew/sbin/sshd`. If none exists, the state is `unavailable` (`client/sshd/sshd.go:47-58`).
- **Port** (`client/sshd/sshd.go:440-458`): the daemon tries, in order, the previous port (if any), then
  `41822 … 41837` (`DefaultPort = 41822`, `portTries = 16`). It takes the first port that can be bound on
  `<mesh addr>:<port>` with TCP. If none can, it fails with `no free port in 41822-41837 on <addr>`.

### 5.3 Files (`<StateDir>/sshd/`, directory mode 0700)

| File | Mode | Content |
|---|---|---|
| `ssh_host_ed25519_key` | 0600 | Ed25519 host key, unencrypted `openssh-key-v1` PEM (`OPENSSH PRIVATE KEY`), comment `subspace-managed-sshd`. Created once and reused. |
| `ssh_host_ed25519_key.pub` | 0644 | `ssh-ed25519 <b64> subspace-managed-sshd\n` |
| `ssh_host_ed25519_key-cert.pub` | 0644 | `SSHHostResponse.certificate + "\n"` |
| `user_ca.pub` | 0644 | `SSHHostResponse.user_ca + "\n"` |
| `fqdn` | 0644 | **New in v0.3.0.** `SSHHostResponse.fqdn + "\n"`. A v0.5.7 daemon writes it only from a response with a valid `fqdn` (§5.4). A file left by a v0.3.0 – v0.5.6 daemon can hold just `"\n"` (the coordinator sent none); v0.5.7 reads that as "no binding FQDN" (§5.5) |
| `tranche` | 0644 | tranche name the certificate was fetched for, plus `"\n"` |
| `sshd_config` | 0600 | see §5.4; rewritten on every start |
| `sshd.pid` | — | written by sshd |

All writes go to `<name>.tmp` and are then renamed (`client/sshd/sshd.go:602-609`).

### 5.4 `sshd_config` (exact, `client/sshd/sshd.go:470-534`)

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
- The *binding FQDN* is the `fqdn` of the host-certificate response the certificate in use came with. The two
  `AuthorizedPrincipals*` lines that carry it (**new in v0.3.0**) are **always present in v0.5.7**: the manager
  does not start sshd without a binding FQDN (§5.5; `client/sshd/sshd.go:289-299`). `Config` itself still leaves
  the two lines out when given no FQDN (`client/sshd/sshd.go:485-487`), which is how a v0.3.0 – v0.5.6 daemon
  ran its sshd when the coordinator had sent no `fqdn`; the v0.5.7 manager never calls it that way.
- `<echo>` is the first of `/bin/echo`, `/usr/bin/echo` that is a regular file not writable by group or others
  (sshd requires a root-owned command path); if neither qualifies, `/bin/echo` (`client/sshd/sshd.go:508-521`).
  sshd runs the command without a shell, as `nobody`, and reads its output as the list of accepted principals;
  `%u` is the login name.
- The binding FQDN MUST be a lowercase DNS name: only `[a-z0-9.-]`, no leading, trailing or doubled dot, at most
  253 bytes (`client/sshd/sshd.go:568-579`). A host-certificate response whose `fqdn` fails this is treated as a
  failed fetch (`coordinator sent a bad host name "<fqdn>"`, `client/sshd/sshd.go:261-263`). **Changed in
  v0.5.7:** an absent or empty `fqdn` fails it too (the message then ends in `""`); up to v0.5.6 an empty one was
  accepted and meant "no binding".
- `ClientAliveInterval 30`, `ClientAliveCountMax 480` and `TCPKeepAlive yes` are **new in v0.3.3**: sshd probes an
  idle client every 30 s and drops it after 480 unanswered probes (4 h) (`client/sshd/sshd.go:497-502`).

With the binding lines, OpenSSH accepts a user certificate for login `L` only if `L@<binding FQDN>` is one of its
principals. Together with `TrustedUserCAKeys` and the certificate's `source-address`, only certificates from the
node's own tranche user CA, issued for this node, and presented from the requesting node's mesh address can log
in.

**Interop note:** without the binding lines (`AuthorizedPrincipalsFile none` alone: every managed sshd before
v0.3.0, and a v0.3.0 – v0.5.6 one whose coordinator sent no `fqdn`) OpenSSH accepts a certificate only if `L`
itself is a principal. No certificate from a v0.5.7 coordinator has that principal (§3.1.1), so such an sshd
refuses all of them.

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
  the cached tranche, expiry and binding FQDN (`fqdn` file) from disk (`client/sshd/sshd.go:394-410`); a missing,
  empty or invalid `fqdn` file leaves the recorded FQDN and the binding FQDN empty, which forces a fetch on the
  next start.
- **No start without the binding FQDN (new in v0.5.7;** `client/sshd/sshd.go:288-294`**).** After the fetch
  step, and after stopping the instance that was running, the manager returns the error
  `no host name to bind SSH certificates to (the coordinator has not answered yet); not starting sshd`
  when it has no binding FQDN. This is reached only when the start would otherwise go ahead on a cached
  certificate with no binding FQDN on record: the cached `fqdn` file is missing, empty or invalid (a certificate
  cached by a v0.3.0 – v0.5.6 daemon from a coordinator that sent no `fqdn`, or by a daemon before v0.3.0), and
  the fetch that this forces has failed, because the coordinator could not be reached or its answer had no valid
  `fqdn`. (With no usable cached certificate a failed fetch ends the start earlier, with
  `host certificate: <cause>`.) It is handled like any other failed start: `ssh_server.state` is `error` with
  that text in `ssh_server.error`, the node reports `ssh_port` 0, and the start is tried again after the backoff
  below. Up to v0.5.6 the daemon started sshd in this situation without the two `AuthorizedPrincipals*` lines of
  §5.4, and that sshd took any certificate of the tranche's user CA that named the login.
- **Startup checks:** before starting, the daemon runs `sshd -t -f <config>`. On Linux it creates `/run/sshd`
  (0755).
- **How sshd runs:**
  - Normally as a child: `sshd -D -e -f <config>`, with stderr logged. **New in v0.4.2:** stderr is a
    plain pipe, read until the last process holding it closes it, and sshd's exit is awaited
    separately (`client/sshd/sshd.go:314-345`). Session processes inherit that stderr and keep it
    open while their sessions last, so in v0.4.1 and earlier the daemon took "stderr closed" as
    "sshd exited" and stopping sshd hung while any session was open. It held the daemon lock, so
    every CLI command, `down`, quarantine and the re-exec of `subspace update` hung with it, and
    the update then rolled back. This affects nodes whose daemon is not under systemd (macOS, and
    Linux run by hand); under systemd sshd runs as a separate unit.
  - When the daemon itself runs under systemd (Linux with `INVOCATION_ID` set, `client/daemon/daemon.go:274-277`),
    as a transient unit instead: `systemctl reset-failed subspace-sshd`, then `systemd-run --unit=subspace-sshd
    --description="subspace mesh sshd" --collect --quiet --property=KillMode=process --property=Restart=no
    <sshd> -D -e -f <config>`. Stopping that unit leaves established sessions alone
    (`client/sshd/sshd.go:366-392`). This is unchanged from v0.2.1.
- **Restart backoff after a failure:** `min(2^min(n,6) × 5 s, 5 min)`. That is 10 s, 20 s, 40 s, 80 s, 160 s,
  then 300 s (`client/sshd/sshd.go:202-204`).
- **Stop:** SIGTERM, then SIGKILL after 5 s; open sessions are not ended (v0.5.7 does not wait for
  them, see above). Under systemd: `systemctl stop subspace-sshd`
  (`client/sshd/sshd.go:215-238`).
- **Status `ssh_server.state`:** one of `off | running | starting | restarting | unavailable | error`
  (`client/sshd/sshd.go:72-79`, `client/sshd/sshd.go:120-139`, `client/daemon/daemon.go:1173-1188`).

### 5.6 `subspace ssh setup-host` (informative)

This command uses the **system** sshd instead of the managed one (`client/cmd/subspace/ssh.go:184-268`). It needs
root (the CLI checks, and the daemon's `sshhost` command is root-only, 12 §12.2.4), and it:

1. Reads `<host-key>.pub` (`--host-key`, default `/etc/ssh/ssh_host_ed25519_key`).
2. Asks the daemon (socket command `sshhost`, `key` = the line) to call `ssh-host-cert`.
3. Writes `<host-key>-cert.pub` (the certificate line plus `"\n"`) and `/etc/ssh/subspace_user_ca.pub` (the
   `user_ca` line plus `"\n"`), both mode 0644.
4. **Requires the FQDN (changed in v0.5.7).** If the response's `fqdn` is absent, empty or not a valid lowercase
   DNS name (§5.4), the command fails with `coordinator returned a bad host name "<fqdn>"` (ending in `""` for an
   absent one), after the two files of step 3 are written and before the drop-in is touched
   (`client/cmd/subspace/ssh.go:219-224`). Up to v0.5.6 only an invalid non-empty `fqdn` failed; an absent one
   printed `warning: the coordinator predates target-bound SSH certificates; re-run setup-host after it is
   upgraded` to stderr, and the drop-in was written without a binding.
5. Builds the drop-in `/etc/ssh/sshd_config.d/50-subspace.conf` (`SystemDropIn`, `client/sshd/sshd.go:584-586`).
   Its content is exactly these lines, in this order, each ended by `"\n"` (`SystemDirectives`,
   `client/sshd/sshd.go:536-547`; `client/cmd/subspace/ssh.go:225-233`):

   ```
   # Managed by subspace (subspace ssh setup-host)
   HostCertificate <host-key>-cert.pub
   TrustedUserCAKeys /etc/ssh/subspace_user_ca.pub
   AuthorizedPrincipalsFile none
   AuthorizedPrincipalsCommand <echo> %u@<fqdn>
   AuthorizedPrincipalsCommandUser nobody
   ListenAddress <mesh IPv4>
   ```

   - `AuthorizedPrincipalsFile none` is **new in v0.5.7**. Without it, a principals file named elsewhere in the
     system's sshd configuration would also accept plain logins (`client/sshd/sshd.go:536-540`).
   - The two `AuthorizedPrincipalsCommand*` lines are those of §5.4 (`<echo>` chosen the same way). They are
     **always written in v0.5.7**; v0.3.0 – v0.5.6 wrote them only when the response had an `fqdn`.
   - The `ListenAddress` line is written only with `--mesh-only`. `<mesh IPv4>` is `mesh_ip` from the daemon's
     `status`; if that call fails or shows no mesh address, the command fails with
     `--mesh-only needs the tunnel up` before the drop-in is touched.
6. Keeps the drop-in's previous content in memory, if the file exists, and writes the new one (mode 0644; the
   directory is created with mode 0755 if missing) (`client/cmd/subspace/ssh.go:234-248`).
7. Validates with `sshd -t` (`sshd` as found in `PATH`). On failure it puts the previous drop-in back (below)
   and fails with `sshd -t rejected the config (put the old one back): <sshd's output>`. Up to v0.5.6 it removed
   the drop-in instead, and the message said `(removed it)`.
8. **New in v0.5.7:** checks what is in effect with `sshd -T`, because sshd keeps the first value it reads for a
   setting and a file read before the drop-in can override it (`client/cmd/subspace/ssh.go:253-260`,
   `MissingDirectives`, `client/sshd/sshd.go:549-566`):
   - If `sshd -T` cannot be run or exits with an error, the command prints
     `warning: could not check the effective sshd configuration (sshd -T: <error>)` to stderr and goes on; the
     new drop-in stays.
   - Otherwise each of the five directive lines of step 5 (not the comment, not `ListenAddress`) must be in
     effect. A line is in effect when the output of `sshd -T` has a line that, after trimming, splitting at its
     first space, lower-casing the keyword and trimming the value, equals the directive's lower-cased keyword,
     one space, and the directive's value byte for byte. `HostCertificate` may be one of several such lines.
   - If any is not in effect, the command puts the previous drop-in back and fails with

     ```
     another sshd configuration file overrides these settings (put the old drop-in back); remove them there and re-run:
       <directive line>
       <directive line>
     ```

     one line, indented by two spaces, for each directive that is not in effect, as written in the drop-in.
9. Runs `systemctl reload sshd`, and `systemctl reload ssh` if that fails. The outcome is not reported.
10. Prints `sshd now presents a host certificate (valid until <YYYY-MM-DD>) and trusts this tranche's user CA.`
    and `Re-run before then to renew.`

**Putting the previous drop-in back (new in v0.5.7;** `client/cmd/subspace/ssh.go:237-245`**).** If the drop-in
existed when step 6 began, its previous content is written back; if it did not, the new file is removed. sshd is
not reloaded on this path, so the running sshd keeps the configuration it had. The certificate and CA files of
step 3 are not restored: they hold the new certificate and CA line.

There is no automatic renewal: the user must re-run it within 30 days.

What the drop-ins of earlier versions do with certificates from a v0.5.7 coordinator:

- A drop-in without `AuthorizedPrincipalsCommand ` (written by a pre-v0.3.0 `setup-host`, or by a v0.3.0 – v0.5.6
  one from a response without `fqdn`) makes sshd match the plain login, so it **refuses every certificate a
  v0.5.7 coordinator issues** (§3.1.1). The daemon reports such a drop-in as `ssh_host_legacy` (§5.1) until
  `setup-host` is re-run, which is the fix; the report itself changes nothing at a v0.5.7 coordinator.
- A drop-in with the principals command but without `AuthorizedPrincipalsFile none` (written by a v0.3.0 – v0.5.6
  `setup-host`) accepts them. Re-running `setup-host` with v0.5.7 adds the line and the `sshd -T` check.

Note: docs/spec.md §7 mentions `subspace ssh harden`. v0.5.7 has no such command; `setup-host --mesh-only` is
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

Source: `client/cmd/subspace/ssh.go:26-182`, `client/cmd/subspace/ssh.go:310-418`.

### 6.1 Command line

```
subspace ssh [options] [user@]node [options] [--] [command...]
```

- **Login:** taken from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`. Two different values are
  an error. The default is the local username.
- **`--socket PATH`:** belongs to subspace. The default is `/var/run/subspace.sock`.
- **Other `-x` options:** passed to ssh. Options in `BbcDEeFIiJLlmOoPpQRSWw` consume the next argument
  (`client/cmd/subspace/ssh.go:319-320`).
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
   `Status` (the daemon does not fill it for this command) (`client/daemon/socket.go:171-176`,
   `client/daemon/daemon.go:1335-1344`).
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
- The target sshd MUST trust that tranche's user CA and MUST accept, for the login `<login>`, a certificate whose
  only principal is `<login>@<its FQDN>` (§5.4, §5.6): since v0.5.7 that is the only principal there is
  (§3.1.1). An sshd that matches the plain `<login>` instead (a managed sshd before v0.3.0, a system sshd with
  a drop-in without the binding) refuses the login.
- The connection comes from the source node's mesh address, which `source-address` requires: `subspace ssh`
  connects to the target's mesh IPv4, so the OS picks the mesh address as the source.
- A coordinator MUST return `address` as the target's mesh IPv4 in canonical form and `fqdn` in lowercase; any
  other value makes a v0.3.0+ client refuse to run ssh.

---

## 7. Docs vs. code

- spec §7: the key ID includes "credential". v0.5.7 omits it and adds `target=` (§3.1).
- spec §7: `subspace ssh harden`. In v0.5.7 this is `setup-host --mesh-only` (§5.6).
- spec §7: touch is "the default for `exposed` tranches". In v0.5.7 the target tranche being exposed **forces**
  touch, and policy cannot turn it off (`core/policy/policy.go:373-375`).
- spec §7: every subspace sshd accepts only `<login>@<its own FQDN>` through `AuthorizedPrincipalsCommand /bin/echo
  %u@<fqdn>`. In v0.5.7 the echo binary may also be `/usr/bin/echo` (§5.4). Up to v0.5.6 an sshd whose host
  certificate came without `fqdn` accepted the plain login instead; v0.5.7 neither starts nor configures one
  (§5.5, §5.6).
- spec §7 "No plain-login certificates (v0.5.7)" matches the code (§3.1.1). Two comments in the v0.5.7 source
  still describe the removed behavior: `core/api/api.go:124-127` says the coordinator adds the plain login for a
  node that reports `ssh_host_legacy`, and `client/sshd/sshd.go:101` says an empty binding FQDN means "plain
  login, older coordinator".
- spec §7: `setup-host` "checks with `sshd -T` that no other configuration file overrides it". In v0.5.7 a
  `sshd -T` that cannot be run or exits with an error is only a warning, and the new drop-in stays (§5.6 step 8).
- `core/api/api.go:453-458` says an empty `fqdn` comes from "coordinators before v0.2.1", and
  `client/sshd/sshd.go:289-291` that "a cached certificate from before v0.2.1" has no name. The v0.2.1
  coordinator sends none either; the first that sends it is v0.3.0 (commit `5bdfc8d` moved the cutoff without
  updating these comments).

## 8. Mixed-version interop

The binding cutoff is **v0.3.0**: the first release whose sshds accept only target-bound principals and whose
coordinator returns `fqdn`. Coordinators v0.3.0 – v0.5.6 carried it as the constant `SSHBoundSince` and chose the
principals by the target's reported version; v0.5.7 has neither the constant nor the choice (§3.1.1). v0.3.0–v0.3.2
were never documented; toward other components their sshd and certificate rules are those of v0.3.3 – v0.5.6, the
compatibility path of §3.1.1 included, without the keepalives (§5.4, §6.2), which are new in v0.3.3.

| Coordinator | Target sshd | Certificate principals | Result |
|---|---|---|---|
| v0.5.7 | managed sshd of a client on v0.3.0 or later, or a system sshd whose drop-in has the binding (a `setup-host` of v0.3.0 or later) | `[L@fqdn]`, also right after a coordinator restart | Login works; the certificate opens only this node. |
| v0.5.7 | v0.2.x or v0.1.x managed sshd | `[L@fqdn]` | **Login refused by the target's sshd (changed in v0.5.7).** Update the target's client. From a coordinator up to v0.5.6 the certificate was `[L@fqdn, L]`, the login worked, and the certificate also opened every other legacy host of the tranche the source may reach on tcp/22. A v0.1.x target is in any case out of reach of a source node on v0.5.5 or later, because the two have no PQ PSK and so no mesh traffic (06 §10.2). |
| v0.5.7 | node on any client version using a system sshd whose drop-in has no binding (written by a `setup-host` before v0.3.0), managed sshd off | `[L@fqdn]` (the node reports `ssh_host_legacy`; the coordinator stores it and does not read it) | **Login refused by the target's sshd (changed in v0.5.7).** Re-run `setup-host` on the target with a client of v0.3.0 or later. From a coordinator up to v0.5.6 the certificate was `[L@fqdn, L]` and the login worked. |
| v0.3.0 – v0.5.6 | v0.5.7 managed sshd, or a system sshd set up by a v0.5.7 `setup-host` | `[L@fqdn]`, plus `L` in the three cases of §3.1.1 | Login works through `L@fqdn`. The sshd does not accept `L`, so a certificate issued for another node does not open this one. |

Further notes:

- **Order of upgrade.** Logins to the two kinds of legacy target in the table stop when the coordinator starts
  serving v0.5.7, and its answers do not show it (§3.1.1). The targets can be fixed before the coordinator is
  upgraded (client update, or `setup-host` re-run): an sshd with the binding works with every coordinator from
  v0.3.0 on.
- **Source clients:** the change of §3.1.1 is in the coordinator alone; a source client of any version hands the
  certificate to ssh without reading its principals. A v0.2.x `subspace ssh` against a v0.5.7 coordinator works
  as before toward targets whose sshd has the binding; it does not check `address` against its peers, passes no
  keepalives, and puts the address after the user's options without a `--`.
- **Invisible targets (coordinator on v0.5.6 or later, any client):** the change of §4.1 is in the coordinator
  alone. A client of any version shows the answer as `coordinator: no node "<target>" that this node can reach
  (HTTP 403)` (§6.2), for a target it has no grant to or from as for one that does not exist; from a coordinator
  up to v0.5.5 it gets the policy reason for the former. No client parses the text. A v0.3.0 or later client
  could not have used a certificate for such a target anyway: it refuses an `address` that is not a peer in its
  map (§6.2 step 3).
- **Forwarding and `~/.ssh/rc`:** from a v0.5.7 coordinator every certificate, also for v0.2.x targets and
  sources, is terminal-only unless policy sets `ssh_forwarding` (§3.1.3). Tooling that relied on agent or port
  forwarding through `subspace ssh` needs a policy change.
- **`source-address`:** from a v0.5.7 coordinator every certificate, also one requested by a v0.2.x client, is
  usable only from the source node's mesh address. A certificate copied to another host, or used through a jump
  host, is refused.
- **Coordinators that send no `fqdn` (v0.2.x):** an enrolled client of v0.3.0 or later reaches the coordinator
  only under its mesh TLS name, which v0.2.x coordinators don't serve (03), so such a node can't use a v0.2.x
  coordinator for SSH at all. What a client does with an absent `fqdn` therefore matters only toward a
  coordinator implementation that omits it. **Changed in v0.5.7:** a v0.5.7 client has no fallback: its managed
  sshd does not start (§5.5) and `setup-host` fails (§5.6). v0.3.0 – v0.5.6 clients fell back to an sshd without
  the binding.
- **Stale binding (v0.3.0 – v0.5.6 daemons, informative):** at each host-certificate fetch those daemons record
  the map's FQDN even when the response has no `fqdn`. One that got its host certificate from a coordinator that
  sends no `fqdn` therefore keeps running without the binding, and refuses `[L@fqdn]`-only certificates, until the
  certificate is renewed (about 23 days after the fetch), the node is renamed or moved, or the daemon restarts (the
  empty `fqdn` file then forces a fetch). A v0.5.7 daemon records nothing from such a response, and a `fqdn` file
  holding only `"\n"`, left by an earlier version, makes it fetch at its next start
  (`client/sshd/sshd.go:394-410`). A coordinator MUST always send `fqdn` (§4.3).

## 9. Open questions

- If a tranche's user CA exists but its host CA does not, `handleSSHCert` calls `.Public()` on a nil key
  (`server/coord/ssh.go:210-212`). This would panic. Both keys are created together, so it is not reachable in
  practice.
- The SSH CA key rotation procedure is not in v0.5.7 code; there is no rotation command for SSH CAs.
- A touch approval is consumed (step 2 of §4.2) before the `source-address` check, so a source node without a mesh
  address would burn the user's approval and get 409. Nodes outside the relay tranche always have a mesh IPv4, so
  this is not reachable in practice.
- `ssh_host_legacy` is still reported (§5.1) and still stored, and no v0.5.7 code reads it (§3.1.1). Upstream has
  not said whether the field will be removed.
- `setup-host` runs `sshd -T` with no connection parameters (`client/cmd/subspace/ssh.go:255`), so what it
  compares is the configuration outside `Match` blocks. Whether a `Match` block elsewhere in the system's
  configuration can still change the five directives for some connections is not checked.
