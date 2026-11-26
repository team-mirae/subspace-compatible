<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 09. Safe SSH: SSH CAs, certificates, managed sshd, touch approval

Release: **v0.5.8** (source snapshot commit `f90ed2f`, tag `v0.5.8`). Paths cited as `path:LINE` are relative
to the snapshot root.

This document covers:

- the per-tranche SSH user and host CAs,
- the exact OpenSSH certificate profiles the coordinator issues, including the binding of user certificates to
  their target and source (§3.1–§3.2),
- the two node endpoints `POST /api/v1/node/ssh-cert` and `POST /api/v1/node/ssh-host-cert`, including the
  HTTP 428 touch-approval flow,
- the daemon's managed `sshd`,
- the client `subspace ssh` flow, `subspace ssh setup-host` and `subspace evict-ssh`,
- how v0.5.8 behaves toward older clients and coordinators (§8).

**Changed in v0.5.8** (everything else in this document is as in v0.5.7):

- **Touch approval is a key ceremony bound to the one request** (upstream finding #51). The approval page starts
  a WebAuthn assertion with `POST /api/ssh/approve/begin`, whose challenge commits to the approval ID, source,
  target and principal, and `POST /api/ssh/approve` carries the assertion. A web session, however fresh, approves
  nothing, and approving creates no session. Up to v0.5.7 any session signed in within the last 5 minutes
  approved any pending request of its user (§4.2). The node side of the 428 flow is unchanged.
- **`principal` must be a POSIX login name** (1–32 characters of `[A-Za-z0-9._-]`, not starting with `-`):
  `ssh-cert` answers 400 otherwise, and policy refuses such an `ssh_as` (§3.1.1, §4.1, §3.1.3).
- **No certificate without a durable record, but no refusal either.** When the store cannot commit the issuance
  record, the certificate is still issued; the full record goes to the process log at error level and the
  coordinator reports itself unhealthy until restarted. Up to v0.5.7 the failed commit was ignored silently
  (§4.3 "Audit").
- **`setup-host` checks `Match` blocks too.** Besides `sshd -T`, it runs `sshd -T -C user=…,host=…,addr=…,laddr=…,
  lport=22` for root, the sudo user and every account with a login shell, and refuses a configuration in which a
  `Match` block overrides a directive for any of them. It runs the system sshd and `systemctl` by absolute path,
  never through `PATH` (§5.6).
- **The managed sshd is no longer reconciled by a 1-minute ticker** but when something changes: the node setting,
  a new map, a wake or network change, sshd exiting, the next retry or renewal; under systemd the transient unit
  is asked about at most every 45 s. On Linux the managed sshd is not started while the mesh address is not
  shielded from the machine's other interfaces (`guard_error`) (§5.1, §5.5).
- **The daemon renews and retries on 409.** A `ssh-cert` or `ssh-host-cert` call that the coordinator answers
  409 makes the daemon renew its node certificate and ask once more (§5.5, §6.2).
- **`subspace evict-ssh` pins processes** by start time and command before signalling them (§5.7).

The endpoints, their statuses (but one new 400, and the new 409 of 03 for a certificate good only for renewing)
and rate limits, every certificate field, the 428 flow as a node sees
it, and the `subspace ssh` command line are unchanged.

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
  tranche's X.509 intermediate (`server/coord/coord.go:268-315`).
- The keys are sealed with the KEK like every other CA key: the sealed value is the 32-byte Ed25519 seed
  (`server/ca/ca.go:227-235`, `server/ca/ca.go:99-110`, `server/ca/ca.go:358-365`); see `01-pki.md`.
- A coordinator MUST NOT share an SSH CA key between tranches. A certificate from one tranche's CA is useless on
  another tranche's nodes, because each node trusts only its own tranche's user CA (spec §3c, §7).
- The built-in relay tranche has **no** SSH CAs. It is created by `server/coord/relay.go:79`, not by `AddTranche`
  (`core/model/model.go:269-274`). See `08-relay-coordinator.md`.

**Interop note:** since v0.3.0 a tranche's user CA alone no longer lets a certificate log in to every node of the
tranche: each v0.3.0+ subspace sshd also requires the target-bound principal, and since v0.5.7 that is the only
principal the coordinator issues (§3.1.1). Trusting a tranche's user CA is still the root of SSH trust on a node,
which is why the daemon (since v0.5.7) lets only root choose the coordinator (12 §12.2.4).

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

Certificates are OpenSSH certificates as defined in OpenSSH `PROTOCOL.certkeys`. v0.5.8's encoder is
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

| # | Field | Encoding | v0.5.8 value |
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

v0.5.8's parser (unchanged since v0.5.7) is canonical and rejects:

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
- There is no comment and no trailing newline; the server applies `strings.TrimSpace` (`server/coord/ssh.go:233`,
  `server/coord/ssh.go:338`).
- Clients write the line plus `"\n"` to a `*-cert.pub` file.

---

## 3. Certificate profiles (normative)

### 3.1 User certificate (issued by `ssh-cert`)

Source: `server/coord/ssh.go:184-209`, `server/coord/ssh.go:273-284`.

| Field | Value |
|---|---|
| CA | the **target** node's tranche `ssh-user-ca` |
| Subject key | the caller's ephemeral key from `public_key` |
| Type | 1 (user) |
| Serial | uniformly random uint64 |
| Key ID | `user=<owner username> node=<source node name> tranche=<target tranche name> target=<target node name> req=<reqID>` |
| Principals | exactly one: `<principal>@<target FQDN>` (§3.1.1). **Changed in v0.5.7:** up to v0.5.6 the plain `<principal>` followed as a second principal in the cases listed there |
| Valid after | `now − 60 s` (Unix seconds, truncated) |
| Valid before | `now + 300 s` (`SSHUserCertLifetime = 5 min`, `server/coord/ssh.go:31`) |
| Critical options | exactly one: `source-address` = the **source** node's mesh addresses (§3.1.2) |
| Extensions | `permit-pty` only; or `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding` when policy grants forwarding for the principal (§3.1.3). All are flags with empty values. Never `permit-user-rc`. |
| Reserved | empty |

In the key ID:

- `<reqID>` is 12 random bytes, base64url without padding (16 chars).
- `<owner username>` is the source node's owner.
- The same `reqID` is the audit row ID (`server/coord/ssh.go:185`, `server/coord/ssh.go:222`).

Note: docs/spec.md §7 says the key ID records "user, node, tranche, credential and request ID". v0.5.8's key ID
also contains `target=`, and it does **not** contain the credential. The approving credential is recorded only in
the audit actor and on the source node row (`server/coord/ssh.go:218-231`).

#### 3.1.1 Principal binding (target)

A coordinator MUST issue every user certificate with **exactly one** principal, the target-bound
`<login>@<target FQDN>` (`sshcert.TargetPrincipal`, `core/sshcert/cert.go:122-129`; `server/coord/ssh.go:188-192`),
where `<target FQDN>` is `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:33-35`) and
`<login>` is the request's `principal`. It MUST NOT add the plain `<login>`, or any other principal, for any
target: not for one on an old client version, not for one it has no report from, not for one that reports
`ssh_host_legacy`.
Every v0.3.0+ subspace sshd accepts a login `L` only with the principal `L@<its own FQDN>` (§5.4, §5.6), so a
certificate issued for one node is refused by every other node of the tranche.

**Changed in v0.5.7: the plain-login compatibility path is removed.** Up to v0.5.6 the coordinator appended the
plain `<login>` as a second principal, for sshds that still match the login name, when any of these held (the
function `sshPrincipalsFor` and the constant `SSHBoundSince = "v0.3.0"`; neither exists in the v0.5.7 or v0.5.8 source):

| Condition (coordinators v0.3.0 – v0.5.6 only) | Why it was there |
|---|---|
| the coordinator had no in-memory sync state for the target (no sync since the coordinator started) | its version was unknown |
| the target's last reported `client_version` was neither `dev` nor a release ≥ `v0.3.0`; this included an empty or non-`vX.Y.Z` value | pre-v0.3.0 managed sshds match the plain login |
| the target reported `ssh_host_legacy: true` on its last sync **and** `ssh_port` 0 (no managed sshd running) | its system sshd was set up by a pre-v0.3.0 `setup-host` (§5.6) |

Such a certificate opened **every** host of the target tranche whose sshd matches the plain login and that the
source could reach on tcp/22, and whether a target counted as one was the target's own report, or the absence of
any report after a coordinator restart (the comment at `server/coord/ssh.go:188-191`; upstream calls it
finding #31).

What a coordinator of v0.5.7 or later does with the three inputs of that table:

- **No sync state for the target.** The certificate is the same. Only `port` in the response depends on the
  state (§4.1).
- **`client_version`.** Not read when a certificate is issued. v0.5.7 and v0.5.8 have no version gate on SSH principals
  (00 §9).
- **`ssh_host_legacy`.** The coordinator still accepts the field in `SyncRequest` and still stores it in the
  target's in-memory state (`server/coord/nodeapi.go:375`, `server/coord/coord.go:131-133`). Nothing reads it:
  it changes no certificate and no map, and a sync that differs from the node's previous one only in this field
  does not count as a change of the node's report (`sameForMaps`, `server/coord/coord.go:492-500`, does not compare
  it).

**Interop note (targets that expect the plain login).** For these targets too a coordinator of v0.5.7 or later answers 200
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

**Interop note (coordinators up to v0.5.6).** A v0.5.8 node can be served by a coordinator of v0.3.0 – v0.5.6,
whose certificates carry the plain login as a second principal in the three cases above. A v0.5.7 or v0.5.8 sshd,
managed or set up by a `setup-host` of v0.5.7 or later, accepts such a certificate through its `<login>@<FQDN>` principal only, and
only when that FQDN is its own.

#### 3.1.2 `source-address` (source)

The value is the source node's mesh IPv4 and then its mesh IPv6, each only if valid, as a single-address prefix
(`/32`, `/128`), joined with `,` and no spaces, e.g. `10.96.0.5/32` (`sourceAddress`,
`server/coord/ssh.go:273-284`). OpenSSH sshd refuses the certificate from any other client address, so a
certificate can only be used over the mesh from the node that requested it.

- If the source node has no mesh address, the coordinator MUST NOT issue a certificate; v0.5.8 answers 409
  `calling node has no mesh address` (`server/coord/ssh.go:206-209`).
- `source-address` is a critical option: an sshd that does not understand it must refuse the certificate. OpenSSH
  has supported it since certificates were introduced.

#### 3.1.3 Extensions (forwarding)

`DefaultUserExtensions` is `{permit-pty}`; `ForwardingExtensions` adds `permit-agent-forwarding`,
`permit-port-forwarding` and `permit-X11-forwarding` (`core/sshcert/cert.go:104-120`). The coordinator uses the
forwarding set when the requested `principal` is in `SSHGrant.Forwarding`: the principals listed in `ssh_as` of
any matching rule (the same rules that grant principals) that also has `ssh_forwarding: true`
(`core/policy/policy.go:396-442`, `server/coord/ssh.go:193-196`). A rule with `ssh_forwarding` and no `ssh_as`
fails policy validation (`rule N: ssh_forwarding needs ssh_as`, `core/policy/policy.go:74-76`).

**New in v0.5.8:** policy validation also refuses an `ssh_as` entry that is not a POSIX login name (1–32
characters, only ASCII letters, digits, `.`, `_` and `-`, and `-` not first), with
`rule N ssh_as: login name "<l>": …` (`core/policy/policy.go:77-81`, `core/validate/validate.go:43-60`). A policy
stored by an earlier coordinator may still hold such an entry; `ssh-cert` refuses to certify it (§4.1).

**Interop note:** this applies to certificates for every target, v0.2.x nodes included: from a coordinator
of v0.3.0 or later, agent, X11 and port forwarding work only where policy sets `ssh_forwarding`, and `~/.ssh/rc` is
never run. v0.2.1 granted all five ssh-keygen default extensions to every certificate.

### 3.2 Host certificate (issued by `ssh-host-cert`)

Source: `server/coord/ssh.go:323-338`.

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
| known_hosts CA line (`known_hosts` in the `ssh-cert` response) | `@cert-authority *.<target tranche>.<mesh_domain>,<target mesh IPv4> ssh-ed25519 <base64>` (no comment) | `server/coord/ssh.go:215-217`, `core/sshcert/privkey.go:166-175` |
| TrustedUserCAKeys line (`user_ca` in the `ssh-host-cert` response) | `ssh-ed25519 <base64> subspace <tranche name> user CA` | `server/coord/ssh.go:335`, `core/sshcert/privkey.go:179-181` |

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

- mTLS with the node certificate (clients since v0.5.7 reach the coordinator under its mesh TLS name; which
  certificates authenticate, and the 401/409 split for certificates good only for renewing, are in 03),
- a per-node rate limit, checked after node authentication and before the handler: `ssh-cert` allows a burst of
  30 calls and then one more every 2 s; `ssh-host-cert` a burst of 10 and then one more every 10 min. Over the
  limit the coordinator answers **429** `{"error":"too many requests; try again in <N>s"}` with a
  `Retry-After: <N>` header, `<N>` being the wait in seconds, rounded up (`server/coord/limits.go:41-66`,
  `server/coord/limits.go:189-199`, `server/coord/nodeapi.go:40-41`, `server/coord/nodeapi.go:150-157`). The
  limits are kept in memory and reset on restart. Both classes and their values are **unchanged in v0.5.8**,
- JSON bodies of at most 1 MiB, which must arrive within **15 s** of the headers (**new in v0.5.8**,
  `server/coord/nodeapi.go:58-90`); a body that is late or cut short is answered like a malformed one (400
  `malformed request`),
- unknown fields ignored (`encoding/json` without `DisallowUnknownFields`),
- errors returned as `{"error":"<text>"}`.

Source: `server/coord/nodeapi.go:30-90`, `server/coord/nodeapi.go:150-157`.

### 4.1 `POST /api/v1/node/ssh-cert`

**Authentication:** the node certificate (`nodeAuth`). The caller is the **source** node.

**Request: `SSHCertRequest`** (`core/api/api.go:591-597`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `target` | string | yes | Target node: the node name, the FQDN, or the mesh IPv4 in text form. Matching is case-insensitive and one trailing `.` is removed. |
| `principal` | string | yes | Login name to certify. **Since v0.5.8** it MUST be a POSIX login name: 1–32 bytes, only `[A-Za-z0-9._-]`, `-` not first (`core/validate/validate.go:43-60`) |
| `public_key` | string | yes | Ephemeral public key as one authorized_keys line (`ssh-ed25519 AAAA… [comment]`). Ed25519 or P-256. |
| `approval` | string | omitempty | Approval ID from an earlier 428 response |

Target resolution (`server/coord/ssh.go:70-79`):

- The coordinator scans **all** nodes in store order and picks the first node where any of these holds:
  - `name == target`,
  - `fqdn == target`,
  - `mesh_ip4 == target`.
- Node names are globally unique (`server/db/db.go:409-410`).

**Visible targets (since v0.5.6, unchanged in v0.5.8;** `server/coord/ssh.go:118-125`**).** A target is *visible*
to the caller when `Grants(caller, target)` or `Grants(target, caller)` is non-empty at the
time of the request (`04-netmap-and-policy.md` §2.7). That is the condition under which the
target is a peer in the caller's map (04 §5 step 3), reply-only peers included, and it is
computed from the store (since v0.5.8 from the coordinator's decoded view of it, the one its maps are built
from, `server/coord/ssh.go:111-130`), not from what the caller's last map held. It follows that a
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
route covers tcp/22` (`core/policy/policy.go:268-283,375-385`). Of that, the caller's map
already holds the visible target's name and tranche name (04 §8.3); the level of the
target's tranche is not in the map, and this answer still gives it.

**Response: `SSHCertResponse`** (`core/api/api.go:599-609`)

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

The `port` value comes from the coordinator's **in-memory** sync state for the target (`server/coord/ssh.go:187`,
`server/coord/ssh.go:235-237`). After a coordinator restart it is 0 until the target syncs again.

**Processing order** (`server/coord/ssh.go:85-239`):

1. The coordinator checks that the caller's certificate identity strictly matches the store.
2. It parses the body and the `public_key`.
3. **New in v0.5.8:** it checks that `principal` is a login name (above); if not, 400 with the validator's text
   (`server/coord/ssh.go:101-106`). This comes before every policy check, so it answers the same for any target.
4. It runs policy checks, in this order: the source node exists; the target is found and visible to the caller
   (above; one answer for both failures since v0.5.6); and `SSHAccess(src, dst)` succeeds. That
   check requires the flow `src → dst tcp/22` to be allowed and at least one `ssh_as` grant
   (`core/policy/policy.go:413-442`).
5. It checks that `principal` is in the granted list.
6. If touch is required: it handles the approval (§4.2).
7. It sets the one principal (§3.1.1), the extensions (§3.1.3) and `source-address` (§3.1.2). With no source
   mesh address it answers 409.
8. It signs, records the issuance (§4.3 "Audit"), and returns 200. Since v0.5.8 a failure to record does not
   change the answer.

The policy checks are re-run on **every** call, including each poll of a pending approval. The rate limit counts
every call too, polls included.

**Statuses**

| Status | Body | When |
|---|---|---|
| 200 | `SSHCertResponse` with `certificate`, `known_hosts`, `fqdn`, `address`, `valid_before`, and `port` if known | issued |
| 400 | `{"error":"malformed request"}` | body is not JSON for the struct |
| 400 | `{"error":"bad SSH public key"}` | `public_key` unparseable or unsupported type |
| 400 | `{"error":"login name \"<p>\": must be 1-32 characters"}` or `{"error":"login name \"<p>\": only letters, digits, '.', '_' and '-' (not first) are allowed"}` | `principal` is not a login name (**new in v0.5.8**; `<p>` is Go `%q` quoting) |
| 401 | `{"error":"node certificate required"}`, `"node certificate not valid"` or `"node certificate revoked or node deleted"` | `nodeAuth` (03) |
| 403 | `{"error":"node not found"}` | source row vanished |
| 403 | `{"error":"no node \"<target>\" that this node can reach"}` | target not found, or found but not visible to the caller: no grant to it or from it (changed in v0.5.6, unchanged in v0.5.8: the text, and that it covers invisible targets; up to v0.5.5 `no node \"<target>\" (or you may not see it)`, for a target not found only) |
| 403 | `{"error":"<policy reason>"}` | target visible, but the flow check for tcp/22 denied (the text comes from the policy engine). Since v0.5.6 the reasons left are the ceiling, owner-scope and restriction ones: the "not active", "is a relay" and "same node" reasons belong to targets that are not visible. v0.5.8 adds the ceiling reasons `nodes in gate tranche "<t>" don't talk to each other` and `routes are the only way out of gate tranche "<t>"`, each followed by `; no pinhole or route covers tcp/22` (04) |
| 403 | `{"error":"no policy rule grants an SSH principal on this node"}` | no `ssh_as` grant |
| 403 | `{"error":"you may log in to <target node name> as <p1>, <p2> only"}` | principal not granted (list sorted) |
| 409 | `{"error":"node identity changed; renew first"}` | owner or tranche in the certificate ≠ store (`strict` false) |
| 409 | `{"error":"this node certificate is expired or superseded; renew the node certificate"}` | **new in v0.5.8:** the certificate is accepted for renewing only (03) |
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

Touch is required when either of these holds (`core/policy/policy.go:418-435`):

- any matching policy rule with `ssh_as` has `require_touch`,
- the **target's tranche is `exposed`** (this is always the case for `exposed` tranches).

Coordinator state is an **in-memory** map, `approval id → {src node, dst node, principal, owner user, expires,
approved, approvedBy}` (`server/coord/ssh.go:46-56`). A coordinator restart drops all pending approvals.

| Constant | Value |
|---|---|
| `sshTouchTTL` | 3 min from creation (`server/coord/ssh.go:33`) |
| `maxSSHTouchesPerNode` | 16 pending entries per source node (`server/coord/ssh.go:34-35`, **new in v0.3.0**) |
| Approval ID | 12 random bytes, base64url without padding (16 chars) (`server/coord/ssh.go:58-62`) |

Coordinator behavior on an `ssh-cert` call when touch is required (`server/coord/ssh.go:140-178`):

1. The ID in `approval` is **valid** if all of these hold:
   - it exists,
   - its src, dst and principal equal this request's,
   - `now < expires`.
2. If it is valid **and approved**: the coordinator deletes it (single use) and issues the certificate. The audit
   actor is the approver: the user, the credential that signed the approval and its auth class (since v0.5.8 the
   key that made the bound assertion; up to v0.5.7 the credential of the approving session). If the approver has
   a credential ID, the coordinator also sets the source node's `LastCredentialID` and `LastCredentialAt` in the
   same commit as the issuance record (`server/coord/ssh.go:218-232`).
3. If it is valid but **not approved**: the coordinator returns 428 with the **same** ID.
4. If it is invalid, missing or expired: the coordinator purges every expired entry and counts this source
   node's unexpired entries. If there are 16 or more, it deletes the one that expires first (the oldest). It then
   creates a fresh entry with a new ID, `expires = now + 3 min`, and owner = the source node's owner, and returns
   428 with the new ID.

**Interop note:** with the per-node bound, a node that starts more than 16 approvals within 3 minutes silently
drops its oldest pending ones; a later poll with a dropped ID gets a fresh ID (step 4), and the user must approve
again.

Approval (web, `server/web/web.go:777-852`, `server/coord/ssh.go:341-431`, `server/auth/bound.go`):

**Changed in v0.5.8: the touch is a key assertion bound to the one request** (upstream finding #51). Up to v0.5.7
`POST /api/ssh/approve` took `{"id":"<id>"}` alone and accepted any session issued within the last 5 minutes
(`StepUpWindow`), and "one touch per login" was the page's own doing: it ran a full sign-in before approving. A
touch made for a sign-in, or for another login, therefore approved whatever a compromised node of the same user
had asked for. In v0.5.8 a session, however fresh, approves nothing, and approving creates and refreshes no
session; the assertion itself carries the approval.

- `GET /ssh-approve?id=<id>` (unchanged):
  - Without a web session: 303 to `/?next=` + url.QueryEscape(`/ssh-approve?id=<id>`). `/ssh-approve` is one of
    the pages sign-in may return to (`server/web/web.go:203-222`; see `02-enrollment-and-web.md`).
  - With a session: it looks up the entry. The entry must exist, have owner == session user, not be expired and not
    be already approved. If so, it renders the approval page (source name, target name, principal, expiry), 200.
    Otherwise it renders the error page with 404.
- `POST /api/ssh/approve/begin` with body `{"id":"<id>"}` (**new in v0.5.8**, `server/web/web.go:794-812`):
  - It goes through the web API wrapper: `Origin` MUST equal the coordinator origin and `Content-Type` MUST be
    `application/json`, else 403; the body has 15 s to arrive. See `02-enrollment-and-web.md`.
  - It requires a session (any age) and takes one token from the user's request limit (60, then one per second;
    `server/web/web.go:79-85`, `server/web/web.go:114-121`).
  - The entry must be pending, owned by the session user and unexpired; whether it is already approved is not
    checked (`server/coord/ssh.go:383-403`).
  - It starts a WebAuthn assertion ceremony of purpose `ssh-approve` for the session user. Its 32-byte challenge
    is `SHA-256("subspace bound ceremony v1\x00" ‖ len‖"ssh-approve" ‖ len‖binding ‖ len‖nonce)`, where each
    `len` is a uint32 big-endian byte count, `nonce` is 32 random bytes, and `binding` is the same
    length-prefixed encoding of the approval ID, the source node ID, the target node ID and the principal
    (`server/auth/bound.go:20-31`, `server/coord/ssh.go:370-381`). So the key's signature commits to this
    request and nothing else.
  - 200 answer: `{"ceremony":"<ceremony id>","publicKey":{"challenge":"<b64url>","rpId":"<rp id>",
    "timeout":300000,"allowCredentials":[{"type":"public-key","id":"<b64url>"},…],"userVerification":"required"}}`,
    with every active key of the user in `allowCredentials` (`server/auth/bound.go:33-60`,
    `server/auth/auth.go:305-308`). The ceremony lives `ChallengeTTL` = 5 min and counts against the user's cap
    of 8 pending ceremonies (`server/auth/ceremony.go:31-41`).
- `POST /api/ssh/approve` with body `{"id":"<id>","ceremony":"<ceremony id>","credential":<assertion>}`
  (`server/web/web.go:814-838`), `<assertion>` being the WebAuthn assertion in the shape sign-in uses
  (`{"id","rawId","type":"public-key","response":{"clientDataJSON","authenticatorData","signature","userHandle"}}`,
  base64url fields; `server/auth/auth.go:512-522`):
  - Same wrapper, session and request-limit rules as `begin`.
  - An empty or absent `ceremony` (a page loaded before the update) is refused with 400
    `this page is out of date; reload it and approve again`.
  - The entry is looked up again; then the ceremony is taken (it is spent whatever the outcome), and it must have
    been started by `begin` for the same user and the same binding; then the assertion must verify against one of
    the user's active keys, with user verification, under the same sign-count, flag, classical-sunset and key-use
    rules as a sign-in (`server/auth/bound.go:62-80`, `server/auth/auth.go:585-640`). Finally the entry must still
    be the same, unexpired one. Only then is it marked approved, with the signing key as approver.
  - Responses:

    | Status | Body | When |
    |---|---|---|
    | 200 | `{"ok":true}` | approved |
    | 401 | `{"error":"not signed in"}` | no web session |
    | 400 | `{"error":"malformed JSON"}` | body is not JSON |
    | 400 | `{"error":"this page is out of date; reload it and approve again"}` | no `ceremony` |
    | 400 | `{"error":"unknown or expired SSH approval"}` | unknown or expired entry, owner ≠ user, or the entry was replaced or expired while the assertion was checked |
    | 400 | `{"error":"the request expired; please try again"}` | unknown, expired or already used ceremony, or one of another purpose |
    | 400 | `{"error":"this approval was made for another request; start it again"}` | the ceremony was begun for another request or user |
    | 400 | `{"error":"bad request"}` | the assertion's fields are not base64url, or `type` is not `public-key` |
    | 403 | `{"error":"sign-in failed"}`, the "flagged" or the "classical sunset" message | the assertion does not verify, or the key or user is not active, or the key is flagged, or classical keys are past the sunset |
    | 429 | `{"error":"too many requests; wait a moment and try again"}` | the user's request limit |
    | 429 | `{"error":"too many sign-ins and approvals in a short time; wait a minute and try again"}` | the user's key-use limit (60, then one per 10 s; `server/auth/auth.go:39-45`) |

    `begin` answers the same 401, 400 (`malformed JSON`, `unknown or expired SSH approval`) and 429 statuses, and
    429 `too many sign-in attempts are in progress; wait a minute and try again` when the user already has 8
    ceremonies pending and none is older than a minute.
  - Approving an already approved, unexpired entry succeeds again (with another touch).
- The page script (`server/web/static/app.js:247-264`) calls `begin`, `navigator.credentials.get` with the
  options it returned, and `/api/ssh/approve` with the result. After the classical sunset the key must be PQ
  (spec §3b), as for a sign-in.

These endpoints are between the coordinator and its own page; no node or client calls them. An independent
client sees no difference: the node side (428, poll, 200) is unchanged.

**Client obligations** (`client/cmd/subspace/ssh.go:58-83`, `client/control/control.go:402-425`):

- A client MUST treat both 200 and 428 as a decoded `SSHCertResponse`.
- If `certificate` is empty, it MUST show `approve_url` to the user and re-POST the same request with
  `approval` = the returned `approval`.
- v0.5.8 polls every **2 s** and gives up after **3 min** (checked after each response), as earlier versions
  did. Any error, a 429 included, ends the loop.
- A client SHOULD reuse the returned ID each time, because a new ID requires a new approval.

---

### 4.3 `POST /api/v1/node/ssh-host-cert`

**Authentication:** the node certificate. The coordinator issues a host certificate for the caller's own sshd.

**Request: `SSHHostRequest`** (`core/api/api.go:611-614`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `public_key` | string | yes | Host public key line (`ssh-ed25519 AAAA… [comment]`) |

**Response: `SSHHostResponse`** (`core/api/api.go:616-627`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `certificate` | string | always present | Host certificate line (§2.4, §3.2) |
| `user_ca` | string | always present | TrustedUserCAKeys line for the caller's tranche (§3.4) |
| `valid_before` | time | always present, RFC 3339 with nanoseconds | `now + 30 days` |
| `fqdn` | string | omitempty (**new in v0.3.0**) | The caller's FQDN, the name its user certificates are bound to (§3.1.1). v0.5.8 always sets it. |

A coordinator MUST return `fqdn`, as a lowercase DNS name (§5.4); every coordinator since v0.3.0 does.

**Changed in v0.5.7:** a response whose `fqdn` is absent, empty or not such a name is an error to a v0.5.7 or
v0.5.8 client. The managed sshd treats it as a failed fetch and does not start on it (§5.4, §5.5), and `setup-host`
fails (§5.6). A client's sshd for mesh logins MUST be bound to this `fqdn` (§5.4, §5.6): an sshd without the
binding accepts none of the certificates of a coordinator of v0.5.7 or later, and it accepts every plain-login certificate that a
coordinator up to v0.5.6 issued for any host of the tranche. Up to v0.5.6 a client read an absent `fqdn` as "this
coordinator issues plain-login certificates" and ran its sshd without the binding (§8).

**Statuses** (`server/coord/ssh.go:286-339`)

| Status | Body |
|---|---|
| 200 | `SSHHostResponse` |
| 400 | `{"error":"malformed request"}` or `{"error":"bad SSH host key"}` |
| 401 | `nodeAuth` errors (as in §4.1) |
| 403 | `{"error":"node is not active"}`: the node is missing or not `Active` (quarantined, disabled, key-expired; see `04`) |
| 409 | `{"error":"node identity changed; renew first"}`, or (**new in v0.5.8**) `{"error":"this node certificate is expired or superseded; renew the node certificate"}` from `nodeAuth` (03) |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After` (burst 10, then one per 10 min) |
| 500 | `{"error":"tranche SSH CAs missing"}` or a signing error |

**Audit (informative):** both endpoints insert an `SSHLogRow` (kind `user` or `host`, node, target, principals as
put in the certificate, key ID, touch flag, issued, expires) (`server/coord/ssh.go:222-232`,
`server/coord/ssh.go:336-337`). The SSH log is a journal table, kept outside memory and snapshots (13), as in
v0.5.7. Since v0.5.7 the principals of a `user` row are always the one target-bound principal.

**Changed in v0.5.8: no certificate leaves without a record** (`recordSSH`, `server/coord/ssh.go:241-271`). The
issuance record (and, for a touch-approved user certificate, the source node's `LastCredential*` update) is one
commit. If that commit fails (a full disk, an I/O error; a snapshot that fails after the commit does not count),
the coordinator:

- still returns the certificate, 200 as usual: mesh SSH is how hosts are repaired while the store is down;
- writes the whole record to the process log at error level, with the message `SSH CERTIFICATE ISSUED WITHOUT A
  STORE RECORD: this line is its record` and the fields `err`, `action` (`ssh.cert` or `ssh.host-cert`), `id`,
  `kind`, `node`, `target`, `principals`, `key_id`, `touch`, `issued`, `expires`, `actor_user`,
  `actor_credential`, `actor_auth`, `actor_host`;
- raises the health problem `ssh-log` (`SSH certificates are being issued without a store record (their records
  are in the process log): <err>`), which stays until the process restarts: `/healthz` answers 503 and
  `hyperspace status` shows it (12, 13).

Up to v0.5.7 the result of that commit was ignored, so a certificate could go out with no record anywhere. A
node sees no difference.

---

## 5. Managed sshd on the client

Source: `client/sshd/sshd.go`, `client/daemon/wiring.go:198-201`, `client/daemon/daemon.go:857-947`.

### 5.1 Wanted state (normative for interop)

The daemon runs its own OpenSSH `sshd` instance. It never edits the system sshd. The instance is **on** when all
of these hold:

- the node setting is on (`subspace ssh server on|off`, persisted as `SSHServerOff`; the default is on),
- a network map exists and is not `quarantined`,
- the map's lease is still valid (since v0.5.8 by both the wall clock and the monotonic clock, 04),
- the node has a mesh address,
- **new in v0.5.8, Linux only:** the mesh address is shielded from the machine's other interfaces, that is, the
  datapath reports no guard error (`datapath.GuardErr`; on the userspace datapath the nftables rule that keeps
  the mesh address off other interfaces is in place). While it is not, the instance is not started (an instance
  already running is stopped), `ssh_server.state` is `error` with `ssh_server.error` =
  `not started: <guard error>`, and the error is logged once (`not starting the ssh server`). On macOS a guard
  error (IP forwarding is on) is shown in status as `guard_error` only and sshd runs (`client/daemon/daemon.go:889-933`,
  `client/daemon/daemon.go:1337-1340`; 12).

The wanted state also carries the tranche and the node's own FQDN from the current map (`Self.Tranche`,
`Self.FQDN`; `client/daemon/daemon.go:912-916`, `client/sshd/sshd.go:64-71`).

**Changed in v0.5.8: no fixed ticker** (`sshLoop`, `client/daemon/daemon.go:857-887`). Up to v0.5.7 the daemon
reconciled every minute whether anything had changed or not. v0.5.8 reconciles:

- at once on a poke: `SetSSHServer`, every applied map (`client/daemon/apply.go:472`), and a detected wake from
  sleep or network change (`client/daemon/netwatch.go:191`);
- when sshd, run as a child, exits by itself (`Manager.Exited`, `client/sshd/sshd.go:137-147`);
- at the time `Manager.Next` names (`client/sshd/sshd.go:149-181`): nothing while sshd is not wanted; the end of
  the restart backoff after a failure; 5 min later while no sshd binary is found; 1 min later while wanted and
  not running with no backoff set; otherwise the host certificate's renewal time (7 days before it ends, but no
  sooner than 1 min from now) or, under systemd, the next look at the unit (45 s after the last), whichever is
  first. The wait is clamped to between 1 s and 1 h.

When the managed sshd's port changes, the daemon immediately re-syncs. The client MUST report the listening port
as `ssh_port` in `SyncRequest`, or 0 or omitted when sshd is not running (`core/api/api.go:112-115`,
`client/daemon/sync.go:159-160`). The coordinator:

- adds this port to any grant that covers tcp/22,
- publishes it as the peer's `ssh_port`,
- returns it in `SSHCertResponse.port`.

Up to v0.5.6 the coordinator also used `ssh_port == 0` together with `ssh_host_legacy` to decide whether to add
the plain login to a certificate; v0.5.7 and v0.5.8 do not (§3.1.1).

A v0.5.8 client, like every client since v0.3.0, sends `ssh_host_legacy: true` (`SyncRequest`, bool, omitempty,
`core/api/api.go:127-131`) on every sync while the `setup-host` drop-in for the system sshd exists and contains
no `AuthorizedPrincipalsCommand ` directive (`client/sshd/sshd.go:669-679`, `client/daemon/sync.go:160`).
**Changed in v0.5.7:** the coordinator stores the value and nothing reads it (§3.1.1), so toward a coordinator of
v0.5.7 or later the field has no effect and a client need not send it. A coordinator of v0.3.0 – v0.5.6 still acts
on it: there it is what adds the plain login that such a host's system sshd expects.

The map a v0.5.8 node holds after it fails closed (the lease ran out, or a sync was answered 401; 04) keeps the
node's address and has a lease that is over, so, as in earlier versions, the instance is off until a map with a
valid lease arrives (`client/daemon/daemon.go:736-748`, `client/daemon/daemon.go:912-916`).

### 5.2 Binary and port selection

- **sshd binary:** the first regular, executable file among `/usr/sbin/sshd`, `/usr/local/sbin/sshd` and
  `/opt/homebrew/sbin/sshd`. If none exists, the state is `unavailable` (`client/sshd/sshd.go:48-59`).
- **Port** (`client/sshd/sshd.go:521-539`): the daemon tries, in order, the previous port (if any), then
  `41822 … 41837` (`DefaultPort = 41822`, `portTries = 16`). It takes the first port that can be bound on
  `<mesh addr>:<port>` with TCP. If none can, it fails with `no free port in 41822-41837 on <addr>`.

### 5.3 Files (`<StateDir>/sshd/`, directory mode 0700)

| File | Mode | Content |
|---|---|---|
| `ssh_host_ed25519_key` | 0600 | Ed25519 host key, unencrypted `openssh-key-v1` PEM (`OPENSSH PRIVATE KEY`), comment `subspace-managed-sshd`. Created once and reused. |
| `ssh_host_ed25519_key.pub` | 0644 | `ssh-ed25519 <b64> subspace-managed-sshd\n` |
| `ssh_host_ed25519_key-cert.pub` | 0644 | `SSHHostResponse.certificate + "\n"` |
| `user_ca.pub` | 0644 | `SSHHostResponse.user_ca + "\n"` |
| `fqdn` | 0644 | **New in v0.3.0.** `SSHHostResponse.fqdn + "\n"`. A daemon of v0.5.7 or later writes it only from a response with a valid `fqdn` (§5.4). A file left by a v0.3.0 – v0.5.6 daemon can hold just `"\n"` (the coordinator sent none); v0.5.7 and later read that as "no binding FQDN" (§5.5) |
| `tranche` | 0644 | tranche name the certificate was fetched for, plus `"\n"` |
| `sshd_config` | 0600 | see §5.4; rewritten on every start |
| `sshd.pid` | — | written by sshd |

All writes go to `<name>.tmp` and are then renamed (`client/sshd/sshd.go:683-690`).

### 5.4 `sshd_config` (exact, `client/sshd/sshd.go:551-615`; unchanged in v0.5.8)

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
  `AuthorizedPrincipals*` lines that carry it (**new in v0.3.0**) are **always present since v0.5.7**: the manager
  does not start sshd without a binding FQDN (§5.5; `client/sshd/sshd.go:354-365`). `Config` itself still leaves
  the two lines out when given no FQDN (`client/sshd/sshd.go:566-568`), which is how a v0.3.0 – v0.5.6 daemon
  ran its sshd when the coordinator had sent no `fqdn`; the v0.5.7 and v0.5.8 managers never call it that way.
- `<echo>` is the first of `/bin/echo`, `/usr/bin/echo` that is a regular file not writable by group or others
  (sshd requires a root-owned command path); if neither qualifies, `/bin/echo` (`client/sshd/sshd.go:589-602`).
  sshd runs the command without a shell, as `nobody`, and reads its output as the list of accepted principals;
  `%u` is the login name.
- The binding FQDN MUST be a lowercase DNS name: only `[a-z0-9.-]`, no leading, trailing or doubled dot, at most
  253 bytes (`client/sshd/sshd.go:649-660`). A host-certificate response whose `fqdn` fails this is treated as a
  failed fetch (`coordinator sent a bad host name "<fqdn>"`, `client/sshd/sshd.go:327-329`). **Changed in
  v0.5.7:** an absent or empty `fqdn` fails it too (the message then ends in `""`); up to v0.5.6 an empty one was
  accepted and meant "no binding".
- `ClientAliveInterval 30`, `ClientAliveCountMax 480` and `TCPKeepAlive yes` are **new in v0.3.3**: sshd probes an
  idle client every 30 s and drops it after 480 unanswered probes (4 h) (`client/sshd/sshd.go:578-583`).

With the binding lines, OpenSSH accepts a user certificate for login `L` only if `L@<binding FQDN>` is one of its
principals. Together with `TrustedUserCAKeys` and the certificate's `source-address`, only certificates from the
node's own tranche user CA, issued for this node, and presented from the requesting node's mesh address can log
in.

**Interop note:** without the binding lines (`AuthorizedPrincipalsFile none` alone: every managed sshd before
v0.3.0, and a v0.3.0 – v0.5.6 one whose coordinator sent no `fqdn`) OpenSSH accepts a certificate only if `L`
itself is a principal. No certificate from a coordinator of v0.5.7 or later has that principal (§3.1.1), so such
an sshd refuses all of them.

### 5.5 Lifecycle (informative)

- **Host certificate fetch:** the daemon fetches a host certificate (`ssh-host-cert`, 20 s timeout) when any of
  these holds (`client/sshd/sshd.go:321-353`). **New in v0.5.8:** a 409 answer makes the daemon renew its node
  certificate and, if that gave it a new one, ask once more; a 401 is asked again only if the node's certificate
  changed meanwhile (`client/daemon/daemon.go:1510-1516`, `client/daemon/sync.go:469-492`).
  - the tranche changed,
  - the node's FQDN in the map differs from the one recorded at the last fetch (a rename or move; **new in
    v0.3.0**),
  - fewer than **7 days** remain (`renewBefore`),
  - the certificate file is missing.

  A running sshd is restarted for the same reasons and when the mesh address changes
  (`client/sshd/sshd.go:244-246`). If the fetch fails, the daemon keeps serving with the cached certificate while
  it is still valid for the same tranche, with the binding FQDN it already had. After a daemon restart it reloads
  the cached tranche, expiry and binding FQDN (`fqdn` file) from disk (`client/sshd/sshd.go:475-491`); a missing,
  empty or invalid `fqdn` file leaves the recorded FQDN and the binding FQDN empty, which forces a fetch on the
  next start.
- **No start without the binding FQDN (new in v0.5.7;** `client/sshd/sshd.go:354-360`**; unchanged in v0.5.8).** After the fetch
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
- **Startup checks:** before starting, the daemon runs `<sshd> -t -f <config>`, `<sshd>` being the binary of
  §5.2. On Linux it creates `/run/sshd` (0755).
- **How sshd runs:**
  - Normally as a child: `sshd -D -e -f <config>`, with stderr logged. **New in v0.4.2:** stderr is a
    plain pipe, read until the last process holding it closes it, and sshd's exit is awaited
    separately (`client/sshd/sshd.go:378-416`). Session processes inherit that stderr and keep it
    open while their sessions last, so in v0.4.1 and earlier the daemon took "stderr closed" as
    "sshd exited" and stopping sshd hung while any session was open. It held the daemon lock, so
    every CLI command, `down`, quarantine and the re-exec of `subspace update` hung with it, and
    the update then rolled back. This affects nodes whose daemon is not under systemd (macOS, and
    Linux run by hand); under systemd sshd runs as a separate unit. **New in v0.5.8:** when sshd exits
    by itself the daemon is told at once and reconciles (§5.1), which restarts it after the backoff below; up
    to v0.5.7 the exit was noticed at the next minute tick.
  - When the daemon itself runs under systemd (Linux with `INVOCATION_ID` set, `client/daemon/wiring.go:198-201`),
    as a transient unit instead: `systemctl reset-failed subspace-sshd`, then `systemd-run --unit=subspace-sshd
    --description="subspace mesh sshd" --collect --quiet --property=KillMode=process --property=Restart=no
    <sshd> -D -e -f <config>`. Stopping that unit leaves established sessions alone
    (`client/sshd/sshd.go:444-473`). This is unchanged from v0.2.1, except (**v0.5.8**) that `systemctl` and
    `systemd-run` are run from the first of `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin` that has them, never looked
    up in `PATH` (`client/sshd/sshd.go:426-428`, `client/oshook/oshook.go:76-93`), and that whether the unit is
    still active (`systemctl is-active --quiet subspace-sshd`) is asked at most every **45 s**
    (`unitPoll`, `client/sshd/sshd.go:122-125`, `client/sshd/sshd.go:434-442`); starting and stopping the unit set
    the answer at once. Up to v0.5.7 every status call and reconcile asked. So a unit that died is noticed, and
    restarted, up to 45 s later. A unit left running by an earlier daemon process is looked for and stopped only
    the first time the manager stops (`client/sshd/sshd.go:279-289`).
- **Restart backoff after a failure:** `min(2^min(n,6) × 5 s, 5 min)`. That is 10 s, 20 s, 40 s, 80 s, 160 s,
  then 300 s (`client/sshd/sshd.go:266-268`).
- **Stop:** SIGTERM, then SIGKILL after 5 s; open sessions are not ended (the daemon does not wait for
  them, see above). Under systemd: `systemctl stop subspace-sshd`
  (`client/sshd/sshd.go:279-304`).
- **Status `ssh_server.state`:** one of `off | running | starting | restarting | unavailable | error`
  (`client/sshd/sshd.go:73-80`, `client/sshd/sshd.go:184-202`, `client/daemon/daemon.go:1290-1298`,
  `client/daemon/daemon.go:1337-1353`). Since v0.5.8 `error` also covers a Linux node whose mesh address is not
  shielded (§5.1), with `ssh_server.error` = `not started: <guard error>`.

### 5.6 `subspace ssh setup-host` (informative)

This command uses the **system** sshd instead of the managed one (`client/cmd/subspace/ssh.go:186-359`). It needs
root (the CLI checks, and the daemon's `sshhost` command is root-only, 12 §12.2.4), and it:

1. Reads `<host-key>.pub` (`--host-key`, default `/etc/ssh/ssh_host_ed25519_key`).
2. Asks the daemon (socket command `sshhost`, `key` = the line) to call `ssh-host-cert`.
3. Writes `<host-key>-cert.pub` (the certificate line plus `"\n"`) and `/etc/ssh/subspace_user_ca.pub` (the
   `user_ca` line plus `"\n"`), both mode 0644.
4. **Requires the FQDN (changed in v0.5.7).** If the response's `fqdn` is absent, empty or not a valid lowercase
   DNS name (§5.4), the command fails with `coordinator returned a bad host name "<fqdn>"` (ending in `""` for an
   absent one), after the two files of step 3 are written and before the drop-in is touched
   (`client/cmd/subspace/ssh.go:221-226`). Up to v0.5.6 only an invalid non-empty `fqdn` failed; an absent one
   printed `warning: the coordinator predates target-bound SSH certificates; re-run setup-host after it is
   upgraded` to stderr, and the drop-in was written without a binding.
5. Builds the drop-in `/etc/ssh/sshd_config.d/50-subspace.conf` (`SystemDropIn`, `client/sshd/sshd.go:665-667`).
   Its content is exactly these lines, in this order, each ended by `"\n"` (`SystemDirectives`,
   `client/sshd/sshd.go:617-628`; `client/cmd/subspace/ssh.go:227-235`):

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
     system's sshd configuration would also accept plain logins (`client/sshd/sshd.go:617-621`).
   - The two `AuthorizedPrincipalsCommand*` lines are those of §5.4 (`<echo>` chosen the same way). They are
     **always written since v0.5.7**; v0.3.0 – v0.5.6 wrote them only when the response had an `fqdn`.
   - The `ListenAddress` line is written only with `--mesh-only`. `<mesh IPv4>` is `mesh_ip` from the daemon's
     `status`; if that call fails or shows no mesh address, the command fails with
     `--mesh-only needs the tunnel up` before the drop-in is touched. (Since v0.5.8 `status` is asked in every
     case, for step 8; without `--mesh-only` its failure is not an error.)
   - **New in v0.5.8:** the system sshd binary is the first of `/usr/sbin/sshd`, `/usr/local/sbin/sshd`,
     `/opt/homebrew/sbin/sshd` that is a regular executable file (§5.2), never looked up in `PATH` (the command
     runs as root, and `PATH` may be the calling user's). If none is, the command fails with
     `OpenSSH sshd not found (install openssh-server)` before the drop-in is touched
     (`client/cmd/subspace/ssh.go:236-241`). Up to v0.5.7 `sshd` was run as found in `PATH`.
6. Keeps the drop-in's previous content in memory, if the file exists, and writes the new one (mode 0644; the
   directory is created with mode 0755 if missing) (`client/cmd/subspace/ssh.go:242-256`).
7. Validates with `<sshd> -t` (`<sshd>` as in step 5; up to v0.5.7 as found in `PATH`). On failure it puts the previous drop-in back (below)
   and fails with `sshd -t rejected the config (put the old one back): <sshd's output>`. Up to v0.5.6 it removed
   the drop-in instead, and the message said `(removed it)`.
8. **New in v0.5.7, extended in v0.5.8:** checks what is in effect, because sshd keeps the first value it reads
   for a setting, so a file read before the drop-in can override it, and a `Match` block can override it for some
   logins (`client/cmd/subspace/ssh.go:261-281`, `overriddenDirectives`, `client/cmd/subspace/ssh.go:322-359`;
   `MissingDirectives`, `client/sshd/sshd.go:630-647`):
   - A line is in effect in an output of `sshd -T` when that output has a line that, after trimming, splitting at
     its first space, lower-casing the keyword and trimming the value, equals the directive's lower-cased keyword,
     one space, and the directive's value byte for byte. `HostCertificate` may be one of several such lines. The
     lines checked are the five directive lines of step 5 (not the comment, not `ListenAddress`).
   - First `<sshd> -T`. If it cannot be run or exits with an error, the command prints
     `warning: could not check the effective sshd configuration (sshd -T: <error>)` to stderr and goes on; the
     new drop-in stays. If any line is not in effect, the command puts the previous drop-in back and fails with

     ```
     another sshd configuration file overrides these settings (put the old drop-in back); remove them there and re-run:
       <directive line>
       <directive line>
     ```

     one line, indented by two spaces, for each directive that is not in effect, as written in the drop-in.
   - **New in v0.5.8:** then, for each login user in turn, `<sshd> -T -C
     user=<u>,host=<fqdn>,addr=<mesh IPv4>,laddr=<mesh IPv4>,lport=22`, which applies the `Match` blocks that fit
     a login as `<u>` from this node's mesh address. `<mesh IPv4>` is `mesh_ip` from `status`, or `127.0.0.1`
     when there is none (the tunnel is down; `User`, `Group` and `Host` blocks are still evaluated). The login
     users are, in this order and without repeats, at most 64 in all: `root`; the value of `SUDO_USER`; and
     every account in `/etc/passwd` (lines with at least 7 `:`-separated fields, not starting with `#`) whose
     shell's last path element is not `nologin`, `false`, `sync`, `shutdown`, `halt` or empty. A name is used only
     if it is 1–64 characters of `[A-Za-z0-9_.-]` (`loginUsers`, `client/cmd/subspace/ssh.go:291-320`).
   - If one of these runs fails, the command prints
     `warning: could not check the effective sshd configuration (sshd -T -C <spec>: <error>)` and goes on; the
     new drop-in stays and no further user is checked. If for some user a line is not in effect, the command puts
     the previous drop-in back and fails with

     ```
     a Match block in the sshd configuration overrides these settings for logins as <u> (put the old drop-in back); remove them there and re-run:
       <directive line>
     ```

     naming the first such user only. Up to v0.5.7 only `sshd -T` was run, which prints the configuration
     outside every `Match` block, so a block such as `Match User alice` / `AuthorizedPrincipalsFile
     /etc/ssh/principals/%u` went unnoticed and let alice's plain-login certificates in again.
   - The warning text is escaped for the terminal (12).
9. Runs `systemctl reload sshd`, and `systemctl reload ssh` if that fails. The outcome is not reported. Since
   v0.5.8 `systemctl` is run from the system directories (§5.5), not through `PATH`.
10. Prints `sshd now presents a host certificate (valid until <YYYY-MM-DD>) and trusts this tranche's user CA.`
    and `Re-run before then to renew.`

**Putting the previous drop-in back (new in v0.5.7;** `client/cmd/subspace/ssh.go:245-253`**; unchanged in v0.5.8).** If the drop-in
existed when step 6 began, its previous content is written back; if it did not, the new file is removed. sshd is
not reloaded on this path, so the running sshd keeps the configuration it had. The certificate and CA files of
step 3 are not restored: they hold the new certificate and CA line.

There is no automatic renewal: the user must re-run it within 30 days.

What the drop-ins of earlier versions do with certificates from a coordinator of v0.5.7 or later:

- A drop-in without `AuthorizedPrincipalsCommand ` (written by a pre-v0.3.0 `setup-host`, or by a v0.3.0 – v0.5.6
  one from a response without `fqdn`) makes sshd match the plain login, so it **refuses every certificate a
  coordinator of v0.5.7 or later issues** (§3.1.1). The daemon reports such a drop-in as `ssh_host_legacy` (§5.1)
  until `setup-host` is re-run, which is the fix; the report itself changes nothing at such a coordinator.
- A drop-in with the principals command but without `AuthorizedPrincipalsFile none` (written by a v0.3.0 – v0.5.6
  `setup-host`) accepts them. Re-running `setup-host` with v0.5.8 adds the line and the `sshd -T` and
  `sshd -T -C` checks.
- A drop-in written by a v0.5.7 `setup-host` is the same file a v0.5.8 one writes; only the check differs. A host
  set up with v0.5.7 on which a `Match` block overrides the directives for some user still accepts that user's
  plain-login certificates from a coordinator up to v0.5.6; re-running `setup-host` with v0.5.8 finds it.

Note: docs/spec.md §7 mentions `subspace ssh harden`. v0.5.8 has no such command; `setup-host --mesh-only` is
the nearest equivalent.

### 5.7 `subspace evict-ssh` (informative, new in v0.3.3)

`subspace evict-ssh [-n] [--socket PATH]` ends every SSH session that came in over the mesh
(`client/cmd/subspace/evict.go:26-103`). It needs root unless `-n` (list only). It reads `status` for the node's
mesh addresses (`mesh_ip`, `mesh_ip6`), the managed sshd port and the peers, then finds the TCP sockets held by
processes whose name starts with `sshd` (Linux: `/proc/net/tcp`, `/proc/net/tcp6` and `/proc/<pid>/comm`; macOS:
`/usr/sbin/lsof -nP -a -c sshd -iTCP -F pfnT`; other OSes fail with `evict-ssh is not supported on this
platform`). A session qualifies when it is established, its local address is a mesh address, and its local port
is 22, the managed sshd port, or a port an `sshd*` process listens on (`client/cmd/subspace/evict.go:220-243`).
It prints `session from <peer fqdn> (<ip>) to port <p>` once per remote endpoint, sends SIGTERM to each owning
process (its own ancestor processes last), SIGKILL to those still alive after 2 s, and prints `ended <n>
session(s); new logins are still accepted (subspace ssh server off refuses them)`, then, if its own session was
among them, `ending this session too` before signalling its own.

**Changed in v0.5.8: processes are pinned** (`client/cmd/subspace/evict.go:105-167`, `procIdentity` in
`evict_linux.go` and `evict_darwin.go`; upstream finding #89). Before signalling, each pid is paired with the
identity of the process that has it: on Linux the command name and start time from `/proc/<pid>/stat` (field 22),
on macOS `/bin/ps -o lstart=,comm= -p <pid>`. A pid whose identity cannot be read, or does not contain `sshd`, is
left out; every SIGTERM and SIGKILL is sent only if the pid still has the same identity. Up to v0.5.7 the bare pid
was signalled, so a pid reused by another process within the 2 s before SIGKILL (or the minute `subspace update`
waits before it ends its own session) could be killed.

**Since v0.5.3** `subspace update` uses the same socket listing and the same test for a mesh session to find
the SSH session it runs in (the qualifying sessions whose `sshd*` process is one of its own ancestors,
`client/cmd/subspace/evict.go:180-218`), and ends that session, and only that one, with SIGTERM after it has
printed its result (12 §12.1.10). Since v0.5.8 those processes are pinned as above when they are found, before
the daemon restarts.

---

## 6. Client `subspace ssh` flow

Source: `client/cmd/subspace/ssh.go:28-184`, `client/cmd/subspace/ssh.go:401-509`.

### 6.1 Command line

```
subspace ssh [options] [user@]node [options] [--] [command...]
```

- **Login:** taken from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`. Two different values are
  an error. The default is the local username.
- **`--socket PATH`:** belongs to subspace. The default is `/var/run/subspace.sock`.
- **Other `-x` options:** passed to ssh. Options in `BbcDEeFIiJLlmOoPpQRSWw` consume the next argument
  (`client/cmd/subspace/ssh.go:410-411`).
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
   `Status` (the daemon does not fill it for this command) (`client/daemon/socket.go:274-279`,
   `client/daemon/daemon.go:1482-1495`). **New in v0.5.8:** if the coordinator answers 409 the daemon renews its
   node certificate and, if that gave it a new one, sends the request once more; a 401 is sent again only if the
   node's certificate changed meanwhile (`client/daemon/sync.go:469-492`). Up to v0.5.7 the coordinator's answer
   was returned as it was.
   - The client returns errors from the coordinator as `coordinator: <msg> (HTTP <code>)`.
   - On a 428 it prints `"<target> requires a security-key touch for each login. Approve it here:\n\n  <approve_url>\n\nWaiting...\n"`
     to stderr once. Since v0.5.8 `<target>` and `<approve_url>` are escaped for the terminal (control, C1, bidi
     and format characters; 12). It then polls every 2 s for up to 3 min (§4.2).
3. **New in v0.3.0:** it sends `status` and checks the coordinator-supplied parts of the ssh command line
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
5. It runs the system `ssh` (from `PATH`) as a child (`client/cmd/subspace/ssh.go:155-184`):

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

- spec §7: the key ID includes "credential". v0.5.8 omits it and adds `target=` (§3.1).
- spec §7: `subspace ssh harden`. In v0.5.8 this is `setup-host --mesh-only` (§5.6).
- spec §7: touch is "the default for `exposed` tranches". In v0.5.8 the target tranche being exposed **forces**
  touch, and policy cannot turn it off (`core/policy/policy.go:433-435`).
- spec §7: every subspace sshd accepts only `<login>@<its own FQDN>` through `AuthorizedPrincipalsCommand /bin/echo
  %u@<fqdn>`. In v0.5.8 the echo binary may also be `/usr/bin/echo` (§5.4). Up to v0.5.6 an sshd whose host
  certificate came without `fqdn` accepted the plain login instead; v0.5.7 and v0.5.8 neither start nor configure
  one (§5.5, §5.6).
- spec §7 "No plain-login certificates (v0.5.7)" matches the code (§3.1.1). Two comments in the v0.5.8 source
  still describe the behaviour removed in v0.5.7: `core/api/api.go:127-130` says the coordinator adds the plain
  login for a node that reports `ssh_host_legacy`, and `client/sshd/sshd.go:103` says an empty binding FQDN means
  "plain login, older coordinator".
- spec §7: `setup-host` "checks with `sshd -T` that no other configuration file overrides it", and spec §10 (SSH)
  "`setup-host` checks `sshd -T -C` for each local login user". In v0.5.8 a `sshd -T` or `sshd -T -C` that cannot
  be run or exits with an error is only a warning, and the new drop-in stays; and "each local login user" is
  `root`, `SUDO_USER` and the accounts in `/etc/passwd` whose shell is not one of `nologin`, `false`, `sync`,
  `shutdown`, `halt`, at most 64, with names of `[A-Za-z0-9_.-]` only (§5.6 step 8). Accounts from other name
  services (LDAP, SSSD) are not checked.
- spec §7: "If the rule has `require_touch` … the user also confirms with their hardware key". Up to v0.5.7 the
  confirmation was any sign-in of the last 5 minutes; since v0.5.8 it is a key assertion over a challenge bound to
  the request, as spec §10 (SSH) says (§4.2). The code matches §10.
- spec §7: "The coordinator itself is reached via AWS Instance Connect, **not** via `subspace ssh` (§3d)". Spec
  §10 (AWS) says the v0.5.8 deployment reaches the coordinator host as a mesh node of its own tranche with
  `subspace ssh`, Instance Connect being break-glass, and that §3d is left unchanged; `scripts/publish.sh` uploads
  that way (10). Nothing in the coordinator's SSH code treats that node specially: it is an ordinary node with a
  managed sshd.
- spec §10 (daemon): "sshd is reconciled when it exits or a setting changes". Also on every applied map, on a
  wake or network change, at the end of a restart backoff and at the host certificate's renewal time; and under
  systemd an exit is not reported, so a unit that died is noticed by the 45 s look (§5.1, §5.5).
- `core/api/api.go:621-625` says an empty `fqdn` comes from "coordinators before v0.2.1", and
  `client/sshd/sshd.go:355-357` that "a cached certificate from before v0.2.1" has no name. The v0.2.1
  coordinator sends none either; the first that sends it is v0.3.0 (commit `5bdfc8d` moved the cutoff without
  updating these comments).

## 8. Mixed-version interop

The binding cutoff is **v0.3.0**: the first release whose sshds accept only target-bound principals and whose
coordinator returns `fqdn`. Coordinators v0.3.0 – v0.5.6 carried it as the constant `SSHBoundSince` and chose the
principals by the target's reported version; v0.5.7 and v0.5.8 have neither the constant nor the choice
(§3.1.1). Every certificate rule of the table below is the same for a v0.5.7 and a v0.5.8 coordinator. v0.3.0–v0.3.2
were never documented; toward other components their sshd and certificate rules are those of v0.3.3 – v0.5.6, the
compatibility path of §3.1.1 included, without the keepalives (§5.4, §6.2), which are new in v0.3.3.

| Coordinator | Target sshd | Certificate principals | Result |
|---|---|---|---|
| v0.5.7 – v0.5.8 | managed sshd of a client on v0.3.0 or later, or a system sshd whose drop-in has the binding (a `setup-host` of v0.3.0 or later) | `[L@fqdn]`, also right after a coordinator restart | Login works; the certificate opens only this node. |
| v0.5.7 – v0.5.8 | v0.2.x or v0.1.x managed sshd | `[L@fqdn]` | **Login refused by the target's sshd (changed in v0.5.7).** Update the target's client. From a coordinator up to v0.5.6 the certificate was `[L@fqdn, L]`, the login worked, and the certificate also opened every other legacy host of the tranche the source may reach on tcp/22. A v0.1.x target is in any case out of reach of a source node on v0.5.5 or later, because the two have no PQ PSK and so no mesh traffic (06 §10.2). |
| v0.5.7 – v0.5.8 | node on any client version using a system sshd whose drop-in has no binding (written by a `setup-host` before v0.3.0), managed sshd off | `[L@fqdn]` (the node reports `ssh_host_legacy`; the coordinator stores it and does not read it) | **Login refused by the target's sshd (changed in v0.5.7).** Re-run `setup-host` on the target with a client of v0.3.0 or later. From a coordinator up to v0.5.6 the certificate was `[L@fqdn, L]` and the login worked. |
| v0.3.0 – v0.5.6 | v0.5.7 or v0.5.8 managed sshd, or a system sshd set up by a `setup-host` of v0.5.7 or later | `[L@fqdn]`, plus `L` in the three cases of §3.1.1 | Login works through `L@fqdn`. The sshd does not accept `L`, so a certificate issued for another node does not open this one. |

Further notes:

- **Order of upgrade.** Logins to the two kinds of legacy target in the table stop when the coordinator starts
  serving v0.5.7 or later, and its answers do not show it (§3.1.1). The targets can be fixed before the coordinator is
  upgraded (client update, or `setup-host` re-run): an sshd with the binding works with every coordinator from
  v0.3.0 on.
- **Source clients:** the change of §3.1.1 is in the coordinator alone; a source client of any version hands the
  certificate to ssh without reading its principals. A v0.2.x `subspace ssh` against a coordinator of v0.5.7 or later works
  as before toward targets whose sshd has the binding; it does not check `address` against its peers, passes no
  keepalives, and puts the address after the user's options without a `--`.
- **Invisible targets (coordinator on v0.5.6 or later, any client):** the change of §4.1 is in the coordinator
  alone. A client of any version shows the answer as `coordinator: no node "<target>" that this node can reach
  (HTTP 403)` (§6.2), for a target it has no grant to or from as for one that does not exist; from a coordinator
  up to v0.5.5 it gets the policy reason for the former. No client parses the text. A v0.3.0 or later client
  could not have used a certificate for such a target anyway: it refuses an `address` that is not a peer in its
  map (§6.2 step 3).
- **Forwarding and `~/.ssh/rc`:** from a coordinator of v0.3.0 or later every certificate, also for v0.2.x targets and
  sources, is terminal-only unless policy sets `ssh_forwarding` (§3.1.3). Tooling that relied on agent or port
  forwarding through `subspace ssh` needs a policy change.
- **`source-address`:** from a coordinator of v0.3.0 or later every certificate, also one requested by a v0.2.x client, is
  usable only from the source node's mesh address. A certificate copied to another host, or used through a jump
  host, is refused.
- **Coordinators that send no `fqdn` (v0.2.x):** an enrolled client of v0.3.0 or later reaches the coordinator
  only under its mesh TLS name, which v0.2.x coordinators don't serve (03), so such a node can't use a v0.2.x
  coordinator for SSH at all. What a client does with an absent `fqdn` therefore matters only toward a
  coordinator implementation that omits it. **Changed in v0.5.7:** a v0.5.7 or v0.5.8 client has no fallback: its managed
  sshd does not start (§5.5) and `setup-host` fails (§5.6). v0.3.0 – v0.5.6 clients fell back to an sshd without
  the binding.
- **Stale binding (v0.3.0 – v0.5.6 daemons, informative):** at each host-certificate fetch those daemons record
  the map's FQDN even when the response has no `fqdn`. One that got its host certificate from a coordinator that
  sends no `fqdn` therefore keeps running without the binding, and refuses `[L@fqdn]`-only certificates, until the
  certificate is renewed (about 23 days after the fetch), the node is renamed or moved, or the daemon restarts (the
  empty `fqdn` file then forces a fetch). A daemon of v0.5.7 or later records nothing from such a response, and a
  `fqdn` file holding only `"\n"`, left by an earlier version, makes it fetch at its next start
  (`client/sshd/sshd.go:475-491`). A coordinator MUST always send `fqdn` (§4.3).

What v0.5.8 changes for mixed deployments:

- **Login names (v0.5.8 coordinator, any client).** A v0.5.8 coordinator answers 400 to a `principal` that is not
  a POSIX login name (§4.1), before any policy check. A client that defaults the login to the local account name
  (every `subspace ssh` does, §6.1) gets this answer for an account name with a space, `@`, `\`, a non-ASCII
  letter, a leading `-`, or more than 32 bytes, for example a Windows account named `First Last` or given as
  `DOMAIN\user`; it must pass a login that the target knows (`-l`). A v0.5.7 coordinator checked only that the
  login was granted by policy, and policy accepted any string in `ssh_as`. Policies with such `ssh_as` entries
  stored under v0.5.7 load under v0.5.8, but certificates for those entries are refused, and the next policy
  change must remove them.
- **Touch approval (v0.5.8 coordinator).** Nodes of every version see the same 428 flow. An approval page opened
  before the coordinator was updated, still in a browser tab, gets 400 `this page is out of date; reload it and
  approve again` (§4.2); the client keeps polling with the same ID until its 3 minutes are over, so reloading the
  page and approving still completes the login.
- **Renew on 409 (v0.5.8 client).** A v0.5.8 daemon that gets 409 on `ssh-cert` or `ssh-host-cert` renews and asks
  again (§5.5, §6.2). A v0.5.7 daemon returns the 409 (`node identity changed; renew first`) to `subspace ssh`,
  which prints it and exits, and fetches the host certificate again only at its next reconcile. Toward a v0.5.8
  coordinator a v0.5.7 daemon also gets 409 when it calls with a certificate that is good only for renewing (03);
  its sync renews it, and a later `subspace ssh` succeeds.
- **Managed sshd guard (v0.5.8 client on Linux).** A Linux node whose datapath could not install the nftables
  guard runs no managed sshd and reports `ssh_port` 0, so peers' `subspace ssh` to it falls back to port 22 (the
  system sshd) and usually fails. A v0.5.7 node in the same state ran its sshd reachable from its other
  networks.
- **Unrecorded certificates (v0.5.8 coordinator).** No node-visible change: a certificate issued while the store
  cannot record it is answered 200 as before (§4.3).

## 9. Open questions

- If a tranche's user CA exists but its host CA does not, `handleSSHCert` calls `.Public()` on a nil key
  (`server/coord/ssh.go:215-217`). This would panic. Both keys are created together, so it is not reachable in
  practice.
- The SSH CA key rotation procedure is not in v0.5.8 code; there is no rotation command for SSH CAs.
- A touch approval is consumed (step 2 of §4.2) before the `source-address` check, so a source node without a mesh
  address would burn the user's approval and get 409. Nodes outside the relay tranche always have a mesh IPv4, so
  this is not reachable in practice.
- `ssh_host_legacy` is still reported (§5.1) and still stored, and no v0.5.8 code reads it (§3.1.1). Upstream has
  not said whether the field will be removed.
- Since v0.5.8 `setup-host` also runs `sshd -T -C` per login user (§5.6 step 8), which closes the case v0.5.7
  left open (a `Match User` block). Still not checked: `Match` blocks that depend on criteria the connection
  specification does not vary, such as another source address (`Match Address`) than this node's mesh IPv4 (a
  mesh IPv6 source, or 127.0.0.1 used when the tunnel is down), another local port than 22 (`Match LocalPort`),
  `Match Group` for groups whose members are not among the users checked, and users beyond the first 64 or known
  only to other name services.
- After an SSH issuance record fails to commit, the `ssh-log` health problem, and so the 503 of `/healthz`, stay
  until the coordinator restarts, even when later commits succeed (§4.3). Upstream intends this ("reports itself
  unhealthy until restarted"); whether a monitor should treat it as an outage is not said.
