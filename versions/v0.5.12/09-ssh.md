<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 09. Safe SSH: SSH CAs, certificates, managed sshd, touch approval

Release: **v0.5.12** (source snapshot commit `c0f35a3`). Paths cited as `path:LINE` are relative to the
snapshot root.

This document covers:

- the per-tranche SSH user and host CAs,
- the exact OpenSSH certificate profiles the coordinator issues, including the binding of user certificates to
  their target and source (§3.1–§3.2),
- the two node endpoints `POST /api/v1/node/ssh-cert` and `POST /api/v1/node/ssh-host-cert`, including the
  HTTP 428 touch-approval flow and the 10-minute touch window (§4.2),
- the daemon's managed `sshd`,
- the client `subspace ssh` flow, `subspace ssh setup-host` and `subspace evict-ssh`,
- how v0.5.12 behaves toward older clients, hosts and coordinators (§8).

Changes in v0.5.11 in this chapter: the touch window is bound to a **window token** that the touched certificate
returns and the client presents again (`window_token`, §4.1, §4.2.2); the window ends **10 minutes after the
touch** and no longer slides; the daemon keeps tokens **per local user** (§6.2); the key ID names the approving
credential (`cred=`) and window use (`window=1`) (§3.1); the approving key is re-checked at issue, including
against the classical cutoff (§4.2); `subspace ssh` turns **forwarding off** unless its own command line asks for
it, and reads bundled short options (§6); the managed sshd falls back to **port 822** (§5.2), which a v0.5.11
coordinator did not accept as `ssh_port` (§5.1); `setup-host` checks `Match` blocks for peers' addresses and
warns about accounts it could not check, and `logout` removes what it set up (§5.6).

Changes in v0.5.12 in this chapter: the coordinator keeps a reported `ssh_port` of **822**, so a managed sshd on
its fallback port is published, opened in peers' grants and returned in `SSHCertResponse.port` (§5.1, §5.2, §8);
the approval page's text describes the v0.5.11 window (§4.2.1, §7). Nothing else changed.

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

Source: `server/ca/ca.go:52-53`, `server/ca/ca.go:405-411`.

- The coordinator MUST create both keys in the same store commit that creates the tranche, alongside the
  tranche's X.509 intermediate (`server/coord/coord.go:295-342`).
- The keys are sealed with the KEK like every other CA key: the sealed value is the 32-byte Ed25519 seed
  (`server/ca/ca.go:229-237`, `server/ca/ca.go:101-112`, `server/ca/ca.go:377-384`); see `01-pki.md`.
- A coordinator MUST NOT share an SSH CA key between tranches. A certificate from one tranche's CA is useless on
  another tranche's nodes, because each node trusts only its own tranche's user CA (spec §3c, §7).
- The built-in relay tranche has **no** SSH CAs. It is created by `server/coord/relay.go:81`, not by `AddTranche`
  (`core/model/model.go:269-274`). See `08-relay-coordinator.md`.

**Interop note:** since v0.3.0 a tranche's user CA alone no longer lets a certificate log in to every node of the
tranche: each v0.3.0+ subspace sshd also requires the target-bound principal (§3.1.1), and since v0.5.7 the
coordinator issues no certificate without it. Trusting a tranche's user CA is still the root of SSH trust on a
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

Certificates are OpenSSH certificates as defined in OpenSSH `PROTOCOL.certkeys`. v0.5.12's encoder (unchanged since v0.5.0) is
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

| # | Field | Encoding | v0.5.12 value |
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

v0.5.12's parser is canonical and rejects:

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
- There is no comment and no trailing newline; the server applies `strings.TrimSpace` (`server/coord/ssh.go:365`,
  `server/coord/ssh.go:485`).
- Clients write the line plus `"\n"` to a `*-cert.pub` file.

---

## 3. Certificate profiles (normative)

### 3.1 User certificate (issued by `ssh-cert`)

Source: `server/coord/ssh.go:313-338`.

| Field | Value |
|---|---|
| CA | the **target** node's tranche `ssh-user-ca` |
| Subject key | the caller's ephemeral key from `public_key` |
| Type | 1 (user) |
| Serial | uniformly random uint64 |
| Key ID | `user=<owner username> node=<source node name> tranche=<target tranche name> target=<target node name> req=<reqID>`, followed (**new in v0.5.11**) for a certificate that needed a touch by ` cred=<credential id>` (the security key whose touch approved it) and, when a touch window covered it, ` window=1` (`sshUserKeyID`, `server/coord/ssh.go:373-386`) |
| Principals | exactly one: `<principal>@<target FQDN>` (§3.1.1). Never the plain `<principal>` (since v0.5.7) |
| Valid after | `now − 60 s` (Unix seconds, truncated) |
| Valid before | `now + 300 s` (`SSHUserCertLifetime = 5 min`, `server/coord/ssh.go:32`) |
| Critical options | exactly one: `source-address` = the **source** node's mesh addresses (§3.1.2) |
| Extensions | `permit-pty` only; or `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding` when policy grants forwarding for the principal (§3.1.3). All are flags with empty values. Never `permit-user-rc`. |
| Reserved | empty |

In the key ID:

- `<reqID>` is 12 random bytes, base64url without padding (16 chars).
- `<owner username>` is the source node's owner.
- The same `reqID` is the audit row ID (`server/coord/ssh.go:314`, `server/coord/ssh.go:354-355`).

Note: docs/spec.md §7 says the key ID records "user, node, tranche, credential and request ID". v0.5.12's key ID
also contains `target=`, and since v0.5.11 it contains the credential for touch logins (up to v0.5.10 the
approving credential was recorded only in the audit actor and on the source node row). The key ID is free text
to sshd (it is logged with each login); nothing parses it.

#### 3.1.1 Principal binding (target)

A coordinator MUST issue the target-bound principal `<login>@<target FQDN>` (`core/sshcert/cert.go:122-129`),
where `<target FQDN>` is `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:35-37`) and
`<login>` is the request's `principal`, and (since v0.5.7) it MUST NOT put any other principal in a user
certificate: `ValidPrincipals` is exactly `[<login>@<target FQDN>]` for every target, whatever its version and
whatever it reported (`server/coord/ssh.go:317-321`, `server/coord/ssh.go:329`). Every v0.3.0+ subspace sshd
accepts a login `L` only with the principal `L@<its own FQDN>` (§5.4, §5.6), so a certificate issued for one node
is refused by every other node of the tranche.

`<login>` MUST be a login name (**new in v0.5.8**, `core/validate/validate.go:65-82`): 1 to 32 bytes, each one of
`A-Z a-z 0-9 . _ -`, the first not `-`. The coordinator refuses any other `principal` with 400 before it looks at
policy (`server/coord/ssh.go:216-221`), and policy validation refuses such a value in `ssh_as`
(`rule N ssh_as: login name "<x>": …`, `core/policy/policy.go:77-81`; 04 §2.2). A login containing `@`, a space or a
control character could otherwise be read as another login on another host.

**Removed in v0.5.7: the plain login.** Up to v0.5.6 the coordinator appended the plain `<login>` as a second
principal when the target looked old: no sync since the coordinator started, a reported `client_version` that was
neither `dev` nor a release ≥ v0.3.0, or `ssh_host_legacy: true` with `ssh_port` 0. Every legacy host of the
tranche accepted such a certificate, and what a target looked like was its own report. `sshPrincipalsFor` and
`SSHBoundSince` no longer exist. The coordinator stores the target's `client_version` from its sync
(`server/coord/nodeapi.go:379-381`), but nothing reads it for SSH; since v0.5.11 it does not keep
`ssh_host_legacy` at all.

**Interop note:** an sshd that matches the plain login therefore refuses every certificate a v0.5.7+
coordinator issues: the managed sshd of a client older than v0.3.0, and a system sshd whose drop-in was written
by a pre-v0.3.0 `setup-host` (or by a later one against a coordinator that sent no `fqdn`). Such a node must be
updated, or `setup-host` re-run (§5.6, §8). A coordinator that still adds the plain login is not compatible with
this contract: it reopens every such host of the tranche to any certificate for that login.

#### 3.1.2 `source-address` (source)

The value is the source node's mesh IPv4 and then its mesh IPv6, each only if valid, as a single-address prefix
(`/32`, `/128`), joined with `,` and no spaces, e.g. `10.96.0.5/32` (`sourceAddress`,
`server/coord/ssh.go:420-433`). OpenSSH sshd refuses the certificate from any other client address, so a
certificate can only be used over the mesh from the node that requested it.

- If the source node has no mesh address, the coordinator MUST NOT issue a certificate; v0.5.12 answers 409
  `calling node has no mesh address` (`server/coord/ssh.go:335-338`).
- `source-address` is a critical option: an sshd that does not understand it must refuse the certificate. OpenSSH
  has supported it since certificates were introduced.

#### 3.1.3 Extensions (forwarding)

`DefaultUserExtensions` is `{permit-pty}`; `ForwardingExtensions` adds `permit-agent-forwarding`,
`permit-port-forwarding` and `permit-X11-forwarding` (`core/sshcert/cert.go:104-120`). The coordinator uses the
forwarding set when the requested `principal` is in `SSHGrant.Forwarding`: the principals listed in `ssh_as` of
any matching rule (the same rules that grant principals) that also has `ssh_forwarding: true`
(`core/policy/policy.go:396-442`, `server/coord/ssh.go:322-325`). A rule with `ssh_forwarding` and no `ssh_as`
fails policy validation (`rule N: ssh_forwarding needs ssh_as`, `core/policy/policy.go:74-76`).

**Interop note:** this applies to certificates for every target: from a v0.3.0+ coordinator, agent, X11 and
port forwarding work only where policy sets `ssh_forwarding`, and `~/.ssh/rc` is never run. v0.2.1 granted all
five ssh-keygen default extensions to every certificate. Forwarding is not part of what a touch approves or of
the touch window's key (§4.2): it is read from policy at each issue.

### 3.2 Host certificate (issued by `ssh-host-cert`)

Source: `server/coord/ssh.go:470-485`.

| Field | Value |
|---|---|
| CA | the **caller's** tranche `ssh-host-ca` |
| Subject key | the caller's sshd host key from `public_key` |
| Type | 2 (host) |
| Serial | random uint64 |
| Key ID | `host=<fqdn>` |
| Principals | `[<fqdn>, <mesh IPv4 text form>]`, in that order |
| Valid after | `now − 60 s` |
| Valid before | `now + 30 days` (`SSHHostCertLifetime = 720 h`, `server/coord/ssh.go:33`) |
| Critical options | none (signing refuses critical options on host certificates, `core/sshcert/cert.go:272-274`) |
| Extensions | none |

`<fqdn>` is `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:35-37`). Since v0.3.0 the response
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
| known_hosts CA line (`known_hosts` in the `ssh-cert` response) | `@cert-authority *.<target tranche>.<mesh_domain>,<target mesh IPv4> ssh-ed25519 <base64>` (no comment) | `server/coord/ssh.go:344-346`, `core/sshcert/privkey.go:166-175` |
| TrustedUserCAKeys line (`user_ca` in the `ssh-host-cert` response) | `ssh-ed25519 <base64> subspace <tranche name> user CA` | `server/coord/ssh.go:482`, `core/sshcert/privkey.go:179-181` |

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
  `Retry-After: <N>` header (`server/coord/limits.go:42-51`, `server/coord/limits.go:236-244`,
  `server/coord/nodeapi.go:39-40`, `server/coord/nodeapi.go:154-160`). The limits are kept in memory and reset on
  restart,
- JSON bodies of at most 1 MiB, which (**new in v0.5.8**) must arrive within 15 s of the handler starting to read
  them; a body that is late or cut short is answered like any body that does not parse, 400 `malformed request`
  (`server/coord/nodeapi.go:57-89`; 03 §3),
- unknown fields ignored (`encoding/json` without `DisallowUnknownFields`),
- errors returned as `{"error":"<text>"}`.

Source: `server/coord/nodeapi.go:29-55`, `server/coord/nodeapi.go:154-160`, `server/coord/renew.go:189-238`.

### 4.1 `POST /api/v1/node/ssh-cert`

**Authentication:** the node certificate (`nodeAuth`). The caller is the **source** node.

**Request: `SSHCertRequest`** (`core/api/api.go:624-635`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `target` | string | yes | Target node: the node name, the FQDN, or the mesh IPv4 in text form. Matching is case-insensitive and one trailing `.` is removed. |
| `principal` | string | yes | Login name to certify. MUST be a login name as in §3.1.1 (v0.5.8) |
| `public_key` | string | yes | Ephemeral public key as one authorized_keys line (`ssh-ed25519 AAAA… [comment]`). Ed25519 or P-256. |
| `approval` | string | omitempty | Approval ID from an earlier 428 response. A client MUST leave it out of the first request for a login: only a request without it can be served from the touch window (§4.2) |
| `window_token` | string | omitempty (**new in v0.5.11**) | The `window_token` an earlier touched certificate for this same login returned (§4.2.2). Without it a v0.5.12 coordinator asks for a touch for every certificate. |

Target resolution (`server/coord/ssh.go:185-194`):

- The coordinator looks among **all** nodes for one where any of these holds:
  - `name == target`,
  - `fqdn == target`,
  - `mesh_ip4 == target` (when `target` parses as an IP address).
- Node names are globally unique (`server/db/db.go:415-416`), and so are FQDNs and mesh addresses; the order in
  which nodes are compared is not defined.
- **New in v0.5.6:** a node that is found but that the caller is not shown in its map (policy grants nothing
  between the two, in either direction) is treated exactly as a node that does not exist
  (`server/coord/ssh.go:233-240`). A coordinator MUST give the same status and body in both cases, so that a node
  can't learn the tranche, level or status of nodes it can't see by asking for certificates by name or by
  sweeping mesh addresses. Up to v0.5.5 the policy engine's refusal for the hidden node was returned.

**Response: `SSHCertResponse`** (`core/api/api.go:637-652`)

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
| `window_token` | string | omitempty (**new in v0.5.11**) | Only with a certificate that a touch approved (not with one a window covered): 32 random bytes, base64url without padding (43 chars). Presented again in `window_token`, it covers the same login without a touch until 10 minutes after the touch (§4.2.2). A bearer secret: whoever holds it can use the window. |

The `port` value comes from the coordinator's **in-memory** sync state for the target (`server/coord/ssh.go:316`,
`server/coord/ssh.go:367-369`). After a coordinator restart it is 0 until the target syncs again.

**Processing order** (`server/coord/ssh.go:200-371`):

1. The coordinator checks that the caller's certificate identity strictly matches the store.
2. It parses the body and the `public_key`.
3. It checks that `principal` is a login name (§3.1.1).
4. It runs policy checks: the source node exists, the target is found and visible to the caller, and
   `SSHAccess(src, dst)` succeeds. That check requires the flow `src → dst tcp/22` to be allowed and at least one
   `ssh_as` grant (`core/policy/policy.go:413-442`).
5. It checks that `principal` is in the granted list.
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
| 400 | `{"error":"login name \"<p>\": must be 1-32 characters"}` or `{"error":"login name \"<p>\": only letters, digits, '.', '_' and '-' (not first) are allowed"}` | `principal` is not a login name (**new in v0.5.8**; `<p>` is Go `%q` of the value) |
| 401 | `{"error":"node certificate required"}`, `"node certificate not valid"` or `"node certificate revoked or node deleted"` | `nodeAuth` |
| 403 | `{"error":"node not found"}` | source row vanished |
| 403 | `{"error":"no node \"<target>\" that this node can reach"}` | target not found, or found but with no grant between it and the caller in either direction (text **changed in v0.5.6**; `<target>` is Go `%q` of the request's `target` as sent) |
| 403 | `{"error":"<policy reason>"}` | the target is visible but the flow check for tcp/22 is denied (the text comes from the policy engine) |
| 403 | `{"error":"no policy rule grants an SSH principal on this node"}` | no `ssh_as` grant |
| 403 | `{"error":"you may log in to <target node name> as <p1>, <p2> only"}` | principal not granted (list sorted) |
| 403 | `{"error":"the key that approved this login may no longer approve it; ask again"}` | **new in v0.5.11:** the request was approved, but at issue the approving key is no longer an active, unflagged key of the source node's active owner, or it is a classical key and the classical cutoff has passed (§4.2). The approval is spent; the next request without `approval` starts a new one |
| 409 | `{"error":"node identity changed; renew first"}` | owner or tranche in the certificate ≠ store (`strict` false) |
| 409 | `{"error":"calling node has no mesh address"}` | the source has neither a mesh IPv4 nor a mesh IPv6 (**new in v0.3.0**) |
| 428 | `{"approve_url":"<origin>/ssh-approve?id=<id>","approval":"<id>"}` | touch required, not yet approved, and not covered by the touch window |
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
`{"source-address":"10.96.0.5/32"}` and the extensions `{"permit-pty":""}`.

`<origin>` is `https://<control_host>`.

### 4.2 Touch approval (HTTP 428 flow) (normative)

Touch is required when either of these holds (`core/policy/policy.go:418-435`):

- any matching policy rule with `ssh_as` has `require_touch`,
- the **target's tranche is `exposed`** (this is always the case for `exposed` tranches).

Coordinator state is **in memory** only (`server/coord/ssh.go:55-78`); a coordinator restart drops all of it:

- pending approvals: `approval id → {src node, dst node, principal, owner user, expires, approved, approvedBy}`,
- touch windows (**new in v0.5.9**, §4.2.2; **changed in v0.5.11**): `SHA-256(window token) → {src node, dst node,
  principal, approvedBy, until}`.

| Constant | Value |
|---|---|
| `sshTouchTTL` | 3 min from creation (`server/coord/ssh.go:34`) |
| `sshTouchWindow` | 10 min after the touch (the approval), not sliding (`server/coord/ssh.go:35-40`; new in v0.5.9 as 10 min after the last use, **changed in v0.5.11**) |
| `maxSSHTouchesPerNode` | 16 pending entries per source node (`server/coord/ssh.go:41-44`, new in v0.3.0) |
| `maxSSHWindowsPerNode` | 16 open windows per source node; opening a 17th ends the one that ends first (`server/coord/ssh.go:41-44`, **new in v0.5.11**) |
| (removed) `sshTouchWindowMax` | the 1 h limit of v0.5.9 – v0.5.10; with no sliding there is nothing for it to bound |
| Approval ID | 12 random bytes, base64url without padding (16 chars) (`server/coord/ssh.go:173-177`) |

Coordinator behavior on an `ssh-cert` call when touch is required (`server/coord/ssh.go:255-307`):

0. **New in v0.5.9, changed in v0.5.11:** if the request has **no** `approval` (absent or empty), carries a
   `window_token`, and the window of that token covers this login (§4.2.2), the coordinator issues the
   certificate without a 428. A request that carries an `approval` never uses a window; one without
   `window_token` never does either.
1. Otherwise the ID in `approval` is **valid** if all of these hold:
   - it exists,
   - its src, dst and principal equal this request's,
   - `now < expires`.
2. If it is valid **and approved**: the coordinator deletes it (single use). **New in v0.5.11:** it then checks
   the approving key again (`approverUsable`, `server/coord/ssh.go:82-106`): the key MUST still be an active,
   unflagged key of the source node's owner, that owner an active user, and the key post-quantum or the
   classical cutoff not yet passed; otherwise 403 (§4.1) and no window. Up to v0.5.10 a key removed, flagged or
   past the cutoff between the touch and the next poll still got the certificate. It opens a touch window for
   this login (§4.2.2), issues the certificate and returns the window's token in `window_token`. The audit actor
   is the approver: the user and the security key that signed the approval, with its auth class (§4.2.1). If the
   approver has a credential ID, the coordinator also sets the source node's `LastCredentialID` and
   `LastCredentialAt` (`server/coord/ssh.go:347-364`).
3. If it is valid but **not approved**: the coordinator returns 428 with the **same** ID.
4. If it is invalid, missing or expired: the coordinator purges every expired entry and counts this source
   node's unexpired entries. If there are 16 or more, it deletes the one that expires first (the oldest). It then
   creates a fresh entry with a new ID, `expires = now + 3 min`, and owner = the source node's owner, and returns
   428 with the new ID.

**Interop note:** with the per-node bound, a node that starts more than 16 approvals within 3 minutes silently
drops its oldest pending ones; a later poll with a dropped ID gets a fresh ID (step 4), and the user must approve
again.

#### 4.2.1 Approving (web)

Source: `server/web/web.go:829-904`, `server/coord/ssh.go:494-579`, `server/auth/bound.go`.

**Changed in v0.5.8.** An approval is a WebAuthn assertion over a challenge the coordinator made for that one
pending request. A coordinator MUST NOT accept a signed-in session, however recent, as an approval, and MUST NOT
accept an assertion made for a sign-in or for another request. (Up to v0.5.7 any session of the owner issued in
the last 5 minutes approved any pending request of theirs with `POST /api/ssh/approve {"id":…}`; a touch meant
for a sign-in or for another login approved whatever a node of theirs had asked for.)

- `GET /ssh-approve?id=<id>`:
  - Without a web session: 303 to `/?next=` + url.QueryEscape(`/ssh-approve?id=<id>`). `/ssh-approve` is one of
    the pages sign-in may return to (`server/web/web.go:205-224`; see `02-enrollment-and-web.md`).
  - With a session: it looks up the entry. The entry must exist, have owner == session user, not be expired and not
    be already approved. If so, it renders the approval page (source name, target name, principal, expiry), 200.
    Otherwise it renders the error page with 404.
- `POST /api/ssh/approve/begin` (**new in v0.5.8**) with body `{"id":"<id>"}` starts the ceremony. It answers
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

  (`server/coord/ssh.go:513-528`, `server/auth/bound.go:23-31`). The browser only signs the challenge it is
  given; the construction matters to a coordinator, which MUST make the challenge unpredictable and tie the
  ceremony to exactly one pending request (its ID, source, target and principal) and to the session's user.
- `POST /api/ssh/approve` with body `{"id":"<id>","ceremony":"<ceremony id>","credential":<assertion>}`, the
  assertion encoded as for `/api/login/finish` (02). The coordinator:
  1. looks up the pending request `id` (owner == session user, not expired);
  2. takes the ceremony, which is spent whatever the outcome, and which must be an `ssh-approve` ceremony not
     older than 5 min (`ChallengeTTL`, `server/auth/auth.go:31`), started by this session's user for the same
     binding;
  3. verifies the assertion against the ceremony's challenge like a sign-in assertion (02): by an active key of
     that active user, not flagged, post-quantum once the classical sunset has passed, signature counter
     checked, counted against the user's limit on key uses; it commits the key's new counter with the audit
     action `auth.ssh-approve`;
  4. marks the request approved by that user and key, if it is still pending and unexpired.
- Both calls go through the web API wrapper: `Origin` MUST equal the coordinator origin and `Content-Type` MUST
  start with `application/json`, else 403 (02). Both need a web session (any age) and count against the
  session user's request limit (burst 60, then one per second, `server/web/web.go:83-84`, `server/web/web.go:117-123`).
- Responses of the two calls:

  | Status | Body | When |
  |---|---|---|
  | 200 | `{"ceremony":…,"publicKey":…}` (begin), `{"ok":true}` (approve) | started; approved |
  | 401 | `{"error":"not signed in"}` | no web session |
  | 429 | `{"error":"too many requests; wait a moment and try again"}` | the user's request limit |
  | 400 | `{"error":"malformed JSON"}` | body is not JSON |
  | 400 | `{"error":"unknown or expired SSH approval"}` | unknown or expired entry, or owner ≠ user (also when the entry expired or was replaced while the assertion was verified) |
  | 400 | `{"error":"this page is out of date; reload it and approve again"}` | approve without `ceremony`: a page from before v0.5.8 |
  | 400 | `{"error":"the request expired; please try again"}` | approve: ceremony unknown, expired, already used or of another kind |
  | 400 | `{"error":"this approval was made for another request; start it again"}` | approve: the ceremony was started by another user or for another request |
  | 400 | `{"error":"bad request"}` | approve: the assertion is not well-formed |
  | 403 | `{"error":"sign-in failed"}`, the flagged-key text or the classical-sunset text (02) | approve: the assertion does not verify, or its key may not be used |
  | 429 | `{"error":"too many sign-in attempts are in progress; wait a minute and try again"}` (begin), `{"error":"too many sign-ins and approvals in a short time; wait a minute and try again"}` (approve) | the sign-in service's caps on pending ceremonies and on key uses (02) |

  - Approving an already approved, unexpired entry (with a new ceremony) succeeds again.
- The page script (`server/web/static/app.js:247-264`) calls `/api/ssh/approve/begin`, then
  `navigator.credentials.get` with the returned options, then `/api/ssh/approve`. It no longer signs in.
  The approval page (`server/web/templates/ssh.html`) describes the window as it is (**v0.5.12**): it ends 10
  minutes after the touch, does not slide, and covers only the same local user on the same device, target and
  login (§4.2.2). Text only; nothing a client sees changed. The v0.5.11 page still described the v0.5.9 window
  ("for 10 minutes after each login and for an hour at most") (§7).
- **New in v0.5.11:** the coordinator records when a request was approved (`approvedAt`,
  `server/coord/ssh.go:577`); the window opened on it runs from that instant (§4.2.2).

**Interop note:** a `POST /api/ssh/approve` without `ceremony` (the v0.5.7 page, or any other client of the old
flow) is refused by a v0.5.8+ coordinator. A third-party approval UI MUST use the two-step flow.

#### 4.2.2 Touch window (new in v0.5.9, changed in v0.5.11)

Source: `server/coord/ssh.go:35-44`, `server/coord/ssh.go:63-171`, `server/coord/ssh.go:255-283`,
`core/api/api.go:625-652`; client side `client/daemon/sshwindow.go`.

One touch covers later certificates for **the same login** (the same source node by node ID, the same target node
by node ID, the same `principal`) **for the holder of the window token** the touched certificate came with. The
requesting key, the options and whether policy grants forwarding are not part of it.

- **Opened** when a certificate is issued on an approved request (step 2 above), with the approver (user, key,
  auth class) of that touch: the coordinator draws a token of 32 random bytes, keeps its SHA-256 with
  `until = approved_at + 10 min` (the instant the touch was approved; `now` if that is unknown or in the future),
  and returns the token in that response's `window_token`. Each touch opens a window of its own; a source node
  has at most 16 open, and opening another ends the one that ends first. (v0.5.9 – v0.5.10: keyed by source,
  target and principal with no token, opened at issue, replaced by a later touch of the same login.)
- **Used** by an `ssh-cert` call that requires touch, carries no `approval` and carries the token in
  `window_token` (step 0), when the token's window is for exactly this source node, target node and principal.
  All checks before the touch step run first, on every call: the node certificate, the rate limit, the login
  name, visibility, policy and the granted principals (§4.1). Using a window does **not** extend it, and the
  response to a windowed certificate carries no new token.
- **Ended** when `now ≥ until`: 10 minutes after the touch, however often it was used (v0.5.9 – v0.5.10: 10
  minutes after the last use, 1 hour at most). It is also ended, at the next use, when the approving key is no
  longer an active, unflagged key of the source node's owner, that user is no longer active, or (new in
  v0.5.11) the key is classical and the classical cutoff has passed (`approverUsable`). A window whose approver
  is not the source node's current owner, or has no key recorded, covers nothing. A coordinator restart ends
  every window. There is no revocation call.
- A certificate issued from the window is recorded with `touch: true` and `touch_window: true`, and its key ID
  ends in ` cred=<id> window=1` (§3.1). **Changed in v0.5.11:** its audit actor is the requesting **node** (the
  key ID names the touch it rode on), and the source node's `LastCredentialID` / `LastCredentialAt` are not
  set again (§4.4); up to v0.5.10 the actor was the approver and the node row was updated.

Requirements:

- A coordinator MUST NOT issue a certificate for a touch-required login without either an approved request for
  exactly that login or a window opened by one. A coordinator that implements the window MUST bind it to a
  secret it hands only to the caller of the touched request, MUST key it by source node, target node and
  principal as well, MUST NOT keep it beyond 10 minutes after the touch, and MUST NOT carry it across a restart
  or to a key or owner that could not approve now. A coordinator MAY implement no window at all (the v0.5.8
  behavior): clients then get a 428 for every login.
- A client that wants the window MUST send its first request for a login without `approval` and with the token
  it holds for that login, and MUST NOT assume a window exists: a 428 can come back for any request.
- A client daemon that serves several local users MUST keep each token for the local user it was issued to and
  MUST NOT hand it to callers of its socket (§6.2). A client that keeps no token gets a touch for every
  certificate, which is a correct, if less convenient, client.

**Interop note:** v0.5.9 – v0.5.10 windows covered any caller the source node's daemon serves `sshcert` to
(root and the CLI socket's group, 12 §12.2.4). A v0.5.12 coordinator ignores token-less requests for the window,
so clients before v0.5.11 (which send no `window_token`) are asked to touch for **every** certificate against a
v0.5.12 coordinator. A v0.5.12 client against a v0.5.9 – v0.5.10 coordinator gets the old, token-less window
(its first request has no `approval`); against v0.5.8 or earlier a touch every time.

**Client obligations** (`client/cmd/subspace/ssh.go:58-83`, `client/control/control.go:403-425`):

- A client MUST treat both 200 and 428 as a decoded `SSHCertResponse`.
- If `certificate` is empty, it MUST show `approve_url` to the user and re-POST the same request with
  `approval` = the returned `approval`.
- v0.5.12 polls every **2 s** and gives up after **3 min** (checked after each response). Any error, a 429
  included, ends the loop.
- A client SHOULD reuse the returned ID each time, because a new ID requires a new approval.
- `approve_url` and the target come from outside the terminal's trust: since v0.5.8 `subspace ssh` prints them
  with control and format characters escaped (`client/cmd/subspace/clean.go:22-28`).

---

### 4.3 `POST /api/v1/node/ssh-host-cert`

**Authentication:** the node certificate. The coordinator issues a host certificate for the caller's own sshd.

**Request: `SSHHostRequest`** (`core/api/api.go:654-657`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `public_key` | string | yes | Host public key line (`ssh-ed25519 AAAA… [comment]`) |

**Response: `SSHHostResponse`** (`core/api/api.go:659-670`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `certificate` | string | always present | Host certificate line (§2.4, §3.2) |
| `user_ca` | string | always present | TrustedUserCAKeys line for the caller's tranche (§3.4) |
| `valid_before` | time | always present, RFC 3339 with nanoseconds | `now + 30 days` |
| `fqdn` | string | omitempty (new in v0.3.0) | The caller's FQDN, the name its user certificates are bound to (§3.1.1). v0.5.12 always sets it. |

A coordinator MUST return `fqdn`, as a lowercase DNS name (§5.4). **Changed in v0.5.7 (managed sshd and
`setup-host`):** a client MUST treat an absent, empty or invalid `fqdn` as a failed request and MUST NOT
configure an sshd without the binding (§5.4, §5.6). Up to v0.5.6 clients read an absent `fqdn` as "this
coordinator issues plain-login certificates" and ran sshd unbound.

**Statuses** (`server/coord/ssh.go:433-486`)

| Status | Body |
|---|---|
| 200 | `SSHHostResponse` |
| 400 | `{"error":"malformed request"}` or `{"error":"bad SSH host key"}` |
| 401 | `nodeAuth` errors (as in §4.1) |
| 403 | `{"error":"node is not active"}`: the node is missing or not `Active` (quarantined, disabled, key-expired; see `04`) |
| 409 | `{"error":"node identity changed; renew first"}` |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After` (burst 10, then one per 10 min) |
| 500 | `{"error":"tranche SSH CAs missing"}` or a signing error |

### 4.4 Issuance record (informative)

Both endpoints insert an `SSHLogRow` (kind `user` or `host`, node, target, principals as put in the certificate,
key ID, `touch`, `touch_window` (**new in v0.5.9**: no touch for this certificate itself, an earlier one covered
it), issued, expires) (`server/db/db.go:220-234`, `server/coord/ssh.go:347-364`, `server/coord/ssh.go:483-484`).
The audit actor is the approver for a touched certificate and, since v0.5.11, the requesting node for one a
window covered (§4.2.2).
The SSH log is a journal table, kept outside memory and snapshots (13).

**New in v0.5.8** (`recordSSH`, `server/coord/ssh.go:388-418`): the result of that insert is no longer dropped.
When the store can't commit the record, the certificate is still issued (mesh SSH is how the hosts are repaired
while the store is down), the whole record is written to the process log at error level (`SSH CERTIFICATE
ISSUED WITHOUT A STORE RECORD: this line is its record`), and the coordinator reports itself unhealthy (problem
`ssh-log`) until it is restarted (13). Up to v0.5.7 such certificates went out unrecorded.

---

## 5. Managed sshd on the client

Source: `client/sshd/sshd.go`, `client/daemon/wiring.go:198-201`, `client/daemon/daemon.go:870-946`.

### 5.1 Wanted state (normative for interop)

The daemon runs its own OpenSSH `sshd` instance. It never edits the system sshd. The instance is **on** when all
of these hold:

- the node setting is on (`subspace ssh server on|off`, persisted as `SSHServerOff`; the default is on),
- a network map exists and is not `quarantined`,
- `now < lease_expires`,
- the node has a mesh address,
- **new in v0.5.8, Linux only:** the datapath's guard that keeps the mesh address from answering on the
  machine's other interfaces is in place (`datapath.GuardErr`, `client/datapath/datapath.go:111-123`; 05).
  sshd listens on the mesh address and mesh policy is applied only to what arrives through the tunnel, so
  without the guard hosts on the machine's other networks would reach sshd past the policy. While the guard is
  missing the daemon does not start sshd, logs `not starting the ssh server`, and `status` shows
  `ssh_server.state: "error"` with `error: "not started: <reason>"` (`client/daemon/daemon.go:903-946`,
  `client/daemon/daemon.go:1355-1358`). On macOS a missing guard is shown in status only.

A client on an OS that answers for an address on any interface (the weak host model) MUST NOT run an sshd on
the mesh address unless something keeps packets for that address that arrive outside the tunnel away from it.

The wanted state also carries the tranche and the node's own FQDN from the current map (`Self.Tranche`,
`Self.FQDN`; `client/daemon/daemon.go:923-929`, `client/sshd/sshd.go:64-71`).

**Changed in v0.5.8:** the daemon no longer reconciles every minute. It reconciles when something changed
(`client/daemon/daemon.go:870-900`): `SetSSHServer`, a network map applied (`client/daemon/apply.go:534`), a
wake from sleep or a change of network (`client/daemon/netwatch.go:191`), the managed sshd exiting on its own
(child-process mode), and the time the manager names for its next look (`Manager.Next`,
`client/sshd/sshd.go:149-181`): the end of a restart backoff, 7 days before the host certificate expires (never
sooner than 1 min ahead), 5 min while no sshd binary is found, 1 min while wanted but not running, and, under
systemd, 45 s after the unit was last asked about (§5.5). The wait is clamped to between 1 s and 1 h.

When the managed sshd's port changes, the daemon immediately re-syncs (`client/daemon/daemon.go:941-945`). The
client MUST report the listening port as `ssh_port` in `SyncRequest`, or 0 or omitted when sshd is not running
(`core/api/api.go:118-121`, `client/daemon/sync.go:160`). The coordinator:

- adds this port to any grant that covers tcp/22,
- publishes it as the peer's `ssh_port`,
- returns it in `SSHCertResponse.port`.

**Changed in v0.5.11 and v0.5.12 (coordinator):** a reported `ssh_port` is kept only if it is 22, 822 (the
managed sshd's fallback port, §5.2; **kept from v0.5.12**, dropped by v0.5.11) or at least 1024; any other value
is stored as 0, "no managed sshd" (`cleanSSHPort`, `server/coord/nodeapi.go:457-465`; 03). A client MUST NOT
expect a managed sshd port below 1024 other than 22 and 822 to be published, and MUST NOT expect 822 to be
published by a v0.5.11 coordinator. A coordinator MUST keep 22, 822 and ports ≥ 1024.

A v0.3.0+ client also sends `ssh_host_legacy: true` (`SyncRequest`, bool, omitempty, `core/api/api.go:133-138`)
on every sync while the `setup-host` drop-in for the system sshd exists and contains no
`AuthorizedPrincipalsCommand ` directive (`client/sshd/sshd.go:677-687`, `client/daemon/sync.go:160`). A
v0.5.7 – v0.5.10 coordinator stores the flag and does nothing with it, and a v0.5.12 coordinator does not keep
it (§3.1.1); coordinators up to v0.5.6 added the plain login for such a node. A client MAY keep sending it; a
coordinator MUST NOT widen a certificate because of it.

### 5.2 Binary and port selection

- **sshd binary:** the first regular, executable file among `/usr/sbin/sshd`, `/usr/local/sbin/sshd` and
  `/opt/homebrew/sbin/sshd`. If none exists, the state is `unavailable` (`client/sshd/sshd.go:48-59`).
- **Port** (`client/sshd/sshd.go:521-547`): the daemon tries, in order, the previous port (if any), then
  `41822 … 41837` (`DefaultPort = 41822`, `portTries = 16`), then (**new in v0.5.11**) **822**
  (`FallbackPort`), which only root can bind on Linux: any local user can hold the high ports and keep the
  managed sshd from starting. It takes the first port that can be bound on `<mesh addr>:<port>` with TCP. If none
  can, it fails with `no free port in 41822-41837 or 822 on <addr> (another program, or a local user, holds
  them)` (v0.5.10: `no free port in 41822-41837 on <addr>`).

**Interop note (port 822):** a v0.5.12 coordinator keeps 822 as `ssh_port` (§5.1): a node whose managed sshd
fell back to 822 is published with that port, the coordinator opens tcp/822 wherever policy grants tcp/22 toward
it (04 §2.8), and `SSHCertResponse.port` is 822, so `subspace ssh` connects there. A **v0.5.11** coordinator
does not accept 822: such a node is published with no managed sshd port, tcp/822 is not opened in peers'
grants, and `SSHCertResponse.port` is absent, so `subspace ssh` to that node tries port 22; mesh SSH to it then
fails (or reaches the system sshd) until a high port is free again. Coordinators up to v0.5.10 pass any port
through, 822 included.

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
- The two `AuthorizedPrincipalsCommand*` lines (new in v0.3.0) bind logins to `<fqdn>`, the *binding FQDN*: the
  `fqdn` that came with the host certificate in use. **Since v0.5.7 they are always present:** the manager does
  not start sshd without a binding FQDN (§5.5). (`Config` itself still leaves them out for an empty FQDN,
  `client/sshd/sshd.go:574-576`; the manager never calls it that way.) A client MUST NOT run an sshd that trusts
  the tranche user CA without them: it would accept any certificate of the tranche for the login name.
- `<echo>` is the first of `/bin/echo`, `/usr/bin/echo` that is a regular file not writable by group or others
  (sshd requires a root-owned command path); if neither qualifies, `/bin/echo` (`client/sshd/sshd.go:597-610`).
  sshd runs the command without a shell, as `nobody`, and reads its output as the list of accepted principals;
  `%u` is the login name.
- The binding FQDN MUST be a lowercase DNS name: only `[a-z0-9.-]`, no leading, trailing or doubled dot, at most
  253 bytes (`client/sshd/sshd.go:657-668`). A host-certificate response whose `fqdn` fails this, an absent or
  empty one included since v0.5.7, is treated as a failed fetch (`coordinator sent a bad host name "<fqdn>"`,
  `client/sshd/sshd.go:327-329`).
- `ClientAliveInterval 30`, `ClientAliveCountMax 480` and `TCPKeepAlive yes` are new in v0.3.3: sshd probes an
  idle client every 30 s and drops it after 480 unanswered probes (4 h) (`client/sshd/sshd.go:586-591`).

With the binding lines, OpenSSH accepts a user certificate for login `L` only if `L@<binding FQDN>` is one of its
principals. Together with `TrustedUserCAKeys` and the certificate's `source-address`, only certificates from the node's own
tranche user CA, issued for this node, and presented from the requesting node's mesh address can log in.

### 5.5 Lifecycle (informative)

- **Host certificate fetch:** the daemon fetches a host certificate (`ssh-host-cert`, 20 s timeout) when any of
  these holds (`client/sshd/sshd.go:321-353`):
  - the tranche changed,
  - the node's FQDN in the map differs from the one recorded at the last fetch (a rename or move; **new in
    v0.3.0**),
  - fewer than **7 days** remain (`renewBefore`),
  - the certificate file is missing.

  A running sshd is restarted for the same reasons and when the mesh address changes
  (`client/sshd/sshd.go:244-246`). If the fetch fails, the daemon keeps serving with the cached certificate while
  it is still valid for the same tranche, with the binding FQDN it already had. After a daemon restart it reloads
  the cached tranche, expiry and binding FQDN (`fqdn` file) from disk (`client/sshd/sshd.go:475-491`); a missing or
  invalid `fqdn` file leaves the recorded FQDN empty, which forces a fetch on the next start.
- **No start without a binding (new in v0.5.7):** when there is no binding FQDN after that (an empty `fqdn` file
  left by an older daemon, and the fetch failed), sshd is not started and the state is `error` with `no host name
  to bind SSH certificates to (the coordinator has not answered yet); not starting sshd`
  (`client/sshd/sshd.go:355-360`); the start is retried with the backoff below. Up to v0.5.6 sshd was started
  unbound in that case.
- **Startup checks:** before starting, the daemon runs `sshd -t -f <config>`. On Linux it creates `/run/sshd`
  (0755).
- **How sshd runs:**
  - Normally as a child: `sshd -D -e -f <config>`, with stderr logged. **New in v0.4.2:** stderr is a
    plain pipe, read until the last process holding it closes it, and sshd's exit is awaited
    separately (`client/sshd/sshd.go:380-416`). Session processes inherit that stderr and keep it
    open while their sessions last, so in v0.4.1 and earlier the daemon took "stderr closed" as
    "sshd exited" and stopping sshd hung while any session was open. It held the daemon lock, so
    every CLI command, `down`, quarantine and the re-exec of `subspace update` hung with it, and
    the update then rolled back. This affects nodes whose daemon is not under systemd (macOS, and
    Linux run by hand); under systemd sshd runs as a separate unit. **New in v0.5.8:** an exit the manager
    did not ask for is announced to the daemon, which reconciles at once (`Manager.Exited`,
    `client/sshd/sshd.go:137-147`, `client/sshd/sshd.go:405-416`) and restarts sshd after the backoff.
  - When the daemon itself runs under systemd (Linux with `INVOCATION_ID` set, `client/daemon/wiring.go:198-201`),
    as a transient unit instead: `systemctl reset-failed subspace-sshd`, then `systemd-run --unit=subspace-sshd
    --description="subspace mesh sshd" --collect --quiet --property=KillMode=process --property=Restart=no
    <sshd> -D -e -f <config>`. Stopping that unit leaves established sessions alone
    (`client/sshd/sshd.go:444-473`). **Changed in v0.5.8:** `systemctl` and `systemd-run` are run by their path in
    the first of `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin` that has them, never looked up in `PATH`
    (`client/oshook/oshook.go:77-93`); `systemctl is-active --quiet subspace-sshd` is asked at most every
    **45 s** (`unitPoll`) instead of on every status call and reconcile, so a unit that died is noticed, and
    `ssh_port` withdrawn, up to 45 s later (`client/sshd/sshd.go:122-125`, `client/sshd/sshd.go:434-442`); and a
    unit left by an earlier daemon process is looked for once, at the first stop (`client/sshd/sshd.go:279-289`).
- **Restart backoff after a failure:** `min(2^min(n,6) × 5 s, 5 min)`. That is 10 s, 20 s, 40 s, 80 s, 160 s,
  then 300 s (`client/sshd/sshd.go:266-268`).
- **Stop:** SIGTERM, then SIGKILL after 5 s; open sessions are not ended (since v0.4.2 the daemon no longer
  waits for them, see above). Under systemd: `systemctl stop subspace-sshd`
  (`client/sshd/sshd.go:279-304`).
- **Status `ssh_server.state`:** one of `off | running | starting | restarting | unavailable | error`
  (`client/sshd/sshd.go:73-80`, `client/sshd/sshd.go:183-202`, `client/daemon/daemon.go:1308-1316`,
  `client/daemon/daemon.go:1355-1370`).

### 5.6 `subspace ssh setup-host` (informative)

This command uses the **system** sshd instead of the managed one (`client/cmd/subspace/ssh.go:193-301`). It needs
root (the CLI checks, and the daemon's `sshhost` command is root-only, 12 §12.2.4), and it:

1. Reads `<host-key>.pub` (default `/etc/ssh/ssh_host_ed25519_key.pub`).
2. Asks the daemon (socket command `sshhost`, `key` = the line) to call `ssh-host-cert`.
3. Writes `<host-key>-cert.pub` and `/etc/ssh/subspace_user_ca.pub`.
4. **Changed in v0.5.7:** requires the response's `fqdn` to be a valid lowercase DNS name (§5.4); an absent or
   empty one fails the command like an invalid one (`coordinator returned a bad host name "<fqdn>"`), after the
   certificate and CA files are written but before the drop-in is. (Up to v0.5.6 an absent `fqdn` printed a
   warning and wrote a drop-in without the binding.)
5. Writes `/etc/ssh/sshd_config.d/50-subspace.conf` (`client/sshd/sshd.go:673-675`) containing, in order
   (`SystemDirectives`, `client/sshd/sshd.go:625-636`):

   ```
   # Managed by subspace (subspace ssh setup-host)
   HostCertificate <cert file>
   TrustedUserCAKeys /etc/ssh/subspace_user_ca.pub
   AuthorizedPrincipalsFile none
   AuthorizedPrincipalsCommand <echo> %u@<fqdn>
   AuthorizedPrincipalsCommandUser nobody
   ```

   and, with `--mesh-only`, `ListenAddress <mesh IP>` (`--mesh-only needs the tunnel up` if the daemon reports
   no mesh address). `AuthorizedPrincipalsFile none` is **new in v0.5.7**: a principals file configured elsewhere
   would also accept plain logins.
6. Validates with `<sshd> -t`, where `<sshd>` is the binary of §5.2, by its path (v0.5.8; before, `sshd` from
   `PATH`). On failure the drop-in is put back to what it was before the command, or removed if there was none
   (v0.5.7; before, always removed).
7. Checks what is in effect (`client/cmd/subspace/ssh.go:266-293`, `client/cmd/subspace/ssh.go:303-436`). sshd
   takes the first value it reads for a setting, so a file read before the drop-in, or a `Match` block, can
   override it. v0.5.7 checked the output of `sshd -T` (outside every `Match` block); v0.5.8 added the per-login
   check. The command runs `<sshd> -T`, and then `<sshd> -T -C
   user=<u>,host=<fqdn>,addr=<a>,laddr=<mesh IP>,lport=22` for root, `$SUDO_USER` and every account in
   `/etc/passwd` whose shell is not `nologin`, `false`, `sync`, `shutdown`, `halt` or empty (at most **128**
   names of `[A-Za-z0-9_.-]`, at most 64 bytes each; v0.5.8 – v0.5.10: 64 names), for each source address `<a>`:
   **since v0.5.11** one peer mesh address per tranche from the daemon's peer list, at most four (`matchAddrs`),
   so `Match Address` blocks are evaluated as a mesh login sees them; the node's own mesh address when it has no
   peers (v0.5.8 – v0.5.10: always the node's own); `127.0.0.1` stands in for the mesh IP when the tunnel is
   down. It compares each of the five directives above with the output. If one is not in effect, it restores the
   old drop-in and fails with `another sshd configuration file overrides these settings …` or `a Match block in
   the sshd configuration overrides these settings for logins as <user>[ from <addr>] …`, listing the lines. If
   sshd can't be asked, it warns (`warning: could not check the effective sshd configuration (…)`) and goes on.
   **New in v0.5.11:** it warns `warning: <n> accounts were not checked for sshd Match blocks that override these
   settings: <names>` for login accounts left out (unsafe names, or past 128), and `warning: accounts also come
   from <sources>; only those in /etc/passwd were checked …` when `/etc/nsswitch.conf` names `passwd` sources
   other than local files (`sss`, `ldap`, …) (`client/cmd/subspace/ssh.go:271-283,345-397`).
8. Runs `systemctl reload sshd` (or `ssh`), with `systemctl` by its system path (§5.5).

There is no automatic renewal: the user must re-run it within 30 days.

**Undone by `logout` and `uninstall` (new in v0.5.11;** `removeHostSetup`, `client/cmd/subspace/hostclean.go:104-140`):
if `/etc/ssh/sshd_config.d/50-subspace.conf` begins with `# Managed by subspace`, it is removed together with the
absolute files its `HostCertificate` and `TrustedUserCAKeys` lines name, and the system sshd is reloaded; a
drop-in without that first line is left alone. The same step removes the mesh root `subspace trust install` put
in the system trust store (12). Up to v0.5.10 a logged-out node's system sshd kept trusting the tranche user CA.

A drop-in without `AuthorizedPrincipalsCommand ` (written by a pre-v0.3.0 `setup-host`, or by a v0.3.0–v0.5.6 one
against a coordinator that sent no `fqdn`) makes the daemon report `ssh_host_legacy` (§5.1) until `setup-host`
is re-run. Such a system sshd accepts only plain-login certificates, which a v0.5.7+ coordinator does not issue:
mesh SSH logins to it fail until then (§3.1.1, §8).

A third-party client that configures a system sshd for mesh logins MUST write the binding
(`AuthorizedPrincipalsCommand` printing `%u@<fqdn>`, with `AuthorizedPrincipalsFile none`) and SHOULD verify it
is in effect for every login, as above.

Note: docs/spec.md §7 mentions `subspace ssh harden`. v0.5.12 has no such command; `setup-host --mesh-only` is
the nearest equivalent.

### 5.7 `subspace evict-ssh` (informative, new in v0.3.3)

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

**New in v0.5.8** (`client/cmd/subspace/evict.go:105-166`): each process is *pinned* before it is signalled: its
pid together with its command name and start time (Linux: `/proc/<pid>/stat`, name and field 22; macOS:
`/bin/ps -o lstart=,comm= -p <pid>`). Pids whose identity can't be read or does not contain `sshd` are left out,
and a signal is sent only while the pid still has the pinned identity, so a pid reused between the listing and
the SIGKILL is not signalled.

**`subspace update` ends its own mesh ssh session** (v0.5.3 or earlier; `client/cmd/subspace/update.go:130-171`,
`client/cmd/subspace/evict.go:180-218`): the daemon restart that an update ends with cuts the connections into
the node, so when `update` runs inside an SSH session that came in over the mesh (found as above, among its own
ancestors) it prints the outcome, then `ending this ssh session: it came in over the mesh and doesn't survive the
daemon restart`, waits 300 ms and sends SIGTERM to that session's sshd processes (pinned, since v0.5.8). See
10 and 12 for the update flow.

---

## 6. Client `subspace ssh` flow

Source: `client/cmd/subspace/ssh.go:28-189`, `client/cmd/subspace/ssh.go:478-671`.

### 6.1 Command line

```
subspace ssh [options] [user@]node [options] [--] [command...]
```

- **Login:** taken from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`, and (**new in
  v0.5.11**) from `-l` at the end of a bundle of short options (`-vl USER`, `-vlUSER`). Two different values are
  an error. The default is the local username.
- **`--socket PATH`:** belongs to subspace. The default is `/var/run/subspace.sock`.
- **Other `-x` options:** passed to ssh. Options in `BbcDEeFIiJLlmOoPpQRSWw` take a value (`sshValueOpts`,
  `client/cmd/subspace/ssh.go:548`). **Changed in v0.5.11:** a word is read as ssh's getopt reads it: a bundle
  of flags, then at most one option that takes a value, which is the rest of the word or else the next word
  (`-vp 2222`, `-vp2222`) (`client/cmd/subspace/ssh.go:611-646`). Up to v0.5.10 only a lone `-p` style option
  consumed the next word, so `-vp 2222` made `2222` the target.
- **Forwarding off by default (new in v0.5.11):** `subspace ssh` passes, after the caller's options, `-o
  ForwardAgent=no -o ForwardX11=no -o ForwardX11Trusted=no -o ClearAllForwardings=yes -o
  GSSAPIDelegateCredentials=no -o Tunnel=no -o ControlPath=none`, each left out when the caller's own command line
  decides it (`-A`/`-a`, `-X`/`-x`/`-Y`, `-L`/`-R`/`-D`, `-K`/`-k`, `-w`, `-S`/`-M`, or the matching `-o`
  keywords, including `LocalForward`, `RemoteForward`, `DynamicForward`, `TunnelDevice`, `ControlMaster` and
  `ControlPersist`) (`sshSafeDefaults`, `client/cmd/subspace/ssh.go:485-546`). ssh keeps the first value it
  reads and reads the command line before any config file, so a `ForwardAgent yes` under `Host *` in the user's
  `ssh_config` no longer hands a target the user's agent or display. Whether the certificate permits forwarding
  is unchanged (§3.1.3).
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
   `Status` (the daemon does not fill it for this command) (`client/daemon/socket.go:288-293`,
   `client/daemon/daemon.go:1506-1519`).
   - **Window tokens (new in v0.5.11;** `SSHCertFor`, `client/daemon/sshwindow.go:92-114`): the daemon discards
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
     to stderr once (text changed in v0.5.9 and v0.5.11; target and URL escaped since v0.5.8, §4.2). It then polls
     every 2 s for up to 3 min (§4.2).
3. Since v0.3.0 it sends `status` and checks the coordinator-supplied parts of the ssh command line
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

   - The keepalive options are new in v0.3.3. They come after the caller's options; ssh keeps the first value
     it sees for an option, so a caller's `-o ServerAliveInterval=…` or `-o ServerAliveCountMax=…` wins. With the
     defaults ssh probes every 20 s and gives up after 90 unanswered probes (30 min).
   - The address follows `--` (since v0.3.0), so nothing the coordinator returns can be read as an option.
6. It deletes the temp directory and exits with ssh's exit status.

Interop consequences:

- The target MUST present a host certificate signed by its tranche host CA, with the FQDN as a principal.
  `known_hosts` matches because the FQDN is under `*.<tranche>.<mesh_domain>`.
- The target sshd MUST trust that tranche's user CA and accept the certificate's only principal for the login,
  `<login>@<its FQDN>` (§5.4, §5.6). An sshd that expects the plain `<login>` refuses it (§3.1.1).
- The connection comes from the source node's mesh address, which `source-address` requires: `subspace ssh`
  connects to the target's mesh IPv4, so the OS picks the mesh address as the source.
- A coordinator MUST return `address` as the target's mesh IPv4 in canonical form and `fqdn` in lowercase; any
  other value makes a v0.3.0+ client refuse to run ssh.

---

## 7. Docs vs. code

- spec §7: the key ID includes "credential". v0.5.12 adds it (`cred=`) only for touch logins, and adds `target=`
  (and `window=1`) (§3.1).
- spec §7: `subspace ssh harden`. In v0.5.12 this is `setup-host --mesh-only` (§5.6).
- (Resolved in v0.5.12) spec §7 says the managed sshd falls back to port 822 and that "nodes report the port on
  sync; the coordinator opens it wherever policy grants tcp/22 and returns it with each SSH certificate". A
  v0.5.11 coordinator dropped a reported `ssh_port` of 822, so for a node on the fallback port none of that
  happened; v0.5.12 keeps it, as the spec says (§5.1, §5.2).
- (Resolved in v0.5.12) The v0.5.11 approval page (`server/web/templates/ssh.html`) described the v0.5.9 window
  ("for 10 minutes after each login and for an hour at most"); the v0.5.12 page describes the v0.5.11 window,
  which ends 10 minutes after the touch and covers only the same local user on the same device, target and login
  (§4.2.1, §4.2.2).
- spec §7: touch is "the default for `exposed` tranches". In v0.5.12 the target tranche being exposed **forces**
  touch, and policy cannot turn it off (`core/policy/policy.go:433-435`).
- spec §7: every subspace sshd accepts only `<login>@<its own FQDN>` through `AuthorizedPrincipalsCommand /bin/echo
  %u@<fqdn>`. In v0.5.12 the echo binary may also be `/usr/bin/echo` (§5.4).
- (Resolved in v0.5.11) `core/api/api.go:133-138` (`SSHHostLegacy`) now says the flag is diagnostic and that the
  coordinator neither keeps nor acts on it, as the code does (§3.1.1).
- `core/api/api.go:664-669` says an empty `fqdn` comes from "coordinators before v0.2.1", and
  `client/sshd/sshd.go:355-357` speaks of "a cached certificate from before v0.2.1". The v0.2.1 coordinator sends
  none either; the first that sends it is v0.3.0 (commit `5bdfc8d` moved the cutoff without updating these
  comments).
- The comment on `handleSSHCert` (`server/coord/ssh.go:196-199`) calls touch the "default for exposed tranches";
  see above.

## 8. Mixed-version interop

The binding cutoff is **v0.3.0**; the plain-login fallback for older targets ended with **v0.5.7**.
v0.3.0–v0.3.2 were never documented; their SSH behavior is v0.5.0's without the keepalives (§5.4, §6.2), which
are new in v0.3.3.

| Coordinator | Target sshd | Certificate principals | Result |
|---|---|---|---|
| v0.5.7 – v0.5.12 | v0.3.0+ managed sshd, or system sshd set up by a v0.3.0+ `setup-host` against a coordinator that sent `fqdn` | `[L@fqdn]` | Login works; the certificate opens only this node. |
| v0.5.7 – v0.5.12 | v0.2.x or v0.1.x managed sshd | `[L@fqdn]` | **Login refused** (the sshd expects `L`). Update the node. |
| v0.5.7 – v0.5.12 | system sshd with a pre-v0.3.0 (or unbound) drop-in, managed sshd off | `[L@fqdn]` (`ssh_host_legacy` is ignored) | **Login refused.** Re-run `setup-host`. |
| v0.3.0 – v0.5.6 | either of the two legacy cases above, or any target the coordinator has not heard from since its restart | `[L@fqdn, L]` | Login works; the certificate also opens every other legacy host of the tranche the source may reach on tcp/22. |

Further notes:

- **Touch approval across versions:** the approval page and its API are served by the coordinator, so the
  change of v0.5.8 (§4.2.1) needs nothing from clients. A v0.5.0–v0.5.10 `subspace ssh` against a v0.5.9 or
  v0.5.10 coordinator benefits from the token-less window (its first request has no `approval`). **Against a
  v0.5.12 coordinator, a client before v0.5.11 (or any client that keeps no `window_token`) is asked to touch for
  every certificate** (§4.2.2). A v0.5.12 client against a v0.5.9 – v0.5.10 coordinator gets that coordinator's
  window; against older ones a touch every time.
- **Approving key re-checked (v0.5.11):** a pending approval whose key is removed, flagged or (classical) past the
  cutoff before the certificate is collected gets 403 instead of a certificate (§4.1, §4.2).
- **Port 822 (v0.5.11 or later client):** a managed sshd on the fallback port is published by a v0.5.12
  coordinator and by v0.5.10 or earlier ones, but not by a v0.5.11 coordinator (§5.1, §5.2). Upgrading the
  coordinator to v0.5.12 is the whole fix: the first sync of such a node after the upgrade (live state is kept
  in memory, so every node reports again after the restart) publishes 822, and peers' maps then open tcp/822.
  `subspace ssh` connects to whatever port `SSHCertResponse.port` names, so clients need no change; a client
  before v0.5.11 never falls back to 822 itself.
- **Forwarding (v0.5.11 client):** `subspace ssh` turns agent, X11, port and tunnel forwarding and connection
  sharing off unless its own command line asks for them (§6.1). Scripts that relied on `ForwardAgent yes` in
  `ssh_config` must pass `-A`.
- **Login names:** a v0.5.8+ coordinator refuses a `principal` that is not a login name (§3.1.1) from any client,
  and policy validation refuses such an `ssh_as`. Whatever a policy stored before v0.5.8 holds, no certificate
  is issued for a login that is not a login name.
- **Hidden targets:** from v0.5.6 a client can't tell "no such node" from "a node I can't see" by the `ssh-cert`
  answer (§4.1). Clients that parsed the old error text `(or you may not see it)` must not rely on it.
- **Source clients:** a v0.2.x `subspace ssh` against a v0.5.12 coordinator works unchanged (with a touch for
  every certificate where touch is required); it does not check
  `address` against its peers, passes no keepalives, and puts the address after the user's options without a `--`.
- **Forwarding and `~/.ssh/rc`:** from a v0.3.0+ coordinator every certificate is terminal-only unless policy
  sets `ssh_forwarding` (§3.1.3). Tooling that relied on agent or port forwarding through `subspace ssh` needs a
  policy change.
- **`source-address`:** from a v0.3.0+ coordinator every certificate, also one requested by a v0.2.x client, is
  usable only from the source node's mesh address. A certificate copied to another host, or used through a jump
  host, is refused.
- **Coordinators that send no `fqdn`** (v0.2.x; an enrolled v0.3.x+ client can't reach those anyway, 03): a
  v0.5.7+ managed sshd does not start against one, and a v0.5.7+ `setup-host` fails (§5.5, §5.6). A coordinator
  MUST always send `fqdn`.
- **Unbound sshd left by an older daemon (informative):** a v0.3.0–v0.5.6 daemon that got a host certificate
  without `fqdn` ran its sshd unbound and wrote an empty `fqdn` file. After the update to v0.5.7 or later the
  empty file forces a fetch; until the coordinator answers with an `fqdn`, sshd stays down (§5.5).

## 9. Open questions

- If a tranche's user CA exists but its host CA does not, `handleSSHCert` calls `.Public()` on a nil key
  (`server/coord/ssh.go:344-346`). This would panic. Both keys are created together, so it is not reachable in
  practice.
- The SSH CA key rotation procedure is not in v0.5.12 code; there is no rotation command for SSH CAs.
- A touch approval is consumed, and its window opened (§4.2), before the user-CA lookup and the
  `source-address` check, so a source node without a mesh address would burn the user's approval and get 409
  (and a window token that is never returned). Nodes outside the relay tranche always have a mesh IPv4, so this
  is not reachable in practice.
- Whether a window should end when policy changes (for example `ssh_forwarding` added for the login) is not
  addressed in v0.5.11: policy is re-read at each issue, and the window itself is untouched.
- The daemon keeps a token for 10 minutes from when it received it, which can be a little after the
  coordinator's window ends (that runs from the approval); a request with such a token simply gets a 428.
