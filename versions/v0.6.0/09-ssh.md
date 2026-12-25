<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 09. Safe SSH: SSH CAs, certificates, managed sshd, touch approval

Release: **v0.6.0** (upstream commit `3724ec6`, tag `v0.6.0`, branch `main`). Citations are `path:LINE`
relative to commit `3724ec6` (tag `v0.6.0`).

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No request or response field, no
certificate profile, no file of the managed sshd and no port changed. Client: on Linux an sshd that is the daemon's child
ends with the daemon, however that ends (§5.5); a cached certificate counts only when it is whole and for the node's host
key, and a host key that can't be read is replaced (§5.8); the files are on the disk before they take their names (§5.8).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). No request or
response field, no certificate profile, no file of the managed sshd and no port changed. Coordinator: the host
certificates issued to all of one owner's nodes together are limited, with a 429 of the usual form (§4.3).
Client: the end of a cached host certificate that is good for longer than any date can say is held to the start of the
year 9999 (§5.8). The guard the managed sshd follows is put back sooner when a firewall is started again (§5.1).

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). No request or
response field, no certificate profile, no file of the managed sshd and no port changed, and nothing here is
negotiated. A signer refuses a principal that is not one plain name (§3.3; no certificate a coordinator issues
is affected). What `setup-host` checks of the coordinator's answer is now checked for every sshd the daemon
keeps: the managed one (§5.4, §5.5) and, on a refresh, the system's (§5.6.1). `subspace ssh` shuts out every
source of host keys but the tranche's host CA, keeps the login key out of the user's agent, and deletes the
key also when a signal ends the login (§6.1, §6.2, with requirements for other clients). The calling node needs
OpenSSH 8.5 or later for it.

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). Nothing in this chapter changed.

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`; README §4). No request or response field,
no certificate profile and no file of the managed sshd changed. Coordinator: `ssh-cert` gives the reason of a
refusal only for a target the calling node may open some connection to; every other node, one that may only open
connections to the caller included, is answered like a name that doesn't exist (§4.1). The answers of both
endpoints are never compressed, though large answers of other node API calls now are (§4;
[03 §5.9](03-node-api.md)). Client: the managed sshd follows the guard of the mesh address as the datapath
announces its changes, instead of asking for it every 5 s (§5.1).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4). No request or response field changed. Coordinator: `ssh_as` grants logins only on a rule whose ports include tcp/22 (§4.1 step 4); the certificates issued to all of one owner's nodes together are limited, with a new 429 (§4.1); a name a rename or a deletion freed is kept from other owners' nodes for 24 h, so a certificate for `<login>@<old FQDN>` can't be issued to a stranger's node while the old host may still accept it (§3.6). Client: `ssh setup-host` writes the coordinator's answer into `/etc/ssh` only as one host-certificate line for this host's key and one CA line, and `--mesh-only` warns where sshd is still reachable elsewhere (§5.6).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). Nothing in this chapter changed.

Changes since v0.6.0-next in this chapter. "round-9" names the untagged commits between `2b5e305` and
v0.5.15; the first tagged version that has them is v0.5.15:

- **Approvals answer for one key and one requester (round-9, security-relevant):** a pending touch approval
  is bound to the `public_key` it was asked for and to the new optional request field `requester`
  (`"uid:<n>"`, set by the node's daemon, at most 64 bytes). An approval ID presented with another key or
  by another requester is treated as unknown: the caller gets a new approval of its own (§4.1, §4.2,
  §4.2.3). A client MUST poll an approval with the same `public_key` it asked with.
- **Pending approvals bounded per requester (round-9):** 4 per requester of a node, 16 for requests that
  name no requester, 64 per node; a new one past a requester's bound replaces that requester's oldest
  (§4.2).
- **Hardware-key rule (round-9, security-relevant):** where the coordinator enforces hardware keys for the
  role of the source node's owner (02), a key that is not one cannot approve an SSH login (403 on
  `/api/ssh/approve`), an approval made with such a key issues nothing, and a touch window opened by one
  ends (§4.2, §4.2.1, §4.2.2). The superadmin rule (§4.1.1) is unchanged.
- **The managed sshd's cached trust belongs to one enrollment (round-9, security-relevant):** the cached
  host certificate, user CA, binding FQDN and tranche are stored under a name of the enrollment (new file
  `enrollment`), reused after a daemon restart only under the same enrollment, removed by `logout`, and
  dropped, with sshd stopped, when the node's tranche or name changed and the coordinator can't be asked
  for the new ones (§5.3, §5.5, §5.8). The first start of this version finds no `enrollment` file and
  fetches again.
- **sshd binary (round-9):** `/opt/homebrew/sbin/sshd` is no longer looked for (§5.2).
- **`subspace ssh` (round-9):** when a poll comes back with another approval ID, the CLI prints the new
  URL (§4.2.2, §6.2); the daemon passes an approval ID to the coordinator only for the local user it was
  given to (§6.2).
- **Rename by the owner (v0.5.15):** a node's owner can rename it from the node or the account page (03,
  02). Nothing in the SSH endpoints changed; what a rename does to certificates, approvals and windows is
  in §3.6.
- **v0.5.16** (punch calls, 07) changes nothing in this chapter.
- At `2b5e305` the only difference from v0.6.0-next was that comments in the SSH code say midway where they
  said zeropoint.

This document covers:

- the per-tranche SSH user and host CAs,
- the exact OpenSSH certificate profiles the coordinator (`master`) issues, including the binding of user
  certificates to their target and source (§3.1–§3.2),
- the two node endpoints `POST /api/v1/node/ssh-cert` and `POST /api/v1/node/ssh-host-cert`, who may get a
  certificate (the superadmin rule, gate nodes, §4.1.1), the HTTP 428 touch-approval flow and the 10-minute
  touch window (§4.2),
- the daemon's managed `sshd`, and its upkeep of a system sshd configured by `setup-host` (§5.6.1),
- the client `subspace ssh` flow, `subspace ssh setup-host` and `subspace evict-ssh`,
- what this network does not share with v0.5.14 and earlier, the network before the redesign (§8), and how
  v0.6.0 works with peers at earlier versions of this one (§8.1).

Changes from v0.5.12 to v0.6.0-next in this chapter (v0.5.13 and v0.5.14 were released without a contract):

- **Superadmin rule (v0.6.0-next):** a node in a level-0, non-exposed, non-gate tranche whose owner is an active
  `superadmin` reaches tcp/22 on every node and gets a certificate for **any** login, with forwarding and
  **without a touch**, whatever the policy and the tranche ceiling say (§4.1.1). Roles are now `superadmin`,
  `admin`, `user`, `service`; `member` is gone.
- **Gate nodes get no user certificates (v0.5.13):** `ssh-cert` refuses a caller in a gate tranche before any
  other check, and gate routes no longer count toward SSH access (§4.1.1).
- **Managed sshd guard on macOS too (v0.5.14):** the managed sshd is not started, and a running one is stopped,
  while the mesh address is reachable from other interfaces on macOS as on Linux; the node's root can accept
  that with `subspace ssh server unguarded` (state `ssh_server_unguarded`); the guard was re-read every 5 s
  until v0.5.18, and is followed otherwise now (§5.1).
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

Source: `master/ca/ca.go:55-56`, `master/ca/ca.go:443-449`.

- The coordinator MUST create both keys in the same store commit that creates the tranche, alongside the
  tranche's X.509 intermediate (`master/coord/coord.go:333-380`).
- The keys are sealed with the KEK like every other CA key: the sealed value is the 32-byte Ed25519 seed
  (`master/ca/ca.go:267-275`, `master/ca/ca.go:104-115`, `master/ca/ca.go:415-422`); see `01-pki.md`.
- A coordinator MUST NOT share an SSH CA key between tranches. A certificate from one tranche's CA is useless on
  another tranche's nodes, because each node trusts only its own tranche's user CA (spec §3c, §7).
- The built-in relay tranche has **no** SSH CAs. It is created by `master/coord/relay.go:81`, not by `AddTranche`
  (`core/model/model.go:292-297`). See `08-relay-coordinator.md`.
- A gate tranche (`Gate`, the tranche of `midway` nodes) is created by `AddTranche` like any other and has both
  CAs (`master/coord/coord.go:343-360`), but its nodes never get a user certificate (§4.1.1).
- The CA keys of the network before the redesign (v0.5.14 and earlier) are not carried over: a coordinator
  of this design (v0.6.0-next and later, v0.6.0 included) creates fresh ones with each tranche (§8).

**Interop note:** a tranche's user CA alone does not let a certificate log in to every node of the tranche:
every subspace sshd also requires the target-bound principal (§3.1.1), and the coordinator issues no
certificate without it. Trusting a tranche's user CA is still the root of SSH trust on a
node, which is why the daemon lets only root choose the coordinator (12 §12.2.4).

### 1.2 CA key format

Only Ed25519 CA keys are supported, both for signing and for parsing (`core/sshcert/cert.go:7`,
`core/sshcert/cert.go:425-428`). A CA public key is rendered in the standard OpenSSH one-line form:

```
ssh-ed25519 <base64(key blob)>[ <comment>]
```

- The base64 is standard base64 with padding (`core/sshcert/key.go:28`, `core/sshcert/key.go:143-152`).
- The key blob is `string "ssh-ed25519" || string pk(32)`, using RFC 4251 `string` encoding (uint32 big-endian
  length, then bytes) (`core/sshcert/wire.go`).

---

## 2. Certificate wire format (normative)

Certificates are OpenSSH certificates as defined in OpenSSH `PROTOCOL.certkeys`. The encoder is
`core/sshcert/cert.go:208-323`.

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

The signed message is the exact encoding of fields 1–13 (`core/sshcert/cert.go:208-244`).

### 2.3 Options and extensions

- Names are written in **ascending byte order**. Each name appears at most once.
- A flag option (empty value) is encoded with empty `data`.
- A non-empty value is encoded as `data = string(value)`, a nested string. The `source-address` critical option
  (§3.1.2) is such a value.

Source: `core/sshcert/cert.go:147-166`.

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

Source: `core/sshcert/cert.go:168-206`, `core/sshcert/cert.go:336-446`.

### 2.4 Text form

The `certificate` fields in the JSON responses below carry the one-line form:

```
<type name> <base64(blob)>
```

- The base64 is standard with padding.
- There is no comment and no trailing newline; the server applies `strings.TrimSpace` (`master/coord/ssh.go:424`,
  `master/coord/ssh.go:547`).
- Clients write the line plus `"\n"` to a `*-cert.pub` file.

---

## 3. Certificate profiles (normative)

### 3.1 User certificate (issued by `ssh-cert`)

Source: `master/coord/ssh.go:372-397`.

| Field | Value |
|---|---|
| CA | the **target** node's tranche `ssh-user-ca` |
| Subject key | the caller's ephemeral key from `public_key` |
| Type | 1 (user) |
| Serial | uniformly random uint64 |
| Key ID | `user=<owner username> node=<source node name> tranche=<target tranche name> target=<target node name> req=<reqID>`, followed for a certificate that needed a touch by ` cred=<credential id>` (the security key whose touch approved it) and, when a touch window covered it, ` window=1` (`sshUserKeyID`, `master/coord/ssh.go:432-445`). A certificate issued under the superadmin rule (§4.1.1) needs no touch and has neither. |
| Principals | exactly one: `<principal>@<target FQDN>` (§3.1.1). Never the plain `<principal>` |
| Valid after | `now − 60 s` (Unix seconds, truncated) |
| Valid before | `now + 300 s` (`SSHUserCertLifetime = 5 min`, `master/coord/ssh.go:31`) |
| Critical options | exactly one: `source-address` = the **source** node's mesh addresses (§3.1.2) |
| Extensions | `permit-pty` only; or `permit-pty`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-X11-forwarding` when policy grants forwarding for the principal (§3.1.3). All are flags with empty values. Never `permit-user-rc`. |
| Reserved | empty |

In the key ID:

- `<reqID>` is 12 random bytes, base64url without padding (16 chars).
- `<owner username>` is the source node's owner.
- The same `reqID` is the audit row ID (`master/coord/ssh.go:373`, `master/coord/ssh.go:413-414`).

The key ID is free text to sshd (it is logged with each login); nothing parses it.

#### 3.1.1 Principal binding (target)

A coordinator MUST issue the target-bound principal `<login>@<target FQDN>` (`core/sshcert/cert.go:123-130`),
where `<target FQDN>` is `<node name>.<tranche name>.<mesh_domain>` (`master/coord/netmap.go:35-37`) and
`<login>` is the request's `principal`, and it MUST NOT put any other principal in a user
certificate: `ValidPrincipals` is exactly `[<login>@<target FQDN>]` for every target, whatever its version and
whatever it reported (`master/coord/ssh.go:376-380`, `master/coord/ssh.go:388`). Every subspace sshd
accepts a login `L` only with the principal `L@<its own FQDN>` (§5.4, §5.6), so a certificate issued for one node
is refused by every other node of the tranche. This holds for the superadmin rule too (§4.1.1): "any login"
means any `principal` the caller asks for, each certificate still bound to one login on one target.

`<login>` MUST be a login name (`core/validate/validate.go:96-113`): 1 to 32 bytes, each one of
`A-Z a-z 0-9 . _ -`, the first not `-`. The coordinator refuses any other `principal` with 400 before it looks at
policy (`master/coord/ssh.go:241-246`), and policy validation refuses such a value in `ssh_as`
(`rule N ssh_as: login name "<x>": …`, `core/policy/policy.go:77-81`; 04 §2.2). A login containing `@`, a space or a
control character could otherwise be read as another login on another host.

No certificate carries the plain `<login>`, whatever the target looks like. The coordinator stores the
target's `client_version` from its sync (`master/coord/nodeapi.go:473-476`), but nothing reads it for SSH, and it
does not keep `ssh_host_legacy` at all.

**Interop note:** an sshd that matches the plain login refuses every certificate: a system sshd whose drop-in
has no `AuthorizedPrincipalsCommand` (§5.6) must have `setup-host` re-run. A coordinator that adds the plain
login is not compatible with this contract: it opens every such host of the tranche to any certificate for that
login.

#### 3.1.2 `source-address` (source)

The value is the source node's mesh IPv4 and then its mesh IPv6, each only if valid, as a single-address prefix
(`/32`, `/128`), joined with `,` and no spaces, e.g. `10.96.0.5/32` (`sourceAddress`,
`master/coord/ssh.go:479-492`). OpenSSH sshd refuses the certificate from any other client address, so a
certificate can only be used over the mesh from the node that requested it.

- If the source node has no mesh address, the coordinator MUST NOT issue a certificate; it answers 409
  `calling node has no mesh address` (`master/coord/ssh.go:394-397`).
- `source-address` is a critical option: an sshd that does not understand it must refuse the certificate. OpenSSH
  has supported it since certificates were introduced.

#### 3.1.3 Extensions (forwarding)

`DefaultUserExtensions` is `{permit-pty}`; `ForwardingExtensions` adds `permit-agent-forwarding`,
`permit-port-forwarding` and `permit-X11-forwarding` (`core/sshcert/cert.go:105-121`). The coordinator uses the
forwarding set when `SSHGrant.AllowsForwarding(principal)` holds (`core/policy/policy.go:487-490`,
`master/coord/ssh.go:381-384`): the requested `principal` is in `SSHGrant.Forwarding`, which holds the principals
listed in `ssh_as` of any matching rule (the same rules that grant principals) that also has
`ssh_forwarding: true` (`core/policy/policy.go:526-551`), or `Forwarding` holds `"*"` (`AnyPrincipal`), which only
the superadmin rule sets (§4.1.1). A rule with `ssh_forwarding` and no `ssh_as` fails policy validation
(`rule N: ssh_forwarding needs ssh_as`, `core/policy/policy.go:74-76`).

**Interop note:** agent, X11 and port forwarding work only where policy sets `ssh_forwarding` or the superadmin
rule applies, and `~/.ssh/rc` is never run. Forwarding is not part of what a touch approves or of the touch
window's key (§4.2): it is read from policy at each issue.

### 3.2 Host certificate (issued by `ssh-host-cert`)

Source: `master/coord/ssh.go:532-547`.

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
| Critical options | none (signing refuses critical options on host certificates, `core/sshcert/cert.go:278-280`) |
| Extensions | none |

`<fqdn>` is `<node name>.<tranche name>.<mesh_domain>` (`master/coord/netmap.go:35-37`). The response
also returns it as `fqdn` (§4.3): it is the name the node's user certificates are bound to.

**Interop note:** `subspace ssh` connects to the mesh IP with `HostKeyAlias=<fqdn>`, so OpenSSH checks the host
certificate's principals against the FQDN. A host certificate MUST therefore list the FQDN as a principal.

### 3.3 Signing preconditions

Any signer of either certificate type MUST refuse to sign a certificate that has:

- no principals (OpenSSH reads an empty list as "any principal"),
- an empty principal,
- a principal that is not one plain name: one with a comma, `*`, `?`, `!`, a space, a control character
  (U+0000 to U+001F) or U+007F in it (new in v0.5.21; upstream's error is `sshcert: principal "<p>" is not one
  plain name`). Some readers take such a string for a list or a pattern, and a principal is always one
  login at one host, or one host name or address,
- `ValidAfter ≥ ValidBefore`,
- a type other than 1 or 2,
- critical options, if it is a host certificate.

Source: `core/sshcert/cert.go:250-295`.

The principals of §3.1 and §3.2 are made of checked login names, node names and mesh addresses, so the rule about
plain names refuses none of them. It binds whoever signs with a tranche's CA; a client that only uses
certificates has nothing to change.

### 3.4 Companion lines

| Line | Format | Source |
|---|---|---|
| known_hosts CA line (`known_hosts` in the `ssh-cert` response) | `@cert-authority *.<target tranche>.<mesh_domain>,<target mesh IPv4> ssh-ed25519 <base64>` (no comment) | `master/coord/ssh.go:403-405`, `core/sshcert/privkey.go:166-175` |
| TrustedUserCAKeys line (`user_ca` in the `ssh-host-cert` response) | `ssh-ed25519 <base64> subspace <tranche name> user CA` | `master/coord/ssh.go:544`, `core/sshcert/privkey.go:179-181` |

Example:

```
@cert-authority *.cloud.mesh.example.net,10.97.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... subspace cloud user CA
```

### 3.5 Verification semantics (informative)

`Certificate.Verify` (`core/sshcert/cert.go:448-499`) mirrors OpenSSH: a certificate is valid when
`ValidAfter ≤ now < ValidBefore`. It rejects:

- a certificate whose principal is not an exact match,
- unknown critical options (it knows only `force-command`, `source-address` and `verify-required`,
  `core/sshcert/cert.go:72-79`); it evaluates none of the three, which is left to sshd at login,
- critical options on a host certificate,
- a certificate signed by its own subject key.

At login time, OpenSSH `sshd` does the actual check, including `source-address` and the principal binding.
It and `ssh` compare a certificate's times with the system clock of the host they run on: the mesh's time
([03 §5.10](03-node-api.md)) dates messages between nodes and is not used for SSH.

### 3.6 A renamed node (v0.5.15)

A node's name, and with it its FQDN, can change while the node stays enrolled: an admin renames it on the
coordinator host (`master node rename`, as before), and since v0.5.15 its owner does, from the node
(`subspace rename`, `POST /api/v1/node/rename`, 03) or on the account page (02). All three go through
`RenameNode` (`master/coord/rename.go:65-81`): the node keeps its ID, tranche, owner and mesh addresses, only
the name changes, and the node's own certificates are retired. Neither SSH endpoint changed for this. What a
rename means for SSH:

- **The renamed node's own calls.** Until it has renewed its node certificate, `ssh-cert` and `ssh-host-cert`
  answer 409 `this node certificate is expired or superseded; renew the node certificate`, like every call
  but `renew` (03 §2.3). The upstream daemon renews right after a rename it asked for, and otherwise on its
  next call (`client/daemon/rename.go:20-59`).
- **Host certificate.** A host certificate names the FQDN the node had when it was issued (§3.2); the
  coordinator neither reissues nor revokes it. The renamed node asks for a new one when its map carries the
  new `Self.FQDN` (§5.5; for a system sshd, §5.6.1). `ssh-cert` returns the target's current FQDN, and
  `subspace ssh` checks the host certificate against it (`HostKeyAlias`, §6.2), so a login to a renamed target
  fails host verification until the target presents a certificate for the new name.
- **User certificates.** A certificate issued before the rename carries `<login>@<old FQDN>`. The renamed
  target accepts it only while its sshd is still bound to the old name. From the commit of the rename on the
  coordinator issues `<login>@<new FQDN>`. A user certificate lasts 5 minutes (§3.1); its key ID carries the
  node names of the time of issue.
- **`known_hosts` line.** `*.<target tranche>.<mesh_domain>,<target mesh IPv4>` (§3.4) covers the new name:
  neither the tranche nor the address changed.
- **Approvals and windows.** Pending approvals and touch windows on the coordinator are keyed by node IDs
  (§4.2), so they survive a rename of the source or of the target; the approval page shows the names as they
  are when it is rendered (`master/coord/ssh.go:557-571`). A daemon that keeps window tokens under the target
  as the user gave it (§6.2) does not find a token under the new name: the first login by the new name asks
  for a touch.

An sshd, managed or system, MUST NOT go on accepting certificates for a name the node no longer has (§5.5,
§5.6.1, §5.8): the coordinator may give the old name to another node **of the same owner** at once.

**The freed name is held from other owners (v0.5.18;** `master/db/db.go:1215-1255`,
`master/coord/rename.go:77-79`, `master/coord/netmap.go:668-673`**).** Until v0.5.17 any node could
take the old name the moment the rename committed, and `ssh-cert` then issued
`<login>@<old FQDN>` certificates for logins on **that** node, while the renamed host's sshd still
accepted the old name until its daemon had heard of the change (and a host that hears nothing
goes on for as long as its map's lease, 24 h). From v0.5.18 the coordinator keeps the name a node
gave up in a rename, and the name of a deleted node, from every node of **another owner** for 24
hours (`NameHold`, a map lease): enrollment and rename under that name are refused as if the name
were taken (00 §5.2). A coordinator MUST NOT give a name to another owner's node while a host
that had it may still accept certificates for it.

---

## 4. Endpoints

Both endpoints are on the coordinator's node API and use the common rules in `03-node-api.md`:

- mTLS with the node certificate (clients reach the coordinator under its mesh TLS name, see 03),
- a per-node rate limit, checked after node authentication and before the handler: `ssh-cert` allows a burst of
  30 calls and then one more every 2 s; `ssh-host-cert` a burst of 10 and then one more every 10 min. Over the
  limit the coordinator answers **429** `{"error":"too many requests; try again in <N>s"}` with a
  `Retry-After: <N>` header (`master/coord/limits.go:52-76`, `master/coord/limits.go:398-419`,
  `master/coord/nodeapi.go:43-44`, `master/coord/nodeapi.go:183-189`). Each has a second limit, for all nodes of
  one owner together, on the certificates that are issued (§4.1, §4.3). The limits are kept in memory and reset on
  restart,
- JSON bodies of at most 1 MiB, which must arrive within 15 s of the handler starting to read
  them; a body that is longer, late or cut short is answered like any body that does not parse, 400
  `malformed request` (`master/coord/nodeapi.go:70-108`; 03 §3),
- unknown fields ignored (`encoding/json` without `DisallowUnknownFields`),
- errors returned as `{"error":"<text>"}`,
- **answers never compressed (security):** a 200 of `ssh-cert` can carry the window token, a bearer secret
  (§4.2.2). A coordinator MUST NOT compress it, whatever `Accept-Encoding` the request sends; upstream sends every
  answer of both endpoints without a `Content-Encoding` (`master/coord/gzip.go:16-23`,
  `master/coord/ssh.go:358,429,547`). This needs saying since v0.5.19, whose coordinator does compress the large
  answers of other node API calls (03 §5.9); a client that sends `Accept-Encoding: gzip` on every call MUST be
  ready to read these plain.

Source: `master/coord/nodeapi.go:29-60`, `master/coord/nodeapi.go:183-189`, `master/coord/renew.go:225-274`.

### 4.1 `POST /api/v1/node/ssh-cert`

**Authentication:** the node certificate (`nodeAuth`). The caller is the **source** node.

**Request: `SSHCertRequest`** (`core/api/api.go:747-765`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `target` | string | yes | Target node: the node name, the FQDN, or the mesh IPv4 in text form. Matching is case-insensitive and one trailing `.` is removed. |
| `principal` | string | yes | Login name to certify. MUST be a login name as in §3.1.1 |
| `public_key` | string | yes | Ephemeral public key as one authorized_keys line (`ssh-ed25519 AAAA… [comment]`). Ed25519 or P-256. |
| `approval` | string | omitempty | Approval ID from an earlier 428 response. A client MUST leave it out of the first request for a login: only a request without it can be served from the touch window (§4.2) |
| `window_token` | string | omitempty | The `window_token` an earlier touched certificate for this same login returned (§4.2.2). Without it the coordinator asks for a touch for every certificate that needs one. |
| `requester` | string | omitempty | New in round-9. Which local user of the source node asks, as the node's daemon names it: upstream sends `uid:<decimal uid>` (`uid:501`), and nothing when it can't tell its callers apart. At most 64 bytes (`MaxSSHRequester`, `core/api/api.go:767-768`); a longer value is refused with 400. The coordinator does not interpret it: it compares it byte for byte, to keep each requester's pending approvals apart (§4.2.3). Absent from older clients, which is the same as empty. |

`public_key` is also what a pending approval is bound to (§4.2.3): the key itself, not the line, so its comment
and spacing may differ between the request that got the 428 and the polls.

Target resolution (`master/coord/ssh.go:204-213`):

- The coordinator looks among **all** nodes for one where any of these holds:
  - `name == target`,
  - `fqdn == target`,
  - `mesh_ip4 == target` (when `target` parses as an IP address).
- Node names are globally unique (`master/db/db.go:572-573`), and so are FQDNs and mesh addresses; the order in
  which nodes are compared is not defined.
- **Only a target the caller may open some connection to is told apart (security; changed in v0.5.19).** A node
  that is found, but on which the caller may open **no** connection, on any port (its grants toward the target
  are empty: 04 §2.7; `Grants`, `core/policy/policy.go:403-429`), is treated exactly as a node that does not
  exist (`master/coord/ssh.go:265-274`). That covers:
  - a node between which and the caller policy grants nothing;
  - a node that may open connections **to** the caller while the caller may open none to it. (Until v0.5.18 a
    grant in either direction was enough to be given the reason of a refusal. The caller's map holds such a
    peer's mesh address without its name and tranche, 04 §5.2, and the reason would give them away.);
  - a node that is not active, a relay, the caller itself, and a node the caller's `restrict_scope` excludes.

  A coordinator MUST give the same status and body in all of these cases and for a target that does not exist, so
  that a node can't learn the name, tranche, level or status of nodes it may not reach by asking for certificates
  by name or by sweeping mesh addresses. Having a node in its map does not entitle the caller to a reason. (A
  source under the superadmin rule is granted tcp/22 on every active node but the relays, so it is never told that
  one of those is unknown, unless its own `restrict_scope` excludes the node, §4.1.1.) Test:
  `TestSSHCertDoesNotNameReplyOnlyPeers` (`master/coord/sshbind_test.go:234-272`).

**Response: `SSHCertResponse`** (`core/api/api.go:770-785`)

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

The `port` value comes from the coordinator's **in-memory** sync state for the target (`master/coord/ssh.go:375`,
`master/coord/ssh.go:426-428`). After a coordinator restart it is 0 until the target syncs again.

**Processing order** (`master/coord/ssh.go:219-430`):

1. The coordinator checks that the caller's certificate identity strictly matches the store.
2. It parses the body and the `public_key` (400 `bad SSH public key`), then refuses a `requester` longer than
   64 bytes (400 `malformed request`) (`master/coord/ssh.go:225-240`).
3. It checks that `principal` is a login name (§3.1.1).
4. It runs policy checks: the source node exists, the source is **not in a gate tranche** (§4.1.1), the target
   is found and is one the caller may open some connection to (above), and `SSHAccess(src, dst)` succeeds. That
   check requires the flow `src → dst tcp/22` to be allowed with gate routes not counted, and at least one `ssh_as` grant, unless the
   superadmin rule applies (`core/policy/policy.go:509-556`, §4.1.1). **(v0.5.18)** A rule's `ssh_as`
   (and its `ssh_forwarding`) counts only if that rule's own `ports` include tcp/22 (a `tcp` range with
   `from ≤ 22 ≤ to`); a matching rule without it grants no login, whatever other rule opens the port,
   though its `require_touch` still counts (04 §2.2). Up to v0.5.17 any matching rule's `ssh_as` counted
   once tcp/22 was allowed by some rule. New policies can't contain such a rule (13 §13.6.6).
5. It checks that the grant allows `principal` (`SSHGrant.Allows`, `core/policy/policy.go:482-485`): `principal`
   is in the granted list, or the list is `["*"]` (superadmin rule).
6. If touch is required: the touch window (only with `window_token` and no `approval`), then the approval,
   which counts only for the `public_key` and the `requester` it was asked with (§4.2.3); an
   approved request whose approving key may no longer approve gets 403 (§4.2).
6a. **(v0.5.18)** It takes a token from the **owner's** budget (below); with none, 429. This comes after
   the touch and after the user CA is found, so a refusal, or a wait for a touch, uses none; an approval
   that was redeemed in step 6 is spent all the same, and the next request starts a new one.
7. It computes the principal (§3.1.1), the extensions (§3.1.3) and `source-address` (§3.1.2). With no source
   mesh address it answers 409.
8. It signs, records the issuance (§4.4) and returns 200.

The policy checks are re-run on **every** call, including each poll of a pending approval. The per-node rate
limit counts every call too, polls included.

**Rate limits** (`master/coord/limits.go:68-76`, `master/coord/ssh.go:367-371`). Per **node**: 30 calls at
once, then one every 2 s (every call counts; 03 §3.1). Per **owner** (new in v0.5.18): the certificates
about to be **issued** to all nodes of the source node's owner together, 1000 at once, then one every 2 s.
Every certificate is recorded in the journal (§4.4), which no journal budget counts, so that none goes
unrecorded; with the per-node limit alone an owner with many nodes could fill the journal. Sustained, one
owner gets what one node does: about 43 000 certificates a day. Both answer 429 in the same form; a client
MUST wait `Retry-After` before it asks again, and can't tell the two apart (nor need it).

**Statuses**

| Status | Body | When |
|---|---|---|
| 200 | `SSHCertResponse` with `certificate`, `known_hosts`, `fqdn`, `address`, `valid_before`, and `port` if known | issued |
| 400 | `{"error":"malformed request"}` | body is not JSON for the struct; or `requester` is longer than 64 bytes (checked after `public_key`) |
| 400 | `{"error":"bad SSH public key"}` | `public_key` unparseable or unsupported type |
| 400 | `{"error":"login name \"<p>\": must be 1-32 characters"}` or `{"error":"login name \"<p>\": only letters, digits, '.', '_' and '-' (not first) are allowed"}` | `principal` is not a login name (`<p>` is Go `%q` of the value) |
| 401 | `{"error":"node certificate required"}`, `"node certificate not valid"` or `"node certificate revoked or node deleted"` | `nodeAuth` |
| 403 | `{"error":"node not found"}` | source row vanished |
| 403 | `{"error":"gate nodes get no SSH certificates"}` | the source is in a gate tranche (checked before the target is looked up, §4.1.1) |
| 403 | `{"error":"no node \"<target>\" that this node can reach"}` | target not found, or found but one the caller may open no connection to (above; **changed in v0.5.19:** also when the target may open connections to the caller). `<target>` is Go `%q` of the request's `target` as sent |
| 403 | `{"error":"<policy reason>"}` | the caller may open some connection to the target, but not one to tcp/22. The text is the policy engine's, one of two (below) |
| 403 | `{"error":"no policy rule grants an SSH principal on this node"}` | no `ssh_as` grant |
| 403 | `{"error":"you may log in to <target node name> as <p1>, <p2> only"}` | principal not granted (list sorted) |
| 403 | `{"error":"the key that approved this login may no longer approve it; ask again"}` | the request was approved, but at issue the approving key is no longer an active, unflagged key of the source node's active owner, or it is a classical key and the classical cutoff has passed, or (round-9) the hardware-key rule now refuses it for its owner (§4.2). The approval is spent; the next request without `approval` starts a new one |
| 409 | `{"error":"this node certificate is expired or superseded; renew the node certificate"}` | `nodeAuth`: the caller's node certificate is good for renewing only (expired, superseded, or retired by a transfer, demotion or rename; 03 §2.3, §3.6) |
| 409 | `{"error":"node identity changed; renew first"}` | owner or tranche in the certificate ≠ store (`strict` false) |
| 409 | `{"error":"calling node has no mesh address"}` | the source has neither a mesh IPv4 nor a mesh IPv6 |
| 428 | `{"approve_url":"<origin>/ssh-approve?id=<id>","approval":"<id>"}` | touch required, not yet approved, and not covered by the touch window |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After` | per-node rate limit (every call), or (v0.5.18) the per-owner limit on certificates issued (step 6a) |
| 500 | `{"error":"no SSH user CA for the target tranche"}` or a signing error | |

The policy reasons (`core/policy/policy.go:308-327,455-472`), in which `<st>` and `<dt>` are the source's and the
target's tranche, quoted (Go `%q`), and `<n>`, `<m>` their levels:

- `<st> (level <n>) can never open connections to more-trusted <dt> (level <m>); no pinhole or route covers
  tcp/22`: the tranche ceiling is closed, and a pinhole opens other ports than 22;
- `<why>; but no policy rule grants the source's owner this port`, where `<why>` is `same tranche <st>`, `<st>
  (level <n>) may open connections to less-trusted <dt> (level <m>)`, or `pinhole lifts the tranche ceiling for
  this port`: the flow is open, but no rule covers tcp/22.

The policy engine's other reasons (a node not active, a relay, a restriction, the same node) can't appear here:
those targets get the answer of an unknown one. The two texts, like the two rows after this one in the table, tell of
the target's tranche or the logins granted, so a coordinator MUST NOT send them to a caller that may open nothing
on the target. A client SHOULD show a 403 text to its user, with control characters escaped (as `approve_url`,
§4.2.2), and MUST NOT take a decision from it.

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
(`superadminSSH`, `core/policy/policy.go:383-395`). For such a source a coordinator MUST:

- allow `src → dst tcp/22` for every target, past the tranche ceiling and the owner's scope, unless the source
  is restricted (`restrict_scope`) away from the target; the decision's reason is `superadmins reach every
  node's SSH` (`core/policy/policy.go:452-454`). The inactive, same-node and relay checks still come first, so a
  relay is never a target;
- add tcp/22 to the source's grants toward every node (`core/policy/policy.go:403-412`), which makes every
  such node one it may open a connection to (§4.1) and puts tcp/22 (and the managed sshd port, 04) in its peers' inbound filters;
- return the grant `{Principals: ["*"], Forwarding: ["*"], Touch: false}` from `SSHAccess`
  (`core/policy/policy.go:522-525`), where `"*"` is `AnyPrincipal` (`core/policy/policy.go:479-490`): **any**
  login name, the forwarding extensions (§3.1.3) and **no touch**, also when the target's tranche is `exposed`
  and whatever `require_touch` rules match. No policy rule is read for such a source.

The certificate is otherwise as in §3.1: one principal `<login>@<target FQDN>`, `source-address` the source's
mesh addresses, a key ID without `cred=`. A superadmin's node in a cloud, edge or other level ≥ 1 or exposed
tranche gets no such grant and is subject to policy like any other node. Roles are `superadmin`, `admin`,
`user` and `service` (`core/model/model.go:31-38`); only `superadmin` has this rule.

**Gate nodes (v0.5.13).** A node in a gate tranche (the `midway` gate's nodes, 11) is an HTTP client on its
routed ports and nothing more. A coordinator MUST refuse it a user certificate: `ssh-cert` answers 403 `gate
nodes get no SSH certificates` before it looks up the target (`master/coord/ssh.go:258-264`), and `SSHAccess`
refuses such a source too (`node "<name>" is in a gate tranche; gate nodes get no SSH access`,
`core/policy/policy.go:516-518`). For SSH, gate routes do not lift the tranche ceiling or count as an owner
grant (`check` with routes left out, `core/policy/policy.go:436-477`, `core/policy/policy.go:519`), and `master
route add` refuses a route to port 22 (`routes carry HTTP, not SSH`, `master/hostctl/commands.go:737`). A gate
node may still get a **host** certificate for its own sshd (§4.3 has no gate check).

**Service accounts.** A node owned by a `service` account (which never signs in,
`master/identity/identity.go:29`) gets certificates where policy grants them without a touch; a touch can never
be approved for it, because only the source node's owner can approve (§4.2.1).

### 4.2 Touch approval (HTTP 428 flow) (normative)

Touch is required when either of these holds (`core/policy/policy.go:526-549`):

- any matching policy rule with `ssh_as` has `require_touch`,
- the **target's tranche is `exposed`** (this is always the case for `exposed` tranches; gate tranches are
  always exposed).

The superadmin rule (§4.1.1) overrides both: its grant never requires a touch.

Coordinator state is **in memory** only (`master/coord/ssh.go:64-94`); a coordinator restart drops all of it:

- pending approvals: `approval id → {src node, dst node, principal, owner user, key, requester, expires,
  approved, approvedBy, approvedAt}`, where `key` is the SHA-256 of the request's public key and `requester`
  the request's `requester`, both as of the request that created the entry (round-9, §4.2.3),
- touch windows (§4.2.2): `SHA-256(window token) → {src node, dst node, principal, approvedBy, until}`.

| Constant | Value |
|---|---|
| `sshTouchTTL` | 3 min from creation (`master/coord/ssh.go:33`) |
| `sshTouchWindow` | 10 min after the touch (the approval), not sliding (`master/coord/ssh.go:34-39`) |
| `maxSSHTouchesPerRequester` | 4 pending entries per source node and non-empty `requester` (round-9, `master/coord/ssh.go:45-52`) |
| `maxSSHTouchesPerNode` | 16 pending entries per source node among those whose `requester` is empty (before round-9: among all of the node's) (`master/coord/ssh.go:40-43`) |
| `maxSSHTouchesPerNodeAll` | 64 pending entries per source node, whatever their requesters (round-9, `master/coord/ssh.go:53`) |
| `maxSSHWindowsPerNode` | 16 open windows per source node; opening a 17th ends the one that ends first (`master/coord/ssh.go:40-44`) |
| Approval ID | 12 random bytes, base64url without padding (16 chars) (`master/coord/ssh.go:192-196`) |

Coordinator behavior on an `ssh-cert` call when touch is required (`master/coord/ssh.go:289-361`):

0. If the request has **no** `approval` (absent or empty), carries a
   `window_token`, and the window of that token covers this login (§4.2.2), the coordinator issues the
   certificate without a 428. A request that carries an `approval` never uses a window; one without
   `window_token` never does either.
1. Otherwise the ID in `approval` is **valid** if all of these hold:
   - it exists,
   - its src, dst and principal equal this request's,
   - `now < expires`,
   - (round-9) the request's `public_key` is the key the entry was created for, and the request's `requester`
     equals the entry's, an absent `requester` being the empty string (§4.2.3).
2. If it is valid **and approved**: the coordinator deletes it (single use). It then checks
   the approving key again (`approverUsable`, `master/coord/ssh.go:98-120`): the key MUST still be an active,
   unflagged key of the source node's owner, that owner an active user, the key post-quantum or the
   classical cutoff not yet passed, and (round-9) the key not one the hardware-key rule refuses for that
   owner's role as it is now (`KeyRefused`, `master/auth/keyrule.go:64-70`; the rule and its `enforce` and
   `warn` modes are in 02); otherwise 403 (§4.1) and no window. It opens a touch window for
   this login (§4.2.2), issues the certificate and returns the window's token in `window_token`. The audit actor
   is the approver: the user and the security key that signed the approval, with its auth class (§4.2.1). If the
   approver has a credential ID, the coordinator also sets the source node's `LastCredentialID` and
   `LastCredentialAt` (`master/coord/ssh.go:406-423`).
3. If it is valid but **not approved**: the coordinator returns 428 with the **same** ID.
4. If it is invalid, missing or expired: the coordinator purges every expired entry (of any node) and counts
   this source node's unexpired entries, all of them and those with this request's `requester`. The bound on
   the latter is 4, or 16 when the request's `requester` is empty. If this requester has reached its bound,
   the coordinator deletes this requester's entry that expires first (its oldest), and no other requester's;
   else, if the node has 64 or more, it deletes the node's entry that expires first. It then
   creates a fresh entry with a new ID, `expires = now + 3 min`, owner = the source node's owner, and this
   request's key and `requester`, and returns 428 with the new ID (`master/coord/ssh.go:320-359`). The entry
   that the request named, if there was one and it was only presented with another key or by another
   requester, stays as it is.

**Interop note:** with these bounds, one local user (requester) of a node who starts more than 4 approvals
within 3 minutes silently drops that user's own oldest pending ones, and a node whose requests name no
requester drops its oldest past 16; a later poll with a dropped ID gets a fresh ID (step 4), and the user must
approve again. A coordinator MUST NOT let one requester's requests remove another requester's pending
approval while the node is under its overall bound.

#### 4.2.1 Approving (web)

Source: `master/web/web.go:1082-1164`, `master/coord/ssh.go:556-641`, `master/auth/bound.go:16-80`.

An approval is a WebAuthn assertion over a challenge the coordinator made for that one
pending request. A coordinator MUST NOT accept a signed-in session, however recent, as an approval, and MUST NOT
accept an assertion made for a sign-in or for another request. (Since v0.5.14 the same *bound ceremony* also
approves adding and removing a security key and approving an enrollment, and since v0.5.15 renaming a node on
the account page, with their own purposes and bindings; see 02. Since v0.5.19 the commits of those acts ask once
more whether the user and the key still count, 02 §6.11; for an SSH login that is asked when the certificate is
issued, as before, §4.2 step 2. Nothing about the SSH approval itself changed.)

Round-9 adds the hardware-key rule (02) to this flow. Where it is enforced for the user's role, a key that is
not a hardware key approves nothing (403 below), and a web session that was made with such a key is no session
any more (`master/auth/auth.go:850-855`): `GET /ssh-approve` then redirects to sign-in and the two API calls
answer 401. A user whom the rule keeps from signing in cannot approve an SSH login; a node of theirs gets
certificates only where no touch is needed.

- `GET /ssh-approve?id=<id>`:
  - Without a web session: 303 to `/?next=` + url.QueryEscape(`/ssh-approve?id=<id>`). `/ssh-approve` is one of
    the pages sign-in may return to (`master/web/web.go:242-261`; see `02-enrollment-and-web.md`).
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

  (`master/coord/ssh.go:575-590`, `master/auth/bound.go:23-31`). The browser only signs the challenge it is
  given; the construction matters to a coordinator, which MUST make the challenge unpredictable and tie the
  ceremony to exactly one pending request (its ID, source, target and principal) and to the session's user.
- `POST /api/ssh/approve` with body `{"id":"<id>","ceremony":"<ceremony id>","credential":<assertion>}`, the
  assertion encoded as for `/api/login/finish` (02). The coordinator:
  1. looks up the pending request `id` (owner == session user, not expired);
  2. takes the ceremony, which is spent whatever the outcome, and which must be an `ssh-approve` ceremony not
     older than 5 min (`ChallengeTTL`, `master/auth/auth.go:33`), started by this session's user for the same
     binding;
  3. verifies the assertion against the ceremony's challenge like a sign-in assertion (02): by an active key of
     that active user, (round-9) not a key the hardware-key rule refuses for the user's role as it is now
     (02; `master/auth/auth.go:711-755`), not flagged, post-quantum once the classical sunset has passed,
     signature counter checked, counted against the user's limit on key uses; it commits the key's new
     counter with the audit action `auth.ssh-approve`;
  4. marks the request approved by that user and key, if it is still pending and unexpired.
- Both calls go through the web API wrapper: `Origin` MUST equal the coordinator origin and `Content-Type` MUST
  start with `application/json`, else 403 (02). Both need a web session (any age) and count against the
  session user's request limit (burst 60, then one per second, `master/web/web.go:102-103`, `master/web/web.go:146-152`).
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
  | 403 | `{"error":"this account signs in with hardware security keys of an approved model only, and this key is not one (synced passkeys, keys built into a phone or computer and other models are not accepted)"}` | approve (round-9): the assertion verifies, but the user is a superadmin or admin, the network's `hardware_keys` setting is `enforce`, and the key is not a hardware key (02). Under `warn` the approval succeeds |
  | 400 | `{"error":"store: this account has changed too much today; its changes are refused until tomorrow"}` | approve (round-9): the commit of the key's counter was refused by the user's daily journal budget for key uses (13). The request stays pending (see §9) |
  | 429 | `{"error":"too many sign-in attempts are in progress; wait a minute and try again"}` (begin), `{"error":"too many sign-ins and approvals in a short time; wait a minute and try again"}` (approve) | the sign-in service's caps on pending ceremonies and on key uses (02) |

  - Approving an already approved, unexpired entry (with a new ceremony) succeeds again.
- The page script (`master/web/static/app.js:250-267`) calls `/api/ssh/approve/begin`, then
  `navigator.credentials.get` with the returned options, then `/api/ssh/approve`. It does not sign in.
  The approval page (`master/web/templates/ssh.html`) describes the window: it ends 10 minutes after the touch,
  does not slide, and covers only the same local user on the same device, target and login (§4.2.2).
- The coordinator records when a request was approved (`approvedAt`, `master/coord/ssh.go:639`); the window
  opened on it runs from that instant (§4.2.2).

**Interop note:** a `POST /api/ssh/approve` without `ceremony` (a client of the old one-step flow) is refused. A
third-party approval UI MUST use the two-step flow.

#### 4.2.2 Touch window

Source: `master/coord/ssh.go:34-44`, `master/coord/ssh.go:79-190`, `master/coord/ssh.go:289-319`,
`core/api/api.go:748-785`; client side `client/daemon/sshwindow.go`.

One touch covers later certificates for **the same login** (the same source node by node ID, the same target node
by node ID, the same `principal`) **for the holder of the window token** the touched certificate came with. The
requesting key, the options and whether policy grants forwarding are not part of it; neither is `requester`
(§4.2.3 binds the approval, and the token binds the window to whoever was handed it).

- **Opened** when a certificate is issued on an approved request (step 2 above), with the approver (user, key,
  auth class) of that touch: the coordinator draws a token of 32 random bytes, keeps its SHA-256 with
  `until = approved_at + 10 min` (the instant the touch was approved; `now` if that is unknown or in the future),
  and returns the token in that response's `window_token`. Each touch opens a window of its own; a source node
  has at most 16 open, and opening another ends the one that ends first.
- **Used** by an `ssh-cert` call that requires touch, carries no `approval` and carries the token in
  `window_token` (step 0), when the token's window is for exactly this source node, target node and principal.
  All checks before the touch step run first, on every call: the node certificate, the rate limit, the login
  name, the target, policy and the granted principals (§4.1). Using a window does **not** extend it, and the
  response to a windowed certificate carries no new token.
- **Ended** when `now ≥ until`: 10 minutes after the touch, however often it was used. It is also ended, at the
  next use, when the approving key is no longer an active, unflagged key of the source node's owner, that user
  is no longer active, the key is classical and the classical cutoff has passed, or (round-9) the hardware-key
  rule now refuses the key for its owner, because the rule was set to `enforce` or the owner became an admin
  or superadmin since the touch (`approverUsable`, §4.2 step 2). A window whose approver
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

**Client obligations** (`client/cmd/subspace/ssh.go:59-90`, `client/control/control.go:587-609`):

- A client MUST treat both 200 and 428 as a decoded `SSHCertResponse`.
- If `certificate` is empty, it MUST show `approve_url` to the user and re-POST the same request with
  `approval` = the returned `approval`. "The same request" includes the same `public_key` and the same
  `requester` (round-9, §4.2.3): a poll with another key or requester is answered with a new approval.
- `subspace ssh` polls every **2 s** and gives up after **3 min** (checked after each response). Any error, a 429
  included, ends the loop.
- A client SHOULD reuse the returned ID each time, because a new ID requires a new approval.
- A 428 can carry another ID than the one polled (the approval expired or was dropped, the coordinator
  restarted, or a daemon in between no longer passes the ID on, §6.2). The page of the earlier ID then approves
  nothing the client can collect: a client SHOULD show the new `approve_url`. Since round-9 `subspace ssh`
  prints, each time the ID changes, `"That request is no longer open. Approve this one instead:\n\n  <approve_url>\n\nWaiting...\n"`
  to stderr; before, it printed only the first URL and waited out its 3 minutes.
- `approve_url` and the target come from outside the terminal's trust: `subspace ssh` prints them
  with control and format characters escaped (`client/cmd/subspace/clean.go:22-28`).

#### 4.2.3 What an approval answers for: key and requester (round-9)

Source: `master/coord/ssh.go:64-77`, `master/coord/ssh.go:235-240`, `master/coord/ssh.go:300-306`,
`master/coord/ssh.go:320-359`, `core/api/api.go:758-768`; client side `client/daemon/sshwindow.go:92-191`;
tests `master/coord/sshrequester_test.go`, `client/daemon/sshwindow_test.go`.

An approval ID is part of the URL the client shows, so the local users of the source node can come to know
each other's. Since round-9 the ID alone collects nothing. With each pending approval the coordinator records:

- **the key**: the SHA-256 of the public key of the request that created the entry, taken over its one-line
  form `<type name> <base64(key blob)>` without comment (the form of §1.2). The hash never leaves the
  coordinator; what matters is that two requests match exactly when their keys are the same key;
- **the requester**: that request's `requester` string, empty when the field was absent.

A later request names the approval validly only if its `public_key` is the same key **and** its `requester` is
the same string (§4.2 step 1). Otherwise:

- it is handled as a request whose `approval` does not exist (§4.2 step 4): it gets 428 with a **new**
  approval, created for its own key and requester and counted against its own requester's bound;
- the approval it named is not consumed, changed or shown to exist: there is no status or text of its own for
  this case, and a coordinator MUST NOT add one. Its creator can still collect it, approved or not;
- nothing is issued, also when the named approval was already approved.

What did not change:

- The assertion that approves a request still commits to the approval ID, the source node ID, the target node
  ID and the principal (§4.2.1). The key and the requester are not part of the challenge and are not shown on
  the approval page.
- The touch window (§4.2.2) is opened by the request that collects the certificate and belongs to the holder
  of its token; it has no key and no requester.
- Requests that need no touch, and requests served from a window, are not affected by `requester`: the
  coordinator reads it only where it looks up or creates a pending approval. Its length is checked on every
  request (§4.1).

**Who sets `requester`.** The source node. The coordinator authenticates nodes, not their local users:
`requester` is the node's own word, and it keeps the local users of a node apart only as far as the node's
daemon is in charge of it. The upstream daemon discards whatever its socket caller put in `requester` and sets
`uid:<n>` from the socket's peer credentials, or leaves the field out when it can't read the caller's uid
(`SSHCertFor`, `client/daemon/sshwindow.go:160-165`; §6.2).

Requirements:

- A coordinator MUST accept a request without `requester`, MUST treat it as the empty requester, and MUST
  ignore the field for everything but pending approvals. It MUST NOT issue on an approval that is presented
  with another public key than the one it was created for, or with another `requester`.
- A client MUST send the same `public_key` in the request that gets a 428 and in every poll of that approval.
  (Every upstream `subspace ssh` does: it makes one key per run.) A client that makes a new key per attempt
  never collects a touched certificate from a round-9 coordinator.
- A client daemon that serves several local users MUST set `requester` itself, from something its callers
  cannot choose, MUST NOT pass on a value a caller supplied, and MUST use the same value for the same local
  user and different values for different ones. It MUST NOT pass an approval ID to the coordinator for another
  local user than the one the ID was returned to (§6.2). A client with one user MAY leave `requester` out.
- `requester` is at most 64 bytes; it is not a secret and it is not shown to anyone.

Mixed versions (see also §8.1):

- **Client without `requester`** (v0.6.0-next, `2b5e305`, third-party) **and a round-9 coordinator:** all of
  the node's requests are one requester, the empty one, with the bound of 16 that the node had before. The key
  binding applies to them all the same.
- **Round-9 client and an older coordinator:** the coordinator ignores the unknown field; an approval is valid
  for any request of the node with the same target and principal, as before. The daemon's own record of which
  local user an ID was given to (§6.2) still applies on the node.

---

### 4.3 `POST /api/v1/node/ssh-host-cert`

**Authentication:** the node certificate. The coordinator issues a host certificate for the caller's own sshd.

**Request: `SSHHostRequest`** (`core/api/api.go:787-790`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `public_key` | string | yes | Host public key line (`ssh-ed25519 AAAA… [comment]`) |

**Response: `SSHHostResponse`** (`core/api/api.go:792-803`)

| JSON | Type | Encoding | Meaning |
|---|---|---|---|
| `certificate` | string | always present | Host certificate line (§2.4, §3.2) |
| `user_ca` | string | always present | TrustedUserCAKeys line for the caller's tranche (§3.4) |
| `valid_before` | time | always present, RFC 3339 with nanoseconds | `now + 30 days` |
| `fqdn` | string | omitempty | The caller's FQDN, the name its user certificates are bound to (§3.1.1). The coordinator always sets it. |

A coordinator MUST return `fqdn`, as a lowercase DNS name (§5.4). A client MUST treat an absent, empty or
invalid `fqdn` as a failed request and MUST NOT configure an sshd without the binding (§5.4, §5.6).

**Statuses** (`master/coord/ssh.go:492-548`)

| Status | Body |
|---|---|
| 200 | `SSHHostResponse` |
| 400 | `{"error":"malformed request"}` or `{"error":"bad SSH host key"}` |
| 401 | `nodeAuth` errors (as in §4.1) |
| 403 | `{"error":"node is not active"}`: the node is missing or not `Active` (quarantined, disabled, key-expired; see `04`). There is no gate check here: a gate node gets host certificates |
| 409 | `{"error":"this node certificate is expired or superseded; renew the node certificate"}`: `nodeAuth`, as in §4.1. A node that was just renamed gets this until it has renewed (§3.6) |
| 409 | `{"error":"node identity changed; renew first"}` |
| 429 | `{"error":"too many requests; try again in <N>s"}`, header `Retry-After`: the node's limit (burst 10, then one per 10 min) or, from v0.5.22, its owner's (below) |
| 500 | `{"error":"tranche SSH CAs missing"}` or a signing error |

**Rate limits** (`master/coord/limits.go:59-66`, `master/coord/ssh.go:529-531`). Per **node**: 10 calls at once,
then one every 10 min; every call counts. Per **owner** (new in v0.5.22): the host certificates about to be
**issued** to all nodes of the calling node's owner together, 1000 at once, then one a minute. It is asked last,
so a request that gets another answer (400, 403, 409, 500) takes nothing from it. The reason is that of §4.1:
each is recorded in the journal (§4.4), and the record is never refused. A node needs a host certificate or two
in three weeks, and one more after a rename or with a new host key. The answer is that of the node's own limit, and
a client can't tell the two apart (nor need it): it SHOULD wait `Retry-After` before it asks again,
keeps the certificate it has if that is current, and goes on as after any failed fetch (§5.5; upstream tries again
with the backoff given there).

### 4.4 Issuance record (informative)

Both endpoints insert an `SSHLogRow` (kind `user` or `host`, node, target, principals as put in the certificate,
key ID, `touch`, `touch_window` (no touch for this certificate itself, an earlier one covered
it), issued, expires) (`master/db/db.go:298-312`, `master/coord/ssh.go:406-423`, `master/coord/ssh.go:545-546`).
The audit actor is the approver for a touched certificate and the requesting node for one a window covered, or
that needed no touch (§4.2.2).
The SSH log is a journal table, kept outside memory and snapshots (13). The per-user daily journal budget
(round-9, 13) does not count commits whose action begins with `ssh.` (`ssh.cert`, `ssh.host-cert`), also when
their actor is the user whose touch approved the certificate (`master/db/budget.go:33-46`): a certificate is
never left unrecorded, or refused, because its approver has used up a budget. The approval itself
(`auth.ssh-approve`) is counted (§4.2.1).

`recordSSH` (`master/coord/ssh.go:447-477`): when the store can't commit the record, the certificate is still issued (mesh SSH is how the hosts are repaired
while the store is down), the whole record is written to the process log at error level (`SSH CERTIFICATE
ISSUED WITHOUT A STORE RECORD: this line is its record`), and the coordinator reports itself unhealthy (problem
`ssh-log`) until it is restarted (13).

---

## 5. Managed sshd on the client

Source: `client/sshd/sshd.go`, `client/daemon/wiring.go:209-213`, `client/daemon/daemon.go:1011-1248`.

### 5.1 Wanted state (normative for interop)

The daemon runs its own OpenSSH `sshd` instance. The managed instance never touches the system sshd (the daemon
only keeps up a drop-in that `setup-host` wrote, §5.6.1). The instance is **on** when all of these hold:

- the node setting is on (`subspace ssh server on|off|unguarded`, persisted as `ssh_server_off`; the default is
  on),
- a network map exists and is not `quarantined`,
- `now < lease_expires`,
- the node has a mesh address,
- the datapath's guard that keeps the mesh address from answering on the machine's other interfaces is in place
  (`datapath.GuardErr`, `client/datapath/datapath.go:120-150`; 05), **on every OS** (since v0.5.14; Linux only
  before), unless the operator accepted an unguarded address (below). On Linux the guard is the datapath's
  nftables rule (or the kernel datapath's policy table); on macOS it is the datapath's pf anchor, and without it
  the kernel's own `check_interface`, which XNU skips while IP forwarding is on (Internet Sharing, Docker, a
  virtual machine's shared network), so a Mac whose pf anchor is missing and that forwards is unguarded
  (`client/datapath/darwin.go:169-219`). sshd listens on the mesh address and mesh policy is applied only to
  what arrives through the tunnel, so without the guard hosts on the machine's other networks would reach sshd
  past the policy. While the guard is missing the daemon does not start sshd, **stops one that runs**, logs
  `not starting the ssh server`, and `status` shows `ssh_server.state: "error"` with
  `error: "not started: <reason> (sudo subspace ssh server unguarded runs it anyway)"`
  (`client/daemon/daemon.go:1104-1161`, `client/daemon/daemon.go:1719-1722`). A guard that is lost or comes back
  while the daemon runs takes effect without a map change ("Following the guard", next).

**Following the guard (changed in v0.5.19).** The guard can go and come back at any time: another program flushes
the firewall's tables, reloads pf, or turns IP forwarding on or off. Until v0.5.18 the daemon asked for it every
5 s, on every OS. Now the datapath, which looks after its guard and puts it back, also says so when it finds it
otherwise than before (`GuardWatcher`, `client/datapath/datapath.go:152-167`), and the daemon reconciles at each such
word (`watchGuard`, `client/daemon/daemon.go:1065-1102`, started by `sshLoop` at
`client/daemon/daemon.go:1022`): sshd is stopped when the guard is lost and can't be put back, and started when it is
back. When the datapath looks *(informative; 05 §9, §9.1)*:

| Datapath | It looks at its guard |
|---|---|
| Linux, kernel and userspace | when the kernel announces a commit to the nftables ruleset, a change of an interface or a jump of the clock (at once, but after three looks within 3 s that found a change only when 3 s have passed since the first of them, and 3 s after the look before if only an interface changed; before v0.5.22 after one such look), and every 30 s besides. Every 3 s (250 ms on a node that serves as an exit through the userspace datapath) where the kernel can't announce one of these, and while a repair is owed (`client/datapath/tablewatch.go:11-38,49-69,126-164`, `client/datapath/kernel.go:316-329,556-563`, `client/datapath/exit.go:34-40`) |
| macOS | at the pf anchor every 10 s; while the anchor is not in place, also at the forwarding and `check_interface` switches every 5 s (`client/datapath/darwin_pf.go:48-55,350-384`) |
| one that can't tell (none of upstream's) | the daemon asks every 5 s (`guardPoll`, `client/daemon/daemon.go:1061-1063,1083-1099`) |

For a client that runs an sshd on the mesh address:

- It MUST stop that sshd when the guard is lost, without waiting for a map or another event, unless the operator
  accepted an unguarded address. Where nothing announces a loss it MUST look for itself, and SHOULD do so at least
  every 5 s.
- A word that the guard changed means "look now", no more. The reconcile MUST read the guard as it is at that
  moment, and the watcher MUST pass every word on. It MUST NOT drop one because the guard is, by the time the word
  is handled, as the watcher last knew it: another reconcile in between may have found the guard gone and stopped
  sshd, and without the word sshd would stay down although the guard is back.
- Where a status call or a reconcile reads the guard afresh, as on macOS, an answer that differs from the one
  before counts as a change and is announced as well, whoever asked (`noteGuardLocked`,
  `client/datapath/darwin.go:182-190`).

Tests: `client/daemon/sshloop_test.go:193-254`.

**Accepting an unguarded address (new in v0.5.14).** `subspace ssh server unguarded` (root; socket command
`sshserver` with `name: "unguarded"`, 12) sets `ssh_server_off = false` and `ssh_server_unguarded = true` in the
state, and the managed sshd then runs whatever the guard says; `subspace ssh server on` clears
`ssh_server_unguarded`, and so does `off` (`SetSSHServer`, `client/daemon/daemon.go:1232-1248`;
`client/state/state.go:43-49`). A re-enrollment drops it (`State.Reset` keeps only `ssh_server_off`,
`client/state/state.go:153-159`). The status `guard_error` still shows the guard.

A client on an OS that answers for an address on any interface (the weak host model), or that may forward,
MUST NOT run an sshd on the mesh address unless something keeps packets for that address that arrive outside
the tunnel away from it, or the operator explicitly accepted that.

The wanted state also carries the tranche and the node's own FQDN from the current map (`Self.Tranche`,
`Self.FQDN`; `client/daemon/daemon.go:1127-1133`, `client/sshd/sshd.go:66-73`).

The daemon reconciles when something changed (`client/daemon/daemon.go:1011-1059`): `SetSSHServer`, a network map
applied (`client/daemon/apply.go:609`), a wake from sleep or a change of network
(`client/daemon/netwatch.go:194`), the datapath's word that the guard changed (above), the managed sshd exiting
on its own (child-process mode), and the time the manager names for its next look (`Manager.Next`,
`client/sshd/sshd.go:161-193`): the end of a restart backoff, 7 days before the host certificate expires (never
sooner than 1 min ahead), 5 min while no sshd binary is found, 1 min while wanted but not running, and, under
systemd, 45 s after the unit was last asked about (§5.5); and the system sshd's next retry or renewal
(§5.6.1), a time already past counting as 1 min from now. The wait is clamped to between 1 s and 1 h
(`maintainMax`, `client/daemon/maintain.go:29`).

When the managed sshd's port changes, the daemon immediately re-syncs (`client/daemon/daemon.go:1149-1153`). The
client MUST report the listening port as `ssh_port` in `SyncRequest`, or 0 or omitted when sshd is not running
(`core/api/api.go:126-129`, `client/daemon/sync.go:233`). The coordinator:

- adds this port to any grant that covers tcp/22,
- publishes it as the peer's `ssh_port`,
- returns it in `SSHCertResponse.port`.

The coordinator keeps a reported `ssh_port` only if it is 22, 822 (the managed sshd's fallback port, §5.2) or at
least 1024; any other value is stored as 0, "no managed sshd" (`cleanSSHPort`, `master/coord/nodeapi.go:554-562`;
03). A client MUST NOT expect a managed sshd port below 1024 other than 22 and 822 to be published. A coordinator
MUST keep 22, 822 and ports ≥ 1024.

The client also sends `ssh_host_legacy: true` (`SyncRequest`, bool, omitempty, `core/api/api.go:141-146`)
on every sync while the `setup-host` drop-in for the system sshd exists and contains no
`AuthorizedPrincipalsCommand ` directive (`client/sshd/sshd.go:803-813`, `client/daemon/sync.go:233`). The
coordinator does not keep it (§3.1.1). A client MAY send it; a coordinator MUST NOT widen a certificate because
of it.

### 5.2 Binary and port selection

- **sshd binary:** the first regular, executable file among `/usr/sbin/sshd` and `/usr/local/sbin/sshd`. If
  neither exists, the state is `unavailable` with the error `OpenSSH sshd not found (install openssh-server)`
  (`client/sshd/sshd.go:48-61`). Until round-9 `/opt/homebrew/sbin/sshd` was a third candidate; it is no
  longer looked for, because the daemon runs the binary as root and looks only where root alone installs
  programs. The same list serves `setup-host` (§5.6). A client that runs an sshd as root SHOULD take it only
  from such a directory.
- **Port** (`client/sshd/sshd.go:625-651`): the daemon tries, in order, the previous port (if any), then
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
| `fqdn` | 0644 | `SSHHostResponse.fqdn + "\n"`. Always a valid name: an answer without one is not stored (§5.4) |
| `tranche` | 0644 | tranche name the certificate was fetched for, plus `"\n"` |
| `enrollment` | 0600 | New in round-9: the name of the enrollment under which the four files above (certificate, `user_ca.pub`, `fqdn`, `tranche`) were stored, plus `"\n"` (§5.8). Removed before those files are replaced and written after them |
| `sshd_config` | 0600 | see §5.4; rewritten on every start |
| `sshd.pid` | — | written by sshd |

All writes go to `<name>.tmp` and are then renamed (`client/sshd/sshd.go:819-843`).

### 5.4 `sshd_config` (exact, `client/sshd/sshd.go:663-727`)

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
  `client/sshd/sshd.go:678-680`; the manager never calls it that way.) A client MUST NOT run an sshd that trusts
  the tranche user CA without them: it would accept any certificate of the tranche for the login name.
- `<echo>` is the first of `/bin/echo`, `/usr/bin/echo` that is a regular file not writable by group or others
  (sshd requires a root-owned command path); if neither qualifies, `/bin/echo` (`client/sshd/sshd.go:701-714`).
  sshd runs the command without a shell, as `nobody`, and reads its output as the list of accepted principals;
  `%u` is the login name.
- The binding FQDN MUST be a lowercase DNS name: only `[a-z0-9.-]`, no leading, trailing or doubled dot, at most
  253 bytes (`client/sshd/sshd.go:783-794`). A host-certificate response whose `fqdn` fails this, an absent or
  empty one included, is treated as a failed fetch (`coordinator sent a bad host name "<fqdn>"`,
  `client/sshd/sshd.go:342-344`).
- The certificate and the user CA of the response MUST pass the checks of §5.6 step 2a, for the host key that
  was sent, before either is written where the sshd reads it (new in v0.5.21 for the managed sshd). A
  response that fails them is treated as a failed fetch too (`client/sshd/sshd.go:345-347`).
- With `ClientAliveInterval 30`, `ClientAliveCountMax 480` and `TCPKeepAlive yes`, sshd probes an
  idle client every 30 s and drops it after 480 unanswered probes (4 h) (`client/sshd/sshd.go:690-695`).

With the binding lines, OpenSSH accepts a user certificate for login `L` only if `L@<binding FQDN>` is one of its
principals. Together with `TrustedUserCAKeys` and the certificate's `source-address`, only certificates from the node's own
tranche user CA, issued for this node, and presented from the requesting node's mesh address can log in.

### 5.5 Lifecycle (informative)

- **Host certificate fetch:** the daemon fetches a host certificate (`ssh-host-cert`, 20 s timeout) when any of
  these holds (`client/sshd/sshd.go:336-375`):
  - the tranche changed,
  - the node's FQDN in the map differs from the one recorded at the last fetch (a rename or move),
  - fewer than **7 days** remain (`renewBefore`),
  - the certificate file is missing.

  A running sshd is restarted for the same reasons and when the mesh address changes
  (`client/sshd/sshd.go:256-258`). If the fetch fails (the coordinator can't be reached, answers an error, or
  sends a `fqdn`, a certificate or a user CA that §5.4 refuses), what happens depends on what the manager
  holds (`client/sshd/sshd.go:348-374`):
  - **Still current:** it is for the **same tranche and the same FQDN** as the map names, and its certificate
    has not ended. The daemon keeps serving with it. A running sshd on the same address is left alone (state
    `error`, `host certificate renewal (still serving the current one): <cause>`, retried with the backoff);
    one that is not running, or whose address changed, is started with the cached certificate, user CA and
    binding FQDN.
  - **Not current** (changed in round-9): the tranche or the FQDN differs, the certificate has ended, or
    nothing is held. The daemon **stops sshd**, removes the trust files (§5.8) and reports state `error` with
    `host certificate: <cause>`; sshd stays down until the coordinator has answered. This includes an sshd
    unit that an earlier daemon process left running. Before round-9 only the tranche was compared, so a
    renamed node whose fetch failed kept serving under the binding FQDN it had; and a failed fetch for
    another tranche returned the error without stopping an sshd that was running.

  The same stop and removal follow when the coordinator answered but the answer could not be stored. The
  restart backoff holds back restarts only: a running sshd whose tranche or FQDN is not the map's is taken
  through this at the next reconcile whatever the backoff (`client/sshd/sshd.go:265-270`), so it gets the new
  certificate and binding or is stopped. After a daemon restart the manager reloads the cached tranche, expiry
  and binding FQDN (`fqdn` file) from disk, if they were stored under the current enrollment (§5.8;
  `client/sshd/sshd.go:555-591`); a missing or invalid `fqdn` file leaves the recorded FQDN empty, which forces
  a fetch on the next start.
- **Cached files and re-enrollment** (changed in round-9, §5.8): the cached host certificate, `user_ca.pub`,
  `fqdn` and `tranche` are used only under the enrollment they were received in. `logout` removes
  `<StateDir>/sshd/` altogether, host key included (`client/daemon/daemon.go:1503-1507`). Files stored under
  another enrollment, or by a version that recorded none, are removed at the first start, and sshd waits for
  the coordinator's answer. Until round-9 nothing cleared these files, and a new enrollment with the same
  tranche name and FQDN went on presenting the cached host certificate and trusting the cached user CA until
  7 days before that certificate ended.
- **No start without a binding:** when there is no binding FQDN after that, sshd is not started and the state
  is `error` with `no host name to bind SSH certificates to (the coordinator has not answered yet); not starting
  sshd` (`client/sshd/sshd.go:377-382`); the start is retried with the backoff below. Since round-9 a cache
  without a usable `fqdn` file whose fetch failed is "not current" above and ends with `host certificate:
  <cause>` instead, so this message is left for a map that names no FQDN for the node while the cache has none
  either.
- **Startup checks:** before starting, the daemon runs `sshd -t -f <config>`. On Linux it creates `/run/sshd`
  (0755).
- **How sshd runs:**
  - Normally as a child: `sshd -D -e -f <config>`, with stderr logged. stderr is a
    plain pipe, read until the last process holding it closes it, and sshd's exit is awaited
    separately (`client/sshd/sshd.go:402-435`): session processes inherit that stderr and keep it
    open while their sessions last, so "stderr closed" does not mean "sshd exited", and a client that
    waits for it hangs while any session is open. This affects nodes whose daemon is not under systemd (macOS,
    and Linux run by hand); under systemd sshd runs as a separate unit. An exit the manager
    did not ask for is announced to the daemon, which reconciles at once (`Manager.Exited`,
    `client/sshd/sshd.go:149-159`, `client/sshd/sshd.go:425-435`) and restarts sshd after the backoff. **(v0.6.0)** On
    Linux the kernel sends this sshd SIGTERM when the daemon ends in any way, a crash or SIGKILL included
    (`client/sshd/child_linux.go:7-12`); it stops listening, and its open sessions stay. Before, it went on taking logins
    by rules nobody refreshed, and held the port against the next daemon's sshd. macOS has no such signal.
  - When the daemon itself runs under systemd (Linux with `INVOCATION_ID` set, `client/daemon/wiring.go:209-211`),
    as a transient unit instead: `systemctl reset-failed subspace-sshd`, then `systemd-run --unit=subspace-sshd
    --description="subspace mesh sshd" --collect --quiet --property=KillMode=process --property=Restart=no
    <sshd> -D -e -f <config>`. Stopping that unit leaves established sessions alone
    (`client/sshd/sshd.go:477-506`). `systemctl` and `systemd-run` are run by their path in
    the first of `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin` that has them, never looked up in `PATH`
    (`client/oshook/oshook.go:77-93`); `systemctl is-active --quiet subspace-sshd` is asked at most every
    **45 s** (`unitPoll`), not on every status call and reconcile, so a unit that died is noticed, and
    `ssh_port` withdrawn, up to 45 s later (`client/sshd/sshd.go:134-137`, `client/sshd/sshd.go:467-475`); and a
    unit left by an earlier daemon process is looked for once, at the first stop (`client/sshd/sshd.go:294-304`).
- **Restart backoff after a failure:** `min(2^min(n,6) × 5 s, 5 min)`. That is 10 s, 20 s, 40 s, 80 s, 160 s,
  then 300 s (`client/sshd/sshd.go:281-283`).
- **Stop:** SIGTERM, then SIGKILL after 5 s; open sessions are not ended and the daemon does not wait for them
  (see above). Under systemd: `systemctl stop subspace-sshd`
  (`client/sshd/sshd.go:294-319`).
- **Status `ssh_server.state`:** one of `off | running | starting | restarting | unavailable | error`
  (`client/sshd/sshd.go:75-82`, `client/sshd/sshd.go:195-214`, `client/daemon/daemon.go:1667-1675`,
  `client/daemon/daemon.go:1719-1734`).

### 5.6 `subspace ssh setup-host` (informative)

This command uses the **system** sshd instead of the managed one (`client/cmd/subspace/ssh.go:260-380`). It needs
root (the CLI checks, and the daemon's `sshhost` command is root-only, 12 §12.2.4), and it:

1. Reads `<host-key>.pub` (default `/etc/ssh/ssh_host_ed25519_key.pub`).
2. Asks the daemon (socket command `sshhost`, `key` = the line) to call `ssh-host-cert`.
2a. **(v0.5.18;** `client/sshd/system.go:44-73`, `client/cmd/subspace/ssh.go:285-287`**)** Checks the answer
   before anything is written: the certificate and the user CA must each be **one line** (no `\n` or
   `\r`; `malformed host certificate answer: more than one line`), the certificate must parse
   (`malformed host certificate answer: …`) as a **host** certificate (`… not a host certificate`) for
   the **host key that was sent** (`the host certificate answer is for another host key`), and the user
   CA must parse as a public key line (`malformed user CA answer: …`). Each failure ends the command
   with the text followed by `; nothing was written`. A second line in the CA file would be one more CA
   the sshd trusts. A client MUST make these checks before it writes a coordinator's answer where an sshd
   reads it: the system's sshd at setup, that sshd at every later change (§5.6.1), and a managed sshd of
   its own (§5.4). Upstream makes them in all three places from v0.5.21 on.
3. Writes `<host-key>-cert.pub` and `/etc/ssh/subspace_user_ca.pub`.
4. Requires the response's `fqdn` to be a valid lowercase DNS name (§5.4); an absent or
   empty one fails the command like an invalid one (`coordinator returned a bad host name "<fqdn>"`), after the
   certificate and CA files are written but before the drop-in is.
5. Writes `/etc/ssh/sshd_config.d/50-subspace.conf` (`client/sshd/sshd.go:799-801`) as rendered by
   `SystemDropInContent` (`client/sshd/system.go:32-42`), so that the daemon can read it back (§5.6.1): the
   marker line, then `SystemDirectives` (`client/sshd/sshd.go:729-740`) in order:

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
7. Checks what is in effect (`client/cmd/subspace/ssh.go:340-367`, `client/cmd/subspace/ssh.go:400-533`). sshd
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
   `passwd` sources other than local files (`sss`, `ldap`, …) (`client/cmd/subspace/ssh.go:345-357,442-494`).
8. Runs `systemctl reload sshd` (or `ssh`), with `systemctl` by its system path (§5.5), and prints `… Re-run
   before then to renew.` (`client/cmd/subspace/ssh.go:373`). That advice is stale: the daemon renews the host
   certificate itself (§5.6.1).
9. **(v0.5.18; with `--mesh-only` only;** `client/cmd/subspace/ssh.go:374-399`, `client/sshd/sshd.go:760-781`**)**
   Says where sshd stays reachable other than on the mesh. `--mesh-only` only *adds* a
   `ListenAddress`, and sshd adds up the `ListenAddress` lines of every file it reads. Each of these is
   a line `warning: …` on stderr; none fails the command:
   - `<sshd> -T` lists a `ListenAddress` that is not the mesh address: `sshd still listens on <addrs>
     besides the mesh address <mesh IP>: --mesh-only adds a ListenAddress and another sshd
     configuration file has its own, which stays in effect. Remove it there and re-run.` (If `sshd -T`
     can't be run: `could not check where sshd listens (…); --mesh-only may not have taken effect`.)
   - Linux, `systemctl is-active --quiet ssh.socket` or `sshd.socket` succeeds: sshd is socket-activated
     and listens where the socket unit says, not where `ListenAddress` does (`sshd is started by
     systemd's <unit>, which listens on the addresses in its own configuration … --mesh-only has not
     taken effect yet. …`, with what to do).
   - macOS, `launchctl print system/com.openssh.sshd` succeeds (Remote Login is on): launchd listens on
     every address and ignores `ListenAddress` (`macOS starts sshd (Remote Login) from launchd … Block
     its port outside the mesh with a firewall, or turn Remote Login off.`).

**Undone by `logout` and `uninstall`** (`removeHostSetup`, `client/cmd/subspace/hostclean.go:104-140`):
if `/etc/ssh/sshd_config.d/50-subspace.conf` begins with `# Managed by subspace`, it is removed together with the
absolute files its `HostCertificate` and `TrustedUserCAKeys` lines name, and the system sshd is reloaded; a
drop-in without that first line is left alone. The same step removes the mesh root `subspace trust install` put
in the system trust store (12). A re-enrollment without `logout` (including the automatic reset of a state
file of the network before the redesign, §8) leaves the drop-in in place. (The managed sshd's own files are
another matter: the daemon's `logout` removes them, and they are not used under another enrollment, §5.8.)

A drop-in without `AuthorizedPrincipalsCommand ` (written by a pre-v0.3.0 `setup-host`) makes the daemon report
`ssh_host_legacy` (§5.1) until `setup-host` is re-run. Such a system sshd accepts only plain-login
certificates, which the coordinator does not issue: mesh SSH logins to it fail until then (§3.1.1).

A third-party client that configures a system sshd for mesh logins MUST write the binding
(`AuthorizedPrincipalsCommand` printing `%u@<fqdn>`, with `AuthorizedPrincipalsFile none`) and SHOULD verify it
is in effect for every login, as above.

Note: there is no command that hardens an existing sshd beyond `setup-host`; `setup-host --mesh-only` is
what binds a system sshd to the mesh address, as far as that sshd's own configuration decides where it
listens (step 9 warns where it does not).

#### 5.6.1 Daemon upkeep of the system sshd (new in v0.5.13)

Source: `client/sshd/system.go`, `client/daemon/daemon.go:1163-1230`, `client/daemon/wiring.go:213`.

`setup-host` writes the node's FQDN and its tranche's user CA once. After a rename or a move to another tranche
the system sshd would go on accepting certificates for the old name from the old tranche's CA, which another node
can now hold; and host certificates last 30 days. The daemon therefore keeps the drop-in current (`SystemSync`,
Unix only, `client/sshd/system.go:140-168`). On every SSH reconcile (§5.1) that has a map with `Self.FQDN`, unless
it is waiting for a retry, it runs `Sync(fqdn, addr)` with a 30 s timeout, where `fqdn` is the map's `Self.FQDN`
and `addr` is the mesh address **configured on the interface** (not the map's, which may not be set)
(`client/daemon/daemon.go:1154-1160`, `client/daemon/daemon.go:1173-1179`):

1. **Read and parse** (`client/sshd/system.go:84-116`, `client/sshd/system.go:231-249`). Files are opened with
   `O_NOFOLLOW` and must be regular, owned by root and not group- or world-writable (at most 64 KiB read);
   directories written to must be root-owned and not group- or world-writable (`client/sshd/system.go:442-470`).
   A missing drop-in, or one that does not start with the marker line, has a line other than the five directives
   above and `ListenAddress`, has no `AuthorizedPrincipalsCommand … %u@<valid fqdn>`, or names a
   certificate or CA path that is not absolute and clean, is not managed: nothing is done.
2. **Current** when the drop-in's FQDN equals `fqdn` and the CA file reads non-empty
   (`client/sshd/system.go:250-256`): the host certificate is **renewed** if due, 7 days before it ends or at
   half its life if that is shorter (`hostCertDue`, `client/sshd/system.go:184-196`). The renewal asks
   `ssh-host-cert` for the key `<cert file minus -cert.pub>.pub` and keeps the answer only if its `fqdn` equals
   `fqdn`, it parses as a host certificate for the **same key**, and it ends **later** than the one in place;
   it then replaces the certificate, runs `sshd -t` (and puts the old one back if that fails) and reloads sshd.
   A failed renewal changes nothing (`client/sshd/system.go:346-412`).
3. **Otherwise refresh** (`client/sshd/system.go:257-332`): with `--mesh-only`, the `ListenAddress` becomes
   `addr`; if the host does not have that address, the drop-in is **not** rewritten and sshd not reloaded (an
   sshd told to listen on an address the host lacks exits at its reload), but the CA file is emptied. Otherwise
   the daemon fetches a host certificate for the host key, requires `fqdn` in the answer to equal the map's and
   the certificate and CA to pass the checks of §5.6 step 2a (all of them from v0.5.21 on;
   `client/sshd/system.go:301-310`), **empties the CA file first**, writes the certificate and the drop-in
   for `fqdn`, runs `sshd -t`, reloads sshd (`systemctl reload sshd`, else `ssh`), and only then writes the new
   user CA. Every write goes to a temporary file in the same directory, renamed over the target.
4. **On any failure of a refresh** the CA file is emptied (sshd reads it at each login, so it then trusts no
   subspace user CA), the drop-in is rewritten for `fqdn` where possible (put back if `sshd -t` refuses it), and
   sshd reloaded: result `SystemDisabled`. If even the CA file can't be emptied, the result is
   `SystemStillTrusted` (`client/sshd/system.go:122-138`, `client/sshd/system.go:276-293`).

The daemon retries a failure after **10 min** (`sysSSHRetryAfter`), by the clock, also while the managed sshd
is off, and logs it once per distinct error; `SystemStillTrusted` is logged at error level at every try, saying
that the old user CA is still trusted and an administrator must empty it and re-run `setup-host`
(`client/daemon/daemon.go:1163-1217`). The installed systemd unit makes `/etc/ssh` writable for this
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

**`subspace update` ends its own mesh ssh session** (`client/cmd/subspace/update.go:140-181`,
`client/cmd/subspace/evict.go:180-218`): the daemon restart that an update ends with cuts the connections into
the node, so when `update` runs inside an SSH session that came in over the mesh (found as above, among its own
ancestors) it prints the outcome, then `ending this ssh session: it came in over the mesh and doesn't survive the
daemon restart`, waits 300 ms and sends SIGTERM to that session's sshd processes (pinned). See
10 and 12 for the update flow.

### 5.8 The managed sshd's trust belongs to one enrollment (round-9)

Source: `client/sshd/sshd.go:89-98`, `client/sshd/sshd.go:508-591`, `client/daemon/sshcache.go`,
`client/daemon/wiring.go:212`, `client/daemon/daemon.go:1503-1507`; tests `client/sshd/trust_test.go`,
`client/daemon/sshcache_test.go`.

What the managed sshd trusts is the answer of one coordinator to one enrollment of the node: the host
certificate it presents, the tranche user CA in `user_ca.pub`, the FQDN it binds logins to, and the tranche.
Since round-9 the daemon uses it for that enrollment only, and gives it up rather than serve on a tranche or a
name the node no longer has.

**Enrollment name.** A string that differs between any two enrollments of the node, also two with the same
coordinator, tranche and node name. Upstream (`sshEnrollment`, `client/daemon/sshcache.go:16-33`) uses the
empty string when the node is not enrolled or has no node ID or no pinned root, and otherwise the lowercase
hex form (64 characters) of

```
SHA-256( for each of ( "subspace managed sshd cache v1", root CA, coordinator key, node ID ):
             uint64 big-endian length || bytes )
```

with the root CA and the coordinator key as the state file holds them (12). The node ID is new with every
enrollment, so the name is. The name never leaves the node; another client may form it in any way that has the
property above. The manager gets it when the daemon's session is built (`client/daemon/wiring.go:212`).

**Trust files** (`trustFiles`, `client/sshd/sshd.go:508-511`): `enrollment`, `user_ca.pub`,
`ssh_host_ed25519_key-cert.pub`, `fqdn`, `tranche` (§5.3). The host key, `sshd_config` and `sshd.pid` are not
among them.

1. **Storing** (`storeTrust`, `client/sshd/sshd.go:513-534`). On a good answer to `ssh-host-cert` the manager
   removes `enrollment`, writes the certificate, `user_ca.pub`, `fqdn` and `tranche`, and then writes
   `enrollment` (mode 0600, the name plus `"\n"`) if it has a name. Files left half replaced by a crash are
   therefore under no enrollment. If a step fails, sshd is stopped and the trust files are removed (§5.5).
2. **Loading** (`loadCachedCert`, `client/sshd/sshd.go:555-584`). When the manager holds nothing (a new
   daemon session), before it decides whether to fetch: the files are taken over only if the manager has a
   name, `enrollment` can be read, and its content with surrounding white space removed equals the name.
   Otherwise every trust file is removed (`forgetTrust`, `client/sshd/sshd.go:536-546`) and the manager holds
   nothing, so a host certificate is fetched, and if that fails sshd is stopped and not started ("Not
   current", §5.5). The end of the certificate, which decides when it is renewed and which status shows
   (`cert_until`, 12 §12.2.5), is its `valid_before`, or 253370764800 (the start of the year 9999) if that is
   later (v0.5.22; `certEnd`, `client/sshd/sshd.go:586-591`). No coordinator issues such a certificate; a client
   that reads one MUST NOT take a number too large for a date as one in the past.
3. **A tranche move or rename whose fetch fails:** sshd is stopped and the trust files removed (§5.5).
4. **Logout** (`Forget`, `client/sshd/sshd.go:548-553`; `client/daemon/daemon.go:1503-1507`). The daemon's
   `logout`, after it has stopped the session and with it the managed sshd, removes `<StateDir>/sshd/` and
   everything in it: host key, certificate, user CA, configuration. The next enrollment makes a new host key.
   A failure to remove is logged and the logout goes on.

An sshd that is still running reads `user_ca.pub` at each login; with the file gone it accepts no certificate.

What this means in practice:

- **First start after an update from a version before round-9** (v0.6.0-next, `2b5e305`): the cache has no
  `enrollment` file, so it is removed and a host certificate is fetched for the host key, which is kept. With
  the coordinator reachable that is one `ssh-host-cert` call and sshd runs again with a new certificate. With
  the coordinator **unreachable**, the managed sshd is not started, and under systemd the `subspace-sshd` unit
  that the daemon process before the update left running is stopped, until the coordinator answers: state
  `error`, `host certificate: <cause>`, retried with the backoff of §5.5 (10 s up to 300 s), `ssh_port`
  reported as 0 meanwhile (§5.1). Sessions already established are not ended (§5.5), but no new mesh login to
  the node succeeds.
- **Daemon restart under the same enrollment, both sides of it round-9 or later:** the cache is taken over
  as before. The coordinator is not needed until the cached certificate ends: a renewal that fails while the
  certificate is for the same tranche and FQDN and still valid keeps sshd serving (§5.5).
- **Damaged files (v0.6.0;** `client/sshd/sshd.go:555-605,817-843`**).** The cache counts only if certificate and user CA pass the
  checks an answer of the coordinator has to pass (§5.4), the certificate being for the host key in use; otherwise the
  coordinator is asked again. A host key file with no key in it, as a power cut could leave it, counts as none: a new key is
  made, and the coordinator signs a certificate for it. Before, sshd did not start until somebody removed the file.
  Each file is synced before it takes its name.
- **Another enrollment** (after `logout`, with another coordinator, or after the reset of a state file of
  the network before the redesign, §8): nothing of the earlier one is used. After `logout` the host key is new
  as well; after a reset without `logout` the host key stays and the trust files go at the first start.

Requirements:

- A client that caches what `ssh-host-cert` returned MUST NOT start or keep an sshd on a user CA, a host
  certificate or a binding FQDN that it received under another enrollment, and SHOULD remove them when the
  enrollment ends.
- A client whose map names another tranche or another FQDN for the node than its sshd is set up for MUST
  give the sshd the new user CA and binding or stop it; it MUST NOT leave it serving on the old ones because
  the coordinator could not be asked.
- A client MAY keep serving on a cached host certificate, user CA and binding while they are for the node's
  current enrollment, tranche and FQDN and the certificate has not ended.

---

## 6. Client `subspace ssh` flow

Source: `client/cmd/subspace/ssh.go:29-256`, `client/cmd/subspace/ssh.go:575-768`.

### 6.1 Command line

```
subspace ssh [options] [user@]node [options] [--] [command...]
```

- **Login:** taken from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`, and from `-l` at the end of a bundle of short options (`-vl USER`, `-vlUSER`). Two different values are
  an error. The default is the local username.
- **`--socket PATH`:** belongs to subspace. The default is `/var/run/subspace.sock`.
- **Other `-x` options:** passed to ssh. Options in `BbcDEeFIiJLlmOoPpQRSWw` take a value (`sshValueOpts`,
  `client/cmd/subspace/ssh.go:645`). A word is read as ssh's getopt reads it: a bundle
  of flags, then at most one option that takes a value, which is the rest of the word or else the next word
  (`-vp 2222`, `-vp2222`) (`client/cmd/subspace/ssh.go:708-743`).
- **Forwarding off by default:** `subspace ssh` passes, after the caller's options, `-o
  ForwardAgent=no -o ForwardX11=no -o ForwardX11Trusted=no -o ClearAllForwardings=yes -o
  GSSAPIDelegateCredentials=no -o Tunnel=no -o ControlPath=none`, each left out when the caller's own command line
  decides it (`-A`/`-a`, `-X`/`-x`/`-Y`, `-L`/`-R`/`-D`, `-K`/`-k`, `-w`, `-S`/`-M`, or the matching `-o`
  keywords, including `LocalForward`, `RemoteForward`, `DynamicForward`, `TunnelDevice`, `ControlMaster` and
  `ControlPersist`) (`sshSafeDefaults`, `client/cmd/subspace/ssh.go:582-643`). ssh keeps the first value it
  reads and reads the command line before any config file, so a `ForwardAgent yes` under `Host *` in the user's
  `ssh_config` does not hand a target the user's agent or display. Whether the certificate permits forwarding
  is unchanged (§3.1.3).
- **Fixed for every login:** the options about the key, the certificate, the target's host key and the login
  name (§6.2 step 5, up to `-l <login>`) come *before* the caller's options, so neither these nor an
  `ssh_config` file change them (a caller's `-i` only adds an identity).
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
   `Status` (the daemon does not fill it for this command) (`client/daemon/commands.go:96-102`,
   `client/daemon/daemon.go:1870-1883`).
   - **Window tokens** (`SSHCertFor`, `client/daemon/sshwindow.go:155-191`): the daemon discards
     any `window_token` a socket caller sends. For a request without `approval` from a caller whose uid it can
     read (`SO_PEERCRED`/`getpeereid`, 12 §12.2.4), it adds the token it holds for that uid, `target` (as given)
     and `principal`. A `window_token` in the coordinator's answer is kept under that uid, target and principal
     for 10 minutes (at most 64 tokens; the one ending first goes) and is removed from the answer passed back,
     so no CLI caller ever sees one. A token that came back without a certificate is dropped. A caller whose
     uid can't be read gets no window. `logout` forgets every token. Tokens are in memory only: a daemon restart
     loses them.
   - **Requester and approval IDs** (round-9; `client/daemon/sshwindow.go:92-181`): the daemon discards any
     `requester` a socket caller sends and sets `uid:<n>`, `<n>` the caller's uid in decimal, or sends none for
     a caller whose uid it can't read (§4.2.3). It also remembers which local user each approval ID was
     returned to: an ID that comes back without a certificate is recorded for the caller's uid (callers whose
     uid can't be read count as one user) for **5 min** (`sshPendingLife`; a poll that gets the same ID again
     does not extend it), at most **4** per uid (`maxSSHPendingPerUID`; a fifth replaces that uid's record
     that ends first). A request whose `approval` is not on record for the caller's uid is forwarded
     **without** it, so the coordinator answers it like a first request: from the caller's own window token if
     it has one, else with an approval of the caller's own. A record is dropped when its ID brings a
     certificate. `logout` forgets every record, and a daemon restart loses them: the CLI's next poll then
     comes back with a new ID.
   - The client returns errors from the coordinator as `coordinator: <msg> (HTTP <code>)`.
   - The first request carries no `approval`, so a login the touch window covers (§4.2.2) gets its certificate
     at once.
   - On a 428 it prints `"<target> requires a security-key touch (one also covers your own further logins as this user to this node for 10 minutes). Approve it here:\n\n  <approve_url>\n\nWaiting...\n"`
     to stderr once (target and URL escaped, §4.2). It then polls
     every 2 s for up to 3 min (§4.2), with the same key and the `approval` of the latest answer. When an
     answer carries another approval ID than the one last shown, it prints (round-9,
     `client/cmd/subspace/ssh.go:75-85`)
     `"That request is no longer open. Approve this one instead:\n\n  <approve_url>\n\nWaiting...\n"`.
3. It sends `status` and checks the coordinator-supplied parts of the ssh command line
   (`client/cmd/subspace/ssh.go:92-100`, `client/cmd/subspace/ssh.go:190-208`):
   - `address` MUST parse as an IP address with no zone, in canonical text form, else `coordinator returned a bad
     target address "<a>"`;
   - `fqdn` MUST be a lowercase DNS name as in §5.4, else `coordinator returned a bad target name "<f>"`;
   - `address` MUST equal the `mesh_ip` of a peer in the current map, else `target address <a> is not a mesh peer
     of this node (try again once the network map has the target)`.
4. From here on it catches SIGINT, SIGTERM, SIGHUP and SIGQUIT (each unless it was ignored when the command
   started, as under `nohup`; it then stays ignored, for ssh too) and passes them to ssh once that runs
   (step 6). It writes these files to a new temp directory `subspace-ssh-*`
   (`client/cmd/subspace/ssh.go:102-129`):
   - `id`: the private key, openssh-key-v1, 0600,
   - `id-cert.pub`: the certificate plus `\n`, 0600,
   - `known_hosts`: the `known_hosts` line plus `\n`, 0600.
5. It runs the system `ssh` (from `PATH`) as a child (`client/cmd/subspace/ssh.go:210-256`):

   ```
   ssh -i <dir>/id -o CertificateFile=<dir>/id-cert.pub -o IdentitiesOnly=yes
       -o AddKeysToAgent=no
       -o UserKnownHostsFile=<dir>/known_hosts -o GlobalKnownHostsFile=/dev/null
       -o KnownHostsCommand=none -o VerifyHostKeyDNS=no
       -o StrictHostKeyChecking=yes -o HostKeyAlias=<fqdn>
       -o UpdateHostKeys=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
       -l <login> [-p <port> if port != 0] <user ssh options...>
       [-o ForwardAgent=no -o ForwardX11=no … -o ControlPath=none, each unless the user's options set it (§6.1)]
       -o ServerAliveInterval=20 -o ServerAliveCountMax=90
       -- <address> [command...]
   ```

   - `KnownHostsCommand=none` and `VerifyHostKeyDNS=no` (new in v0.5.21) leave the `known_hosts` file of
     step 4 as the only source of host keys, whatever `ssh_config` names. OpenSSH knows `KnownHostsCommand`
     from 8.5 on; an older `ssh` refuses the option and doesn't connect.
   - `AddKeysToAgent=no` (new in v0.5.21) keeps the login key out of the user's ssh-agent, also where
     `ssh_config` says `AddKeysToAgent yes`.
   - The keepalive options come after the caller's options; ssh keeps the first value
     it sees for an option, so a caller's `-o ServerAliveInterval=…` or `-o ServerAliveCountMax=…` wins. With the
     defaults ssh probes every 20 s and gives up after 90 unanswered probes (30 min).
   - The address follows `--`, so nothing the coordinator returns can be read as an option.
6. A signal of step 4 that arrives meanwhile goes to ssh, and the CLI waits for ssh to end. It then deletes the
   temp directory, and with it the key, and ends as ssh did: with ssh's exit status, or, if a signal ended ssh,
   by that signal for SIGINT, SIGTERM and SIGHUP and with status 128 + its number for any other
   (`client/cmd/subspace/ssh.go:134-188`; changed in v0.5.21).

Requirements for a client that offers such a command, whether it starts OpenSSH or speaks SSH itself:

- It MUST accept the target only by a host certificate that verifies against the `known_hosts` line of the
  answer, for `fqdn` (§3.2, §3.4). It MUST NOT let another source of host keys (the user's or the system's
  `known_hosts` files, a `KnownHostsCommand`, SSHFP records in DNS) or a question to the user stand in for that. A
  client that starts OpenSSH 8.5 or later sets the options of step 5 for this; one that must work with an older
  OpenSSH can't pass `KnownHostsCommand` there and has no such command to turn off.
- It SHOULD use a new key for each login, keep that key out of every ssh-agent, and delete it when the login
  ends, a login that a signal ended included.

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

- spec §7 describes `subspace ssh`, the touch rules, the 10-minute window, the certificate binding, the built-in
  sshd, `setup-host` and `evict-ssh` as this chapter does, and names the coordinator `master`. In particular it
  says a touch is needed when "any matching rule has `require_touch`, or the target's tranche is exposed": in the
  code an exposed target tranche forces the touch for every source but a superadmin's own device, and policy
  cannot turn it off (`core/policy/policy.go:547-549`).
- spec §7 ("Superadmins (fixed rule)") and §3 ("Effective access") describe the superadmin rule as §4.1.1 does:
  a node in a level-0 tranche that is neither exposed nor a gate, every node, any login, no touch, forwarding
  allowed, still subject to the device's own `restrict_scope`. `docs/deploy-next.md` ("Devices") says the same.
- spec §7: "Gate nodes get no SSH certificates." The refusal covers user certificates (`ssh-cert`,
  `master/coord/ssh.go:258-264`); a gate node still gets a host certificate for its own sshd (§4.3).
- spec §7 says every subspace sshd accepts only `<login>@<its own FQDN>` through `AuthorizedPrincipalsCommand`,
  run as `nobody`, which is what the generated configuration does (§5.4). The command is an `echo` binary, at
  `/bin/echo` or `/usr/bin/echo` (`client/sshd/sshd.go:702`).
- spec §10 ("What a report may name") says a reported SSH port must be "22 or from 1024"; the coordinator also
  keeps 822, the managed sshd's fallback port, which §7 itself names (`master/coord/nodeapi.go:554-562`; §5.2).
- The comment on `datapath.Guarded` (`client/datapath/datapath.go:121-139`) gives the cause of a guard error on macOS
  rightly since v0.6.0: the pf anchor is not in place **and** the Mac forwards
  (`client/datapath/darwin.go:169-219`, §5.1). The `sshNeedsGuard` field comment
  (`client/daemon/daemon.go:352-354`) still says "(Linux …)"; it is set for every OS
  (`client/daemon/daemon.go:625`).
- (v0.5.18) spec §7 now says a certificate is issued only if "a rule whose ports include tcp/22" grants the
  login, that `setup-host` writes the answer "only as one host certificate line for this host's key and one
  user CA key line", and that `--mesh-only` warns about other `ListenAddress` lines and socket-activated
  sshd; spec §3 ("Storage") gives the two certificate limits (30 then one per 2 s per node; 1000 then one
  per 2 s per owner, "about 45 MiB of journal a day at most"); spec §3a has the 24 hours a freed name is
  held. All as §3.6, §4.1 and §5.6 have it.
- (v0.5.19) spec §7 now says of `subspace ssh` that "a refusal gives its reason only for a target the calling node
  may open some connection to; for every other node, one that may only open connections to the caller included,
  the answer is the one for a name that doesn't exist" (§4.1). Spec §10 says that an answer with a secret, the
  touch window's token among them, is never compressed ("Compression"; §4), and that the daemon learns of a lost
  guard from the datapath on every platform: sshd stops when the datapath "finds the guard gone and can't put it
  back", and starts when it is back ("Filter, guards and routes"; §5.1). The code does all three. The spec does
  not give the texts of the refusals, nor what a daemon does with a datapath that can't tell (it asks every 5 s).
- (v0.5.22) spec §3 ("Storage") gives the limits on host certificates as §4.3 has them (10 at once and then one every 10
  minutes for a node, 1000 at once and then one a minute for all nodes of one owner), and says that their records take
  about 1.5 MiB of the journal a day at most.
- (v0.5.21) spec §7 has a point of its own, "What a node takes from the master for its sshd", for the checks of
  §5.6 step 2a, "the built-in one or the system's, at setup and at every later change"; it takes the place of
  the words the entry for v0.5.18 quotes about `setup-host`. Of `subspace ssh` it says that the tranche's host
  CA is "the only source of host keys", that this "needs OpenSSH 8.5 or later on the calling node", that the
  key never goes into the user's ssh-agent, and which signals are passed on (§6.2). All as the code has it. The
  spec does not mention what a signer refuses (§3.3).
- `setup-host` still prints "Re-run before then to renew" (`client/cmd/subspace/ssh.go:373`); the daemon renews
  the host certificate (§5.6.1), as spec §10 ("The node daemon") says.
- `core/api/api.go:797-802` says an empty `fqdn` comes from "coordinators before v0.2.1", and
  `client/sshd/sshd.go:377-379` speaks of "a cached certificate from before v0.2.1". The first coordinator that
  sends `fqdn` is v0.3.0. Irrelevant on this network (v0.6.0-next and later), where every coordinator sends
  it.
- spec §7 (round-9) says of the touch approval what §4.2.3 does: it answers for the public key and the local
  user it was asked for, the daemon names that user and passes an ID on only for the user it was given to. It
  says "each local user has four pending approvals of their own on the master, and a fifth replaces that
  user's oldest, nobody else's"; the code also keeps 16 for requests that name no requester and bounds a node
  at 64 in all, past which the node's oldest goes whoever asked for it (`master/coord/ssh.go:40-53`,
  `master/coord/ssh.go:342-351`). The comment on `SSHCertRequest.Requester` (`core/api/api.go:758-763`) says
  one local user can "neither use nor push out another's", which holds below those 64.
- spec §7's list of what ends a touch window early (key removed or flagged, owner no longer active, classical
  key past the cutoff) leaves out the hardware-key rule, which spec §3a ("Key policy": "a touch window or an
  unredeemed approval made with a key that no longer signs its owner in is void") and the code include
  (`master/coord/ssh.go:98-120`).
- spec §7 ("Built-in mesh sshd") describes the cached trust as §5.8 does: reused after a daemon restart only
  under the enrollment it was received in, removed by `subspace logout` with the host key, dropped and fetched
  again when it is from another enrollment or from a version that recorded none, and sshd stopped when the
  tranche or name changes and the coordinator can't be asked.
- The comment in `startLocked` (`client/sshd/sshd.go:336-337`) still says a new certificate is fetched
  "unless the current one is for this tranche and not yet due"; the condition also compares the FQDN and
  looks for the certificate file (`client/sshd/sshd.go:338`).
- The comment on `handleSSHCert` (`master/coord/ssh.go:215-218`) calls touch the "default for exposed tranches",
  and so does the one in `core/policy/policy.go:548`; see the first item.

## 8. Compatibility with v0.5.14 and earlier (the network before the redesign)

The version numbers need a word. v0.5.14 was the last release of the network before the redesign (`next`).
Upstream went on numbering from there, so v0.5.15 and every later tag are versions of the redesigned network,
the one the v0.6.0-next contract described, and "v0.5.14 and earlier" below means the old network (what the
v0.6.0-next contract called v0.5.x).

v0.6.0 has **no compatibility with v0.5.14 and earlier**, and SSH has no version gate of its own. Concretely:

- **No node of v0.5.14 or earlier reaches the endpoints.** `ssh-cert` and `ssh-host-cert` are on the node API,
  which such a client can't use against a v0.6.0 coordinator: it pins an Ed25519 coordinator key where the
  coordinator now signs maps with an sx1 key (06 §2), expects the mesh TLS name `hyperspace.<mesh_domain>`
  where the coordinator presents `master.<mesh_domain>` (03), and enrolls with an ML-KEM-768 static key that the
  coordinator refuses (`bad static KEM public key`, 02). Such a node therefore gets no certificates, and its
  `subspace ssh` fails before any SSH.
- **Fresh SSH CAs.** A coordinator of the redesigned network creates new tranche CAs (§1.1). A certificate
  from a coordinator of v0.5.14 or earlier is refused by every sshd of the redesigned network (unknown CA), and
  vice versa; `known_hosts` lines for the old host CAs match nothing.
- **Leftovers on a node moved from the old network.** A v0.6.0 client resets a state file without
  `kem_key` (the old network's) on load and enrolls again (`client/state/state.go:120-128`). It does not
  remove a `setup-host` drop-in (§5.6); the managed sshd's cached files it no longer uses (changed in round-9):
  - the managed sshd's cached certificate, user CA, `fqdn` and `tranche` were stored under no enrollment, so
    they are removed at the first start and a host certificate is fetched from the new coordinator; the host
    key is kept (§5.8). (Until round-9 a node that came back with the same node name, tranche name and mesh
    domain kept presenting the old network's host certificate and trusting the old network's user CA until
    7 days before that certificate ended, and mesh SSH to it failed until then.);
  - a `setup-host` drop-in for the same FQDN counts as current (§5.6.1 step 2) and keeps the old user CA; its
    host certificate is replaced by one from the new host CA when due, the user CA is not. Re-run
    `sudo subspace ssh setup-host` on such a node. A drop-in for another FQDN is refreshed automatically.
- **Unchanged in form:** the certificate wire format (Ed25519 CAs, Ed25519 or ECDSA P-256 subjects), the
  profiles, the JSON of both endpoints, the 428 flow and window token, and the managed sshd's files and port
  rules are as in v0.5.12 apart from what this chapter marks as changed (the one addition to the JSON since is
  the optional request field `requester`, §4.1). For SSH alone, a client written to the
  v0.5.12 version of this chapter needs only the changes listed at the top.

Live version gates elsewhere (map caps, `v0.5.8` checks, 04 and 06) do not touch SSH: the coordinator reads no
client version for SSH (§3.1.1). The behaviors a contract for v0.5.12 or earlier described for older clients
(plain-login principals, token-less windows, the v0.5.11 port 822 gap) do not occur on this network.

### 8.1 Peers at v0.6.0-next or at `2b5e305`

Within the redesigned network SSH needs no version agreement: nothing in this chapter is negotiated, no
capability names it, and every change since v0.6.0-next is either an optional field, a rule the coordinator
applies by itself, or behavior of one node's daemon toward its own sshd. A v0.6.0 node and a node at
v0.6.0-next (`fded081`) or `2b5e305` log in to each other as before: the certificate profiles, the CAs, the
`known_hosts` and `user_ca` lines, the sshd configuration and the ports are the same.

| Pairing | What happens |
|---|---|
| Client at v0.6.0-next or `2b5e305`, coordinator round-9 or later | The client sends no `requester`: its requests are the empty requester, bounded at 16 pending approvals per node as before. Approvals are bound to the key: the upstream CLI of those versions polls with the key it asked with and is not affected; a client that changes key between the 428 and a poll gets a new approval each time (§4.2.3). A superadmin or admin whose key the hardware-key rule refuses under `enforce` cannot approve, whatever the client (§4.2.1). When an approval is replaced, the older CLI does not show the new URL and times out after 3 minutes (§4.2.2). |
| Client round-9 or later, coordinator at v0.6.0-next or `2b5e305` | The coordinator ignores `requester` (unknown JSON fields are ignored, §4). Approvals are bound to source, target and principal only and bounded at 16 per node; the node's daemon still passes an approval ID on only for the local user it was given to (§6.2). No hardware-key rule applies to approvals. |
| Target at v0.6.0-next or `2b5e305` (its managed sshd), any coordinator | Its sshd accepts the same certificates. It keeps its cached trust across a re-enrollment with the same tranche name and FQDN, and after a rename or a tranche move whose fetch fails its running sshd keeps serving with the user CA and binding it had (§5.5 says what round-9 does instead). |
| Node updated from v0.6.0-next or `2b5e305` to v0.5.15 or later | At the first start the managed sshd's cached trust is removed and fetched again; while the coordinator can't be reached the managed sshd does not run (§5.8). A node whose only sshd binary was `/opt/homebrew/sbin/sshd` reports `unavailable` (§5.2). A `setup-host` drop-in is untouched. |
| Renamed node (v0.5.15 coordinator and later; an admin's rename on any version) | §3.6. A client older than v0.5.15 has no `subspace rename`, but is renamed by its owner on the account page or by an admin all the same, and rebinds its sshd from the map. |
| Any client, coordinator at v0.5.18 or earlier | Asked for a target that may open connections to the caller but not the other way round, that coordinator answers 403 with a policy reason, where one at v0.5.19 or later answers 403 `no node "<target>" that this node can reach` (§4.1). Both are a refusal with a text to show, and no client acts on the difference. |
| Any node or coordinator at v0.5.19 or v0.5.20, the other side at v0.5.21 | Nothing differs between them. The checks and options new in v0.5.21 (§3.3, §5.4, §5.6.1, §6.2) are each side's own, and what a coordinator of an earlier version sends passes them. |
| Any node or coordinator at v0.5.22 or earlier, the other side at v0.6.0 | Nothing differs. |
| Any node or coordinator at v0.5.21 or earlier, the other side at v0.5.22 | Nothing differs in what is sent. A node may get the 429 of the owner's limit from `ssh-host-cert` (§4.3), in the form it knows. |

A coordinator of this contract MUST go on serving clients that send no `requester`. A client of this contract
MUST work with a coordinator that ignores it.

## 9. Open questions

- If a tranche's user CA exists but its host CA does not, `handleSSHCert` calls `.Public()` on a nil key
  (`master/coord/ssh.go:403-405`). This would panic. Both keys are created together, so it is not reachable in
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
- Round-9 settled what becomes of the managed sshd's cached files at a re-enrollment (§5.8). A `setup-host`
  drop-in still survives a re-enrollment without `logout` (§5.6, §8): for the same FQDN it counts as current
  (§5.6.1 step 2) and keeps the earlier user CA until `setup-host` is run again. Whether that is intended is
  not stated anywhere.
- `requester` is the source node's own statement; the coordinator cannot check it. It separates the local
  users of a node whose daemon sets it, and nothing more. The touch window has no requester: the token alone
  ties it to its holder (§4.2.2).
- A poll with the right requester but another key is answered with a new approval counted against the same
  requester, which at the bound of 4 replaces that requester's oldest, possibly the approval the poll named.
- When the user's daily journal budget for key uses is used up, `POST /api/ssh/approve` answers 400 with the
  store's own text (§4.2.1), while the node-rename calls of the same API answer the same refusal with 429
  `this account has made too many changes today; try again later` (`master/web/web.go:551-555`,
  `master/web/web.go:946-949`, `master/web/web.go:1157-1164`). The difference looks unintended; this was read
  from the code, not observed.
- A node updated from a version before round-9 while the coordinator can't be reached has no managed sshd
  until the coordinator answers (§5.8). Nothing keeps the earlier cache for that one start.
- The superadmin rule ignores `require_touch` and exposed targets entirely; no setting turns it off or narrows
  it (for example to certain logins).
