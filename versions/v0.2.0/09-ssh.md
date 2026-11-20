<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 09. Safe SSH: SSH CAs, certificates, managed sshd, touch approval

Release: **v0.2.0** (source snapshot commit `48b692a`). Paths cited as `path:LINE` are relative to the
snapshot root.

This document covers:

- the per-tranche SSH user and host CAs,
- the exact OpenSSH certificate profiles the coordinator issues,
- the two node endpoints `POST /api/v1/node/ssh-cert` and `POST /api/v1/node/ssh-host-cert`, including the
  HTTP 428 touch-approval flow,
- the daemon's managed `sshd`,
- the client `subspace ssh` flow and `subspace ssh setup-host`.

Related documents:

- How `tcp/22` grants map onto the managed sshd port, and how peers learn `ssh_port`: `04-netmap-and-policy.md`.
- The policy rules (`ssh_as`, `require_touch`): `04-netmap-and-policy.md`.
- Web sign-in and sessions: `02-enrollment-and-web.md`.
- The daemon socket framing: `12-local-interfaces.md`.

---

## 1. SSH certificate authorities

### 1.1 Inventory (normative)

Every tranche has **two** SSH CA keys, and both are **Ed25519**:

| Purpose string (key record) | Lookup kind | Signs |
|---|---|---|
| `ssh-user-ca` | `"user"` | user certificates for logins **to** nodes in this tranche |
| `ssh-host-ca` | `"host"` | host certificates for the sshd of nodes **in** this tranche |

Source: `server/ca/ca.go:45-46`, `server/ca/ca.go:354-360`.

- The coordinator MUST create both keys in the same store commit that creates the tranche, alongside the
  tranche's X.509 intermediate (`server/coord/coord.go:133-169`).
- The keys are sealed with the KEK like every other CA key (`server/ca/ca.go:98`, `server/ca/ca.go:326-332`); see
  `01-pki.md`.
- A coordinator MUST NOT share an SSH CA key between tranches. A certificate from one tranche's CA is useless on
  another tranche's nodes, because each node trusts only its own tranche's user CA (spec §3c, §7).
- The built-in relay tranche has **no** SSH CAs. It is created by `server/coord/relay.go:74`, not by `AddTranche`
  (`core/model/model.go:266-270`). See `08-relay-coordinator.md`.

### 1.2 CA key format

Only Ed25519 CA keys are supported, both for signing and for parsing (`core/sshcert/cert.go:7`,
`core/sshcert/cert.go:404-407`). A CA public key is rendered in the standard OpenSSH one-line form:

```
ssh-ed25519 <base64(key blob)>[ <comment>]
```

- The base64 is standard base64 with padding (`core/sshcert/key.go:28`, `core/sshcert/key.go:143-152`).
- The key blob is `string "ssh-ed25519" || string pk(32)`, using RFC 4251 `string` encoding (uint32 big-endian
  length, then bytes) (`core/sshcert/wire.go`).

---

## 2. Certificate wire format (normative)

Certificates are OpenSSH certificates as defined in OpenSSH `PROTOCOL.certkeys`. v0.2.0's encoder is
`core/sshcert/cert.go:192-302`.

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

| # | Field | Encoding | v0.2.0 value |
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

The signed message is the exact encoding of fields 1–13 (`core/sshcert/cert.go:192-228`).

### 2.3 Options and extensions

- Names are written in **ascending byte order**. Each name appears at most once.
- A flag option (empty value) is encoded with empty `data`.
- A non-empty value is encoded as `data = string(value)`, a nested string.

Source: `core/sshcert/cert.go:131-150`.

v0.2.0's parser is canonical and rejects:

- unsorted or duplicate names,
- an empty name,
- a nested empty value,
- trailing bytes,
- a nonce shorter than 16 bytes,
- an empty principal,
- a CA that is not Ed25519.

Source: `core/sshcert/cert.go:152-190`, `core/sshcert/cert.go:316-425`.

### 2.4 Text form

The `certificate` fields in the JSON responses below carry the one-line form:

```
<type name> <base64(blob)>
```

- The base64 is standard with padding.
- There is no comment and no trailing newline; the server applies `strings.TrimSpace` (`server/coord/ssh.go:192`,
  `server/coord/ssh.go:254`).
- Clients write the line plus `"\n"` to a `*-cert.pub` file.

---

## 3. Certificate profiles (normative)

### 3.1 User certificate (issued by `ssh-cert`)

Source: `server/coord/ssh.go:153-171`.

| Field | Value |
|---|---|
| CA | the **target** node's tranche `ssh-user-ca` |
| Subject key | the caller's ephemeral key from `public_key` |
| Type | 1 (user) |
| Serial | uniformly random uint64 |
| Key ID | `user=<owner username> node=<source node name> tranche=<target tranche name> target=<target node name> req=<reqID>` |
| Principals | exactly one: the requested `principal` |
| Valid after | `now − 60 s` (Unix seconds, truncated) |
| Valid before | `now + 300 s` (`SSHUserCertLifetime = 5 min`, `server/coord/ssh.go:29`) |
| Critical options | none |
| Extensions | `permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-pty`, `permit-user-rc`, all as flags with empty values (`core/sshcert/cert.go:104-114`) |
| Reserved | empty |

In the key ID:

- `<reqID>` is 12 random bytes, base64url without padding (16 chars).
- `<owner username>` is the source node's owner.
- The same `reqID` is the audit row ID (`server/coord/ssh.go:159`, `server/coord/ssh.go:189-190`).

Note: docs/spec.md §7 says the key ID records "user, node, tranche, credential and request ID". v0.2.0's key ID
also contains `target=`, and it does **not** contain the credential. The approving credential is recorded only in
the audit actor and on the source node row (`server/coord/ssh.go:180-188`).

### 3.2 Host certificate (issued by `ssh-host-cert`)

Source: `server/coord/ssh.go:237-243`.

| Field | Value |
|---|---|
| CA | the **caller's** tranche `ssh-host-ca` |
| Subject key | the caller's sshd host key from `public_key` |
| Type | 2 (host) |
| Serial | random uint64 |
| Key ID | `host=<fqdn>` |
| Principals | `[<fqdn>, <mesh IPv4 text form>]`, in that order |
| Valid after | `now − 60 s` |
| Valid before | `now + 30 days` (`SSHHostCertLifetime = 720 h`, `server/coord/ssh.go:30`) |
| Critical options | none (signing refuses critical options on host certificates, `core/sshcert/cert.go:257-259`) |
| Extensions | none |

`<fqdn>` is `<node name>.<tranche name>.<mesh_domain>` (`server/coord/netmap.go:29-31`).

**Interop note:** `subspace ssh` connects to the mesh IP with `HostKeyAlias=<fqdn>`, so OpenSSH checks the host
certificate's principals against the FQDN. A host certificate MUST therefore list the FQDN as a principal.

### 3.3 Signing preconditions

Any signer of either certificate type MUST refuse to sign a certificate that has:

- no principals (OpenSSH reads an empty list as "any principal"),
- an empty principal,
- `ValidAfter ≥ ValidBefore`,
- a type other than 1 or 2.

Source: `core/sshcert/cert.go:239-274`.

### 3.4 Companion lines

| Line | Format | Source |
|---|---|---|
| known_hosts CA line (`known_hosts` in the `ssh-cert` response) | `@cert-authority *.<target tranche>.<mesh_domain>,<target mesh IPv4> ssh-ed25519 <base64>` (no comment) | `server/coord/ssh.go:173-175`, `core/sshcert/privkey.go:166-175` |
| TrustedUserCAKeys line (`user_ca` in the `ssh-host-cert` response) | `ssh-ed25519 <base64> subspace <tranche name> user CA` | `server/coord/ssh.go:249`, `core/sshcert/privkey.go:179-181` |

Example:

```
@cert-authority *.cloud.mesh.example.net,10.97.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... subspace cloud user CA
```

### 3.5 Verification semantics (informative)

`Certificate.Verify` (`core/sshcert/cert.go:427-478`) mirrors OpenSSH: a certificate is valid when
`ValidAfter ≤ now < ValidBefore`. It rejects:

- a certificate whose principal is not an exact match,
- unknown critical options (it knows only `force-command`, `source-address` and `verify-required`),
- critical options on a host certificate,
- a certificate signed by its own subject key.

At login time, OpenSSH `sshd` does the actual check.

---

## 4. Endpoints

Both endpoints are on the coordinator's node API and use the common rules in `03-node-api.md`:

- mTLS with the node certificate,
- JSON bodies of at most 1 MiB,
- unknown fields ignored (`encoding/json` without `DisallowUnknownFields`),
- errors returned as `{"error":"<text>"}`.

Source: `server/coord/nodeapi.go:24-56`, `server/coord/nodeapi.go:113-138`.

### 4.1 `POST /api/v1/node/ssh-cert`

**Authentication:** the node certificate (`nodeAuth`). The caller is the **source** node.

**Request: `SSHCertRequest`** (`core/api/api.go:400-406`)

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `target` | string | yes | Target node: the node name, the FQDN, or the mesh IPv4 in text form. Matching is case-insensitive and one trailing `.` is removed. |
| `principal` | string | yes | Login name to certify |
| `public_key` | string | yes | Ephemeral public key as one authorized_keys line (`ssh-ed25519 AAAA… [comment]`). Ed25519 or P-256. |
| `approval` | string | omitempty | Approval ID from an earlier 428 response |

Target resolution (`server/coord/ssh.go:66-76`):

- The coordinator scans **all** nodes in store order and picks the first node where any of these holds:
  - `name == target`,
  - `fqdn == target`,
  - `mesh_ip4 == target`.
- Node names are globally unique (`server/db/db.go:246-247`).

**Response: `SSHCertResponse`** (`core/api/api.go:408-418`)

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

The `port` value comes from the coordinator's **in-memory** sync state for the target (`server/coord/ssh.go:194-196`).
After a coordinator restart it is 0 until the target syncs again.

**Processing order** (`server/coord/ssh.go:82-198`):

1. The coordinator checks that the caller's certificate identity strictly matches the store.
2. It parses the body and the `public_key`.
3. It runs policy checks: the source node exists, the target is found, and `SSHPrincipals(src, dst)` succeeds. That
   check requires the flow `src → dst tcp/22` to be allowed and at least one `ssh_as` grant (`core/policy/policy.go:293-321`).
4. It checks that `principal` is in the granted list.
5. If touch is required: it handles the approval (§4.2).
6. It signs and audits, and returns 200.

The policy checks are re-run on **every** call, including each poll of a pending approval.

**Statuses**

| Status | Body | When |
|---|---|---|
| 200 | `SSHCertResponse` with `certificate`, `known_hosts`, `fqdn`, `address`, `valid_before`, and `port` if known | issued |
| 400 | `{"error":"malformed request"}` | body is not JSON for the struct |
| 400 | `{"error":"bad SSH public key"}` | `public_key` unparseable or unsupported type |
| 401 | `{"error":"node certificate required"}`, `"node certificate not valid"` or `"node certificate revoked or node deleted"` | `nodeAuth` |
| 403 | `{"error":"node not found"}` | source row vanished |
| 403 | `{"error":"no node \"<target>\" (or you may not see it)"}` | target not found |
| 403 | `{"error":"<policy reason>"}` | flow check for tcp/22 denied (the text comes from the policy engine) |
| 403 | `{"error":"no policy rule grants an SSH principal on this node"}` | no `ssh_as` grant |
| 403 | `{"error":"you may log in to <target node name> as <p1>, <p2> only"}` | principal not granted (list sorted) |
| 409 | `{"error":"node identity changed; renew first"}` | owner or tranche in the certificate ≠ store (`strict` false) |
| 428 | `{"approve_url":"<origin>/ssh-approve?id=<id>","approval":"<id>"}` | touch required and not yet approved |
| 500 | `{"error":"no SSH user CA for the target tranche"}` or a signing error | |

Example 200:

```json
{"certificate":"ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t...",
 "known_hosts":"@cert-authority *.cloud.mesh.example.net,10.97.0.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...",
 "fqdn":"vps.cloud.mesh.example.net","address":"10.97.0.7","port":41822,
 "valid_before":"2026-11-20T09:15:03.123456789Z"}
```

`<origin>` is `https://<control_host>`.

### 4.2 Touch approval (HTTP 428 flow) (normative)

Touch is required when either of these holds (`core/policy/policy.go:296-321`):

- any matching policy rule with `ssh_as` has `require_touch`,
- the **target's tranche is `exposed`** (this is always the case for `exposed` tranches).

Coordinator state is an **in-memory** map, `approval id → {src node, dst node, principal, owner user, expires,
approved, approvedBy}` (`server/coord/ssh.go:42-52`). A coordinator restart drops all pending approvals.

| Constant | Value |
|---|---|
| `sshTouchTTL` | 3 min from creation (`server/coord/ssh.go:31`) |
| Approval ID | 12 random bytes, base64url without padding (16 chars) (`server/coord/ssh.go:54-58`) |

Coordinator behavior on an `ssh-cert` call when touch is required (`server/coord/ssh.go:125-152`):

1. The ID in `approval` is **valid** if all of these hold:
   - it exists,
   - its src, dst and principal equal this request's,
   - `now < expires`.
2. If it is valid **and approved**: the coordinator deletes it (single use) and issues the certificate. The audit
   actor is the approving user's session (user, credential, auth class). If the approver has a credential ID, the
   coordinator also sets the source node's `LastCredentialID` and `LastCredentialAt` (`server/coord/ssh.go:180-188`).
3. If it is valid but **not approved**: the coordinator returns 428 with the **same** ID.
4. If it is invalid, missing or expired: the coordinator first purges every expired entry, then creates a fresh
   entry with a new ID, `expires = now + 3 min`, and owner = the source node's owner. It returns 428 with the new ID.

Approval (web, `server/web/web.go:582-616`, `server/coord/ssh.go:257-295`):

- `GET /ssh-approve?id=<id>`:
  - Without a web session: 303 to `/?next=` + url.QueryEscape(`/ssh-approve?id=<id>`).
  - With a session: it looks up the entry. The entry must exist, have owner == session user, not be expired and not
    be already approved. If so, it renders the approval page (source name, target name, principal, expiry), 200.
    Otherwise it renders the error page with 404.
- `POST /api/ssh/approve` with body `{"id":"<id>"}`:
  - It goes through the web API wrapper: `Origin` MUST equal the coordinator origin and `Content-Type` MUST be
    `application/json`, else 403. See `02-enrollment-and-web.md`.
  - It requires a session that is **fresh**, meaning issued ≤ `StepUpWindow` = 5 min ago
    (`server/auth/auth.go:32`, `server/auth/auth.go:546`).
  - Responses:

    | Status | Body | When |
    |---|---|---|
    | 200 | `{"ok":true}` | approved |
    | 401 | `{"error":"not signed in"}` | no web session |
    | 400 | `{"error":"malformed JSON"}` | body is not JSON |
    | 401 | `{"error":"please sign in again with your security key to continue"}` | session not fresh (checked before the ID) |
    | 400 | `{"error":"unknown or expired SSH approval"}` | unknown or expired entry, or owner ≠ user |

  - Approving an already approved, unexpired entry succeeds again.
- The page script (`server/web/static/app.js:212-226`) gets the fresh session by running a full WebAuthn sign-in
  (`/api/login/begin` → `navigator.credentials.get` → `/api/login/finish`) and then calling `/api/ssh/approve`.
  This is how the "hardware key touch" is enforced. After the classical sunset, the sign-in itself must be PQ (spec §3b).

**Client obligations** (`client/cmd/subspace/ssh.go:54-79`, `client/control/control.go:178-199`):

- A client MUST treat both 200 and 428 as a decoded `SSHCertResponse`.
- If `certificate` is empty, it MUST show `approve_url` to the user and re-POST the same request with
  `approval` = the returned `approval`.
- v0.2.0 polls every **2 s** and gives up after **3 min** (checked after each response).
- A client SHOULD reuse the returned ID each time, because a new ID requires a new approval.

---

### 4.3 `POST /api/v1/node/ssh-host-cert`

**Authentication:** the node certificate. The coordinator issues a host certificate for the caller's own sshd.

**Request: `SSHHostRequest`**

| JSON | Type | Req. | Meaning |
|---|---|---|---|
| `public_key` | string | yes | Host public key line (`ssh-ed25519 AAAA… [comment]`) |

**Response: `SSHHostResponse`** (`core/api/api.go:425-430`). These fields have no omitempty.

| JSON | Type | Meaning |
|---|---|---|
| `certificate` | string | Host certificate line (§2.4, §3.2) |
| `user_ca` | string | TrustedUserCAKeys line for the caller's tranche (§3.4) |
| `valid_before` | time (RFC 3339 with nanoseconds) | `now + 30 days` |

**Statuses** (`server/coord/ssh.go:202-255`)

| Status | Body |
|---|---|
| 200 | `SSHHostResponse` |
| 400 | `{"error":"malformed request"}` or `{"error":"bad SSH host key"}` |
| 401 | `nodeAuth` errors (as in §4.1) |
| 403 | `{"error":"node is not active"}`: the node is missing or not `Active` (quarantined, disabled, key-expired; see `04`) |
| 409 | `{"error":"node identity changed; renew first"}` |
| 500 | `{"error":"tranche SSH CAs missing"}` or a signing error |

**Audit (informative):** both endpoints insert an `SSHLogRow` (kind `user` or `host`, node, target, principals, key
ID, touch flag, issued, expires) (`server/coord/ssh.go:189-190`, `server/coord/ssh.go:250-253`).

---

## 5. Managed sshd on the client

Source: `client/sshd/sshd.go`, `client/daemon/daemon.go:225-233`, `client/daemon/daemon.go:584-626`.

### 5.1 Wanted state (normative for interop)

The daemon runs its own OpenSSH `sshd` instance. It never edits the system sshd. The instance is **on** when all
of these hold:

- the node setting is on (`subspace ssh server on|off`, persisted as `SSHServerOff`; the default is on),
- a network map exists and is not `quarantined`,
- `now < lease_expires`,
- the node has a mesh address.

The daemon reconciles every **1 min**. It also reconciles at once on a poke, which `SetSSHServer` sends
(`client/daemon/daemon.go:584-626`).

When the managed sshd's port changes, the daemon immediately re-syncs. The client MUST report the listening port
as `ssh_port` in `SyncRequest`, or 0 or omitted when sshd is not running (`core/api/api.go:106-109`,
`client/daemon/daemon.go:321`). The coordinator:

- adds this port to any grant that covers tcp/22,
- publishes it as the peer's `ssh_port`,
- returns it in `SSHCertResponse.port`.

See `04-netmap-and-policy.md`.

### 5.2 Binary and port selection

- **sshd binary:** the first regular, executable file among `/usr/sbin/sshd`, `/usr/local/sbin/sshd` and
  `/opt/homebrew/sbin/sshd`. If none exists, the state is `unavailable` (`client/sshd/sshd.go:45-56`).
- **Port** (`client/sshd/sshd.go:408-426`): the daemon tries, in order, the previous port (if any), then
  `41822 … 41837` (`DefaultPort = 41822`, `portTries = 16`). It takes the first port that can be bound on
  `<mesh addr>:<port>` with TCP. If none can, it fails with `no free port in 41822-41837 on <addr>`.

### 5.3 Files (`<StateDir>/sshd/`, directory mode 0700)

| File | Mode | Content |
|---|---|---|
| `ssh_host_ed25519_key` | 0600 | Ed25519 host key, unencrypted `openssh-key-v1` PEM (`OPENSSH PRIVATE KEY`), comment `subspace-managed-sshd`. Created once and reused. |
| `ssh_host_ed25519_key.pub` | 0644 | `ssh-ed25519 <b64> subspace-managed-sshd\n` |
| `ssh_host_ed25519_key-cert.pub` | 0644 | `SSHHostResponse.certificate + "\n"` |
| `user_ca.pub` | 0644 | `SSHHostResponse.user_ca + "\n"` |
| `tranche` | 0644 | tranche name the certificate was fetched for, plus `"\n"` |
| `sshd_config` | 0600 | see §5.4; rewritten on every start |
| `sshd.pid` | — | written by sshd |

All writes go to `<name>.tmp` and are then renamed (`client/sshd/sshd.go:463-470`).

### 5.4 `sshd_config` (exact, `client/sshd/sshd.go:435-459`)

```
# Managed by the subspace daemon and rewritten on every start.
# This is not the system sshd: it listens only on the mesh address.
ListenAddress <mesh addr>:<port>
HostKey <dir>/ssh_host_ed25519_key
HostCertificate <dir>/ssh_host_ed25519_key-cert.pub
TrustedUserCAKeys <dir>/user_ca.pub
AuthorizedKeysFile none
AuthorizedPrincipalsFile none
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
UsePAM yes
PidFile <dir>/sshd.pid
LoginGraceTime 30
MaxAuthTries 3
Subsystem sftp internal-sftp
```

`ListenAddress` uses `net.JoinHostPort`, so an IPv6 mesh address would be bracketed.

With `AuthorizedPrincipalsFile none`, OpenSSH accepts a user certificate only if the **login name is one of its
principals**. Together with `TrustedUserCAKeys`, this means only certificates from the node's own tranche user CA,
with principal == login, can log in.

### 5.5 Lifecycle (informative)

- **Host certificate fetch:** the daemon fetches a host certificate when any of these holds:
  - the tranche changed,
  - fewer than **7 days** remain (`renewBefore`),
  - the certificate file is missing.

  The fetch has a 20 s timeout. If it fails, the daemon keeps serving with the cached certificate while it is
  still valid for the same tranche (`client/sshd/sshd.go:247-276`). After a daemon restart it reloads the cached
  tranche and expiry from disk.
- **Startup checks:** before starting, the daemon runs `sshd -t -f <config>`. On Linux it creates `/run/sshd`
  (0755).
- **How sshd runs:**
  - Normally as a child: `sshd -D -e -f <config>`, with stderr logged.
  - When the daemon itself runs under systemd (Linux with `INVOCATION_ID` set), as a transient unit instead:
    `systemd-run --unit=subspace-sshd --description="subspace mesh sshd" --collect --quiet
    --property=KillMode=process --property=Restart=no <sshd> -D -e -f <config>`. Stopping that unit leaves
    established sessions alone (`client/sshd/sshd.go:338-364`).
- **Restart backoff after a failure:** `min(2^min(n,6) × 5 s, 5 min)`. That is 10 s, 20 s, 40 s, 80 s, 160 s,
  then 300 s (`client/sshd/sshd.go:197-199`).
- **Stop:** SIGTERM, then SIGKILL after 5 s. Under systemd: `systemctl stop subspace-sshd`.
- **Status `ssh_server.state`:** one of `off | running | starting | restarting | unavailable | error`
  (`client/sshd/sshd.go:69-134`, `client/daemon/daemon.go:884-897`).

### 5.6 `subspace ssh setup-host` (informative)

This command uses the **system** sshd instead of the managed one (`client/cmd/subspace/ssh.go:132-189`). It needs
root, and it:

1. Reads `<host-key>.pub` (default `/etc/ssh/ssh_host_ed25519_key.pub`).
2. Asks the daemon (socket command `sshhost`, `key` = the line) to call `ssh-host-cert`.
3. Writes `<host-key>-cert.pub` and `/etc/ssh/subspace_user_ca.pub`.
4. Writes `/etc/ssh/sshd_config.d/50-subspace.conf` containing `HostCertificate`, `TrustedUserCAKeys` and, with
   `--mesh-only`, `ListenAddress <mesh IP>`.
5. Validates with `sshd -t`, removing the drop-in on failure.
6. Runs `systemctl reload sshd` (or `ssh`).

There is no automatic renewal: the user must re-run it within 30 days.

Note: docs/spec.md §7 mentions `subspace ssh harden`. v0.2.0 has no such command; `setup-host --mesh-only` is
the nearest equivalent.

---

## 6. Client `subspace ssh` flow

Source: `client/cmd/subspace/ssh.go:24-130`, `client/cmd/subspace/ssh.go:231-339`.

### 6.1 Command line

```
subspace ssh [options] [user@]node [options] [--] [command...]
```

- **Login:** taken from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`. Two different values are
  an error. The default is the local username.
- **`--socket PATH`:** belongs to subspace. The default is `/var/run/subspace.sock`.
- **Other `-x` options:** passed to ssh before the address. Options in `BbcDEeFIiJLlmOoPpQRSWw` consume the next
  argument (`client/cmd/subspace/ssh.go:241`).
- **Remote command:** the first non-option after the node, or everything after `--`.
- **Subcommands:** `subspace ssh server on|off|status` and `subspace ssh setup-host`.

### 6.2 Steps

1. The client generates a fresh **Ed25519** key in memory. Its public line has the comment `subspace-ephemeral`.
2. It calls the daemon over the local socket with
   `{"cmd":"sshcert","ssh":{"target":…,"principal":…,"public_key":…[,"approval":…]}}`. The daemon forwards the
   request to `POST /api/v1/node/ssh-cert` with a 20 s timeout and returns
   `{"status":{…},"ssh":<SSHCertResponse>}` or `{"status":{…},"error":"…"}`, where `status` is the Go zero
   `Status` (the daemon does not fill it for this command) (`client/daemon/socket.go:83-92`,
   `client/daemon/daemon.go:1019-1028`).
   - The client returns errors from the coordinator as `coordinator: <msg> (HTTP <code>)`.
   - On a 428 it prints `"<target> requires a security-key touch for each login. Approve it here:\n\n  <approve_url>\n\nWaiting...\n"`
     to stderr once. It then polls every 2 s for up to 3 min (§4.2).
3. It writes these files to a new temp directory `subspace-ssh-*`:
   - `id`: the private key, openssh-key-v1, 0600,
   - `id-cert.pub`: the certificate plus `\n`, 0600,
   - `known_hosts`: the `known_hosts` line plus `\n`, 0600.
4. It runs the system `ssh` (from `PATH`) as a child:

   ```
   ssh -i <dir>/id -o CertificateFile=<dir>/id-cert.pub -o IdentitiesOnly=yes
       -o UserKnownHostsFile=<dir>/known_hosts -o GlobalKnownHostsFile=/dev/null
       -o StrictHostKeyChecking=yes -o HostKeyAlias=<fqdn>
       -o UpdateHostKeys=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
       -l <login> [-p <port> if port != 0] <user ssh options...> <address> [command...]
   ```

5. It deletes the temp directory and exits with ssh's exit status.

Interop consequences:

- The target MUST present a host certificate signed by its tranche host CA, with the FQDN as a principal.
  `known_hosts` matches because the FQDN is under `*.<tranche>.<mesh_domain>`.
- The target sshd MUST trust that tranche's user CA, with principal == login.

---

## 7. Docs vs. code

- spec §7: the key ID includes "credential". v0.2.0 omits it and adds `target=` (§3.1).
- spec §7: `subspace ssh harden`. In v0.2.0 this is `setup-host --mesh-only` (§5.6).
- spec §7: touch is "the default for `exposed` tranches". In v0.2.0 the target tranche being exposed **forces**
  touch, and policy cannot turn it off (`core/policy/policy.go:313-315`).

## 8. Open questions

- If a tranche's user CA exists but its host CA does not, `handleSSHCert` calls `.Public()` on a nil key
  (`server/coord/ssh.go:173-175`). This would panic. Both keys are created together, so it is not reachable in
  practice.
- The SSH CA key rotation procedure is not in v0.2.0 code; there is no rotation command for SSH CAs.
