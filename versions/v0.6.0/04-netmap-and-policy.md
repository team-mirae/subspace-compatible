<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 04 — Network maps, policy and enforcement

Release: **v0.6.0** (upstream commit `3724ec6`, tag `v0.6.0`, branch `main`). Copyright (c) 2026,
Mirae Research.

This document specifies:

- **Part A (coordinator):** the policy model and the exact algorithm by which the
  coordinator (`master`) builds each node's `NetMap` — peer visibility, the downhill flow
  rule, pinholes and routes, owner scope, node restriction, the superadmin SSH rule,
  `may_open`, `ports`, inbound rules (including the SSH port mapping), exit nodes and their
  clients, DNS records and search domains, endpoint candidates (including relay-observed
  mappings), revoked serials, quarantine, relays and tickets, what a reply-only peer's entry
  carries, peer capabilities, what a rename changes in maps, and when the clock alone makes
  new maps.
- **Part B (wire):** the `NetMap` JSON schema.
- **Part C (client):** exactly how a client applies a map — which maps it accepts (the sx1
  signature), which addresses in a map it refuses, which WireGuard peers it configures
  (including what the chosen exit node is given, and what becomes of internet traffic while
  that exit is unavailable), endpoint choice, the inbound packet filter
  (stateful semantics on both datapaths, destination check, revocation of established flows,
  the exit node's forwarding), failing closed, the mesh DNS stub and OS DNS installation.

Transport, signing, versions and leases of maps are in [03-node-api.md](03-node-api.md) §5–§6.
WireGuard details, and the exit node datapath, are in [05-datapath.md](05-datapath.md)
(exit nodes: 05 §12); the crypto suite and the key exchange (keyx) in
[06-suite-and-keyx.md](06-suite-and-keyx.md); relay use, tickets and path selection in
[07-relay-protocol.md](07-relay-protocol.md).

**Changes since v0.6.0-next in this chapter.** The map's schema and its signature are
unchanged; one capability name is new. Each item says where it came in: *round-9* (the
untagged commits between `2b5e305` and v0.5.15, which ran on the coordinator, relay and gate
hosts before any client release carried them), *v0.5.15* or *v0.5.16*.

- **Coordinator.** `Peer.caps` may carry `pq-resp-tag`, on the peer's own report only
  (*round-9*; §5.5, §6.1, §8.3). A mesh address a node was deleted from or moved away from is
  given to no other node for 24 h (*round-9*; §1). A node may be renamed by itself or by its
  owner, not only by an admin; what a rename changes in maps is in §7.7 (*v0.5.15*). A new
  node can't take the name of a top-level domain (*round-9*; 02), which several names of the
  worked examples are (§9).
- **Client, exit nodes** (*round-9*). The chosen exit peer is given IPv4 without the mesh
  ranges and without the ranges no exit forwards to, never `0.0.0.0/0` (§12.1, §12.8), and
  the userspace device takes a packet from a peer only if that peer is the longest-prefix
  match for its source (§13.1). A chosen exit **holds** the node's internet traffic while the
  exit is unavailable, unless it was chosen with `--fallback`; a choice is taken only for an
  exit the current map has; logging out forgets it (§12.7, §12.9). An exit forwards nothing
  to its own host's addresses, nothing that carries IP options, and nothing while its host's
  forwarding table is not in place (§13.4). (Since `2b5e305`: `0.0.0.0/0` never reached a
  kernel-datapath peer or a route; that stands.)
- **Client, filter** (*round-9*). Only packets from the node's own mesh address go into the
  tunnel; a flow is kept only toward an address a peer holds or carries; flows peers opened,
  flows opened to peers and flows opened beyond a peer have separate budgets (§13.2, §13.5).
- **Client, mesh DNS** (*round-9*). No service name is answered under a node named like a
  top-level domain where the system has the search domains; a forwarded answer is read within
  bounds (names of at most 255 bytes, at most 512 records) or not passed on; while internet
  traffic is held to an exit the stub takes all of the system's queries and asks only
  resolvers that are reached through the tunnel (§14.1, §14.2, §14.5).
- **Client, wire forms.** The key exchange with a response tag is used with exactly the peers
  whose `caps` list `pq-resp-tag` (*round-9*; §12.2, 06). Punch calls go only to a peer whose
  `client_version` is placed at v0.5.16 or later (a release, or from *v0.5.17* a build after
  one, 00 §9.2), and the addresses a caller lists are held to
  the map's mesh ranges (*v0.5.16*; §12.10, 07 §10.2). A candidate on a point-to-point subnet
  of this node is tried before one on a shared subnet (*v0.5.16*; §12.4).
- Already in the draft of this contract at `2b5e305`: the reserved labels of the domain check
  are `_midway` and `midway` in place of `_zp` and `zeropoint` (§14.2), and the worked
  examples of §9 call the gate nodes `mw`, `mw2`, `mw3` as upstream's policy tests do.

Citations are `path:LINE` relative to commit `3724ec6` (tag `v0.6.0`). Conventions (JSON
encodings, RFC 2119) are as in 03 §1. v0.6.0 has no compatibility with v0.5.14 and earlier
(03 §9): where this chapter mentions one of those releases it is to explain a version gate
that is still live code.

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). The map, its schema,
what the coordinator builds and how a client applies it are unchanged, and so is what a filter admits.

- **Coordinator.** Whole maps to one owner's nodes go out in turn once there have been many ([03 §3.1](03-node-api.md)).
- **Client, filter.** Userspace: which flow gives way in a full share changed, ended connections first (§13.2). Kernel:
  a connection the rules cut goes on when they allow it again, and one whose address passed to another peer is cut
  (§13.3).
- **Client, exit nodes.** An exit forwards an ICMP error of a client only about a packet that client was sent (§13.4).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4).

- **Wire.** No field of the map changed, and neither did its signature. `peers[].client_version` is in an
  entry only when what the peer reported has the form of a build's version; any other value is left out
  (§5 step 5, §8.3).
- **Coordinator.** Moving a node to another tranche is checked for the records its name would hide there,
  as taking a name is (§5.1). A rename by a node or its owner is refused while the certificates it
  revokes could not be issued again (§7.7).
- **Client, exit nodes.** On Linux, traffic held to an exit stays held while the daemon starts again
  (§12.9). An exit bounds how fast each client opens connections, and says so where its kernel can't
  (§13.4).
- **Client, filter.** The userspace filter drops the first fragment of a packet too (§13.2). The kernel
  datapath's table lets no TCP packet but a SYN begin a connection toward a peer, keeps its count of each
  source's connections when it is replaced, and after a gap the client forgets what the kernel took up
  meanwhile (§13.3).
- **Client, mesh DNS.** Each resolver is asked under an id made for that query (§14.1, §14.3).

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). The map,
its schema, what the coordinator builds and how a client applies it are unchanged. On an exit node
the host's table bounds the connections of each client and keeps the node's own UDP ports from them
(§13.4; 05 §12.3). The times in the messages between nodes follow the coordinator's clock ([03
§5.10](03-node-api.md)); a map's lease and the order of maps do not (§10).

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). The map, its schema and what the coordinator builds
are unchanged. Client, §10.2: a pin store that is full never forgets the pin of a node id that is in the map being
taken.

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`, 112 commits, 14 of them merges;
README §4).

- **Wire.** No field of the map changed, and neither did its signature. `Peer.caps` has two new names,
  `pq-sealed-frames` and `pq-wg-port`, each only on the peer's own word (§5.5, §8.3). A map may
  travel as the difference from one the client holds: what is accepted and applied is the same
  signed payload (§10; 03 §5.8).
- **Coordinator.** Static KEM keys go by hash also to a node that holds a map this coordinator has
  no record of: which keys it has is then worked out, or guessed (§5.3). A commit has a node's map
  built again only if it can show in that map (§7.6). A node can't take a name that would hide an
  operator's DNS record behind its short name (§5.1, §7.7). The rules, the port sets and the order of
  everything in a map are as they were (§2.3).
- **Client.** Which peers get sealed key-exchange frames, and the exchange on WireGuard's own path,
  follows `caps` (§12.2; 06 §6.4, §7.11–§7.13). The Linux guard refuses packets to the mesh address
  before the host's address translation, so a published container port is covered as well, and the
  packet-filter tables are looked at when the kernel says they changed (§13.1, §13.3; 05 §9.1). On
  Linux the userspace datapath reads what waits in the TUN as one batch (§13.2). The stub reads names
  as bytes: no two names are folded into one (§14.1).
- **Made exact, not changed:** what the key pins do in the corner cases (§10.2), and what a client
  that can't hold traffic to its exit says (§12.9).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits; README §4).

- **Wire.** One new optional field in a peer entry, `call_mapped_only` (§5 step 5, §8.3): the
  coordinator sets it for a gate host that may only answer the node, and the client then lists
  only its relay-observed mappings in punch calls to that peer (§12.10). Nothing else in the
  schema or the signature changed.
- **Coordinator.** A public endpoint a node reports is passed to its peers only where the
  node's syncs come from, or once a peer confirms it (§6.3). A rule's `ssh_as` grants logins only
  if the rule's ports reach tcp/22, and a policy being set must say so (§2.2). A waiting sync is
  answered only for a change that can show in its node's map (§7.6; 03 §5.4). The name a rename or
  a deletion freed is kept from other owners' nodes for 24 h (§7.7; 00 §5.2).
- **Client.** A peer's keys are pinned by node id: a map is taken **without** a peer whose
  WireGuard or static KEM key is not the one its node id was first seen with (new §10.2). The
  chosen exit is kept by node id (§12.7). While an exit carries the node's traffic, a packet
  filter table, not routes alone, holds public traffic to the tunnel (§12.9; 05 §12.2). The kernel
  datapath's table cuts flushed connections in the forward chain too and cuts again after the
  table was gone (§13.3). An exit node drops what conntrack calls invalid and, where it turned
  forwarding on itself, forwards nothing between the host's other interfaces (§13.4; 05 §12.3). The stub
  answers an IPv4-mapped address as an A record (§14.1).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits; README §4). `Peer.caps` and the client's version fallback and punch-call rule take a build version as its release (§5.5, §12.2, §12.10). Lease ages: §12.6 and [06 §7.1](06-suite-and-keyx.md).

---

# Part A — Coordinator

## 1. Inputs

A map is built from one consistent read of the store plus a copy of the in-memory live
state of every node. That read is decoded once per (store sequence, live-state
generation) and shared by every map built while both stand (`meshView`,
`master/coord/mesh.go:22-487`; inputs at `master/coord/maprows.go:17-63`,
`master/coord/coord.go:148-172,812-821`). Which maps a change has built again is in §7.6.

| Input | Content (store tables; see 13 for full schemas) |
|---|---|
| Tranches | `id, name, level (0–1000, 0 = most trusted), exposed, routable, gate, relay, subnet4, subnet6, last_ip4` |
| Users | `id, username, status (active \| suspended), roles` (exactly one of `superadmin`, `admin`, `user`, `service`; §2.1) |
| Nodes | `id, owner_user_id, tranche_id, name, mesh_ip4, mesh_ip6, wg_pubkey, mlkem_static_pubkey` (the 1701-byte sx1 keyx key, `model.KEMPublicKeySize`), `node_cert_serial, node_cert_not_after, prev_cert_serial, prev_cert_not_after, node_certs[], service_certs[], revoked_certs[], restrict_scope, exit_users[]` (§2.9), `key_expires_at, status (active \| disabled \| quarantined)`, `held_ip4[]` (addresses the node gave up in a move; read by address allocation only, below) |
| Groups | `id, name, members[] (user ids)` |
| Policy | one row: `rules[]` (§2) |
| Pinholes | `from_node_id \| from_tranche_id, to_node_id, ports[], expires_at` |
| Routes | `gate_node_id \| gate_tranche_id, target_node_id, target_port, status (active \| disabled), review_at` |
| Relays | `node_id, priority, endpoints[], serves[], status` |
| Retired certificates | `serial, not_after` of certificates of deleted nodes (§4) |
| DNS records, DNS settings | operator-defined records (§5.1) and the fallback resolvers (`dns_upstreams`) |
| Deployment | `mesh_domain`, `mesh_cidr` (sent as `mesh_ranges`, §3) |
| Live state | per node, from its last sync (03 §5.3): `endpoints, public, wg_port, pq_port, ssh_port, observed, mapped, nat, client_version, instance`, and which of `pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` its `caps` list (§5.5) |
| Now | coordinator clock, UTC |

`node_certs[]`, `service_certs[]` and `revoked_certs[]` are lists of `{serial (hex), not_after}`
(`core/model/model.go:359-457,466-470`); they feed `revoked_serials` only (§4). `held_ip4[]` is
a list of `{ip, until}` (`core/model/model.go:418-464`) and enters no map.

`mesh_ip6` and `subnet6` are still never assigned upstream (no code path sets them except
clearing `mesh_ip6` on tranche moves, `master/hostctl/commands.go:498`); every IPv6 field
below is therefore absent in practice but MUST be handled as specified if present.

**Addresses out of use (*round-9*).** The coordinator hands out a tranche's IPv4 addresses
round robin from the last one handed out (`last_ip4`), and skips an address that a node was
deleted from, or moved away from to another tranche (`master node demote`), for **24 h**
(`AddrHold`, one map lease, `api.NetMapLeaseValid`): for that long a peer may go on using a map
that still gives the address to the old node, and may hold flows, rules or `known_hosts` lines
for it, which the next node must not inherit. A moved node's row keeps the address it left in
`held_ip4` with `until = now + 24 h` (entries past their time are dropped at the node's next
move); a deleted node's tombstone keeps the node's address and its unexpired `held_ip4`
entries until the tombstone ends (deletion + 24 h). When only such addresses are left in the
tranche, the allocation (an enrollment, a `node demote`) is refused, not served from them:
`tranche "<name>" has no free addresses: <n> given up in the last 24h0m0s are kept out of use
(the first until <RFC 3339 time, UTC>); wait, or use a tranche with room`
(`master/coord/coord.go:493-595`, `master/coord/netmap.go:658-673`,
`master/hostctl/commands.go:487-498`; the store's rows are in 13). A compatible coordinator
SHOULD keep a freed address out of use for at least one map lease. (Until `2b5e305` the round
robin alone kept a freed address unused, until the subnet wrapped.)

## 2. Policy model

### 2.1 Definitions (`core/policy/policy.go:167-235`)

- **Active(n)** ⇔ `n.status == "active"` ∧ `now < n.key_expires_at` ∧ the owner user exists
  ∧ `owner.status == "active"`. (Quarantined, disabled, owner-suspended, owner-missing and
  key-expired nodes are all *not active*.)
- **IsRelay(n)** ⇔ n's tranche exists and has `relay = true`. Relays are never mesh peers:
  no flow, pinhole or route involves them.
- **Role(u)**: every user has exactly one role, `roles[0]` of the stored list, one of
  `superadmin`, `admin`, `user`, `service` (`core/model/model.go:31-53,74-95`; the admin rules
  per role are in `master/identity/identity.go`, 13). `member` no longer exists. Policy rules
  name users and groups, never roles; roles enter map computation in exactly two places: a
  superadmin's own devices reach every node's SSH (§2.7), and a `service` account's nodes may
  not use an exit node (§2.9). Service accounts never sign in.

### 2.2 Rules (`core/policy/policy.go:31-137`)

Stored form (JSON, field names exact):

| JSON | Type | Meaning |
|---|---|---|
| `from` | string | subject: `"*"`, `"user:<user id>"`, `"group:<group id>"` |
| `to` | string | target: `"*"`, `"self"`, `"user:<id>"`, `"group:<id>"`, `"node:<id>"`, `"tranche:<id>"` |
| `ports` | []PortRange | non-empty; each `{proto: "tcp"\|"udp", from ≥ 1, to ≥ from}` |
| `ssh_as` | []string, omitempty | SSH principals (09). Each must be a POSIX login name: 1–32 characters of `A-Z a-z 0-9 . _ -`, not starting with `-`; a policy with any other value is refused (`core/policy/policy.go:77-81`, `core/validate/validate.go:96-113`) |
| `require_touch` | bool, omitempty | SSH touch requirement (09) |
| `ssh_forwarding` | bool, omitempty | SSH certificates for this rule's `ssh_as` principals carry agent, X11 and port forwarding (09). Validation rejects `ssh_forwarding: true` without `ssh_as` (`core/policy/policy.go:74-76`). |

`ssh_forwarding` affects SSH certificate issuance only; it never enters map computation.

**`ssh_as` needs tcp/22 in the same rule (v0.5.18; `core/policy/policy.go:91-112,527-547`).** A rule
*covers SSH* when one of its `ports` is `tcp` with `from ≤ 22 ≤ to`. Only such a rule grants its
`ssh_as` logins and its `ssh_forwarding` ([09 §4.1](09-ssh.md)); before, a rule with `ssh_as` and,
say, only `tcp/443` granted the logins as soon as any other rule opened tcp/22 between the two
nodes. A policy **being set** with `ssh_as` or `ssh_forwarding` on a rule that does not cover SSH
is refused (`rule <n>: ssh_as and ssh_forwarding need tcp/22 in the rule's ports`,
`Policy.CheckNew`; 13 §13.6.6). A policy **stored** before this check still loads (only `Validate`
is applied to it): such a rule's logins count for nothing, its `require_touch` still counts, and
`master serve` logs a warning at start (13 §13.5). The coordinator MUST NOT issue an SSH
certificate for a principal that only rules not covering SSH name.

The default policy (created at init) is one rule: `{"from":"*","to":"self","ports":[{"proto":"tcp","from":1,"to":65535},{"proto":"udp","from":1,"to":65535}]}`
— every user reaches all of their own nodes on all ports (`core/policy/policy.go:54-60`).
Admins edit a *named* form (`user:alice`, `tcp/22`, `udp/53-54`, `tcp/*`, `*`, plus the
same `ssh_as`, `require_touch`, `ssh_forwarding` fields) that the coordinator resolves to ids
(`master/coord/policynames.go`; see 13). Rules are evaluated as a set: order does not matter,
grants are unioned.

**Subject match** `subjectMatches(ref, userID)` (`core/policy/policy.go:246-256`):
`"*"` → true; `"user:X"` → `X == userID`; `"group:G"` → the first group in the group list
with id `G` contains `userID`; anything else → false.

**Target match** `targetMatches(ref, src, dst)` (`core/policy/policy.go:258-274`):

| ref | true when |
|---|---|
| `*` | always |
| `self` | `dst.owner == src.owner` |
| `user:X` | `dst.owner == X` |
| `group:G` | `dst.owner` is a member of group G |
| `node:X` | `dst.id == X` |
| `tranche:X` | `dst.tranche_id == X` |
| other | false |

### 2.3 Port sets (`core/policy/ports.go`)

A *PortSet* is, for each protocol, a sorted list of disjoint, non-adjacent inclusive ranges
(`core/policy/ports.go:13-20`; kept as one list since v0.5.19, which changes nothing a map shows:
the same ranges, merged the same way, in the same order).

- `Add(r…)`: insert, sort by protocol and `from`, and merge any range whose
  `from ≤ previous.to + 1` within the protocol (so adjacent ranges merge: `5-9` ∪ `10-11` = `5-11`;
  `1-65534` ∪ `65535` = `1-65535`; `core/policy/ports.go:22-57`).
- `Union(p, q)`, `Intersect(p, q)` (per protocol, pairwise `[max(from), min(to)]` when
  non-empty, then normalized), `Empty`, `Contains(proto, port)`.
- `Ranges()`: protocols in lexicographic order (`"tcp"` before `"udp"`), then ranges in
  ascending order. **An empty set yields no ranges** (Go nil slice;
  `core/policy/ports.go:59-96`).

Vectors (`core/policy/policy_test.go:320-336`): `{tcp 10, tcp 11, tcp 5-9, udp 53}` →
`[tcp 5-11, udp 53-53]`; that ∩ `{tcp 8-100}` → `[tcp 8-11]`.

### 2.4 Tranche ceiling (`core/policy/policy.go:276-327`)

`ceilingOpen(src, dst)`, with `S` = src's tranche, `D` = dst's tranche:

1. S or D missing → closed.
2. `S == D` and `S.gate` → closed (gate nodes never talk to each other).
3. `S.gate` → closed, **whatever the levels**: a second gate tranche, or any tranche with a
   higher level number than the gate tranche, is not downhill from a gate (midway) host.
4. `S == D` → open.
5. `S.level < D.level` → open (more trusted may open to less trusted).
6. otherwise → closed. This includes **two different tranches with equal level**, in both
   directions.

### 2.5 Exceptions (`core/policy/policy.go:329-355`)

For a pair (src, dst):

- **pinhole ports** = ∪ `p.ports` over pinholes with `p.to_node_id == dst.id` ∧
  `now < p.expires_at` ∧ (`p.from_node_id == src.id` ∨
  (`p.from_tranche_id ≠ ""` ∧ `p.from_tranche_id == src.tranche_id`)). The set is empty when
  src's tranche is a gate tranche: the store refuses a pinhole that
  starts there (`master/db/db.go:1315`), and one that exists anyway MUST NOT count.
- **route ports** = ∪ `{tcp r.target_port}` over routes with `r.target_node_id == dst.id` ∧
  `r.status == "active"` ∧ `now < r.review_at` ∧ (`r.gate_node_id == src.id` ∨
  (`r.gate_tranche_id ≠ ""` ∧ `r.gate_tranche_id == src.tranche_id`)). Routes are always
  TCP. The set is empty unless src's tranche is a gate tranche: a route is a grant to a gate
  (midway) host and counts only while its gate node is in a gate tranche.

Together with §2.4 step 3: nothing but an active route opens a connection out of a gate
tranche (finding #55).

### 2.6 Owner scope and restriction

- **ownerScope(src, dst)** = ∪ `rule.ports` over rules with
  `subjectMatches(rule.from, src.owner)` ∧ `targetMatches(rule.to, src, dst)`
  (`core/policy/policy.go:357-366`).
- **restricted(src, dst)** ⇔ `src.restrict_scope ≠ ""` ∧ no comma-separated, whitespace-trimmed
  element `t` of it, other than `"*"`, satisfies `targetMatches(t, src, dst)`
  (`core/policy/policy.go:368-381`, `core/model/model.go:592-605`). It can only narrow.
  Only the empty string is "no restriction": a scope of blanks or commas is a list of
  targets that match nothing (the node may open nothing). `*` is not a target (the store
  accepts only `self`, `user:<id>`, `group:<id>`, `node:<id>`, `tranche:<id>`,
  `core/model/model.go:578-583`); an element `*` in a scope that exists anyway is ignored.

### 2.7 Grants — the single source of truth

`Grants(src, dst)` = the set of ports src may **open new connections** to on dst
(`core/policy/policy.go:383-429`):

```
if src.id == dst.id or !Active(src) or !Active(dst) or IsRelay(src) or IsRelay(dst)
   or restricted(src, dst):
    return ∅
pin, route := exceptions(src, dst)
owner := ownerScope(src, dst) ∪ route          # a route is its own owner grant
g := owner                     if ceilingOpen(src, dst)
     owner ∩ (pin ∪ route)     otherwise        # exceptions lift the ceiling only for their ports
if superadminSSH(src): g := g ∪ {tcp 22-22}
return g

superadminSSH(src) := src's tranche has level 0, is not exposed and is not a gate tranche
                      ∧ src's owner exists, is active and has role superadmin
```

(Upstream returns ∅ early when the ceiling is closed and there is no exception, before the
superadmin union; the result is the same.)

**Superadmin SSH (fixed rule).** A superadmin's **own devices** — nodes of an active
superadmin in a level-0, unexposed, non-gate tranche — may open `tcp/22` on **every** node,
whatever the rules and the tranche ceiling say, subject only to the checks of the first line
(both active, neither a relay, src not restricted from dst). A superadmin's node anywhere else
(a cloud or edge server) gets nothing from the rule. Consequences for maps: every active,
non-relay node is a peer with `may_open: true` and `ports ⊇ [tcp 22-22]` (plus the target's
managed sshd port, §2.8) in the map of each such device, and every such node's map carries an
inbound rule for `tcp/22` (and its sshd port) from each such device, which therefore appears
there as a peer (reply-only unless rules grant more). The SSH certificate side (any login, no
touch, forwarding allowed) is in 09.

A coordinator MUST compute exactly this set. Consequences: a pinhole never grants
anything by itself (owner scope must also cover the port); a route grants its TCP port
even when no rule covers it; nothing lifts restriction or inactivity; out of a gate
tranche only a route grants anything (§2.4, §2.5; a superadmin's node in a gate tranche is
not one of their own devices).

`Check(src, dst, proto, port)` (`core/policy/policy.go:431-477`) is the explanatory
single-port form used by `master policy test` (informative): it returns the first
failing step of `inactive → relay → ceiling → owner-scope → restriction`, else
`allowed`; for `tcp/22` from a superadmin's own device to a node it is not restricted from it
answers `allowed` (`superadmins reach every node's SSH`) right after the inactive and relay
steps. Its allow/deny result equals `Grants(src,dst).Contains(proto, port)`.

### 2.8 SSH port mapping (`master/coord/netmap.go:584-593`)

SSH is authorized as `tcp/22` wherever the target's managed sshd actually listens. With
`port` = the target node's live `ssh_port`:

```
withSSHPort(g, port) = g                       if port == 0 or port == 22 or !g.Contains(tcp, 22)
                     = g ∪ {tcp port..port}     otherwise
```

It is applied after `Grants`, to both directions of every pair (§5 step 2). If the target
has not synced since the coordinator started, its `ssh_port` is unknown (0) and no
mapping happens. A target whose managed sshd fell back to port 822 (09 §5.2) reports
`ssh_port` 822, which the coordinator keeps (03 §5.3), so a `tcp/22` grant also
opens `tcp/822` toward it.

### 2.9 Exit nodes (`MayUseExit`, `core/policy/policy.go:175-194`)

A node with a non-empty `exit_users` (a list of user ids, set with `master node exit NODE
USERS`, 13) is an **exit node**: it forwards internet traffic for nodes of those users.

```
MayUseExit(client, exit) :=
       exit.exit_users non-empty
    ∧ client.id ≠ exit.id
    ∧ client.restrict_scope == ""                 # a restricted node may reach no internet
    ∧ client.owner ∈ exit.exit_users
    ∧ Active(client) ∧ Active(exit)
    ∧ client's tranche is neither a gate nor a relay tranche
    ∧ exit's tranche is not a relay tranche       # a gate tranche node may be an exit
    ∧ Role(client.owner) ≠ service
```

`MayUseExit` grants **no port**: it does not enter `Grants`, opens nothing in either node's
inbound rules, and the exit's own mesh address stays as closed to the client as the rules
have it. It only makes the two nodes peers (§5 step 3) and tells each its part (§5 steps 4–5).

## 3. Map header and `self` (`master/coord/netmap.go:121-164`)

For the requesting node `self` at version `V` (03 §5.5):

1. If `self` does not exist → error (sync answers 500). If self's tranche is the relay
   tranche → error ("relays are not mesh peers…"; sync already answered 403 before).
2. `version = V`; `issued = now` (UTC); `lease_expires = now + 24 h`
   (`api.NetMapLeaseValid`, `core/api/api.go:51`); `mesh_domain = mesh_domain`.
3. `self = {node_id, name, fqdn = <name>.<tranche name>.<mesh_domain>, tranche = tranche
   name, tranche_level, exposed, owner = owner's username, mesh_ip4, mesh_ip6, prefix4 =
   tranche subnet4, key_expires_at, public_addr = self's live public address (absent if no
   live state), exit = (self.exit_users is non-empty)}` (`master/coord/netmap.go:138-147`).
   `self.exit` is set whether or not any node may use the exit at the moment, and also in a
   quarantined map (where the exit serves nobody: no `exit_clients`).
4. `peers = []`, `inbound = []`, `dns = [{name: self.fqdn, addr: self.mesh_ip4}]`,
   `search_domains = []` (always arrays, never `null`). Zone set
   `Z = {<self tranche>.<mesh_domain>}`.
5. `mesh_ranges` = the deployment's `mesh_cidr`, unchanged and in its
   order (`master/coord/netmap.go:146`). It is in every map, quarantined ones included.
   `dns_upstreams` = the configured fallback resolvers (§8.1), likewise in every map.

**`mesh_ranges` is required by clients.** A client assigns its address and configures a peer
only if the address lies in one of the map's `mesh_ranges`, and uses a
range only if it is canonical, no wider than /8 and wholly inside `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7` (§11). A coordinator MUST therefore send
`mesh_ranges` covering every mesh address it hands out, and each range MUST satisfy those
conditions; at most the first 8 acceptable ranges are used.
**Interop note:** upstream's own deployment check is weaker than its client: it requires
only that each `mesh_cidr` prefix's first address is private (`core/validate/validate.go:244-274`),
so a `mesh_cidr` such as `10.0.0.0/7` passes `master init` and is then ignored by every
client, which leaves them without an address or peers.

**`issued` monotonicity.** Clients ignore a map whose `issued` is earlier than the map they
currently hold (§10). A coordinator MUST therefore never issue a node a map with an `issued`
earlier than one it issued that node before; upstream uses the wall clock (`now`), so
the coordinator's clock MUST NOT step backwards (see the interop note in §10).

## 4. Revoked serials and quarantine (`master/coord/netmap.go:158-164,595-632`)

1. `revoked_serials` = the sorted (ascending, as strings), de-duplicated union of:
   - for **every node in the store that is not Active** (including relays, and including
     `self` if self is not active), every certificate on record for it that has not expired
     (`Node.LiveCerts`, `core/model/model.go:498-522`): its current node certificate
     `node_cert_serial` (with `node_cert_not_after`; on rows from before that was recorded,
     taken as unexpired), the previous one (`prev_cert_serial`) and
     every entry of `node_certs` (all unexpired node certificates issued to the node, so
     superseded ones are revoked with it and not only the newest; finding #49), and each
     entry of its `service_certs`;
   - for **every node** (active or not): the serial of each entry of its `revoked_certs`
     with `now < not_after`. These are certificates retired before expiry because the node's
     owner, tranche or name changed (`node transfer`, `node demote`, a rename by an admin, by
     the node itself or by its owner (§7.7), or a renewal into a new identity;
     `core/model/model.go:524-543`);
   - the unexpired certificates of **deleted nodes** (the `retiredcerts` table, filled when
     a node is deleted: its live and already-revoked certificates;
     `master/coord/netmap.go:676-702`).

   Only entries with `now < not_after` are listed.

   Omitted when empty. Serials are lowercase hex without leading zeros (Go
   `big.Int.Text(16)` of the certificate serial). The same list is sent to relays
   (`RelaySyncResponse.revoked_serials`, 08) and the gate (`GateConfig.revoked_serials`, 11)
   (`master/coord/gate.go:152`, `master/coord/relay.go:271`).
2. If **self is not Active** (quarantined, disabled, owner suspended, keys expired):
   set `quarantined = true` and return the map now: no peers, no inbound rules, DNS with
   only the self record, empty search domains, no relays, no tickets, no `exit_clients`
   (`mesh_ranges`, `dns_upstreams` and `self.exit` are present as in any map).

## 5. Peers, inbound rules, exit clients and DNS (`master/coord/netmap.go:165-240`)

Iterate over all nodes **sorted by node id** (byte-wise string order), skipping self and
relay-tranche nodes. For each `other`:

1. `out = Grants(self, other)`, `in = Grants(other, self)`;
   `useExit = MayUseExit(self, other)` (self may use other as its exit),
   `serveExit = MayUseExit(other, self)` (self is an exit other may use) (§2.9).
2. `out = withSSHPort(out, other.ssh_port)`, `in = withSSHPort(in, self.ssh_port)`
   (live ssh ports; 0 if unknown).
3. If `out` and `in` are both empty **and** neither `useExit` nor `serveExit` holds: **skip**
   — the node is invisible (no key, address, name or endpoint is disclosed).
4. If `serveExit`: append `other.mesh_ip4` to `exit_clients` (in node-id order).
5. Append a peer. `may_open = !out.Empty()`, `exit = useExit`. The entry is **full** if
   `may_open`, or `useExit`, or it is not *bare* (§5.2); otherwise it is **bare** and carries
   only the rows marked so:

   | Field | Value | In a bare entry |
   |---|---|---|
   | `node_id` | other's | yes |
   | `wg_pubkey` | other's WireGuard key (32 bytes) | yes |
   | `mlkem_static_pubkey` or `mlkem_static_sha256` | other's static keyx encapsulation key (sx1, 1701 bytes, 06 §2.4), or its SHA-256 in place of the key (§5.3) | yes |
   | `mesh_ip4`, `mesh_ip6` | other's addresses | yes |
   | `may_open` | `!out.Empty()` | yes (`false`) |
   | `caps` | the wire forms self may use with other (§5.5) | yes: `punch2` and `pq-large-fragments` (a bare entry always has both), then each of `pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` that other reports |
   | `exit` | `true` if `useExit` (omitted otherwise) | never set (a peer with `exit` is always full) |
   | `name` | other's | `""` |
   | `fqdn` | `<other name>.<other tranche name>.<mesh_domain>` | `""` |
   | `tranche` | other's tranche name | `""` |
   | `ports` | `out.Ranges()` (absent when `out` is empty) | absent |
   | `endpoints` | `candidates(other)` (§6), only if other has live state | absent |
   | `pq_port`, `ssh_port`, `client_version` | other's live values, only if it has live state (else 0 / absent / absent) | 0 / absent / absent |
   | `instance` | other's live session token (§5.4), only if (`may_open` or `useExit`) and other has live state | absent |
   | `call_mapped_only` | (v0.5.18) `true` if other's tranche is a gate tranche and `in` (after step 2) is empty: a gate host that may not open connections to self (omitted otherwise) | never set |

   `client_version` is what the peer reported on its last sync, **if it has the form of a build's
   version** (changed in v0.5.22; `buildVersion`, `master/coord/netmap.go:208,408-416`): `vX.Y.Z`, or
   `vX.Y.Z-N-g<commit>`, either with `-dirty` after it (`release.ParseBuild`,
   `core/release/release.go:284-309`; each number 1 to 9 digits, the commit 4 to 40 lowercase hex
   digits). Any other value (`dev`, `1.0.0`, a name of the implementation's own) is omitted; up to v0.5.21
   it was passed on. A receiver could do nothing with one: it places a peer by this form only (§12.2,
   §12.10). The coordinator still keeps what was reported, shows it to the operator and counts a change of
   it as a change of live state (§6.1): 1–64 characters of (case-insensitively) `a-z 0-9 . - + _`, else
   empty (`master/coord/enroll.go:175-182`, `master/coord/nodeapi.go:475-476`). A client that wants its
   peers to call it (§12.10), or to start a new key exchange when its version changes (§12.5), MUST report
   a version of this form. A coordinator SHOULD leave out any other: a map is no place for a node's own
   words.

   A peer with `may_open = false` is a **reply-only** peer: it is configured so that
   replies to connections *it* opens can flow, but self may not open anything to it.
   (`out` here is the grant after step 2, so `ports` includes a mapped SSH port.) An exit
   peer (`exit: true`) is usually reply-only as well: being allowed to use an exit grants no
   port on it (§2.9); its entry is full anyway, because the client chooses its exit by `name`
   or `fqdn` (§12.7) and needs its endpoints to reach it.

   **`call_mapped_only` (v0.5.18; `master/coord/netmap.go:201-205`).** A gate host is on the
   public internet and less trusted than the nodes behind it. One that may only answer self
   gets none of self's addresses from its own map (self's entry there is reply-only, and bare
   under §5.2). A punch call (07 §10.2), which self sends unasked while such a
   peer is reached through a relay and in answer to each of the peer's calls, would hand it the
   addresses of self's interfaces all the same: its LAN, bridges and other tunnels. The mark tells
   self to list only the mappings relays showed it (§12.10); a host on the public internet could
   use nothing else. It is not set for a gate host that may open a port on self (a route's
   target: that host has self's endpoints from its map already), nor for any other peer that may
   only answer, which may sit behind a NAT on self's own network, where only the interface
   addresses lead. A coordinator MUST NOT set it in any other case, and SHOULD set it in this one.
6. If `in` is non-empty, append an inbound rule
   `{peer: other.id, sources: [other.mesh_ip4/32] (+ [other.mesh_ip6/128] if valid), ports: in.Ranges()}`.
   `serveExit` adds no inbound rule: the exit's filter passes an exit client's packets to
   public addresses by `exit_clients`, not by an inbound rule (§13.4), and the exit's own
   address stays closed to it unless the rules say otherwise.
7. If `may_open`: append the DNS record `{name: peer.fqdn, addr: other.mesh_ip4}` and add
   `<other tranche>.<mesh_domain>` to `Z`. Reply-only peers, exit peers included, get **no**
   DNS record (a node cannot resolve names it may not reach). Peer records are IPv4 only.

`exit_clients` is omitted when empty; it is non-empty only in the map of an active exit node
(`self.exit`) for which some node currently passes `MayUseExit`. A node may be allowed to use
several exits; its map then has several peers with `exit: true`, and the client uses at most
the one its user chose (§12.7).

Then the operator-defined records (§5.1) are appended, and `search_domains` = `Z` in the
order a resolver should try them (`orderSearchDomains`, `master/coord/netmap.go:295-329`):

1. self's own tranche zone `<self tranche>.<mesh_domain>`;
2. the other tranche zones, by tranche **level** ascending (0, the most trusted, first), then
   by name;
3. `mesh_domain` itself (§5.1), and anything that is not a tranche zone, last.

Tried in name order, a short name could resolve in a less trusted tranche that sorts first
before the node's own. A coordinator SHOULD produce this order; clients put their own
tranche first themselves (§14.2), so the first entry is right even from a coordinator that
does not.

### 5.1 Operator-defined records (`master/coord/netmap.go:234-236,704-776`)

The coordinator's `dnsrecord` table (13 §13.2.16) holds extra names, each with node targets
and/or literal addresses and an optional tranche list. For each record in name order, a
non-quarantined node `self` receives it only if all of these hold, which keeps the
split-horizon rule of §5:

1. the record's tranche list is empty or contains `self`'s tranche;
2. if the name lies under a tranche zone `<t>.<mesh_domain>` (nearest enclosing), that zone
   is in `Z` (`self` sees it);
3. if the name lies under a node's FQDN (nearest enclosing), `self` is that node or may
   open it.

Its answers are, in order: for each node target that is `self` or a node `self` may open
and that is active, the node's `mesh_ip4` (and `mesh_ip6` if valid); then every literal
address. Each answer becomes one `DNSRecord {name, addr}` (literal IPv6 addresses give
AAAA answers). A record with no answers left is omitted. If any record that `self`
receives lies under the mesh domain but outside every tranche zone, `mesh_domain`
itself is added to `Z`, so short names work.

**Overrides of outside names.** A record's name may be any valid domain
name, not only one under the mesh domain (`core/model/model.go:936-1006`; the admin command
is in 13 §13.6.11). Such a record sits under no tranche zone and no node, so of rules 1–3
only the tranche list limits who receives it, and it never adds a search domain. Its
literal addresses may be `0.0.0.0` or `::`, which clients answer as given and which thereby
block the name. On the wire it is an ordinary `DNSRecord` whose `name` is not under
`mesh_domain`; what a client does with it is in §14.1.

**A record's short name and a node's name (new in v0.5.19).** A person types a record's *short*
name: `grafana` for `grafana.<mesh_domain>`, or `grafana` for `grafana.home.<mesh_domain>`. With the
search domains of the map (§5 step 7) that is first looked for in the tranche zones, so a node
called `grafana` in one of them answers for it before the record does, on every node that may open
it. Node names are chosen by the nodes' owners, the record by the operator. A coordinator therefore
MUST refuse a **new** node name (an enrollment, a rename) under which a node would hide a record
from its short name (`master/db/db.go:992-1004,1128-1185,1206-1213,1257-1280`):

```
hides(node name N in tranche t, record R):
    R lies under .<mesh_domain>, else no           (an override of an outside name has no short name)
    short = R without .<mesh_domain>
    if the last label of short is a tranche's name:
        if it is t's own name: no                  (in its own zone the node can't hide R: 02)
        drop it from short
    yes if short == N, or short ends in "." + N,
    unless R has no literal address and exactly one node target, and that is this node
```

The last line lets a node have the name of a record that means nothing but the node. Relays hide
nothing (they are no peers and have no name in any map). The rule is for names being taken. A node
that has its name already keeps it and goes on answering. The operator is told of each by `dns set`,
`dns add`, `dns remove` and `status` (13 §13.6.1, §13.6.11). What the enrolling or renaming node is
answered is in §7.7 and 02.

**A move to another tranche is checked too (new in v0.5.22; `master/hostctl/commands.go:479-486`,
`master/db/db.go:1169-1185`).** A node keeps its name when it is moved, and in its new zone it may hide a
record that it didn't hide in the old one. `node demote` refuses that, naming the records, unless it is
told that it is meant (`-force`; 13 has the texts). Records the node hid already don't count. A coordinator
SHOULD do the same.

Nothing of this is on the wire: a client needs no rule for it.

A coordinator MUST NOT send a node a record, or a node-target answer, that rules 1–3 and
the reachability check exclude: the record name or address would reveal a node the
receiver may not reach.

Ordering guarantees: `peers` and `inbound` follow node-id order; `dns` is the self record
followed by may-open peers in node-id order, then operator-defined records in name order;
`search_domains` as above; `revoked_serials` sorted; `exit_clients` in node-id order.
A coordinator SHOULD produce the same orders (clients do not depend on them, but they make
maps reproducible).

### 5.2 Bare entries for reply-only peers (`master/coord/netmap.go:176-215`)

A reply-only peer's name, tranche, addresses, ports and client version tell an edge or gate
host where the more trusted machines of its users are, what they are called and what they
run (finding #37). A reply-only peer's entry that is not an exit peer is therefore **bare**
(keys and mesh addresses only, §5 step 5) when

```
bare = WithholdFromOldClients
       or (self has live state with a non-empty instance
           and other has live state with a non-empty instance)
```

`instance` is the session token of §5.4; `WithholdFromOldClients` is the coordinator option
`master serve -withhold-from-old-clients` (off by default, **on in the live deployment**,
`deploy/next/install-master.sh:200`; `master/cmd/master/main.go:290,315-317`). The reason for
the condition: a node without the peer's address can't start the key exchange after its
daemon starts over; the token is what has the *other* side start it (§12.5, 06). A client that
sends no token is assumed not to act on one either, so without the option a pair with such a
client in it keeps the full entry.

Requirements:

- A coordinator MUST NOT put a name, FQDN, tranche, endpoint, port or client version into
  a bare entry, and MUST NOT send `instance` for a peer the receiver may not open.
- A client MUST accept a peer whose `name`, `fqdn` and `tranche` are empty, with no
  `endpoints`, `pq_port: 0` and no `client_version`, and configure it as a WireGuard and PQ
  peer all the same (§12): its endpoint is learned from the peer's own handshake, or is the
  relay path.

**Interop note.** Without the option the trimming protects nothing from a node that leaves
its token out (it is told what a client without tokens is told). No DNS record exists for a
reply-only peer in either form (§5 step 7).

### 5.3 Static KEM keys by hash

A peer's static keyx key (the sx1 encapsulation key, 1701 bytes, 2268 base64 characters) is
most of a peer entry, and never changes for a node id. A coordinator MAY replace `mlkem_static_pubkey` of a peer by `mlkem_static_sha256` =
SHA-256 of the key (32 bytes, `api.KEMHash`, `core/api/api.go:259-264`), under all of these
conditions (`master/coord/netmap.go:55-71`, `master/coord/nodeapi.go:320-332,400-409`,
`master/coord/mapdelta.go:146-169`):

1. the request's `caps` lists `kem-hash` (03 §5.3);
2. the request did not set `need_kem`;
3. the node has the peer's key, by the first of these that applies (changed in v0.5.19, before
   which only the first counted):
   - the node holds the map this coordinator last sent it (the request's `known_version` is that
     map's version): the key goes by hash if that map listed the peer;
   - the coordinator still keeps the map the request names in `map_hash` (03 §5.8): by hash if that
     map listed the peer;
   - the node holds a map the coordinator has no record of (`known_version` is not 0, or `map_hash`
     names one that is not kept: the coordinator started again, or the last answer never arrived):
     by hash if the peer enrolled at least one map lease (24 h) ago.

Otherwise the key MUST be sent in full. Exactly one of the two fields is present for each
peer. The coordinator also sends the keys in full when the node's last map named some by
hash and this request doesn't list `kem-hash` (a client that dropped the feature).

The last case of condition 3 is a guess: the peers a node has now are, but for new ones, those of the map it
holds, and a map can't be held without the keys of its peers. Where it is wrong (a rule changed
meanwhile, say) nothing is lost: a client takes no map with a key missing (§10.1) and asks with
`need_kem`, and a coordinator MUST answer that at once, not after the pause it keeps between copies
of one map (`master/coord/nodeapi.go:385-398`), with every key in full. A coordinator MAY leave the
guess out, and MUST NOT make it for a client that doesn't list `kem-hash`. A client has to be ready
for a hash it can't resolve in **any** map, the first one after a restart included.
A map built outside the node API (`BuildNetMap`) always carries the keys.

Client side: §10.1. The request fields and the `Subspace-Sync-Caps` header are in
03 §5.1.1–§5.1.3.

### 5.4 Session token (`instance`)

Each sync reports `instance`, a token the client makes anew every time its daemon brings
the tunnel up (upstream: 8 random bytes as 16 lowercase hex characters,
`client/daemon/daemon.go:619-625`). The coordinator keeps it only if it is 1–32 characters
of `a-z 0-9`, else as empty (`master/coord/enroll.go:184-191`), and passes it, as
`Peer.instance`, to the nodes that may open connections to the reporting node and to the
nodes that may use it as an exit (`master/coord/netmap.go:209-213`). A change of a node's token is a live-state change and
makes new maps (§6.1). What the receiving client does with it is in §12.5.

A new token or a new `client_version` reaches maps at most 5 times per node,
then once per 5 minutes (`limitSyncIdentity`, 03 §3.1, §5.3 step 5): past that, maps keep the
old token and version while the rest of the report goes through. Every new token has each
peer that may open connections to the node start a new key exchange with it, so a node that
restarts its daemon in a loop could otherwise keep all those peers re-keying. A node that
restarts more often than that is, for its peers, not restarted until the next token is
free: they re-key at their next rotation (at most 30 s away, `keyx.Rotate`; 06 §7.9) instead
of at once.

### 5.5 Peer capabilities (`caps`)

`Peer.caps` lists the optional wire forms self may use with the peer
(`core/api/api.go:589-645`, `master/coord/netmap.go:332-367,418-422`):

| Name | Form |
|---|---|
| `punch2` | Punch2 (07 §10.1): send it, and neither send nor answer the old Punch, toward this peer |
| `pq-large-fragments` | the larger key-exchange fragment form (1200-byte fragments, 06 §6.1) toward this peer |
| `pq-resp-tag` | *(round-9)* the peer answers a key-exchange Init2 with a Resp2, whose tag an initiator checks before any KEM work, and as the pair's designated initiator it makes way for the other side's exchange when its own ends unfinished (06). Self sends such a peer **only** Init2s |
| `pq-sealed-frames` | *(new in v0.5.19)* the peer opens sealed key-exchange frames, which only the pair can make or read (06 §6.4, §7.11). Self seals every exchange it **starts** with such a peer; an answer goes in the framing of what it answers, whatever the entry lists |
| `pq-wg-port` | *(new in v0.5.19)* the peer takes key-exchange frames at its WireGuard port too, on the direct path WireGuard has with self (06 §7.12). Self offers it the exchange on that path, beside the other ways |

The array holds them in this order. The coordinator gives a peer the first two **together**
when any of these holds, and **neither** otherwise:

```
punch2, pq-large-fragments  if  bare                        (computed as in §5.2, so true
                                                              whenever WithholdFromOldClients)
             or  (other has live state with a non-empty instance
                  and release.Since(other's live client_version, "v0.5.8"))
                                                             # v0.5.17: a build after a release
                                                             # counts; before, releases only
```

`bare` here is the §5.2 value whether or not the entry ended up full (a may-open or exit
peer). The version is the one `other` reported in its last sync since the coordinator started
(not the one it enrolled with), read as 00 §9.2 says (`versionSince`,
`master/coord/netmap.go:418-422`; `core/release/release.go:350-359`): a release `vX.Y.Z` counts as
itself, and a build made after one, `vX.Y.Z-N-g<commit>` (what `git describe --tags --always --dirty`
prints, `scripts/release.sh:171`), as at least that release. Anything else, such as the `dev` of an
unstamped build, does not pass, and for those only the first condition gives the two. **The live
deployment runs with `-withhold-from-old-clients`, so every peer of every map carries both**
(03 §9). What the peer reports changes only the forms of its own pairs.

**`pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` are apart from those**
(`master/coord/netmap.go:341-367`, `master/coord/nodeapi.go:473-478`,
`core/api/api.go:198-211,620-644`):

```
for each NAME of the three:
NAME  iff  other has live state
           and the caps of other's last report list NAME   (SyncRequest.caps, 03 §5.1)
```

Each is in a peer's entry only on the peer's own word, whatever the deployment declares
(`WithholdFromOldClients` gives none of them), whatever the entry is (bare or full, may-open or
reply-only) and whatever version the peer reports. None of them follows from another. A peer not
heard from since the coordinator started is without them until its first report, and its pairs use
the older forms meanwhile. A report sent by its hash (`report_hash`, 03 §5.1) stands for the
report it names, these names included. Gaining or losing one is a live-state change (§6.1). The
reason for the rule: a node sends a peer that has the first nothing but Init2, and starts every
exchange with a peer that has the second in sealed frames; a client without them never answers either; so no version and
no deployment-wide switch may stand in for the client's own word. Which of a node's ports takes the
key exchange is likewise for the node to say; a wrong word there costs a pair one more copy of a
message, not the exchange, for the other ways stay.

- A coordinator MUST NOT list one of the three for a peer whose own current report does not list
  it. A coordinator that does not know a name ignores it in reports and never lists it; the
  node's pairs then go on with the older form.
- A client that lists `pq-resp-tag` in its sync `caps` MUST answer Init2, and one that lists
  `pq-sealed-frames` MUST open sealed frames, as 06 specifies; one that does not MUST NOT list the
  name. Upstream clients list the first from *round-9* on and the second from v0.5.19
  (`client/daemon/sync.go:234-238`).
- A client MUST list `pq-wg-port` only while the socket WireGuard uses is its own, so that it can
  tell key-exchange frames from WireGuard's messages there. Upstream: with the userspace datapath,
  never with kernel WireGuard, which drops whatever isn't its own (`client/daemon/sync.go:246-251`).

What the three do together is in 06 §7.13, and all capability names of the release are in 00 §9.4.

A client reads `caps` as in §12.2 and §12.4. For `punch2` and `pq-large-fragments`: when
**any** peer of the map carries `caps` (any name, the three above included), the map's
coordinator states them and a peer without them gets the old forms; when none does, the
client falls back to the peer's `client_version` (placed at v0.5.8 or later, 00 §9.2). For
the other three there is no fallback: the form is used with exactly the peers that list it.
Unknown names MUST be ignored. A client built to this contract MUST speak the forms that
`punch2` and `pq-large-fragments` name (every upstream client of this network does) and SHOULD
choose by `caps` alone; the other three are the client's own to offer or not (06).

## 6. Endpoint candidates

Limits (`master/coord/netmap.go:24-31`): reported endpoints per node **16**; observed
addresses per peer **8**, of which at most **2** from any one observer; candidates per peer
**24**; observations accepted per sync **64**; relay-observed mappings per node **8**
(`master/coord/nodeapi.go:502-507`).

### 6.1 Live-state inputs (`master/coord/nodeapi.go:471-563`)

From the peer's own sync (03 §5.3), each list deduplicated:

- `endpoints`: IPv4-mapped addresses unmapped, then kept only if *usable*, in the node's
  order, at most 16. *Usable* (`usableAddr`, `master/coord/nodeapi.go:511-541`): valid, port
  ≠ 0, not unspecified, multicast, loopback or link-local, without an IPv6 zone and not inside
  the deployment's `mesh_cidr` (a zoned endpoint made kernel-datapath nodes refuse their whole
  peer update, finding #30; a mesh address is no underlay), and also not in `0.0.0.0/8`, `100.64.0.0/10`, `192.0.0.0/24`,
  `198.18.0.0/15`, `240.0.0.0/4` (which holds `255.255.255.255`), `100::/64`, `2001:2::/48`,
  the relay path prefix `fd73:7562:7370::/48`, or link-local / interface-local multicast
  (03 §5.3 has the table). Private addresses stay.
- `observed`: `{peer, addr}` pairs with `addr` unmapped and usable, `peer` non-empty and not
  the reporting node; at most 64 (the first 64 as reported). The kept list is then sorted by
  `peer`, then `addr`, so a client that lists observations in another order each time does
  not change its live state by that.
- `mapped`: usable addresses (unmapped), in the node's order; at most 8. `nat` ∈ {`""`,
  `"none"`, `"endpoint-independent"`, `"symmetric"`, `"unknown"`}, anything else stored as
  `""`.
- `public`: the source address of the sync request (unmapped), and `wg_port`.
- `pq_port`, `ssh_port`: kept only if `pq_port` is `wg_port + 1`, or ≥ 1024
  and ≠ `wg_port`, and `ssh_port` is 22, 822 (the managed sshd's fallback) or
  ≥ 1024; otherwise 0 (03 §5.3).
- `instance` (§5.4), `client_version` (§5 step 5).
- Which of `pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` the request's `caps` list
  (`api.HasCap`; §5.5): one bit each (`master/coord/nodeapi.go:477-478`).

**What counts as a change** (`sameForMaps`, `master/coord/coord.go:599-758`): a difference in
`client_version`, `instance`, one of the three capability bits, `endpoints`, `public`, `wg_port`,
`pq_port`, `ssh_port`,
`observed`, `mapped` or the effective mapped candidates (§6.3 step 2) bumps the map version
(03 §5.5). The time of the sync, `nat` by itself, and the diagnostic fields do not.
A node gets a budget of such changes (burst 20, one more every 30 s,
`master/coord/limits.go:77-81`); past it the coordinator keeps the node's previous state
until a later sync, without refusing the request. All nodes of one owner
share a second budget (burst 100, one more every 2 s, `master/coord/limits.go:88-89`), and a
new `instance` or `client_version` takes a token from a third (burst 5, one per 5 min; past it
those two fields keep their old values, §5.4) (`master/coord/coord.go:608-656`). The first
report of a node, and reports of a node that is not Active (it is in nobody's map), don't use
the budgets; the latter don't bump the version.

### 6.2 Observed index (`master/coord/netmap.go:424-501`)

Built once per view from all nodes' live state. Each observer contributes at most 2
addresses per peer and the 8 slots are filled **round robin across observers**. **An
observation confirms an address the observed node reported itself; it never adds one**
(finding #36):

```
confirms(p, a) :=                           # p: the observed node's live state; a unmapped
       a ∈ p.endpoints
    or (p.public valid and p.wg_port != 0 and a == p.public:p.wg_port)
    or (p.public valid and a.ip == p.public and a ∈ p.mapped (each unmapped))

per := {}                                  # peer id -> one address list per observer, in observer order
for observer o in live-state node ids, sorted ascending:
    skip unless o exists in the store, Active(o), !IsRelay(o)
    mine := {}                             # peer id -> []AddrPort (≤ 2)
    for ob in o.observed (in stored order, §6.1):
        p := node ob.peer; skip if p doesn't exist or p == o
        skip if ob.addr already in mine[p] or len(mine[p]) >= 2
        skip if p has no live state or !confirms(p, ob.addr)
        skip if Grants(o, p) and Grants(p, o) are both empty   # can't plant candidates for strangers
                                                               # (an exit and its client with no
                                                               # grant don't confirm each other)
        append ob.addr to mine[p]
    for each p with a non-empty mine[p], in order of first appearance: append mine[p] to per[p]
idx := {}                                  # node id -> []AddrPort
for each peer p in per:
    for round in 0, 1:
        for l in per[p] (observer order):
            if round < len(l) and l[round] not in idx[p] and len(idx[p]) < 8:
                append l[round] to idx[p]
```

The only address an observation can still bring into a candidate list is a mapping the
node reported itself, on the address its syncs come from, that §6.3 step 2 does not take on
the node's word because its NAT is not known to keep mappings.

### 6.3 Candidate list (`master/coord/netmap.go:529-563`, `master/coord/coord.go:174-214`)

```
public(a)   := a (unmapped) is not in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7
               or 100.64.0.0/10
atSource(a) := other.public is valid and
               (a == other.public                      if either is IPv4
                a lies in the /64 of other.public      if both are IPv6)

candidates(other) = dedupe, skip invalid, cap 24, in this order:
    1. other's reported endpoints, in its order — (v0.5.18) leaving out every e with
       public(e.ip) and not atSource(e.ip)
    2. other.mapped, in its order — only if other.nat == "endpoint-independent", and an IPv4
       mapping only if its address equals other.public (the address other's syncs come from),
       an IPv6 mapping only if it lies in the /64 of other.public or of one of other's
       reported endpoints e — (v0.5.18) an e with not public(e.ip), or with atSource(e.ip)
    3. other.public : other.wg_port      (only if public is valid and wg_port != 0)
    4. idx[other] (what permitted peers confirm, §6.2)
```

Step 2 is restricted to the sync address (IPv4) or its /64 or a reported endpoint's /64
(IPv6) because a relay's echo is not authenticated: a relay, or whoever answers in its place,
could otherwise name any host as the node's mapping and have its peers send their handshakes
there.

**A public endpoint needs the node there (v0.5.18; `master/coord/netmap.go:503-552`,
`master/coord/coord.go:204-207`).** Up to v0.5.17 step 1 passed on whatever usable address a
node reported, so on a node's word alone its peers sent their handshake initiations and
keyx Inits to any public host and port it named. Now a reported endpoint with a public address is
passed on by step 1 only where the coordinator sees the node itself: the IPv4 address its syncs
come from, or an address in the IPv6 /64 they come from (a host has all of one). A private
address (RFC 1918, `fc00::/7`), which peers on the node's own LAN need and nobody else can
route to, is still the node's to say. A public endpoint that step 1 leaves out is not lost: it
stays in the node's live state, `confirms` (§6.2) still counts it, and once a permitted peer
reports having met the node there it comes back by step 4, last. A coordinator MUST NOT pass on a
public address on the reporting node's word alone. For a client nothing changes on the wire; a
node with a public address on an interface that its syncs do not leave by (a second uplink, a
1:1 NAT it knows of) is no longer offered there until a peer has reached it there by another
candidate or a punch.

Entries are not sorted and not filtered further than §6.1 and step 1 (a reported endpoint may
be private or IPv6). The coordinator MUST NOT reorder: the order is the peer's preference. Step 2 is the
address relays observed for the node's own UDP socket (07): behind an endpoint-independent
NAT that mapping is the same for every destination but need not keep the WireGuard port, so
step 3's guess can miss it; behind a symmetric NAT mappings are per destination and are not
offered. The public address in step 3 is correct behind 1:1 NAT (e.g. cloud elastic IPs) and
lets peers detect "same NAT" (§12.4).

**Interop note:** upstream clients report `mapped`/`nat` only when they run the userspace
datapath (they discover the mapping from their WireGuard socket; `client/daemon/sync.go:246-252`).
Kernel-datapath nodes never get step-2 candidates.

## 7. Relays and tickets

### 7.1 Relays (`master/coord/netmap.go:256-291`)

`relays` = every relay record with `status == "active"` whose node exists and is Active,
and whose `serves` is empty or contains self's tranche id, as
`{name: relay node name, node_id, identity: <name>.relay.<mesh_domain>, priority, endpoints: [{transport, host, port}], serves}`,
sorted by `priority` ascending, then `name`. Omitted when empty.
`serves` = the **names** of the tranches the relay record serves, sorted; omitted when the
relay serves all. A client sends to a peer through a relay only if the relay serves the peer's
tranche (§12.3). `serves` lists only the served tranches that self sees: its own and those
its peers' entries name (`tranche` of full entries, exit peers included); the others are no
business of the node (`master/coord/netmap.go:249-275`).
**Interop note (`serves`):** the relay itself is listed only when it serves self's
tranche (above), and self's tranche is always visible, so a listed relay's `serves` is
never empty unless the relay serves all; the filter only drops names. Reply-only peers in a
bare entry carry no `tranche` (§5.2), so their tranches are not added to the visible set; a
client has no tranche for such a peer to test against `serves` anyway (§12.3).

**Interop note:** a relay with no endpoints would be emitted with `"endpoints": null`; this is
unreachable upstream because the store refuses an `active` relay without endpoints (08 §3.1),
but clients MUST tolerate it.

### 7.2 Tickets (`master/coord/netmap.go:73-119,242-284`)

`tickets` = `SignedTickets` over
`{src_node: self.id, src_key: self.wg_pubkey, dsts: [peer.wg_pubkey for every peer in
peers, reply-only included, in peer order] (always an array), issued: map.issued, expires:
lease_expires}`, signed with the coordinator's ticket key (07 for format and use). Omitted
if the coordinator has no ticket key (stores that predate relays and have not run the
relay migration), and in quarantined maps.

**`relay_tickets`**, an object keyed by relay **name** with one
`SignedTickets` for each relay in `relays`: the same payload with `relay` = that relay's
node id and `dsts` = only the peers whose tranche the relay serves (all peers when its
`serves` is empty), in peer order (always an array). A relay shown such a bundle learns only
the peers it may carry traffic for, and refuses a bundle that names another relay (07, 08;
findings #38, #103). The all-peers `tickets` bundle (no `relay` field) is still sent; a
client registers at a relay with that relay's bundle when the map has one, else with
`tickets` (§12.3). Omitted when there is no relay or no ticket key. Exit peers are peers like
any other here: they are in `tickets.dsts` and, where the relay serves their tranche, in that
relay's bundle, so an exit is reached through a relay when no direct path works.

Tickets and the map are signed only once the coordinator knows the map will be sent
(informative; 03 §5.4). The public ticket key the bundles will be signed with is part of
the map digest (03 §5.4), so rotating the ticket key (08) sends every node a
new map with bundles under the new key.

`revoked_serials` is used by upstream clients only to refuse relay TLS certificates (§12.3);
peers are authenticated by their WireGuard keys, not certificates, so the list does not
affect peer configuration.

### 7.3 Quarantined maps

Summarized from §4: `quarantined: true`, `peers: []`, `inbound: []`,
`dns: [self record]`, `search_domains: []`, no `relays`, no `tickets`, no `relay_tickets`,
no `exit_clients`; `self` (including `public_addr` and `exit`), `revoked_serials`,
`mesh_ranges` and `dns_upstreams` are filled normally.

### 7.4 Peers without live state

After a coordinator restart, a peer that has not yet synced appears (if visible) with no
`endpoints`, `pq_port: 0`, no `ssh_port`, no `client_version`, no `instance`, and without
`pq-resp-tag`, `pq-sealed-frames` and `pq-wg-port` among its `caps` (§5.5); and, since
neither side of §5.2's condition can hold without live state, a reply-only peer's entry is
full again (name, FQDN, tranche) unless `-withhold-from-old-clients` is set. Its own sync
then changes the live state and every node receives an updated map (03 §5.4). The
coordinator holds back maps for nodes that already hold one for the first 5 s after it
starts, so that they get one map instead of one per reporting peer
(`master/coord/coord.go:216-219`, `master/coord/nodeapi.go:294-301`).

### 7.5 Expiry by the clock (`master/coord/coord.go:442-477`, `core/policy/policy.go:202-228`)

Maps are built for the moment they are sent, and a node gets a new one only when the map
version changes. So that the destination stops accepting when a grant ends by time alone,
the coordinator MUST bump the map version (waking every sync long-poll) at each instant at
which one of these passes: a pinhole's `expires_at`, an active route's `review_at`, an
active node's `key_expires_at`. Upstream also wakes the relay and gate
configuration long-polls then (08, 11). Expiry of a listed certificate changes
`revoked_serials` in the next map that is built but does not by itself make one.

### 7.6 Maps that change nothing (informative)

The coordinator does not re-send a node a map whose content, apart from `version`, `issued`,
`lease_expires` and the ticket signatures, equals the one it last sent that node, until half
of that map's lease has passed; then it sends it anew (which renews the lease on an idle
mesh). Map builds per node are paced. Both are specified with the sync endpoint: 03 §5.4. For
a client, `version` may skip values, and a 204 means "keep what you hold".

The upstream coordinator doesn't build every waiting node's map at every change to find it the same,
either. Since v0.5.18 that held for changes of live state; from v0.5.19 it holds for commits to the
store too. A waiting node's map is known to **stand**, and is not built, unless one of these applies
(`mapStands`, `master/coord/coord.go:706-731`; `master/coord/mesh.go:233-420`,
`master/coord/maprows.go:101-145`):

- something changed that may show in **any** map: a tranche (but for the address it handed out last),
  a user, a group, a pinhole, a route or the policy; an operator's DNS record or the DNS settings; a
  relay; the deployment's or the host's settings, or a CA key; the revoked serials (§4); over 32 nodes
  in one step; a node that is or was a relay, or at or under whose name an operator's record stands;
  or a moment passed at which time alone changes an answer (§7.5);
- the node itself, or a node that is or was its peer, was added, removed or changed, or changed what
  its live state puts into maps (§6.1), or is observed at other addresses than before (§6.2).

A node's certificates and the key that last approved something for it are in no map, so a routine
renewal, the most frequent commit, has nobody's map built again. (A renewal that revokes changes
the revoked list, which is in every map.) Who a node's peers are, and with what grants (§5 steps 1
and 3), is kept from one snapshot of the store to the next for the pairs whose rows didn't change
(`master/coord/mesh.go:71-132`). The comparison is between what the two states hold, never a note of
what a commit meant to change. When in doubt the map is built, and compared as above. The maps that
are sent are the same maps; fewer are built.

None of this is a requirement on a compatible coordinator, which may build every map at every
change. One that takes such a short cut MUST NOT miss a change that shows in a map: a node that is
not sent a narrowed rule or a revocation goes on without it until half its lease is over.

### 7.7 A renamed node (*v0.5.15*; `master/coord/rename.go:56-82`)

A node's name changes by `master node rename` (an admin), by the node's own call to
`POST /api/v1/node/rename` (03), or by its owner on the account page (02); the three share
one path (`RenameNode`). The checks a new name must pass (a valid label, none of the reserved
or top-level-domain names, not a tranche's name, not another node's or a DNS record's, and from
v0.5.19 not one that hides a record's short name, §5.1; 02, 13 §13.6.4) and the owner's limits are
specified with those interfaces. (New in v0.5.22: a rename by the node or its owner is also refused while
the certificates that it revokes could not all be issued again, `roomToRename`,
`master/coord/certroom.go:100-130`; an admin's is not held to that.) An admin is told which record it is; an owner gets the one answer of
every taken name (`the name "<name>" is taken; pick another`, `master/coord/rename.go:83-139`), so
that names of others can't be found out by trying. For maps, a rename
is one store write with these effects, all of which follow from §3–§5:

- **Identity that stays.** `node_id`, `wg_pubkey`, the static KEM key, `mesh_ip4`, the
  tranche and the owner do not change, and the node's live state (endpoints, `instance`,
  ports) is kept. Peers keep their WireGuard and key-exchange state with the node; a rename
  starts no new key exchange (§12.5 looks at `instance` and `client_version` only), and a
  kept static KEM key is still found by `node_id` (§10.1).
- **Certificates.** Every unexpired certificate on record for the node (node certificates,
  superseded ones included, and service certificates) moves to `revoked_certs` in the same
  write, so their serials are in **every** node's `revoked_serials` from the next map on
  (§4), and every node receives a new map. Until the node has renewed into the new name the
  coordinator answers each of its calls but a renewal with 409 (03), so it gets no map
  meanwhile and goes on with the one it holds.
- **Names in maps.** In the maps built after the write, the node's **full** entries carry the
  new `name` and `fqdn = <new name>.<tranche>.<mesh_domain>`; its bare entries carry no name
  before or after (§5.2). The DNS record of every node that may open it is under the new FQDN
  only: the old FQDN, and every service name under it, is NXDOMAIN at a peer as soon as that
  peer applies the new map (§14.1). The node's own map, once it syncs again, has the new
  `self.name`, `self.fqdn` and self record. A relay's `name` and `identity`, and the key of
  its entry in `relay_tickets`, follow a relay's rename in the same way (§7.1, §7.2).
- **Operator records.** A record of the `dnsrecord` table keeps its name. Its node targets
  are node ids and follow the node. A record whose name lay under the node's old FQDN no
  longer lies under any node's FQDN, so of the rules of §5.1 only 1 and 2 still limit who
  receives it.
- **The policy.** The stored policy means nodes by id, so a rule about the node follows it. A policy
  *file* names nodes by name: set again after a rename, it may name another node than it did.
  From v0.5.19 the coordinator refuses that unless told that it is meant (13 §13.6.6).
- **What a client keys by name.** The exit a user chose is kept by `name` or FQDN (§12.7):
  after the exit node is renamed the choice names no exit of the map, and a held choice then
  holds the node's internet traffic until the user chooses again or turns the exit off
  (§12.9). (*v0.5.18*) The choice also holds the exit's node id, so a different node that
  later takes the exit's old name is not used either, until the user chooses it (§12.7).
  Nothing else that this chapter specifies is keyed by a peer's name (SSH host
  names: 09).
- **The name that was given up** (*v0.5.18*; `master/coord/rename.go:77-79`,
  `master/db/db.go:1215-1255`). For 24 hours after the rename (a map lease, `NameHold`) no node
  of **another owner** can take the old name, by enrollment or by rename, an admin's included;
  the same owner's nodes can take it at once. A deleted node's name, and the names it gave up in
  its last 24 hours, are held in the same way. The host that had the name may answer to it that
  long: peers hold it in the map of their lease, and its sshd accepts certificates for
  `<login>@<old FQDN>` until its daemon has heard of the change (09 §3.6). Rules and answers:
  00 §5.2.

A client needs nothing new to follow a rename: it applies the map. A v0.6.0-next client does
the same.

---

# Part B — Wire schema

## 8. `NetMap` JSON (`core/api/api.go:323-409,523-658`)

The decoded `payload` of a `SignedNetMap` (03 §5.6; the signature is checked over these exact
bytes before they are parsed, §10). **New in v0.6.0-next:** `self.exit`, `peers[].exit` and
`exit_clients` (exit nodes, §2.9, §5), and `mlkem_static_pubkey` is now the 1701-byte sx1 keyx
key (was a 1184-byte ML-KEM-768 key; JSON field names are unchanged). Two things are easy to
miss: `Peer.mlkem_static_pubkey` may be absent (only toward clients that asked for keys by
hash, §5.3), and a reply-only peer's descriptive fields may be empty (§5.2). Clients MUST
ignore fields they don't know. **Since v0.6.0-next** one field was added, `peers[].call_mapped_only`
(v0.5.18), and none was removed or retyped. `Peer.caps` has three more names, `pq-resp-tag`
(*round-9*), `pq-sealed-frames` and `pq-wg-port` (v0.5.19) (§5.5), and clients read `client_version`
and `mesh_ranges` for one more purpose (§12.10).

A map carries nothing secret, and a field added to it may not either: the answer that brings it may
be compressed (03 §5.9), so its length tells something of what is in it
(`core/api/api.go:323-327`).

### 8.1 `NetMap`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `version` | uint64 | always | map version (03 §5.5) |
| `issued` | time | always | build time (UTC); clients reject maps older than the current one (§10) |
| `lease_expires` | time | always | `issued + 24 h`; fail closed after this |
| `mesh_domain` | string | always | e.g. `"mesh.example.net"` |
| `self` | `Self` | always | |
| `peers` | []`Peer` | always (array) | |
| `inbound` | []`InboundRule` | always (array) | new connections this node accepts |
| `dns` | []`DNSRecord` | always (array) | names this node may resolve; also overrides of names outside `mesh_domain` (§5.1) |
| `search_domains` | []string | always (array) | tranche zones this node can see (plus `mesh_domain` when it receives a record directly under it, §5.1); own tranche first, then by level and name, `mesh_domain` last (§5) |
| `dns_upstreams` | []string | omitempty | `"ip:port"` resolvers for non-mesh names, in order, before the node's own (§14.3); absent: the node keeps its own resolvers. Sent to every node, quarantined ones included |
| `revoked_serials` | []string | omitempty | lowercase hex serials (§4) |
| `quarantined` | bool | omitempty | node may only talk to the coordinator |
| `relays` | []`Relay` | omitempty | |
| `mesh_ranges` | []Prefix | omitempty | the mesh's address ranges (the deployment's `mesh_cidr`). The client routes them to the mesh interface while the tunnel is up and accepts mesh addresses only inside them (§11) |
| `tickets` | `SignedTickets` | omitempty | `{payload: base64, sig: base64}` (07; still Ed25519); the bundle for any relay, all peers |
| `relay_tickets` | object: relay name → `SignedTickets` | omitempty | one bundle per relay, naming it and listing only the peers it serves (§7.2) |
| `exit_clients` | []Addr | omitempty | **new in v0.6.0-next**: in an exit node's map (`self.exit`), the mesh IPv4 addresses of the nodes that may send internet traffic through it, in node-id order (§5 step 4). The exit forwards their packets to public IPv4 addresses only (§13.4, 05 §12). Absent in every other map and in quarantined maps |

### 8.2 `Self`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `node_id` | string | always | |
| `name` | string | always | node label |
| `fqdn` | string | always | `<name>.<tranche>.<mesh_domain>` |
| `tranche` | string | always | tranche name |
| `tranche_level` | int | always | |
| `exposed` | bool | always | |
| `owner` | string | always | owner's **username** |
| `mesh_ip4` | Addr | always | |
| `mesh_ip6` | Addr | omitzero | |
| `prefix4` | Prefix | always | tranche subnet |
| `key_expires_at` | time | always | |
| `public_addr` | Addr | omitzero | address the coordinator saw this node's last sync from |
| `exit` | bool | omitempty | **new in v0.6.0-next**: this node is an exit node (`exit_users` set, `master node exit`); it serves the nodes in `exit_clients` (§3 step 3) |

### 8.3 `Peer`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `node_id` | string | always | |
| `name`, `fqdn`, `tranche` | string | always | `""` in a bare reply-only entry (§5.2) |
| `wg_pubkey` | bytes (base64) | always | 32-byte Curve25519 key |
| `mlkem_static_pubkey` | bytes (base64) | omitempty | the peer's static keyx public key: the sx1 KEM encapsulation key, **1701 bytes** (ML-KEM-1024 encapsulation key (1568) ‖ uncompressed P-521 point (133), untagged; 06 §2.4), 2268 base64 characters; absent exactly when `mlkem_static_sha256` is present. A peer whose key does not parse as one cannot be keyed (06) |
| `mlkem_static_sha256` | bytes (base64) | omitempty | SHA-256 (32 bytes) of the peer's static key (the 1701 bytes above), in place of the key (§5.3, §10.1) |
| `instance` | string | omitempty | the peer's session token (§5.4, §12.5); only for peers with `may_open: true` or `exit: true` |
| `mesh_ip4` | Addr | always | |
| `mesh_ip6` | Addr | omitzero | |
| `endpoints` | []AddrPort | omitempty | candidates, preference order (§6.3) |
| `pq_port` | uint16 | always | peer's PQ port; 0 = unknown (always 0 in a bare entry) |
| `ssh_port` | uint16 | omitempty | peer's managed sshd port |
| `client_version` | string | omitempty | peer's last reported version, if it is a build's (§5 step 5): `vX.Y.Z` from a release build (`v0.5.22`), or `vX.Y.Z-N-g<commit>`, either with `-dirty`; absent for a peer that reported anything else, such as `dev` (changed in v0.5.22). Read by clients for the fallback of §12.2 and for punch calls (§12.10) |
| `may_open` | bool | always | self may open connections to this peer |
| `ports` | []PortRange | omitempty | ports self may open (informational; the peer enforces) |
| `caps` | []string | omitempty | wire forms self may use with this peer: `punch2` and `pq-large-fragments` (both or neither), then, each only if the peer reports it, `pq-resp-tag` (*round-9*), `pq-sealed-frames` and `pq-wg-port` (**new in v0.5.19**) (§5.5); unknown names ignored |
| `exit` | bool | omitempty | **new in v0.6.0-next**: self may send internet traffic through this peer (an exit node it is allowed to use, §2.9). Self does so only when its user chose this exit by `name` or `fqdn` (§12.7). A peer with `exit` always has a full entry |
| `call_mapped_only` | bool | omitempty | **new in v0.5.18**: in a punch call to this peer, and in the answer to one of its calls, self lists only the mappings relays showed it and none of its interfaces' addresses (§5 step 5, §12.10; 07 §10.2). Set for a gate host that may not open connections to self. Covered by the map's signature like every field. A client that does not know the field ignores it and lists everything, as before v0.5.18; a coordinator before v0.5.18 never sends it |

### 8.4 `InboundRule`, `DNSRecord`, `Relay`, `RelayEndpoint`, `PortRange`

| Type | JSON fields |
|---|---|
| `InboundRule` | `peer` (node id, diagnostics only), `sources` ([]Prefix, always), `ports` ([]PortRange, always) |
| `DNSRecord` | `name` (FQDN, no trailing dot), `addr` (Addr) |
| `Relay` | `name`, `node_id`, `identity`, `priority` (uint32), `endpoints` ([]RelayEndpoint, no omitempty → `null` if nil), `serves` ([]string, omitempty: tranche names the relay carries traffic for, absent = all; only those the node sees, §7.1) |
| `RelayEndpoint` | `transport` (`"udp"` \| `"tls"`), `host` (name under `relay_domain` or IP literal), `port` (uint16) |
| `PortRange` | `proto` (`"tcp"` \| `"udp"`), `from`, `to` (inclusive, uint16) (`core/model/model.go:607-612`) |
| `Tickets` (payload of `SignedTickets`) | `src_node`, `src_key`, `dsts` ([]bytes), `issued`, `expires`, `relay` (string, omitempty: node id of the one relay the bundle is for, absent = any) — see 07 |

### 8.5 Example (node `vps` in tranche `cloud`, default policy, `-withhold-from-old-clients`)

`vps` is owned by alice (role `user`); `gw1` is svc's node in tranche `gate`, made an exit
node for alice with `master node exit gw1 alice`. Every node runs a v0.6.0 release client, `gw1`
with the kernel datapath and the others with the userspace one, and has synced since the
coordinator started. (The v0.6.0-next contract called the edge node `web`
and the exit `gw`; both are top-level domains' names, which a new node can no longer take, §9.)

```json
{
  "version": 1796353445123,
  "issued": "2026-12-04T03:04:05.123456Z",
  "lease_expires": "2026-12-05T03:04:05.123456Z",
  "mesh_domain": "mesh.example.net",
  "self": {
    "node_id": "b7q2…vps", "name": "vps", "fqdn": "vps.cloud.mesh.example.net",
    "tranche": "cloud", "tranche_level": 1, "exposed": false, "owner": "alice",
    "mesh_ip4": "10.97.0.1", "prefix4": "10.97.0.0/16",
    "key_expires_at": "2027-06-02T03:04:05.123456Z", "public_addr": "203.0.113.7"
  },
  "peers": [
    {
      "node_id": "a1x9…mac", "name": "", "fqdn": "", "tranche": "",
      "wg_pubkey": "AAAA…AAA=", "mlkem_static_pubkey": "…(2268 chars)…",
      "mesh_ip4": "10.96.0.1", "pq_port": 0,
      "may_open": false,
      "caps": ["punch2", "pq-large-fragments", "pq-resp-tag", "pq-sealed-frames", "pq-wg-port"]
    },
    {
      "node_id": "c4m0…web1", "name": "web1", "fqdn": "web1.edge.mesh.example.net", "tranche": "edge",
      "wg_pubkey": "…", "mlkem_static_sha256": "…(32 bytes)…",
      "instance": "5f0c2a91d3b47e68",
      "mesh_ip4": "10.98.0.1",
      "endpoints": ["192.168.1.10:41820", "198.51.100.20:62011", "198.51.100.20:41820"],
      "pq_port": 41821, "ssh_port": 41822, "client_version": "v0.6.0",
      "may_open": true,
      "ports": [{"proto": "tcp", "from": 1, "to": 65535}, {"proto": "udp", "from": 1, "to": 65535}],
      "caps": ["punch2", "pq-large-fragments", "pq-resp-tag", "pq-sealed-frames", "pq-wg-port"]
    },
    {
      "node_id": "g8w1…gw1", "name": "gw1", "fqdn": "gw1.gate.mesh.example.net", "tranche": "gate",
      "wg_pubkey": "…", "mlkem_static_pubkey": "…(2268 chars)…",
      "instance": "0d93b5e1c2a47f60",
      "mesh_ip4": "10.99.0.1",
      "endpoints": ["203.0.113.40:51820"],
      "pq_port": 51821, "client_version": "v0.6.0",
      "may_open": false,
      "caps": ["punch2", "pq-large-fragments", "pq-resp-tag", "pq-sealed-frames"],
      "exit": true
    }
  ],
  "inbound": [
    {"peer": "a1x9…mac", "sources": ["10.96.0.1/32"],
     "ports": [{"proto": "tcp", "from": 1, "to": 65535}, {"proto": "udp", "from": 1, "to": 65535}]}
  ],
  "dns": [
    {"name": "vps.cloud.mesh.example.net", "addr": "10.97.0.1"},
    {"name": "web1.edge.mesh.example.net", "addr": "10.98.0.1"},
    {"name": "ads.example.com", "addr": "0.0.0.0"}
  ],
  "search_domains": ["cloud.mesh.example.net", "edge.mesh.example.net"],
  "dns_upstreams": ["8.8.8.8:53", "8.8.4.4:53", "1.1.1.1:53", "1.0.0.1:53"],
  "relays": [
    {"name": "aws", "node_id": "r5t…", "identity": "aws.relay.mesh.example.net", "priority": 0,
     "endpoints": [{"transport": "udp", "host": "aws.relays.example.net", "port": 443}],
     "serves": ["cloud", "edge"]}
  ],
  "mesh_ranges": ["10.96.0.0/12"],
  "tickets": {"payload": "…", "sig": "…"},
  "relay_tickets": {"aws": {"payload": "…", "sig": "…"}}
}
```

(`mac` (core) may open connections to `vps` but not the reverse: its entry is bare. `web1` is a
userspace-datapath node behind an endpoint-independent NAT that reported
`mapped: ["198.51.100.20:62011"]` from `198.51.100.20`; its KEM key was in the map `vps`
already holds, so this map names it by hash. `gw1` is reply-only (`vps` may open nothing on it
and it nothing on `vps`) but is a full entry with `instance`, because `vps` may use it as its
exit; it gets no DNS record and no search domain. Relay `aws` serves `cloud` and `edge` only,
so its bundle in `relay_tickets` lists `web1`'s key but neither `mac`'s nor `gw1`'s, while
`tickets` lists all three. Every peer carries `punch2` and `pq-large-fragments` because the
coordinator runs with `-withhold-from-old-clients`; without it they would carry them all the
same, `mac` because its entry is bare and `web1` and `gw1` because they report a session token
and a release from v0.5.8 on (§5.5). `pq-resp-tag` and `pq-sealed-frames` are there because each
peer's own report lists them, the bare entry's included; a peer that had not synced since the
coordinator started, or one running a client without them, would be without them. `pq-wg-port` is
with the two userspace nodes only: `gw1`'s WireGuard socket is the kernel's. The relay is called `aws`, a
top-level domain's name: relay nodes may have one (02). `search_domains` starts with `vps`'s
own tranche. `ads.example.com` is
an operator override that blocks the name. Field order is that of Go's `encoding/json` for
the structs: `mesh_ranges` follows `relays`, `exit` is the last field of a peer and of `self`,
and `exit_clients` the last field of the map.)

The same moment in `gw1`'s map, abbreviated (`vps` and `mac` both may use the exit; `mac` is
alice's too):

```json
{"version":1796353445123,"issued":"2026-12-04T03:04:05.2Z","lease_expires":"2026-12-05T03:04:05.2Z","mesh_domain":"mesh.example.net","self":{"node_id":"g8w1…gw1","name":"gw1","fqdn":"gw1.gate.mesh.example.net","tranche":"gate","tranche_level":3,"exposed":true,"owner":"svc","mesh_ip4":"10.99.0.1","prefix4":"10.99.0.0/16","key_expires_at":"2027-03-04T03:04:05Z","public_addr":"203.0.113.40","exit":true},"peers":[{"node_id":"a1x9…mac","name":"","fqdn":"","tranche":"","wg_pubkey":"…","mlkem_static_pubkey":"…","mesh_ip4":"10.96.0.1","pq_port":0,"may_open":false,"caps":["punch2","pq-large-fragments","pq-resp-tag","pq-sealed-frames","pq-wg-port"]},{"node_id":"b7q2…vps","name":"","fqdn":"","tranche":"","wg_pubkey":"…","mlkem_static_pubkey":"…","mesh_ip4":"10.97.0.1","pq_port":0,"may_open":false,"caps":["punch2","pq-large-fragments","pq-resp-tag","pq-sealed-frames","pq-wg-port"]}],"inbound":[],"dns":[{"name":"gw1.gate.mesh.example.net","addr":"10.99.0.1"}],"search_domains":["gate.mesh.example.net"],"mesh_ranges":["10.96.0.0/12"],"exit_clients":["10.96.0.1","10.97.0.1"]}
```

(The exit's clients are bare reply-only peers with no inbound rule: the exit learns their keys
and mesh addresses and nothing else, and its own address stays closed to them.)

Quarantined example (compact):

```json
{"version":4190,"issued":"2026-11-20T04:00:00Z","lease_expires":"2026-11-21T04:00:00Z","mesh_domain":"mesh.example.net","self":{"node_id":"b7q2…vps","name":"vps","fqdn":"vps.cloud.mesh.example.net","tranche":"cloud","tranche_level":1,"exposed":false,"owner":"alice","mesh_ip4":"10.97.0.1","prefix4":"10.97.0.0/16","key_expires_at":"2027-05-19T03:04:05.123456Z","public_addr":"203.0.113.7"},"peers":[],"inbound":[],"dns":[{"name":"vps.cloud.mesh.example.net","addr":"10.97.0.1"}],"search_domains":[],"dns_upstreams":["8.8.8.8:53","8.8.4.4:53","1.1.1.1:53","1.0.0.1:53"],"revoked_serials":["3f9a…"],"quarantined":true,"mesh_ranges":["10.96.0.0/12"]}
```

---

## 9. Worked examples

World (from `core/policy/policy_test.go:17-45`, node ids = names, mesh domain
`mesh.example.net`): tranches `core` (level 0), `cloud` (1, routable), `edge` (2, exposed,
routable), `gate` (3, exposed, gate). Users alice, bob, svc, all active and none a
superadmin (the test world sets no role; §9.8 makes alice one); group `ops` = {alice, bob}. Nodes: alice owns `mac` (core), `vps` (cloud), `web`, `web2` (edge); bob owns
`bobvps` (cloud); svc owns `mw`, `mw2` (gate). Default policy unless stated. Port set
"all" = `[tcp 1-65535, udp 1-65535]`.

**Names (*round-9*).** The names are those of upstream's policy tests, which build their world
without enrolling anything. `web`, `mw` and `cam` (§9.1) are top-level domains' names, which a
coordinator at this contract refuses for a new node and for a rename (02); a node that already
holds such a name keeps it, and policy does not look at names. Upstream's coordinator tests,
which enroll their nodes through the API, call the same nodes `web1`, `mw1` and `gw1`
(`master/coord/coord_test.go:834-838`, `master/coord/exit_test.go:28-30`); an implementation's
own fixtures need names of that kind. The grants, maps and vectors below do not depend on the
names, with one exception on the client: where the system has the search domains, a client
answers no service name under a node called `web`, `mw` or `cam` (§14.1).

### 9.1 Default policy

| Map of | Peer | out (`ports`) | in (inbound rule) | `may_open` | DNS record |
|---|---|---|---|---|---|
| mac | vps | all | ∅ (cloud→core closed) | true | yes |
| mac | web, web2 | all | ∅ | true | yes |
| mac | bobvps | ∅ (rule `*→self`: owner differs) | ∅ (ceiling) | — not listed | — |
| mac | mw, mw2 | ∅ (owner differs) | ∅ (ceiling) | — not listed | — |
| vps | mac | ∅ (ceiling) | all | **false** (reply-only) | no |
| vps | web, web2 | all | ∅ | true | yes |
| web | mac, vps | ∅ | all | false | no |
| web | web2 | all | all | true | yes |
| mw | anyone | ∅ | ∅ | — no peers | — |

Search domains (§5 order): mac → `core.…, cloud.…, edge.…`; vps → `cloud.…, edge.…`; web →
`edge.…`.
Policy-test vectors (`Check(src,dst,"tcp",443)`): mac→vps allowed; mac→web allowed;
vps→mac `ceiling`; web→vps `ceiling`; web→web2 allowed; mw→mw2 `ceiling`; mw→web
`ceiling`; vps→bobvps `owner-scope` (`core/policy/policy_test.go:47-69`).

With `-withhold-from-old-clients`, or every node sending a session token, the reply-only
entries (mac in vps's map; mac and vps in web's) are bare (§5.2). Gate tranche
(`core/policy/policy_test.go:115-161`): add
tranches `iot` (level 4) and `gate2` (level 5, gate) with svc's nodes `cam` and `mw3`, and
the policy `* → * all`: `Grants(mw, x)` is still ∅ for x ∈ {cam, mw3, mw2, web, mac}
(`Check`: `ceiling`), while web→cam is allowed; a pinhole `mw → cam tcp/554` grants
nothing; a route `mw → cam tcp/8080` grants exactly `[tcp 8080-8080]`; the same route
grants nothing once mw is moved to a non-gate tranche.

### 9.2 Pinhole `edge → vps tcp/9090` (expires in 1 h)

`Grants(web, vps)` = owner(all) ∩ pin(tcp 9090) = `[tcp 9090-9090]`. web's map lists vps
with `may_open: true`, `ports: [tcp 9090-9090]`, a DNS record for vps and search domain
`cloud.…`; vps's map lists web (`may_open: true`, ports all) **and** an inbound rule from
web for `[tcp 9090-9090]`. tcp/9091 stays closed (`ceiling`). If the pinhole pointed at
bobvps instead, web→bobvps is denied at `owner-scope` (no rule grants alice bob's node).
At `expires_at` the pinhole stops counting (`core/policy/policy_test.go:71-90`); the next
map vps applies drops the inbound rule and cuts web's established
connections to tcp/9090 on vps (§13.1 rule 6).

### 9.3 Route `gate tranche → web tcp/8080`, active, review in 1 h

`Grants(mw, web)` = (∅ ∪ route) ∩ (∅ ∪ route) = `[tcp 8080-8080]`, although no rule grants
svc anything on alice's node. mw's map: peer web, `may_open: true`, `ports: [tcp 8080]`,
DNS record `web.edge.…`, search domains `gate.…, edge.…` (own tranche first);
no inbound rule. web's map:
peers mw and mw2 as reply-only (`may_open: false`, no DNS; bare per §5.2) with inbound rules
`[tcp 8080-8080]` from each; mw→web tcp/8081 denied. A disabled route grants nothing
(`core/policy/policy_test.go:92-109`).

### 9.4 Group rule `group:ops → user:bob [tcp 22, tcp 8000-8100]`

`Grants(vps, bobvps)` = `[tcp 22-22, tcp 8000-8100]` (two ranges, tcp/8101 denied).
`Grants(bobvps, vps)` = ∅ (no rule targets alice's nodes for bob), so bobvps sees vps as
reply-only with an inbound rule for those ports (`core/policy/policy_test.go:163-173`).

### 9.5 Inactivity and restriction

- vps quarantined: every pair involving vps is ∅; vps disappears from all maps, its node
  certificate serial (and its unexpired service certificate serials) appear in everyone's
  `revoked_serials`, and vps's own map is the quarantined form
  (`master/coord/relay_test.go:803-821`, `master/coord/limits_test.go:211-234`).
- mac's `key_expires_at == now`: mac is not active (strict `now < key_expires_at`).
- mac `restrict_scope = "tranche:edge"`: mac→vps ∅ (step `restriction`), so vps is no
  longer in mac's map at all (vps→mac is ∅ by ceiling); mac→web still all.
- mac `restrict_scope = " , "` (blanks only): mac may open nothing; `restrict_scope = "*"`
  or `"*,tranche:edge"`: `*` is ignored, so nothing, respectively only edge.
- alice suspended: all of alice's nodes are inactive
  (`core/policy/policy_test.go:175-210`).
- `node demote web cloud` (web moves edge → cloud): web's old node certificate and its
  service certificates move to `revoked_certs` and stay in every map's `revoked_serials`
  until they expire, although web itself stays active (`master/hostctl/commands.go:465-505`).
  web gets the next free address of `cloud`; the address it left in `edge` is given to no
  other node for 24 h (§1).

### 9.6 Managed SSH port (`master/coord/coord_test.go:834-893`)

Policy: `user:alice → tranche:cloud [tcp 22] ssh_as [alice]` and
`user:alice → tranche:edge [tcp 443]`. vps and web report `ssh_port: 41822`.
mac's map: vps `ports = [tcp 22-22, tcp 41822-41822]`, `ssh_port: 41822`; web
`ports = [tcp 443-443]` (no 22, so no 41822). vps's map (after vps reports 41822): inbound
rule from mac includes `tcp 41822`. An `ssh_port` of 0 or 22 adds nothing.

### 9.7 Endpoint candidates (`master/coord/relay_test.go:570-653`, `master/coord/limits_test.go:704-733`)

vps (cloud) syncs from `203.0.113.9` and reports `wg_port: 51820` and
`endpoints: ["192.168.1.10:51820", "127.0.0.1:9", "0.0.0.0:51820", "[fe80::1]:51820", "10.0.0.5:51820"]`;
loopback, unspecified and link-local are discarded at sync (§6.1), leaving
`own = ["192.168.1.10:51820", "10.0.0.5:51820"]`. mac (active, may open to vps) reports
observations of vps at `198.51.100.66:41820` (an address vps never reported),
`203.0.113.9:40000` (vps's public address, a port it never reported), `127.0.0.1:9`
(unusable) and `203.0.113.9:41000` (twice). vps's candidates in mac's map:

| vps reports | candidates |
|---|---|
| `nat: "endpoint-independent"`, `mapped: ["203.0.113.9:41000"]` | own, `203.0.113.9:41000`, `203.0.113.9:51820` |
| `nat: "endpoint-independent"`, `mapped: ["198.51.100.66:41820"]` (not its sync address) | own, `203.0.113.9:51820` |
| `nat: "unknown"`, `mapped: ["203.0.113.9:41000"]` | own, `203.0.113.9:51820`, `203.0.113.9:41000` (the mapping mac confirms, last) |
| the same, without mac's observation of `:41000` | own, `203.0.113.9:51820` |
| `nat: "symmetric"`, `mapped: ["203.0.113.9:4000", "203.0.113.9:4001"]` | own, `203.0.113.9:51820` |

(v0.5.18; `master/coord/report_test.go:346-382`) Had vps also reported `198.51.100.53:53`, a
public address its syncs do not come from, no row would carry it: `own` is the two private
addresses in every row. It appears, last, only once mac reports an observation of vps at exactly
`198.51.100.53:53` (§6.3 step 4). A reported `203.0.113.9:51820`, on vps's sync address, stays
in `own` in its place.

A kernel-datapath vps reports no `mapped` and gets the second-to-last row. An observation
of vps by bobvps (which has no grant either way with vps) is ignored. Reported endpoints
`[2001:db8::1%eth0]:51820`, `[fe80::1%en0]:51820`, `[::1]:51820` and `10.97.0.9:51820` (inside
`mesh_cidr` `10.96.0.0/12`) never reach a peer's map. If ten permitted observers each
confirm three addresses of vps, idx takes the first address of each observer in observer-id
order, then second addresses, until 8 are taken; no observer's third address is ever used.

### 9.8 Superadmin SSH (`core/policy/policy_test.go:370-415`)

The world above with **no rules at all** and alice made a superadmin. mac (core, level 0, not
exposed) is one of her own devices: `Check(mac, bobvps, tcp, 22)` is allowed (`superadmins
reach every node's SSH`) while `tcp/443` is denied; `Grants(mac, bobvps) = [tcp 22-22]`, so
bobvps is in mac's map with `may_open: true`, `ports: [tcp 22-22]` (plus bobvps's managed sshd
port, §2.8), and bobvps's map has an inbound rule from mac for `tcp/22` (and its sshd port)
and lists mac as a reply-only peer. `SSHAccess(mac, web)` grants every login (`*`), no touch,
forwarding allowed, although web is exposed. vps (cloud, level 1) is not one of her own
devices: vps→mac and vps→bobvps `tcp/22` stay denied. A suspended superadmin gets nothing,
and a superadmin's node in a gate tranche never gets SSH out of it.

### 9.9 Exit node (`master/coord/exit_test.go:24-115`)

A gate node `gw1` (the test's name; `gw` until *round-9*), owned by a `service` user, with
`exit_users = [alice]`; default policy.
Before that, mac's map does not list gw1 (another owner, gate tranche). After it:

- mac's and vps's maps list gw1 with `exit: true`, `may_open: false`, a full entry (name,
  tranche, endpoints, `instance`), no `ports`, no DNS record; neither map has an inbound rule
  from gw1.
- gw1's map has `self.exit: true`, `exit_clients` = [mac's and vps's mesh IPv4], lists mac and
  vps as reply-only peers (bare under §5.2), and has **no** inbound rule from either.
- vps restricted (`restrict_scope = "self"`): vps drops out of `exit_clients` and gw1 out of
  vps's map. A node of a `service` user, or one in a gate or relay tranche, never passes
  `MayUseExit` either.
- `exit_users` emptied: gw1 leaves mac's map, and gw1's map has `self.exit` false and no
  `exit_clients`.

---

# Part C — Client

## 10. Accepting a map

Transport and persistence are in 03 §5.6 and §6.2. A client applies every accepted map in full: what
it is configured with follows from that map alone, never from the one before it.

**A map that came as changes (new in v0.5.19; 03 §5.8).** To a client that lists `map-delta` and names
the map it holds in `map_hash`, the coordinator may answer with the difference from that map. This is
a matter of transport only. The client first rebuilds the signed payload, byte for byte, from the
payload it holds and checks its hash (03 §5.8); what comes out is a `SignedNetMap` like one that was
sent whole, with the coordinator's signature over those bytes, and everything in this section and in
§10.1 and §10.2 applies to it unchanged: the signature is checked over the **rebuilt** payload, the
rebuilt payload is what is persisted, and it is the base of the next difference. A client MUST NOT
apply, or keep, anything of a difference that doesn't rebuild to a payload the signature verifies
for. The map to name is the last one the client took by the rules below (upstream also names the
persisted map at session start if it has all of its KEM keys, even when its lease is over and only its
closed form is applied: `client/daemon/sync.go:459-462`, `client/daemon/daemon.go:660-669`). It MUST
be a map the client holds as it was signed, and never one it refused.

A client MUST NOT apply a map unless all of the following
hold (`takeMap`, `client/daemon/sync.go:431-480`):

1. **The signature verifies** with the pinned coordinator key, **and `self.node_id` equals
   the node's own id**; otherwise: "received a network map not signed by the pinned
   coordinator key; ignoring it". Byte-precisely (`SignedNetMap.Verify`,
   `core/api/api.go:286-321`; the sx1 signature algorithm is 06 §2.5):
   - `P` = the pinned `coordinator_key` from enrollment: the **tagged** sx1 signature public
     key, 2727 bytes = `00 01` (u16be suite id `SX1 = 1`) ‖ uncompressed P-521 point (133
     bytes, first byte `04`) ‖ ML-DSA-87 public key (2592 bytes). It MUST parse as such
     (`suite.ParsePublicKey`: known suite tag, then the sx1 key; any other length, tag or
     encoding fails verification). A 32-byte Ed25519 key (a state from v0.5.14 or earlier)
     never verifies.
   - `payload` = the base64-decoded `payload` field, **as received**: the signature covers
     these bytes, never a re-encoding; the client JSON-decodes them only after the signature
     verified.
   - `sig` = the base64-decoded `sig` field (untagged): `sig = u16be(n) ‖ E ‖ D`, where `E` is
     `n` bytes of ECDSA P-521 signature in ASN.1 DER and `D` an ML-DSA-87 signature. The map is
     rejected unless `len(sig) == 2 + n + 4627` exactly.
   - `m = SHA-512( u32be(16) ‖ "subspace-sx1 sig" ‖ u32be(15) ‖ "subspace netmap" ‖
     u32be(len(payload)) ‖ payload )` — the context is the 15 ASCII bytes `subspace netmap`,
     with no terminator.
   - The map verifies only if **both** `ECDSA-P521-Verify(P.ec, m, E)` (`m` is the 64-byte
     digest, used as the hash input to ECDSA as Go's `ecdsa.VerifyASN1` does) **and**
     `ML-DSA-87.Verify(P.mldsa, m, D, ctx = "subspace netmap")` (FIPS 204 with that context
     string) hold.
2. Its `issued` is not earlier than the `issued` of the map the client currently holds,
   except after a corrected forward clock jump (below) (finding #10): a correctly signed but
   older map replayed within its lease could otherwise undo a quarantine, a revocation or a
   narrowed rule. Such a map is reported as an error ("received a network map issued …, older
   than the current one …"); a map with an equal `issued` is accepted. `version` is not
   compared (`newerMap`, `client/daemon/sync.go:482-498`). If the held map's `issued` is more
   than 5 minutes ahead of the client's clock, a map whose `issued` is within 5 minutes of the
   client's clock replaces it (a replay can't be fresher than its original).
3. Every peer has a static KEM key after hashes are resolved (§10.1).

A map that passes 1–3 is applied **without the peers whose keys changed under their node id**
(v0.5.18; §10.2): that is not a refusal of the map, which is persisted as received.

A map that fails 1–3 is neither applied nor persisted; the map held stays in force. After a
failure of 1 or 2 the client syncs again after the error backoff (03 §6.1), not at once.

"The map it currently holds" is, in order: the last map applied in this session; at session
start, the persisted map, if the pinned key signed it. A persisted map whose lease is over (or
that names a KEM key by a hash the client has no key for) is applied in its *closed form*
(§12.6) instead of being dropped, so that the node's address, the mesh ranges and the DNS
setup are in place before the coordinator answers (`applyStored`,
`client/daemon/daemon.go:642-677`). A closed form has a zero `issued`, so any verified map
replaces it. The two other transitions to the closed form are lease expiry and a 401 from sync
(§12.6).

**Interop note (coordinator clock):** if the coordinator's clock steps backwards, clients
ignore every new map until the coordinator's `issued` passes the held one, or until the held
map's lease expires (then the closed form resets the comparison). Each ignored map is followed
by a new sync after the error backoff (03 §6.1).

### 10.1 Static KEM keys named by hash

A client that lists `kem-hash` in its sync `caps` (upstream clients always do,
`client/daemon/sync.go:234-238`) MUST keep the static KEM key of every peer of the map it
holds, by node id, across maps **and across restarts** (upstream stores them beside the
signed map, 12), because a later map, and the persisted signed map itself, may carry
`mlkem_static_sha256` in place of the key. On each verified map
(`client/control/control.go:498-542`, `core/api/api.go:266-284`):

1. For each peer without `mlkem_static_pubkey` and with `mlkem_static_sha256`: use the kept
   key for that `node_id` **only if its SHA-256 equals the given hash**. A client MUST NOT
   use a kept key whose hash differs, and MUST NOT take a key from anywhere but a verified
   map.
2. If any peer is still without a key: do not apply or persist the map; keep the map held;
   sync again with `need_kem: true`, the `known_version` actually held and the same `map_hash` as
   before (03 §5.1.3). The coordinator
   then answers at once, with every key in full. (From v0.5.19 a coordinator that has no record of
   the map the client holds may guess which keys it has, §5.3, so this can happen with the first map
   after the coordinator started again; it is no sign of anything wrong.) If that answer still lacks keys, report an error
   and retry with the error backoff (`client/daemon/sync.go:362-373`).
3. Otherwise the map is complete. The kept set becomes exactly the keys of this map's
   peers (keys of nodes that are no longer peers are forgotten; if such a node returns, the
   coordinator sends its key again because the map the client holds didn't list it, §5.3).

A client that does not list `kem-hash` always receives full keys and needs none of this.

### 10.2 Peer keys are pinned by node id (*v0.5.18*; `client/daemon/pins.go`, `client/state/state.go:79-99`)

The coordinator never changes a node's keys: its store refuses a change of `wg_pubkey` or of
the static KEM key under the same node id, and a node that enrolls again gets a new id
(02 §5.5). A correctly signed map that shows a **known** node id with **other** keys is
therefore not something a coordinator does in order: it means the store was changed behind it,
or the map was signed by someone else who holds the coordinator's identity key. Without a check,
whoever can sign maps could put its own keys under a peer's node id and address — also by
leaving the peer out of one map and bringing it back with new keys in the next — and sit
between the two nodes with nothing on either to notice. So a client remembers, per node id, the
keys it first saw, and keeps remembering them after the peer has left the map.

**The pin.** For a node id, `wg` = SHA-256 of the peer's 32-byte WireGuard public key
(`wg_pubkey`), `kem` = SHA-256 of its static KEM key, the 1701 bytes of
`mlkem_static_pubkey` (the same digest as `mlkem_static_sha256`, §5.3; taken after §10.1 has
resolved hashes to keys, so it is known for every peer of a map that is applied), and `seen` =
when the id was last in a map this node applied. Upstream keeps the pins in its state file as
`pins` (12 §12.5.1): an object from node id to `{"wg": <base64>, "kem": <base64>, "seen": <time>}`,
`kem` absent until one was seen, `seen` in RFC 3339 form with up to nine digits of the second and the
zone offset of the host's clock (`2026-12-22T19:24:13.123456789+09:00`; compared as an instant). The
file is private to the client: another one MAY keep them otherwise. Vector: for `wg_pubkey` = the 32 bytes `00 01 … 1f`, `wg` is
`630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd`.

**On every map about to be applied** (after steps 1–3 above; the persisted map at session start
included; `pinStore.filter`, `client/daemon/pins.go:58-139`), for each peer in map order:

1. A peer with an empty `node_id` or no `wg_pubkey` is passed over (neither pinned nor left
   out). Upstream looks no further at the key's length: one that is there but is not 32 bytes is hashed
   and compared as it is. No coordinator sends one (its store takes keys of 32 bytes only,
   `core/model/model.go:561`). A client SHOULD ignore a peer whose `wg_pubkey` is not 32 bytes
   altogether: not pin it, and not configure it.
2. **Unknown id:** pin it as it is (trust on first use). If the store is full (4096 ids,
   `maxPins`), first forget one pin: of those whose `seen` is more than 90 days ago (`pinKeep`; exactly
   90 days is not more) **and whose node id is not in the map at hand**, the one with the oldest `seen`.
   If there is none, take the peer **without** pinning it (as it would be taken on first sight anyway). A
   map with thousands of new ids is thus no way to make a node forget the keys of the peers it has: a
   peer in the map is seen with every map, and one that comes back after a long time is held to its old
   keys wherever in the map it stands (`client/daemon/pins.go:80-93,141-157`).
   **Changed in v0.5.20:** the condition on the map at hand is new. v0.5.18 and v0.5.19 went by `seen` alone, so with a
   full store a peer that had been away for more than 90 days could lose its pin to a new id earlier in the
   same map, and was then taken with whatever keys that map showed. Going through the known peers of a map first, as
   the v0.5.19 contract advised, is not enough by itself: a peer that is left out keeps its old `seen` (3), and a new
   id later in the map could still take its place. Vectors: `vectors/pins`, "a full store".
3. **Known id, keys differ** — the `wg` digests differ, or both the pin and the map have a KEM
   key and their digests differ: the peer is **left out** (below). Its pin is not changed.
4. **Known id, same keys:** if the pin had no `kem` yet and the map has one, add it. `seen` is
   set to now when something was learned or it is more than an hour old (the state is not
   written again with every map for that alone).

The result is by node id, not by entry. A coordinator sends one entry per node id; should a map have
two with the same one, the pin (or, for an id not seen before, the first of the entries) decides, and
if any of the entries differs from it, **all** entries with that id are left out.

**Which maps are looked at** (`client/daemon/daemon.go:642-677`, `client/daemon/apply.go:190-214`):

- Every map taken from the coordinator, once §10 and §10.1 have let it through. A quarantined one
  has no peers, so nothing is learned from it and nothing left out.
- The persisted map at session start, if its lease still runs and all of its keys are there. Pins
  learned from it are written to the state with the next map that is taken.
- **Not** a map whose lease is over: it is applied in its closed form (§12.6), which has no peers. A
  start with such a map pins nothing, leaves nobody out and changes no pin.
- A client that is updated from one without pins has none in its state. It pins every peer of the
  first map it applies as it finds them, the persisted map with a running lease included; from then
  on they are held to that.

**A peer left out** is removed from the copy of the map that is applied
(`client/daemon/pins.go:110-138`):

- it is taken out of `peers`, so it is not configured as a WireGuard peer or a key-exchange
  peer, gets no route, endpoint, relay path or punch, and whatever §12 does for a peer is not
  done for it (if it was the chosen exit, the exit is "not in the map", §12.7);
- every `inbound` rule whose `peer` is its node id is dropped, and from every other rule each
  single-address source (`/32`, `/128`) equal to its `mesh_ip4` or `mesh_ip6` is removed; a
  rule left without sources is dropped. Nothing is admitted from it, by its id or its address;
- in that, addresses are compared as written: an IPv4-mapped IPv6 source (`::ffff:192.0.2.1/128`) is
  not equal to `192.0.2.1`. No coordinator sends one, and a client MAY unmap before it compares. A
  rule that had no sources to begin with admits nothing, and goes with the others when somebody is
  left out; with nobody left out the rules are used as they came;
- nothing else of the map is changed (`dns`, `exit_clients` and the tickets stay as signed;
  with no WireGuard peer holding the address, nothing arrives from it and nothing sent to it
  leaves the tunnel).

The rest of the map is applied as usual: one peer whose keys changed does not cost the node its
other peers. The map is persisted **as received** (signed), so the same filter runs on it at the
next start.

**Telling someone.** The upstream client

- logs an error when the set of left-out peers changes (`a peer's keys are not the ones its node
  id had before: the coordinator never changes a node's keys, so the peer is left out (if this is
  unexpected, the coordinator may be compromised)`, with their names;
  `client/daemon/pins.go:205-215`);
- names them in its status, `key_changes` (sorted; a peer's `name`, or its node id where the
  entry has no name; 12 §12.2.5), which the CLI prints as `LEFT OUT (keys changed): …`
  (12 §12.1.5); a node without a tunnel shows none;
- reports their **node ids**, sorted, in `key_changes` of every sync request while the map it
  holds was taken without them (03 §5.1). The coordinator only logs the report (03 §5.3): it does
  not answer it, and it is the party under suspicion.

Both lists are those of the last map the filter looked at, and stay as they are when the client
**fails closed** afterwards (§12.6: the lease ends, or the coordinator answers 401): the peers of that
map are gone then, but it was taken without the ones named, and the next sync still says so. They
change with the next map that is taken (a quarantined one empties them) and are empty after a start
with a persisted map whose lease is over (`client/daemon/pins.go:159-182`,
`client/daemon/sync.go:243-245`).

**Forgetting.** `subspace logout` forgets every pin, with the enrollment (the next network's
node ids mean nothing here; `client/daemon/daemon.go:1515-1527`). Nothing else does: there is no
command to forget one pin, and a peer that was left out stays left out until the map shows its
first keys again. A node whose keys really must change is deleted and enrolled again, which
gives it a new node id (and its peers a new pin).

**Requirements.**

- A client MUST NOT configure a peer, or admit anything from its node id or its mesh addresses,
  when a map shows that node id with a WireGuard key or a static KEM key other than the first it
  saw under that id, for as long as it remembers the first. It MUST still apply the rest of the
  map.
- It MUST keep what it remembers across restarts and across the peer's absence from maps, and
  SHOULD keep it for at least 90 days after the id was last in a map (upstream keeps it for
  good unless 4096 ids are remembered). It MUST forget it when the enrollment ends.
- A client that bounds what it remembers MUST NOT, while it takes a map, forget the keys of a node id
  that is in that map, however long ago it last saw it (v0.5.20).
- It SHOULD show the user which peers are left out and SHOULD report their node ids in
  `key_changes` (03 §5.1). It MUST NOT treat the coordinator's silence about the report as
  clearance.
- A client MUST NOT learn or replace a pin from anything but a verified map (step 1 of §10).

**What this does not cover.** A node id the client has never seen is taken on first sight, so a
new node enrolled with someone else's keys is not caught, and neither is a first map after
enrollment or after `logout`. A client built from an earlier contract has no pins; it
interoperates, without this protection. Mixed versions: a coordinator before v0.5.18 ignores
`key_changes` in the request (unknown JSON field) and logs nothing.

## 11. Mesh address and mesh ranges (`client/daemon/apply.go:260-286`)

**Mesh ranges.** From the map's `mesh_ranges` the
client uses those that are valid, canonical (`p == p.Masked()`), `/8` or longer, and lie
wholly inside one of `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`; at most
the first **8** such (`meshRanges`, `client/daemon/daemon.go:861-880`; checking only the first
address would let `192.168.0.0/13` pass). A client MUST ignore
every other range: each becomes a route into the tunnel, and a wrong one would take traffic
that was never the mesh's. The accepted ranges are routed to the mesh interface on every
apply, **including the closed form**, for as long as the tunnel is up (05), so that traffic
to a mesh address the node has no peer for (lease over, quarantine, a peer that left) is
dropped at the interface instead of leaving in clear by another route (finding #28).

**Addresses outside the ranges (finding #111).** A client MUST treat as
absent every mesh address in a map that is not inside an accepted range:

- `self.mesh_ip4`: not assigned (the address held before, if any, stays);
- a peer's `mesh_ip4` / `mesh_ip6`: left out of its `AllowedIPs`; a peer left with no
  address is **not configured at all** (no WireGuard peer, no PQ peer, no path, no relay
  use);
- an entry of `exit_clients` (*round-9*): an exit forwards only for entries that are IPv4
  addresses inside an accepted range; any other entry is left out and named with the rest
  (`exit client <addr>`; `client/daemon/apply.go:514-525`).

The rest of the map is applied. Upstream reports the ignored addresses in status ("the
network map names addresses outside the mesh's private ranges, which are ignored: …") and
logs them once per distinct set. Consequently a map without usable `mesh_ranges` gives a
client no address and no peers (see the interop note in §3).

**Addresses held twice.** A mesh address belongs to one node. If the map
gives one address to two or more peers, or to a peer and to `self` (`mesh_ip4` or
`mesh_ip6`), a client MUST leave out **every** peer that holds it (a peer is left out when any
of its in-range addresses is held twice), exactly as a peer without an address: packets from
that address couldn't be told apart, and the two datapaths would disagree on where packets to
it go (the kernel's last peer, the userspace device's first). `self` keeps its address.
Upstream names the peers left out in status ("the network map gives one mesh address to more
than one node; left out: peer <id>'s address <addr>", after the outside-ranges text, `; `
between) and logs them once per distinct set (`client/daemon/apply.go:318-338,379-382,541-559`).
A correct coordinator never sends such a map (IP allocation, 13).

**Address.** If `self.mesh_ip4` is valid, inside the ranges and differs from the current
interface address, the client sets it on the mesh interface (as a /32 host address; 05)
and makes it the inbound filter's only local address (§13.1 rule 1). The previous address
is not removed from the interface, but connections to it are cut (§13.1 rule 7).

## 12. Peers (`client/daemon/apply.go:287-539`)

### 12.1 Which peers

If the lease is valid (§12.6) and `quarantined` is false, **every** entry in `peers`
(reply-only, bare and exit entries included) that has at least one mesh address inside the
mesh ranges (§11), and no such address that another peer or `self` also holds (§11),
MUST be configured as a WireGuard peer; otherwise **no** peer is configured
and relays are released. Peers not in the map MUST be removed (and their PSKs forgotten). A
client MUST NOT configure WireGuard peers that are not in the map.

Per peer:

- `AllowedIPs` = `[mesh_ip4/32]` plus `[mesh_ip6/128]` if present, each only if inside the
  mesh ranges, and **for the chosen exit peer only, and only on a datapath that can use an
  exit** (§12.7), also the **exit prefixes** of §12.8: IPv4 without the mesh ranges and
  without the ranges no exit forwards to. Never `0.0.0.0/0`, and never a prefix that reaches
  into a mesh range beyond the peer's own address (*round-9*; until then the chosen exit was
  given `0.0.0.0/0`). Nothing else (no subnet routes). The client routes the peers' mesh
  addresses and the mesh ranges to the mesh interface (05); the exit prefixes are never routes
  of their own: what goes to an exit is routed as `0.0.0.0/1` and `128.0.0.0/1` (§12.7,
  05 §12).
- Preshared key: the current PQ-derived PSK if one exists, else a fresh **random**
  placeholder (never all-zero) until the PQ exchange completes (06).
- Persistent keepalive: 25 s only if none of this host's (first 8) local addresses is a public
  global unicast address ("behind NAT") **and** either the map lets that peer open
  connections to this node (some inbound rule names the peer's node id in `peer`, or has one
  of the peer's mesh addresses in `sources`) or the peer is the chosen exit on a datapath that
  can use one (§12.7). Otherwise off. (`client/daemon/apply.go:50-93,310-317,422-434`)
- `may_open` and `ports` do **not** change the WireGuard configuration; they are shown in
  status only. Direction is enforced by the *peer's* inbound filter.

### 12.2 Key-exchange (PQ) peers

Each peer is also handed to the key exchange (keyx, 06) with its static KEM key and an
endpoint list: `(addr of each usable candidate (§12.4), pq_port)` if `pq_port ≠ 0`,
deduplicated, **then** the relay virtual PQ address (`pqEndpoints`,
`client/daemon/apply.go:140-159`). The relay path is last and is never the only address tried
while the peer has others (06). A bare entry (§5.2) has `pq_port` 0, so the relay path is its
only PQ address until the peer's own messages show where it is. Every Init is authenticated
(06 §3.4).

Wire-form gates (`peerSince`, `capsAware`, `peerHas`, `peerLists`,
`client/daemon/apply.go:95-138,416-418,436-449`):

- The larger key-exchange fragments (06 §6.1) and tagged punch probes (`Punch2`, 07 §10.1)
  are used only toward a peer known to take them.
- If **any** peer in the map carries `caps` (§5.5), the client uses the larger fragment form
  toward exactly the peers whose `caps` list `pq-large-fragments`, and Punch2 toward exactly
  those that list `punch2`; a peer without `caps` in such a map gets the old forms. If **no**
  peer carries `caps`, the version rule applies: both forms toward a peer whose
  `client_version` `release.Since` places at or after `v0.5.8` — a release, or (*v0.5.17*) a
  build after one such as `v0.5.16-3-g…`; an empty or unordered version, including `dev`,
  gets the old forms. A v0.5.16 client gave a build string the old forms too.
- A client SHOULD read `caps` this way: it is how the coordinator tells it that a reply-only
  peer, or (toward a client older than v0.5.17) a peer on a non-release build, takes the new
  forms. With the live deployment's
  `-withhold-from-old-clients` every peer carries both (§5.5). A client that applies only the
  version rule toward a peer on a non-release build, or toward a bare entry, sends the old
  Punch, which a peer that has `punch2` for it
  drops (`client/relaynet/magicsock.go:398-407`, 07 §10.1): only the other side's probes then
  open a direct path.
- **The exchange with a response tag** (*round-9*; 06). The client uses it with exactly the
  peers whose `caps` list `pq-resp-tag` (`peerLists`): every key exchange it starts with such
  a peer is an Init2, retries included, and none it starts with any other peer is. Neither
  the rule above nor the peer's version plays a part: a map in which other peers carry `caps`
  and this one does not, a map without any `caps`, and a peer on any release all mean the
  older Init. A client MUST NOT send an Init2 to a peer whose entry in the map it holds does
  not list `pq-resp-tag` (a client without the capability never answers one, so the pair
  would stay without a key), and MUST follow the map when the name appears or goes (a peer's
  entry is without it from a coordinator restart until that peer's first report, §5.5).
  Whichever form arrives from a peer is answered in kind, whatever the map says (06).
- **Sealed frames** (*new in v0.5.19*; 06 §6.4, §7.11). The same rule with the name
  `pq-sealed-frames`, by `peerLists` alone: every exchange the client **starts** with a peer whose entry lists it is sealed, retries included, and
  one it starts with any other peer is in the clear. An answer goes in the framing of the message it
  answers, whatever the entry lists. A client
  that has the form MUST follow the map in this too, and MUST NOT fall back to the clear form because
  a peer that lists the name doesn't answer. There is no version rule.
- **The exchange on WireGuard's own path** (*new in v0.5.19*; 06 §7.12). `pq-wg-port` in a peer's
  entry, again by `peerLists`, says that this peer takes key-exchange frames at its WireGuard port. The
  client may then start an exchange there while WireGuard has a direct path to the peer. Upstream
  hands the exchange, for **every** peer, a second virtual address that stands for that path
  (`relaynet.VirtualPQWGPort`), so that what arrives there is answered there, and for a peer that
  lists the name also the leave to start on it; both only where the WireGuard socket is the client's
  own (`client/daemon/apply.go:437-449`). The address is not one of the endpoints above. What the
  names do together is in 06 §7.13.
- **Punch calls** (*v0.5.16*) go by the peer's `client_version` alone, never by `caps`
  (§12.10).

### 12.3 Relays and tickets

With a valid, non-quarantined map, `relays`, `tickets` and `relay_tickets` are passed to
the relay manager (07); otherwise it is given none (`client/daemon/apply.go:489-497`).
A client registers at a relay with `relay_tickets[<relay name>]` when the
map has one, else with `tickets`; and it sends to a peer through a relay only if the
relay's `serves` is absent or contains the peer's `tranche`. A peer whose `tranche` is
empty (a bare entry) may be carried by any relay (`client/daemon/apply.go:409-421`; details
in 07).
When connecting to a relay over TLS, after the normal chain and name checks,
the client MUST refuse the relay's certificate if its serial (lowercase hex) is in the
current map's `revoked_serials` (`client/daemon/wiring.go:271-278`,
`client/relaynet/relaynet.go:588-596`). Relay deliveries whose source key is not a current
peer are dropped (07).

### 12.4 Endpoint choice (`client/daemon/apply.go:295-309,414-415,481-488`, `client/relaynet/paths.go:546-654`)

**Usable candidates.** From `peer.endpoints` the client drops entries that are invalid, have
port 0 or an IPv6 zone, or (after unmapping) are unspecified, multicast, loopback, link-local
or inside the mesh ranges, and also those in the relay path prefix `fd73:7562:7370::/48` (the virtual addresses that stand for a peer
"through a relay", 07), in `0.0.0.0/8`, or equal to `255.255.255.255`; then it deduplicates
(`usableEndpoints`, `client/daemon/daemon.go:915-946`). The path manager also drops relay
virtual addresses from every candidate list it is given (`dedupe`,
`client/relaynet/paths.go:528-538`). A client MUST NOT use a mesh address, or an address in
the relay path prefix, as a WireGuard or PQ underlay endpoint: a peer that listed
another peer's virtual relay address as its own endpoint would otherwise have this node send
its traffic for it to that other peer through the relay. It SHOULD drop `0.0.0.0/8` and the
limited broadcast address as well. (The coordinator already filters all of these, §6.1; the
client check covers a coordinator that does not.)

**Order of use.** The usable
candidates are arranged for this node, with *Subnets* = this host's local prefixes (the up,
non-loopback interfaces' prefixes excluding link-local, loopback, `100.64.0.0/10` and IPv4
`/32`; `client/daemon/daemon.go:980-1002`) and *Public* = `self.public_addr` plus the
addresses of this node's own relay-observed mappings (userspace datapath):

- *private* := RFC 1918 / ULA / `100.64.0.0/10`; *sameNAT* := some candidate's address is
  in *Public*; *hasV6* := this host has a global, non-private IPv6 address.
- Dropped: loopback, link-local, unspecified, multicast; a public IPv6 candidate when
  `!hasV6` and it is not on a local subnet; a private candidate that is neither on a local
  subnet nor behind the same NAT.
- Order: **first** the private candidates on a local subnet when `sameNAT` or *Public* is
  empty, then private candidates behind the same NAT on another subnet; **then** the public
  candidates in the map's order; **last** private candidates on a local subnet when this
  node has a different public address (more likely someone else's network with the same
  numbers).
- **Point-to-point subnets first** (*v0.5.16*). Within the first group, a candidate on a
  *point-to-point* subnet of this node comes before the candidates on its other subnets,
  whatever order the peer listed them in. A local prefix is point-to-point when it has room
  for two hosts and no more: an IPv4 `/30` or `/31`, an IPv6 `/126` or `/127`
  (`PointToPoint`: 1 ≤ address bits − prefix length ≤ 2; an IPv4 `/32` is not among
  *Subnets* at all). The first group is sorted, stably, by: on a point-to-point subnet, then
  on another local subnet, then behind the same NAT on another subnet; the map's order holds
  within each. (A peer lists the address of its default route first, which is the shared
  network's; a cable laid between the two machines was otherwise never tried.) The other two
  groups are not reordered.

The first **4** of that list are walked (if that leaves out IPv4 or IPv6 entirely, the last
place goes to the best candidate of the missing family); the first 8 are punched toward.
The initial WireGuard endpoint is the currently selected path if any, else the first of
the walk, else the relay path. Path walking, relay fallback and authenticated punching are
specified in 07. On the kernel datapath an existing peer's endpoint is only overwritten by
a new map if it has had no handshake for 3 min or has no endpoint (roaming wins), and an
endpoint with a zone or an unspecified address is never set
(`client/datapath/kernel.go:809-821`).

Vectors (`client/relaynet/paths_traffic_test.go:328-404`), for a peer listed as
`[192.168.1.10:41820, [2001:db8:1::a]:41820, [2001:db8:1::b]:41820, 192.168.64.1:41820,
203.0.113.5:51000, 203.0.113.5:41820]`; the walk is:

| This node: *Public*; *Subnets* | Walk |
|---|---|
| `198.51.100.9`; `10.0.0.0/24` | `203.0.113.5:51000`, `203.0.113.5:41820` |
| `198.51.100.9`; `10.0.0.0/24`, `2001:db8:9::1/64` | `[2001:db8:1::a]:41820`, `[2001:db8:1::b]:41820`, `203.0.113.5:51000`, `203.0.113.5:41820` |
| `203.0.113.5` (same NAT); `192.168.1.77/24` | `192.168.1.10:41820`, `192.168.64.1:41820`, `203.0.113.5:51000`, `203.0.113.5:41820` |
| `198.51.100.9`; `192.168.1.77/24` | `203.0.113.5:51000`, `203.0.113.5:41820`, `192.168.1.10:41820` |

Point-to-point vector (`client/relaynet/call_test.go:381-399`): this node has *Public*
`203.0.113.64` and *Subnets* `10.0.0.10/24`, `10.255.0.1/30`; a peer listed as
`[10.0.0.40:41820, 10.255.0.2:41820, 10.88.0.1:41820, 203.0.113.64:41820]` (behind the same
NAT) is arranged as `10.255.0.2:41820`, `10.0.0.40:41820`, `10.88.0.1:41820`,
`203.0.113.64:41820`. `PointToPoint` is true for `10.255.0.1/30`, `10.0.0.0/31`, `fd00::1/127`,
`fd00::1/126` and false for `10.0.0.1/32`, `10.0.0.10/24`, `10.0.0.1/29`, `fd00::1/64`,
`fd00::1/128`.

### 12.5 A peer whose daemon started over (`client/daemon/apply.go:385-408,528-539`)

A node that restarts holds no PSKs and no WireGuard sessions, and toward peers it may only
answer it may have no address to start a new PQ exchange from (§5.2). So the side that can
open connections watches for the restart. A client MUST remember, per configured peer, the
last non-empty `instance` and the last non-empty `client_version` the map gave for it, and
when a later map carries a **different non-empty** value for either:

- start a new key exchange with that peer at once, replacing the PSK (06 §7.9), instead of
  waiting for its next rotation;
- when that PSK is installed, start the WireGuard handshake from this side, whichever of
  the two initiated the exchange.

A value seen for the first time, or an absent one, means nothing (the peer's own session
may be the newer one). The `client_version` rule exists for peers updated from a client
that sent no token: their first token says nothing, but their version changed. The
remembered values are dropped when the peer leaves the map. The coordinator sends `instance`
for may-open peers and for exit peers (§5 step 5), so a client re-keys at once with an exit
that restarted.

### 12.6 Failing closed, and maps that could not be applied in full

**Lease (finding #126).** A map's lease is over when **either** clock
says so: the wall clock has reached `lease_expires`, **or** as much time as the lease had
left when the map was applied has passed since then, measured so that neither a wall clock
set back nor time asleep shortens it (upstream: `wireguard.Elapsed`, which counts sleep and,
from v0.5.17, does not let a wall clock set forward end the lease early where a boot clock is
read, 06 §7.1; `client/daemon/apply.go:216-231,247-251`, `core/wireguard/noise.go:54-76`). A client
MUST NOT keep peers past that because its wall clock was set back. The check runs when the
lease ends (a timer) (`client/daemon/maintain.go:47-79`).

**Closed form (finding #28).** When the lease ends, on a 401 from sync (the coordinator
refuses the node's certificate; the sync loop keeps asking, 03 §6.1),
and for a persisted map whose lease is over, the client applies
`{self, lease_expires, mesh_domain, search_domains, dns_upstreams, mesh_ranges}` of the map it held
(after a 401 with `lease_expires` = now) with no
peers, no inbound rules, no DNS records, no relays and a zero `issued`
(`closedMap`, `client/daemon/daemon.go:847-859`; `client/daemon/apply.go:190-214`). The
effect a compatible client MUST reproduce: all peers and relay registrations are removed;
the exit node in use, if any, is no longer used: under a held choice the exit routes stay and
the node's internet traffic is dropped in the tunnel until a live map has the exit again,
under a `--fallback` choice the exit routes are removed and internet
traffic goes out directly again (§12.9; *round-9*: until then the routes were always
removed); a node that is an exit stops forwarding for its clients
(the closed form has no `exit_clients`; §12.7, §13.4); the mesh address and the routes for the mesh ranges stay, so
packets to mesh addresses are dropped at the mesh interface rather than routed elsewhere;
the mesh domain stays with the stub, which answers NXDOMAIN for every name in it; and the
short names of §14.4 are answered NXDOMAIN rather than forwarded. A quarantined map is
applied the same way for peers, relays, records and short names (its own header is kept).

**Retry (finding #112).** Each step that configures the system (address, mesh-range routes,
peers, filter, exit, DNS hook) reports failure; what failed is shown in status
and the whole map is applied again after 2 s, doubling to at most 5 min — at most 30 s
while failed closed, when what failed may be the removal of every peer
(`client/daemon/apply.go:21-29,233-258,614-645`).

### 12.7 Exit nodes (`client/daemon/apply.go:338-358,426-434,452-460,511-526`, `client/daemon/exit.go:21-318`)

The user chooses an exit with `subspace exit [--fallback] NAME` (`subspace exit off`: none; 12),
which the daemon keeps in its state as `exit_node` and `exit_hold` and applies at once by
re-applying the held map (`client/daemon/exit.go:448-537`, `client/state/state.go:50-57`).
Datapath details (routes, socket pinning, the exit host's tables) are in **05 §12**; what a map
makes a client do is this:

- **The choice** (*round-9*). `NAME` is a node's name (a DNS label) or, when it contains a
  dot, its full name (a domain name); anything else is refused (`exit node <reason>`). A
  choice is **taken only if it can be put into effect now**: on a datapath that can use an
  exit, and for an exit the current map has for this node (the match of the next item, on a
  map whose lease is valid and that is not quarantined). Otherwise nothing is saved and the
  call fails with `exit node NAME not chosen: WHY`, where `WHY` is one of the texts below.
  With the tunnel down the map is not looked at: the choice is taken if the session to come
  will run a datapath that can use an exit. `off` is always taken, and takes effect even if
  the state can't be saved; a choice that can't be saved is not put into effect (`the choice
  of exit node could not be saved, and is not in effect: …`). `exit_hold` is true unless the
  choice was made with `--fallback` (§12.9); a state written by a client from before
  *round-9* has `exit_node` without `exit_hold` and goes on as a `--fallback` choice until it
  is made again. **Logging out forgets the choice**, in the state and in the running daemon:
  the next enrollment's map may name an exit of the same name, which nobody chose
  (`client/daemon/daemon.go:1493-1528`).
- **The choice is of a node, not of a name** (*v0.5.18*; `client/daemon/apply.go:345-356`,
  `client/daemon/exit.go:487-508`, `client/state/state.go:83-87`). With the name, the daemon
  keeps the **node id** of the exit it stands for (`exit_node_id` in its state): the id of the
  matching peer of the next item at the moment of the choice or, for a choice made with the
  tunnel down or by a client from before v0.5.18 (no id kept), the id of the first matching peer
  a map shows afterwards. From then on a matching peer **with another node id** is not the exit:
  the exit was enrolled again, or another exit took the name, and nobody chose that machine. No
  peer gets the exit prefixes, `WHY` is `the exit node NAME is now another node (it was enrolled
  again, or another node took the name): choose it again to use it (subspace exit NAME)`, and
  what becomes of the node's internet traffic is as for any unavailable exit (§12.9: held, unless
  the choice was made with `--fallback`). Running `subspace exit NAME` again takes the new
  node's id. A client MUST NOT send internet traffic to an exit other than the node its user
  chose because that node's name moved; a client that keeps only the name MUST treat a change of
  the named peer's node id or keys as the exit having gone (§10.2 leaves out a peer whose keys
  changed under the same id, which has the same effect).
- **Which peer.** With a valid, non-quarantined map, the chosen exit is the peer with
  `exit: true` and a non-empty `name` whose `name` equals the choice (byte-exact) **or whose
  `fqdn` equals it without regard to case** (*round-9*: the full name). There must be exactly
  one: with none, `WHY` is `the map has no exit node NAME for this node (master node exit)`;
  with more than one, `the map has more than one exit node called NAME: choose it by its full
  name (subspace peers)`, and no peer is the exit (until *round-9* the first in map order
  was). Without such a map `WHY` is `this node is quarantined` or `this node has no current
  network map (the coordinator has not been reached)` (`exitChoice`,
  `client/daemon/exit.go:132-162`).
- **Using an exit.** Only a datapath that can route all traffic into the tunnel can use an
  exit; upstream's userspace datapath can (Linux and macOS), its kernel datapath can't. On
  such a datapath, if the map has the chosen exit and that peer is configured as a peer at all
  (§12.1), the client adds the exit prefixes (§12.8) to that peer's `AllowedIPs`, gives it the
  25 s keepalive when behind NAT (§12.1), and turns the exit on: every socket of the daemon
  (WireGuard, key exchange, relays, coordinator) is pinned to the physical interface that
  holds the default route, and then `0.0.0.0/1` and `128.0.0.0/1` (and `::/1`, `8000::/1`, so
  that IPv6, which no exit carries, is dropped in the tunnel rather than leaving outside it)
  are routed into the mesh interface. An IPv4 route that can't be added fails the step
  (`routing internet traffic into the tunnel: …`; the routes are taken back, the status
  says `internet traffic can't be routed into the tunnel: …`, and the map is applied again,
  §12.6); an IPv6 route that can't be added, and (*v0.5.18*) a guard that could not be put in
  place (§12.9), is a warning (`not everything is held to the exit node: …`; up to v0.5.17
  `IPv6 is not kept off the other interfaces: …`) and the exit is used all the same. If the map has the exit but the peer was
  left out (§11), `WHY` is `the map's exit node NAME is not among this node's peers (see the
  errors above)`.
- **A datapath that can't use an exit** (upstream: the kernel datapath). `subspace exit NAME`
  is refused there: `WHY` is `this node's tunnel runs on kernel WireGuard, which can't use an
  exit node (the daemon's -userspace)` (*round-9*; until then the choice was kept). A choice
  already in the state is shown with that text as its error, and **nothing else differs from
  having chosen none**: no peer gets an exit prefix, the exit peer gets no keepalive on
  account of being the exit, no route is added and no socket is pinned
  (`client/daemon/apply.go:426-434`, `client/daemon/exit.go:36-43,206-212`). A Linux daemon
  whose state holds a **held** choice takes the userspace datapath when it next brings the
  tunnel up, unless `-kernel` forces the other (`client/daemon/daemon.go:1954-1983`; 05).
  The map is the same as any other node's: the coordinator records the datapath a node reports
  (03 §5.1) but does not look at it when it builds maps, so the exit is still listed with
  `exit: true` (§5).
- **The chosen exit is not available** (the map has no such exit for this node, the node is
  not allowed to use it any more, the map is closed or quarantined, no map has arrived yet, or
  no interface holds a default route): no peer gets the exit prefixes. What becomes of the
  node's internet traffic is the choice's to say (§12.9): **held** (the default), the routes
  into the tunnel stay and the traffic is dropped there; with `--fallback`, the exit routes
  are removed, the sockets unpinned, and internet traffic goes out directly as before. Either
  way the status carries `WHY`. A client MUST NOT route internet traffic to a peer the map
  does not mark `exit: true`.
- Routing internet traffic into the tunnel or out of it again, and every change of network
  while it is routed, re-pins the sockets to the interface with the default route and makes
  new connections to the coordinator and the relays (a *kick*, 03 §6.5). While the sockets
  are pinned the daemon looks up the names it needs itself (the coordinator's, the relays')
  over pinned sockets as well (*round-9*; 05 §12).
- **Serving as an exit.** If `self.exit` is true and the map is valid and not quarantined, the
  client hands the `exit_clients` that are IPv4 addresses inside the accepted mesh ranges
  (§11) and those ranges to the datapath: the inbound filter then passes packets from those
  addresses to public IPv4 destinations (§13.4) and the host forwards and NATs them (05 §12).
  It does so on every apply while there are clients, not only when the list changed: the mesh
  ranges and the host's own addresses are part of what an exit refuses to forward to, and they
  may have changed. Only the userspace datapath on Linux can serve. On the userspace datapath
  of another OS the apply step fails with `serving as an exit node: an exit node must be a
  Linux host` (shown in status, retried like any failed step); on the kernel datapath nothing
  is tried and the status says `this node's tunnel runs on kernel WireGuard, which can't
  forward for the exit's clients (the daemon's -userspace)` (*round-9*; until then that too
  was a failed step). An exit whose kernel lacks a limit on its clients' connections serves without it,
  and says so in `exit_serve_warning` (new in v0.5.22; §13.4, 12). An empty `exit_clients`, or a map
  without `self.exit`, stops the forwarding (the exit's table is removed, and IPv4 forwarding is put back as it was before
  the role; 05 §12).

Requirements on a client, whatever it implements of the above:

- It MUST NOT add any prefix other than the peer's own mesh addresses to a peer's `AllowedIPs`
  unless that peer is the exit it chose, the current map marks it `exit: true`, and its
  datapath can use an exit. A client that does not implement exit nodes never adds one.
- What it adds for the exit MUST NOT contain a mesh address: neither `0.0.0.0/0` nor any
  prefix that overlaps one of the map's mesh ranges (§12.8). Every mesh address stays with the
  peer that holds it, in both directions, and one that no peer holds leads nowhere.
- It MUST NOT install a route of prefix length 0 into the tunnel on any datapath. Upstream's
  two datapaths both leave a `/0` out of the routes they derive from allowed IPs
  (`client/datapath/kernel.go:822-826`, `client/datapath/userspace.go:200-204`); only the
  exit routes above send internet traffic into the tunnel, and only together with the pinned
  sockets.

**Changed since v0.6.0-next.** A v0.6.0-next client added `0.0.0.0/0` to the chosen exit peer
before it looked at the datapath, so on the kernel datapath the peer was configured with it
and the prefix was routed to the interface; at `2b5e305` it added `0.0.0.0/0` on the userspace
datapath only. From *round-9* on no peer is ever given `0.0.0.0/0`: the exit peer gets the
exit prefixes, and a packet is taken from a peer only where that peer is the longest-prefix
match for its source (§13.1). An exit node needs no change for this: what its clients send
it, and what it sends back, is the same traffic as before.

**Interop note (userspace datapath).** The exit prefixes are added to the peer whenever the
exit is chosen and present in the map, before the default-route interface is looked for and
the exit routes are added. If one of those steps fails (`exit_error`, 05 §12.4), the peer
keeps the exit prefixes while no exit route exists: nothing is sent to it but mesh traffic,
and packets from it with a public IPv4 source are still judged by the filter, which passes
only replies to connections this node opened (§13.1).

### 12.8 The exit prefixes (*round-9*; `client/filter/filter.go:326-418`)

The prefixes the chosen exit peer is given beside its own mesh address (`ExitRoutes`) are all
of IPv4 that an exit forwards to: `0.0.0.0/0` with these **blocked** ranges (`ExitBlocked`)
cut out, as the smallest set of prefixes that covers exactly the rest, in address order:

- `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `168.63.129.16/32`,
  `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
  `224.0.0.0/3`;
- every IPv4 range of the map's accepted mesh ranges (§11).

These are the ranges of §13.4, so the exit peer is sent nothing an exit would drop, and
nothing is taken from it under a source an exit has nothing to send from. An accepted mesh
range lies inside `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16` (§11), which the first
list already cuts out, so with upstream's client the result is always the same **96**
prefixes:

```
1.0.0.0/8 2.0.0.0/7 4.0.0.0/6 8.0.0.0/7 11.0.0.0/8 12.0.0.0/6 16.0.0.0/4 32.0.0.0/3
64.0.0.0/3 96.0.0.0/6 100.0.0.0/10 100.128.0.0/9 101.0.0.0/8 102.0.0.0/7 104.0.0.0/5
112.0.0.0/5 120.0.0.0/6 124.0.0.0/7 126.0.0.0/8 128.0.0.0/3 160.0.0.0/5 168.0.0.0/11
168.32.0.0/12 168.48.0.0/13 168.56.0.0/14 168.60.0.0/15 168.62.0.0/16 168.63.0.0/17
168.63.128.0/24 168.63.129.0/28 168.63.129.17/32 168.63.129.18/31 168.63.129.20/30
168.63.129.24/29 168.63.129.32/27 168.63.129.64/26 168.63.129.128/25 168.63.130.0/23
168.63.132.0/22 168.63.136.0/21 168.63.144.0/20 168.63.160.0/19 168.63.192.0/18
168.64.0.0/10 168.128.0.0/9 169.0.0.0/9 169.128.0.0/10 169.192.0.0/11 169.224.0.0/12
169.240.0.0/13 169.248.0.0/14 169.252.0.0/15 169.255.0.0/16 170.0.0.0/7 172.0.0.0/12
172.32.0.0/11 172.64.0.0/10 172.128.0.0/9 173.0.0.0/8 174.0.0.0/7 176.0.0.0/4 192.0.1.0/24
192.0.2.0/23 192.0.4.0/22 192.0.8.0/21 192.0.16.0/20 192.0.32.0/19 192.0.64.0/18
192.0.128.0/17 192.1.0.0/16 192.2.0.0/15 192.4.0.0/14 192.8.0.0/13 192.16.0.0/12
192.32.0.0/11 192.64.0.0/10 192.128.0.0/11 192.160.0.0/13 192.169.0.0/16 192.170.0.0/15
192.172.0.0/14 192.176.0.0/12 192.192.0.0/10 193.0.0.0/8 194.0.0.0/7 196.0.0.0/7
198.0.0.0/12 198.16.0.0/15 198.20.0.0/14 198.24.0.0/13 198.32.0.0/11 198.64.0.0/10
198.128.0.0/9 199.0.0.0/8 200.0.0.0/5 208.0.0.0/4
```

(This list was produced by upstream's `ExitRoutes` for the mesh ranges `10.96.0.0/12`, for
`192.168.44.0/24` with `172.20.0.0/14` and `fd7a:5ab::/48`, and for none; the three agree.
Upstream's test checks that every IPv4 address is in exactly one of the two sets, that no
prefix overlaps a blocked range and that none has length 0,
`client/filter/exit_test.go:178-246`.)

The prefixes go to the WireGuard device as allowed IPs of the exit peer, for sending and for
the source check alike (§13.1). They are **not** routes: the datapath derives routes from the
peers' mesh addresses only (§12.1), and a datapath that can't use an exit ignores them
(`client/datapath/datapath.go:43-49`, `client/datapath/userspace.go:186-211`). The userspace
filter is told the same set, as where an answer can come from (§13.5).

A compatible client that uses an exit MUST give the exit peer prefixes that contain no mesh
address, and SHOULD give it exactly the set above; a wider set (for instance one that keeps
`168.63.129.16`) is sent to the exit and dropped there (§13.4).

### 12.9 Holding traffic to a chosen exit (*round-9*; `client/daemon/exit.go:74-114,198-318`)

A node whose user chose an exit sends its internet traffic into the tunnel, and its daemon's
own sockets stay outside it. What happens while the exit is **not usable** depends on
`exit_hold`:

| Choice | Exit usable | Exit routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) | The node's internet traffic | Status (12) |
|---|---|---|---|---|
| none | | removed | goes out directly | |
| held (`subspace exit NAME`, the default) | yes | in place | through the exit (IPv4; IPv6 is dropped in the tunnel) | `exit_active` |
| held | **no** | **stay in place** | **dropped in the tunnel**: no peer has the exit prefixes, so the device has nowhere to send it | `exit_blocked`, `exit_error` = why |
| `--fallback` | yes | in place | through the exit | `exit_active` |
| `--fallback` | no | removed, sockets unpinned | goes out directly | `exit_error` = why |

*Usable* means: the map is valid and not quarantined, it has exactly one exit peer that
matches the choice (§12.7), that peer is configured (§12.1), a physical interface holds a
default route to pin the sockets to, and the IPv4 exit routes could be added.

- **From the start.** A session that has no map yet is put under the choice as soon as its
  datapath is up: with a held choice the exit routes are added and internet traffic waits in
  the tunnel for the first map that has the exit (`holdExit`, `client/daemon/wiring.go:246-249`).
  The same holds whenever the map is replaced by its closed form (§12.6).
- **Only `subspace exit off` sends held traffic out directly again** (or choosing with
  `--fallback`). An exit that left the map, a lease that ran out, a quarantine, a coordinator
  that can't be reached: none of them does. The daemon's own sockets are pinned whenever a
  default-route interface is found, so the sync that brings the exit back does not depend on
  the traffic it holds. While the tunnel is down because the user took it down (`subspace down`,
  `subspace logout`) nothing is held.
- **Across a restart** (new in v0.5.22; Linux). When the tunnel ends to come back (the daemon is
  stopped, runs its new binary after an update, or replaces a session that failed) and the choice is a
  held one, the routes go with the tunnel, but the table that holds the traffic (the last items of this
  list; 05 §12.2) stays, for **60 s** at most: until the next session takes it over, or its lease ends.
  So for that minute the host's internet traffic goes nowhere, and what may leave is what may leave with
  the exit on. If no daemon starts again, traffic goes out directly after the minute. The daemon logs
  `exit node: internet traffic stays held until the tunnel is back, for a minute at most`
  (`client/daemon/daemon.go:543-554`, `client/daemon/exit.go:428-446`,
  `client/datapath/outguard.go:21-33,138-162`). After a daemon that was killed the table has what is left
  of its own lease (10 min at most); under systemd the unit's `service-stopped` (12) cuts that to 60 s,
  and never makes it longer (`client/datapath/outguard.go:188-206`,
  `client/cmd/subspace/stopped.go:25-52`). `subspace exit off`, `down`, `logout` and `uninstall` take the
  table away at once, and so does a session that starts without a held choice, or on the kernel datapath
  (`client/daemon/wiring.go:179-184`); a `--fallback` choice leaves none. On macOS nothing stays: from the
  end of one session to the start of the next, traffic goes out directly. Nor is anything held from the
  host's boot until its daemon starts.
- **Routes that can't be removed.** If the exit routes can't be removed when they should be
  (the choice was turned off, or a `--fallback` exit went away), the sockets stay pinned, the
  status says `internet traffic still goes into the tunnel: …`, and the removal is tried again
  with the next apply.
- **No default-route interface.** Under a held choice the routes are added all the same and
  the step fails (`using the exit node: …`, retried): nothing leaves until the network has a
  default route. Under a `--fallback` choice the routes are removed and the error is shown.
- **Names.** While internet traffic is routed into the tunnel under a held choice (exit in
  use or not), the mesh DNS stub takes all of the system's queries and asks only resolvers
  that are reached through the tunnel (§14.5). Under a `--fallback` choice names are looked
  up as without an exit.
- The status fields are `exit`, `exit_hold`, `exit_active`, `exit_blocked`, `exit_error`,
  `exit_warning` (12); upstream's CLI prints a blocked node as `exit node NAME chosen but not
  available; internet traffic is BLOCKED until it is (subspace exit off sends it out
  directly): WHY`.
- **Held by a table, not by routes alone** (*v0.5.18*). The four exit routes take traffic into
  the tunnel only until the system has a more specific route for a destination, and the network a
  node happens to be on can hand it such routes (DHCP classless static routes, option 121; IPv6
  router advertisements): traffic for those destinations then left by that network, in clear,
  with the exit "in use". So whenever the exit routes are in place — exit usable or not, held
  or `--fallback` — the upstream client also drops, in the host's packet filter, whatever would
  leave by any interface other than the tunnel for an address of the public internet, except
  the daemon's own traffic. What may still leave beside the tunnel: the daemon's sockets
  (WireGuard, key exchange, coordinator, relays, its name lookups), traffic to addresses that
  are not the public internet's (the LAN, link-local, multicast), and a DHCP client's requests.
  An address in the map's mesh ranges goes through the tunnel or nowhere. The table and its
  rules, per OS, are in **05 §12.2**. When the routes are removed the guard is removed first, except at
  the end of a session that is to come back (above).
- **Where the guard can't be put in place** (the daemon's sockets can't be marked, nftables refuses
  the table, pf doesn't evaluate the anchor, the tunnel has no address yet) the exit is used all the
  same: this is a warning and not an error, and the choice, held or not, is unchanged by it. The
  user is told, for as long as it is so: status has `exit_warning` = `not everything is held to the
  exit node: traffic is not held to the tunnel (a route from the network this node is on can take it
  out beside the exit): WHY`, the CLI prints it as `warning: …`, and the daemon logs it once. The next
  apply tries again; a guard that is lost between two applies is logged and put back by the watch of
  the tables, and shows in status from the next apply on (`client/daemon/exit.go:240-254`,
  `client/datapath/userspace.go:405-412`, `client/datapath/outguard.go:75-136`,
  `client/cmd/subspace/main.go:332-335`).

Requirements. A client that offers exit nodes SHOULD hold by default, as upstream does, and
SHOULD show which of the two a choice is. Under a held choice it MUST NOT let the node's
internet traffic leave outside the tunnel because the exit is unavailable, from the moment
the tunnel is up; and it MUST keep its own traffic to the coordinator and the relays outside
the tunnel, or the exit could never come back. While internet traffic is routed into the tunnel
it SHOULD also keep it there against more specific routes that appear on the host (upstream does
since v0.5.18, with a packet filter table), and it SHOULD hold the traffic across a restart of its own
daemon, for a time that ends by itself (upstream: v0.5.22, on Linux, for a minute). Where it can't keep it
there, because the guard could not be put in place or because its platform offers it none, it MAY use the exit all the same, and then SHOULD tell
the user, for as long as that is so, that not everything is held to the exit (05 §12.2 states the
same rule). This is the client's own behaviour: neither
the coordinator nor the exit node can tell a held choice from a `--fallback` one, and the map
has no field for it.

### 12.10 What punch calls read from the map (*v0.5.16*; `client/daemon/apply.go:414-418`, `client/daemon/wiring.go:43-45,370-380`)

Punch calls (a relayed peer is asked, through the relay, to probe this node's addresses) are
specified in **07 §10.2**. Three things in a map gate them:

- **Whom a node calls.** A client sends punch calls only toward a peer whose entry carries a
  `client_version` that `release.Since` places at or after **`v0.5.16`** — a release, or
  (*v0.5.17*) a build after one (`peerSince`, as in §12.2; `relaynet.PeerInfo.Call`). There is no `caps` name for calls, and
  `-withhold-from-old-clients` does not stand in for the version. So no call goes to a peer in
  a **bare** entry (it has no `client_version`, §5.2), to a peer that has not synced since the
  coordinator started (§7.4), to a peer on `dev` or another unordered version, or to a peer on
  v0.5.15 or earlier (`v0.5.15-9-g…` included). A v0.5.16 client also calls no build version.
  A client MUST NOT send a punch call to a peer the map does not show at or after v0.5.16 (an
  older client does not know the frame, 07).
- **Whose calls a node answers, and where it probes.** A call is taken from any current peer
  of the map, reply-only and bare ones included, with no look at that peer's version or
  `caps` (the caller is authenticated by the pair's punch key, 07). Of the addresses a call
  lists, the node probes only those it would take from a map as that peer's candidates
  (`usableEndpoints`, §12.4): in particular **none inside the mesh ranges of the map last
  applied**, and none at all before a map has said what the mesh ranges are (`callFilter`,
  `client/daemon/wiring.go:370-380`). The ranges of a closed form count (§12.6): it keeps
  `mesh_ranges`.
- **Which of its own addresses a node lists** (*v0.5.18*; `client/daemon/apply.go:417`,
  `client/daemon/wiring.go:314-323`, `client/relaynet/magicsock.go:642-650`). For a peer whose
  entry has `call_mapped_only: true` (§5 step 5, §8.3) every call the node sends to that peer —
  the unasked ones while the peer is relayed and the answers to the peer's own calls alike —
  lists only the mappings relays showed this node (at most two distinct ones, address and port
  as the relays reported them; the second part of the list of 07 §10.2), and
  **no address of any of its interfaces**. With no mapping known the list is empty and no call is
  sent. For every other peer the list is as before: interface addresses first, then the
  mappings. A client that knows the field MUST honour it; a client built from an earlier
  contract lists everything to every peer, which is what the field is there to stop.

Up to v0.5.17 the coordinator did nothing for punch calls. From v0.5.18 it sets
`call_mapped_only`, and nothing else: no capability, no change in whom a node calls. A
coordinator at v0.6.0-next … v0.5.17 serves v0.5.18 clients' calls as before (it passes
`client_version` on and sends no mark, so a v0.5.18 client lists its interface addresses to
gate hosts too, as every client did).

## 13. Inbound packet filter

### 13.1 Normative semantics (both datapaths)

Applies to packets **arriving from the mesh** (decrypted, on the mesh interface).
Outbound traffic is not filtered, except on cut connections (rule 6) and, on the userspace
datapath, packets that are not this node's own (§13.5). An exit node's
forwarding for its clients is the one exception to rule 1 and is specified in §13.4.

1. **Destination check (finding #22).** A *new* connection MUST be admitted only if the
   packet's destination is the node's own mesh address (the `self.mesh_ip4` it has assigned;
   upstream assigns no IPv6 address, §11). Packets to any other address — other addresses of
   the host, containers or anything the host would forward to — MUST NOT open a connection,
   and nothing new arriving on the mesh interface may be forwarded (there are no subnet
   routes), except an exit client's packets on an exit node (§13.4). (Datapath differences
   for packets of existing connections: §13.3.)
2. A packet belonging to a connection that this node opened, or that was already
   admitted and not revoked (rule 6), MUST pass (stateful connection tracking).
3. Otherwise it is a *new* connection; it MUST pass only if some inbound rule has a
   `sources` prefix containing the packet's source address **and** a `ports` range with
   the packet's protocol (`tcp`/`udp`) containing its destination port.
4. **ICMP.** Of all ICMP/ICMPv6 types, only an **echo request** (ICMP type 8, ICMPv6 type
   128) may start a connection, and it MUST pass from any source that has at least one
   inbound rule (any ports); every other type from such a source (timestamp, information,
   router or neighbour messages, …) MUST NOT start one. An echo this node sent admits only
   the matching echo *reply*, never the peer's echo requests or any other ICMP type: a ping
   to a peer (or an ICMP error this node sent it) MUST NOT open ICMP from that peer (§13.2).
   An **ICMP error** (ICMPv4 types 3, 11, 12; ICMPv6 types 1–4) MUST pass only as related to
   a live, unrevoked connection, and only if it comes from that connection's **far end** (the
   peer's mesh address at the other end of the connection) **and** is addressed to this
   node's own mesh address; an error from any other peer about the connection, or one
   addressed elsewhere, MUST be dropped. (Otherwise any peer could end the node's connections
   to other peers, or on its other interfaces, with errors of its own making.)
5. Everything else MUST be dropped silently.
6. **Revocation (finding #23).** When the inbound rules change, every
   tracked connection that a *peer* opened and that the new rules would not admit as new
   (rule 3/4, judged on its source address, protocol and destination port) MUST be cut:
   its further packets are dropped. Connections *this node* opened MUST NOT be cut. **A cut
   connection stays cut in both directions** (finding #61):
   this node's own packets on the tuple (a server still answering, a retransmission, a
   keepalive) MUST NOT be sent into the tunnel and MUST NOT re-open the tuple as a
   connection of this node's, whose "replies" would then pass.
6a. **Across a daemon restart** the same holds: a connection admitted before the restart
   passes afterwards only if the rules now in force admit it (userspace: §13.2 "Carry-over";
   kernel: conntrack entries from peer sources this process has not judged yet are checked
   against the first rules it installs, §13.3).
7. When the node's mesh address changes, tracked connections to the old address MUST be
   cut.
8. Until the mesh address is set and the first map is applied, and whenever the applied
   rule list is empty, no new inbound connection is admitted.
9. **Linux:** packets addressed to the mesh address that arrive on any
   interface other than the mesh interface and `lo` MUST be dropped. Linux answers for a
   local address on every interface, so a host on the same link as another interface could
   otherwise reach the mesh address with no policy applied. **The address that counts is the one the
   packet arrived with** (made exact in v0.5.19): the rule MUST come before the host's own address
   translation, so that it holds for what the host publishes on the mesh address by rewriting the
   destination, such as a container's port. One exception is allowed there: packets from the host's
   own bridges, which have nothing but the host's containers and virtual machines on them, may reach
   such a published port; a service of the host itself stays closed to them (05 §9.1 has the whole of
   it). The kernel datapath's table carries the rules; the userspace datapath installs a table with
   only these, and if that fails the address is still set and the failure is shown in status (§13.3;
   05). Both datapaths notice when the table is gone and put it back (§13.3).
10. **Kernel datapath only:** at most **4096** connections per peer source address through
   the interface (the first packet of a new one beyond that is dropped), and the table stops passing anything
   through the interface, in either direction, **10 minutes** after the daemon last renewed
   it (§13.3). (The userspace filter's own table limits, §13.2, play the first part there; a
   userspace datapath dies with its daemon.)

Source spoofing is prevented by WireGuard `AllowedIPs` (a peer can only originate
packets from its own mesh addresses). The chosen exit peer (§12.7; on a datapath that can use
an exit) also holds the exit prefixes (§12.8),
so packets from it may carry any IPv4 source inside them, which is never a mesh address; they
still pass only as replies to connections this node opened
(rule 2), never by an inbound rule, whose `sources` are other peers' addresses.

**Source check by longest prefix (*round-9*).** A device on which a peer may hold more than
single addresses MUST take a decrypted packet from a peer only if that peer is the
**longest-prefix match for the packet's source address over all peers' allowed IPs**: only
if a packet sent *to* that address would be sent to the same peer, as kernel WireGuard does.
That the source lies somewhere in the sender's own allowed IPs is not enough: another peer's
address could lie inside a wider prefix. Upstream's userspace device applies it to every
packet (`client/wgdev/device.go:862-868,1668-1677`); vectors: with peer A holding
`10.96.0.2/32` and the exit peer E holding a prefix that contains it, a packet from E with
source `10.96.0.2` is dropped and one from A passes; a mesh address that no peer holds is
neither sent to the exit nor taken from it (`client/wgdev/ownership_test.go:82-139`). With
the exit prefixes of §12.8 no such overlap exists in the first place; the check is what keeps
that true for any set of allowed IPs.

The filter is destination-side, so these rules bind only the receiving node.

### 13.2 Userspace datapath (macOS; Linux behind NAT or TUN fallback) (`client/filter/filter.go`)

- Hook: every packet the OS sends into the tunnel is judged and recorded when it is read
  from the TUN (`OutboundAllowed`; a packet on a revoked tuple is dropped there, and from
  *round-9* so is a packet whose source is not the node's own mesh address, §13.5);
  every decrypted packet is checked (`Inbound`) before it is written to the TUN
  (`client/datapath/userspace.go:65-108`, `client/filter/outbound.go:7-80`). (v0.5.19) On Linux
  up to 32 packets that wait in the TUN are read, encrypted and sent together
  (`client/wgdev/device.go:829-841`, `client/wgdev/batch.go:39`; 05). Each is judged by itself, in the
  order it was read, exactly as alone; one that is refused is left out and still counts as one of the
  32, so that packets the filter refuses can't keep the ones already encrypted waiting. The datapath
  passes the mesh address to the filter on `SetAddress`
  (`client/datapath/userspace.go:165-173`); a new filter admits nothing until it has both a
  local address and rules (`client/filter/filter.go:228-231`).
- **Destination:** any inbound packet whose destination is not the local address is
  dropped — including packets that would match an existing flow
  (`client/filter/filter.go:681-684`). `SetLocal` removes every flow whose local address is
  no longer local (`client/filter/filter.go:248-260`).
- Flow key: `(protocol, remote addr:port, local addr:port)`. **ICMP/ICMPv6 echo:** the 16-bit echo identifier (bytes 4–5 of the ICMP header) stands in the
  port slot of **whoever sent the request**, the other port being 0, so a ping from the
  peer and a ping to the peer are different flows and each admits only its own direction
  (`client/filter/filter.go:595-621`). Each flow records whether the remote side opened it (*inbound*) and
  whether packets were seen from each side.
- **Lifetimes** (`client/filter/filter.go:44-64,629-644,730-756,924-933`), counted from the
  last packet **this node** sent on the flow (and from the admitting packet for a
  peer-opened flow): packets from the remote side never extend a flow (they can only end
  the *opening* state below).
  UDP **2 min**; ICMP echo **30 s**; TCP **15 min** while packets were seen one way only,
  and **24 h once packets were seen both ways** (so an idle ssh or database connection is
  not cut). TCP: a RST in
  either direction ends the flow at once (the RST itself passes inbound); the first FIN in
  either direction marks the flow *closing*: it expires **30 s** later, and each further
  packet this node sends on it extends it by another 30 s.
- **Peer-opened TCP before its handshake completes:** a TCP flow the remote
  side opened with a SYN is *opening* and lives **60 s** past this node's last packet
  (`openingTimeout`) until the remote side sends a non-SYN packet after this node has sent
  something on the flow (the final ACK of the handshake); only then is it *established* and
  gets the 24 h lifetime (its expiry is moved out by the difference at that moment). Packets
  this node sends alone (SYN-ACK retransmissions, data) never make it established. A FIN
  still starts the 30 s *closing* lifetime. An opening flow is saved as not established
  (`est` false) across a restart. (Counted as established as soon as this node answered, a
  peer that sent SYNs and never completed a handshake would hold 24 h entries in the table.)
  A compatible userspace filter SHOULD give a half-open peer-opened
  connection a short lifetime like this.
- **Outbound tracking:** an outbound TCP packet starts a flow only if it is a SYN without
  ACK or FIN (a reply to a dropped inbound packet must not open a hole); a new SYN on a
  tuple this node used before clears *closing* and "seen from the remote side". UDP
  packets start a flow. ICMP: only an echo **request** starts one; an echo reply without a
  flow, and any ICMP error this node sends, start nothing
  (`client/filter/outbound.go:21-80`). From *round-9* a packet starts a flow only toward an
  address a peer holds or carries; a packet to any other address is passed on without one
  (§13.5).
- **New inbound:** TCP requires SYN set and ACK, RST and FIN clear; a packet with no flow
  that is not such an opening is dropped. UDP datagrams matching a rule create a flow (so
  the reply direction and further datagrams pass). ICMP: only echo request (type 8 /
  ICMPv6 128) is admitted as new; an echo request on a tuple this node opened is judged as
  new and leaves the flow alone; an echo reply passes only on a live, unrevoked flow this
  node opened.
- **ICMP errors:** ICMPv4 types 3, 11, 12 and ICMPv6 types 1–4
  pass only if the packet they quote parses, its destination is the error's source (the
  same peer), its source is a local address, and it belongs to a live, unrevoked flow
  (looked up as `(quoted protocol, quoted destination, quoted source)`); they change no
  flow. Every other ICMP type is dropped (`client/filter/filter.go:612-620,685-695`). This is
  rule 4's "far end, to own address" test.
- **Re-check on a tracked tuple:** a TCP SYN (without ACK) on a tuple that has a
  peer-opened flow is judged against the rules as a new connection; if denied, the flow is
  removed and the SYN dropped (`client/filter/filter.go:713-729`).
- **Revocation** (`client/filter/filter.go:233-246`): on every `SetRules`, each peer-opened
  flow is re-judged with the new rules and marked *revoked* if they no longer admit it
  (and un-marked if they do again). A revoked flow is a tombstone: it passes nothing
  inbound except a fresh, allowed opening, and nothing outbound; this node's
  attempts to send on the tuple keep the tombstone alive (15 min from the last one) so it
  cannot be re-opened as an outbound flow. Flows this node opened are never revoked.
- **Carry-over across a restart (`client/filter/filter.go:420-507`,
  `client/datapath/userspace.go:45-47,121-129,255-263`).** On close the datapath writes the
  flow table to `<state dir>/flows.json` (0600); the next process reads and deletes it and
  takes it if it is at most **2 minutes** old, so a restart or update does not cut every
  connection into the node. Nothing is admitted on the file's word alone: every restored
  peer-opened flow starts *revoked* and passes nothing until the first `SetRules` has judged
  it against the current rules; flows to an address that is not local go with `SetLocal`;
  every flow keeps its expiry, and one further out than a flow of its kind can have is
  refused. (The peers are not known when the table is read: a restored flow this node opened
  is counted against the budget of flows beyond the peers, below, and works as before.) File
  format (informative, private to the client):
  `{"at": time, "flows": [{"proto", "remote", "local", "exp", "inbound"?, "closing"?, "est"?, "until"?}]}`;
  `exp` is capped at 15 min from the save, with the real expiry in `until`.
- **Table limits** (*round-9*: three budgets; `client/filter/filter.go:66-77,110-200,812-922`).
  Flows are of three **kinds**, and a flow is only ever pushed out by one of its own kind:
  (a) flows a peer opened; (b) flows this node opened to a peer's own address; (c) flows this
  node opened to an address beyond the peers (the internet, through the exit; §13.5). Each
  kind holds at most **65 536** flows. In kinds (a) and (b) one remote address holds at most
  **4096** flows of that kind (65 536 / 16); kind (c) has no per-address share. A new flow for
  a remote address at its cap evicts one of that address's flows of the same kind. When the
  kind is full, expired entries are collected (at most once per second, over the whole table);
  if it is still full, a flow of the remote address holding the most flows of that kind is
  evicted (in kind (c), one of its own). Which flow gives way: in kind (a) the least recently
  used (LRU order = last packet *this node* sent, or creation); in kinds (b) and (c) an
  **unanswered** flow (one the remote side has sent nothing on; a new SYN on a reused tuple
  makes it unanswered again) before an answered one, the least recently used first among
  each. **Changed in v0.6.0** (`client/filter/filter.go:812-973`) for a remote address at its cap: first its expired flows
  (looked for once a second); then its *ended* ones, TCP connections that both sides have closed and each has seen the other's
  FIN acknowledged; then, of flows this node opened, the unanswered one longest unused, but only while more than a quarter
  of the share is unanswered or that one has waited for 5 s; then the least recently used. A UDP flow the rules have cut
  (*revoked*, below) never gives way, because this node's next datagram would open it again as its own: a peer whose share is
  full of those gets no new flow in until they expire. So what this node's own users send costs a peer none of its connections into the node,
  nor the reverse, and whoever fills a share with flows nobody answers pushes out their own.
  (Until *round-9* all flows shared one table of 65 536, with 4096 per remote address
  whatever their direction.)
- Parsing: IPv4 (IHL honoured) and IPv6 (fixed 40-byte header; **extension headers are not
  followed**, so such packets are dropped). **An IPv4 fragment is dropped**: one that is not the first
  because it has no transport header, and (new in v0.5.22) the first one too, the packet with *more
  fragments* set (byte 6, `0x20`), whatever the rules say of its port, on a flow this node opened as well,
  and on an exit (§13.4). What follows it is never let in, so it could only wait in the host's reassembly
  queue. It counts as a dropped packet (`client/filter/filter.go:552-557,657-663`). *Don't fragment*
  (`0x40`) is another bit and changes nothing. This is about what arrives: fragments this node itself
  sends still leave. Protocols other than TCP, UDP, ICMP, ICMPv6 are dropped.
  Truncated headers are dropped.
  **Interop note:** a packet that its sender's system had to split therefore never arrives at a node on
  the userspace datapath (it didn't before either, for want of its other fragments). With the tunnel's MTU
  of 1280 that is a UDP datagram of more than 1252 bytes over IPv4; TCP keeps below by itself.

Vectors (`client/filter/filter_test.go`; rule: source `10.96.0.2/32` (core), ports `tcp 22`,
`udp 53`; self `10.97.0.2`; edge `10.98.0.2` has no rule; core and edge are the node's peers,
which the filter is told, §13.5):

- New connections: core SYN →22 pass; core ACK on that flow pass; core SYN →80 drop; core
  UDP →53 pass; edge SYN →22 drop; edge bare ACK drop; core echo request pass; edge echo
  request drop; unsolicited echo reply drop; garbage drop.
- Replies: after we send SYN to edge:443 from port 50000, edge's SYN-ACK to 50000 passes,
  to 50001 drops; after our echo id 42, reply id 42 passes, id 43 drops; UDP replies pass;
  an expired UDP flow (2 min + 1 s) drops.
- Revocation: with core's TCP/22 and UDP/53 flows open and our own TCP flow to core:443,
  clearing the rules drops core's next ACK on the SSH flow and its next UDP datagram, drops
  a new core SYN, and still passes core's SYN-ACK on our flow; our replies on the revoked
  tuples don't re-open them; restoring the rules lets the UDP tuple pass again.
- Destination: before `SetLocal` a core SYN →22 drops; a SYN, UDP datagram or echo request
  from core to `172.17.0.2` drops, as does a reply-shaped UDP packet to it; after the
  address changes to `10.97.0.9`, a reply on our flow to the old address drops.
- TCP lifecycle: a flow ends on RST (either side); after FIN both ways the final ACK passes
  and the flow is gone 30 s + 1 s later; a peer sending ACKs every 1.5 min on a flow this
  node never answered loses it after 15 min, while local packets keep a flow; a local
  mid-stream ACK opens nothing
  (`client/filter/filter_test.go:203-261`).
- A SYN on a tracked tuple after the rules dropped tcp/22 is refused.
- Eviction: one remote address flooding the table holds at most 4096 flows and evicts only
  its own (oldest first); on a full table a new remote address is admitted.
- A non-first fragment drops. So does (v0.5.22) the first fragment of a datagram to an allowed port, and of an
  answer to this node's own datagram, while the same datagrams whole pass, with *don't fragment* set too;
  this node's own fragments, first and later, are sent (`client/filter/filter_test.go:334-368`).
- Save/restore and ICMP (`client/filter/filter_test.go:370-479,481`): restored peer-opened
  flows pass only after `SetRules` admits them; after this node pings edge, edge's echo
  request, timestamp request and forged errors drop, and only the matching echo reply
  passes.

### 13.3 Kernel datapath (Linux) (`client/datapath/kernel.go:556-712,1002-1282`, `client/datapath/tablewatch.go`, `client/netlink/nftables.go:288-421,1020-1453`, `client/netlink/conntrack.go:157-251`)

An nftables `inet` table named `subspace` is replaced atomically, in one transaction, when the rules,
the mesh address, the peers' addresses or the host's own
bridges change. From v0.5.22 that transaction deletes the rules of the table that is there and its sets, all
but `newsrc4` and `newsrc6`, and makes them anew, so that the connections counted for each source stay
counted; where the kernel doesn't take it that way, or no such table is there, it is add/delete/add table, as
it always was before (`client/netlink/nftables.go:1020-1040,1418-1436`). It is
not re-installed when nothing changed: the client compares the table it last installed and the
kernel's ruleset generation (which moves with every commit to any table), and installs again
whenever either differs or the generation can't be read. It also does not wait for the next
map. It **looks** at once when the kernel announces a commit to the ruleset, a change of the
host's interfaces or a jump of the wall clock, and in any case every **30 s** and whenever status is
asked for (changed in v0.5.19; up to v0.5.18 it looked every 3 s; the announcements, and what is
done where the kernel makes none, are in 05 §9). A look reads the ruleset generation and the
host's bridges, and installs the table again if the generation moved since its own last commit, the
bridges are others, or the last attempt failed; a table found missing is logged and counted
(`checkTable`, `client/datapath/kernel.go:641-691`; `client/datapath/tablewatch.go:27-165`). A program that
commits all the time doesn't have the table installed as often: up to **three** looks within 3 s that had
to install it come at once, and the next waits until 3 s have passed since the first of them (changed in
v0.5.22; before, one look: a firewall that is started again commits twice, once to flush and once to load).
Without the table every peer reaches every port of the
node, and the next map could be hours away. A compatible kernel-datapath client SHOULD notice
a removed table within seconds and put it back, and SHOULD then cut what peers
opened while it was gone (below): the restored table passes established connections.

```
table inet subspace {
  set r<i>4 { type ipv4_addr; flags interval; elements = { <IPv4 sources of rule i> } }
  set r<i>6 { type ipv6_addr; flags interval; elements = { <IPv6 sources of rule i> } }
  set peers4 { type ipv4_addr . ipv4_addr; elements = { P . P, … } }   # every peer's IPv4 mesh address, paired with itself
  set peers6 { type ipv6_addr . ipv6_addr; elements = { P . P, … } }
  set newsrc4 { type ipv4_addr; size 65536; flags dynamic }             # per-source connection counts
  set newsrc6 { type ipv6_addr; size 65536; flags dynamic }
  set lease { type time; flags interval; elements = { <epoch> - E } }   # E = lease end (wall clock)
  set hostbridges { type ifname; elements = { <the host's own bridges> } }                       # v0.5.19
  chain guard   { type filter hook prerouting priority -450; policy accept;                      # v0.5.19
                  ip daddr <mesh_ip4> iifname != "<if>" iifname != "lo"
                  iifname != @hostbridges counter drop }                          (per local address)
  chain input   { type filter hook input   priority 0; policy accept;
                  iifname "<if>" jump mesh
                  iifname != "<if>" iifname != "lo" ip daddr <mesh_ip4> counter drop }   (per local address)
  chain output  { type filter hook output  priority 0; policy accept;
                  oifname "<if>" meta time != @lease counter drop
                  oifname "<if>" ct mark & 0x40000000 != 0 counter drop
                  oifname "<if>" ct state new tcp flags & (fin|syn|rst|ack) != syn counter drop }  # v0.5.22
  chain forward { type filter hook forward priority 0; policy accept;
                  iifname "<if>" meta time != @lease counter drop
                  oifname "<if>" meta time != @lease counter drop
                  iifname "<if>" ct mark & 0x40000000 != 0 counter drop     # v0.5.18
                  oifname "<if>" ct mark & 0x40000000 != 0 counter drop     # v0.5.18
                  oifname "<if>" ct state new tcp flags & (fin|syn|rst|ack) != syn counter drop    # v0.5.22
                  iifname "<if>" ct state established accept
                  iifname "<if>" ct state related ip saddr . ct original ip saddr @peers4 accept
                  iifname "<if>" ct state related ip saddr . ct original ip daddr @peers4 accept
                  (the same two for ip6 / @peers6)
                  iifname "<if>" counter drop }
  chain mesh {
    meta time != @lease counter drop
    ct mark & 0x40000000 != 0 counter drop
    ct state established accept
    ct state related ip daddr <mesh_ip4> ip saddr . ct original ip saddr @peers4 accept   (per local address)
    ct state related ip daddr <mesh_ip4> ip saddr . ct original ip daddr @peers4 accept
    ct state related counter drop
    ct state invalid drop
    ct state new ct status ! confirmed add @newsrc4 { ip saddr ct count over 4096 } counter drop   (ip6 likewise)
    ip daddr <mesh_ip4> jump allow            (one rule per local address; none before SetAddress)
    counter drop
  }
  chain allow {
    # per rule i, per address family with sources:
    ip|ip6 saddr @r<i>4|6 meta l4proto tcp  tcp dport { <tcp ranges> } accept   (if any tcp ranges)
    ip|ip6 saddr @r<i>4|6 meta l4proto udp  udp dport { <udp ranges> } accept   (if any udp ranges)
    ip  saddr @r<i>4 meta l4proto icmp      icmp type echo-request accept        (type 8)
    ip6 saddr @r<i>6 meta l4proto ipv6-icmp icmpv6 type echo-request accept      (type 128)
  }
}
```

(A single port compiles to an equality match; any other port list, including `1-65535`, to
an anonymous interval set. Only `0-65535` would compile to no port match, and map ranges
never include port 0. The ICMP type is matched as the first byte of the transport header.)
Before the first map the table is installed with no allow rules and no local address, so
nothing new is admitted. Rules in detail:

- **The mesh address from elsewhere, twice (v0.5.19).** `guard` is before connection tracking and
  before every address translation of the host (priority −450 in `prerouting`), so it sees the
  address the packet came with, fragments included, and drops it from every interface but the
  tunnel, `lo` and the host's own bridges. The rule in `input` then holds what those bridges send to
  the host itself, and what a rule of the host's rewrote *to* the mesh address. It is §13.1 rule 9;
  which bridges count, and what follows for a published container port, is in 05 §9.1.
- **Related ICMP errors only from the far end.** `peers4`/`peers6` hold every configured
  peer's mesh address (the single-address `AllowedIPs`; the kernel datapath never holds an
  exit's prefixes, §12.7), each
  as the concatenation `P . P`; the lookup `ip saddr . ct original ip saddr` (or `… daddr`)
  is therefore an equality test that the error's source **is** the connection's original
  source (or destination) and a peer. Arriving at the node (`mesh`), the error must also be
  addressed to the node's own address; through `forward` (errors about connections the host
  forwarded, e.g. a container's) only the far-end test applies. Every other `related` packet
  is dropped (`ct state related counter drop`). This is §13.1 rule 4.
- **ICMP echo only as new.** An ICMP allow rule admits only the echo request (type 8 / ICMPv6
  128) as a new connection, as the userspace filter does.
- **Per-source limit.** A new connection from a source that already has **4096** connections
  through the interface is dropped (`connlimit` in a dynamic set of at most 65 536 sources;
  `perSourceConns`), so one peer can't fill the kernel's conntrack table. Only a connection's **first**
  packet is counted and held to the limit (`ct status ! confirmed`; changed in v0.5.22): those that follow
  are `new` as well until the connection is answered, and go on to the rules uncounted, so a source at its
  limit doesn't lose them (`client/netlink/nftables.go:1149-1165`). The counts outlive the table being
  replaced (above), not a table that another program removed or a restart of the daemon.
- **Only a SYN begins a TCP connection toward the mesh** (new in v0.5.22). A TCP packet that leaves by the
  interface, the host's own or a forwarded one, and would start a conntrack entry (`ct state new`) is
  dropped unless of FIN, SYN, RST and ACK it has SYN alone (`client/netlink/nftables.go:348-353,1337-1348`).
  The reason is below ("What the kernel took up"). It also ends a TCP connection of the node's own whose entry
  the kernel lost (`conntrack -F`).
- **Lease.** The table passes nothing through the interface, either way, once the kernel's
  wall clock (`meta time`) is past `E`. The daemon sets `E` = now + **10 min** (to the second)
  whenever less than 9 minutes are left (looked at every 30 s, so every 60 to 90 s) or more
  than 11 (the clock was set back), by replacing the one element of `lease` (the rest of the
  table, and with it the per-source counts, stays) (`DefaultLease`, `leaseRenewEvery`,
  `client/datapath/kernel.go:565-576,1191-1229`; `client/netlink/nftables.go:1438-1453`). Kernel WireGuard and the table outlive the
  daemon; with the lease, a daemon that died and was not restarted stops carrying traffic
  (with old keys and old rules) within 10 minutes. A kernel without `connlimit` or
  `meta time` (before 5.4) gets the table without the per-source limit and the lease, and
  the daemon logs it.
- On the **userspace datapath on Linux** a table of the same name holds only the set `hostbridges`
  and the chains `guard` and `input` with the two rules of §13.1 rule 9 (`GuardOnly`,
  `client/netlink/nftables.go:416-420,1041-1047`); it is looked at as above and put back if another
  program removed it (`client/datapath/kernel.go:91-425`). While the node serves as an exit the same
  look covers the exit's own table as well (05 §12), and where a client has to look by the clock, the
  interval is **250 ms** in place of 3 s (`client/datapath/exit.go:34-40`).

**Cutting connections.** A connection the rules stopped allowing is cut by setting bit 30
(`0x40000000`) of its conntrack mark, not by deleting the entry; the table drops marked
entries on input and on output and (v0.5.18) through `forward`, and the entry lives while either
side keeps sending. (A
deleted entry would come back with this node's own next packet as a connection this node
opened.) If the kernel can't mark, the client falls back to deleting. A cut is due when
`SetInbound` is called with rules that differ from the previous call (deep equality), **when a
peer source prefix appeared that this process has not judged yet** (conntrack may hold
its connections from before a daemon restart, admitted by rules that are gone), **or (v0.5.18)
when a look had to install the table again** because it was missing, because the last
attempt had failed, or because the list of tables could not be read
(`client/datapath/kernel.go:667-712`); it stays due
until it has succeeded (a cut owed by a look is tried again every 3 s, and logged
once: `cutting the connections opened while the policy table was gone failed; trying again`).
The client then dumps the conntrack table (all families, current
network namespace) and marks every entry whose original direction is *from* an address inside
a prefix that some peer has had as `AllowedIPs` in this daemon session (and not the node's own
address) and which the table would not admit as a new connection: (v0.5.18) every such entry
**to anything but the mesh address** — another address of the host, or a destination beyond
it, which a peer can only have opened while no table stood in the way — and every such entry to
the mesh address which the current rules would not admit (same predicate
as the userspace filter, `filter.Allows`: ICMP/ICMPv6 from any source with a rule; TCP/UDP by
destination port) (`recheckLocked`, `client/datapath/kernel.go:1015-1045`). Up to v0.5.17 only
entries to the mesh address were judged, the cut ran only on a change of rules or sources, and
`forward` passed marked entries: a connection a peer opened through the host, or to a port the
rules never allowed, during a gap in the table (another program flushed the ruleset) lived on
under `ct state established` for as long as it was used. On a mesh address change the same dump marks entries from mesh sources to
the old address. Entries this node originated are never touched. Errors of the address-change
cut are ignored; errors of the table or of the rule-change cut make the apply fail and are
retried (§12.6).

**Taking a cut back (new in v0.6.0; `restoreLocked`, `client/datapath/kernel.go:1023-1045,1110-1126`,
`client/netlink/conntrack.go:219-251`).** After the cut the client also takes the mark **off** every entry from a
mesh source that the rules admit now, so a connection goes on when it is allowed again, as in the userspace filter. Up to
v0.5.22 the mark stayed for as long as either end went on sending. It stays still on an entry whose source address has
meanwhile passed to another peer, and on one that was already marked when the daemon started (it isn't known for whom).
And when a mesh address passes from one peer to another, the connections opened from it are cut: they were the other
peer's.

**What the kernel took up while the table was gone (new in v0.5.22).** Conntrack tracks nothing while no table
asks it to. When one does again it makes an entry from the next packet it sees, in the name of whoever sent
that packet: if it is the host's answer on a connection a peer opened during the gap, the entry says that the
host opened it, and there is nothing to mark. So a TCP packet on its way out can't start an entry unless it is a
SYN (above), and after the cut that follows a gap the client also **deletes** every conntrack entry whose
original source is no peer's address, whose original destination is one, and which is TCP that conntrack
first saw in the middle (its entry has the flag *be liberal*) or anything that is not TCP
(`forgetTakenUpLocked`, `client/datapath/kernel.go:693-712,1047-1069`; `client/netlink/conntrack.go:57-60`). The entries are deleted, not marked, because the
host may have opened the connection after all: its own UDP flow goes on with its next datagram; a TCP
connection goes on only if the rules admit the peer's next packet as a new connection. If the deletion fails
the whole cut stays due. How many were deleted is logged: `forgot connections to peers that the kernel took up
while the policy table was gone`. A client whose filter is built on conntrack SHOULD do both; one that
keeps its own table of flows (§13.2) has no such case.

**Interop notes — userspace vs kernel differences (both are upstream behaviour):**

| Aspect | userspace | kernel (nftables + conntrack) |
|---|---|---|
| ICMP from a source with a rule | echo request only | echo request only |
| ICMP errors | accepted only when they quote a packet this node sent to that peer on a live flow, come from that peer and are addressed to the node | accepted when conntrack calls them `related` **and** they come from the connection's far end (a peer) and, arriving at the node, are addressed to its own address |
| New TCP without SYN, from a peer | dropped (also SYN+ACK, SYN+FIN, SYN+RST) | accepted if it matches a rule (conntrack "new"; depends on `nf_conntrack_tcp_loose`) |
| The same, from this node toward a peer | sent on, starts no flow | dropped (v0.5.22) |
| IPv4 fragments | dropped, the first one too (v0.5.22) | reassembled by conntrack, accepted |
| IPv6 extension headers | dropped | handled by the kernel |
| Flow timeouts | TCP 15 min unanswered, 24 h established; UDP 2 min; echo 30 s; extended only by this node's packets; FIN → 30 s; RST ends | kernel conntrack defaults (packets in both directions refresh) |
| Packets of existing connections to a non-local address | dropped (except an exit's forwarding, §13.4) | accepted (`established` precedes the destination check; forwarded replies to connections the host forwarded out, e.g. from containers, pass) |
| New connections to a non-local address / forwarded | dropped (except an exit's forwarding, §13.4) | dropped (input: no jump to `allow`; forward: `counter drop`) |
| Host ports published by Docker (DNAT to a container), from the mesh | reachable if a rule allows the port (the filter sees the mesh address before the host's DNAT; no subspace forward chain) | **not reachable** (DNAT'd packets traverse `forward`, where new connections are dropped) |
| The same ports on the mesh address, from another network of the host | dropped by `guard` (v0.5.19; §13.1 rule 9) | the same |
| Revocation on rule change | every `SetRules`; revoked flows kept as tombstones that pass nothing either way | when the rules differ, a peer source is new, or (v0.5.18) the table was put back after a gap, when (v0.5.22) what the kernel took up meanwhile is deleted as well; conntrack entries marked and dropped both ways, forwarded ones included (deleted if marks are unavailable: then cut only until this node's next packet); since v0.6.0 unmarked when the rules admit them again |
| Connections across a daemon restart | carried over in `flows.json` for 2 min, re-judged | kept by the kernel's conntrack, re-judged at the first map |
| Flow table limits | three budgets of 65 536 (peer-opened, opened to peers, opened beyond a peer), 4096 per remote address in the first two; expired and ended flows give way first, then the least recently used (v0.6.0; before, unanswered own flows first) | 4096 connections per source address (new ones dropped); kernel `nf_conntrack_max` |
| Packets the host forwards into the tunnel from another of its networks (source not the mesh address) | dropped before they are encrypted (§13.5) | not filtered by this node's table; the receiving peer drops them (the source is outside the sender's `AllowedIPs`) |
| Daemon gone | the datapath ends with it | the table stops passing traffic 10 min after its last renewal |

The allow/deny decision for a TCP SYN, a UDP datagram or an ICMP packet **to the mesh
address** is identical, as is the revocation outcome for peer-opened TCP/UDP connections.

### 13.4 Exit node forwarding (`client/filter/filter.go:283-384,651-680`, `client/filter/outbound.go:21-27`)

On an exit node (§12.7: `self.exit`, userspace datapath, Linux) the filter holds the
`exit_clients` the client took from the map, the accepted mesh ranges and the addresses the
exit host itself holds (`SetExit`). Before rule 1's destination check, an
inbound packet passes **to the OS** (to be forwarded and NATed, 05 §12) when all hold:

- the exit is **open** (*round-9*): the host has said that forwarding and NAT for the clients
  are in place (its exit table is installed and IPv4 forwarding is on; `SetExitOpen`, 05 §12).
  It is closed until then, and closed again from the moment the host sees that the packet
  filter ruleset changed until the table is in place again (security-relevant: nothing is
  handed to the OS for a client unless the table that NATs and bounds it is there);
- it parses (§13.2 "Parsing": TCP, UDP or ICMP with a whole header) and is no fragment, the first of a
  packet included (v0.5.22), and it carries **no IPv4 options** (header length 20 bytes; *round-9*);
- its destination is **not** one of the node's own mesh addresses;
- its source is one of `exit_clients`;
- its destination is a **public IPv4** address (`ExitDestination`): IPv4, and in none of
  `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `168.63.129.16/32` (a cloud's
  host services at a public-range address; *round-9*), `169.254.0.0/16`,
  `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/3` or the
  mesh ranges. No IPv6 is ever forwarded;
- its destination is **none of the exit host's own addresses**, on any of its interfaces,
  whatever range they are in (*round-9*). The list is read from the host every time the map
  is applied (§12.7). What comes through the tunnel for the host itself is for its mesh
  address, under the inbound rules, or it is dropped: an address of the host in a public
  range is no part of the internet the exit carries its clients to.

Such packets create no flow; the host's own connection tracking admits the replies, which
leave through the tunnel to the client (the exit's forward chain accepts into the tunnel only
`established,related`, 05 §12). **The way back** (*round-9*): a packet the host forwards into
the tunnel is not this node's own (§13.5) and is sent on only if the exit is open, its
destination is one of `exit_clients`, and its source is **not** inside a mesh range (an
answer from the internet, or an error from a router on the way, whatever its address
otherwise). It creates no flow either. Every other packet is judged by §13.1 as usual, so
packets
from an exit client to the exit's own mesh address need an inbound rule like any other, and
packets to private, link-local, metadata or mesh addresses, or to the host's other addresses,
are dropped. A compatible exit MUST
NOT forward anything else; a client MUST NOT expect an exit to reach non-public addresses.
**(v0.6.0)** An ICMP error that a client sends out through the exit (*packet too big* for an answer it got, say) is
forwarded only if the packet it quotes was one sent to that same client; any other is dropped.
The filter counts the packets it passed on (`Exited`; informative).

(v0.5.18) The host's exit table, the second check behind this filter, gained two rules: it
drops what conntrack calls invalid before it forwards for a client (such a packet has no
conntrack entry and would leave unmasqueraded, from its mesh address), and, where the exit role
itself turned IPv4 forwarding on, it forwards nothing between the host's other interfaces
(05 §12.3). The filter's own rules above did not change.

(v0.5.21) The same table bounds what one client can take of the host: a client holds at most
4096 connections through the exit, or a quarter of what the host's conntrack table has room for
(`nf_conntrack_max`) if that is less, and a new one beyond that is dropped. A kernel that can't
count connections gets the table without the limit, and the daemon logs it. A client's UDP
packets never leave from the two ports of the node's own sockets (WireGuard and the key exchange),
so that what arrives there is always the node's (`client/datapath/userspace.go:327-332`).

(v0.5.22) It also bounds how **fast** a client opens connections, since a closed one stays in the host's
conntrack table for up to 120 s without counting as open: as many at once as it may hold, then **100** a
second, or fewer on a small table. With `n` = `nf_conntrack_max` (`exitLimits`,
`client/datapath/kernel.go:259-303`; `client/netlink/exit.go:107-138`):

```
open  = max(1, min(4096, n/4))
burst = open
rate  = max(1, min(100, (n/2 - burst) / 120))     per second, integer division
```

so `n` = 65536 gives 4096 open, 4096 at once and 100 a second, and `n` = 4096 gives 1024, 1024 and 8. Where
`n` can't be read the numbers are 4096, 4096 and 100. A new connection beyond either is dropped; what is open
goes on, and only a connection's first packet is counted. Both counts outlive the table being applied again,
not a restart of the daemon. A kernel without `nft_limit` gets the table without the rate, one without
`nft_connlimit` without either; the daemon logs it (`the kernel refused a limit on the exit clients'
connections; the exit goes without it`), and the exit's own status says so for as long as it serves
(`exit_serve_warning`, 12; `client/datapath/exit.go:214-224`). The rules are in 05 §12.3.

An exit built elsewhere SHOULD do all three: bound what a client holds open, bound how fast it opens, and
keep the node's own ports from it. The filter's own rules did not change with any of this but for fragments
(above), and nothing of it is in the map: a client of the exit isn't told of a limit and sees new connections
time out.

Vectors (`client/filter/exit_test.go:17-141`, `client/filter/budget_test.go:577-601`; exit
`10.99.0.1`, client `10.96.0.1`, another peer `10.97.0.1`, mesh ranges `10.96.0.0/12`):

- Before `SetExit`, and with clients set but the exit not open, the client's TCP SYN to
  `93.184.215.14:443` drops. Open: that SYN and a UDP datagram to `93.184.215.14:53` pass;
  the same SYN from `10.97.0.1` (no exit client) drops. Closed again: the SYN and an ACK on
  the same tuple drop.
- From the client to `169.254.169.254`, `172.31.0.2`, `10.97.0.1`, `127.0.0.1`,
  `192.168.1.1`, `100.100.1.1`, `224.0.0.1`, `0.1.2.3`, `168.63.129.16` and
  `255.255.255.255`: all drop. To the exit's own mesh address port 22 with no inbound rule:
  drops.
- Host addresses `203.0.113.10` and `198.51.100.6`: the client's TCP, UDP and echo request to
  either drop; to `203.0.113.11` (another machine on the same network) the SYN passes. After
  the host's list changes to `203.0.113.11` only, the two swap.
- A UDP datagram from the client to `93.184.215.14:53` passes; the same datagram with four
  bytes of IPv4 options (header length 24) drops, and so does it as a fragment, with the flags and offset
  field `0x2000` (first), `0x2010` or `0x0010`.
- The way back, exit open, client `10.96.0.2`: a UDP packet from `198.51.100.7` to the client
  is sent on; so is one from `100.64.0.1` (a router's error on the way); one from
  `198.51.100.7` to `10.98.0.2` (a node that is no client) is not; one from the mesh address
  `10.98.0.2` to the client is not. Before the exit is open none is. No flow is created.

### 13.5 Only the node's own packets; flows only where a peer is (*round-9*; userspace datapath; `client/filter/outbound.go:7-80`, `client/filter/filter.go:262-281`)

Two rules for what the OS sends into the tunnel, both on the userspace datapath:

1. **Only this node's own packets go into the mesh.** A packet whose source address is not
   the node's own mesh address (the filter's local address, §13.1 rule 1) MUST NOT be sent
   into the tunnel: the host only forwarded it there, from another of its networks, with
   forwarding on. It is dropped before it is encrypted, whatever it is (TCP, UDP, ICMP, a
   protocol the filter does not track, a fragment), and starts no flow. The one exception is
   what an exit node forwards back to its clients (§13.4). Before the mesh address is set
   nothing is sent. Packets from the node's own address that the filter does not track
   (another protocol, a truncated header) are sent on as before.
2. **A flow only toward where an answer can come from.** On every peer update the datapath
   tells the filter where this node's packets can go (`SetPeers`): each peer's own mesh
   address, and the exit prefixes of the chosen exit peer (§12.8). A packet this node sends
   starts a flow only if its destination is one of those addresses or lies in one of those
   prefixes. A packet to any other address (a mesh address no peer holds, an address outside
   the exit prefixes) is passed on without a flow; the device has no peer for it and drops
   it, and since there is no flow, nothing that claims to answer it is admitted. Flows that
   exist are kept when the peers change. A flow toward a peer's own address is of kind (b),
   one toward an exit prefix of kind (c) (§13.2 "Table limits").

Vectors (`client/filter/budget_test.go:49-601`; self `10.97.0.2`, peers core `10.96.0.2` and
edge `10.98.0.2`):

- Not sent, and no flow: a TCP SYN from `192.0.2.50` to core:22; a UDP datagram from
  `198.51.100.7` to core; one from edge's address `10.98.0.2` to core; an echo request from
  `192.0.2.50`; an IP protocol 47 packet from `192.0.2.50`; a non-first fragment from
  `192.0.2.50`. Sent: a protocol 47 packet and a TCP SYN from self to core.
- With peers `10.96.3.1`–`10.96.3.18`, core and edge, the exit prefixes, three established
  TCP connections from core to self:22 and one answered connection from self to edge:443:
  65 552 UDP datagrams from self to addresses `10.99.x.y` that no peer holds are all passed
  on and add no flow; 4 104 datagrams to each peer leave at most 4 096 flows per peer and at
  most 65 536 flows to peers in all; 65 553 datagrams to public addresses leave exactly
  65 536 flows beyond the peers. After each step core's three connections and the answered
  connection to edge still pass, an answer from the last public address passes, and a
  datagram from `10.99.0.7` (no peer, no flow) drops.
- One answered UDP flow from self to core, then 12 288 unanswered ones: core's share stays at
  4 096 and the answered flow still passes.

Requirements. A compatible userspace-style filter MUST apply rule 1 (security-relevant: the
mesh carries only what its nodes themselves send, and policy is written for node addresses).
It SHOULD apply rule 2 and SHOULD keep the budgets of §13.2 apart, so that neither a local
sender nor a peer can spend the other's share of the table. On the kernel datapath neither
rule is applied by this node (§13.3).

## 14. Mesh DNS

### 14.1 Stub resolver (`client/meshdns/meshdns.go`, `core/dns/dns.go`)

The daemon runs a DNS stub on UDP and TCP (2-byte length-prefixed messages, several per
connection, 10 s idle timeout; `client/meshdns/meshdns.go:465-528`). On each address the
stub listens on UDP **and** TCP or on neither; if either can't be bound the address is not
used and no DNS hook is installed for it (finding #64: a local user holding the TCP port
could otherwise answer clients that retry over TCP). A listener that couldn't be bound is tried again (5 s, doubling to 5 min;
`client/daemon/dns.go:12-23,99-147`). On macOS the stub's UDP sockets are bound with
`SO_REUSEADDR` (*round-9*; `client/meshdns/listen_darwin.go:18-39`), so that a socket another
program holds on the wildcard address and the same port does not keep the stub from binding
`127.0.0.1`; the stub then gets the datagrams for its own, more specific address. Another
socket on the stub's very address is still refused. On other systems the option is not set. On each applied map with a non-empty `mesh_domain`
it loads `dns` records (names lowercased; several records per name allowed) and the mesh
domain. Behaviour (normative for the split-horizon guarantee):

- Requests must have QR=0 and exactly one question; anything else (or malformed) gets no
  reply. Names are compared without the trailing dot and with `A`–`Z` lowercased, and **as bytes** (RFC
  4343; made exact in v0.5.19): no other byte changes, a byte above 127 is itself and never part of a
  character that has a lower case, and bytes that are no valid UTF-8 are compared like any others. A
  stub MUST NOT fold two different names into one (`core/dns/dns.go:81-111`). Receive buffer 4096
  bytes.
  A name with a label that contains a `.` byte is malformed (no reply):
  joined with dots it would read as more labels than it has, and be classified and answered
  as another name (`core/dns/dns.go:81-149`). A compatible stub MUST NOT treat such a name
  as the dotted name it spells. So is a name of more than **255** bytes (each label with its
  length byte), counted over the whole name with the parts its compression pointers lead to,
  and a name that follows more than **8** pointers or a pointer that does not point backwards
  (*round-9*: the 255 bytes were counted for each part alone before). The count is of the labels
  with their length bytes **without** the zero byte of the root that ends the name: upstream takes a
  name whose labels come to 255, which with the root is 256 bytes on the wire, one more than RFC 1035
  allows (`core/dns/dns.go:134-137`). No name of the mesh is that long, so a stub that counts the
  root byte as well is as good. In the **question** a compression pointer is malformed altogether
  (new in v0.5.19): it could only lead into the message's own header (`core/dns/dns.go:61-70`).
- **In the mesh domain** (`qname == mesh_domain` or ends with `.` + mesh_domain): answered
  authoritatively, never forwarded.
  - **Discovery names.** A name whose first label is `wpad` or `isatap` (web proxy and ISATAP
    router auto-discovery, which systems look up by themselves under every search domain) is
    **NXDOMAIN**, whatever the map holds: neither a record of that name (nodes can't take the
    name, 02, but the stub does not rely on it) nor a service name
    (`wpad.<node>.<tranche>.<mesh>`) is answered from the mesh, and neither is a service name
    *under* such a node: `<svc>.wpad.<tranche>.<mesh>` (and likewise under `isatap`) is
    NXDOMAIN too; the node's own records are not answered either way. A compatible client MUST NOT
    answer any of these from the mesh: whoever enrolled such a node would configure the proxy
    or IPv6 router of every node that can see it, and a service name under it is one search
    domain away from the bare name.
  - Exact record match, else (service names) the name with its **first label removed**
    (`grafana.vps.cloud.<mesh>` → `vps.cloud.<mesh>`). Only one label is stripped:
    `a.b.vps.cloud.<mesh>` is NXDOMAIN. The stripped name counts only if it
    is a node's name: a record in the map of the shape `<node>.<tranche>.<mesh>`, where
    `<tranche>.<mesh>` is a tranche zone and `<node>` is **not** itself the name of a tranche
    the stub knows (self's tranche, the tranches of the map's search domains, and the tranche
    zones of the map's records) (`nodeName`, `client/meshdns/meshdns.go:314-345,570-581`).
    Otherwise a node called `core` in tranche `edge` would answer for `<x>.core.edge.<mesh>`,
    which the search domain `edge.<mesh>` makes of a short `<x>.core`, and an operator
    record directly under the mesh domain such as `files.<mesh>` would answer for
    `<x>.files.<mesh>`.
  - **Nodes named like a top-level domain (*round-9*).** Where the system has been given the
    mesh's search domains (§14.2: both Linux methods, when the map leaves at least one search
    domain to install; never macOS), a service name is **not** answered under a node whose
    name is a top-level domain's: `<svc>.<tld>.<tranche>.<mesh>` is NXDOMAIN, while the node's
    own name `<tld>.<tranche>.<mesh>` resolves like any record. (Security-relevant: a system
    with the search domains asks for `x.com.<tranche>.<mesh>` by itself when `x.com` did not
    resolve as given, and that name has the shape of a service name of a node called `com`.)
    The
    labels (`validate.IsTLD`, compared without case; `core/validate/tld.go:17-42`) are the
    1435 labels of IANA's root zone list `tlds-alpha-by-domain.txt` in its version 2026121000
    (2026-12-10), the `xn--` ones included, and these 14 in private or special use:
    `internal`, `lan`, `home`, `corp`, `intranet`, `private`, `local`, `localdomain`,
    `localhost`, `test`, `example`, `invalid`, `onion`, `alt`. The rule is on from the start
    of the stub and until a DNS installation says the system has no search domains
    (`SetSearched`, `client/meshdns/meshdns.go:371-385,575-578`, `client/daemon/daemon.go:829`).
    New nodes can't take such a name (02); the rule covers nodes that held one before, and a
    coordinator that does not refuse them. A compatible client that installs search domains
    MUST NOT answer a service name under such a node. Vector
    (`client/meshdns/names_test.go:164-204`; mesh domain `mesh.test`, search domain
    `core.mesh.test`, records `com.core.mesh.test` → `10.96.0.66`, `lan.core.mesh.test` →
    `10.96.0.67`, `db.core.mesh.test` → `10.96.0.7`): `github.com.core.mesh.test`,
    `GitHub.COM.core.mesh.test` and `printer.lan.core.mesh.test` are NXDOMAIN;
    `com.core.mesh.test` is `10.96.0.66` and `grafana.db.core.mesh.test` is `10.96.0.7`; told
    that the system has no search domains, the stub answers the first three with the node's
    address.
  - Found: RCODE 0 with the A answers (qtype A) or AAAA answers (qtype AAAA) among the
    record's addresses; any other qtype, or no address of that family, gives RCODE 0 with
    no answers (NODATA). Peer records are IPv4 only; operator-defined records (§5.1) may
    carry IPv6 addresses. (v0.5.18; `client/meshdns/meshdns.go:284-286`,
    `core/dns/dns.go:174-179`) An IPv4-mapped IPv6 address in a record (`::ffff:a.b.c.d`) is
    that IPv4 address: it answers A queries, with 4 bytes of RDATA, and no AAAA query. Up to
    v0.5.17 the stub answered it to AAAA queries as a record of type A carrying 16 bytes,
    which no resolver takes. A stub MUST NOT emit an A record whose RDATA is not 4 bytes.
  - Not found (including the bare mesh domain and tranche zones): **NXDOMAIN** (RCODE 3).
    No SOA in the authority section.
  - TTL **30 s**. Header flags: QR, AA, RA set; RD copied from the query; ID copied; the
    question is echoed; answer names are written uncompressed.
- **Overrides (`client/meshdns/meshdns.go:588-597`).** For a name outside
  the mesh domain, if the map has a record whose name is not under the mesh domain and
  equals the query name **or any enclosing name of it** (nearest first: `a.b.example.com`
  matches records `a.b.example.com`, `b.example.com`, `example.com`, `com`), the stub
  answers from that record and MUST NOT forward the query: RCODE 0 with the record's A
  (qtype A) or AAAA (qtype AAAA) addresses, and RCODE 0 with no answers for every other
  qtype or a family the record has no address for, so nothing falls through to a real
  resolver. Addresses are returned as given, `0.0.0.0` and `::` included. TTL 30 s, flags
  as above.
- **Closed short names:** while the node has failed closed, the names of
  §14.4 are answered NXDOMAIN (TTL 30 s) and not forwarded.
- **Other names** are forwarded byte for byte but for the message's id, which is made anew for each resolver
  asked (§14.3) (over UDP when the query came over UDP, over
  TCP when it came over TCP) as described in §14.3; if nothing usable comes back: SERVFAIL
  (RCODE 2, no answers).
- **Outside answers that name mesh names (`client/meshdns/meshdns.go:604-649`,
  `core/dns/dns.go:260-329`).** Before a forwarded reply
  is passed on, the stub reads the owner name of every record in its answer, authority and
  additional sections, and the target of every CNAME and DNAME among them. If any of these
  names is one the stub answers itself — under the mesh domain, or equal to or under the name
  of an override record (§5.1) — or the reply can't be parsed that far, the client gets
  **SERVFAIL** instead (RCODE 2, no answers; counted, logged at debug level). The reply is
  read within bounds (*round-9*): a reply whose header counts more than **512** records in the
  three sections together (`dns.MaxRecords`) is not read at all, and a name in it is held to
  the 255 bytes and 8 pointers of a query's name (above); either way the client gets
  SERVFAIL. The names are checked in order and reading stops at the first the stub answers
  itself (`client/meshdns/forward_test.go:722`). Mesh names come
  only from the map; a record for one from an outside resolver, passed on, could be cached by
  the system's resolver and answer later lookups of that name. A compatible stub MUST NOT pass
  on such a reply.
- A name not in the map (e.g. a node in a more-trusted tranche) MUST be NXDOMAIN; the stub
  MUST NOT forward mesh-domain queries.
- **Bounds:** at most **256** forwarded UDP queries in progress (a query
  beyond that gets no reply; names the stub answers itself need no slot) and **64** open
  TCP connections (further ones are closed at once) (`client/meshdns/meshdns.go:108-112,449-481`).

The stub loads records even when the OS installation below is refused. While failed closed
it keeps the mesh domain with no records, so every mesh name is NXDOMAIN
(`client/daemon/apply.go:569-583`).

### 14.2 OS installation (`client/oshook/oshook.go:211-426`, `client/oshook/darwin_dns.go`, `client/oshook/linux_dns.go`)

**Domain validation.** Before installing, the client MUST validate
`mesh_domain` and every `search_domains` entry as a domain name (they become a file name
under `/etc/resolver`, `resolvectl` arguments and `/etc/resolv.conf` content): 1–253
characters, at least two dot-separated labels, each label either 1–63 characters of
lowercase `a-z`, `0-9` and inner `-`, or one of the reserved labels `www`, `api`, `relay`,
`_acme-challenge`, `_midway`, `master`, `subspace`, `midway`, `localhost` (matched
case-insensitively) (`client/oshook/oshook.go:309-354`, `core/validate/validate.go:16-21,64-94,115-132`).
(v0.6.0-next had `_zp` and `zeropoint` in place of `_midway` and `midway`. For this check the
difference is only that a domain with a label `_midway` now passes and one with a label `_zp`
no longer does; `midway` and `zeropoint` are valid labels either way.)
First, `mesh_domain` and every search domain are lowercased and a
trailing dot is removed (DNS names are case-insensitive); a search domain that is still
invalid is **dropped** (logged once per distinct set: `ignoring invalid search domains from the
coordinator`) and duplicates are removed, keeping the order of first occurrence
(`CleanDomains`, `client/oshook/oshook.go:323-342`; `client/daemon/daemon.go:833-845`).
The client then moves its own tranche's zone (`<self.tranche>.<mesh_domain>`,
compared without case and trailing dot) to the front of the list, keeping the others in the
map's order (`meshdns.SearchOrder`, `client/meshdns/meshdns.go:343-366`), so a short name
resolves to a node of its own tranche before one of the same name elsewhere, also with a
coordinator that sorts the list by name (§5). A compatible client SHOULD do the same.
Every OS tool is run by its path in `/usr/sbin`, `/usr/bin`, `/sbin` or
`/bin`, never by bare name through `PATH` (`client/oshook/oshook.go:74-93`). The
cleaned values are what the hook installs. If `mesh_domain` is still invalid, **nothing** is
installed for that map (the error is shown in status and retried on the next map).
Coordinator-side name rules (13) only produce valid names, so this matters only against a
misbehaving coordinator.

Installed after a map is applied, and re-installed only when `mesh_domain`, the
`search_domains` list, the usable fallback resolvers (§14.3) or whether names are held to an
exit (§14.5) change
(`client/daemon/daemon.go:762-767`, `client/daemon/apply.go:584-597`). The client re-checks the installation when the hook reports
that a file it depends on was written (resolv.conf; on macOS the resolver file and the
system's network preferences), at 2, 5, 15 and 45 s after the tunnel came up, and every
5 min; if another program overwrote it, it is re-applied. During the first minute after the
tunnel comes up an overwrite is expected (systemd-resolved reacting to the new interface)
and is not counted in status (`client/daemon/dns.go:12-31,53-97,149-181`). The resolved
method always reports intact. Removed when the tunnel goes down. Method by host:

| Host | Stub listens on | Installation |
|---|---|---|
| macOS | `127.0.0.1:53530` | write `/etc/resolver/<mesh_domain>` (mode 0644): `# Managed by subspace. Removed when the tunnel goes down.\nnameserver 127.0.0.1\nport 53530\ntimeout 2\n`. Search domains are **not** installed. The file is created anew (never written through whatever was at that name), and every other regular file in `/etc/resolver` that starts with `# Managed by subspace` (an earlier mesh domain's, or one left by a crashed daemon) is removed at install, at removal and at start; others' files are left alone. |
| Linux, lookups go through systemd-resolved: `resolvectl` is in `PATH` **and** either `/etc/resolv.conf` has a `nameserver 127.0.0.53` or `nameserver 127.0.0.54` line, or a `hosts:` line of `/etc/nsswitch.conf` lists `resolve` before `dns` (scanning `hosts:` lines in order, the first of the two tokens found decides) | `127.77.0.53:53` | `resolvectl dns <if> 127.77.0.53`; `resolvectl domain <if> ~<mesh_domain> <search…>`; `resolvectl default-route <if> false`. Removal: `resolvectl revert <if>`. (The stub is on a loopback address of its own and the privileged port 53, which no unprivileged process can take: the kernel datapath's interface, and resolved's per-link settings with it, outlive a daemon that died, and with `127.0.0.1:53530` any local user could then answer the host's DNS. `client/oshook/linux_dns.go:19-27,76-90`) |
| Linux otherwise | `127.77.0.53:53` | back up `/etc/resolv.conf` to `<state dir>/resolv.conf.orig` and replace it with a managed file (atomically, by a temporary file and rename, where the directory allows it, else in place; if it is a symlink, the file it leads to is replaced; the link is resolved once and that one name is read and replaced: `/etc/resolv.conf`'s own link is followed, a further link only where it sits in a directory that only root may change (owned by root, not group- or world-writable), at most 8 links, and the target must be a regular file of at most 1 MiB; otherwise nothing is written and the error is shown, `client/oshook/files.go:82-185`, `client/oshook/linux_dns.go:155-241`): first line `# Managed by subspace (restored on subspace down; original in <backup>)`, then `nameserver 127.77.0.53`, the original's other lines except comments, `nameserver`, `search` and `domain` lines, then `search <map search domains> <original search/domain entries>`. The original nameservers (port 53) become the stub's upstreams. |

A `/etc/resolv.conf` that is merely a symlink into
`/run/systemd/resolve/` no longer selects the resolved method. In systemd-resolved's
"uplink" mode (Amazon Linux 2023's default) that file lists the upstream servers and glibc
queries them directly, bypassing per-link DNS; upstream uses the resolv.conf method there,
replacing resolved's file under `/run` (which resolved may regenerate; the check above
re-applies it).

**Interop note:** on macOS short names (`ssh vps`) do not resolve because search domains
are not installed; docs/spec.md §0 says the resolver adds every visible tranche as a search
domain.

Each method says whether it gives the system the search domains (`DNSHook.Searches`,
*round-9*; `client/oshook/oshook.go:223-226`): the macOS method does not, both Linux methods
do. The stub is told after every installation (search domains left to install **and** a
method that installs them), for the rule of §14.1 on nodes named like a top-level domain.

**All queries.** When the map has at least one **usable** fallback resolver
(§14.3), or while the node's internet traffic is held to an exit (§14.5; *round-9*), the
client routes all of the system's DNS to the stub
(`client/daemon/daemon.go:791-831`, hooks at `client/oshook/darwin_dns.go:124-172,357-469`,
`client/oshook/linux_dns.go:72-90`):

| Host | Additional listener | Installation for all queries | The system's own resolvers (§14.3) |
|---|---|---|---|
| macOS | `127.0.0.1:53` (UDP and TCP) | for every enabled network service (`networksetup -listallnetworkservices`, skipping `*` disabled ones): save its DNS servers (`networksetup -getdnsservers`) to `<state dir>/macos-dns.json` (0600; services already saved keep their saved values; a saved `127.0.0.1` counts as none), then `networksetup -setdnsservers <svc> 127.0.0.1` for each service not already pointing there (the saved values are on disk before anything is changed). Removal and crash recovery: for each saved service that **still** points at `127.0.0.1`, put its saved list back (`Empty` for none); a service changed by someone since keeps its newer setting; a service that no longer exists is dropped; a service whose restore fails stays in the file for the next attempt; the file is deleted when none is left. Intact = every **enabled** service points at `127.0.0.1` (so a service added since counts as overwritten), worked out again only when the system's network preferences file or the saved state changed | the primary service's DHCP servers, `State:/Network/Service/<PrimaryService>/DNS` `ServerAddresses` via `scutil` (port 53, loopback skipped), else the servers saved from manual settings; looked up again when the interfaces' addresses or the preferences change (every 10 s for the first minute after a change), else at most every 5 min |
| Linux, systemd-resolved | none | as above, plus routing domain `~.` first and `resolvectl default-route <if> true` | nameservers of `/run/systemd/resolve/resolv.conf` (loopback skipped; link-local keep their zone); read again when the file changes |
| Linux otherwise | none | unchanged (the managed resolv.conf already sends everything to the stub) | the original nameservers, as before |

If the stub can't bind the additional listener on UDP and TCP (another program owns
`127.0.0.1:53`), the client logs it once, installs without all queries (system DNS
untouched) and tries the address again (5 s, doubling to 5 min), taking all
queries once it can. Without a usable fallback resolver, and with no traffic held to an exit,
an earlier takeover is undone
(macOS restores the saved settings; resolved gets `~.` removed and `default-route false`).

**Crash recovery (finding #110).** What an earlier daemon
process left installed is undone (macOS: saved DNS servers restored, own resolver files
removed; resolv.conf method: the backup is put back **only if the file is still the managed
one**, since otherwise another program has written a newer one, and the backup is
forgotten; resolved: nothing, the per-link settings went with the old interface)
(`client/oshook/oshook.go:266-290`, `client/oshook/darwin_dns.go:200-209,407-449`,
`client/oshook/linux_dns.go:214-241`):

- before each new session starts its stub (`client/daemon/wiring.go:230-233`);
- also when the daemon process starts, on `subspace down` with the tunnel already down, and
  on `subspace uninstall` after the service is stopped (12);
- under systemd, by the unit's `ExecStopPost` (`subspace service-stopped`) once the daemon has
  stopped for whatever reason, unless another daemon still answers on the socket (12);
- **on macOS, by a DNS watchdog** (`subspace dns-watchdog <state dir>`, a process in a session
  of its own that the daemon starts): it waits for the end of a pipe only the daemon holds and,
  when the daemon ends in any way (crash, `SIGKILL`, re-exec), removes the daemon's resolver
  files and puts the network services' DNS servers back at once. It holds a lock in the state
  directory, so a daemon that starts again sets up DNS only after the previous watchdog is done
  (`client/oshook/dnswatch.go:23-42,65-172`). macOS lets any user bind a port below 1024 on
  the wildcard address, so no port choice keeps others from answering where those settings
  point while the daemon is down (finding #64).

Without this, a daemon killed while it held the system's DNS would leave it pointing at a
stub that isn't running, and the next process couldn't resolve the coordinator to get a
map.

### 14.3 Where non-mesh names go (`client/meshdns/meshdns.go:651-984`)

**Usable fallback resolvers (finding #111).** From the map's `dns_upstreams`
the client MUST drop every entry that is invalid, has port 0 or a zone, or whose address
(unmapped) is loopback, unspecified, multicast or inside the mesh ranges (§11): loopback is
the stub itself or anyone on the machine, and a resolver inside the mesh is unreachable
when the node has failed closed, when every lookup on the machine would wait for it.
Duplicates are removed; at most the first **8** are used. Dropped entries are logged once
per distinct list (`client/daemon/daemon.go:769-789,799-804`, `client/meshdns/meshdns.go:228-245`).
If none is left the client behaves as without `dns_upstreams`.

For a query the stub does not answer itself (§14.1), with `F` = the usable fallback
resolvers (only when §14.2's all-queries installation is active) and `O` = the system's own
resolvers (while names are held to an exit, both are first cut down to the resolvers that are
reached through the tunnel, §14.5):

1. If the name is **local-only**, it goes to `O` only: a single label (no dot), or a name
   in or under `local`, `lan`, `home`, `home.arpa`, `internal`, `localdomain`,
   `localhost`, `corp`, `intranet`, `private`, `10.in-addr.arpa`, `168.192.in-addr.arpa`,
   `254.169.in-addr.arpa`, `d.f.ip6.arpa`, `8.e.f.ip6.arpa`, or `<16–31>.172.in-addr.arpa`
   (`client/meshdns/meshdns.go:696-727`).
2. Otherwise the resolvers of `F` that are not paused (below) are **raced**: the first is
   asked; the next is asked as
   well as soon as the one before has failed or answered SERVFAIL/REFUSED, or has not
   answered within **250 ms**; all asked stay in the race; the list as a whole has
   **1.5 s** from the first question. The first reply whose RCODE is not SERVFAIL or
   REFUSED ends the race. If it is not NXDOMAIN, it is returned.
3. NXDOMAIN from `F` (a LAN or company-internal name the public resolvers don't know): `O`
   is asked; a NOERROR reply from `O` is returned, else the NXDOMAIN from `F`.
4. Only SERVFAIL/REFUSED from `F`, no reply, or no unpaused resolver in `F`: `O` is raced
   the same way with **3 s** for the list; the first reply that isn't SERVFAIL/REFUSED is
   returned, else a SERVFAIL/REFUSED received from `O`, else one received from `F`, else
   SERVFAIL. If every resolver of `O` is paused, all of them are asked anyway.
5. **Resolvers that don't answer.** A
   resolver that gave no reply in the time it had is paused for **30 s** and probed at
   once by the stub itself (a query for the root's NS records); a resolver that twice in a
   row had not answered 250 ms after being asked when a later one answered is paused too.
   A paused resolver is not asked for clients' queries; when its pause is over it is
   probed again, and it is used again only once a probe (or a query) is answered. A new `F`
   clears all of this.

A reply is accepted from a resolver only if it **answers the query** (finding #126;
`core/dns/dns.go:189-212`): same ID, QR set, and the same question (name compared without
case, type and class equal); a reply without a question section counts only if its RCODE
is not 0. Anything else arriving on the socket is passed over and the wait goes on. UDP
exchanges use a connected socket. Without `dns_upstreams` only `O` is used.

**The id of a forwarded query (new in v0.5.22; `exchange`, `client/meshdns/meshdns.go:917-940`).** Each time
the stub asks a resolver, over UDP or TCP, it does so under a 16-bit id of its own making, from the system's
random source; "same ID" above means that one. The answer is given to the client with the id of the client's
query, and everything else in either message stays as it came. An id is good for one resolver: those raced
against each other (step 2) are each asked under another. A stub SHOULD do this: the client's id need not be
hard to guess, and a resolver has no use for it. Neither side can see the difference on the wire.

### 14.4 Short names while failed closed (finding #111; `client/meshdns/meshdns.go:365-369,386-428,598-600`)

Where the OS resolver has the mesh's zones as search domains (Linux), a lookup of
`db.core.<mesh>` that gets NXDOMAIN is followed by a lookup of the bare `db`, which the stub
would forward to the system's own resolvers like any single-label name; whoever answers for
the local network could then name an address of their own for it, and what was meant for a
mesh peer would go there in clear. Therefore:

- From each map applied with a valid lease and not quarantined, the client remembers the
  set of **short names**: the first label of every `dns` record whose remainder equals one
  of the map's `search_domains` (case-insensitively, trailing dots ignored).
- While the applied map is a closed form or quarantined (§12.6), the stub MUST answer a
  query for exactly such a single-label name with NXDOMAIN and MUST NOT forward it. At
  session start with an expired stored map the set is taken from that stored map.
- The next live map clears the set (`client/daemon/apply.go:560-582`, `client/daemon/daemon.go:670-675`).

### 14.5 Names while traffic is held to an exit (*round-9*; `client/daemon/exit.go:320-407`, `client/meshdns/meshdns.go:247-275,652-663,823-829`)

The names a machine looks up say as much about it as where it connects. While the node's
internet traffic is routed into the tunnel under a **held** choice of exit (§12.9; whether
the exit is in use or not), names are therefore looked up where the traffic goes, or not at
all:

1. **The stub takes all of the system's queries** (the all-queries installation of §14.2),
   also when the map has no usable fallback resolver. If it can't (the additional listener
   can't be bound, the hook is not installed), the system's own resolvers are asked as
   before, and the status warns: `names may still be looked up outside the exit node: the
   mesh DNS stub has not taken over the system's DNS`.
2. **Only resolvers reached through the tunnel are asked.** Of `F` and of `O` (§14.3) alike,
   the stub asks a resolver only if the system would send a packet to it **from the node's
   mesh address**, which is to say that the route to it leads into the tunnel (upstream
   connects a UDP socket to the resolver, sends nothing, and compares the socket's local
   address with the mesh address; `sourceFor`). A resolver on the local network, reached by
   its own more specific route, is sent nothing: no query and no probe. A name that no
   allowed resolver answers is SERVFAIL, local-only names (§14.3 step 1) included
   (`client/meshdns/forward_test.go:636-720`). With the
   exit unavailable every allowed resolver is behind traffic that is being dropped, so every
   outside name fails: nothing is looked up outside.
3. Names the stub answers itself (mesh names, overrides, closed short names) are answered as
   always.
4. The filter is set anew, and what the stub knows about which resolvers answer (§14.3
   step 5) forgotten, whenever the stub, the held state, the mesh address or whether the exit
   is in use changes. It is removed when traffic is no longer held (the exit turned off, a
   `--fallback` choice), and the installation follows (§14.2).
5. If the exit is in use and none of the resolvers the node has (the system's own, then the
   map's usable fallback resolvers) is reached through the tunnel, the status warns: `names
   outside the mesh don't resolve: no resolver is reached through the exit node (the
   system's are on the local network; the network's own are set with master dns upstreams)`.

Under a `--fallback` choice none of this applies: names are looked up as without an exit. The
daemon's own lookups (the coordinator's and relays' names) do not go through the stub while
its sockets are pinned (05 §12).

A client that holds traffic to an exit SHOULD keep its lookups to the tunnel in this way. A
coordinator that wants held nodes to resolve outside names gives them `dns_upstreams` that
are public addresses (§8.1): those are reached through the exit, where a home router's
address is not.

---

## 15. Open questions

1. `revoked_serials` is enforced by upstream clients only against relay certificates
   (§12.3); whether clients should also check it elsewhere (e.g. service certificates of
   peers they connect to) is not specified upstream.
2. Whether the remaining userspace/kernel filter differences in §13.3 are intended; a new
   client SHOULD follow §13.1 and MAY match either column for the listed edge cases.
3. Expected behaviour when two distinct tranches share a level: upstream closes the ceiling
   both ways (§2.4); docs/spec.md does not address it.
4. Whether coordinators are meant to guarantee monotonic `issued` across clock adjustments
   (§3, §10); upstream relies on the wall clock.
5. Whether the coordinator's `mesh_cidr` check is meant to be as strict as the client's
   `mesh_ranges` check (§3, §11); as built, a coordinator can be initialised with a range
   every client ignores.
6. Exit nodes forward IPv4 only and drop IPv6 in the tunnel (§12.7, §13.4); whether IPv6
   exits are planned is not stated. (Resolved in *round-9*: the exit is chosen by `name` or
   by full name, and a `name` that two exit peers of the map share is refused until the full
   name is given, §12.7. Upstream's coordinator keeps node names unique in any case, 13.)
7. (Resolved since v0.6.0-next.) No peer is given `0.0.0.0/0` on any datapath: the kernel
   datapath gives an exit peer nothing but its mesh address, the userspace one the exit
   prefixes (§12.7, §12.8).
8. Punch calls are gated by the peer's `client_version` (§12.10), which a bare entry does not
   carry, so a node never calls a peer it may only answer, though such a peer answers calls.
   Whether a capability name is planned for it, as for the other forms (§5.5), is not stated.
9. `pq-resp-tag` is not given to a peer between a coordinator restart and that peer's first
   report (§5.5), so its pairs change the form of their key exchange twice around a restart. From
   v0.5.19 the same is true of `pq-sealed-frames` and `pq-wg-port`.
   Upstream accepts this; it is not stated whether the bits are meant to be kept across
   restarts later.
10. (v0.5.18) Key pins (§10.2) are trust on first use: a node id seen for the first time is
    taken with whatever keys the signed map shows. Upstream says what would close that ("peers
    checking what the coordinator tells each of them") and does not build it. There is no
    command to forget one pin or to list them; `subspace logout` forgets all. `key_changes` is
    reported to the coordinator the pins are there to check, and to nobody else.
11. (v0.5.18) `call_mapped_only` is decided by the coordinator, for gate hosts only. Any other
    peer that may only answer a node is still told the node's interface addresses in a punch
    call, although its map withholds them (§5.2); upstream leaves which of those peers should be
    told less as an open decision.
12. (Resolved in v0.5.22.) A node that is moved to another tranche is checked against the short names of
    records as one that takes a name is: a move with which it would hide a record that it didn't hide before
    is refused unless it is forced (§5.1).

## 16. Docs vs code

- `docs/spec.md` at `3724ec6` describes the system of this chapter: the four roles and
  the superadmin SSH rule (§3, §7), sx1-signed maps (§2, §10), and exit nodes (§3g) as
  `master node exit` and `subspace exit` implement them (§2.9, §12.7–§12.9, §13.4), including
  what the exit peer is given, the longest-prefix source check, that a chosen exit holds
  traffic unless chosen with `--fallback`, and that the kernel datapath refuses a choice. Its
  §0 states the rule on nodes named like a top-level domain and the bounds on forwarded
  answers (§14.1), its §3c the 24 h an address stays out of use (§1), and its §10 that
  `pq-resp-tag` is given on the peer's own report only (§5.5). The differences that remain
  are below. The contract follows the code.
- (v0.6.0) `docs/spec.md` §10 has the order in which flows give way and the share that takes no new flow, as §13.2 does.
- (v0.5.22) `docs/spec.md` was changed with the code again, and agrees with this chapter: §3c that a demotion
  which would hide a record takes `-force` (§5.1), §3g the two limits on a client of an exit with their numbers,
  and that they outlive the table being applied again but not the daemon (§13.4), and what holds the traffic of a
  node with an exit while its daemon starts again (§12.9), §4 that the userspace filter lets in no fragment, the
  first one included, and what that means for datagrams of more than 1252 bytes (§13.2), what the kernel datapath's
  table and the cut after a gap do about connections the kernel took up (§13.3), and that the stub asks each
  resolver under an id made for it (§14.3), and §10 which client versions peers are told (§5 step 5).
- (v0.5.21) `docs/spec.md` §3g has the two new rules of the exit's table, the bound for each client
  and the node's own ports (§13.4), as the code does.
- (v0.5.20) `docs/spec.md` §3d says of a full pin store that it "forgets only a peer in no map for 90 days";
  that a peer of the map being taken is never the one (§10.2) is said in the code only. Its §10 now has the changes
  that still build every map (§7.6).
- (v0.5.19) `docs/spec.md` was changed with the code again, and agrees with this chapter: §0 has the
  rule for a new node name and a record's short name, that nodes with older names go on answering
  for it, and who names them (§5.1); §2 the sealed frames, the exchange on WireGuard's path and the
  batches of packets (§12.2, §13.2); §4 and §10 the guard before the host's translation and the host's
  own bridges (§13.1 rule 9, §13.3); §10 also the three capability names on the peer's own report (§5.5),
  which keys go by hash, the guess included (§5.3), maps sent as changes (§10), which change has
  which maps built again, with the 32 nodes (§7.6), and that the tables are looked at when the kernel
  says so and every 30 s (§13.3).
- (v0.5.18) `docs/spec.md` was changed with the code, and what it then said agrees with this
  chapter: §3d ("What the trust model means") has the key pins, their two digests, the 4096 ids
  and 90 days, `key_changes` and that a new node id is taken on first sight (§10.2); §3f the
  rule for public endpoints a node reports and `call_mapped_only` (§6.3, §5, §12.10); §3g that
  traffic is "held to the tunnel" by a table, that an exit which turned forwarding on keeps the
  host's other networks apart, that the exit drops packets conntrack calls invalid, and that
  the choice of exit is of a node (§12.7, §12.9, §13.4; 05 §12); §7 that only a rule whose ports
  include tcp/22 grants its `ssh_as` logins (§2.2); §10 that a woken sync builds a map only for
  a change that can show in it (§7.6) and that the kernel datapath cuts what peers opened while
  its table was gone (§13.3). Two details the spec leaves out: a refused peer's `dns` record and
  its place in `exit_clients` stay in the applied map (§10.2), and the endpoint rule counts
  `100.64.0.0/10` with the private ranges (§6.3; such an address is not usable as an endpoint in
  the first place, §6.1).
- docs/relay.md ("Punch call") says candidate order "puts an address on a point-to-point
  subnet of this node before one on a shared subnet". In the code that holds within the first
  group only (§12.4): when this node has a public address that none of the peer's candidates
  shares, a private candidate on one of its subnets, point-to-point or not, is tried last, as
  before. (A punch call ranks the addresses that answer by itself, 07 §10.2.)
- A comment in the code (`client/daemon/apply.go:528-534`) still gives a peer's next key
  rotation as "up to two minutes away"; the rotation interval of this network is 30 s
  (`core/keyx/keyx.go:57`; §5.4).
- docs/spec.md §3e ("Placement and trust") says a compromised midway "can't see other peers".
  Upstream shows a gate node every node with a non-empty grant in either direction; with the
  default policy that is its route targets plus its owner's (service user's) nodes in more
  trusted tranches, which may open connections to it. The latter are reply-only entries, bare
  under §5.2's condition, so the gate node learns their keys and mesh addresses but not their
  names. A gate node that is an exit (§2.9) also learns its clients' keys and mesh addresses,
  and a superadmin's own devices appear in every node's map (§2.7).
- docs/spec.md §10 ("Network maps and sync") describes reply-only entries as built (§5.2):
  bare with `-withhold-from-old-clients`, and otherwise between two nodes that both send a
  session token. §3c ("What isolation each tranche gets") says such a peer is described with
  its keys and mesh address "only when `-withhold-from-old-clients` is set", which leaves out
  the token case. Neither says that an exit peer is always a full entry (§5). In the map,
  `may_open: false` marks a peer this node may not open connections to and only answers (§5).
- docs/spec.md §4 says the userspace filter has the "same conntrack semantics" as the nftables
  rules and that the same policy vectors run against both, and describes the ICMP rules
  (echo only as a new connection, related errors only from the far end) as implemented; the
  remaining differences between the two filters are in §13.3.
- docs/spec.md §0 ("Mesh naming") says "Short names work: the resolver adds every tranche the
  node can see as a search domain"; macOS does not install search domains (§14.2).
- docs/spec.md §1a (client matrix) gives the mesh DNS hook of Amazon Linux 2023 as
  `resolvectl`. The code chooses per host, not per distribution: `resolvectl` only when
  lookups go through systemd-resolved (`/etc/resolv.conf` names its stub, or `nsswitch.conf`
  asks it), and otherwise the managed `/etc/resolv.conf`, which is what a host with resolved
  in "uplink" mode gets; the code's own comment names that mode as Amazon Linux 2023's default
  (§14.2; `client/oshook/oshook.go:356-370`).
- docs/relay.md ("Node") says clients report `mapped`/`nat` only on the userspace datapath
  (§6.3), as implemented. Its reason, that on the kernel datapath the relay echoes "leave from
  the PQ socket", is not what the code does: they leave from a UDP socket of the relay
  manager's own (`client/relaynet/relaynet.go:250-262`). Either way that socket's NAT mapping
  is not WireGuard's, so kernel nodes never get relay-observed mapping candidates (Linux nodes
  behind NAT default to the userspace datapath, 05 §8).
- docs/relay.md ("Master") lists a peer's candidates as: node-reported, "then peer-observed
  mappings", then the node's own `Mapped` addresses, then the master-observed address with the
  WireGuard port, and says observations "are merged into that peer's candidates". In the code
  what peers confirm comes last, after the master-observed address, and an observation only
  confirms an address the node reported itself (§6.2, §6.3;
  `master/coord/netmap.go:529-563`). docs/spec.md §10 ("Endpoint candidates") gives the code's
  order; it does not say that an IPv6 mapping is also taken when it lies in the /64 of one of
  the node's own reported endpoints (`master/coord/coord.go:174-214`).
- docs/spec.md §0 says the stub never answers a mesh name whose first label is `wpad` or
  `isatap`, "nor a service name under one"; the code does as it says (§14.1). New nodes can't
  take these names (02).
- docs/spec.md §10 describes `Peer.caps`, and §0 the search-domain order, as implemented (§5,
  §5.5, §12.2).
- `tranche.routable` does not enter map computation; it is enforced only when a route is
  stored and when a route's target moves to another tranche
  (`master/db/db.go:1073-1079,1282-1283,1348-1350`).
