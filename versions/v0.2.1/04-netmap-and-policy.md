<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 04 — Network maps, policy and enforcement

Release: **v0.2.1** (snapshot commit 0193685). Copyright (c) 2026, Mirae Research.

This document specifies:

- **Part A (coordinator):** the policy model and the exact algorithm by which the
  coordinator builds each node's `NetMap` — peer visibility, the downhill flow rule,
  pinholes and routes, owner scope, node restriction, `may_open`, `ports`, inbound rules
  (including the SSH port mapping), DNS records and search domains, endpoint candidates,
  revoked serials, quarantine, relays and tickets.
- **Part B (wire):** the `NetMap` JSON schema.
- **Part C (client):** exactly how a client applies a map — which WireGuard peers it
  configures, endpoint choice, the inbound packet filter (stateful semantics on both
  datapaths), the mesh DNS stub and OS DNS installation.

Transport, signing, versions and leases of maps are in [03-node-api.md](03-node-api.md) §5–§6.
WireGuard details are in [05-datapath.md](05-datapath.md); the PQ exchange in
[06-pq-psk.md](06-pq-psk.md); relay use, tickets and path selection in
[07-relay-protocol.md](07-relay-protocol.md).

Source citations are relative to the snapshot root. Conventions (JSON encodings, RFC 2119)
are as in 03 §1.

---

# Part A — Coordinator

## 1. Inputs

A map is built from one consistent read of the store plus a copy of the in-memory live
state of every node (`server/coord/coord.go:244-262,325-333`):

| Input | Content (store tables; see 13 for full schemas) |
|---|---|
| Tranches | `id, name, level (0–1000, 0 = most trusted), exposed, routable, gate, relay, subnet4, subnet6` |
| Users | `id, username, status (active \| suspended)` |
| Nodes | `id, owner_user_id, tranche_id, name, mesh_ip4, mesh_ip6, wg_pubkey, mlkem_static_pubkey, node_cert_serial, restrict_scope, key_expires_at, status (active \| disabled \| quarantined)` |
| Groups | `id, name, members[] (user ids)` |
| Policy | one row: `rules[]` (§2) |
| Pinholes | `from_node_id \| from_tranche_id, to_node_id, ports[], expires_at` |
| Routes | `gate_node_id \| gate_tranche_id, target_node_id, target_port, status (active \| disabled), review_at` |
| Relays | `node_id, priority, endpoints[], serves[], status` |
| Live state | per node, from its last sync (03 §5.3): `endpoints, public, wg_port, pq_port, ssh_port, observed, client_version` |
| Now | coordinator clock, UTC |

`mesh_ip6` and `subnet6` are never assigned by v0.2.1 (no code path sets them except
clearing on tranche moves, `server/hostctl/commands.go:317`); every IPv6 field below is
therefore absent in practice but MUST be handled as specified if present.

## 2. Policy model

### 2.1 Definitions (`core/policy/policy.go:122-138`)

- **Active(n)** ⇔ `n.status == "active"` ∧ `now < n.key_expires_at` ∧ the owner user exists
  ∧ `owner.status == "active"`. (Quarantined, disabled, owner-suspended, owner-missing and
  key-expired nodes are all *not active*.)
- **IsRelay(n)** ⇔ n's tranche exists and has `relay = true`. Relays are never mesh peers:
  no flow, pinhole or route involves them.

### 2.2 Rules (`core/policy/policy.go:28-99`)

Stored form (JSON, field names exact):

| JSON | Type | Meaning |
|---|---|---|
| `from` | string | subject: `"*"`, `"user:<user id>"`, `"group:<group id>"` |
| `to` | string | target: `"*"`, `"self"`, `"user:<id>"`, `"group:<id>"`, `"node:<id>"`, `"tranche:<id>"` |
| `ports` | []PortRange | non-empty; each `{proto: "tcp"\|"udp", from ≥ 1, to ≥ from}` |
| `ssh_as` | []string, omitempty | SSH principals (09) |
| `require_touch` | bool, omitempty | SSH touch requirement (09) |

The default policy (created at init) is one rule: `{"from":"*","to":"self","ports":[{"proto":"tcp","from":1,"to":65535},{"proto":"udp","from":1,"to":65535}]}`
— every user reaches all of their own nodes on all ports (`core/policy/policy.go:47-53`).
Admins edit a *named* form (`user:alice`, `tcp/22`, `udp/53-54`, `tcp/*`, `*`) that the
coordinator resolves to ids (`server/coord/policynames.go`; see 13). Rules are evaluated
as a set: order does not matter, grants are unioned.

**Subject match** `subjectMatches(ref, userID)` (`core/policy/policy.go:149-159`):
`"*"` → true; `"user:X"` → `X == userID`; `"group:G"` → the first group in the group list
with id `G` contains `userID`; anything else → false.

**Target match** `targetMatches(ref, src, dst)` (`core/policy/policy.go:161-177`):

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

A *PortSet* maps protocol → sorted list of disjoint, non-adjacent inclusive ranges.

- `Add(r…)`: insert, sort by `from`, and merge any range whose `from ≤ previous.to + 1`
  (so adjacent ranges merge: `5-9` ∪ `10-11` = `5-11`; `1-65534` ∪ `65535` = `1-65535`).
- `Union(p, q)`, `Intersect(p, q)` (per protocol, pairwise `[max(from), min(to)]` when
  non-empty, then normalized), `Empty`, `Contains(proto, port)`.
- `Ranges()`: protocols in lexicographic order (`"tcp"` before `"udp"`), then ranges in
  ascending order. **An empty set yields no ranges** (Go nil slice).

Vectors (`core/policy/policy_test.go:163-179`): `{tcp 10, tcp 11, tcp 5-9, udp 53}` →
`[tcp 5-11, udp 53-53]`; that ∩ `{tcp 8-100}` → `[tcp 8-11]`.

### 2.4 Tranche ceiling (`core/policy/policy.go:181-195`)

`ceilingOpen(src, dst)`, with `S` = src's tranche, `D` = dst's tranche:

1. S or D missing → closed.
2. `S == D` and `S.gate` → closed (gate nodes never talk to each other).
3. `S == D` → open.
4. `S.level < D.level` → open (more trusted may open to less trusted).
5. otherwise → closed. This includes **two different tranches with equal level**, in both
   directions.

### 2.5 Exceptions (`core/policy/policy.go:197-218`)

For a pair (src, dst):

- **pinhole ports** = ∪ `p.ports` over pinholes with `p.to_node_id == dst.id` ∧
  `now < p.expires_at` ∧ (`p.from_node_id == src.id` ∨
  (`p.from_tranche_id ≠ ""` ∧ `p.from_tranche_id == src.tranche_id`)).
- **route ports** = ∪ `{tcp r.target_port}` over routes with `r.target_node_id == dst.id` ∧
  `r.status == "active"` ∧ `now < r.review_at` ∧ (`r.gate_node_id == src.id` ∨
  (`r.gate_tranche_id ≠ ""` ∧ `r.gate_tranche_id == src.tranche_id`)). Routes are always
  TCP.

### 2.6 Owner scope and restriction

- **ownerScope(src, dst)** = ∪ `rule.ports` over rules with
  `subjectMatches(rule.from, src.owner)` ∧ `targetMatches(rule.to, src, dst)`
  (`core/policy/policy.go:221-229`).
- **restricted(src, dst)** ⇔ `src.restrict_scope ≠ ""` ∧ no comma-separated, whitespace-trimmed
  element `t` of it satisfies `targetMatches(t, src, dst)` (`core/policy/policy.go:231-241`).
  It can only narrow.

### 2.7 Grants — the single source of truth

`Grants(src, dst)` = the set of ports src may **open new connections** to on dst
(`core/policy/policy.go:244-255`):

```
if src.id == dst.id or !Active(src) or !Active(dst) or IsRelay(src) or IsRelay(dst)
   or restricted(src, dst):
    return ∅
pin, route := exceptions(src, dst)
owner := ownerScope(src, dst) ∪ route          # a route is its own owner grant
if ceilingOpen(src, dst): return owner
return owner ∩ (pin ∪ route)                    # exceptions lift the ceiling only for their ports
```

A coordinator MUST compute exactly this set. Consequences: a pinhole never grants
anything by itself (owner scope must also cover the port); a route grants its TCP port
even when no rule covers it; nothing lifts restriction or inactivity.

`Check(src, dst, proto, port)` (`core/policy/policy.go:258-291`) is the explanatory
single-port form used by `hyperspace policy test` (informative): it returns the first
failing step of `inactive → relay → ceiling → owner-scope → restriction`, else
`allowed`. Its allow/deny result equals `Grants(src,dst).Contains(proto, port)`.

### 2.8 SSH port mapping (`server/coord/netmap.go:244-253`)

SSH is authorized as `tcp/22` wherever the target's managed sshd actually listens. With
`port` = the target node's live `ssh_port`:

```
withSSHPort(g, port) = g                       if port == 0 or port == 22 or !g.Contains(tcp, 22)
                     = g ∪ {tcp port..port}     otherwise
```

It is applied after `Grants`, to both directions of every pair (§4 step 2). If the target
has not synced since the coordinator started, its `ssh_port` is unknown (0) and no
mapping happens.

## 3. Map header and `self` (`server/coord/netmap.go:36-62`)

For the requesting node `self` at version `V` (03 §5.5):

1. If `self` does not exist → error (sync answers 500). If self's tranche is the relay
   tranche → error ("relays are not mesh peers…"; sync already answered 403 before).
2. `version = V`; `issued = now` (UTC); `lease_expires = now + 24 h`;
   `mesh_domain = mesh_domain`.
3. `self = {node_id, name, fqdn = <name>.<tranche name>.<mesh_domain>, tranche = tranche
   name, tranche_level, exposed, owner = owner's username, mesh_ip4, mesh_ip6, prefix4 =
   tranche subnet4, key_expires_at, public_addr = self's live public address (absent if no
   live state)}`.
4. `peers = []`, `inbound = []`, `dns = [{name: self.fqdn, addr: self.mesh_ip4}]`,
   `search_domains = []` (always arrays, never `null`). Zone set
   `Z = {<self tranche>.<mesh_domain>}`.

## 4. Revoked serials and quarantine (`server/coord/netmap.go:64-74`)

1. `revoked_serials` = the `node_cert_serial` of **every node in the store that is not
   Active** and has a non-empty serial (including relays and including `self` if self is
   not active), sorted ascending as strings. Omitted when empty.
2. If **self is not Active** (quarantined, disabled, owner suspended, keys expired):
   set `quarantined = true` and return the map now: no peers, no inbound rules, DNS with
   only the self record, empty search domains, no relays, no tickets.

## 5. Peers, inbound rules and DNS (`server/coord/netmap.go:75-127`)

Iterate over all nodes **sorted by node id** (byte-wise string order), skipping self and
relay-tranche nodes. For each `other`:

1. `out = Grants(self, other)`, `in = Grants(other, self)`.
2. `out = withSSHPort(out, other.ssh_port)`, `in = withSSHPort(in, self.ssh_port)`
   (live ssh ports; 0 if unknown).
3. If `out` and `in` are both empty: **skip** — the node is invisible (no key, address,
   name or endpoint is disclosed).
4. Append a peer:

   | Field | Value |
   |---|---|
   | `node_id`, `name` | other's |
   | `fqdn` | `<other name>.<other tranche name>.<mesh_domain>` |
   | `tranche` | other's tranche name |
   | `wg_pubkey`, `mlkem_static_pubkey` | other's keys (32 bytes; 1184 bytes ML-KEM-768 encapsulation key) |
   | `mesh_ip4`, `mesh_ip6` | other's addresses |
   | `may_open` | `!out.Empty()` |
   | `ports` | `out.Ranges()` (absent when `may_open` is false) |
   | `endpoints` | `candidates(other)` (§6), only if other has live state |
   | `pq_port`, `ssh_port`, `client_version` | other's live values, only if it has live state (else 0 / absent / absent) |

   A peer with `may_open = false` is a **reply-only** peer: it is configured so that
   replies to connections *it* opens can flow, but self may not open anything to it.
5. If `in` is non-empty, append an inbound rule
   `{peer: other.id, sources: [other.mesh_ip4/32] (+ [other.mesh_ip6/128] if valid), ports: in.Ranges()}`.
6. If `may_open`: append the DNS record `{name: peer.fqdn, addr: other.mesh_ip4}` and add
   `<other tranche>.<mesh_domain>` to `Z`. Reply-only peers get **no** DNS record (a node
   cannot resolve names it may not reach). Only IPv4 records are ever produced.

Then `search_domains` = `Z` sorted ascending.

Ordering guarantees: `peers` and `inbound` follow node-id order; `dns` is the self record
followed by may-open peers in node-id order; `search_domains`, `revoked_serials` sorted.
A coordinator SHOULD produce the same orders (clients do not depend on them, but they make
maps reproducible).

## 6. Endpoint candidates

### 6.1 Reported endpoints

From the peer's own sync: `endpoints` sanitized as in 03 §5.3 (valid IP, deduplicated,
≤ 16, the node's order), plus its `public` address and `wg_port`.

### 6.2 Observed index (`server/coord/netmap.go:176-200`)

Built once per map from all nodes' live state:

```
idx := {}                                  # node id -> []AddrPort
for observer o in live-state node ids, sorted ascending:
    skip unless o exists in the store, Active(o), !IsRelay(o)
    for ob in o.observed (in o's reported order):
        p := node ob.peer; skip if p doesn't exist or p == o
        skip if ob.addr already in idx[p] or len(idx[p]) >= 8
        skip if Grants(o, p) and Grants(p, o) are both empty   # can't plant candidates for strangers
        append ob.addr to idx[p]
```

### 6.3 Candidate list (`server/coord/netmap.go:206-223`)

```
candidates(other) = dedupe, cap 24, in this order:
    1. other's reported endpoints, in its order
    2. idx[other] (addresses where permitted peers observed it)
    3. other.public : other.wg_port      (only if public is valid and wg_port != 0)
```

Entries are not sorted and not filtered further (a reported endpoint may be private, IPv6,
or even have port 0). The coordinator MUST NOT reorder: the order is the peer's preference.
The public address in step 3 is correct behind 1:1 NAT (e.g. cloud elastic IPs) and lets
peers detect "same NAT" (§12.4).

## 7. Relays and tickets

### 7.1 Relays (`server/coord/netmap.go:147-170`)

`relays` = every relay record with `status == "active"` whose node exists and is Active,
and whose `serves` is empty or contains self's tranche id, as
`{name: relay node name, node_id, identity: <name>.relay.<mesh_domain>, priority, endpoints: [{transport, host, port}]}`,
sorted by `priority` ascending, then `name`. Omitted when empty.
**Interop note:** a relay with no endpoints would be emitted with `"endpoints": null`; this is
unreachable in v0.2.1 because the store refuses an `active` relay without endpoints (08 §3.1),
but clients MUST tolerate it.

### 7.2 Tickets (`server/coord/netmap.go:129-142`)

`tickets` = `SignedTickets` over
`{src_node: self.id, src_key: self.wg_pubkey, dsts: [peer.wg_pubkey for every peer in
peers, reply-only included, in peer order] (always an array), issued: now, expires:
lease_expires}`, signed with the coordinator's ticket key (07 for format and use). Omitted
if the coordinator has no ticket key (stores that predate relays and have not run the
relay migration). `revoked_serials` are not used by any v0.2.1 component (informational).

### 7.3 Quarantined maps

Summarized from §4: `quarantined: true`, `peers: []`, `inbound: []`,
`dns: [self record]`, `search_domains: []`, no `relays`, no `tickets`; `self` (including
`public_addr`) and `revoked_serials` are filled normally.

### 7.4 Peers without live state

After a coordinator restart, a peer that has not yet synced appears (if visible) with no
`endpoints`, `pq_port: 0`, no `ssh_port`, no `client_version`. Its own sync then changes
the live state and every node receives an updated map (03 §5.4).

---

# Part B — Wire schema

## 8. `NetMap` JSON (`core/api/api.go:157-339`)

The decoded `payload` of a `SignedNetMap` (03 §5.6).

### 8.1 `NetMap`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `version` | uint64 | always | map version (03 §5.5) |
| `issued` | time | always | build time (UTC) |
| `lease_expires` | time | always | `issued + 24 h`; fail closed after this |
| `mesh_domain` | string | always | e.g. `"mesh.example.net"` |
| `self` | `Self` | always | |
| `peers` | []`Peer` | always (array) | |
| `inbound` | []`InboundRule` | always (array) | new connections this node accepts |
| `dns` | []`DNSRecord` | always (array) | names this node may resolve |
| `search_domains` | []string | always (array) | tranche zones this node can see |
| `revoked_serials` | []string | omitempty | lowercase hex serials |
| `quarantined` | bool | omitempty | node may only talk to the coordinator |
| `relays` | []`Relay` | omitempty | |
| `tickets` | `SignedTickets` | omitempty | `{payload: base64, sig: base64}` (07) |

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

### 8.3 `Peer`

| JSON | Type | Presence | Meaning |
|---|---|---|---|
| `node_id`, `name`, `fqdn`, `tranche` | string | always | |
| `wg_pubkey` | bytes (base64) | always | 32-byte Curve25519 key |
| `mlkem_static_pubkey` | bytes (base64) | always | ML-KEM-768 encapsulation key (1184 bytes) |
| `mesh_ip4` | Addr | always | |
| `mesh_ip6` | Addr | omitzero | |
| `endpoints` | []AddrPort | omitempty | candidates, preference order (§6.3) |
| `pq_port` | uint16 | always | peer's PQ port; 0 = unknown |
| `ssh_port` | uint16 | omitempty | peer's managed sshd port |
| `client_version` | string | omitempty | peer's last reported release |
| `may_open` | bool | always | self may open connections to this peer |
| `ports` | []PortRange | omitempty | ports self may open (informational; the peer enforces) |

### 8.4 `InboundRule`, `DNSRecord`, `Relay`, `RelayEndpoint`, `PortRange`

| Type | JSON fields |
|---|---|
| `InboundRule` | `peer` (node id, diagnostics only), `sources` ([]Prefix, always), `ports` ([]PortRange, always) |
| `DNSRecord` | `name` (FQDN, no trailing dot), `addr` (Addr) |
| `Relay` | `name`, `node_id`, `identity`, `priority` (uint32), `endpoints` ([]RelayEndpoint, no omitempty → `null` if nil) |
| `RelayEndpoint` | `transport` (`"udp"` \| `"tls"`), `host` (name under `relay_domain` or IP literal), `port` (uint16) |
| `PortRange` | `proto` (`"tcp"` \| `"udp"`), `from`, `to` (inclusive, uint16) (`core/model/model.go:397-402`) |

### 8.5 Example (node `vps` in tranche `cloud`, default policy)

```json
{
  "version": 4182,
  "issued": "2026-11-20T03:04:05.123456Z",
  "lease_expires": "2026-11-21T03:04:05.123456Z",
  "mesh_domain": "mesh.example.net",
  "self": {
    "node_id": "b7q2…vps", "name": "vps", "fqdn": "vps.cloud.mesh.example.net",
    "tranche": "cloud", "tranche_level": 1, "exposed": false, "owner": "alice",
    "mesh_ip4": "10.97.0.1", "prefix4": "10.97.0.0/16",
    "key_expires_at": "2027-05-19T03:04:05.123456Z", "public_addr": "203.0.113.7"
  },
  "peers": [
    {
      "node_id": "a1x9…mac", "name": "mac", "fqdn": "mac.core.mesh.example.net", "tranche": "core",
      "wg_pubkey": "AAAA…AAA=", "mlkem_static_pubkey": "…",
      "mesh_ip4": "10.96.0.1",
      "endpoints": ["192.168.1.10:51820", "198.51.100.20:51820"],
      "pq_port": 51821, "client_version": "v0.2.0",
      "may_open": false
    },
    {
      "node_id": "c4m0…web", "name": "web", "fqdn": "web.edge.mesh.example.net", "tranche": "edge",
      "wg_pubkey": "…", "mlkem_static_pubkey": "…",
      "mesh_ip4": "10.98.0.1", "pq_port": 51821, "ssh_port": 41822,
      "may_open": true,
      "ports": [{"proto": "tcp", "from": 1, "to": 65535}, {"proto": "udp", "from": 1, "to": 65535}]
    }
  ],
  "inbound": [
    {"peer": "a1x9…mac", "sources": ["10.96.0.1/32"],
     "ports": [{"proto": "tcp", "from": 1, "to": 65535}, {"proto": "udp", "from": 1, "to": 65535}]}
  ],
  "dns": [
    {"name": "vps.cloud.mesh.example.net", "addr": "10.97.0.1"},
    {"name": "web.edge.mesh.example.net", "addr": "10.98.0.1"}
  ],
  "search_domains": ["cloud.mesh.example.net", "edge.mesh.example.net"],
  "relays": [
    {"name": "aws", "node_id": "r5t…", "identity": "aws.relay.mesh.example.net", "priority": 10,
     "endpoints": [{"transport": "udp", "host": "aws.relays.example.net", "port": 443}]}
  ],
  "tickets": {"payload": "…", "sig": "…"}
}
```

Quarantined example (compact):

```json
{"version":4190,"issued":"2026-11-20T04:00:00Z","lease_expires":"2026-11-21T04:00:00Z","mesh_domain":"mesh.example.net","self":{"node_id":"b7q2…vps","name":"vps","fqdn":"vps.cloud.mesh.example.net","tranche":"cloud","tranche_level":1,"exposed":false,"owner":"alice","mesh_ip4":"10.97.0.1","prefix4":"10.97.0.0/16","key_expires_at":"2027-05-19T03:04:05.123456Z","public_addr":"203.0.113.7"},"peers":[],"inbound":[],"dns":[{"name":"vps.cloud.mesh.example.net","addr":"10.97.0.1"}],"search_domains":[],"revoked_serials":["3f9a…"],"quarantined":true}
```

---

## 9. Worked examples

World (from `core/policy/policy_test.go:17-45`, node ids = names, mesh domain
`mesh.example.net`): tranches `core` (level 0), `cloud` (1, routable), `edge` (2, exposed,
routable), `gate` (3, exposed, gate). Users alice, bob, svc, all active; group `ops` =
{alice, bob}. Nodes: alice owns `mac` (core), `vps` (cloud), `web`, `web2` (edge); bob owns
`bobvps` (cloud); svc owns `zp`, `zp2` (gate). Default policy unless stated. Port set
"all" = `[tcp 1-65535, udp 1-65535]`.

### 9.1 Default policy

| Map of | Peer | out (`ports`) | in (inbound rule) | `may_open` | DNS record |
|---|---|---|---|---|---|
| mac | vps | all | ∅ (cloud→core closed) | true | yes |
| mac | web, web2 | all | ∅ | true | yes |
| mac | bobvps | ∅ (rule `*→self`: owner differs) | ∅ (ceiling) | — not listed | — |
| mac | zp, zp2 | ∅ (owner differs) | ∅ (ceiling) | — not listed | — |
| vps | mac | ∅ (ceiling) | all | **false** (reply-only) | no |
| vps | web, web2 | all | ∅ | true | yes |
| web | mac, vps | ∅ | all | false | no |
| web | web2 | all | all | true | yes |
| zp | anyone | ∅ | ∅ | — no peers | — |

Search domains: mac → `cloud.…, core.…, edge.…`; vps → `cloud.…, edge.…`; web → `edge.…`.
Policy-test vectors (`Check(src,dst,"tcp",443)`): mac→vps allowed; mac→web allowed;
vps→mac `ceiling`; web→vps `ceiling`; web→web2 allowed; zp→zp2 `ceiling`; zp→web
`ceiling`; vps→bobvps `owner-scope` (`core/policy/policy_test.go:47-69`).

### 9.2 Pinhole `edge → vps tcp/9090` (expires in 1 h)

`Grants(web, vps)` = owner(all) ∩ pin(tcp 9090) = `[tcp 9090-9090]`. web's map lists vps
with `may_open: true`, `ports: [tcp 9090-9090]`, a DNS record for vps and search domain
`cloud.…`; vps's map lists web (`may_open: true`, ports all) **and** an inbound rule from
web for `[tcp 9090-9090]`. tcp/9091 stays closed (`ceiling`). If the pinhole pointed at
bobvps instead, web→bobvps is denied at `owner-scope` (no rule grants alice bob's node).
At `expires_at` the pinhole stops counting (`core/policy/policy_test.go:71-90`).

### 9.3 Route `gate tranche → web tcp/8080`, active, review in 1 h

`Grants(zp, web)` = (∅ ∪ route) ∩ (∅ ∪ route) = `[tcp 8080-8080]`, although no rule grants
svc anything on alice's node. zp's map: peer web, `may_open: true`, `ports: [tcp 8080]`,
DNS record `web.edge.…`, search domains `edge.…, gate.…`; no inbound rule. web's map:
peers zp and zp2 as reply-only (`may_open: false`, no DNS) with inbound rules
`[tcp 8080-8080]` from each; zp→web tcp/8081 denied. A disabled route grants nothing
(`core/policy/policy_test.go:92-109`).

### 9.4 Group rule `group:ops → user:bob [tcp 22, tcp 8000-8100]`

`Grants(vps, bobvps)` = `[tcp 22-22, tcp 8000-8100]` (two ranges, tcp/8101 denied).
`Grants(bobvps, vps)` = ∅ (no rule targets alice's nodes for bob), so bobvps sees vps as
reply-only with an inbound rule for those ports (`core/policy/policy_test.go:111-121`).

### 9.5 Inactivity and restriction

- vps quarantined: every pair involving vps is ∅; vps disappears from all maps, its serial
  appears in everyone's `revoked_serials`, and vps's own map is the quarantined form.
- mac's `key_expires_at == now`: mac is not active (strict `now < key_expires_at`).
- mac `restrict_scope = "tranche:edge"`: mac→vps ∅ (step `restriction`), so vps is no
  longer in mac's map at all (vps→mac is ∅ by ceiling); mac→web still all.
- alice suspended: all of alice's nodes are inactive
  (`core/policy/policy_test.go:123-146`).

### 9.6 Managed SSH port (`server/coord/coord_test.go:518-577`)

Policy: `user:alice → tranche:cloud [tcp 22] ssh_as [alice]` and
`user:alice → tranche:edge [tcp 443]`. vps and web report `ssh_port: 41822`.
mac's map: vps `ports = [tcp 22-22, tcp 41822-41822]`, `ssh_port: 41822`; web
`ports = [tcp 443-443]` (no 22, so no 41822). vps's map (after vps reports 41822): inbound
rule from mac includes `tcp 41822`. An `ssh_port` of 0 or 22 adds nothing.

### 9.7 Endpoint candidates

vps reports `endpoints: ["192.168.1.20:51820"]`, `wg_port: 51820`, and its sync arrives from
`203.0.113.7`; mac (active, may open to vps) reports `observed: [{peer: vps, addr:
"203.0.113.7:61001"}]`. Peers then receive vps with
`endpoints: ["192.168.1.20:51820", "203.0.113.7:61001", "203.0.113.7:51820"]`. An
observation of vps by bobvps (which has no grant either way with vps) is ignored.

---

# Part C — Client

## 10. Accepting a map

Verification and persistence are in 03 §5.6 and §6.2. A client applies every verified map
in full (no diffing at the protocol level). Lease handling is in 03 §6.3.

## 11. Mesh address

If `self.mesh_ip4` is valid and differs from the current interface address, the client
sets it on the mesh interface (as a /32 host address; 05)
(`client/daemon/daemon.go:393-399`).

## 12. Peers (`client/daemon/daemon.go:400-467`)

### 12.1 Which peers

If `now < lease_expires` and `quarantined` is false, **every** entry in `peers` (reply-only
peers included) MUST be configured as a WireGuard peer; otherwise **no** peer is
configured and relays are released. Peers not in the map MUST be removed (and their PSKs
forgotten). A client MUST NOT configure WireGuard peers that are not in the map.

Per peer:

- `AllowedIPs` = `[mesh_ip4/32]` plus `[mesh_ip6/128]` if present. Nothing else (no subnet
  routes, no exit nodes). The client routes exactly these prefixes to the mesh interface
  (05).
- Preshared key: the current PQ-derived PSK if one exists, else a fresh **random**
  placeholder (never all-zero) until the PQ exchange completes (06).
- Persistent keepalive: 25 s if none of this host's local addresses is a public global
  unicast address ("behind NAT"), else off (`client/daemon/daemon.go:405-410,525-532`).
- `may_open` and `ports` do **not** change the WireGuard configuration; they are shown in
  status only. Direction is enforced by the *peer's* inbound filter.

### 12.2 PQ peers

Each peer is also handed to the PQ exchange with its ML-KEM key and an endpoint list: the
relay virtual PQ address first, then `(addr of each candidate, pq_port)` if `pq_port ≠ 0`.
The v2 exchange is used only if `client_version` is exactly `dev` or parses as `vX.Y.Z` and
is at least `v0.2.0`; every other value, including empty (unknown), gets v1 (06 §7.2)
(`client/daemon/daemon.go:424-436`). (v0.2.0 clients did the opposite for unknown versions.)

### 12.3 Relays and tickets

With a valid, non-quarantined map, `relays` and `tickets` are passed to the relay manager
(07); otherwise it is given none (`client/daemon/daemon.go:449-453`).

### 12.4 Endpoint choice (`client/daemon/daemon.go:488-520`)

For each peer the client computes `best = pickEndpoint(peer.endpoints, self.public_addr,
local prefixes)` (normative for interop with the expected path behaviour; vectors from
`client/daemon/endpoint_test.go`):

1. **Same NAT:** if `self.public_addr` is valid and some candidate's IP equals it, the peer
   is behind the same NAT (most routers don't hairpin). Return the first candidate whose
   IP is private (RFC 1918 / ULA) **and** inside one of this host's local subnets; else
   the first private candidate; if none is private, fall through.
2. Return the first candidate that is neither private nor loopback.
3. Return the first candidate.
4. No candidates: no endpoint.

Local subnets are the up, non-loopback interfaces' prefixes excluding link-local,
`100.64.0.0/10` and IPv4 `/32` (`client/daemon/daemon.go:555-576`).

Vectors (candidates `[10.0.5.7:41820, 203.0.113.64:41820, 192.168.0.20:41820]`, local
subnet `192.168.0.10/24`): self public `198.51.100.200` → `203.0.113.64:41820`; self
public unknown → `203.0.113.64:41820`; self public `203.0.113.64` (same NAT) →
`192.168.0.20:41820`; same NAT with no local subnet → `10.0.5.7:41820`; same NAT with only
the public candidate → that one; only `10.0.5.7:41820` and no self public → it.

The direct-candidate list given to path selection is `[best] + peer.endpoints`,
deduplicated and cut to the first **4**; the initial WireGuard endpoint is the currently
selected path if any, else the first of those, else the relay path. Path walking (5 s per
candidate, relay fallback, punching) is specified in 07 (`client/relaynet/paths.go:19-24,118-170`).
On the kernel datapath an existing peer's endpoint is only overwritten by a new map if it
has had no handshake for 3 min (roaming wins) (`client/datapath/linux.go:132-152`).

## 13. Inbound packet filter

### 13.1 Normative semantics (both datapaths)

Applies to packets **arriving from the mesh** (decrypted, on the mesh interface).
Outbound traffic is not filtered.

1. A packet belonging to a connection that this node opened, or that was already
   admitted, MUST pass (stateful connection tracking).
2. Otherwise it is a *new* connection; it MUST pass only if some inbound rule has a
   `sources` prefix containing the packet's source address **and** a `ports` range with
   the packet's protocol (`tcp`/`udp`) containing its destination port.
3. ICMP/ICMPv6 echo requests MUST pass from any source that has at least one inbound rule
   (any ports).
4. Everything else MUST be dropped silently.
5. Until the first map is applied, and whenever the applied rule list is empty, no new
   inbound connection is admitted. Replacing the rules MUST NOT cut established
   connections; they expire by idle timeout (or end with the peer's removal).

Source spoofing is prevented by WireGuard `AllowedIPs` (a peer can only originate
packets from its own mesh addresses).

### 13.2 Userspace datapath (macOS; Linux TUN fallback) (`client/filter/filter.go`)

- Hook: every packet the OS sends into the tunnel is recorded (`Outbound`); every
  decrypted packet is checked (`Inbound`) before it is written to the TUN
  (`client/datapath/userspace.go:44-50`).
- Flow key: `(protocol, remote addr:port, local addr:port)`. For ICMP/ICMPv6 the 16-bit
  echo identifier (bytes 4–5 of the ICMP header) stands in for both ports.
- Idle timeouts, refreshed by every packet of the flow: TCP **15 min**, UDP **2 min**,
  ICMP **30 s**. TCP flows do not end on FIN/RST; only by idle timeout. Table cap 65 536
  flows: when full, expired entries are collected; if still full, arbitrary entries are
  evicted until below 49 152.
- New TCP connections require SYN set and ACK clear; a bare ACK with no flow is dropped.
- New UDP datagrams matching a rule create a flow (so the reply direction and further
  datagrams pass).
- Parsing: IPv4 (IHL honoured) and IPv6 (fixed 40-byte header; **extension headers are not
  followed**, so such packets are dropped). IPv4 non-first fragments are **dropped**
  (no transport header). Protocols other than TCP, UDP, ICMP, ICMPv6 are dropped.
  Truncated headers are dropped.
- ICMP: only echo request (type 8 / ICMPv6 128) is admitted as new; echo replies are
  admitted via the flow created by our echo request. **ICMP errors** (destination
  unreachable, fragmentation needed / packet too big, time exceeded) from mesh peers are
  dropped.

Vectors (`client/filter/filter_test.go`; rule: source `10.96.0.2/32`, ports `tcp 22`,
`udp 53`; self `10.97.0.2`): core SYN →22 pass; core ACK on that flow pass; core SYN →80
drop; core UDP →53 pass; edge (`10.98.0.2`) SYN →22 drop; edge bare ACK drop; core echo
request pass; edge echo request drop; unsolicited echo reply drop; garbage drop. After we
send SYN to edge:443 from port 50000, edge's SYN-ACK to 50000 passes, to 50001 drops;
after our echo id 42, reply id 42 passes, id 43 drops; UDP replies pass; an expired UDP
flow (2 min + 1 s) drops; clearing the rules keeps the established core SSH flow but
blocks a new SYN; a non-first fragment drops.

### 13.3 Kernel datapath (Linux) (`client/datapath/linux.go:192-232`, `client/netlink/nftables.go:172-187,540-640`)

An nftables `inet` table named `subspace` is replaced atomically (one transaction:
add/delete/add table) on every map:

```
table inet subspace {
  set r<i>4 { type ipv4_addr; flags interval; elements = { <IPv4 sources of rule i> } }
  set r<i>6 { type ipv6_addr; flags interval; elements = { <IPv6 sources of rule i> } }
  chain input   { type filter hook input   priority 0; policy accept; iifname "<if>" jump mesh }
  chain forward { type filter hook forward priority 0; policy accept; iifname "<if>" jump mesh }
  chain mesh {
    ct state established,related accept
    ct state invalid drop
    # per rule i, per address family with sources:
    ip|ip6 saddr @r<i>4|6 meta l4proto tcp  tcp dport { <tcp ranges> } accept   (if any tcp ranges)
    ip|ip6 saddr @r<i>4|6 meta l4proto udp  udp dport { <udp ranges> } accept   (if any udp ranges)
    ip  saddr @r<i>4 meta l4proto icmp   accept
    ip6 saddr @r<i>6 meta l4proto ipv6-icmp accept
    counter drop
  }
}
```

(A single port compiles to an equality match; any other port list, including `1-65535`, to an anonymous interval set. Only `0-65535` would compile to no port match, and map ranges never include port 0.) Before the
first map the table is installed with no allow rules.

**Interop notes — userspace vs kernel differences (both are v0.2.1 behaviour):**

| Aspect | userspace | kernel (nftables + conntrack) |
|---|---|---|
| ICMP from a source with a rule | echo request only | **all** ICMP/ICMPv6 types |
| ICMP errors related to our flows | dropped | accepted (`related`) |
| New TCP without SYN | dropped | accepted if it matches a rule (conntrack "new"; depends on `nf_conntrack_tcp_loose`) |
| IPv4 fragments | non-first fragments dropped | reassembled by conntrack, accepted |
| IPv6 extension headers | dropped | handled by the kernel |
| Flow timeouts | 15 min / 2 min / 30 s idle | kernel conntrack defaults |
| Forwarded traffic | n/a (only to the local TUN) | also filtered (`forward` chain) |

docs/spec.md §4 says both implementations enforce identical rules; v0.2.1 differs as
above. The allow/deny decision for TCP SYN, UDP and echo requests is identical.

## 14. Mesh DNS

### 14.1 Stub resolver (`client/meshdns/meshdns.go`, `core/dns/dns.go`)

The daemon runs a UDP-only DNS stub. On each applied map with a non-empty `mesh_domain`
it loads `dns` records (names lowercased; several records per name allowed) and the mesh
domain. Behaviour (normative for the split-horizon guarantee):

- Requests must have QR=0 and exactly one question; anything else (or malformed) gets no
  reply. Names are compared lowercased without the trailing dot. Receive buffer 4096 bytes.
- **In the mesh domain** (`qname == mesh_domain` or ends with `.` + mesh_domain): answered
  authoritatively, never forwarded.
  - Exact record match, else (service names) the name with its **first label removed**
    (`grafana.vps.cloud.<mesh>` → `vps.cloud.<mesh>`). Only one label is stripped:
    `a.b.vps.cloud.<mesh>` is NXDOMAIN.
  - Found: RCODE 0 with the A answers (qtype A) or AAAA answers (qtype AAAA) among the
    record's addresses; any other qtype, or no address of that family, gives RCODE 0 with
    no answers (NODATA). Since maps carry IPv4 records only, AAAA is always empty.
  - Not found (including the bare mesh domain and tranche zones): **NXDOMAIN** (RCODE 3).
    No SOA in the authority section.
  - TTL **30 s**. Header flags: QR, AA, RA set; RD copied from the query; ID copied; the
    question is echoed; answer names are written uncompressed.
- **Other names** are forwarded byte-for-byte to the upstream resolvers in order, 3 s
  timeout each, first reply returned unchanged; if none answer: SERVFAIL (RCODE 2, no
  answers). Upstreams exist only for the resolv.conf method (below); with the other methods
  only mesh-domain queries arrive.
- A name not in the map (e.g. a node in a more-trusted tranche) MUST be NXDOMAIN; the stub
  MUST NOT forward mesh-domain queries.

### 14.2 OS installation (`client/oshook/oshook.go:133-315`)

Installed after a map is applied, and re-installed only when `mesh_domain` or the
`search_domains` list changes; every 30 s the client checks the installation is intact and
re-applies it if another program overwrote it (`client/daemon/daemon.go:468-485,1178-1195`).
Removed when the tunnel goes down. Method by host:

| Host | Stub listens on | Installation |
|---|---|---|
| macOS | `127.0.0.1:53530` | write `/etc/resolver/<mesh_domain>` (mode 0644): `# Managed by subspace. Removed when the tunnel goes down.\nnameserver 127.0.0.1\nport 53530\ntimeout 2\n`. Search domains are **not** installed. |
| Linux, systemd-resolved active (`resolvectl` present and `/etc/resolv.conf` links into `/run/systemd/resolve/` or mentions `127.0.0.53`) | `127.0.0.1:53530` | `resolvectl dns <if> 127.0.0.1:53530`; `resolvectl domain <if> ~<mesh_domain> <search…>`; `resolvectl default-route <if> false`. Removal: `resolvectl revert <if>`. |
| Linux otherwise | `127.77.0.53:53` | back up `/etc/resolv.conf` to `<state dir>/resolv.conf.orig` and write a managed file: first line `# Managed by subspace (restored on subspace down; original in <backup>)`, then `nameserver 127.77.0.53`, the original's other lines except comments, `nameserver`, `search` and `domain` lines, then `search <map search domains> <original search/domain entries>`. The original nameservers (port 53) become the stub's upstreams. |

**Interop note:** on macOS short names (`ssh vps`) do not resolve because search domains
are not installed; docs/spec.md §0 says the resolver adds every visible tranche as a search
domain.

---

## 15. Open questions

1. Whether `revoked_serials` must be enforced by any component (none does in v0.2.1).
2. Whether the userspace/kernel filter differences in §13.3 are intended; a new client
   SHOULD follow §13.1 and MAY match either column for the listed edge cases.
3. Expected behaviour when two distinct tranches share a level: v0.2.1 closes the
   ceiling both ways (§2.4); docs/spec.md does not address it.

## 16. Docs vs code

- docs/spec.md §3c says a zeropoint node "only learns its route targets". v0.2.1 shows a
  gate node every node with a non-empty grant in either direction; with the default policy
  that is only its owner's (service user's) non-gate nodes plus route targets.
- docs/spec.md §4 says both filter implementations enforce identical rules; see §13.3.
- docs/spec.md §0 promises search domains everywhere; macOS does not install them (§14.2).
- `tranche.routable` does not enter map computation; it is enforced only when a route is
  created (`server/db/db.go:638`).
