<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace-compatible

Formal interface and API contract for [**subspace**](https://github.com/team-mirae/subspace), a clean-room mesh VPN (WireGuard with a
post-quantum PSK layer, internal PKI, tranche-based trust zones, hardware-key sign-in,
identity-based SSH, tranche-scoped relays, and an inbound gate).

The purpose of this repository: anyone (human or agent) with no other context can implement any
one of the three components from these documents alone, and it interoperates with the real
implementations of the other two at the same version.

| Component | Upstream binary | Role |
|---|---|---|
| **client** | `subspace` | Node daemon + CLI on every mesh node |
| **coordinator** | `master` (`hyperspace` up to v0.5.x) | Control server (node API, web sign-in, CA, network maps) + admin CLI |
| **relay** | `relay` | Tranche-scoped encrypted packet relay for NAT traversal |

`midway` (the inbound gate; `zeropoint` up to v0.5.x) is a fourth upstream binary; this contract covers only the
interfaces the client and coordinator must provide to it.

## Versions

Each release has a self-contained directory. Documents are never edited to describe a different
release; a new release gets a new directory, with its changes summarized in its `README.md`.

| Version | Status | Source commit | Directory |
|---|---|---|---|
| v0.5.19 | Released (signed manifest, 2026-12-22): round-12 fixes (the mesh address guarded before the host's own NAT, node names that would answer for DNS records or carry a policy's grants along, limits of the gate's memory), and less traffic by five optional things, each used only toward a party that names it: maps sent as changes, sealed key-exchange fragments, the key exchange on WireGuard's own path, compact relay deliveries, updates as deltas; no wire format changed or removed — **latest** | `90cb22d` (tag `v0.5.19`) | [`versions/v0.5.19/`](versions/v0.5.19/) |
| v0.5.18 | Released (signed manifest, 2026-12-21): round-11 fixes (peers' keys pinned by node id, the exit chosen by node id and held to the tunnel by a packet filter, keyx hardening), release provenance (the manifest names its commit and toolchain; an older manifest is refused), coordinator rules for reported endpoints and freed names, map building only for changes that show; four new optional fields, no wire format changed | `531a0a2` (tag `v0.5.18`) | [`versions/v0.5.18/`](versions/v0.5.18/) |
| v0.5.17 | Released (signed manifest, 2026-12-17): round-10 fixes (clock-safe key ages and InitAuth times, punch rounds, relay and path choice), build versions counted as their release, nodes keep a reserved name they hold | `3819414` (tag `v0.5.17`) | [`versions/v0.5.17/`](versions/v0.5.17/) |
| v0.5.16 | Released (signed manifest, 2026-12-12): the first signed release of the redesigned network (same network as v0.6.0-next; **not compatible with v0.5.14 and earlier**) | `8b04653` (tag `v0.5.16`) | [`versions/v0.5.16/`](versions/v0.5.16/) |
| v0.6.0-next | Branch `next`, deployed as a new network; no tag, no signed manifest; **not compatible with v0.5.14 and earlier** | `fded081` | [`versions/v0.6.0-next/`](versions/v0.6.0-next/) |
| v0.5.12 | Released (signed manifest, 2026-12-05) | `c0f35a3` (tag `v0.5.12` is `c0ef990` upstream) | [`versions/v0.5.12/`](versions/v0.5.12/) |
| v0.5.11 | Released (signed manifest, 2026-12-05) | `133602a` | [`versions/v0.5.11/`](versions/v0.5.11/) |
| v0.5.10 | Released (signed manifest, 2026-12-04) | `c1d59c4` | [`versions/v0.5.10/`](versions/v0.5.10/) |
| v0.5.8 | Released (signed manifest, 2026-11-26; coordinator, both relays and zeropoint deployed; tag `v0.5.8`) | `f90ed2f` | [`versions/v0.5.8/`](versions/v0.5.8/) |
| v0.5.7 | Released (signed manifest, 2026-11-25; coordinator and both relays deployed; zeropoint unchanged, still the v0.5.6 binary) | `a622154` | [`versions/v0.5.7/`](versions/v0.5.7/) |
| v0.5.6 | Released (signed manifest, 2026-11-23; coordinator, both relays and zeropoint deployed) | `8f16cec` | [`versions/v0.5.6/`](versions/v0.5.6/) |
| v0.5.5 | Released (signed manifest, 2026-11-23; client only: the relays stayed on the v0.5.4 build and the coordinator on the `v0.5.1+syncfix.1873261` build) | `583c9d5` | [`versions/v0.5.5/`](versions/v0.5.5/) |
| v0.5.4 | Released (signed manifest, 2026-11-23; client and both relays; the coordinator stayed on the `v0.5.1+syncfix.1873261` build) | `7ba3c31` | [`versions/v0.5.4/`](versions/v0.5.4/) |
| v0.5.3 | Released (signed manifest, 2026-11-23; client only: the coordinator stayed on the `v0.5.1+syncfix.1873261` build) | `a84d63c` | [`versions/v0.5.3/`](versions/v0.5.3/) |
| v0.5.2 | Released (signed manifest, 2026-11-23; client only: the coordinator never ran v0.5.2, it ran a build of commit `1873261` as `v0.5.1+syncfix.1873261`) | `c439d83` | [`versions/v0.5.2/`](versions/v0.5.2/) |
| v0.5.1 | Released (signed manifest, 2026-11-21; coordinator deployed) | `1247cf2` | [`versions/v0.5.1/`](versions/v0.5.1/) |
| v0.5.0 | Released (signed manifest, 2026-11-21; coordinator deployed) | `9ecae3c` | [`versions/v0.5.0/`](versions/v0.5.0/) |
| v0.4.2 | Released (signed manifest, 2026-11-21) | `9022e51` | [`versions/v0.4.2/`](versions/v0.4.2/) |
| v0.4.1 | Released (signed manifest, 2026-11-21) | `4d703c0` | [`versions/v0.4.1/`](versions/v0.4.1/) |
| v0.4.0 | Released (signed manifest, 2026-11-21) | `d34ab5b` | [`versions/v0.4.0/`](versions/v0.4.0/) |
| v0.3.3 | Released (signed manifest, 2026-11-21) | `b5a5b7a` | [`versions/v0.3.3/`](versions/v0.3.3/) |
| v0.2.1 | Released (signed manifest, 2026-11-20) | `0193685` | [`versions/v0.2.1/`](versions/v0.2.1/) |
| v0.2.0 | Released (signed manifest, 2026-11-20) | `48b692a` | [`versions/v0.2.0/`](versions/v0.2.0/) |

**Commits up to v0.5.12.** Upstream's history was rewritten once after those contracts were written,
to take a few addresses and ids out of it, so the commits they name are no longer there. These took their
places. Only values inside lines changed, so the `path/file.go:LINE` citations still hold.

| Version | Commit in the contract | Commit upstream now |
|---|---|---|
| v0.5.12 | `c0f35a3` | `c0ef990` (tag `v0.5.12`) |
| v0.5.11 | `133602a` | `ad0e22a` (tag `v0.5.11`) |
| v0.5.10 | `c1d59c4` | `9bb1fc8` (tag `v0.5.10`) |
| v0.5.8 | `f90ed2f` | `cef4deb` (tag `v0.5.8`) |
| v0.5.7 | `a622154` | `a0ee92a` |
| v0.5.6 | `8f16cec` | `17f6c21` |
| v0.5.5 | `583c9d5` | `b458153` |
| v0.5.4 | `7ba3c31` | `24922d7` |
| v0.5.3 | `a84d63c` | `fc31b76` |
| v0.5.2 | `c439d83` | `a3fafeb` |
| v0.5.1 | `1247cf2` | `4edacc3` |
| (`v0.5.1+syncfix.1873261`) | `1873261` | `1f825bc` |
| v0.5.0 | `9ecae3c` | `d28d5fa` |
| v0.4.2 | `9022e51` | `08ba72e` |
| v0.4.1 | `4d703c0` | `55ff7b1` |
| v0.4.0 | `d34ab5b` | `a5ee290` |
| v0.3.3 | `b5a5b7a` | `1422fe4` |
| v0.2.1 | `0193685` | `bf37108` |
| v0.2.0 | `48b692a` | `6b52a44` |

v0.6.0-next is the redesign on upstream branch `next` (coordinator `master`, gate `midway`, the sx1
crypto suite and the keyx exchange); its change summary also covers v0.5.13 and v0.5.14, which
have no contract of their own. v0.5.16 is a release of that same network: the redesign is now
upstream's `main` and continues the v0.5 numbering (tags `v0.5.15` and `v0.5.16`), so v0.5.16 is
newer than v0.6.0-next despite its number. Its change summary covers everything since
v0.6.0-next, including v0.5.15, which has no contract of its own. v0.5.17 is the next release of the same network; its change summary covers the six commits since v0.5.16. v0.5.18 follows it; its change summary covers the 65 commits since v0.5.17. v0.5.19 follows that; its change summary covers the 112 commits since v0.5.18. v0.5.1 – v0.5.9 have no contract of their own; the v0.5.10 contract's change summary covers
every change since v0.5.0, by the release it arrived in. v0.3.0 – v0.3.2 were released without a contract; the v0.3.3 contract covers every change since
v0.2.1. Earlier releases (v0.1.0 – v0.1.4) predate relays and are not specified here; where v0.2.0
behaves differently toward peers running them, the v0.2.0 documents say so.

## Conventions

- **MUST / MUST NOT / SHOULD / SHOULD NOT / MAY** are used as in RFC 2119 / RFC 8174, and each
  requirement names the component it binds.
- Sections marked *(informative)* describe how the upstream implementation happens to work and
  are not required for interoperability.
- **Interop note:** marks actual upstream behavior — including quirks and bugs — that a
  compatible implementation must match or tolerate.
- Source citations (`path/file.go:LINE`) refer to the upstream tree at the commit listed for that
  version.

## Running the test vectors

Each `versions/<version>/vectors/<name>/` has its input, an `expected-output.txt` or both, so an
implementation can be compared without any other code. The Go programs there make the output again
from upstream's packages. For that, clone
[subspace](https://github.com/team-mirae/subspace) beside this repository, as `../subspace`, check
out the version's commit, and run `go run .` in the vector's directory.

## Reporting problems

An error or a gap in the contract: open an issue here. A security problem, in the contract or in an
implementation: report it privately, as subspace's
[`SECURITY.md`](https://github.com/team-mirae/subspace/blob/main/SECURITY.md) says.

## License

BSD 2-Clause. Copyright (c) 2026, Mirae Research. See [`LICENSE`](LICENSE).
