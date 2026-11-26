<!-- SPDX-License-Identifier: BSD-2-Clause -->
# subspace-compatible

Formal interface and API contract for **subspace**, a clean-room mesh VPN (WireGuard with a
post-quantum PSK layer, internal PKI, tranche-based trust zones, hardware-key sign-in,
identity-based SSH, tranche-scoped relays, and an inbound gate).

The purpose of this repository: anyone (human or agent) with no other context can implement any
one of the three components from these documents alone, and it interoperates with the real
implementations of the other two at the same version.

| Component | Upstream binary | Role |
|---|---|---|
| **client** | `subspace` | Node daemon + CLI on every mesh node |
| **coordinator** | `hyperspace` | Control server (node API, web sign-in, CA, network maps) + admin CLI |
| **relay** | `relay` | Tranche-scoped encrypted packet relay for NAT traversal |

`zeropoint` (the inbound gate) is a fourth upstream binary; this contract covers only the
interfaces the client and coordinator must provide to it.

## Versions

Each release has a self-contained directory. Documents are never edited to describe a different
release; a new release gets a new directory, with its changes summarized in its `README.md`.

| Version | Status | Source commit | Directory |
|---|---|---|---|
| v0.5.7 | Released (signed manifest, 2026-11-25; coordinator and both relays deployed; zeropoint unchanged, still the v0.5.6 binary) | `a622154` | [`versions/v0.5.7/`](versions/v0.5.7/) |
| v0.5.8 | Released (signed manifest, 2026-11-26; coordinator, both relays and zeropoint deployed; tag `v0.5.8`) — **latest** | `f90ed2f` | [`versions/v0.5.8/`](versions/v0.5.8/) |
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

v0.3.0 – v0.3.2 were released without a contract; the v0.3.3 contract covers every change since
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

## License

BSD 2-Clause. Copyright (c) 2026, Mirae Research. See [`LICENSE`](LICENSE).
