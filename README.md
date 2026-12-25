<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/logo-on-dark.svg">
    <img src="brand/logo.svg" alt="subspace" width="320">
  </picture>
</p>

# subspace-compatible

The interface contract of [subspace](https://github.com/team-mirae/subspace), a mesh VPN you run
yourself: every wire format, API, signature and timing rule, release by release, with test vectors.

It is written so that someone with these documents and nothing else, person or agent, can build one
part of subspace and have it work with the real other parts of the same release.

**Current release: [v0.6.0](versions/v0.6.0/).** Start with its [README](versions/v0.6.0/README.md).

## What it covers

| Part | Upstream binary | What the contract gives you |
|---|---|---|
| **Client** | `subspace` | Everything a node needs to join a mesh and talk to its peers |
| **Coordinator** | `master` | Everything the control server owes nodes, relays, the gate and browsers |
| **Relay** | `relay` | Everything a relay needs to serve nodes and report to the coordinator |
| **Gate** | `midway` | Only what the client and the coordinator must provide to it |

## How to read it

Each release has a directory that stands alone, with the same chapters:

| Chapter | | Chapter | |
|---|---|---|---|
| **00** | Overview, trust model, conventions | **07** | Relay protocol |
| **01** | Certificates and keys | **08** | Relay and coordinator |
| **02** | Enrollment, sign-in, web | **09** | SSH |
| **03** | Node API | **10** | Releases and updates |
| **04** | Network maps, policy, DNS | **11** | The gate |
| **05** | Datapath | **12** | Command lines, sockets, files |
| **06** | Crypto suite and key exchange | **13** | Inside the coordinator |

1. Open the release's README. §3 lists the chapters each part needs, and §5 the interop hazards.
2. Read chapter 00, then the chapters for your part.
3. Check your code against the [test vectors](#test-vectors).

Updating an implementation? §4 of each README lists every change since the contract before it.

**Conventions.** MUST, SHOULD and MAY are used as in RFC 2119 and RFC 8174, and each requirement
names the part it binds. *(informative)* marks what upstream happens to do and you need not copy.
**Interop note** marks real upstream behaviour, bugs included, that you have to match or tolerate.
Citations such as `path/file.go:LINE` point into upstream at that release's commit.

## Releases

A contract is never rewritten for a later release: each release gets a new directory.

### The current network

Any mix of v0.5.16 and later works together; each contract says where a mixed pair falls back. v0.6.0-next
works with them too, except between coordinator and gate.

| Version | Released | Upstream commit | In short |
|---|---|---|---|
| [**v0.6.0**](versions/v0.6.0/) | 2026-12-25 | `3724ec6` | Nothing new on the wire. Clients leave a silent relay within seconds, and relayed pairs start at the relay; tighter bounds on what one sender can hold; a coordinator that stops ends its long polls at once; backups and restores that are whole or not there |
| [v0.5.22](versions/v0.5.22/) | 2026-12-23 | `3447d07` | Nothing new on the wire. Tighter limits on what a connection, a node and an owner may ask of the coordinator; a peer whose clock was ahead is heard as soon as it is right; a node stays held to its exit while its daemon restarts |
| [v0.5.21](versions/v0.5.21/) | 2026-12-23 | `70205de` | Nothing new on the wire. Nodes date the messages they send each other by the coordinator's clock; limits on certificates and on an exit's clients; stricter checks around SSH, updates and the key exchange |
| [v0.5.20](versions/v0.5.20/) | 2026-12-22 | `6e1fb4a` | Nothing new on the wire. A full store of peers' keys never forgets a peer of the map it is taking |
| [v0.5.19](versions/v0.5.19/) | 2026-12-22 | `90cb22d` | Less traffic, through five optional formats: maps and updates sent as changes, sealed key-exchange fragments, the exchange on WireGuard's own path, compact relay deliveries |
| [v0.5.18](versions/v0.5.18/) | 2026-12-21 | `531a0a2` | Clients remember their peers' keys; release manifests name their commit and toolchain |
| [v0.5.17](versions/v0.5.17/) | 2026-12-17 | `3819414` | Key ages that survive clock changes; better path and relay choice |
| [v0.5.16](versions/v0.5.16/) | 2026-12-12 | `8b04653` | First signed release of this network; relayed peers can ask for a direct path |
| [v0.6.0-next](versions/v0.6.0-next/) | not released | `fded081` | The redesign as first deployed. Older than v0.5.16, despite its number, and not a preview of v0.6.0 |

v0.5.15 has no contract of its own; v0.5.16's covers it.

### The earlier network

v0.5.14 and earlier are a different design. Nothing there works with the current network. In these
contracts the coordinator is called `hyperspace` and the gate `zeropoint`.

Upstream's history was rewritten once, to take a few addresses and ids out of it, so the commits these
contracts cite are gone. The last column is where each one is now. Line numbers didn't move.

| Version | Released | Commit cited | Commit today |
|---|---|---|---|
| [v0.5.12](versions/v0.5.12/) | 2026-12-05 | `c0f35a3` | `c0ef990` |
| [v0.5.11](versions/v0.5.11/) | 2026-12-05 | `133602a` | `ad0e22a` |
| [v0.5.10](versions/v0.5.10/) | 2026-12-04 | `c1d59c4` | `9bb1fc8` |
| [v0.5.8](versions/v0.5.8/) | 2026-11-26 | `f90ed2f` | `cef4deb` |
| [v0.5.7](versions/v0.5.7/) | 2026-11-25 | `a622154` | `a0ee92a` |
| [v0.5.6](versions/v0.5.6/) | 2026-11-23 | `8f16cec` | `17f6c21` |
| [v0.5.5](versions/v0.5.5/) | 2026-11-23 | `583c9d5` | `b458153` |
| [v0.5.4](versions/v0.5.4/) | 2026-11-23 | `7ba3c31` | `24922d7` |
| [v0.5.3](versions/v0.5.3/) | 2026-11-23 | `a84d63c` | `fc31b76` |
| [v0.5.2](versions/v0.5.2/) | 2026-11-23 | `c439d83` | `a3fafeb` |
| [v0.5.1](versions/v0.5.1/) | 2026-11-21 | `1247cf2` | `4edacc3` |
| [v0.5.0](versions/v0.5.0/) | 2026-11-21 | `9ecae3c` | `d28d5fa` |
| [v0.4.2](versions/v0.4.2/) | 2026-11-21 | `9022e51` | `08ba72e` |
| [v0.4.1](versions/v0.4.1/) | 2026-11-21 | `4d703c0` | `55ff7b1` |
| [v0.4.0](versions/v0.4.0/) | 2026-11-21 | `d34ab5b` | `a5ee290` |
| [v0.3.3](versions/v0.3.3/) | 2026-11-21 | `b5a5b7a` | `1422fe4` |
| [v0.2.1](versions/v0.2.1/) | 2026-11-20 | `0193685` | `bf37108` |
| [v0.2.0](versions/v0.2.0/) | 2026-11-20 | `48b692a` | `6b52a44` |

The coordinator build `v0.5.1+syncfix.1873261`, which v0.5.2 to v0.5.6 mention, was commit `1873261`, now
`1f825bc`. Releases without a contract: v0.1.x is not described; v0.3.0 to v0.3.2 are covered by
v0.3.3, v0.5.9 by v0.5.10, and v0.5.13 and v0.5.14 by v0.6.0-next.

## Test vectors

`versions/<version>/vectors/<name>/` holds the inputs and an `expected-output.txt` to compare your
code with. That needs nothing from upstream.

The Go programs beside them print those files again, using upstream's packages. To run one, clone
both repositories side by side and check out that release's commit:

```sh
git clone https://github.com/team-mirae/subspace
git clone https://github.com/team-mirae/subspace-compatible
git -C subspace checkout v0.6.0
cd subspace-compatible/versions/v0.6.0/vectors/keyx
go run . | diff - expected-output.txt
```

`vectors/release/` is a release's signed manifest and its signatures, and has no program. In v0.6.0 it is still that of v0.5.22.

## Reporting problems

Open an issue for a mistake or a gap in the contract. Report a security problem privately, whether it
is in the contract or in an implementation, as subspace's
[`SECURITY.md`](https://github.com/team-mirae/subspace/blob/main/SECURITY.md) says.

## License

[BSD 2-Clause](LICENSE), copyright © 2026 Mirae Research. The subspace name, the logo and the mascot
are not under it, and all rights in them are reserved: see [`TRADEMARKS.md`](TRADEMARKS.md).
