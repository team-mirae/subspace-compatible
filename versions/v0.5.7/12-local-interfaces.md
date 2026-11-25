<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 12. Local interfaces: CLIs, daemon control socket, state, services

Release: **v0.5.7** (source commit a622154). Paths in citations are relative to the
source root. Copyright (c) 2026, Mirae Research.

This document covers everything a component exposes *on its own host*: command lines,
the `subspace` daemon's control socket, state directories and files, environment
variables, and the service units the binaries install. Network protocols are in
03–11.

## 12.0 Normative scope

Not everything here is needed to interoperate over the network. Each section carries one
of these labels:

| Label | Meaning |
|---|---|
| **Normative (drop-in)** | A replacement for this binary MUST keep it, because another v0.5.7 component or an installed system depends on it. Example: the daemon socket protocol, which `zeropoint` and the `subspace` CLI use. |
| **Normative (data-compat)** | A replacement MUST keep it only if it is to take over existing state (an enrolled node's state directory, a relay's state directory) without re-enrolling. |
| **Informative** | How v0.5.7 does it: UI text, defaults an operator may override, packaging. A replacement MAY differ. |

Rules that apply to all three binaries (informative unless stated):

- Every binary takes a command word first (`os.Args[1]`). Unknown or missing commands print a
  usage text to stderr and exit **2** (`client/cmd/subspace/main.go:26-97`,
  `relay/cmd/relay/main.go:43-83`, `server/cmd/hyperspace/main.go:47-90`).
- Subcommand flags use Go's `flag` package with `ExitOnError`: a flag may be written `-x` or
  `--x`, `-x=v` or `-x v`. Parsing stops at the first non-flag argument unless the command does
  its own parsing (noted below). A bad flag prints the flag usage and exits **2**; `-h`/`--help`
  exits **0**.
- A command that fails prints `<binary>: <error text>` on stderr and exits **1**
  (`client/cmd/subspace/main.go:93-96`, `relay/cmd/relay/main.go:79-82`,
  `server/cmd/hyperspace/main.go:86-89`). Success exits **0**. Exceptions are noted below
  (`subspace ssh`, `subspace ping`, `subspace doctor`).
- `version` (also `--version`) prints `<binary> <version>` and a newline on stdout, e.g.
  `subspace v0.5.7`. The version string is set at link time (`core/core.go:10-12`; `dev` when
  unset). Scripts MAY rely on this form.
- Time values in human output are in the local zone, using Go layouts
  `2006-01-02 15:04:05` (`time.DateTime`) and `2006-01-02` (`time.DateOnly`). Durations print
  in Go `Duration.String()` form (`1h2m3s`). Only the outputs marked "scriptable" below are
  stable; all other text is informative. (The styled terminal form of `subspace status` and
  `subspace peers`, new in v0.5.2, uses its own shorter time and size formats, §12.1.5.)

---

## 12.1 `subspace` (client daemon and CLI)

Source: `client/cmd/subspace/*.go`.

The same binary runs the root daemon (`subspace daemon`) and the CLI. The CLI is a thin client:
apart from `install`, `uninstall`, `ssh setup-host`, `trust`, the file swap in `update`, the
system `ping` that `ping` runs and the process scan in `evict-ssh` (since v0.5.3 also in `update`), every command is a request on
the daemon control socket (§12.2). The CLI may run unprivileged when the user can open the
socket (§12.2.1) and the daemon allows the command for a non-root caller (§12.2.4).

### 12.1.1 Command summary (informative)

"Root" says who must run the command: **CLI** means the CLI itself checks the effective uid
before doing anything; **daemon** means the daemon refuses the socket op for a non-root caller
with `this command needs root (run it with sudo)` (new in v0.3.0, §12.2.4).

| Command | Root | Socket ops used |
|---|---|---|
| `up --server URL --tranche NAME [--name NAME] [--ca FILE] [--fingerprint F]` (enroll; `--fingerprint` new in v0.5.7) | **yes** (daemon): any of `--server`, `--tranche`, `--name`, `--ca`, or a node not yet enrolled | `up`, `status` |
| `up` (enrolled node, none of those flags) | no | `up`, `status` |
| `down` | no | `down` |
| `logout` | **yes** (daemon) | `logout` |
| `status [--json]` | no | `status` |
| `peers [--json]` | no | `status` |
| `cert issue <name> [--out DIR]` | **yes** (daemon) | `cert` |
| `trust install\|uninstall` | **yes** (CLI) | `root` |
| `doctor` | no (some checks need root) | `status` |
| `ssh [options] [user@]node [ssh options] [--] [command…]` | no | `sshcert`, `status` |
| `ssh server status` | no | `sshserver`, `status` |
| `ssh server on\|off` | **yes** (daemon) | `sshserver`, `status` |
| `ssh setup-host [--host-key PATH] [--mesh-only]` | **yes** (CLI; daemon for `sshhost`) | `sshhost`, `status` |
| `evict-ssh [-n]` (new in v0.3.3) | **yes** (CLI) unless `-n` | `status` |
| `ping [ping options] node` (new in v0.3.3) | no | `status` |
| `update --check` | no | `release` (`check`) |
| `update [--force] [--timeout D]` | **yes** (CLI; daemon for staging and `reexec`) | `release`, `status`, `reexec` |
| `daemon [--state DIR] [--socket PATH] [--port N] [--userspace\|--kernel] [--gate-socket PATH] [--gate-group NAME] [-v]` | **yes** (runs the datapath) | — |
| `install` / `uninstall` | **yes** | — |
| `version` | no | — |

Every socket-using command accepts `--socket PATH` (default `/var/run/subspace.sock`).
There is no `whoami` command in v0.5.7.

> Note: docs/spec.md §5 lists `subspace whoami`, and `subspace uninstall --trust`; v0.5.7
> implements neither. `uninstall` never touches the trust store. docs/spec.md §1a lists `trust`
> (reading the root) among the commands group members may run; v0.5.7's `trust install|uninstall`
> requires root in the CLI before it reads the root.

### 12.1.2 `subspace daemon` (normative (drop-in) for flags used by service units)

`client/cmd/subspace/main.go:99-127`

| Flag | Default | Meaning |
|---|---|---|
| `--state DIR` | `/var/lib/subspace` (Linux), `/var/db/subspace` (macOS) (`client/state/state.go:26-31`) | State directory (§12.5.1). |
| `--socket PATH` | `/var/run/subspace.sock` (`client/daemon/daemon.go:70-71`) | CLI control socket path. |
| `--port N` | `0`, meaning 41820 (`client/datapath/datapath.go:111-112`) | WireGuard UDP port. The PQ exchange uses `N+1` (see 06). |
| `--userspace` | false | Use the userspace datapath even where kernel WireGuard is available. |
| `--kernel` | false | **New in v0.3.0.** Linux: keep kernel WireGuard even behind NAT. With `--userspace` the daemon exits with `-userspace and -kernel exclude each other`. |
| `--gate-socket PATH` | `/var/run/subspace-gate.sock` (`client/daemon/daemon.go:73-77`) | **New in v0.3.0.** The socket that answers only `gate` (§12.2.1, 11 §3). Empty disables it. |
| `--gate-group NAME` | `zeropoint` | **New in v0.3.0.** Group given access (mode 0660) to the gate socket; root only if the group doesn't exist. |
| `-v` | false | Debug logging. |

Datapath choice (`client/daemon/daemon.go:1559-1576`, see 05): `--userspace` → userspace;
`--kernel` → kernel; non-Linux → userspace; **Linux behind NAT** (no local address that is
global unicast and not private) → userspace (new in v0.3.0); otherwise kernel (falling back to
userspace when the kernel module is unavailable, 05).

The daemon logs Go `slog` text lines to stderr. It runs until SIGINT or SIGTERM, then takes
the tunnel down (interface, routes, DNS hook, filter) and exits 0. The service units below
start it as `subspace daemon` with no flags; the container image starts it as
`daemon -userspace` (`deploy/node-container/Dockerfile`). **New in v0.5.4:** on the
userspace datapath, taking the tunnel down saves the packet filter's flow table to
`flows.json` in the state directory, and the next start takes it over if it is at most
2 minutes old (§12.5.1, 04 §13.4).

Environment: the daemon reads only `INVOCATION_ID`. When the OS is Linux and `INVOCATION_ID`
is non-empty (the daemon is a systemd service), the managed sshd is started as its own
transient systemd unit rather than as a child process (`client/daemon/daemon.go:274-277`;
see 09). No other environment variable affects `subspace`.

On start the daemon loads `state.json`, creating fresh keys in memory if it is absent (they are
written on the first save), opens the CLI socket and the gate socket (`client/daemon/daemon.go:118-145`;
failure to open the gate socket is only logged), and, if the saved state is enrolled and `up` is
true, brings the tunnel up at once and applies the cached network map if that map still verifies
against the pinned coordinator key (`client/daemon/daemon.go:317-328`): as it is while its lease
has not expired, and otherwise (**changed in v0.5.7**) as the *closed map* made from it, which
keeps this node's own entry, the mesh domain, the search domains, the DNS upstreams and the
mesh ranges and has no peers, inbound rules, DNS records, relays or tickets (03 §6.3). A node
that starts after its lease ran out therefore has its mesh address, the routes for the mesh
ranges (if the cached map carries `mesh_ranges`, which maps from a v0.5.7 coordinator do) and
the mesh domain in its DNS stub from the first moment, and reaches nothing in the mesh until
the coordinator answers; `subspace status` shows it as in §12.2.8. Up to v0.5.6 a cached map
whose lease was over was not applied at all, so until the first sync such a node had no mesh
address and its mesh names and addresses went wherever the system's own resolvers and routes
sent them.

### 12.1.3 `subspace up`

`client/cmd/subspace/main.go:140-177`

| Flag | Default | Meaning |
|---|---|---|
| `--server URL` | "" | Coordinator base URL, `https://control_host`. If the value doesn't start with `https://`, the CLI prepends `https://`. |
| `--tranche NAME` | "" | Tranche to enroll into. |
| `--name NAME` | "" | Node name. Default: derived from the hostname (below). |
| `--ca FILE` | "" | Extra PEM CA file for the coordinator's public TLS certificate (testing). The *daemon* reads this path. |
| `--fingerprint F` | "" | **New in v0.5.7.** Enroll only with the coordinator whose fingerprint (01 §8.6) is `F`. The CLI passes the value unchanged to the daemon as the request field `fingerprint` (§12.2.3); the *daemon* compares it with the fingerprint the coordinator sends, after reducing both to their hex digits in upper case, so `8c13f220…`, groups separated by spaces or colons and the printed form are the same value (vectors in 02 §3.7). |

The usage text (`client/cmd/subspace/main.go:29`) lists neither `--ca` nor `--fingerprint`.

**Interop note:** the `https://` prefixing is a plain prefix test, so `--server http://h`
becomes `https://http://h`.

Authorization (new in v0.3.0, §12.2.4): a non-root caller may only bring an **enrolled** node
back up with no `--server`, `--ca`, `--tranche` or `--name`; anything else (including a bare
`up` on a node that is not enrolled) gets `this command needs root (run it with sudo)`.
`--fingerprint` is not among the flags that make the call root-only
(`client/daemon/socket.go:86-89`): on an enrolled node any caller may pass it, and there it has
no effect (below).

Behaviour (daemon side, `client/daemon/daemon.go:946-1007`):

1. Already enrolled: if `--server` is given and differs from the saved server, the call fails
   with `already enrolled with <server>; run subspace logout first`. Otherwise the saved `up`
   flag is set, the tunnel starts, and `--tranche`/`--name` are ignored. So is `--fingerprint`:
   it is **not** compared with the fingerprint of the coordinator the node is enrolled with
   (that one is in `status.coordinator_fingerprint`, §12.2.5).
2. An enrollment is already pending and not expired: the current status is returned unchanged,
   whatever the flags say, `--fingerprint` included.
3. Not enrolled: `--server` and `--tranche` are required (`not enrolled: give --server and
   --tranche`). The daemon signs and sends `EnrollStart` (15 s timeout; see 02). **New in
   v0.5.7**, it then checks the fingerprint in the answer (`api.CheckShownFingerprint`,
   `client/daemon/daemon.go:999-1001`; 02 §3.7) and fails the call if
   - the coordinator sent none:
     `the coordinator sent no fingerprint to compare with the approval page: not enrolling`
     (up to v0.5.6 the enrollment went on and no fingerprint was shown or checked);
   - `--fingerprint F` was given and the coordinator's differs from it:
     `the coordinator's fingerprint is <received>, not the expected <F>: not enrolling`.

   After either, no enrollment is pending (`status.enroll` is absent), nothing is polled, and
   the next `up` starts over with a new request. The CLI prints the text as
   `subspace: <text>` and exits 1 (§12.0). Otherwise the call returns at once with
   `status.enroll` set, its `fingerprint` always present. A goroutine polls for approval until
   the device code expires. Before pinning anything it checks that the root and coordinator
   key in the result match the fingerprint shown; on a mismatch it sets `status.error` to
   `enrollment: coordinator fingerprint changed during enrollment (shown <a>, got <b>): not
   pinning` and stays unenrolled (`client/daemon/daemon.go:1039-1065`; see 02).

Default node name (`client/daemon/daemon.go:1009-1037`): take the hostname up to its first `.`;
map `A-Z` to lowercase; keep `a-z0-9`; replace each run of any other bytes with one `-` (none
at the start); trim trailing `-`; truncate to 63 bytes; use `node` if empty.

CLI output while enrolling (informative):

```
To enroll this device, open:

  <verification_url>

sign in with your security key, and check the code matches:

  <user_code>

Waiting for approval (until 15:04)...
The approval page must show the same coordinator fingerprint:

  <fingerprint>

```

The two fingerprint lines (and the blank lines around the value) are new in v0.3.0. **Since
v0.5.7 they are always printed** (`client/cmd/subspace/main.go:159`); up to v0.5.6 only when
`status.enroll.fingerprint` was non-empty. A v0.5.7 daemon never reports an enrollment without
a fingerprint, so the value is empty only when a v0.5.7 CLI drives an older daemon that is
enrolling with a coordinator that sends none (§12.2.7).

The CLI then polls the `status` op every 2 s while `enroll` is present and `enrolled` is false.
When `enroll` disappears without enrollment it fails with `not enrolled: <status.error>`. On
success it prints `Enrolled as <fqdn>.`, waits up to 10 s (20 × 500 ms) for `mesh_ip`, and
prints the status block (§12.1.5).

### 12.1.4 `subspace down`, `subspace logout`

`down` stops the tunnel and clears the saved `up` flag; the node stays enrolled. `logout` stops
the tunnel and discards the enrollment *and all keys*; new WireGuard, ML-KEM and identity keys
are generated at once. `server`, `ca_file` and `ssh_server_off` survive a logout
(`client/state/state.go:102-108`). Both print the status block. Since v0.3.0 `logout` needs a
root caller; `down` does not (§12.2.4). Since v0.5.4 both also remove `flows.json` from the
state directory once the tunnel is stopped: a tunnel taken down on purpose carries no
connections over to the next start (`client/daemon/daemon.go:1067-1087`; 04 §13.4).

### 12.1.5 `subspace status`, `subspace peers`

`client/cmd/subspace/main.go:191-321`, `client/cmd/subspace/pretty.go` (new in v0.5.2)

There are three output forms. Which one is printed depends only on `--json` and on what
standard output is:

| Form | Printed when | Standing |
|---|---|---|
| JSON | `--json`, whatever stdout is | **Scriptable (normative (drop-in))** |
| Plain | no `--json`, stdout is not a terminal (a pipe, a file) | Informative text; as in v0.5.1 except for one line added to `status` in v0.5.7 (below). Keeping it out of the styling is normative, see below |
| Styled (**new in v0.5.2**) | no `--json`, stdout is a terminal | **Informative**: presentation only |

**What a client must keep stable (normative (drop-in)).**

- `--json` (both commands): print the daemon's `Status` object (§12.2.5) as JSON indented with
  two spaces, followed by a newline. Scripts and monitoring may parse it; field names and
  encodings are those of §12.2.5. `peers --json` prints exactly the same object as
  `status --json`. The JSON form MUST NOT depend on the terminal, the locale or the
  environment (`client/cmd/subspace/main.go:200-204`: it is printed before any terminal check).
- A client that styles its human output MUST do so only when stdout is a terminal. What it
  writes to a pipe or a file MUST NOT contain escape sequences, and SHOULD be the plain form
  below: v0.5.2 left that form as it was because scripts may be parsing it (upstream's reason,
  `client/cmd/subspace/main.go:220-221`, `client/cmd/subspace/pretty.go:5-6`). The plain text
  is still not a specified interface (§12.0); scripts SHOULD use `--json`. v0.5.7 shows why:
  it adds a line in the middle of the plain `status` block (the `coordinator` line below), which
  moves every later line of a running node's block down by one.
- The styled form is not an interface: it may change in any release and MUST NOT be parsed.

`up`, `down` and `logout` end by printing the same status block through the same function
(`client/cmd/subspace/main.go:175,187`), so they follow the same rule.

**Plain form (informative; `peers` unchanged since v0.5.1, `status` with one more line since
v0.5.7).**

- `status` prints one of:
  - `not enrolled (subspace up --server URL --tranche NAME)`
  - `enrolled as <fqdn>, tunnel down (subspace up)`
  - when running:
    ```
    <fqdn>  <mesh_ip>  (tranche <tranche>, owner <owner>)
    datapath <datapath> on <interface>, port <port>; map v<map_version>, lease until <DateTime>
    certificate until <DateOnly>; node keys until <DateOnly>
    coordinator <server>, fingerprint <coordinator_fingerprint>
    <n> peers, <m> with a live session
    <ssh server line>
    [QUARANTINED: only the coordinator is reachable]
    ```
    A peer has a "live session" when its last handshake is less than 3 minutes old.
  - then `error: <status.error>` if set.
- **New in v0.5.7:** the `coordinator` line (`client/cmd/subspace/main.go:236`): the saved
  coordinator URL and the fingerprint of the root and coordinator key this node pinned
  (`status.server`, `status.coordinator_fingerprint`, §12.2.5), e.g.
  `coordinator https://control.example.net, fingerprint 8C13-F220-E951-5865-662F-3C32-1760-6AFF`.
  It is the value `subspace up --fingerprint` and `relay enroll --fingerprint` take on another
  machine. It is printed only for a running tunnel, and only in this plain form: the styled
  form has no such row (`client/cmd/subspace/pretty.go:165-234` is unchanged in v0.5.7), so on
  a terminal the fingerprint is read with `subspace status --json` (which has it for every
  enrolled node, tunnel up or down) or by piping, `subspace status | cat`. Against a daemon
  older than v0.5.7, which reports no fingerprint, the line ends `fingerprint ` with nothing
  after it.
- The SSH server line (`sshServerLine`, `main.go:310-321`):
  `ssh server on <binary> port <port> (host certificate until <DateOnly>)` when running,
  `ssh server off (subspace ssh server on)` when off, `ssh server <state>: <error>` or
  `ssh server <state>` otherwise.
- **New in v0.5.0**, when `dns_all`: `dns: all queries via the mesh stub; other names to
  <dns_fallback, comma-separated>, then this system's own (<dns_own, comma-separated, or
  "none found">)` (`client/cmd/subspace/main.go:250`).
- `peers` prints a table (Go `tabwriter`, min width 2, tab width 4, padding 2, space-padded)
  with header `PEER TRANCHE ADDRESS YOU MAY OPEN PATH ENDPOINT HANDSHAKE PQ PSK RX/TX`. "YOU MAY
  OPEN" is the port list, or `replies only` when `may_open` is false. PATH is `relay:<name>`
  for relayed peers. HANDSHAKE and PQ PSK are `<duration> ago` or `never`; PQ PSK is
  `failed closed` when `pq_failed`. RX/TX is `<rx>/<tx>` bytes. Then one line per relay:
  `relay <name> (priority <p>): registered|not registered|daily cap reached, resumes <DateTime>`,
  with ` (TLS only)`, `, rtt <d>` and `: <error>` as applicable; then `NAT: <nat> [<mapped>…]`
  when known.
- The text forms show only the IPv4 mesh address; `mesh_ip6` appears only in `--json`.

**Styled form (informative; new in v0.5.2, unchanged in v0.5.7; `client/cmd/subspace/pretty.go`).**

- *Terminal test* (`pretty.go:52-65`): stdout is a terminal when `Stat` on it succeeds and
  reports a character device. **Interop note:** that holds for every character device, so
  `subspace status >/dev/null` also takes the styled path; a pipe, a socket or a regular file
  does not.
- *Color*: on, unless the environment variable `NO_COLOR` is non-empty or `TERM` is exactly
  `dumb` (an unset `TERM` leaves color on). Colored text is written as `ESC[<p>m<text>ESC[0m`
  with `<p>` one of `1;36` (this node's name), `32` (live, up, direct path, registered relay),
  `34` (punched path, a command to run next), `33` (not enrolled, tunnel down, relayed path,
  relay at its cap or TLS only, an expired lease or host certificate, sshd starting), `31`
  (errors, an expired certificate or keys, `failed closed`, a relay not registered), `1;31`
  (`QUARANTINED`) and `90` (labels, units, separators, idle peers): six of the 16 ANSI
  color slots, two of them also in bold, so the terminal's theme supplies the hues. Padding is written outside the colored
  span. Every state shown by color also has a glyph or a word.
- *Glyphs*: the first non-empty of `LC_ALL`, `LC_CTYPE`, `LANG` decides. If, upper-cased, it
  contains `UTF-8` or `UTF8`, the marks are `●` (live), `○` (idle) and `✗` (bad) and the
  separator is ` · `; otherwise, and when none of the three is set, they are `*`, `-`, `x`
  and `, `.
- *Durations* are one unit: `<n>s` below a minute, `<n>m` below an hour (rounded), `<n>h`
  below 48 hours, else `<n>d`. *Byte counts* are binary units: `0`, `<n>B` below 1024,
  `<n>K`, then one decimal with `M`, `G` or `T`.
- `status` when running prints (rows: two spaces, a 9-column label, the text; `·` stands for
  the separator):
  ```
  <mark> <fqdn>  <mesh_ip>[  QUARANTINED]
  [  only the coordinator is reachable]
  <empty line>
    tranche  <tranche> · owner <owner>
    tunnel   up · <datapath> on <interface> · port <port>
    map      v<map_version> · lease until <time> (<d> left)
    cert     until <DateOnly> (<d> left)
    keys     until <DateOnly> (<d> left)
    peers    <m> of <n> live
    ssh      <binary> · port <port> · host cert until <DateOnly> (<d> left)
    dns      mesh stub for all queries
             then <dns_fallback, comma-separated>
             then this system's own: <dns_own, comma-separated, or "none found">
  ```
  `<mark>` is the live mark, or the bad mark when quarantined. The lease `<time>` is `15:04`
  when the lease ends later today (local date), else `2006-01-02 15:04`. A time that has
  passed prints `(expired <d> ago)` in place of `(<d> left)`, a zero time `expiry unknown`.
  `peers` is `none` without peers. The `ssh` row is `off, turn it on with subspace ssh server
  on` when off, else `<state>` or `<state>: <error>`. The `dns` rows appear only when
  `dns_all`; a `:53` suffix is removed from the addresses and the `then <dns_fallback>` row
  is omitted when there are none. Not enrolled: `<idle mark> not enrolled` and
  `  enroll with subspace up --server URL --tranche NAME`. Tunnel down:
  `<idle mark> <fqdn>  tunnel down` and `  start it with subspace up`. In every case a last
  line `<bad mark> error <status.error>` follows if an error is set.
- `peers` prints `no peers`, or a table with a header row, one row per peer and two spaces
  between columns: `PEER ADDRESS [YOU MAY OPEN] PATH ENDPOINT SEEN PQ PSK RX TX`, RX and TX
  right-aligned, each row starting with the live or idle mark and a space. Live peers come
  first, then the most recent handshake, then the name. PEER is `<name>.<tranche>`; PATH is
  `direct`, `punched`, `relay:<name>` (or whatever `path` holds); ENDPOINT is `-` when empty;
  SEEN (the last handshake) and PQ PSK are durations as above without "ago", or `never`, and
  PQ PSK is `failed closed` when `pq_failed`. The YOU MAY OPEN column (the port list, or
  `replies only`) is printed only when the peers differ in it; when they are all alike it is
  replaced by a footer `access  you may open <ports> on every peer` or `access  replies only
  on every peer`. After an empty line come, with an 8-column label, one `relays` line per
  relay (`<mark> <name>  [<note> · ][<rtt> · ]priority <p>`, where the note is
  `not registered[: <error>]`, `daily cap reached, resumes <DateTime>` or `TLS only`), a
  `nat` line (`<nat>[ · mapped <a>, <b>…]`) when known, and the `access` footer.
- Like the plain form, the styled form shows only the IPv4 mesh address.

### 12.1.6 `subspace cert issue`

`client/cmd/subspace/tools.go:26-62`. Usage `subspace cert issue <name> [--out DIR]`; `<name>`
may come before or after the flags. `--out` defaults to `.`. Writes `<DIR>/<name>.key`
(PKCS#8 `PRIVATE KEY` PEM, mode 0600) and `<DIR>/<name>.crt` (the chain, leaf first, as
`CERTIFICATE` PEM blocks, mode 0644). The key is generated by the daemon (ECDSA P-256) and
passes through the socket. Prints `Issued <fqdn> (valid 7 days; run again to renew): …`.
Since v0.3.0 the `cert` op needs a root caller (§12.2.4), and the daemon refuses a coordinator
answer whose chain is empty (`coordinator returned no certificate`), whose leaf does not parse
(`coordinator returned a bad certificate: …`), or whose leaf has no DNS name or is not for the
key it generated (`coordinator returned a certificate for another name or key`)
(`client/daemon/daemon.go:1276-1315`).

### 12.1.7 `subspace trust install|uninstall`

`client/cmd/subspace/tools.go:64-95`. Requires root (checked before contacting the daemon).
Fetches the pinned mesh root with the `root` op and adds it to, or removes it from, the OS
trust store (methods per OS in 05). Accepts `--socket`.

### 12.1.8 `subspace doctor` (informative)

`client/cmd/subspace/tools.go:97-280`. Prints sections `daemon`, `platform`, `coexistence`,
`clock` (only when the daemon reports a server; it compares the coordinator's HTTP `Date`
header from `HEAD <server>/healthz` with a 5 s timeout; FAIL beyond ±30 s), and a closing
note. Each check line starts with `  ok    `, `  WARN  ` or `  FAIL  `.

**Interop note:** `doctor` exits 0 even when checks FAIL. Scripts must grep for `FAIL`.

### 12.1.9 `subspace ssh`

`client/cmd/subspace/ssh.go:26-182, 310-418`.

Grammar: `subspace ssh [options] [user@]node [options] [--] [command…]`.

- The login comes from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`, before
  or after the node. Two different logins are an error. Default: the local username.
- `--socket PATH` (or `-socket`) is consumed by subspace.
- Any other argument starting with `-` passes through to `ssh`. If it is exactly two characters
  and the letter is one of `BbcDEeFIiJLlmOoPpQRSWw` (ssh options that take a value), the next
  argument passes through as its value.
- The first non-option after the node starts the remote command; `--` also ends options.

The CLI generates an Ed25519 key, asks the daemon for a certificate (`sshcert` op), and while
the response has no certificate it prints the approval URL once on stderr and repeats the
request every 2 s with `approval` set, for at most 3 minutes (`approval timed out`). It then
sends `status` and refuses to continue unless the response's `address` is a canonical IP
literal equal to a peer's `mesh_ip` and its `fqdn` is a lowercase DNS name (new in v0.3.0; error
texts in 09 §6.2). It runs the system `ssh` as a child with the key, certificate and a one-line
`known_hosts` in a temporary directory (deleted afterwards), adding `-i`, `-o CertificateFile=…`,
`-o IdentitiesOnly=yes`, `-o UserKnownHostsFile=…`, `-o GlobalKnownHostsFile=/dev/null`,
`-o StrictHostKeyChecking=yes`, `-o HostKeyAlias=<fqdn>`, `-o UpdateHostKeys=no`,
`-o PasswordAuthentication=no`, `-o KbdInteractiveAuthentication=no`, `-l <login>`, and
`-p <port>` when the response names a managed-sshd port, then the passthrough options, then
`-o ServerAliveInterval=20 -o ServerAliveCountMax=90` (new in v0.3.3; a caller's own `-o` for
either wins because ssh keeps the first value), then `--` (new in v0.3.0), the address and the
command. See 09 for the certificate protocol.

Exit status: **the exit status of `ssh`** (1 if it can't be determined). Errors before `ssh`
starts exit 1 as usual.

`subspace ssh server on|off|status [--socket PATH]` (`ssh.go:270-308`): sends `sshserver` with
`name` = the word (empty = status), then polls `status` every 250 ms (up to 10 s) until the
change has settled, and prints the SSH server line. The choice persists in
`state.json:ssh_server_off`. Since v0.3.0 `on` and `off` need a root caller; `status` does not.
Any other argument prints `usage: subspace ssh server on|off|status [--socket PATH]`.

`subspace ssh setup-host` (`ssh.go:184-268`, root; **changed in v0.5.7**, see the list below):
flags `--host-key PATH` (default `/etc/ssh/ssh_host_ed25519_key`), `--mesh-only`, `--socket`.
Reads `<host-key>.pub`, gets a host certificate (`sshhost` op), and writes:

| File | Mode | Content |
|---|---|---|
| `<host-key>-cert.pub` | 0644 | The host certificate line + `\n`. |
| `/etc/ssh/subspace_user_ca.pub` | 0644 | The tranche user CA line + `\n`. |
| `/etc/ssh/sshd_config.d/50-subspace.conf` | 0644 | The drop-in below. |

The drop-in in v0.5.7, one directive per line (`sshd.SystemDirectives`,
`client/sshd/sshd.go:529-547`):

```
# Managed by subspace (subspace ssh setup-host)
HostCertificate <host-key>-cert.pub
TrustedUserCAKeys /etc/ssh/subspace_user_ca.pub
AuthorizedPrincipalsFile none
AuthorizedPrincipalsCommand <echo> %u@<fqdn>
AuthorizedPrincipalsCommandUser nobody
ListenAddress <mesh_ip>
```

`<echo>` is `/bin/echo` or `/usr/bin/echo`, the first that is a regular file not writable by
group or others (`/bin/echo` if neither qualifies). The `ListenAddress` line is written only
with `--mesh-only`, which needs a mesh address in `status` (`--mesh-only needs the tunnel up`).
`<fqdn>` is the `fqdn` of the host-certificate response.

What it does, in order (the error texts are printed as `subspace: <text>`, exit 1):

1. Not root: `needs root (sudo subspace ssh setup-host)`. No readable `<host-key>.pub`:
   `read host key: <error> (generate one with ssh-keygen -A)`.
2. `sshhost` op; a daemon or coordinator error is passed on as it is.
3. Writes the certificate and the user CA file.
4. **Changed in v0.5.7:** the response's `fqdn` must be a lowercase DNS name (not empty, at
   most 253 characters of `a-z`, `0-9`, `-`, `.`, no leading or trailing dot, no `..`), else
   `coordinator returned a bad host name "<fqdn>"`; the two files of step 3 are already
   written then, the drop-in is untouched. Up to v0.5.6 a response without `fqdn` got the
   warning `warning: the coordinator predates target-bound SSH certificates; re-run setup-host
   after it is upgraded` and a drop-in without the two `AuthorizedPrincipalsCommand` lines.
5. Creates `/etc/ssh/sshd_config.d` (0755) if needed, keeps the drop-in's previous content in
   memory, and writes the new one.
6. Runs `sshd -t`. If it fails: the previous drop-in is put back (**changed in v0.5.7**; if
   there was none the new one is removed) and the command fails with
   `sshd -t rejected the config (put the old one back): <sshd's output>`. Up to v0.5.6 the
   drop-in was removed and the text was `sshd -t rejected the config (removed it): …`.
7. **New in v0.5.7:** runs `sshd -T` and checks that the five directives of the drop-in
   (`ListenAddress` is not checked) are in effect: for each, some line of the output must have
   the same keyword, compared without regard to case, and exactly the same value
   (`sshd.MissingDirectives`, `client/sshd/sshd.go:549-566`). sshd keeps the first value it
   reads for a setting, so a file read before the drop-in can override it. If any is missing,
   the previous drop-in is put back and the command fails with

   ```
   another sshd configuration file overrides these settings (put the old drop-in back); remove them there and re-run:
     <directive>
     <directive>
   ```

   If `sshd -T` itself fails (it cannot be run, or exits with an error), the command prints
   `warning: could not check the effective sshd configuration (sshd -T: <error>)` on stderr
   and goes on.
8. `systemctl reload sshd` or, failing that, `systemctl reload ssh` (a failure of both is
   ignored).
9. Prints `sshd now presents a host certificate (valid until <DateOnly>) and trusts this
   tranche's user CA.` and `Re-run before then to renew.`

`AuthorizedPrincipalsFile none` is **new in v0.5.7**: without it a principals file configured
elsewhere would also admit certificates carrying the plain login.

**Interop note (hosts set up before v0.5.7):** a drop-in written by v0.3.0 – v0.5.6 from a
response that carried `fqdn` has the `AuthorizedPrincipalsCommand` binding and keeps working;
re-running `setup-host` adds `AuthorizedPrincipalsFile none` and the `sshd -T` check. A drop-in
without the binding (written before v0.3.0, or from a response without `fqdn`) makes that sshd
accept only certificates whose principal is the plain login. The daemon still reports such a
drop-in as `ssh_host_legacy` on sync (`client/sshd/sshd.go:588-598`), but a v0.5.7 coordinator
no longer issues plain-login certificates for anyone (09 §3.1.1): logins to that host fail
until `sudo subspace ssh setup-host` is re-run on it.

### 12.1.10 `subspace update`

`client/cmd/subspace/update.go`. Flags: `--check`, `--force` (reinstall the same version; never
downgrades), `--timeout D` (default 30s), `--socket`. `--check` works for any caller that can
open the socket; installing needs root (§12.2.4).

1. `release` op with `name:"check"` (6-minute call timeout). Compare offered vs running with
   the release version order (10).
2. `--check`: print `update available: <running> -> <offered> (sudo subspace update)` or
   `up to date: <running> (coordinator offers <offered>)`; exit 0.
3. Offered < running: fail `running X is newer than the offered Y; not downgrading`. Equal and
   no `--force`: print `already up to date: X`, exit 0.
4. Requires root. Reads the daemon's binary path from `status.executable` (must be absolute).
5. `release` op without `name` stages the binary in the daemon's state directory. **New in
   v0.3.0:** the daemon refuses to stage a manifest whose version is older than its own
   (`release X is older than the running Y; not downgrading`; the same version is allowed for
   `--force`) (`client/daemon/update.go:58-63`, `client/daemon/update.go:100-111`). The CLI
   verifies the signed manifest itself with the compiled-in keys, checks **that** manifest's
   version against the running one again (new in v0.3.0: older →
   `release X is older than the running Y; not downgrading`; equal without `--force` →
   `release X is the running version`; either deletes the staged file), and re-hashes the
   staged file (`client/cmd/subspace/update.go:76-105`). The first check (step 3) saw only the
   manifest of the `check` call, which may differ.
6. Writes the new binary next to the target (temporary `.subspace-update-*`, mode 0755), hard
   links the current binary to `<target>.prev`, renames the new one over the target, deletes
   the staged file.
7. **New in v0.5.3:** notes the SSH session the command itself runs in, if that session came
   in over the mesh (below). Then runs `<target> install --refresh-unit`; if it prints
   `refreshed`, restarts with
   `systemctl restart subspace`, otherwise sends the `reexec` op. Either way it then polls
   `status` every 500 ms until `version` equals the new version and, if the tunnel was up
   before, `running` is true, or until `--timeout`.
8. On timeout: print `the new version didn't come up (<reason>); rolling back to Y` on
   stderr, rename `.prev` back, re-exec, and fail `update to X failed; still running Y`
   (or, when the rollback itself fails, `roll back failed (<error>); the previous binary is at
   <target>.prev`, or `rolled back the binary, but the daemon isn't answering: <reason> (it
   restarts with the restored binary under launchd/systemd)`).
   On success print `updated X -> Y; tunnel up, N peers (M live)` (or `tunnel down`).
9. **New in v0.5.3:** if step 7 found such a session, end it once the outcome of step 8 has
   been printed, after a success and after a rollback alike.

**Ending its own mesh SSH session (new in v0.5.3;** `client/cmd/subspace/update.go:139-159,180`,
`client/cmd/subspace/evict.go:115-163`**).** Informative, like the rest of this command's
output, but a wrapper that drives updates over SSH will meet it:

- *Lookup* (before the restart, from the `status` read in step 4): the CLI takes the node's
  mesh addresses and managed sshd port from `status`, lists the TCP sockets of `sshd*`
  processes and picks the mesh sessions exactly as `evict-ssh` does (09 §5.7), and keeps
  the processes holding one that are **ancestors of the `subspace update` process** (parent
  chain, at most 64 levels, pid 1 excluded). With no mesh address in `status`, on a
  platform without the lookup (anything but Linux and macOS) or when the lookup fails, it
  finds none and says nothing.
- *Nothing found* (run from the console, over SSH from another network, or by a service):
  the command behaves as in v0.5.2.
- *After a success:* following the `updated …` line it prints, on stdout,
  `ending this ssh session: it came in over the mesh and doesn't survive the daemon restart`,
  waits 300 ms and sends SIGTERM to each process found. Its own exit status stays 0.
- *After a rollback:* the CLI prints the failure itself as `subspace: <error>` on stderr (the
  form of §12.0), then the same stdout line, the 300 ms wait and the SIGTERMs, and exits 1.
- Only the session the command runs in is ended. Sessions from the console or from another
  network are left alone, and so are other inbound mesh SSH sessions (`evict-ssh` ends
  those).
- Upstream's reason (`client/cmd/subspace/update.go:139-142`, commit 6ee2d1e): restarting the
  daemon cuts inbound mesh connections without closing them, because the packet filter
  forgets them (on the userspace datapath its flow table lived in the daemon process, 04
  §13). Up to v0.5.2, `sudo subspace update` run through `subspace ssh` therefore printed its
  result, or not, and left the terminal hanging.
- **Changed in v0.5.4 (userspace datapath):** the filter's flow table now outlives the restart
  (04 §13.4), so the filter no longer forgets the session's connection. The CLI ends the
  session all the same, with the same line: this code and its comment are unchanged. What the
  release changes for this command, by upstream's account (commit 162fc3a): on a
  userspace-datapath node running v0.5.3 the SSH client never saw the session end, because
  after the restart its packets were dropped and the node's close stayed queued behind
  unacknowledged data; with the flows carried over, the close reaches the client. The flows
  are saved by the daemon that stops, so this holds only when the daemon being replaced is
  already v0.5.4 or later: during the update that installs v0.5.4, the old daemon saves
  nothing.
- **Interop note:** what the SSH client then reports (how its connection ends, which exit
  status it shows) is decided by sshd, not by the CLI. A wrapper SHOULD take the outcome
  from the output (`updated X -> Y; …` on success), not from the way the connection ends.

The `update` line of the usage text now ends `(ends the mesh ssh session it runs in)`
(`client/cmd/subspace/main.go:43`).

### 12.1.11 `subspace install`, `subspace uninstall`

`client/cmd/subspace/install.go`. Both require root.

`install`:
1. If the running executable is not `/usr/local/bin/subspace`, copy it there (via
   `/usr/local/bin/subspace.new` + rename, mode 0755).
2. Linux: create the system group `subspace` if `getent group subspace` fails
   (`groupadd --system subspace`); write the systemd unit (§12.6.1) to
   `/etc/systemd/system/subspace.service` (0644); `systemctl daemon-reload`;
   `systemctl enable --now subspace`.
3. macOS: write the plist (§12.6.2) to `/Library/LaunchDaemons/dev.teammirae.subspace.plist`
   (0644); `launchctl bootout system/dev.teammirae.subspace` (errors ignored);
   `launchctl bootstrap system <plist>`.
4. Other OSes: error `install is not supported on <GOOS>`.

`install --refresh-unit` (exactly that single argument; used by `update`): on Linux, if
`/etc/systemd/system/subspace.service` exists and differs byte-for-byte from the compiled-in
unit, rewrite it, run `systemctl daemon-reload` and print `refreshed`. Prints nothing
otherwise.

`uninstall`: Linux `systemctl disable --now subspace`, remove the unit, `daemon-reload`; macOS
`launchctl bootout`, remove the plist; then remove `/var/run/subspace.sock`. State and binary
are kept.

A drop-in replacement client SHOULD keep the binary path, unit path and launchd label, because
`update` (§12.1.10) and existing installations rely on them.

`install` creates only the CLI group; the gate socket's group (`zeropoint` by default, §12.2.1)
is created by whoever installs zeropoint.

### 12.1.12 `subspace ping` (new in v0.3.3)

`client/cmd/subspace/ping.go:17-117`. Usage `subspace ping [--socket PATH] [ping options] node`.

- Arguments: `--socket PATH` / `-socket PATH` is consumed; any other argument starting with `-`
  passes through to `ping`, and if it is exactly two characters with the letter in
  `cisStWwIlmpQ` (ping options that take a value) the next argument passes through as its value;
  the first other argument is the node; a second one fails with
  `usage: subspace ping [ping options] node` (also printed when no node is given).
- It sends `status`; with no tunnel session it fails with `the tunnel is down (subspace up)`.
- Peer lookup (`findPeer`): `node` is lowercased and one trailing `.` removed. An exact match on
  a peer's `mesh_ip` or FQDN wins at once; otherwise it collects peers whose name equals `node`
  (case-insensitive) or whose FQDN starts with `node + "."`. One match is used; none fails with
  `<node> is not a peer of this node (subspace peers lists them)`; several fail with
  `<node> is ambiguous: <fqdn>, <fqdn>…`.
- It prints to stderr `<fqdn> (<mesh_ip>) via <path>[ <endpoint>], handshake <d> ago|never`,
  where `<path>` is the peer's `path` (`relay:<name>` for a relayed peer), and, when the peer's
  `may_open` is false, `note: <name> accepts no connections from this node, so it drops echo
  requests; the tunnel may still be fine`.
- It runs `ping` from `PATH` (`ping6` if the address is IPv6 and `ping6` exists) with the
  passthrough options and the peer's `mesh_ip`, as a child with the terminal attached.

Exit status: **the exit status of `ping`** if it exited normally, 1 if it was killed by a
signal; errors before `ping` starts exit 1 (`ping not found` if there is no `ping`).

### 12.1.13 `subspace evict-ssh` (new in v0.3.3)

`client/cmd/subspace/evict.go`, `evict_linux.go`, `evict_darwin.go`, `evict_other.go`. Usage
`subspace evict-ssh [-n] [--socket PATH]` (Go `flag`; extra arguments fail with
`usage: subspace evict-ssh [-n]`). Without `-n` it needs root (CLI check,
`needs root (sudo subspace evict-ssh)`). It uses the `status` op only; the session discovery
and the signals are local. Behavior, output and platform support are in 09 §5.7; since
v0.5.3 `update` uses the same session lookup for the session it runs in (§12.1.10). With no mesh
address in `status` it fails with `no mesh address (is the node enrolled and up?)`; with no
matching session it prints `no inbound ssh sessions over the mesh` and exits 0.

---

## 12.2 Daemon control socket (normative (drop-in))

Source: `client/daemon/socket.go`, `client/daemon/daemon.go`, `client/daemon/update.go`.

The `subspace` CLI and `zeropoint` (11) talk to the daemon over these sockets. A replacement
client MUST implement them exactly as below, or `zeropoint serve`/`zeropoint routes` on the same
host and the v0.5.7 CLI stop working. A replacement CLI MUST work against a v0.5.7 daemon.

### 12.2.1 Paths, permissions and authorization

Since v0.3.0 the daemon listens on two sockets with the same framing (§12.2.2)
(`client/daemon/daemon.go:118-173`):

| Item | CLI socket | Gate socket (new in v0.3.0) |
|---|---|---|
| Path | `/var/run/subspace.sock` on Linux and macOS (`daemon.go:70-71`); `--socket` | `/var/run/subspace-gate.sock` (`daemon.go:73-77`); `--gate-socket`, empty disables it |
| Type | Unix-domain stream socket | Unix-domain stream socket |
| Owner/group | The daemon removes any existing file at the path, listens, then `chown(path, 0, gid)` where gid is group `subspace` (Linux) or `admin` (macOS). | Same, with the group from `--gate-group` (default `zeropoint`). |
| Mode | `0660` when that group exists and the chown succeeded; otherwise `0600` (root only). | Same. |
| Ops answered | all (§12.2.4), authorized per caller | `gate` only; anything else gets `this socket only answers gate` |
| Failure to listen | the daemon exits with the error | logged (`gate socket unavailable`); the daemon runs without it |

The file mode decides only who may connect. **What a caller may do** on the CLI socket is decided
per op from the peer's credentials, read from the connection (`SO_PEERCRED` on Linux,
`LOCAL_PEERCRED` on macOS; `client/daemon/peercred_linux.go`, `client/daemon/peercred_darwin.go`):
the caller is *privileged* when its uid is 0 or equals the daemon's effective uid
(`client/daemon/socket.go:108-117`). If the credentials can't be read — always on other OSes
(`client/daemon/peercred_other.go`) — the caller is unprivileged. The authorization table is in
§12.2.4 (`authorize`, `client/daemon/socket.go:44-106`). The gate socket does no credential check:
whoever can open it gets `gate`.

**Interop note:** v0.2.1 had no per-op authorization: every op was available to anyone who could
open the CLI socket. v0.5.7 refuses root-only ops to group members (`this command needs root (run
it with sudo)`), so scripts that ran `logout`, enrolling `up`, `cert issue`, `ssh server on|off`
or `update` (installing) as a `subspace`/`admin` group member must now use root.

zeropoint's service user SHOULD be in the gate socket's group (`zeropoint`) and needs no access to
the CLI socket; a v0.2.x zeropoint, which only knows the CLI socket, keeps working through it as
long as its user stays in the `subspace` group (11 §9).

### 12.2.2 Framing

- One request per connection. The client connects, writes **one JSON object** (Go
  `json.Encoder` writes it followed by `\n`), and reads **one JSON object** back. The daemon
  then closes the connection.
- The daemon decodes with `json.NewDecoder` (unknown fields are ignored; no
  `DisallowUnknownFields`). It does not need the trailing newline: the object ends at its
  closing brace. A replacement daemon MUST accept a request without a trailing newline and MUST
  NOT require the client to half-close.
- The response is written with `json.Encoder` (one line + `\n`).
- If the request is not valid JSON, the daemon closes the connection **without** a response.
- A well-formed request that the caller may not run gets a response with only the zero
  `status` and the `error` text (§12.2.4); the op is not run.
- Deadlines: the daemon sets a 30 s deadline on each connection, extended to 6 minutes
  (`LongCallTimeout`) when `cmd` is `release` and the caller is authorized (`socket.go:135-152`,
  `211-212`). The v0.5.7 CLI uses a 2 s connect timeout and a 30 s (6 min for `release`) call
  timeout (`socket.go:214-236`).
- Connect failures, as the v0.5.7 CLI reports them (informative text; **changed in v0.5.4**,
  `socket.go:203-209,219-227`). The CLI now tells a socket it may not open from a daemon that
  is not there:
  - the connect fails with a permission error (Go `errors.Is(err, os.ErrPermission)`: `EACCES`
    or `EPERM`, which is what a user gets who is neither root nor in the socket's group,
    §12.2.1):

    `no permission to talk to the subspace daemon: run this with sudo, or add your user to the subspace group`

    On macOS the last words are `the admin group`. The group name is not read from the
    socket: it is the name the daemon gives the CLI socket's group on the operating system
    the CLI was built for (`cliGroup`: `admin` on macOS, `subspace` everywhere else,
    `client/daemon/daemon.go:147-153`), put into the message when the CLI starts. The same
    name appears whichever `--socket` is used and whether or not that group exists.
  - any other connect failure (no socket file, nothing listening on it, timeout):

    `cannot reach the subspace daemon (is it running?)`

  Like every CLI error they are printed as `subspace: <text>` on stderr with exit status 1
  (§12.0); `doctor` prints either as its `daemon` check, `  FAIL  <text>`. Up to v0.5.3 every
  connect failure, permission included, gave
  `cannot reach the subspace daemon (is it running? are you in the subspace group?)`, on
  macOS too.
- Requests on separate connections are served concurrently.

### 12.2.3 Request object

`socket.go:16-28`

| JSON name | Type | omitempty | Meaning |
|---|---|---|---|
| `cmd` | string | no | Op name (§12.2.4). |
| `server` | string | yes | `up`: coordinator URL. |
| `ca_file` | string | yes | `up`: extra CA PEM file path. |
| `tranche` | string | yes | `up`: tranche name. |
| `name` | string | yes | `up`: node name; `cert`: service label; `release`: `"check"` or empty; `sshserver`: `on`/`off`/`status`/empty. |
| `fingerprint` | string | yes | **New in v0.5.7.** `up`: the coordinator fingerprint to insist on when this call starts an enrollment (`subspace up --fingerprint`; §12.1.3, 02 §3.7). Any spelling of the 32 hex digits. Ignored by every other op, and by `up` when the node is enrolled or an enrollment is pending. |
| `ssh` | object (`SSHCertRequest`) | yes | `sshcert` only. Fields `target`, `principal`, `public_key`, `approval` (omitempty); see 09. |
| `key` | string | yes | `sshhost`: the sshd public key as an authorized_keys line. |

### 12.2.4 Response object and ops

`socket.go:30-42`

| JSON name | Type | omitempty | Meaning |
|---|---|---|---|
| `status` | object (`Status`, §12.2.5) | **no** (always present; a zero `Status` for ops that don't fill it) | Daemon state after the op. |
| `error` | string | yes | Error text; empty/absent on success. |
| `cert_pem` | `[]byte` → base64 (std, padded) | yes | `root`: root CA PEM; `cert`: chain PEM. |
| `key_pem` | `[]byte` → base64 | yes | `cert`: PKCS#8 private key PEM. |
| `name` | string | yes | `root`: root CA subject CN; `cert`: the issued FQDN. |
| `ssh` | object (`SSHCertResponse`, 09) | yes | `sshcert`. |
| `ssh_host` | object (`SSHHostResponse`, 09) | yes | `sshhost`. |
| `gate` | object (`GateConfig`, 11) | yes | `gate`. |
| `release` | object (`ReleaseInfo`, §12.2.6) | yes | `release`. |

Errors are always in-band: the daemon answers every well-formed request with a response
object, and any failure is a non-empty `error` (sometimes alongside a `status`). On the CLI
socket an unknown `cmd` gets `{"status":{…zero…},"error":"unknown command"}`; on the gate socket
every `cmd` other than `gate` gets `{"status":{…zero…},"error":"this socket only answers gate"}`.

**Authorization (normative (drop-in), new in v0.3.0).** The "Who" column says which CLI-socket
callers may run the op (`client/daemon/socket.go:44-106`): **any** = anyone who can connect;
**root** = privileged callers only (§12.2.1). A refused caller gets
`{"status":{…zero…},"error":"this command needs root (run it with sudo)"}`. A replacement daemon
MUST NOT allow more to unprivileged callers than this table (letting a group member pick the
coordinator would let them choose the user CA the managed sshd trusts, 09 §1.1), and SHOULD NOT
allow less, or the v0.5.7 CLI loses commands for group members.

| `cmd` | Who | Request fields | Effect | Response fields set | Errors (text) |
|---|---|---|---|---|---|
| `up` | any, if the node is enrolled and `server`, `ca_file`, `tranche` and `name` are all empty (`fingerprint` does not count); otherwise root | `server`, `ca_file`, `tranche`, `name`, `fingerprint` (v0.5.7) | §12.1.3. Returns immediately; enrollment proceeds in the background. | `status` (with `enroll` while waiting) | `already enrolled with <s>; run subspace logout first`; `not enrolled: give --server and --tranche`; enrollment-start errors (HTTP/TLS); **new in v0.5.7:** `the coordinator sent no fingerprint to compare with the approval page: not enrolling`; `the coordinator's fingerprint is <received>, not the expected <F>: not enrolling`. |
| `down` | any | — | Stop tunnel, remove `<state>/flows.json` (v0.5.4), `up=false`, save. | `status` | none |
| `logout` | root | — | Stop tunnel, remove `<state>/flows.json` (v0.5.4), discard enrollment and keys, generate new keys, save. | `status` | none |
| `status` | any | — | — | `status` | none |
| `root` | any | — | — | `cert_pem` (one `CERTIFICATE` PEM block of the pinned root), `name` (its CN) | `not enrolled` |
| `cert` | root | `name` | Generate ECDSA P-256 key; request a service certificate for `<name>` (20 s timeout; 03); check the answer (§12.1.6). | `cert_pem` (chain, leaf first), `key_pem`, `name` (leaf `DNSNames[0]`) | `the tunnel is down (subspace up)`; coordinator errors; `coordinator returned no certificate`; `coordinator returned a bad certificate: …`; `coordinator returned a certificate for another name or key` |
| `sshcert` | any | `ssh` | Forward to the coordinator (20 s timeout; 09). | `ssh` (has `certificate`, or `approve_url`+`approval` when touch is pending) | `missing request`; `the tunnel is down (subspace up)`; coordinator errors |
| `sshhost` | root | `key` | Forward a host-cert request (20 s; 09). | `ssh_host` | `the tunnel is down (subspace up)`; coordinator errors |
| `gate` | any (and the only op on the gate socket) | — | Fetch this gate node's route table (20 s; 11). | `gate` | `the tunnel is down (subspace up)`; coordinator errors (e.g. node not in a gate tranche) |
| `release` | any with `name` = `check`; otherwise root | `name` (`"check"` or empty) | Fetch and verify the signed release; unless `check`, refuse a release older than the daemon, then download this platform's binary into `<state>/update/` and verify it (5 min timeout; 10). | `release` | `the tunnel is down (subspace up)`; `coordinator: …`; verification errors; `release <v> is older than the running <r>; not downgrading` (new in v0.3.0); `release <v> has no build for <os>/<arch>` |
| `reexec` | root | — | After ~200 ms: stop the tunnel (saved `up` unchanged; on the userspace datapath this writes `<state>/flows.json` for the new process, v0.5.4), remove the CLI socket, `execve` its own binary path with the original argv and environment. On exec failure it re-listens on the CLI socket and restarts the tunnel. | (zero `status`) | `the daemon's binary is missing or not executable` |
| `sshserver` | any with `name` = `status` or empty; root for `on`, `off` and any other value | `name` = `on`\|`off`\|`status`\|"" | `on`/`off`: set and persist `ssh_server_off`, poke the sshd manager. | `status` | `ssh server: want on, off or status`; save errors |

Notes:
- `gate` is the op `zeropoint` uses. It sends exactly `{"cmd":"gate"}` and reads only `gate`
  and `error` from the response, treating a missing `gate` as an error
  (`zeropoint/cmd/zeropoint/main.go:72-102`). `zeropoint serve` calls it every 30 s by default,
  on the gate socket unless started with `--socket`.
- `reexec` never runs a path supplied by the caller (`update.go:125-156`). The gate listener
  stays open across a failed exec; after a successful one the new process recreates both
  sockets.
- An op that is not authorized is not run at all; in particular `release` without `check`
  never downloads for an unprivileged caller.
- **Interop note:** an op that doesn't fill `status` still returns `"status"` with Go zero
  values: `{"version":"","enrolled":false,"up":false,"running":false,"ssh_server":{"state":""}}`.
- **New with a v0.5.7 coordinator:** it rate limits every node call per node (03 §3.1),
  including the ones behind `gate` and `release`, which no coordinator limited before. The
  daemon does not retry a refused call; it comes back as the op's `error`:
  `coordinator: too many requests; try again in <n>s (HTTP 429)` for `gate`;
  for `release`, `coordinator: coordinator: too many requests; try again in <n>s (HTTP 429)`
  when the manifest request is refused (the prefix is doubled: `client/daemon/update.go:46-49`
  wraps an error that already carries it) and `coordinator: Too Many Requests (HTTP 429)` when
  the file download is (`client/control/control.go:249-263`). `zeropoint serve` at its default
  30 s refresh, and a `subspace update` now and then (two manifest requests and one download
  each), stay inside the limits.

### 12.2.5 `Status` object

`client/daemon/daemon.go:1091-1135`, filled by `statusLocked` (`daemon.go:1163-1245`). One
field is new in v0.5.7, `coordinator_fingerprint`; no field was removed or changed its type.

| JSON name | Type | Encoding / omit rule | Meaning |
|---|---|---|---|
| `version` | string | always | Daemon version. |
| `enrolled` | bool | always | Enrollment completed. |
| `up` | bool | always | Saved "user wants the tunnel up". |
| `running` | bool | always | A tunnel session exists now. |
| `server` | string | omitempty | Coordinator URL. |
| `coordinator_fingerprint` | string | omitempty | **New in v0.5.7.** The coordinator fingerprint (01 §8.6) computed from the root and coordinator key this node pinned at enrollment, in the canonical form `XXXX-XXXX-…` (eight groups of four upper-case hex digits). Present whenever `enrolled` is true, tunnel up or down; absent otherwise (`daemon.go:1166-1168`). It is the value to pass as `--fingerprint` when enrolling another machine with the same coordinator. |
| `node` | string | omitempty | Node name from the current map. |
| `fqdn` | string | omitempty | Node FQDN (from enrollment / latest certificate). |
| `tranche` | string | omitempty | From the current map. |
| `owner` | string | omitempty | Owner username from the current map. |
| `mesh_ip` | string | omitempty | IPv4 text. **Interop note:** when a map is present but has no address, this is the string `"invalid IP"` (Go zero `netip.Addr.String()`). Since v0.5.7 the map a node applies when it fails closed keeps the node's own entry (§12.2.8), so this is left only for a node that the coordinator rejects (sync 401) before it has held any map; up to v0.5.6 every sync 401 produced it. |
| `mesh_ip6` | string | omitempty | **New in v0.3.3.** The map's IPv6 mesh address (`Self.MeshIP6`) in text form, only when valid (unlike `mesh_ip`, never `"invalid IP"`). |
| `datapath` | string | omitempty | `kernel` or `userspace`. |
| `interface` | string | omitempty | Interface name. |
| `port` | uint16 | omitempty | WireGuard port. |
| `map_version` | uint64 | omitempty | Current map version. |
| `map_lease` | time | omitzero; RFC 3339 nano | Map lease expiry. |
| `quarantined` | bool | omitempty | |
| `cert_expires` | time | omitzero | Node certificate `NotAfter`. Set whenever a certificate is held, even when not running. |
| `key_expires` | time | omitzero | Node key expiry from the map. |
| `dns` | string | omitempty | `<method name> -> <listen addr:port>` when the mesh DNS stub runs. |
| `dns_method` | string | omitempty | DNS hook name (e.g. `/etc/resolv.conf (managed block)`; see 05). |
| `dns_error` | string | omitempty | Why the hook isn't installed. |
| `dns_overwritten` | int | omitempty | Times another program overwrote the DNS config. |
| `dns_all` | bool | omitempty | **v0.5.0**: the stub takes all of the system's queries (04 §14.2). |
| `dns_fallback` | []string | omitempty | **v0.5.0**: the map's `dns_upstreams` (`ip:port`), tried first, when `dns_all`. |
| `dns_own` | []string | omitempty | **v0.5.0**: the system's own resolvers, tried last, when `dns_all`. |
| `ssh_server` | object | **always** | `{state, port?, binary?, cert_until?, error?}`: `state` ∈ `off`, `starting`, `running`, `restarting` (sshd exited, restart pending), `unavailable`, `error` (`client/sshd/sshd.go:72-79`, `client/sshd/sshd.go:120-139`); `port` uint16 omitempty; `binary` omitempty; `cert_until` time omitzero; `error` omitempty. When no session: `state:"off"`. When the server is wanted but not yet reported and the node is not quarantined: `starting`. **v0.5.7:** the managed sshd is never started without the FQDN its principals are bound to (09 §5): with no such name on record (a cached host certificate saved without one) and no usable answer from the coordinator the state is `error` with `error` = `no host name to bind SSH certificates to (the coordinator has not answered yet); not starting sshd`; a host-certificate answer without a valid `fqdn` counts as a failed fetch, `coordinator sent a bad host name "<fqdn>"` (`""` when it is missing), reported as `host certificate: coordinator sent a bad host name "<fqdn>"` (`state:"error"`) or, while sshd keeps running on its current certificate, as `host certificate renewal (still serving the current one): coordinator sent a bad host name "<fqdn>"` (`state:"running"`) (`client/sshd/sshd.go:257-294`). Up to v0.5.6 an answer without `fqdn` was accepted and sshd ran matching the plain login. |
| `relays` | array of RelayState | omitempty | `client/relaynet/relaynet.go:857-866`: `name` string, `priority` uint32, `registered` bool, `udp` bool, `rtt` **int64 nanoseconds** (Go `time.Duration`) omitempty, `mapped` string omitempty, `exhausted_until` time omitzero, `error` string omitempty. Sorted by priority then name. **v0.5.7:** a failed or timed-out write to a relay's TLS stream drops the registration at once, so the relay shows `registered:false` with `error` = `write: <error>` until it has registered again (`client/relaynet/relaynet.go:451-470`; 07); up to v0.5.6 a failed write changed nothing here. |
| `mapped` | array of string | omitempty | This node's public `ip:port` mappings as relays see them (userspace datapath only). |
| `nat` | string | omitempty | `endpoint-independent`, `symmetric` or `unknown` (07); userspace datapath only (`client/relaynet/relaynet.go:895-936`). |
| `executable` | string | omitempty | Absolute path of the daemon binary (trailing ` (deleted)` stripped). Used by `update`. |
| `peers` | array of PeerInfo | omitempty | Below. |
| `enroll` | object | omitempty | While enrollment waits: `user_code` string, `verification_url` string, `expires_at` time (all always present inside), and `fingerprint` string, omitempty (**new in v0.3.0**: the coordinator fingerprint from `EnrollStartResponse`, `XXXX-XXXX-…` eight groups of four upper-case hex digits, as the coordinator sent it). A v0.5.7 daemon always sets it: it does not start an enrollment without one (§12.1.3). A daemon up to v0.5.6 omitted it when the coordinator sent none (`daemon.go:93-101`). |
| `error` | string | omitempty | Last error (session error overrides the daemon-level one). |

PeerInfo (`daemon.go:1137-1154`):

| JSON name | Type | Rule |
|---|---|---|
| `name`, `fqdn`, `tranche`, `mesh_ip` | string | always |
| `may_open` | bool | always: this node may open connections to the peer |
| `ports` | string | omitempty; comma-joined `tcp/22`, `udp/53-54`, `tcp/*` (`*` = 1-65535) |
| `endpoint` | string | omitempty; `ip:port`, or the literal `relay` when the peer is reached through a relay or loopback forwarder |
| `last_handshake` | time | omitzero |
| `pq_established` | time | omitzero |
| `pq_failed` | bool | omitempty |
| `path` | string | always; `direct`, `punched`, `relay`, `none` |
| `relay` | string | omitempty; relay name for `path:"relay"` |
| `path_why` | string | omitempty |
| `rx_bytes`, `tx_bytes` | uint64 | always |

Example (`status --json`, abbreviated):

```json
{
  "version": "v0.5.7",
  "enrolled": true,
  "up": true,
  "running": true,
  "server": "https://control.example.net",
  "coordinator_fingerprint": "8C13-F220-E951-5865-662F-3C32-1760-6AFF",
  "node": "laptop",
  "fqdn": "laptop.core.mesh.example.net",
  "tranche": "core",
  "owner": "alice",
  "mesh_ip": "10.96.0.5",
  "datapath": "kernel",
  "interface": "subspace0",
  "port": 41820,
  "map_version": 1795165200843,
  "map_lease": "2026-11-20T10:15:00.123456789Z",
  "cert_expires": "2026-11-25T09:00:00Z",
  "key_expires": "2027-05-19T09:00:00Z",
  "dns": "/etc/resolv.conf (managed block) -> 127.77.0.53:53",
  "dns_method": "/etc/resolv.conf (managed block)",
  "ssh_server": { "state": "running", "port": 41822, "binary": "/usr/sbin/sshd", "cert_until": "2026-11-21T09:00:00Z" },
  "relays": [ { "name": "r1", "priority": 10, "registered": true, "udp": true, "rtt": 23000000 } ],
  "executable": "/usr/local/bin/subspace",
  "peers": [
    { "name": "db", "fqdn": "db.cloud.mesh.example.net", "tranche": "cloud", "mesh_ip": "10.97.0.2",
      "may_open": true, "ports": "tcp/22,tcp/5432", "endpoint": "198.51.100.7:41820",
      "last_handshake": "2026-11-20T10:13:59Z", "pq_established": "2026-11-20T10:00:01Z",
      "path": "direct", "rx_bytes": 10240, "tx_bytes": 20480 }
  ]
}
```

### 12.2.6 `ReleaseInfo` object

`client/daemon/update.go:20-26` (unchanged)

| JSON name | Type | Rule | Meaning |
|---|---|---|---|
| `running` | string | always | Daemon version. |
| `offered` | string | always | Version in the coordinator's verified manifest. |
| `signed` | object | omitempty | `{manifest, sig_ed25519, sig_mldsa65}`, each `[]byte` → base64 (`core/release/release.go:45-49`; see 10). |
| `staged` | string | omitempty | Absolute path of the verified staged binary (`<state>/update/subspace-<version>`); absent for `check`. |

The CLI MUST re-verify `signed` and the staged file itself, and compare the verified manifest's
version with the running one; it MUST NOT trust the daemon's verification
(`client/cmd/subspace/update.go:76-105`).

### 12.2.7 Mixed CLI, daemon and zeropoint versions (informative)

The request and response objects only gained fields (`status.mesh_ip6`,
`status.enroll.fingerprint`, and in v0.5.7 the request field `fingerprint` and
`status.coordinator_fingerprint`), so CLIs and daemons of v0.2.x and v0.5.7 understand each
other's JSON. What differs:

- **v0.2.x CLI → v0.5.7 daemon** (e.g. between the binary swap and the re-exec of an update):
  root-only ops fail for group members with `this command needs root (run it with sudo)`; the
  v0.2.x CLI prints the fingerprint nowhere.
- **v0.5.7 CLI → v0.2.x daemon:** every op works for anyone who can connect (no
  authorization); `ping` and `evict-ssh` see no `mesh_ip6`; `subspace ssh` gets certificates
  from whatever coordinator the old daemon uses.
- **zeropoint:** see 11 §9 (the v0.5.7 zeropoint defaults to the gate socket, which a v0.2.x
  daemon doesn't have).
- **v0.5.7 and v0.3.0 – v0.5.6:** framing, ops and authorization are the same, so either CLI
  works with either daemon. The text for a failed connect comes from the CLI (§12.2.2): a CLI
  up to v0.5.3 still prints the one old message against a v0.5.7 daemon. The fingerprint
  handling of v0.5.7 is split between the two, and a mixed pair has only one half:
  - **v0.5.7 CLI → daemon up to v0.5.6** (between the binary swap and the re-exec of an
    update, or a daemon that was not restarted): `subspace up --fingerprint F` sends
    `fingerprint`, the daemon ignores the field it does not know, and the enrollment goes on
    **without the comparison and without a message**. That daemon also still enrolls with a
    coordinator that sends no fingerprint; the v0.5.7 CLI then prints the fingerprint heading
    with an empty value. Its status has no `coordinator_fingerprint`: `--json` omits the field
    and the plain form prints `coordinator <server>, fingerprint ` with nothing after it. A
    script that depends on `--fingerprint` SHOULD first check that `status.version` is v0.5.7
    or later.
  - **CLI up to v0.5.6 → v0.5.7 daemon:** the CLI has no `--fingerprint` (a usage error, exit
    2), so no expected fingerprint reaches the daemon; the daemon still refuses a coordinator
    that sends none, and the CLI prints that refusal like any other error. The CLI's `status`
    shows no fingerprint in any form, `--json` included: it prints the fields it knows.

### 12.2.8 What status shows on a node that has failed closed (v0.5.7; informative)

A v0.5.7 node *fails closed* when the lease of the map it applied runs out (checked every
30 s), when a sync is answered 401, and when the tunnel starts from a cached map whose lease is
already over (§12.1.2). In each case it applies the *closed map* (`closedMap`,
`client/daemon/daemon.go:662-674`): the held map's own-node entry, mesh domain, search
domains, DNS upstreams and mesh ranges, with no peers, inbound rules, DNS records, relays or
tickets, version 0, and as lease the lease that ran out (for a 401: the time of the answer).
What that does to traffic, routes and names is in 03 §6.3, 04 and 05.

The lease check replaces a map only while it lists peers or DNS records
(`client/daemon/daemon.go:879-882`). Every map the coordinator builds lists at least the
node's own name (`server/coord/netmap.go:66`), so that is every map but the closed map itself.
Up to v0.5.6 the condition was peers only, and a map without peers, a quarantined one
included, stayed in place after its lease.

There is no status field that says "failed closed". The state shows as follows (`statusLocked`,
`client/daemon/daemon.go:1163-1245`, reads the closed map like any other):

| Field (§12.2.5) | Value |
|---|---|
| `enrolled`, `up`, `running` | `true`: the tunnel session is still there |
| `server`, `coordinator_fingerprint`, `fqdn`, `cert_expires` | unchanged |
| `node`, `tranche`, `owner`, `mesh_ip`, `mesh_ip6`, `key_expires` | unchanged: the closed map keeps the node's own entry (**changed in v0.5.7**: after a 401, v0.5.6 showed `mesh_ip` as `"invalid IP"` and no `node`, `tranche` or `owner`) |
| `map_version` | 0, so absent from the JSON |
| `map_lease` | in the past: the lease that ran out, or the time of the 401 |
| `quarantined` | absent: the closed map does not carry it. A quarantined node whose lease then runs out, or that is then rejected, stops showing `QUARANTINED` (**changed in v0.5.7** for the lease: v0.5.6 left a quarantined map, which has no peers, in place) |
| `peers`, `relays` | absent |
| `ssh_server` | `state:"starting"` (the managed sshd is stopped while the lease is over, and status reports a wanted but stopped server as `starting`), or `off` if it was turned off |
| `dns`, `dns_method`, `dns_all`, `dns_fallback`, `dns_own` | unchanged: the stub and the system's DNS setup stay, with no records in the mesh domain |
| `error` | see below |

In the text forms: the plain form prints `map v0, lease until <a time in the past>`, `0 peers,
0 with a live session` and `ssh server starting`; the styled form prints `v0`, the lease with
`(expired <d> ago)` in the warning color, `peers none`, and still the "live" mark before the
node's name (§12.1.5).

`error` is not a reliable sign of this state, because applying any map, the closed one
included, clears the session's error (`client/daemon/daemon.go:553-556`):

- *Lease ran out:* the daemon logs `network map lease expired; removing all peers until the
  coordinator answers`. `error` is whatever the sync loop sets at its next failed attempt,
  `sync: <error>` (its retries are at most 60 s apart, plus the request timeout).
- *Sync 401:* the daemon logs `the coordinator rejected this node (revoked or deleted); run
  subspace up again to re-enroll` and sets it as the error, then applies the closed map, which
  clears it again, and the sync loop ends (`client/daemon/daemon.go:460-466`). **Interop
  note:** `status.error` is therefore empty after a 401, in v0.5.7 as in earlier versions; the
  text is only in the daemon's log. An error can appear later from the 30 s maintenance loop,
  `certificate renewal: coordinator: <message> (HTTP 401)`, once the certificate is due for
  renewal. A monitor SHOULD recognize a rejected or expired node by `running` true with
  `map_lease` in the past, not by `error`.
- *Start from an expired cached map:* no message; `error` follows the sync loop.

Recovery: the next map the coordinator sends replaces the closed map (its `issued` is zero,
so any verified map is newer; 03 §6.1). After a 401 the sync loop does not run again until the
tunnel is restarted (`subspace down` then `up`, or a daemon restart; `subspace up` alone does
nothing to a running tunnel, `client/daemon/daemon.go:217-220`), and a node the coordinator no
longer knows needs `subspace logout` and a new enrollment (02 §5.5).

---

## 12.3 `hyperspace` (coordinator)

Source: `server/cmd/hyperspace/main.go`, `server/hostctl/*.go`. All of this is informative for
interop with clients and relays (they never see the coordinator's CLI), but a from-scratch
coordinator that wants to be operated the same way should follow it; the semantic effects of the
host commands are specified in 13. v0.5.7 changes nothing in this section: neither file set
differs from v0.5.6, and there is still no command that prints the coordinator fingerprint
(the approval page shows it, 02 §5.1).

### 12.3.1 Top-level commands

| Command | Purpose |
|---|---|
| `init` | Create the store, PKI, KEK and first admin (13 §13.4). |
| `serve` | Run the control server. |
| `restore <file>` | Restore an encrypted backup into an empty store directory. |
| `install` | (root) Install binary, service user, units, backup timer. |
| `version` | Print `hyperspace <version>`. |
| `-h`, `--help`, `help` | Usage, exit 2. |
| anything else | A host command (§12.3.6), or usage + exit 2 if unknown. |

Defaults: store directory `/var/lib/hyperspace`; host `.env` file `/etc/hyperspace/.env`
(`main.go:40-45`).

### 12.3.2 `hyperspace init`

`main.go:107-207`

| Flag | Default | Meaning |
|---|---|---|
| `-data DIR` | `/var/lib/hyperspace` | Store directory. |
| `-env FILE` | `/etc/hyperspace/.env` | Host `.env`. |
| `-control-host H` | compiled-in reference-deployment host name | `control_host`. Operators SHOULD always pass it. |
| `-rp-id R` | = control host | `webauthn_rp_id`. |
| `-mesh-domain D` | compiled-in reference-deployment name | `mesh_domain`. |
| `-mesh-cidr C` | **required** | One IPv4 prefix and optionally one IPv6 ULA prefix, comma-separated. |
| `-gate-domain G` | compiled-in reference-deployment name | `gate_domain`. |
| `-admin USER` | **required** | First admin's username. |
| `-link-ttl D` | `24h` | Lifetime of the admin's registration link (max 7 days, 13 §13.4). |
| `-chown USER` | "" | When run as root, chown the store tree and the KEK file to this user. |

Output (informative): `Initialized <dir>: …`; if a KEK was created, the escrow hint naming the
KEK path; a hint listing example `tranche add` commands; and
`Register <admin>'s security key (valid until <RFC3339>, works once, needs `hyperspace serve`
running):` followed by the link on its own indented line.

### 12.3.3 `hyperspace serve`

`main.go:247-413`

| Flag | Default | Meaning |
|---|---|---|
| `-data DIR` | `/var/lib/hyperspace` | |
| `-env FILE` | `/etc/hyperspace/.env` | |
| `-listen ADDR` | `:443` | HTTPS listener. |
| `-http-listen ADDR` | `:80` | ACME HTTP-01 + redirect listener (only when using ACME); empty disables. |
| `-tls-cert FILE`, `-tls-key FILE` | "" | Static certificate for `control_host`; if either is set, ACME is not used and no HTTP listener runs. |
| `-acme-directory URL` | Let's Encrypt v2 production directory | |
| `-acme-email ADDR` | "" | ACME account contact (`mailto:`). |
| `-dev ADDR` | "" | Development: plain HTTP on a loopback `addr:port`, RP ID `localhost`, origin `http://localhost:<port>`; the node API is unusable (needs TLS). Non-loopback addresses are refused. |
| `-node-api-mesh-only` | false | **New in v0.3.0.** Refuse node and relay API requests (everything but enrollment) whose TLS SNI is not the coordinator's mesh name `hyperspace.<mesh_domain>`, with 421 `{"error":"the node API is served only under the mesh certificate (<name>); update this client"}` (`server/coord/meshtls.go:98-109`). Pre-v0.3.0 clients and relays send `control_host` as SNI, so turn it on only when none remain (03). |

Outside `-dev`, `serve` also makes sure the coordinator's mesh TLS certificate exists and serves
it next to the public one, chosen by SNI (`main.go:335-372`; see 01, 03).

Logs to stderr (Go `slog` text). Exits on SIGINT/SIGTERM with a 10 s graceful shutdown. See 13
§13.8 for TLS/ACME behaviour and §13.9 for what runs in the background.

> Note: docs/spec.md §0 says `.env` is re-read on `SIGHUP`. v0.5.7 installs no SIGHUP handler,
> so SIGHUP terminates the process (Go default) and systemd restarts it (`Restart=always`),
> which re-reads `.env` at startup.

### 12.3.4 `hyperspace restore`

`main.go:469-513`. `hyperspace restore <file> [-data DIR] [-env FILE]` (file first or after
flags). Loads the KEK from `.env`, decrypts the backup, writes it as the snapshot of an empty or
absent store directory, then opens the store and unseals the keys to prove the KEK fits. Prints
the restored sequence number and root CA name. It does not chown anything; run as the service
user or fix ownership afterwards. Format in 13 §13.3.4.

### 12.3.5 `hyperspace install`

`main.go:515-611`. Root only. Copies itself to `/usr/local/bin/hyperspace` (via `.new` +
rename, 0755); `useradd --system --home-dir /var/lib/hyperspace --shell /sbin/nologin
hyperspace` if absent; `install -d -o hyperspace -g hyperspace -m 0700 /var/lib/hyperspace`;
`install -d -o root -g hyperspace -m 0750 /etc/hyperspace`; writes three units (§12.6.3) with
mode 0644; `systemctl daemon-reload`. It does not enable or start them.

### 12.3.6 Host commands and the local control socket

`main.go:417-467`, `server/hostctl/hostctl.go`.

Parsing: the command name is one word, or two words if the two-word name is known
(`node list`). Anywhere in the remaining arguments, `-data`/`--data` and `-env`/`--env` (with
a separate value or `=value`) are removed and used locally; everything else is passed to the
command. For `policy set <file>` with exactly one argument, the CLI reads the file and sends
its *content* instead of the path.

Transport: the CLI first tries the running server's control socket `<data>/control.sock`; if
it cannot connect (2 s), it opens the store directly and runs the command in-process (only one
process may hold the store lock). The output text is printed to stdout; if the response has an
error, `hyperspace: <error>` goes to stderr and the exit status is 1.

Control socket (informative; internal to `hyperspace`):

- Path `<data>/control.sock`, mode `0600` inside the `0700` store directory (only the service
  user and root can connect). A stale file is removed at start.
- One request per connection; request and response are single JSON objects; 60 s deadline.
- Request: `{"cmd": "node quarantine", "args": ["web1"], "caller": "root@host"}` (`cmd`
  string, `args` array of strings, `caller` string = `<username>@<hostname>`, or `uid<N>@<hostname>` when the user can't be looked up).
- Response: `{"output": "...", "error": "..."}` (both omitempty). An undecodable request gets
  `{"error":"bad request"}`.

Command argument parsing (`hostctl.go:77-106`): flags use Go `flag` with `ContinueOnError`;
positional arguments may appear before, between or after flags. A flag error returns
`<err>\nusage: hyperspace <cmd> <usage>`. Wrong positional counts return `usage: …`.

| Command | Usage |
|---|---|
| `status` | |
| `user add` | `<username> [-admin] [-display NAME] [-ttl 1h]` |
| `user register-link` | `<username> [-ttl 1h]` |
| `user list` | |
| `user tranches` | `<username> [+tranche\|-tranche ...]` |
| `user suspend`, `user resume` | `<username>` |
| `recover` | `<admin-username> [-ttl 1h]` |
| `tranche add` | `<name> -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]` |
| `tranche list` | |
| `node list` | |
| `node quarantine`, `node release`, `node disable`, `node enable`, `node delete` | `<node>` |
| `node rename` | `<node> <new-name>` |
| `node transfer` | `<node> <username>` |
| `node demote` | `<node> <tranche>` |
| `pinhole add` | `<from-node\|tranche:NAME> <to-node> <ports> -reason TEXT [-expires 30d]` |
| `pinhole list` | |
| `pinhole revoke` | `<id-prefix>` |
| `policy show` | |
| `policy set` | `<file.json>` |
| `policy test` | `<from-node> <to-node> <tcp/PORT\|udp/PORT>` |
| `audit` | `[-n 30] [-user NAME]` |
| `ca status` | |
| `ca rotate` | |
| `route add` | `<label> -to NODE:PORT [-https] -access public\|user\|mesh [-users a,b] [-groups g] -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate 10/s] [-jail 20/10m] [-review 180d] [-gate-node NODE]` |
| `route list` | |
| `route disable`, `route enable`, `route delete` | `<label>` |
| `route renew` | `<label>` |
| `release list` | |
| `release publish` | `<dir>` |
| `release offer` | `<version>` |
| `backup` | `[-dir DIR]` |
| `relay list` | |
| `dns list` | `[-json]` (v0.5.0; 13 §13.6.11; since v0.5.1 a `<name>` below may also be a name outside the mesh domain) |
| `dns get` | `<name> [-json]` |
| `dns set` | `<name> <node\|address>[,...] [-comment TEXT] [-tranches t1,t2\|all]` |
| `dns add`, `dns remove` | `<name> <node\|address>...` |
| `dns comment` | `<name> <text...>` |
| `dns delete` | `<name>` |
| `dns preview` | `<node>` |
| `dns upstream` | `[set <ip[:port]>[,...] [-comment TEXT] \| default \| off]` |
| `relay show` | `<name>` |
| `relay set` | `<name> --priority N [--serves t1,t2\|all] [--endpoint udp:HOST:PORT]... [--endpoint tls:HOST:PORT]...` |
| `relay disable`, `relay enable` | `<name>` |
| `config show` | |
| `config set` | `relay_domain <domain>` |

Semantics are in 13 §13.6 (changes there since v0.2.1, all older than v0.5.6: `node transfer`
and `node demote` revoke the node's certificates at once, `audit` reads the audit journal newest
first, and `ca status` also prints the root's IP name constraints; v0.5.7 changes no host
command). The usages are unchanged from v0.2.1. Table outputs use the
same `tabwriter` settings as the plain form of `subspace peers`.
Output that scripts may rely on (scriptable, informative): `backup` prints exactly the backup
file path and a newline (the backup systemd unit captures it, §12.6.3); `policy show` prints the
named policy as JSON indented two spaces.

> Note: docs/spec.md §5 also lists `config get`, `login`, `user show|delete`, `user key
> list|revoke`, `user list --no-pq`, `group add|members`, `tranche show|edit|delete`,
> `route show|edit|test`, `route add --geo/--deny-anonymizers`, `node show`, `node list
> --tranche/--os`, `policy edit|check`, `ca status|rotate --tranche`, `audit --since`, and
> step-up for mutating commands. v0.5.7 implements none of these; host commands need no key
> touch (host-shell access is the trust root, 13 §13.6).

---

## 12.4 `relay`

Source: `relay/cmd/relay/main.go`, `relay/cmd/relay/install.go`, `relay/state/state.go`.

### 12.4.1 Commands and flags

| Command | Flags (default) |
|---|---|
| `enroll` | `--server URL` (required), `--name NAME` (required, must be a valid DNS label, 13 §13.2.1), `--state DIR` (`$RELAY_STATE` or `/var/lib/relay`), `--ca FILE` (extra PEM CA for the control host's certificate), `--fingerprint F` (**new in v0.5.7**: enroll only with the coordinator that has this fingerprint; any spelling of its 32 hex digits, 02 §3.7) |
| `serve` | `--state DIR` (`$RELAY_STATE` or `/var/lib/relay`), `--udp ADDR` (`$RELAY_UDP` or `:41900`), `--tls ADDR` (`$RELAY_TLS` or `:443`) |
| `status` | `--state DIR` (as above), `--json` |
| `install` | `--bin PATH` (`/usr/local/bin/relay`), `--state DIR` (`/var/lib/relay`; **not** read from `$RELAY_STATE`) |
| `version` | — |

`--server` is used as given (no `https://` prefixing, unlike `subspace up`). The usage text
(`relay/cmd/relay/main.go:46`) does not list `--fingerprint`.

### 12.4.2 Environment variables (normative (drop-in): the unit and env file set them)

`relay/cmd/relay/main.go:85-90, 195-215`. An unset *or empty* variable means the default.
Flags override the variables.

| Variable | Default | Format |
|---|---|---|
| `RELAY_STATE` | `/var/lib/relay` | Directory. |
| `RELAY_UDP` | `:41900` | Go listen address. |
| `RELAY_TLS` | `:443` | Go listen address. |
| `RELAY_DAILY_CAP` | `1GB` | Case-insensitive, trimmed. Optional suffix `TB` (10^12), `GB` (10^9), `MB` (10^6), `KB` (10^3), `B`; integer or decimal number; `0` refuses all relaying. Overflow or negative is an error (`relay/engine/usage.go:18-44`). |
| `RELAY_NODE_SHARE` | `25%` | **New in v0.3.0.** The part of the daily cap one node may use: a percentage (`25%`, `100%`) or a fraction (`0.25`), trimmed; must be > 0 and ≤ 1 (`relay/cmd/relay/main.go:505-518`). Below 1 a per-node limit applies (08). |
| `RELAY_DAY_UTC_OFFSET` | `+09:00` | `Z`, `UTC`, or `±HH`, `±HHMM`, `±HH:MM` with hours ≤ 14 and minutes ≤ 59 (`usage.go:46-74`). The daily cap resets at 00:00 in this fixed offset. |

A malformed cap, share or offset makes `serve` fail with `RELAY_DAILY_CAP: …` /
`RELAY_NODE_SHARE: bad share "<s>" (want e.g. 25% or 0.25)` / `RELAY_DAY_UTC_OFFSET: …`.

### 12.4.3 `relay enroll`

`main.go:92-184`. Refuses if `<state>/identity.json` exists (`already enrolled as <fqdn>
(remove <dir>/identity.json to enroll again)`). Creates the state directory (0700). Generates
an ECDSA P-256 identity key and throwaway X25519 and ML-KEM-768 public keys, and sends
`EnrollStart` with `tranche:"relay"` and `datapath:"relay"` (02, 08), 20 s timeout.

**New in v0.5.7** (`main.go:150-152`; 02 §3.7): before it prints anything it checks the
fingerprint in the coordinator's answer and fails (as `relay: <text>`, exit 1) with

- `the coordinator sent no fingerprint to compare with the approval page: not enrolling` when
  there is none (up to v0.5.6 it went on without showing or checking one), or
- `the coordinator's fingerprint is <received>, not the expected <F>: not enrolling` when
  `--fingerprint F` was given and the coordinator's is another one.

Otherwise it prints:

```
To approve relay "<name>", open

    <verification_url>

and enter the code  <user_code>  (expires 3:04PM).
Waiting for approval...
The approval page must show the same coordinator fingerprint:  <fingerprint>
```

(the last line new in v0.3.0; since v0.5.7 always printed, before only when the coordinator
sent a fingerprint), then polls until approval or expiry (SIGINT/SIGTERM abort). On success it
checks the returned root and coordinator key against the fingerprint shown (`enrollment:
coordinator fingerprint changed during enrollment …: not pinning` on a mismatch), validates
the returned chain and root, writes `identity.json`, and prints `Enrolled as <fqdn> (node <id>).
State in <dir>.` and a hint to run `hyperspace relay set`.

### 12.4.4 `relay serve`

`main.go:186-422`. Loads `identity.json` (error `not enrolled: run relay enroll --state <dir>
first` if missing), `usage.json` and `config.json` (both optional). Listens on UDP and TCP;
either listener failing stops the relay. Since v0.3.0 it talks to the coordinator under its mesh
TLS name, trusting only the root pinned at enrollment (`--ca` is used only by `enroll`; 08).
Background work: coordinator sync (long poll, 08),
certificate renewal checked hourly and done when under 3 days remain (also on a 409 from sync),
and `status.json` rewritten every 5 s and at shutdown. Logs to stderr. SIGINT/SIGTERM stop it.

**Changed in v0.5.7** (`main.go:287-312,331-337`, `relay/coordclient/coordclient.go:43-55`):
after each successful renewal the relay makes its further coordinator requests on new
connections, opened with the new certificate, and a sync answered 401 is repeated once on a
new connection before it counts as failed. Nothing about this shows on the command line or in
the files of §12.5.2 except by its absence: a relay up to v0.5.6 kept the connection it had
opened with the certificate it started with, and from the first renewal after each start on
(a renewal comes due about 4 days after the previous one) `status.json` showed
`last_sync_error` = `coordinator: node certificate revoked or node deleted (HTTP 401)` and
`relay status` printed `coordinator:   FAILING (last ok …): …` until the process was
restarted (01 §5.1, 08 §4.6). On an older relay that line calls for a restart; on v0.5.7 it
means the coordinator really rejects the relay's certificate.

### 12.4.5 `relay status`

`main.go:424-491`. Reads only `<state>/status.json` (error `no status in <dir> (relay serve
has not run)`).

- `--json`: prints `status.json`'s object re-encoded with two-space indentation
  (scriptable; fields in §12.5.2).
- Text (informative), then a blank line and four **scriptable** lines in Prometheus text style:

```
relay_egress_bytes_today <n>
relay_egress_cap_bytes <n>
relay_cap_reached_total <n>
relay_registrations <n>
```

The text marks the relay `NOT RUNNING? status is stale` when `written` is more than 30 s old.

### 12.4.6 `relay install`

`install.go:92-162`. Linux + root only. Requires an existing user `relay` (it doesn't create
one; the error message gives the `useradd` line). Copies the binary to `--bin` (via `.new` +
rename, 0755) unless already there; creates `/etc/relay` (0755) and writes
`/etc/relay/relay.env` (0644, §12.6.4) **only if absent**; ensures the state directory (0700)
and chowns its whole tree to `relay`; writes `/etc/systemd/system/relay.service` (0644);
`systemctl daemon-reload` and `enable relay.service`. If not yet enrolled it prints the enroll
command (`sudo -u relay <bin> enroll --state <dir> --server https://CONTROL_HOST --name NAME`)
and stops; otherwise `systemctl restart relay.service`.

---

## 12.5 State directories and files

### 12.5.1 `subspace` state directory (normative (data-compat))

Directory: `/var/lib/subspace` (Linux; systemd creates it 0700 via `StateDirectory`), or
`/var/db/subspace` (macOS); created 0700 by the daemon on first save.

| Path | Mode | Writer | Content |
|---|---|---|---|
| `state.json` | 0600 | daemon | The node state (below). Written atomically: `state.json.tmp` then rename (no fsync) (`client/state/state.go:110-124`). JSON indented with **one space**. |
| `state.json.tmp` | 0600 | daemon | Transient. |
| `sshd/` | 0700 | managed sshd (09) | `ssh_host_ed25519_key` (0600, OpenSSH private key, comment `subspace-managed-sshd`), `ssh_host_ed25519_key.pub` (0644), `ssh_host_ed25519_key-cert.pub` (0644), `user_ca.pub` (0644), `fqdn` (0644, the binding FQDN from the host-certificate response + `\n`, empty line if none; new in v0.3.0), `tranche` (0644, tranche name + `\n`), `sshd_config` (0600), each written via `<name>.tmp` + rename; `sshd.pid` (written by sshd itself, `PidFile`) (`client/sshd/sshd.go:240-609`). **v0.5.7:** the daemon no longer writes an empty `fqdn` (it refuses a host-certificate response without a valid one). A missing, empty or invalid `fqdn` file (state from an older client or coordinator) forces a new host certificate as before, and until the coordinator has answered with one the managed sshd is not started on the cached certificate (`ssh_server.error`, §12.2.5); up to v0.5.6 it started, matching the plain login. |
| `update/subspace-<version>` | 0700 (dir 0700) | daemon (`release` op) | Staged, verified release binary; `.part` while downloading (`client/daemon/update.go:64-97`). |
| `flows.json` | 0600 | daemon (userspace datapath; new in v0.5.4) | *Informative; not needed to take over a node.* The packet filter's flow table, `{"at":…,"flows":[…]}`: written (one `os.WriteFile`, not atomic) whenever a userspace tunnel stops; read once and deleted at the next userspace tunnel start, and ignored if `at` is more than 2 minutes old or in the future; removed by `down` and `logout`. Format, checks and what a restored flow may pass: 04 §13.4 (`client/daemon/daemon.go:213-215`, `client/datapath/userspace.go:51-59,146-156`). A replacement need not use it and may delete it; one that does use it MUST apply the rules of 04 §13.1 to what it restores. |
| `macos-dns.json` | 0600 | daemon (macOS, while it takes all queries; v0.5.0) | `{"services": {"<network service>": ["<server>", ...]}}`: each service's DNS servers before the takeover (empty: none set); restored and removed on down and by crash recovery (`client/oshook/darwin_dns.go`; 04 §14.2). |
| `resolv.conf.orig` | 0644 | daemon (Linux direct DNS method only) | Copy of `/etc/resolv.conf` before the managed block was written; removed when restored (`client/oshook/oshook.go:169-179, 298-375`; see 05). |

`state.json` fields (`client/state/state.go:33-57`). Unknown fields are ignored on load.

| JSON name | Type / encoding | omit | Meaning |
|---|---|---|---|
| `server` | string | no | Coordinator URL `https://control_host`. |
| `ca_file` | string | omitempty | Extra CA file path given to `up --ca`. |
| `tranche` | string | omitempty | Tranche requested at enrollment. |
| `name` | string | omitempty | Name requested at enrollment. |
| `enrolled` | bool | no | |
| `up` | bool | no | User wants the tunnel up (restored at daemon start). |
| `ssh_server_off` | bool | omitempty | Managed sshd turned off. |
| `wg_private` | `[]byte` → base64 | no | 32-byte X25519 WireGuard private key. |
| `mlkem_seed` | `[]byte` → base64 | no | ML-KEM-768 seed of the PQ static key (06). |
| `identity_key` | `[]byte` → base64 | no | PKCS#8 DER ECDSA P-256 identity key (node certificate key). |
| `node_id` | string | omitempty | |
| `fqdn` | string | omitempty | Updated from `DNSNames[0]` of each renewed certificate. |
| `cert_chain` | array of `[]byte` → base64 | omitempty | DER chain, leaf first. |
| `root_ca` | `[]byte` → base64 | omitempty | DER mesh root pinned at enrollment. |
| `coordinator_key` | `[]byte` → base64 | omitempty | Pinned 32-byte Ed25519 coordinator identity key. |
| `netmap` | object (`SignedNetMap`, 04) | omitempty | Last verified signed map, re-saved after every accepted map. |

A replacement client taking over an enrolled node MUST read these fields with these encodings.
New keys are generated only on first start (no file) and on `logout`; re-enrollment never
reuses key material.

### 12.5.2 `relay` state directory (normative (data-compat))

Directory: `--state`/`$RELAY_STATE`, default `/var/lib/relay`, mode 0700. Every file is written
atomically: temporary `.<name>.<random>` (mode 0600), write, fsync, rename, fsync of the
directory. JSON is indented with **two spaces** and ends with `\n` (`relay/state/state.go:162-198`).

`identity.json` (written by `enroll`, rewritten on certificate renewal):

| JSON name | Type | omit | Meaning |
|---|---|---|---|
| `server` | string | no | Coordinator URL. |
| `ca_file` | string | omitempty | Extra CA file. |
| `name` | string | no | Relay name. |
| `node_id` | string | no | |
| `fqdn` | string | no | `<name>.relay.<mesh_domain>`; updated from renewed certs. |
| `identity_key` | base64 | no | PKCS#8 DER ECDSA P-256. |
| `cert_chain` | array of base64 | no | DER leaf, intermediate. |
| `root_ca` | base64 | no | DER mesh root, pinned at enrollment. |
| `coordinator_key` | base64 | no | Ed25519 coordinator key. |
| `enrolled_at` | time | no | UTC. |

`usage.json` (the daily egress meter; written by the engine):

| JSON name | Type | Meaning |
|---|---|---|
| `day` | string | `YYYY-MM-DD` in `RELAY_DAY_UTC_OFFSET`. |
| `bytes` | uint64 | Egress bytes counted today. |
| `cap_reached_total` | uint64 | Times the cap was reached, ever. |

`config.json` (last coordinator configuration, so the relay keeps serving across restarts
while the coordinator is unreachable; 08):

| JSON name | Type | omit | Meaning |
|---|---|---|---|
| `ticket_key` | base64 | omitempty | Ed25519 ticket-verification key. |
| `ticket_key_since` | time | omitzero | When this key was first seen. |
| `denylist` | array of base64 | omitempty | WireGuard public keys refused. |
| `revoked_serials` | array of string | omitempty | **New in v0.3.0.** Hex serials of node certificates refused at registration (08). |
| `enabled` | bool | no | Relaying enabled by the coordinator. |
| `synced_at` | time | omitzero | |

`status.json` (written by `serve`; read by `relay status`; scriptable):

| JSON name | Type | omit |
|---|---|---|
| `written` | time | no |
| `version`, `name`, `fqdn`, `udp`, `tls`, `day` | string | no |
| `relay_egress_bytes_today`, `relay_egress_cap_bytes`, `relay_cap_reached_total` | uint64 | no |
| `enabled`, `ticket_key_known` | bool | no |
| `ticket_key_since` | time | omitzero |
| `denylisted` | int | no |
| `last_sync_attempt`, `last_sync_ok` | time | omitzero |
| `last_sync_error` | string | omitempty |
| `cert_not_after` | time | omitzero |
| `registrations` | array (`null` when none) of `{node_id, key (WireGuard public key, base64), udp (omitempty), last_seen (omitzero), expires}` | no |

### 12.5.3 `hyperspace` store directory (informative here; formats in 13 §13.3)

`/var/lib/hyperspace` (0700, owned by the service user):

| Path | Mode | Content |
|---|---|---|
| `lock` | 0600 | `flock` exclusive lock; held by whichever process has the store open. |
| `snapshot` | (`CreateTemp` 0600) | Framed full-state snapshot (13 §13.3). |
| `log` | 0600 | Framed commit log since the snapshot. |
| `journal` | 0600 | **New in v0.3.0.** Current segment of the journal tables (audit log, SSH issuance log), framed like the log; rotated at 16 MiB (`server/store/journal.go:19-38`; 13). |
| `journal.NNNNNN` | 0600 | Rotated journal segments (six-digit, growing numbers); the newest 16 are kept. `journal.000000` holds audit rows moved out of a pre-v0.3.0 snapshot on first open. |
| `.tmp-*` | | Interrupted atomic writes; deleted at open. |
| `control.sock` | 0600 | Host-command socket while `serve` runs (§12.3.6). |
| `backups/` | 0700 | `hyperspace-<YYYYMMDDTHHMMSSZ>-seq<N>.ssbk`, 0600. |
| `releases/` | 0755/0644 | `<version>/manifest.json`, signatures, `<os>-<arch>/<name>`; `current` (version + `\n`) (10). |
| `acme/` | 0700 | `acme-account.key` (PKCS#8 PEM), `<control_host lowercased>.pem` (key PEM + chain PEM), 0600 (13 §13.8). |

KEK file: `$HYPERSPACE_KEK_FILE` (default `/etc/hyperspace/kek`), 64 hex characters + `\n`,
mode 0400, owned by the service user (13 §13.7).

---

## 12.6 Service definitions

### 12.6.1 `subspace` systemd unit (normative (drop-in) for path and name; content informative)

Path `/etc/systemd/system/subspace.service`, unit name `subspace`. Exact content
(`client/cmd/subspace/install.go:20-44`, unchanged from v0.2.1); `install --refresh-unit` compares the file
byte-for-byte against this text:

```ini
[Unit]
Description=subspace mesh VPN daemon
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/subspace daemon
Restart=always
RestartSec=2
# Drop to the capabilities the datapath needs once running as root.
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
LimitCORE=0
ProtectHome=true
ProtectSystem=full
# systemd creates /var/lib/subspace (0700) before start.
StateDirectory=subspace
StateDirectoryMode=0700
# /etc/resolv.conf: the direct DNS method (hosts without systemd-resolved);
# "-" because it may not exist.
ReadWritePaths=/run /var/run -/etc/resolv.conf

[Install]
WantedBy=multi-user.target
```

The Linux CLI group is `subspace` (created by `install`). Membership lets a user connect to the
CLI socket and run the ops marked "any" in §12.2.4; the others need root. The gate socket's group
(`zeropoint`) is not created by `install`.

### 12.6.2 `subspace` launchd plist (macOS)

Path `/Library/LaunchDaemons/dev.teammirae.subspace.plist`, label `dev.teammirae.subspace`
(`install.go:46-58`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.teammirae.subspace</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/subspace</string><string>daemon</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/subspace.log</string>
  <key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
</dict>
</plist>
```

On macOS the socket group is `admin`, so administrator accounts can use the day-to-day CLI
commands without sudo; root-only ops (§12.2.4) still need sudo.

### 12.6.3 `hyperspace` units (informative)

`server/cmd/hyperspace/main.go:515-559`. `/etc/systemd/system/hyperspace.service`:

```ini
[Unit]
Description=hyperspace (subspace coordinator)
After=network-online.target
Wants=network-online.target

[Service]
User=hyperspace
Group=hyperspace
ExecStart=/usr/local/bin/hyperspace serve -data /var/lib/hyperspace -env /etc/hyperspace/.env
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitCORE=0
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/hyperspace
ReadOnlyPaths=/etc/hyperspace

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/hyperspace-backup.service`:

```ini
[Unit]
Description=hyperspace encrypted backup (upload is configured in /etc/hyperspace/backup-upload)

[Service]
Type=oneshot
User=hyperspace
ExecStart=/bin/sh -c 'f=$(/usr/local/bin/hyperspace backup -data /var/lib/hyperspace -env /etc/hyperspace/.env) && echo "backup: $f" && if [ -x /etc/hyperspace/backup-upload ]; then /etc/hyperspace/backup-upload "$f"; fi'
```

`/etc/systemd/system/hyperspace-backup.timer`:

```ini
[Unit]
Description=daily hyperspace backup

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

`/etc/hyperspace/backup-upload` is an operator-supplied executable hook, called with the
backup path as its only argument (e.g. an S3 upload). `hyperspace` never writes it.

### 12.6.4 `relay` unit and env file (informative)

`relay/cmd/relay/install.go:27-90`. `/etc/systemd/system/relay.service`, with `<bin>` and
`<dir>` from the `install` flags:

```ini
# Installed by "relay install" (docs/relay.md).
[Unit]
Description=subspace relay
Documentation=https://github.com/team-mirae/subspace/blob/main/docs/relay.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=relay
Group=relay
EnvironmentFile=-/etc/relay/relay.env
Environment=RELAY_STATE=<dir>
ExecStart=<bin> serve
Restart=always
RestartSec=2
TimeoutStopSec=20
UMask=0077
LimitNOFILE=65536
LimitCORE=0

NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ReadWritePaths=<dir>
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
```

`/etc/relay/relay.env` (written only when absent; v0.5.7 writes no `RELAY_NODE_SHARE`, so the
default 25 % applies):

```sh
# relay serve settings (docs/relay.md). Restart after editing:
#   systemctl restart relay
# Daily egress cap (1GB = 10^9 bytes; 0 refuses all relaying).
RELAY_DAILY_CAP=1GB
# The cap day's fixed UTC offset (the counter resets at 00:00 here).
RELAY_DAY_UTC_OFFSET=+09:00
RELAY_UDP=:41900
RELAY_TLS=:443
```

### 12.6.5 Containers (informative)

`deploy/node-container/Dockerfile`: Debian slim, entrypoint `/usr/local/bin/subspace`, command
`daemon -userspace`, volume `/var/lib/subspace`, UDP 41820-41821; run with `--cap-add NET_ADMIN
--device /dev/net/tun`. `deploy/relay-container/Dockerfile`: user `relay` (uid 990), env
`RELAY_STATE=/var/lib/relay`, `RELAY_UDP=:41900`, `RELAY_TLS=:8443`, `RELAY_DAILY_CAP=1GB`,
`RELAY_DAY_UTC_OFFSET=+09:00`, command `serve`, run with `--network host` so the relay sees real
source addresses.

---

## 12.7 Open questions

- The client never fsyncs `state.json` before the rename (`client/state/state.go:110-124`); a
  power loss right after enrollment could leave a truncated file. Whether a replacement should
  fsync is a robustness choice, not an interop one.
- `subspace up` against a v0.5.7 daemon with a pending, unexpired enrollment returns that
  enrollment even if `--server`/`--tranche` now differ; there is no way to cancel it short of
  waiting for expiry or restarting the daemon. The same goes for `--fingerprint` (v0.5.7): a
  second `up` with an expected fingerprint does not check the pending enrollment against it,
  although the daemon holds that enrollment's fingerprint.
- `subspace up --fingerprint F` on an enrolled node ignores `F` (§12.1.3), and a v0.5.7 CLI
  cannot tell whether the daemon it talks to understood the field (§12.2.7). Whether either
  should be an error is not stated upstream.
- The styled `subspace status` does not show the coordinator fingerprint, while the help text
  of `--fingerprint` and docs/spec.md §5 point to `subspace status` as its source (§12.1.5).
- After a sync 401 `status.error` is empty (§12.2.8): the message telling the user to
  re-enroll reaches only the daemon's log. This looks unintended and is older than v0.5.7.
