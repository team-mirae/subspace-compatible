<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 12. Local interfaces: CLIs, daemon control socket, state, services

Release: **v0.6.0** (source commit `3724ec6`, tag `v0.6.0`, branch `main`). Citations are
`path:LINE` relative to commit `3724ec6` (tag `v0.6.0`). Copyright (c) 2026, Mirae Research.

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). No socket op, `Status` field, flag,
unit file, environment variable or field of `state.json` was added, removed or changed, and who may call which op is what it
was (§12.2.4).

- **Client:** `down`, `logout` and `ssh server on|off|unguarded` say so when what they did can't be saved, with the status
  and exit status 1 (§12.1.4, §12.1.9, §12.2.4); `logout` says that the coordinator still lists the node (§12.1.4); an
  update run a second time keeps the binary to go back to (§12.1.10).
- **`master`:** `restore` puts the store together in a directory of its own, and prints more (§12.3.4); `serve` ends the open
  long polls when it stops (§12.3.3).
- **`relay enroll`** waits also while the coordinator is away or asks for patience (§12.4.3).
- **Install scripts** of the reference deployment keep the previous binary on a second run, and look at the KEK before they
  write it (§12.6.3).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4). No socket op, client flag, client unit,
environment variable or field of `state.json` was added, removed or changed, and who may call which op is what it was
(§12.2.4).

- **Client:** a new `Status` field, `exit_serve_warning` (§12.2.5), which `status` and `exit` show (§12.1.5); on
  Linux a node held to an exit stays held while its daemon restarts, for a minute at most (§12.1.2, §12.1.15,
  §12.1.16); `meshtime` counts for one start (§12.5.1); a slash at the end of `--server` does no harm (§12.1.3).
- **`master`:** `node demote` has a flag `-force` (§12.3.6); what `serve` lets a connection do before it has shown who
  it is (§12.3.3); the unit bounds the server's memory (§12.6.3).
- **`midway`, `relay`:** new or changed log lines and one help text; no flag, variable or file (§12.4.4, §12.6.5).

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4). No socket op, `Status` field, flag, unit file,
environment variable or field of `state.json` was added, removed or changed.

- **Client:** a new file in the state directory, `meshtime` (§12.1.2, §12.5.1), for the mesh's time
  ([03 §5.10](03-node-api.md)); two new texts in `warnings` of the `release` op, about the record in
  `release-sequence`, which `subspace update` and `subspace doctor` show (§12.1.8, §12.1.10, §12.2.6); how a
  download is staged and an update installed (§12.1.10, §12.5.1); the options `subspace ssh` gives to
  ssh, what it does with a signal, and its exit status then (§12.1.9).
- **`master`:** numbers of days are at most 36500 (§12.3.6); `-acme-directory` takes only `https` URLs, but for a
  server on the host itself (§12.3.3).

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). No socket op, `Status` field, flag, unit file,
environment variable or state field was added, removed or changed.

- **Client:** the styled form of `subspace status` names the peers left out for changed keys too (§12.1.5); on a
  terminal four commands draw a picture first (§12.1.18).
- **`master`:** `install` prints an `init` command with all the flags `init` requires (§12.3.5).
- **`midway`:** the help text of `-max-header-bytes` (§12.6.5).

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`; README §4). No socket op, daemon
flag, client command, unit file or state field was added or removed.

- **Client:** new `PeerInfo` field `pq_path` (§12.2.5) and `ReleaseInfo` field `delta` (§12.2.6);
  `subspace update` downloads what changed and prints how much that was (§12.1.10); the daemon and the
  relay read `SUBSPACE_UDP_BATCH` from their environment (Linux; §12.1.2, §12.4.2); the daemon hears of a
  change of the guard from the datapath instead of asking every 5 s (§12.1.9); on macOS `state.json` is
  written with a barrier in place of the first full sync, and a failed close keeps the old file
  (§12.5.1). The order in which upstream writes the fields of `state.json` is now given in full, with an
  example (§12.5.1).
- **`master`:** `policy set -moved`, the refusal it lifts and the list of nodes new in the policy, the
  lines about DNS records whose short name a node answers for (§12.3.6), deltas in the release store
  (§12.5.3).
- **`relay`:** `install` stays inside the state directory when it hands it to the relay user (§12.4.6).
- **`midway`:** `serve` has `-max-header-bytes` and `-max-memory`, `-max-conns` defaults to what the
  memory has room for, and the start-up line says both bounds (§12.6.5).

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits). **Client:** new `Status` field `key_changes` and status line `LEFT OUT (keys changed): …` (§12.1.5, §12.2.5); new `ReleaseInfo` field `sequence` (§12.2.6); `subspace update` refuses a manifest older than one the node was offered and prints the release's commit and toolchain (§12.1.10); new state fields `pins` and `exit_node_id`, both forgotten by `logout` (§12.1.4, §12.5.1); the exit choice follows a node id, and `exit_warning` has a new first text (§12.1.15, §12.2.5); `ssh setup-host` checks the coordinator's answer before it writes and `--mesh-only` warns where sshd stays reachable (§12.1.9); on Linux the daemon, `master serve`, `relay serve` and `midway serve` make themselves undumpable (§12.1.2). **Coordinator:** new host command `master fingerprint`; `policy set` reads its file strictly and refuses `ssh_as` on a rule without tcp/22; `config set relay_domain` refuses a domain inside the RP ID (§12.3.6). No flag was added or removed.

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits). No flag, command, socket field or state file changed. The daemon's warning about peers' clocks has a new text and needs two skewed key exchanges in a row ([06 §7.5](06-suite-and-keyx.md); informative).

**Changes since v0.6.0-next in this chapter.** Up to upstream `2b5e305`: `master config set` takes
`gate_domain` as well as `relay_domain` (§12.3.6; 13 §13.6.10); `subspace exit` and every other
name check refuse `midway` and accept `zeropoint` (§12.1.15; 00 §5.2); the old gate's unit in the
tree is `deploy/midway.service` (§12.6.5); help texts say midway where they said zeropoint.
From there to v0.5.16 (the hardening commits between `2b5e305` and v0.5.15 were deployed to
coordinators, relays and gates but released to clients only with v0.5.15):

- **`subspace exit` holds by default** (§12.1.15): a chosen exit keeps the node's internet
  traffic in the tunnel while the exit is unavailable; `--fallback` asks for the earlier
  behaviour. New request field `fallback` (§12.2.3), new `Status` fields `exit_hold`,
  `exit_blocked`, `exit_warning` and `exit_serve_error`, new texts of `exit_error` and of the exit
  line (§12.1.5, §12.2.5), new state field `exit_hold` (§12.5.1). A name is taken only if it can
  be put into effect now; a held choice makes a Linux node use the userspace datapath (§12.1.2);
  `logout` clears the choice.
- **`subspace rename NEW-NAME`** (v0.5.15; §12.1.17) and the socket op `rename` with the
  response fields `old_name` and `renewed` (§12.2.4).
- **`subspace trust install`** checks the root's name constraints before it installs it
  (§12.1.7). `subspace ssh` prints a second approval URL when the first request is gone
  (§12.1.9); the daemon keeps pending SSH approvals per local user (§12.2.4).
- **State:** the managed sshd's cached trust is tied to the enrollment (`sshd/enrollment`) and
  `logout` removes `sshd/`; an exit node notes in `ip-forward` that it turned IPv4 forwarding on
  (§12.5.1), and `service-stopped` and `uninstall` turn it off again (§12.1.11, §12.1.16).
- **`master`:** `init` has no built-in domains (`-control-host`, `-mesh-domain` and
  `-gate-domain` are required) and takes `-hardware-keys` (§12.3.2); `serve` takes
  `-allowed-aaguids-file` and no longer decides by its flags alone whether attested keys are
  required (§12.3.3); new commands `repair` and `key-policy` (§12.3.7, §12.3.8); `config set
  hardware_keys enforce|warn [-force]`, new lines in `status`, `config show`, `user list` and
  under registration links (§12.3.6); `install` writes a sandboxed unit that names two
  hardware-key files, and creates them (§12.3.5, §12.6.3).
- **`relay`:** `RELAY_REQUIRE_BIND_CHECK` and `RELAY_REFUSE_ANY_RELAY_TICKETS` default to
  **true** (§12.4.2, §12.6.4).
- **`midway`:** the reference deployment installs `deploy/midway.service` (§12.6.5).
- v0.5.16 itself (punch calls, 07) changes nothing on a node's own host: no flag, socket field,
  `Status` field or state file; a path found through a call is reported as `punched` (§12.2.5).

§12.2.8 says what a CLI and a daemon on different sides of these changes do with each other.

This document covers everything a component exposes *on its own host*: command lines,
the `subspace` daemon's control socket, state directories and files, environment
variables, and the service units the binaries install. Network protocols are in
03–11. The binaries are `subspace` (node daemon and CLI), `master` (the coordinator; it was
`hyperspace` in ≤ v0.5.14), `relay`, and `midway` (the inbound gate; it was `zeropoint`, 11).

**≤ v0.5.14** below means v0.5.14 and every earlier release: the old network, whose coordinator
was `hyperspace`. The releases of the redesigned network are v0.5.15 to v0.6.0; the contract
v0.6.0-next describes it at an unreleased commit (`fded081`).

v0.5.15 and later have **no compatibility with ≤ v0.5.14**: a node's ≤ v0.5.14 state is discarded on the
first load (§12.5.1) and the node enrolls again; the coordinator's store, paths, service user,
units and environment variables all have new names (§12.3, §12.5.3, §12.6.3). §12.2.7 says what
a ≤ v0.5.14 binary on the same host meets.

## 12.0 Normative scope

Not everything here is needed to interoperate over the network. Each section carries one
of these labels:

| Label | Meaning |
|---|---|
| **Normative (drop-in)** | A replacement for this binary MUST keep it, because another v0.6.0 component or an installed system depends on it. Example: the daemon socket protocol, which `midway` and the `subspace` CLI use. |
| **Normative (data-compat)** | A replacement MUST keep it only if it is to take over existing state (an enrolled node's state directory, a relay's state directory) without re-enrolling. |
| **Informative** | How v0.6.0 does it: UI text, defaults an operator may override, packaging. A replacement MAY differ. |

Rules that apply to all three binaries (informative unless stated):

- Every binary takes a command word first (`os.Args[1]`). Unknown or missing commands print a
  usage text to stderr and exit **2** (`client/cmd/subspace/main.go:32-124`,
  `relay/cmd/relay/main.go:44-88`, `master/cmd/master/main.go:46-101`).
- Subcommand flags use Go's `flag` package with `ExitOnError`: a flag may be written `-x` or
  `--x`, `-x=v` or `-x v`. Parsing stops at the first non-flag argument unless the command does
  its own parsing (noted below). A bad flag prints the flag usage and exits **2**; `-h`/`--help`
  exits **0**.
- A command that fails prints `<binary>: <error text>` on stderr and exits **1**
  (`client/cmd/subspace/main.go:117-136`, `relay/cmd/relay/main.go:84-87`,
  `master/cmd/master/main.go:94-100`). Success exits **0**. Exceptions are noted below
  (`subspace ssh`, `subspace ping`, `subspace doctor`, and `subspace daemon`, which exits **3**
  when another daemon answers on its socket, §12.1.2). `subspace` prints the error text through
  its terminal escaping (§12.1.14), because the text may quote what a server sent.
- `version` (also `--version`) prints `<binary> <version>` and a newline on stdout. The version
  string is set at link time (`core/core.go:10-12`; `dev` when unset). A release build is
  stamped with its tag (`scripts/publish.sh:153,602-618`), so the released `subspace` prints
  `subspace v0.6.0`. A build made without a version argument carries the
  `git describe --tags --always --dirty` string of its commit (`scripts/release.sh:171`,
  `scripts/deploy-next.sh:89`): the tag itself at a tagged commit, otherwise
  `vX.Y.Z-N-g<commit>` (e.g. `v0.6.0-3-g1a2b3c4`), with `-dirty` appended for a modified tree.
  `master`, `relay` and `midway` are built that way by `scripts/deploy-next.sh` and are not part
  of the signed release, which holds `subspace` for darwin/arm64, linux/amd64 and linux/arm64
  (10). Scripts MAY rely on the `<binary> <version>` form.
- Time values in human output are in the local zone, using Go layouts
  `2006-01-02 15:04:05` (`time.DateTime`) and `2006-01-02` (`time.DateOnly`). Durations print
  in Go `Duration.String()` form (`1h2m3s`). Only the outputs marked "scriptable" below are
  stable; all other text is informative.

---

## 12.1 `subspace` (client daemon and CLI)

Source: `client/cmd/subspace/*.go`.

The same binary runs the root daemon (`subspace daemon`) and the CLI. The CLI is a thin client:
apart from `install`, `uninstall`, `service-stopped`, `ssh setup-host`, `trust`, the file swap
in `update`, the system `ping` that `ping` runs and the process scan in `evict-ssh`, every
command is a request on the daemon control socket (§12.2). `logout` and `uninstall` also undo,
as root, what the node made the host trust (§12.1.4). The CLI may run unprivileged when the user
can open the socket (§12.2.1) and the daemon allows the command for a non-root caller (§12.2.4).

### 12.1.1 Command summary (informative)

"Root" says who must run the command: **CLI** means the CLI itself checks the effective uid
before doing anything; **daemon** means the daemon refuses the socket op for a non-root caller
with `this command needs root (run it with sudo)` (§12.2.4).

| Command | Root | Socket ops used |
|---|---|---|
| `up --server URL --tranche NAME [--name NAME] [--ca FILE] [--fingerprint FP]` (enroll) | **yes** (daemon): any of `--server`, `--tranche`, `--name`, `--ca`, or a node not yet enrolled | `up`, `status` |
| `up` (enrolled node, no flags) | no | `up`, `status` |
| `down` | no | `down` |
| `logout` | **yes** (daemon; the host clean-up only when the CLI runs as root) | `root`, `logout` |
| `status [--json]` | no | `status` |
| `peers [--json]` | no | `status` |
| `exit [--fallback] [NODE\|off]` | no | `exit` |
| `rename <new-name>` (v0.5.15) | **yes** (daemon) | `rename` |
| `cert issue <name> [--out DIR]` | **yes** (daemon) | `cert` |
| `trust install\|uninstall` | **yes** (CLI) | `root`; `install` also `status` |
| `doctor` | no (some checks need root) | `status`, `release` (`check`) |
| `ssh [options] [user@]node [ssh options] [--] [command…]` | no | `sshcert`, `status` |
| `ssh server status` | no | `sshserver`, `status` |
| `ssh server on\|off\|unguarded` | **yes** (daemon) | `sshserver`, `status` |
| `ssh setup-host [--host-key PATH] [--mesh-only]` | **yes** (CLI; daemon for `sshhost`) | `sshhost`, `status` |
| `evict-ssh [-n]` | **yes** (CLI) unless `-n` | `status` |
| `ping [ping options] node` | no | `status` |
| `update --check` | no | `release` (`check`) |
| `update [--force] [--timeout D]` | **yes** (CLI; daemon for staging and `reexec`) | `release`, `status`, `reexec` |
| `daemon [--state DIR] [--socket PATH] [--port N] [--userspace\|--kernel] [--gate-socket PATH] [--gate-group NAME] [--log FILE] [--allow-dev-update] [-v]` | **yes** (runs the datapath) | `status` (only to find another daemon, §12.1.2) |
| `install [--accept-writable-bin-dir]` / `uninstall` | **yes** (CLI) | `status` (waiting for the daemon), `root` (`uninstall`) |
| `service-stopped` (hidden; run by the systemd unit) | **yes** (CLI) | `status` (5 s, only to find a running daemon) |
| `dns-watchdog STATE_DIR` (hidden; started by the daemon on macOS) | — | — |
| `version` | no | — |

Every socket-using command accepts `--socket PATH` (default `/var/run/subspace.sock`).
`service-stopped` and `dns-watchdog` are not in the usage text (§12.1.16). There is no `whoami`
command.

> Note: there is no `subspace whoami` and no `uninstall --trust` (earlier design documents had
> both; docs/spec.md §5 no longer lists them): `uninstall` (and `logout`) always remove the root
> `trust install` put in the trust store (§12.1.4). `trust install|uninstall` requires root in
> the CLI before it reads the root.

### 12.1.2 `subspace daemon` (normative (drop-in) for flags used by service units)

`client/cmd/subspace/main.go:138-187`

| Flag | Default | Meaning |
|---|---|---|
| `--state DIR` | `/var/lib/subspace` (Linux), `/var/db/subspace` (macOS) (`client/state/state.go:28-33`) | State directory (§12.5.1). |
| `--socket PATH` | `/var/run/subspace.sock` (`client/daemon/daemon.go:77-78`) | CLI control socket path. |
| `--port N` | `0`, meaning 41820 (`client/datapath/datapath.go:441-442`) | WireGuard UDP port. The PQ exchange uses `N+1` (06 §6.3). |
| `--userspace` | false | Use the userspace datapath even where kernel WireGuard is available. |
| `--kernel` | false | Linux: keep kernel WireGuard even behind NAT. With `--userspace` the daemon exits with `-userspace and -kernel exclude each other`. |
| `--gate-socket PATH` | `/var/run/subspace-gate.sock` (`client/daemon/daemon.go:80-84`) | The socket that answers only `gate` (§12.2.1, 11 §3). Empty disables it. |
| `--gate-group NAME` | **`midway`** (`DefaultGateGroup`, `client/daemon/daemon.go:80-84`; was `zeropoint`) | Group given access (mode 0660) to the gate socket; root only if the group doesn't exist. |
| `-v` | false | Debug logging. |
| `--log FILE` | "" | Log to this file instead of stderr (below). The macOS service passes `-log /var/log/subspace.log` (§12.6.2). |
| `--allow-dev-update` | false | Let `subspace update` replace this build with a release although the build's own version can't be placed among the releases (`dev`, a bare commit); without it such a build refuses to update (§12.1.10, 10). Reported to the CLI as `release.dev_update` (§12.2.6). |

Datapath choice (`client/daemon/daemon.go:1953-1983`, see 05 §8), the first that applies:
`--userspace` → userspace; `--kernel` → kernel; non-Linux → userspace; **Linux with a saved
choice of exit node that holds** (`exit_node` set and `exit_hold` true, §12.5.1; logged as
`internet traffic is held to an exit node (subspace exit), which kernel WireGuard can't do`) →
userspace; **Linux behind NAT** (no local address that is global unicast and not private) →
userspace; otherwise kernel (falling back to userspace when the kernel module is unavailable,
05). Only the userspace datapath can use or be an exit node (§12.1.15, 05 §12). A choice of
exit node that does not hold (`--fallback`, or one saved before `exit_hold` existed) does not
change the datapath.

**Undumpable (Linux, v0.5.18;** `client/cmd/subspace/main.go:73-75`, `core/dumpable_linux.go`**).**
Before anything else `subspace daemon` calls `prctl(PR_SET_DUMPABLE, 0)`: other processes of the
same user can't attach to it or read its memory, and it writes no core file (05 §11.3). A failure
is the line `subspace: warning: memory stays open to same-user processes: <error>` on stderr; the
daemon goes on. `master serve`, `relay serve` and `midway serve` do the same under their own
names. Not a flag, and nothing on other systems.

**Start (normative (drop-in) for the refusal and the exit status).** In this order
(`client/cmd/subspace/main.go:162-186`, `client/daemon/daemon.go:195-260`):

1. `--userspace` with `--kernel` fails (exit 1).
2. **Another daemon** (`CheckNoOtherDaemon`, `client/daemon/socket.go:242-277`): the daemon
   connects to its own `--socket` path and sends `{"cmd":"status"}` with a 5 s deadline
   (`OtherDaemonTimeout`; 2 s to connect). If any JSON response comes back, another daemon is
   running (one started by hand, or the service) and this one does not start: it prints
   `subspace: another subspace daemon (<version>) answers on <socket> (one run by hand, or the
   service); not starting a second one, which would take over its socket and fight it for the
   interface: stop that one first` and exits with status **3**
   (`client/cmd/subspace/main.go:124-136`). ` (<version>)` is left out when the other daemon's
   `status.version` is empty, longer than 64 bytes, or has a character outside
   `0-9a-zA-Z.-+_`. A socket file nobody listens on (a daemon that was killed), a socket this
   process may not open, and a daemon that does not answer within 5 s count as no daemon. The
   check runs before the macOS DNS watchdog starts and again at the top of `Run`, before
   anything touches the system. The systemd unit does not restart a daemon that exited 3
   (`RestartPreventExitStatus=3`, §12.6.1). Through v0.5.13 a second daemon removed the first
   one's socket and listened in its place. A replacement daemon SHOULD make the same check, and
   MUST answer `status` promptly so that a v0.6.0 daemon started beside it sees it.
3. The state is loaded (`client/state/state.go:101-130`): `state.json` if present, fresh keys in
   memory if absent (written on the first save). **A state file whose `kem_key` is empty** (one
   written by ≤ v0.5.14, which had `mlkem_seed` instead) **is reset**: fresh keys, enrollment
   discarded, `server` cleared (§12.5.1). The node is then not enrolled and needs `subspace up
   --server URL --tranche NAME` again. (v0.5.21) The time the last run ended with is read from `meshtime`,
   if that file is there, and the file is removed (v0.5.22; §12.5.1, [03 §5.10](03-node-api.md);
   `client/daemon/daemon.go:203-208`).
4. **macOS only:** the DNS watchdog is started (§12.1.16). If it can't be started the daemon logs
   `no DNS watchdog: if this daemon dies, the system's DNS points at its stub until it is started
   again` and runs without it.
5. `Run`: the other-daemon check again; then whatever an earlier daemon process left of the
   system's DNS configuration is undone (04 §14.2; a failure is only logged); the CLI socket and
   the gate socket are opened (`client/daemon/daemon.go:216-260`; failure to open the gate
   socket is only logged); and, if the saved state is enrolled and `up` is true, the tunnel is
   brought up at once and the cached network map applied if it verifies against the pinned
   coordinator key (`client/daemon/daemon.go:652-677`; with its lease over, or naming KEM keys
   that are not in `kem_keys` (§12.5.1), it is applied in its closed form: this node's address
   and the mesh's ranges and names, no peers; see 04). A saved choice of exit node is in effect
   from the start of the session, with or without a map: a held one keeps internet traffic in
   the tunnel until a map names the exit (`holdExit`, `client/daemon/wiring.go:245-249`;
   §12.1.15, 05 §12).

A tunnel that can't be brought up is tried again after 1 s, then after twice as long each time,
up to 5 minutes; a session that lasted 1 minute, or an `up` by hand, starts the waits over
(`client/daemon/daemon.go:151-158,495-541`). The exception is a stored node certificate that is
not for the node's own identity key: the tunnel is not started and not retried, and
`status.error` is `the node certificate is not for this node's key; run subspace logout, have
the node deleted on the coordinator (master node delete), then run subspace up again`.

The daemon logs Go `slog` text lines to stderr, or to the `--log` file. It runs until SIGINT or
SIGTERM, then takes the tunnel down (interface, routes, DNS hook, filter; the unreachable routes
beneath the mesh ranges stay, 05; on Linux so does, for a minute at most, what holds the node's internet
traffic to a chosen exit, §12.1.15), writes `meshtime` (v0.5.21, §12.5.1; a failure is only logged) and exits 0
(`client/daemon/daemon.go:249-260,543-554`). The systemd unit starts it as `subspace daemon`
with no flags, the launchd plist as `subspace daemon -log /var/log/subspace.log` (§12.6.2); the
container image starts it as `daemon -userspace` (`deploy/node-container/Dockerfile`).

Log file (`client/cmd/subspace/logfile.go:20-130`, informative). With `--log FILE` the daemon
opens the file for appending without following a symbolic link (`O_NOFOLLOW`), sets its mode to
`0640` and, when running as root, its owner to root and its group to the CLI group (`subspace`
on Linux, `admin` on macOS) even if the file existed with wider permissions, and makes the file
its descriptor 2, so that what the Go runtime prints on its own lands there too. When a write
would take the file past 16 MiB it is renamed to `FILE.1` (replacing an earlier one) and a new
file is opened; one old file is kept. If the file can't be opened the daemon says so on stderr
and logs there. Without `--log`, a stderr that is a regular file gets the same mode and group,
and no rotation.

Environment: the daemon reads two variables, both on Linux only.

- `INVOCATION_ID`: when it is non-empty (the daemon is a systemd service), the managed sshd is
  started as its own transient systemd unit rather than as a child process
  (`client/daemon/wiring.go:209-212`; see 09).
- `SUBSPACE_UDP_BATCH` (new in v0.5.19): the value `false`, in exactly these five lowercase letters,
  turns off the batched UDP of the userspace datapath's socket; unset, empty or anything else leaves it
  on (`core/udpio/udpio.go:15-25`; what it is and when to turn it off: 05 §4.3). It is read when the
  tunnel's socket is opened. The unit of §12.6.1 does not set it; an operator does with a drop-in
  (`systemctl edit subspace`: `[Service]`, `Environment=SUBSPACE_UDP_BATCH=false`) and a restart. A
  container gets it with `-e`. A replacement client need not know it.

The daemon's own code reads no other variable. (The CLI reads `NO_COLOR`, `TERM`,
`LC_ALL`, `LC_CTYPE` and `LANG` for its terminal output, §12.1.5, and `SUDO_UID`/`SUDO_USER` in
`cert issue` and `ssh setup-host`.)

### 12.1.3 `subspace up`

`client/cmd/subspace/main.go:238-296`

| Flag | Default | Meaning |
|---|---|---|
| `--server URL` | "" | Coordinator base URL, `https://control_host`. If the value doesn't start with `https://`, the CLI prepends `https://`. |
| `--tranche NAME` | "" | Tranche to enroll into. |
| `--name NAME` | "" | Node name. Default: derived from the hostname (below). |
| `--ca FILE` | "" | Extra PEM CA file for the coordinator's public TLS certificate (testing). The *daemon* reads this path. |
| `--fingerprint FP` | not given | Enroll only with the coordinator that has this fingerprint (01 §8.6, 02 §3.7; shown by the approval page, the admin page and `subspace status` on an enrolled node). Compared after removing everything but hex digits and upper-casing, so separators and case don't matter. |

**Interop note:** the `https://` prefixing is a plain prefix test, so `--server http://h`
becomes `https://http://h`. The URL is saved as given, but slashes at its end are left off wherever a request is
made (v0.5.22; `client/control/control.go:138-155`; before, every path then began with two).

Authorization (§12.2.4): a non-root caller may only bring an **enrolled** node back up with no
`--server`, `--ca`, `--tranche` or `--name`; anything else (including a bare `up` on a node that
is not enrolled) gets `this command needs root (run it with sudo)`.

`--fingerprint` (`client/cmd/subspace/main.go:253-261`, `client/daemon/socket.go:218-232`): the
CLI sends the request field `fingerprint` (§12.2.3) only when the flag was given, and then as
given, empty or not. A given value with no hex digit in it (e.g. `--fingerprint "$FP"` with `FP`
unset) fails in the CLI, and again in the daemon for whatever arrives on the socket, with `the
fingerprint given is empty; give the coordinator's (the approval page and subspace status on an
enrolled node show it), or leave --fingerprint out`. A client MUST NOT treat a fingerprint that
was given but is empty as "none given".

Behaviour (daemon side, `client/daemon/daemon.go:1263-1347`):

1. Already enrolled: if `--server` is given and differs from the saved server, the call fails
   with `already enrolled with <server>; run subspace logout first`. If a fingerprint is given
   and is not the pinned coordinator's, it fails with `already enrolled with the coordinator
   whose fingerprint is <pinned>, not <given>; run subspace logout first`. Otherwise the saved
   `up` flag is set, the tunnel starts (now, whatever retry wait was pending), and
   `--tranche`/`--name` are ignored.
2. Not enrolled, and neither a pending unexpired enrollment with no arguments, nor both
   `--server` and `--tranche`: `not enrolled: give --server and --tranche`. A pending enrollment
   is left as it is. (This is also what a node whose ≤ v0.5.14 state was reset gets from a bare
   `up`: the reset cleared `server`, §12.1.2.)
3. An enrollment is pending and not expired: an `up` with none of `--server`, `--ca`,
   `--tranche`, `--name`, or with the same four values the pending request was made with (the
   name after its default), returns the current status, after checking a fingerprint given now
   against the one the pending request was shown; on a mismatch the pending enrollment is
   dropped, `status.error` becomes `enrollment: <text>` and the call fails with `the
   coordinator's fingerprint is <shown>, not the expected <given>: not enrolling`. An `up` with
   other values drops the pending enrollment and starts a new one (step 4).
4. Otherwise the daemon signs and sends `EnrollStart` (15 s timeout; see 02) with its sx1 KEM
   public key (06 §2.4) as `mlkem_static_pubkey`. It **refuses a coordinator that sends no
   fingerprint** (`the coordinator sent no fingerprint to compare with the approval page: not
   enrolling`), and one whose fingerprint is not the one given with `--fingerprint` (`the
   coordinator's fingerprint is <shown>, not the expected <given>: not enrolling`)
   (`core/api/coordtls.go:188-207`; normative in 02). It returns at once with `status.enroll` set.
   A goroutine polls for approval until the device code expires
   (`client/daemon/daemon.go:1412-1452`; retries and `Retry-After` in 02 §4). Before pinning
   anything it checks that the root and the coordinator key (the tagged sx1 key, 06 §2.5) in the
   result match the fingerprint shown; on a mismatch it sets `status.error` to `enrollment:
   coordinator fingerprint changed during enrollment (shown <a>, got <b>): not pinning` and
   stays unenrolled (see 02). It also checks that the returned certificate is for the identity
   key the node holds now, and saves nothing otherwise (`enrollment: the node certificate is not
   for this node's key; have the node deleted on the coordinator (master node delete) and run
   subspace up again`); and an approval that arrives for a request the daemon has dropped (a
   `logout`, or a later `up` with other values) is discarded with a log line, never stored.

Default node name (`client/daemon/daemon.go:1380-1408`): take the hostname up to its first `.`;
map `A-Z` to lowercase; keep `a-z0-9`; replace each run of any other bytes with one `-` (none
at the start); trim trailing `-`; truncate to 63 bytes; use `node` if empty.

**Interop note (since `2b5e305`):** the daemon does not check the name. The coordinator refuses,
when the enrollment starts, a new node name that is a top-level domain's (00 §5.7; 02), and a
default name taken from a hostname such as `studio`, `box` or `mini` is one. `subspace up` then
fails with the coordinator's text, which names another name to take (`<name>-1`); give it with
`--name`.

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

The fingerprint lines are always printed: the daemon starts no enrollment without a
fingerprint.

The CLI then polls the `status` op every 2 s while `enroll` is present and `enrolled` is false.
When `enroll` disappears without enrollment it fails with `not enrolled: <status.error>`. On
success it prints `Enrolled as <fqdn>.`, waits up to 10 s (20 × 500 ms) for `mesh_ip`, and
prints the status block (§12.1.5).

### 12.1.4 `subspace down`, `subspace logout`

`down` stops the tunnel and clears the saved `up` flag; the node stays enrolled. `logout` stops
the tunnel and discards the enrollment *and all keys* (and the cached map and `kem_keys`); new
WireGuard, KEM (sx1) and identity keys are generated at once. `server`, `ca_file` and
`ssh_server_off` survive a logout; `ssh_server_unguarded`, `exit_node`, `exit_hold` and (v0.5.18)
`exit_node_id` and `pins` do not: the peers' pinned keys (04 §10.2) and the chosen exit's node id
belong to the enrollment that ends, in the state and in the running daemon
(`client/state/state.go:153-159`, `client/daemon/daemon.go:1515-1527`). Both print the status block. `logout` needs a root caller;
`down` does not (§12.2.4).

Both (`client/daemon/daemon.go:1454-1528`) also remove the unreachable routes the datapath put
beneath the mesh ranges (05), which a plain stop, a restart or a crash leaves in place; a
failure is only logged. `logout` also ends an enrollment that is waiting for approval (its
request carries the keys being discarded; a client MUST NOT store the result of an enrollment
started with keys it no longer holds), forgets the gate configuration last handed out, and
forgets every SSH touch-window token and pending SSH approval it holds (§12.2.4). Since
`2b5e305` it also **removes the managed sshd's directory `<state>/sshd/`** with everything in
it, the host key included (what that sshd trusted came from the coordinator of the enrollment
that ends; `sshd.Forget`, `client/sshd/sshd.go:548-553`; a failure is only logged), and drops
the choice of exit node in memory as it does in the state, so that an exit of the same name in
the next network's map is not taken for the one chosen (§12.1.15). A replacement client MUST
NOT carry the managed sshd's user CA or host certificate, or a choice of exit node, from one
enrollment into the next. `down` with no tunnel running undoes a
DNS takeover left behind by a failed start or an earlier process. Both remove `flows.json`
(§12.5.1).

**When it can't be saved (new in v0.6.0;** `client/daemon/daemon.go:1454-1528`, `client/state/state.go:208-225`**).** Up to v0.5.22 a full
or failing disk was only logged, and the command succeeded. Now what was asked is done in the running daemon, and the answer
has the status **and** an error; the CLI prints the status, then the error, and exits 1:

- `down`: `the tunnel is down, but that can't be saved, and the daemon's next start brings it up again: <error>`;
- `logout`: if the new state can't be written, the old file is removed first and the write tried again. Only if the old one
  can't be removed either: `NOT logged out for good: this node's keys and certificate are still in <dir>, and the daemon's
  next start uses them again: <error>; have the node deleted on the coordinator (master node delete), and remove that
  directory`. The host clean-up below is done all the same.

A client MUST NOT report a logout as done while the keys are still on the disk.

After a `logout` that succeeded, the CLI prints (new in v0.6.0; `client/cmd/subspace/hostclean.go:170-200`) `The coordinator
isn't told. Until <fqdn> is deleted there (master node delete <name>), a copy of this device's old keys, in a backup or a
disk image, is still that node.` Nothing about that is new but the line.

**Host clean-up on `logout`** (`client/cmd/subspace/hostclean.go:62-200`). `logout` is not a
plain socket call: the CLI first asks the daemon for the mesh root (`root` op; an error there is
ignored), then sends `logout` and prints the status block, and then, **only when the CLI runs
as root**, takes away what the node made the host trust, which lives outside the state that
`logout` wipes:

1. The system sshd's configuration from `ssh setup-host` (§12.1.9): if
   `/etc/ssh/sshd_config.d/50-subspace.conf` exists and begins with `# Managed by subspace`, the
   files its `HostCertificate` and `TrustedUserCAKeys` lines name (absolute, clean paths only) and
   the drop-in itself are removed, and `systemctl reload sshd` (or, failing that, `ssh`) is run.
   A drop-in without the marker is left alone. Prints `Removed the system sshd's subspace
   configuration (<files>) and reloaded sshd.`
2. The mesh root in the system trust store: the root recorded by `trust install`
   (`trusted-root.pem`, §12.1.7, §12.5.1) is removed and the record deleted; the daemon's current
   root, when it differs from the recorded one, is removed too if it appears to be installed
   (`oshook.TrustPresent`: the macOS System keychain by common name, the anchor file on
   Debian/Ubuntu and Fedora/RHEL/Amazon Linux, `trust list` on Arch). Prints `Removed "<name>" from
   the system trust store.` per root.

Failures of either step are warnings on stderr; the command still succeeds. A node enrolled again
must run `ssh setup-host` and `trust install` again. A replacement client SHOULD do the same: a
host that left the mesh should not go on trusting its user CA or its root.

### 12.1.5 `subspace status`, `subspace peers`

`client/cmd/subspace/main.go:435-601`, `client/cmd/subspace/public.go`,
`client/cmd/subspace/pretty.go`, `client/cmd/subspace/clean.go`.

- `--json` (both commands): print the daemon's `Status` object (§12.2.5) as JSON indented with
  two spaces, followed by a newline. **Scriptable (normative (drop-in))**: scripts and
  monitoring may parse it; field names and encodings are those of §12.2.5. `peers --json`
  prints exactly the same object as `status --json`. The bytes pass through `jsonSafe`
  (§12.1.14): what they decode to is unchanged.
- Without `--json` there are two forms: the **plain** form below when standard output is not a
  terminal (a pipe, a file), and a **styled** form when it is (described at the end of this
  section). Both are informative; the plain form is the one scripts may be reading. In both,
  every string of the status has first been escaped for the terminal (§12.1.14).
- Plain `status` prints one of (`client/cmd/subspace/main.go:472-525`):
  - `not enrolled (subspace up --server URL --tranche NAME)`
  - `enrolled as <fqdn>, tunnel down (subspace up)`
  - when running:
    ```
    <fqdn>  <mesh_ip>  (tranche <tranche>, owner <owner>)
    datapath <datapath> on <interface>, port <port>; map v<map_version>, lease until <DateTime>
    certificate until <DateOnly>; node keys until <DateOnly>
    coordinator <server>, fingerprint <coordinator_fingerprint>
    <public address line>
    <n> peers, <m> with a live session
    <ssh server line>
    [dns: …]
    [QUARANTINED: only the coordinator is reachable]
    [route error: <text>]…
    [warning: <guard_error>]
    [LEFT OUT (keys changed): <key_changes, joined with ", ">. The coordinator never changes a node's keys, so these peers are not configured; if nobody re-enrolled them under a new name, the coordinator may be compromised.]
    [<exit line>]
    [warning: <key_warning>]
    ```
    The `LEFT OUT` line is new in v0.5.18 (`client/cmd/subspace/main.go:511-513`; 04 §10.2): it
    is one line, printed when `key_changes` is not empty, and names the peers this node took its
    map without. Since v0.5.20 the styled form of `status` has it too, as a row `warning`: `<cross> LEFT OUT
    (keys changed): <key_changes, joined with ", ">` in the colour of a problem, and the explanation in two lines
    below it (`client/cmd/subspace/pretty.go:274-280`); in v0.5.18 and v0.5.19 a user at a terminal saw it only with
    `subspace status | cat` or in `status --json`. `subspace peers` in either form and `subspace doctor`
    say nothing of `key_changes` (`client/cmd/subspace/pretty.go:314-456`,
    `client/cmd/subspace/main.go:527-588`, `client/cmd/subspace/tools.go:260-468`). A client SHOULD show it
    wherever it shows the node's state (§12.2.5).
    A peer has a "live session" when its last handshake is less than 3 minutes old. There is
    one `route error:` line per entry of `route_errors`.
  - then `error: <status.error>` if set.
- **The exit line** (`exitLine`, `client/cmd/subspace/main.go:298-348`; new in v0.6.0-next, its
  texts changed since `2b5e305`), printed only when it is not empty. It says where the node's
  internet traffic goes now: through the exit, nowhere, or out directly. It is the parts below
  that apply, in this order, joined with `; `. `<why>` stands for `: <exit_error>` when
  `exit_error` is not empty and for nothing otherwise.
  1. The first of these that applies:
     - `exit` empty and `exit_blocked` true (the exit was turned off and its routes could not
       be removed): `internet traffic is BLOCKED<why>`;
     - `exit` empty: nothing;
     - `exit_active` true: `internet traffic through exit node <exit> (IPv4; IPv6 is dropped)`,
       followed, when `exit_hold` is false, by the part `goes out directly whenever <exit> is
       unavailable, and names are looked up as without it (subspace exit <exit> holds both to
       the exit node)`;
     - `exit_blocked` true: `exit node <exit> chosen but not available; internet traffic is
       BLOCKED until it is (subspace exit off sends it out directly)<why>`;
     - `running` false: `exit node <exit> chosen; the tunnel is down, so internet traffic goes
       out directly (subspace up)`;
     - otherwise: `exit node <exit> chosen but NOT in use, internet traffic goes out
       directly<why>`.
  2. `warning: <exit_warning>` when `exit_warning` is not empty and `exit_active` or
     `exit_blocked` is true.
  3. `exit node for <exit_clients> nodes` when `exit_clients` > 0.
  4. `exit node, but NOT forwarding for its clients: <exit_serve_error>` when
     `exit_serve_error` is not empty.
  5. (new in v0.5.22) `warning: <exit_serve_warning>` when `exit_serve_warning` is not empty.

  `exitLine` also reports whether the line says a problem: every form of part 1 but the
  `exit_active` one, and parts 2, 4 and 5. The same text is the output of `subspace exit`
  (§12.1.15). `status` prints the line only while the tunnel runs, so the tunnel-down form is
  seen from `subspace exit` alone (`client/cmd/subspace/exit_test.go:15-60`).
- **The public address line** (`publicLine`, `client/cmd/subspace/public.go:19-114`). It is
  printed by plain `status` when the tunnel is running, right after the `coordinator` line, and
  by plain `peers` when `running` is true, right after the table and before the relay lines. It
  is one line, in one of two forms:
  ```
  public address 203.0.113.64 (seen by coordinator, relay r1); 2001:db8::5 (seen by relay r2)
  public address unknown (not yet seen by the coordinator or a relay)
  ```
  The CLI asks nobody for it; it is built from the status alone:
  1. Candidates, in this order: `status.public_addr` (§12.2.5), labelled `coordinator`, if it
     parses as an IP address; then, for each entry of `status.relays` in their order that has
     `registered` true and a non-empty `mapped`, the address part of `mapped` (an `ip:port`),
     labelled `relay <name>`, if it parses. A relay that is not registered is left out even
     when it still carries a `mapped` value.
  2. A candidate is **omitted** if it does not parse, has an IPv6 zone, or (after an
     IPv4-mapped IPv6 address is unmapped to IPv4) is the unspecified address or a multicast
     address. Every address is printed from its parsed value, never as the text that arrived.
  3. Candidates with the same address are merged into one entry whose labels are joined with
     `, ` in candidate order (so `coordinator` comes first when it is among them). Two
     different addresses are two entries.
  4. Entries are ordered IPv4 before IPv6, keeping the order of step 1 within each family, and
     joined with `; `. Each entry is `<address> (seen by <labels>)`.
  5. An address that only its own network reaches is still shown, with `; not a public address`
     added inside the parentheses, e.g. `10.0.0.7 (seen by coordinator; not a public address)`:
     private (RFC 1918, `fc00::/7`), loopback, link-local unicast, or in `100.64.0.0/10`
     (RFC 6598, carrier NAT).
  6. No entry at all: the `unknown` form above.

  Each address is that party's claim (the coordinator's view of where the node's sync came
  from, a relay's view of where its UDP came from); the CLI shows who says so and does nothing
  else with it. Relay names are escaped like every other status string (§12.1.14).
- The SSH server line (`sshServerLine`, `client/cmd/subspace/main.go:590-601`):
  `ssh server on <binary> port <port> (host certificate until <DateOnly>)` when running,
  `ssh server off (subspace ssh server on)` when off, `ssh server <state>: <error>` or
  `ssh server <state>` otherwise. A managed sshd held back by the guard prints `ssh server
  error: not started: <why> (sudo subspace ssh server unguarded runs it anyway)` (§12.2.5).
- When `dns_all`: `dns: all queries via the mesh stub; other names to <dns_fallback,
  comma-separated>, then this system's own (<dns_own, comma-separated, or "none found">)`
  (`client/cmd/subspace/main.go:496-502`). **Interop note:** `dns_all` is also true while names
  are held to an exit node on a network that set no fallback resolvers (§12.2.5); the line then
  reads `other names to , then this system's own (…)` with nothing before the comma, although
  the stub then asks only the resolvers reached through the tunnel (05 §12).
- Plain `peers` prints a table (Go `tabwriter`, min width 2, tab width 4, padding 2,
  space-padded) with header `PEER TRANCHE ADDRESS YOU MAY OPEN PATH ENDPOINT HANDSHAKE PQ PSK
  RX/TX`. "YOU MAY OPEN" is the port list, or `replies only` when `may_open` is false. PATH is
  `relay:<name>` for relayed peers. HANDSHAKE and PQ PSK are `<duration> ago` or `never`; PQ PSK
  is `failed closed` when `pq_failed`. RX/TX is `<rx>/<tx>` bytes. An empty TRANCHE or ENDPOINT
  is printed as `-`, so that no column is empty (a peer this node may only answer has no
  tranche, and its mesh address for a name, §12.2.5). Then the public address line (only when
  the tunnel is running); then one line per relay:
  `relay <name> (priority <p>): registered|not registered|daily cap reached, resumes <DateTime>`,
  with ` (TLS only)`, `, rtt <d>` and `: <error>` as applicable; then `NAT: <nat> [<mapped>…]`
  when known.
- The text forms show only the IPv4 mesh address; `mesh_ip6` appears only in `--json`, and so does a
  peer's `pq_path` (v0.5.19).
- **Styled form** (a terminal; `terminalLook`, `client/cmd/subspace/pretty.go:49-65`): standard
  output counts as a terminal when it is a character device. Colour (SGR sequences, six of the
  16 ANSI colours) is off when `NO_COLOR` is non-empty or `TERM` is `dumb`; glyphs beyond ASCII
  are used only when the first non-empty of `LC_ALL`, `LC_CTYPE`, `LANG` contains `UTF-8` or
  `UTF8` (case ignored). `status` is a header line (`<mark> <fqdn>  <mesh_ip>`, or `not
  enrolled` / `tunnel down` with the command to run) and one row per fact behind a label:
  `tranche`, `tunnel`, `public`, `map`, `cert`, `keys` (followed by the key warning), `peers`,
  `ssh`, `dns`, `routes`, `guard`, `warning` (v0.5.20: peers left out, above), `exit` (the exit line, in the warning colour when it says a
  problem; `client/cmd/subspace/pretty.go:281-287`), then `error`. The `public` rows
  carry the same entries as the plain line, one row per address, as `<address> · seen by
  <labels>[ · not a public address]`, or `unknown · not yet seen by the coordinator or a relay`
  (`,` for `·` without UTF-8). `peers` is a table sorted live peers first, then by most recent
  handshake, then by name, with columns `PEER` (`<name>.<tranche>`), `ADDRESS`, `YOU MAY OPEN`
  (left out when it is the same for every peer, and then said once below as `access`), `PATH`
  (`idle` for `path:"none"` with `path_why:"idle"`), `ENDPOINT`, `SEEN`, `PQ PSK`, `RX`, `TX`
  (durations as `46s`, `9m`, `28h`, `176d`; bytes as `512B`, `43K`, `15.9M`), then rows `public`
  (only when running), `relays`, `nat`, `access`. A replacement MAY render the terminal form
  differently.

### 12.1.6 `subspace cert issue`

`client/cmd/subspace/tools.go:33-159`. Usage `subspace cert issue <name> [--out DIR]`; `<name>`
may come before or after the flags. `--out` defaults to `.`. Writes `<DIR>/<name>.key`
(PKCS#8 `PRIVATE KEY` PEM, mode 0600) and `<DIR>/<name>.crt` (the chain, leaf first, as
`CERTIFICATE` PEM blocks, mode 0644). The key is generated by the daemon (ECDSA P-256) and
passes through the socket. Prints `Issued <fqdn> (valid 7 days; run again to renew): …`.
The coordinator bounds how many certificates a node and an owner's nodes may have on record (01 §7.2); its refusal is
printed in its words. The `cert` op needs a root caller (§12.2.4), and the daemon refuses a coordinator answer whose
chain is empty (`coordinator returned no certificate`), whose leaf does not parse
(`coordinator returned a bad certificate: …`), or whose leaf has no DNS name or is not for the
key it generated (`coordinator returned a certificate for another name or key`)
(`client/daemon/daemon.go:1815-1851`).

The CLI, which runs as root, checks before anything is issued
(`client/cmd/subspace/tools.go:52-59,80-117`):

- `<name>` must be a plain file name not starting with `.` (`"<name>" is not a service name`).
- `--out` must be a directory that belongs to the invoking user (under sudo: `SUDO_UID`) when
  that user is not root, whatever its mode; or else one that belongs to root and that group and
  others cannot write to. A directory of **another** non-root user is refused however closed its
  mode (`<dir> belongs to another user (uid <n>): not putting a private key there (use --out with
  a directory that only you or root can write)`), because its owner can replace or remove what
  root writes there. A root-owned directory that others can write to is refused (`<dir> can be
  written by other users: not putting a private key there (use --out with a directory that only
  you can write)`), so `sudo subspace cert issue x` in `/tmp` is refused. Where the owner can't
  be read, the mode alone decides.

and writes each file to a new file beside the target (`.<file>.new-*`, created exclusively),
syncs it, renames it over the target and syncs the directory
(`client/cmd/subspace/tools.go:131-159`), so that nothing is written into or through a file or
link already at the target path. A replacement client that writes private keys as root SHOULD
do the same.

### 12.1.7 `subspace trust install|uninstall`

`client/cmd/subspace/tools.go:161-258`. Requires root (checked before contacting the daemon).
Fetches the pinned mesh root with the `root` op and adds it to, or removes it from, the OS
trust store (methods per OS in 05). Accepts `--socket`. The root is also recorded, so that it
can be removed later (`client/cmd/subspace/hostclean.go:27-86`):

- **`install` checks the root before it installs it** (since `2b5e305`; `trustInstall`,
  `client/cmd/subspace/tools.go:161-194`; `api.CheckMeshRoot`, `core/api/coordtls.go:79-149`;
  the root's profile is in 01). The system trust store makes every program on the host believe
  the root, and what the daemon pinned is whatever the coordinator sent at enrollment. So after
  the `root` op the CLI sends `status`, takes the node's `fqdn` from it (`this node has no mesh
  name yet: enroll first (subspace up)` when it is empty), parses the root (`the daemon returned
  no root certificate`, `the pinned root: <error>`) and installs it only if all of these hold,
  the reason otherwise being the text in brackets:
  - it is a CA certificate with valid basic constraints [`it is not a CA certificate`];
  - it has no critical extension that Go's `crypto/x509` leaves unhandled [`it has a critical
    extension this version does not know`];
  - it permits exactly one DNS domain [`it permits <n> DNS domains, not exactly one`], and its
    name constraints extension is critical [`its name constraints are not critical, so software
    may ignore them`];
  - that domain, lower-cased, is a valid domain name (`validate.Domain`, §12.1.15) [`its
    permitted domain is not a mesh domain: <error>`], and the node's FQDN, lower-cased and
    without a trailing dot, is exactly `<node>.<tranche>.<that domain>`: one label, one label,
    then the domain [`it permits names under "<domain>", which is not the mesh domain of this
    node ("<fqdn>")`];
  - it permits no e-mail address and no URI domain [`it permits e-mail or URI names, which a
    mesh root never does`];
  - its IP addresses are limited too: either it permits no IP range and its excluded ranges
    include both a `/0` of IPv4 and a `/0` of IPv6 [`it does not limit the IP addresses it may
    vouch for`], or every permitted range has a prefix mask [`its permitted address range <r>
    is malformed`] and lies inside one of `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
    `fc00::/7` [`it permits addresses in <prefix>, which is not private address space`].

  A root that fails is not installed and nothing is recorded: `not installing the root "<CN>":
  <reason>. A mesh root is limited to its mesh domain and addresses by critical name
  constraints; this one is not, so trusting it system-wide would let it vouch for names outside
  the mesh. Nothing was changed`. On success the CLI prints `Trusted "<CN>" system-wide for
  TLS. Its name constraints let it vouch only for <scope>.`, where `<scope>` is `names under
  <domain> and no IP address` or `names under <domain> and addresses in <prefix>, <prefix>…`,
  and then `Apps with their own trust stores (Firefox, Node.js, Java) are not changed; see
  `subspace doctor`.` Every root a `master` creates passes (01). Security-relevant: a
  replacement CLI MUST NOT put a pinned root into a system trust store unless the root passes
  these checks for the node's own FQDN.

- `install` also records the root it installed in `trusted-root.pem` in the **default** state
  directory (`/var/lib/subspace/trusted-root.pem` on Linux, `/var/db/subspace/…` on macOS; mode
  0644, written through a synced temporary file and a rename), so that `logout`, `uninstall` and
  `trust uninstall` find it once the node's state no longer holds it. A failure to record is a
  warning (`could not record the installed root (logout won't remove it by itself)`).
- `uninstall` removes the recorded root (and forgets the record) and the daemon's current root when
  it differs and appears installed; it works after `logout` (the daemon is then not asked
  successfully, only the record is used). With no record it removes the daemon's root
  unconditionally. With neither it fails with `<daemon error>, and no installed root is on
  record`.

### 12.1.8 `subspace doctor` (informative)

`client/cmd/subspace/tools.go:261-468`. Prints sections `daemon`, `platform`, `coexistence`,
`clock` (only when the daemon reports a server; it compares the coordinator's HTTP `Date`
header from `HEAD <server>/healthz` with a 5 s timeout; FAIL beyond ±30 s), and a closing
note. Each check line starts with `  ok    `, `  WARN  ` or `  FAIL  `. When the daemon runs, it
also sends a `release` op with `name:"check"` (6-minute call timeout) and prints each entry of its
`warnings` (§12.2.6: the freshness of the offered manifest, 10 §3.2, and, from v0.5.21, a record of the
offered releases that can't be read or written) as a `WARN` line `release: <text>`, and an error other
than one containing `no release` as `WARN release check: <error>`. The `clock` section is about the system's
clock; neither `doctor` nor `status` shows the mesh's time (03 §5.10). Checks added since v0.5.12:

- `FAIL <why>: whoever can write there can replace the daemon, which runs as root` when the
  daemon's binary (`status.executable`) or a directory on the way to it can be changed by
  someone other than root (the `writableBy` rule of §12.1.11;
  `client/cmd/subspace/tools.go:307-312`).
- (Linux) `WARN net.ipv4.ip_unprivileged_port_start=<n>: any local user can listen on the mesh
  DNS stub's port (53) and the managed sshd's fallback port (822); set it to 1024` when
  `/proc/sys/net/ipv4/ip_unprivileged_port_start` is 822 or lower
  (`client/cmd/subspace/tools.go:389-396`).

**Interop note:** `doctor` exits 0 even when checks FAIL. Scripts must grep for `FAIL`.

### 12.1.9 `subspace ssh`

`client/cmd/subspace/ssh.go:31-256,575-768`.

Grammar: `subspace ssh [options] [user@]node [options] [--] [command…]`.

- The login comes from `user@node`, `-l USER`, `-lUSER`, `--user USER` or `--user=USER`, before
  or after the node. Two different logins are an error. Default: the local username.
- `--socket PATH` (or `-socket`) is consumed by subspace.
- Any other argument starting with `-` passes through to `ssh`. A word that starts with a single
  `-` is read as a bundle of short options, as ssh's `getopt` reads it: flags, then at most one
  option that takes a value (one of `BbcDEeFIiJLlmOoPpQRSWw`), whose value is the rest of the
  word or else the next argument (`-vp 2222`, `-vp2222`). A bundled `l` sets the login
  (`-vlalice`), the flags before it still pass through.
- The first non-option after the node starts the remote command; `--` also ends options.

The CLI generates an Ed25519 key, asks the daemon for a certificate (`sshcert` op), and while
the response has no certificate it prints the approval URL on stderr (`<target> requires a
security-key touch (one also covers your own further logins as this user to this node for 10
minutes). Approve it here:`; the window itself is the coordinator's, and the daemon keeps its
token per local user, 09 §4.2, §12.2.4) and repeats the request every 2 s with `approval` set
to the `approval` of the last response, for at most 3 minutes (`approval timed out`). Each
approval's URL is printed once. When a response names another approval than the one whose URL
was printed (the request shown expired, or the daemon or the coordinator restarted and no
longer knows it; §12.2.4), the CLI prints `That request is no longer open. Approve this one
instead:` with the new URL and goes on with the new id (since `2b5e305`;
`client/cmd/subspace/ssh.go:59-91`). It then sends `status` and refuses to continue
unless the response's `address` is a canonical IP literal equal to a peer's `mesh_ip` and its
`fqdn` is a lowercase DNS name (error texts in 09 §6.2). It runs the system `ssh` as a child
with the key, certificate and a one-line `known_hosts` in a temporary directory (deleted
afterwards), adding `-i`, `-o CertificateFile=…`, `-o IdentitiesOnly=yes`,
`-o AddKeysToAgent=no` (v0.5.21), `-o UserKnownHostsFile=…`, `-o GlobalKnownHostsFile=/dev/null`,
`-o KnownHostsCommand=none` and `-o VerifyHostKeyDNS=no` (v0.5.21; the first needs OpenSSH 8.5 or later),
`-o StrictHostKeyChecking=yes`,
`-o HostKeyAlias=<fqdn>`, `-o UpdateHostKeys=no`, `-o PasswordAuthentication=no`,
`-o KbdInteractiveAuthentication=no`, `-l <login>`, and `-p <port>` when the response names a
managed-sshd port (`client/cmd/subspace/ssh.go:217-256`), then the passthrough options, then the **safe defaults**
`-o ForwardAgent=no`, `-o ForwardX11=no`, `-o ForwardX11Trusted=no`,
`-o ClearAllForwardings=yes`, `-o GSSAPIDelegateCredentials=no`, `-o Tunnel=no`,
`-o ControlPath=none`, each left out when the command line itself decides it
(`client/cmd/subspace/ssh.go:576-645`): `-A`/`-a` decide ForwardAgent, `-X`/`-x` ForwardX11, `-Y`
both X11 keywords, `-L`/`-R`/`-D` ClearAllForwardings, `-K`/`-k` GSSAPIDelegateCredentials, `-w`
Tunnel, `-S`/`-M` ControlPath, and a `-o` naming the keyword (or `LocalForward`, `RemoteForward`,
`DynamicForward`, `TunnelDevice`, `ControlMaster`, `ControlPersist` for the matching default; case
ignored). Because ssh keeps the first value it reads and reads the command line before any config
file, this overrides a `ForwardAgent yes` or `ForwardX11 yes` in the user's `ssh_config`: a
`subspace ssh` session forwards nothing unless asked for on its command line. Then
`-o ServerAliveInterval=20 -o ServerAliveCountMax=90` (a caller's own `-o` for either wins
because ssh keeps the first value), then `--`, the address and the command. See 09 for the
certificate protocol.

**Signals (v0.5.21;** `client/cmd/subspace/ssh.go:102-109,153-188`**).** From before the temporary directory is
made, SIGINT, SIGTERM, SIGHUP and SIGQUIT no longer end the CLI: it passes them to `ssh`, waits for it to
end and deletes the directory with the key. A signal that was ignored when the CLI was started (`nohup`) stays
ignored.

Exit status: **the exit status of `ssh`**. If a signal ended `ssh`, the CLI ends by the same signal for SIGINT,
SIGTERM and SIGHUP, and with status 128 + its number for any other (v0.5.21); 1 if it can't be
determined. Errors before `ssh` starts exit 1 as usual.

`subspace ssh server on|off|unguarded|status [--socket PATH]`
(`client/cmd/subspace/ssh.go:536-573`): sends `sshserver` with `name` = the word (empty =
status), then polls `status` every 250 ms (up to 10 s) until the change has settled (`on` and
`unguarded`: the tunnel is down, or the sshd is `running`, or it reports an error; `off`: no
port), and prints the SSH server line. The choice persists in `state.json` as
`ssh_server_off` and `ssh_server_unguarded` (§12.5.1): `on` sets both false, `off` sets
`ssh_server_off`, `unguarded` sets `ssh_server_unguarded` (and clears `ssh_server_off`). `on`,
`off` and `unguarded` need a root caller (v0.6.0: a choice that can't be saved is in effect, and the answer has the error
`in effect until the daemon's next start only: it can't be saved: <error>`); `status` does not. Any other argument prints `usage:
subspace ssh server on|off|unguarded|status [--socket PATH]`.

**`unguarded` (new in v0.6.0-next).** The managed sshd is not started, and one that runs is
stopped, while the node's mesh address can be reached from the machine's other networks
(`status.guard_error`; on Linux the datapath's nftables guard is missing, on macOS the pf anchor
is missing while IP forwarding is on; 05, 09 §5.1). This now holds on every OS (until v0.5.12
macOS only reported it). The datapath watches the guard and tells the daemon when it was lost or is
back, and the daemon then starts or stops the sshd at once (changed in v0.5.19: it asked every 5 s,
and still does for a datapath that can't tell, which none of upstream's is; 05 §9.1;
`client/daemon/daemon.go:1061-1161`). `ssh server unguarded` is the operator's
acceptance of that exposure: the managed sshd then runs whatever the guard says. It is not kept
by `logout` (§12.1.4).

`subspace ssh setup-host` (`client/cmd/subspace/ssh.go:265-380`, root): flags `--host-key PATH`
(default `/etc/ssh/ssh_host_ed25519_key`), `--mesh-only`, `--socket`. Reads `<host-key>.pub`,
gets a host certificate (`sshhost` op), and writes:

| File | Mode | Content |
|---|---|---|
| `<host-key>-cert.pub` | 0644 | The host certificate line + `\n`. |
| `/etc/ssh/subspace_user_ca.pub` | 0644 | The tranche user CA line + `\n` (`sshd.SystemCAFile`, `client/sshd/system.go:28-30`). |
| `/etc/ssh/sshd_config.d/50-subspace.conf` | 0644 | `sshd.SystemDropInContent` (`client/sshd/system.go:32-42`): `# Managed by subspace (subspace ssh setup-host)`, `HostCertificate <cert file>`, `TrustedUserCAKeys /etc/ssh/subspace_user_ca.pub`, `AuthorizedPrincipalsFile none`, `AuthorizedPrincipalsCommand <echo> %u@<fqdn>`, `AuthorizedPrincipalsCommandUser nobody` (`client/sshd/sshd.go:722-740`), and with `--mesh-only` `ListenAddress <mesh_ip>`. One directive per line. |

**(v0.5.18)** Before anything is written the answer is checked: the certificate and the user CA
must each be one line, the certificate a host certificate for the host key that was sent, the
user CA a public key line; otherwise the command ends with the reason and `; nothing was
written`. And with `--mesh-only` it ends by printing `warning: …` lines on stderr where sshd
stays reachable off the mesh: another `ListenAddress` in effect, a systemd `ssh.socket` or
`sshd.socket` that is active, macOS Remote Login (texts and rules: 09 §5.6 steps 2a and 9).

The response's `fqdn` is required (`coordinator returned a bad host name "<fqdn>"` when it is
empty or not a valid name). A gate node gets no **user** certificate; it may still get a host
certificate for its own sshd (09 §4.1.1; the v0.5.17 text said it got none).

It then runs `sshd -t` with the system's sshd found by path, not through `PATH` (on rejection
the drop-in is put back to what it was before, or removed if there was none: `sshd -t rejected
the config (put the old one back): …`). It also checks what is in effect
(`client/cmd/subspace/ssh.go:340-367,400-533`): the directives must appear in `sshd -T`, and in
`sshd -T -C user=<u>,host=<fqdn>,addr=<a>,laddr=<mesh_ip>,lport=22` for `root`, `$SUDO_USER`
and every `/etc/passwd` account with a login shell (at most 128 users; `127.0.0.1` for `mesh_ip`
when the tunnel is down), where `<a>` is, in turn, the mesh address of one peer per tranche (at
most four, in `status.peers` order; the node's own address when it has no peers), so that `Match
Address` blocks are judged against where mesh logins come from. It warns `accounts also come from
<sources>; only those in /etc/passwd were checked …` when `/etc/nsswitch.conf` names a `passwd`
source other than `files`, `compat`, `systemd`, `altfiles`, `cache` or `nis_compat`, and `<n>
accounts were not checked …: <names>` for login accounts left out (over 128, or a name with
characters outside `A-Za-z0-9_.-` or longer than 64). If another file sets one of the directives
first, or a `Match` block changes one for some login, the old drop-in is restored and the command
fails naming the lines (`another sshd configuration file overrides these settings …` / `a Match
block in the sshd configuration overrides these settings for logins as <user> from <addr> …`).
If `sshd -T` itself fails, only a warning is printed. Then `systemctl reload sshd` or, failing
that, `ssh` (09 §5.6).

**The daemon keeps that drop-in current** (`client/daemon/daemon.go:1165-1228`,
`client/sshd/system.go:140-332`; details in 09). While the tunnel runs, the daemon compares a
drop-in that carries the marker and nothing but the directives above with the node's FQDN in
the current map. After a rename or a move to another tranche it fetches a new host certificate
and user CA, checks the answer as `setup-host` does (v0.5.21; 09 §5.6 step 2a) and rewrites the certificate file, the user CA file and the drop-in for the new name
(a `--mesh-only` `ListenAddress` follows the address configured on the interface); if that
fails it empties the user CA file, so that sshd trusts no subspace certificate until it works
(tried again every 10 minutes); if even that fails it logs an error every try. It also renews
the system sshd's host certificate before it ends. This is why the systemd unit may write
`/etc/ssh` (§12.6.1).

### 12.1.10 `subspace update`

`client/cmd/subspace/update.go`. Flags: `--check`, `--force` (reinstall the same version; never
downgrades), `--timeout D` (default 30s), `--socket`. `--check` works for any caller that can
open the socket; installing needs root (§12.2.4).

1. `release` op with `name:"check"` (6-minute call timeout). **(v0.5.18)** The daemon fails this
   op, and `update` and `update --check` with it, when the offered manifest was signed before one
   this node was offered already (`release: an older release than this node was offered before: …;
   not installing …`; a warning up to v0.5.17; 10 §3.2). Print each entry of
   `release.warnings` (§12.2.6) on stderr as `warning: <text>`. Compare offered vs running with
   the release version order (10). The offered version must be a release version (`the offered
   version "<v>" is not a release (vX.Y.Z): not updating`), and a **running** version that can't
   be placed among the releases (`dev`, a bare commit hash) is an error (`this build's version
   is "<v>", which can't be placed among the releases, so there is no telling whether <offered>
   is an upgrade: not updating. …`) unless the response's `release.dev_update` is true (the
   daemon was started with `--allow-dev-update`), in which case the offered release counts as
   newer (`client/daemon/update.go:283-323`). This applies to `--check` too. How a `git
   describe` version of a `next` build (§12.0) is ordered is in 10.
2. `--check`: print `update available: <running> -> <offered> (sudo subspace update)` or
   `up to date: <running> (coordinator offers <offered>)`; exit 0.
3. Offered < running: fail `running X is newer than the offered Y; not downgrading`. Equal and
   no `--force`: print `already up to date: X`, exit 0.
4. Requires root. Reads the daemon's binary path from `status.executable` (must be absolute).
5. Prints `downloading <offered> for <os>/<arch>...` and sends the `release` op without `name`, which
   puts the binary into the daemon's state directory. **(v0.5.19)** The daemon downloads as little as it
   can: nothing when the file is there already or is its own binary, else a delta from its own binary
   when the coordinator has one, else the whole file (`client/daemon/update.go:195-281`; the header and
   the format: 10 §4.4, the order: 10 §6.1). When a delta was used (`release.delta` above 0) the CLI then prints
   `downloaded what changed since <running>: <n> kB`, `<n>` being the delta's bytes divided by 1000,
   rounded up, and otherwise nothing (`client/cmd/subspace/update.go:79-89`). The daemon
   refuses to stage a manifest whose version is older than its own (`release X is older than
   the running Y; not downgrading`; the same version is allowed for `--force`)
   (`client/daemon/update.go:166-171`, `client/daemon/update.go:308-323`). The CLI verifies the
   signed manifest itself with the compiled-in keys, checks **that** manifest's version against
   the running one again (after refusing, with the staged file deleted, an old-format manifest
   from 2027-06-01 and, v0.5.18, a manifest with a lower sequence than `release.sequence` of the
   response, 10 §3.2; older → `release X is older than the running Y; not downgrading`;
   equal without `--force` → `release X is the running version`; either deletes the staged
   file), prints (v0.5.18) `release <version>: built from commit <commit> with <go>` when the
   manifest names a commit (10 §1.1), and re-hashes the staged file (`client/cmd/subspace/update.go:90-127`). The first check
   (step 3) saw only the manifest of the `check` call, which may differ.

   **The line about the commit** is printed when `commit` is not empty, whatever `go` is. The two
   fields are independent in a valid manifest (`core/release/release.go:54-80`), so one that names a
   commit and no toolchain is valid, and upstream then prints `release <version>: built from commit
   <commit> with ` with nothing after `with`. A replacement CLI SHOULD leave out ` with` in that case.
   A manifest that names a toolchain and no commit, and one with neither, gets no line.
6. If someone other than root could replace the target or a directory on the way to it (the
   `writableBy` rule of §12.1.11), print `warning: <why>: whoever can write there can replace
   <target>, which runs as root` on stderr and go on (`client/cmd/subspace/update.go:129-131`).
7. Hard links the current binary to `<target>.prev` (replacing an earlier one; since v0.6.0 not when an update that was
   cut short is run again, 10 §6.2 step 4), writes the new
   binary to a new file beside the target (`.<name>.new-*`, mode 0755), syncs it, renames it
   over the target, syncs the directory, and deletes the staged file
   (`client/cmd/subspace/update.go:185-213`). (v0.5.21) What it writes is compared with the signed manifest
   on the way: if it is not exactly the manifest's file, the target stays as it is and the command fails with
   `release: <os>/<arch>/subspace does not match the signed manifest`. What a replacement CLI must do here, and
   what an update that is interrupted leaves behind, is in 10 §6.2 step 4.
8. Runs `<target> install --refresh-unit`; if it prints `refreshed`, restarts with
   `systemctl restart subspace`, otherwise sends the `reexec` op. Either way it then polls
   `status` every 500 ms until `version` equals the new version and, if the tunnel was up
   before, `running` is true, or until `--timeout`.
9. On timeout: rename `.prev` back, re-exec, and fail `update to X failed; still running Y`.
   On success print `updated X -> Y; tunnel up, N peers (M live)` (or `tunnel down`).
10. (`client/cmd/subspace/evict.go:180-219`) If the command runs inside an SSH session that
   came in over the mesh (found before the restart as in `evict-ssh`, 09 §5.7: an sshd among
   this process's ancestors with an established connection to a mesh address), it ends that
   session after printing the outcome: it prints `ending this ssh session: it came in over the
   mesh and doesn't survive the daemon restart`, waits 300 ms and sends SIGTERM to those sshd
   processes. On the rollback path it prints the error itself, ends the session and exits 1. The
   restart cuts inbound mesh connections without closing them, so the session would otherwise
   hang. (Connections on the userspace datapath survive a restart through `flows.json`,
   §12.5.1; the session is ended all the same.)

### 12.1.11 `subspace install`, `subspace uninstall`

`client/cmd/subspace/install.go`. Both require root (`install needs root (sudo subspace
install)`, `uninstall needs root`).

`install [--accept-writable-bin-dir]` (`client/cmd/subspace/install.go:153-231`; its own
argument parsing: any other argument fails with `usage: sudo subspace install
[--accept-writable-bin-dir]`; `-accept-writable-bin-dir` is accepted too):

1. **Binary path check** (`writableBy`, `client/cmd/subspace/install.go:94-146`; new since
   v0.5.12). The service runs `/usr/local/bin/subspace` as root, so whoever can replace that file
   gets root. The file (if it is a regular file) and then every directory from its parent up to
   `/` (the parent after resolving symbolic links; a directory that doesn't exist is skipped)
   must belong to uid 0, must not be writable by others, and may be group-writable only when its
   group is gid 0. The first one that fails gives `<path> belongs to uid <n>, not root`, `<path>
   can be written by every user` or `<path> can be written by group <gid>`. Without
   `--accept-writable-bin-dir` the install then fails with `<why>: whoever can write there can
   replace /usr/local/bin/subspace, which runs as root, and so become root without a password.
   Make it writable by root only, or install anyway with --accept-writable-bin-dir`; with it,
   the same is a `warning:` on stderr. (On Intel Macs with Homebrew, `/usr/local/bin` belongs to
   the admin who installed Homebrew.) Where the platform reports no owners the check passes.
2. If the running executable is not `/usr/local/bin/subspace`, copy it there (mode 0755) through
   a new file beside it that is synced before the rename, as in §12.1.6.
3. Linux: create the system group `subspace` if `getent group subspace` fails
   (`groupadd --system subspace`); write the systemd unit (§12.6.1) to
   `/etc/systemd/system/subspace.service` (0644); `systemctl daemon-reload`;
   `systemctl enable subspace`; **`systemctl restart subspace`** (so that a daemon already
   running is replaced by the new binary; v0.5.12 ran `enable --now`, which left it as it was).
4. macOS: write the plist (§12.6.2) to `/Library/LaunchDaemons/dev.teammirae.subspace.plist`
   (0644); then (`reloadLaunchd`, `client/cmd/subspace/install.go:310-347`)
   `launchctl bootout system/dev.teammirae.subspace` (errors ignored); wait while
   `launchctl print system/dev.teammirae.subspace` still succeeds (the old job has not exited
   yet), every 200 ms, at most 50 times; then `launchctl bootstrap system <plist>`, up to 5 tries
   1 s apart (a bootstrap while the old job is still going fails with `5: Input/output error`).
   If all fail: `<error> (the daemon is not running: retry with sudo launchctl bootstrap system
   /Library/LaunchDaemons/dev.teammirae.subspace.plist)`.
5. Other OSes: error `install is not supported on <GOOS>`.
6. **Wait for the daemon** (`waitDaemon`, `client/cmd/subspace/install.go:314-332`): send
   `status` on `/var/run/subspace.sock` (2 s per try, every 250 ms) until something other than
   "cannot reach the daemon" comes back, for at most 20 s; then print `warning: the daemon does
   not answer on /var/run/subspace.sock yet (<error>)` on stderr and go on. So a `subspace up`
   right after `install` finds the daemon.
7. Print `Installed and started subspace.service.` (macOS: `Installed and started the subspace
   launchd daemon.`) and `Members of the 'subspace' group (macOS: the admin group) can use the
   CLI without sudo. They act for this node: subspace ssh logs them in, with the node owner's SSH
   rights, wherever the mesh policy lets the owner in (a touch where the policy asks for one).`

All tools are run by their paths in the system directories, never through the caller's `PATH`
(`oshook.SystemTool` for `systemctl`, `getent`, `groupadd`, `sshd`, …; `/bin/launchctl` on
macOS).

`install --refresh-unit` (exactly that single argument; used by `update`): on Linux, if
`/etc/systemd/system/subspace.service` exists and differs byte-for-byte from the compiled-in
unit, rewrite it, run `systemctl daemon-reload` and print `refreshed`. Prints nothing
otherwise. It skips the binary path check.

`uninstall` (`client/cmd/subspace/install.go:233-275`):

1. While the daemon still runs, ask it for the mesh root and remove the `setup-host` sshd
   configuration and the installed mesh root exactly as `logout` does (§12.1.4).
2. Linux `systemctl disable --now subspace`, remove the unit, `daemon-reload`; macOS
   `launchctl bootout`, remove the plist; then remove `/var/run/subspace.sock`.
3. **Remove what a dead daemon left** (`removeLeftovers`, `client/cmd/subspace/stopped.go:54-79`):
   the datapath's leftovers (the kernel interface, its nftables table), the unreachable routes
   beneath the mesh ranges of the map saved in the default state directory (only those: the map
   must be present, the node enrolled, and the map's signature valid under the pinned coordinator
   key; `daemon.SavedMeshRanges`, `client/daemon/daemon.go:882-901`; an unreachable route
   elsewhere is someone else's), the host's IPv4 forwarding where an exit node's daemon turned
   it on and did not live to turn it off (since `2b5e305`; only when the note `ip-forward` in
   the default state directory names the running boot, §12.5.1; it prints `turned IPv4
   forwarding off again, as it was before this node became an exit node`), and the system's DNS
   settings (using the default state directory). A daemon that stopped cleanly has removed all
   but the unreachable routes itself, and, on Linux under a held choice of exit, the table that holds the traffic
   (§12.1.15), which goes here (v0.5.22). Prints `removed what the daemon left: <items>` when there
   was something; failures are a `warning:` on stderr.
4. Print `Removed the service, with its interface, its nftables table and the unreachable routes
   beneath the mesh ranges.` (Linux) or `Removed the service (its interface goes with the
   daemon).` (others), followed by ` State and the binary are kept; delete /var/lib/subspace
   (Linux) or /var/db/subspace (macOS) to discard the node's keys.`

A drop-in replacement client SHOULD keep the binary path, unit path and launchd label, because
`update` (§12.1.10) and existing installations rely on them.

`install` creates only the CLI group; the gate socket's group (`midway` by default, §12.2.1)
is created by whoever installs midway (`deploy/next/install-midway.sh:99-102`, §12.6.5), before
the daemon starts.

### 12.1.12 `subspace ping`

`client/cmd/subspace/ping.go:17-121`. Usage `subspace ping [--socket PATH] [ping options] node`.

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
  where `<path>` is the peer's `path` (`relay:<name>` for a relayed peer) and `<fqdn>` is the
  peer's `name` when it has no FQDN (a peer this node may only answer), and, when the peer's
  `may_open` is false, `note: <name> accepts no connections from this node, so it drops echo
  requests; the tunnel may still be fine`.
- It runs `ping` from `PATH` (`ping6` if the address is IPv6 and `ping6` exists) with the
  passthrough options and the peer's `mesh_ip`, as a child with the terminal attached.

Exit status: **the exit status of `ping`** if it exited normally, 1 if it was killed by a
signal; errors before `ping` starts exit 1 (`ping not found` if there is no `ping`).

### 12.1.13 `subspace evict-ssh`

`client/cmd/subspace/evict.go`, `evict_linux.go`, `evict_darwin.go`, `evict_other.go`. Usage
`subspace evict-ssh [-n] [--socket PATH]` (Go `flag`; extra arguments fail with
`usage: subspace evict-ssh [-n]`). Without `-n` it needs root (CLI check,
`needs root (sudo subspace evict-ssh)`). It uses the `status` op only; the session discovery
and the signals are local. Behavior, output and platform support are in 09 §5.7. With no mesh
address in `status` it fails with `no mesh address (is the node enrolled and up?)`; with no
matching session it prints `no inbound ssh sessions over the mesh` and exits 0.

A process is signalled only while it is still the process that was found
(`client/cmd/subspace/evict.go:105-167`): each sshd pid is held together with its start time and
command name (Linux: `/proc/<pid>/stat`, command and field 22; macOS: `ps -o lstart=,comm=`),
pids whose command no longer contains `sshd` are dropped, and SIGTERM and the SIGKILL 2 s later
are sent only if that identity is unchanged, so a pid that was reused in between is not
signalled.

### 12.1.14 Terminal escaping of output (informative)

`client/cmd/subspace/clean.go`. Much of what the CLI prints comes from elsewhere: the
coordinator's map (names, owners, endpoints), relays (names, refusal texts), peers, and error
texts that quote what a server sent. None of it reaches the terminal raw:

- `clean` leaves printable text in any script unchanged and replaces every other character by a
  visible escape: `\n`, `\t`, `\r`; other C0 controls and DEL as `\xNN`; bytes that are not
  UTF-8 as `\xNN`; everything else that Go's `unicode.IsPrint` rejects (C1 controls,
  bidirectional and other format characters, unassigned and private-use code points, spaces
  other than U+0020) as `\uNNNN` or `\UNNNNNNNN`.
- Every string in a `Status` the CLI receives is cleaned once on arrival (struct fields, slice
  elements, map keys and values; byte slices are left alone), so every text form of `status`,
  `peers`, `exit`, `ping`, `doctor` and `update` prints cleaned values. The final `subspace:
  <error>` line is cleaned too.
- `--json` output is not cleaned (its values are for parsers) but passed through `jsonSafe`:
  every character `clean` would escape that `encoding/json` left as is becomes a JSON `\uNNNN`
  escape (a surrogate pair above U+FFFF). The document decodes to the same values.

A replacement CLI SHOULD do the equivalent: a node name, relay name or error text is chosen by
another party and is often printed in root's terminal.

### 12.1.15 `subspace exit` (new in v0.6.0-next)

`client/cmd/subspace/main.go:298-377`, `client/daemon/exit.go:448-573`. Usage
`subspace exit [--socket PATH] [--fallback] [NODE|off]` (Go `flag`: the flags come first). More
than one argument fails with `usage: subspace exit [--fallback] [NODE|off]`; `--fallback` with
no argument or with `off` fails with `usage: subspace exit --fallback NODE`. Any caller that can
open the CLI socket may run it, the CLI group included: the node's users choose where their
traffic goes (§12.2.4).

- No argument: `{"cmd":"exit"}` (show).
- `off`: `{"cmd":"exit","name":"off"}`: no exit node; internet traffic goes out directly.
- `NODE`: `{"cmd":"exit","name":"<NODE>"}`: send this node's internet traffic (IPv4) through
  that exit node, and **hold it to the exit**: while the exit is not available, the traffic
  stays routed into the tunnel and is dropped there, and names are looked up through the tunnel
  or not at all, until the exit is back or someone runs `subspace exit off` (05 §12).
- `--fallback NODE`: `{"cmd":"exit","name":"<NODE>","fallback":true}`: the same exit without
  the hold: while the exit is not available, internet traffic goes out directly.

**Changed since `2b5e305` (security-relevant).** Until then every choice behaved as `--fallback`
does now, and there was no flag. In v0.5.16 a request without `fallback` is a held choice. A
replacement daemon MUST read an `exit` request whose `fallback` is absent or false as a held
choice, and a replacement CLI MUST send `fallback: true` only when the user asked for it.

`NODE` is the exit's **node name** (the map peer's `name`) or, since `2b5e305`, its **FQDN**,
which is what tells two exits of the same name apart. A value without a dot must be a valid DNS
label as the coordinator checks them (`validate.Label`: 1–63 bytes of `a-z`, `0-9` and inner
`-`, not a reserved label; `core/validate/validate.go:67-94`); a value with a dot must be a
domain name (`validate.Domain`, `core/validate/validate.go:115-132`: 1–253 bytes, at least two
labels, each a valid label or a reserved one). The CLI does not lowercase it. Otherwise the
daemon answers `exit node name "<NODE>": must be 1-63 characters`, `exit node name "<NODE>":
only lowercase letters, digits and inner hyphens are allowed` or `exit node name "<NODE>" is
reserved`, and for a value with a dot `exit node domain "<NODE>": must be 1-253 characters`,
`exit node domain "<NODE>": must have at least two labels` or `exit node domain "<NODE>": name
"<label>": …`. The reserved labels are those of 00 §5.2; since the v0.6.0-next contract they
include `midway` (and no longer `zeropoint`), so `subspace exit midway` is refused even when the
map lists an exit node of that name (05 §12.1).

**A name is taken only if it can be put into effect now** (since `2b5e305`; `SetExit`,
`client/daemon/exit.go:448-522`). Otherwise the daemon changes nothing and answers `exit node
<NODE> not chosen: <why>`:

| `<why>` | When |
|---|---|
| `this node's tunnel runs on kernel WireGuard, which can't use an exit node (the daemon's -userspace)` | The tunnel runs on the kernel datapath. Or the tunnel is down and the next session would use the kernel datapath with this choice saved (§12.1.2): on Linux, `--kernel`, or `--fallback` on a host that is not behind NAT. |
| `this node is quarantined` | The tunnel runs and the current map is the quarantined one. |
| `this node has no current network map (the coordinator has not been reached)` | The tunnel runs and holds no map, or the map's lease is over. |
| `the map has no exit node <NODE> for this node (master node exit)` | The tunnel runs and no peer of the current map has `exit: true`, a non-empty `name`, and that `name` equal to `<NODE>` or that `fqdn` equal to it without regard to case. |
| `the map has more than one exit node called <NODE>: choose it by its full name (subspace peers)` | Several such peers. |

With the tunnel **down** only the datapath is judged; no map is consulted. `off` is always
taken.

**The choice is of a node (v0.5.18).** With the name the daemon keeps the node id of the peer the
name stands for in the current map (`exit_node_id`, §12.5.1; empty when the choice is made with
the tunnel down, and then taken from the first map that has the name). When a later map shows
that name under **another node id**, the exit is not used and `exit_error` is `the exit node
<NODE> is now another node (it was enrolled again, or another node took the name): choose it
again to use it (subspace exit <NODE>)`; under a held choice the node's internet traffic is
BLOCKED meanwhile, like for any exit that is not available. `subspace exit <NODE>` run again
takes the node the name stands for now (04 §12.7; 05 §12.1).

The daemon saves the choice in `state.json` as `exit_node`, `exit_hold` and (v0.5.18) `exit_node_id` (§12.5.1; `exit_hold`
is true unless the request said `fallback`; all survive restarts and `down`, and `logout`
clears them), applies the current map again at once (or, with no map yet, puts the session under
the choice), and answers with the status. If a name can't be saved, the earlier choice stays and
the answer is `the choice of exit node could not be saved, and is not in effect: <error>`; `off`
takes effect even when it can't be saved (the save error is returned with the status). The CLI
prints the exit line of §12.1.5, or `no exit node: internet traffic goes out directly` when that
line is empty; on an error it prints `subspace: <error>` and exits 1.

**A choice saved earlier.** A `state.json` written before `exit_hold` existed carries `exit_node`
alone. Such a choice goes on as it was made, without the hold (`exit_hold` false,
`client/state/state.go:50-57`); `subspace exit NODE` makes it a held one. A saved choice is not
checked again at start: a name that is no exit in the map stays chosen, and the status says what
that means.

**What is in effect** is in the status (§12.2.5). While the tunnel runs, exactly one of these
holds for a node with a choice (`applyExitLocked`, `useExitLocked`, `unrouteExitLocked`,
`client/daemon/exit.go:164-301`; routes, sockets and the peer's allowed IPs are in 05 §12):

- **in use** (`exit_active`): the map is usable (lease valid, not quarantined), lists exactly one
  exit by that name which is configured as a peer (04: the coordinator makes a node an exit for
  the nodes of users it names with `master node exit`, §12.3.6), the datapath is the userspace
  one, and the daemon found the physical interface with the default route and pinned its own
  sockets to it;
- **blocked** (`exit_blocked`): internet traffic is routed into the tunnel and nothing carries
  it. This is a held choice whose exit is not available, and `exit_error` says why;
- **out directly** (neither): a choice without the hold whose exit is not available, a choice the
  datapath can't serve, or routes that could not be put in; `exit_error` says why.

| `exit_error` | When |
|---|---|
| `this node's tunnel runs on kernel WireGuard, which can't use an exit node (the daemon's -userspace)` | kernel datapath (a choice saved earlier; out directly) |
| `this node is quarantined` | the map is the quarantined one |
| `this node has no current network map (the coordinator has not been reached)` | no map yet, or its lease is over |
| `the map has no exit node <NODE> for this node (master node exit)` | no peer of that name or FQDN with `exit: true` in the current map |
| `the map has more than one exit node called <NODE>: choose it by its full name (subspace peers)` | several |
| `the map's exit node <NODE> is not among this node's peers (see the errors above)` | the map lists the exit, but it was not configured as a peer (04: no address in the mesh ranges, or an address held twice) |
| the error of finding the physical interface with the default route | `bypass.Default` failed (05 §12.2). Held: blocked until the network has a default route. Not held: out directly. Also in `status.error` as `using the exit node: <error>` |
| `internet traffic can't be routed into the tunnel: <error>` | the exit routes could not be added: out directly, held or not, and tried again. Also in `status.error` as `routing internet traffic into the tunnel: <error>` |
| `internet traffic still goes into the tunnel: <error>` | the exit routes could not be removed (after `off`, or when a choice without the hold lost its exit): tried again; `status.error` has `removing the exit routes: <error>` |
| `""` | the exit is in use, none is chosen, or the tunnel is not running (`exit_active` and `exit_blocked` are false too) |

Until `2b5e305` the kernel-datapath text was `this datapath can't use an exit node (it needs the
userspace one)`, and a chosen exit that was not in use always meant "out directly": there was no
blocked state.

A node whose own map makes it an exit (`self.exit`, `exit_clients`, 04) serves as one only on the
userspace datapath. `status.exit_clients` is the number of clients the datapath was given, and
`status.exit_serve_error` (new) says why the node is not forwarding for the clients the map
names: on the kernel datapath `this node's tunnel runs on kernel WireGuard, which can't forward
for the exit's clients (the daemon's -userspace)` (until `2b5e305` the session error said
`serving as an exit node: needs the userspace datapath`; nothing is put in `status.error` for
this now); otherwise the error of installing the exit's forwarding (also in `status.error` as
`serving as an exit node: <error>`, with `exit_clients` 0), or what the datapath finds wrong
with it later while it serves (05 §12.3). `status.exit_serve_warning` (new in v0.5.22) says what the node
does without while it does forward: its kernel can't limit how many connections one client has open, or how
fast it opens them (§12.2.5, [04 §13.4](04-netmap-and-policy.md)).

**While the daemon restarts** (new in v0.5.22; Linux). Under a held choice, internet traffic stays held when the
daemon is stopped with the tunnel up, runs its new binary (`reexec`), or replaces a session that failed: until the
next session has taken over, and for **60 s** at most ([04 §12.9](04-netmap-and-policy.md), which has the rules
and who else ends it). Before, it went out directly in between. What a user sees of it:

- After `systemctl stop subspace` the host has no internet for up to a minute, then it goes out directly.
  `subspace exit off` or `subspace down` **before** the stop avoids that; after it, `nft delete table inet
  subspace_out` ends it (docs/operations.md, "Troubleshooting"). `uninstall` ends it at once.
- After a daemon that was killed the same minute counts from `service-stopped` (§12.1.16). Where nothing runs that
  command (a container, a daemon started by hand), the hold ends by itself within 10 minutes of the daemon's last
  sign of life.
- `status` can't show it, for there is no daemon to ask, or a daemon whose tunnel is not up yet: with that one
  `subspace exit` says that traffic goes out directly, also while it is still held.
- Not on macOS, not for a `--fallback` choice, and not from the host's boot to the daemon's first start.

**Interop notes.**

- With the tunnel taken down (`subspace down`) nothing is held: a chosen exit, held or not, leaves internet traffic
  going out directly until `subspace up`, and `subspace exit` says so (`exit node <NODE> chosen;
  the tunnel is down, so internet traffic goes out directly (subspace up)`).
- A name chosen while the tunnel is down is not checked against a map. A mistyped name chosen
  then, with the hold, blocks the node's internet traffic from the next `subspace up` until
  `subspace exit off`.
- On a Linux host that runs the kernel datapath (not behind NAT, no `--userspace`), `subspace
  exit NODE` is refused while the tunnel is up. `subspace down`, `subspace exit NODE`, `subspace
  up` works: the held choice makes the next session use the userspace datapath (§12.1.2).

### 12.1.16 Hidden commands: `service-stopped`, `dns-watchdog` (new in v0.6.0-next, informative)

Neither appears in the usage text; both are run by the service machinery, not by people.

**`subspace service-stopped`** (`client/cmd/subspace/stopped.go:20-79`) is the systemd unit's
`ExecStopPost` (§12.6.1): it runs once the daemon has stopped, whatever stopped it. Arguments
fail with `usage: subspace service-stopped`; a non-root caller gets `service-stopped needs
root`. It sends `status` on `/var/run/subspace.sock` with a 5 s deadline; if a daemon answers
(one run by hand), it prints `a daemon answers on /var/run/subspace.sock; leaving its tunnel
alone` and exits 0. Otherwise it removes what a daemon that did not stop cleanly (SIGKILL, a
crash, the OOM killer) left behind, as a clean stop does itself: the kernel WireGuard interface,
the datapath's nftables table, and the system's DNS settings (default state directory), printing
`removed what the daemon left: <items>`. Since `2b5e305` it also turns the host's IPv4
forwarding off again when the note `ip-forward` in the default state directory says that an
exit node turned it on in this boot and has not put it back (§12.5.1, 05 §12.3), printing
`turned IPv4 forwarding off again, as it was before this node became an exit node`; forwarding
that was on before, or that the note does not cover, is left alone. The unreachable routes
beneath the mesh ranges stay, so that nothing leaks until the next start. So does (v0.5.22), where
the saved state is enrolled, up and has a held choice of exit, the table that holds the node's
traffic to the exit, for 60 s at most from then on, never longer than it had left
(`daemon.SavedExitHeld`, `client/daemon/daemon.go:903-913`; §12.1.15); in any other case that table
is removed with the rest. Under `Restart=always` it runs between the old process and the new one, which builds all of it again.

**`subspace dns-watchdog STATE_DIR`** (`client/cmd/subspace/main.go:189-214`,
`client/oshook/dnswatch.go:23-46,123-140`), macOS: on start the daemon runs its own binary as
`dns-watchdog <state dir>` in a session of its own, with a pipe as its stdin whose only write end
the daemon holds. The watchdog ignores SIGINT, SIGHUP, SIGTERM and SIGPIPE, takes an exclusive
lock on `<state dir>/dns-watchdog.lock` (mode 0600, created without following a link; it waits
while an earlier watchdog holds it), writes `ready\n` on stdout, and waits for its stdin to end,
which happens when the daemon exits however it exits. It then puts the system's DNS back
(`RestoreDNS`, 04 §14.2) and exits. The daemon waits up to 10 s for `ready`; if it is late, the
daemon logs `DNS watchdog` with `the DNS watchdog is waiting for an earlier one to finish` and
goes on. The argument must be one absolute path (`usage: subspace dns-watchdog STATE_DIR
(started by the daemon)`). On other OSes the daemon does not start it.

### 12.1.17 `subspace rename` (new in v0.5.15)

`client/cmd/subspace/main.go:379-418`, `client/daemon/rename.go:16-59`. Usage
`subspace rename [--socket PATH] <new-name>`. The node's owner renames the node from the node
itself; an admin renames any node with `master node rename` (§12.3.6), and an owner can also do
it on the account page (02). Anything but exactly one argument after the flags, and an unknown
flag, fails with `usage: subspace rename [--socket PATH] <new-name>` and exit status **1** (the
CLI parses these flags itself, so a bad flag does not exit 2). The op needs a root caller
(§12.2.4): a rename changes the node's name and certificate for everyone.

1. The CLI checks the name as the coordinator checks a new node's name, before anything is sent
   (`validate.NodeName`, `core/validate/validate.go:32-62`; 00 §5.2, §5.7): a valid label
   (`name "<s>": must be 1-63 characters`, `name "<s>": only lowercase letters, digits and inner
   hyphens are allowed`, `name "<s>" is reserved`), none of the names reserved for nodes (`name
   "<s>" is reserved for nodes`: `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`,
   `localdomain`, `broadcasthost`, `ip6-localhost`, `ip6-loopback`, `ip6-localnet`,
   `ip6-allnodes`, `ip6-allrouters`), and no top-level domain (`name "<s>" is a top-level
   domain, and names under it would lead to this node: pick another, such as <s>-1`). The CLI
   does not lowercase the name. A failure prints `subspace: <text>` and exits 1.
2. It sends `{"cmd":"rename","name":"<new-name>"}`. The daemon checks the name again, needs a
   running tunnel (`the tunnel is down (subspace up)`), and asks the coordinator over the node's
   own certificate (`POST /api/v1/node/rename`, 20 s timeout; 03). A coordinator that answers
   404 or 405 (one older than v0.5.15) gives `the coordinator can't rename nodes yet (it is
   older than this client); ask an admin (master node rename)`. Any other refusal is the
   coordinator's and is passed on in its words (03 §12: a name that is taken, a relay or gate host,
   a node that is not active, too many renames of the node or, from v0.5.22, of its owner's nodes, or no room for
   the certificates the node would need again).
3. A node that already has the name is left alone: the response has `old_name` equal to `name`
   and `renewed` true, and the CLI prints `this node is already named <name>`.
4. Otherwise the coordinator has revoked the node's certificates, which name the old FQDN, and
   answers every call of the node but a renewal with 409 until it has renewed (03). The daemon
   sets the state's `name` to the new name (§12.5.1; written with the next save) and renews at
   once, with at most 60 s for it. The renewal stores the new certificate and `fqdn`, opens a new
   connection to the coordinator and registers again with the relays. `renewed` says whether it
   worked; when it did not, the daemon only logs `renaming: the node certificate could not be
   renewed yet; the next call renews` and the response is still a success: the 409 of the next
   call makes the node renew.
5. The CLI prints `<old_name> is now <name>` and, when `renewed` is false, a second line `its
   certificate is renewed automatically on the next call to the coordinator`. Both names pass
   through the terminal escaping (§12.1.14).

After a rename the daemon keeps what is bound to the name current as after a rename by an admin:
the `setup-host` drop-in and its certificate (§12.1.9), and the managed sshd's host certificate
and login binding (09 §5).

The daemon gives the call 90 s on the socket (§12.2.2). **Interop note:** the v0.6.0 CLI waits
30 s for the response, as for every op but `release`. When the rename and the renewal together
take longer than that, the CLI fails on reading the response although the daemon completes
both; `subspace status` then shows the new FQDN. A replacement CLI SHOULD wait 90 s.

---

### 12.1.18 The mascot on a terminal (new in v0.5.20, informative)

Upstream's client draws its mascot, a picture of a few lines made of block characters, with an empty line before and
after it, in four places (`client/cmd/subspace/mascot.go`, `client/cmd/subspace/main.go:62-72,287,428-430`):

| Where | Written to |
|---|---|
| `subspace` without a command, before the usage text | stderr |
| `subspace version`, before the version line | stdout |
| `subspace up` that enrolled the device, before `Enrolled as <fqdn>.` | stdout |
| `subspace down` on an enrolled node whose tunnel is down after it, before the status block (another picture, asleep) | stdout |

Only when that stream is a terminal, by the test of the styled form (§12.1.5), whose rules for colour and for
characters beyond ASCII apply. `status`, `peers`, `--json`, `up` on an enrolled node and everything written to a pipe
or a file never have it, so what a script reads is what it was: `subspace version` in a pipe is still the one line of
§12.1. A program that runs these commands on a pseudo-terminal MUST be ready for lines before the ones it looks for.

The picture (`client/cmd/subspace/art/sub.txt`) is not under the license of the code: its rights are reserved
(`TRADEMARKS.md` upstream). A replacement leaves it out or draws something of its own; nothing depends on it.

## 12.2 Daemon control socket (normative (drop-in))

Source: `client/daemon/socket.go`, `client/daemon/commands.go`, `client/daemon/daemon.go`,
`client/daemon/update.go`, `client/daemon/exit.go`.

The `subspace` CLI and `midway` (11) talk to the daemon over these sockets. A replacement
client MUST implement them exactly as below, or `midway serve`/`midway routes` on the same
host and the v0.6.0 CLI stop working. A replacement CLI MUST work against a v0.6.0
daemon.

### 12.2.1 Paths, permissions and authorization

The daemon listens on two sockets with the same framing (§12.2.2)
(`client/daemon/daemon.go:216-288`):

| Item | CLI socket | Gate socket |
|---|---|---|
| Path | `/var/run/subspace.sock` on Linux and macOS (`client/daemon/daemon.go:77-78`); `--socket` | `/var/run/subspace-gate.sock` (`client/daemon/daemon.go:80-84`); `--gate-socket`, empty disables it |
| Type | Unix-domain stream socket | Unix-domain stream socket |
| Owner/group | The daemon removes any existing file at the path, listens, then `chown(path, 0, gid)` where gid is group `subspace` (Linux) or `admin` (macOS). | Same, with the group from `--gate-group` (default **`midway`**). |
| Mode | `0660` when that group exists and the chown succeeded; otherwise `0600` (root only). | Same. |
| Ops answered | all (§12.2.4), authorized per caller | `gate` only; anything else gets `this socket only answers gate` |
| Failure to listen | the daemon exits with the error | logged (`gate socket unavailable`); the daemon runs without it |

Because the daemon removes whatever file is at the CLI socket's path before it listens, it first
makes sure no other daemon answers there (§12.1.2); one that does makes it exit with status 3.

The file mode decides only who may connect. **What a caller may do** on the CLI socket is decided
per op from the peer's credentials, read from the connection (`SO_PEERCRED` on Linux,
`LOCAL_PEERCRED` on macOS; `client/daemon/peercred_linux.go`, `client/daemon/peercred_darwin.go`):
the caller is *privileged* when its uid is 0 or equals the daemon's effective uid
(`client/daemon/socket.go:63-81`). If the credentials can't be read — always on other OSes
(`client/daemon/peercred_other.go`) — the caller is unprivileged. The authorization table is in
§12.2.4 (`authorize`, `client/daemon/commands.go:179-197`). The gate socket does no credential check:
whoever can open it gets `gate`.

midway's service user SHOULD be in the gate socket's group (`midway`) and needs no access to
the CLI socket (11 §3). A gate host set up for ≤ v0.5.14 has a `zeropoint` group instead: with the
new default the socket falls back to mode 0600 (root only) unless a `midway` group exists or the
daemon is started with `--gate-group zeropoint`.

### 12.2.2 Framing

- One request per connection. The client connects, writes **one JSON object** (Go
  `json.Encoder` writes it followed by `\n`), and reads **one JSON object** back. The daemon
  then closes the connection.
- The daemon decodes with `json.NewDecoder` (unknown fields are ignored; no
  `DisallowUnknownFields`). It does not need the trailing newline: the object ends at its
  closing brace. A replacement daemon MUST accept a request without a trailing newline and MUST
  NOT require the client to half-close.
- The response is written with `json.Encoder` (one line + `\n`).
- If the request is not valid JSON, the daemon closes the connection **without** a response
  (except for an oversize request, below).
- A well-formed request that the caller may not run gets a response with only the zero
  `status` and the `error` text (§12.2.4); the op is not run.
- **Bounds** (`client/daemon/socket.go:99-187`). A daemon MUST bound what one caller can cost
  it; v0.6.0 does it like this, and a replacement CLI or midway MUST tolerate each of these
  answers:
  - Request size: at most 64 KiB (65536 bytes) is read. A request that is still not a complete
    JSON object after that gets `{"status":{…zero…},"error":"request too large"}` and the
    connection is closed.
  - Time to send the request: 10 s from accept; after that the connection is closed without a
    response.
  - Time to answer: 30 s from the moment the request is decoded; 6 minutes
    (`LongCallTimeout`) when `cmd` is `release` and the caller is authorized; 90 s
    (`renameCallWait`, `client/daemon/rename.go:16-18`) when `cmd` is `rename` and the caller is
    authorized; 85 s when `cmd` is `gate` with a non-zero `known_version` (the call may be held,
    §12.2.4). (`client/daemon/commands.go:103-124,153-154`, `client/daemon/socket.go:178-180`.)
  - Concurrency: at most 16 connections from privileged callers on the CLI socket, 32 from
    other callers on the CLI socket, and 8 on the gate socket are served at a time, counted
    separately. One more gets `{"status":{…zero…},"error":"the daemon is answering too many
    callers; try again in a moment"}` at once and is closed. A caller that gets this SHOULD
    retry after a short wait.
- The v0.6.0 CLI uses a 2 s connect timeout and a 30 s (6 min for `release`) call timeout
  (`client/daemon/socket.go:279-304`); it has no longer one for `rename` (§12.1.17). A connect
  failure is reported as `no permission to talk
  to the subspace daemon: run this with sudo, or add your user to the <subspace|admin> group`
  when the socket exists but may not be opened (`EACCES`), and as `cannot reach the subspace
  daemon (is it running?)` otherwise (`client/daemon/socket.go:234-240`).
- Requests on separate connections are served concurrently.

### 12.2.3 Request object

`client/daemon/socket.go:17-40`. `fallback` is new since `2b5e305`; so are the `rename` use of
`name` and the `requester` field inside `ssh`.

| JSON name | Type | omitempty | Meaning |
|---|---|---|---|
| `cmd` | string | no | Op name (§12.2.4). |
| `server` | string | yes | `up`: coordinator URL. |
| `ca_file` | string | yes | `up`: extra CA PEM file path. |
| `tranche` | string | yes | `up`: tranche name. |
| `name` | string | yes | `up`: node name; `cert`: service label; `release`: `"check"` or empty; `sshserver`: `on`/`off`/`unguarded`/`status`/empty; `exit`: a node name or FQDN, `off`, `status` or empty; `rename`: the node's new name. |
| `fallback` | bool | yes | **New.** `exit` with a node name: `true` asks for the choice without the hold (while the exit is unavailable, internet traffic goes out directly); absent or `false` is the held choice (§12.1.15). Ignored with `off`, `status` and an empty `name`, and by every other op. |
| `ssh` | object (`SSHCertRequest`) | yes | `sshcert` only. Fields `target`, `principal`, `public_key`, `approval` (omitempty), and `window_token` and `requester` (both omitempty), which the daemon **ignores** on the socket: it sets them itself (§12.2.4); see 09. |
| `key` | string | yes | `sshhost`: the sshd public key as an authorized_keys line. |
| `fingerprint` | string, or absent | yes (a Go `*string`: absent when nil) | `up`: the coordinator fingerprint to insist on (§12.1.3). Absent (or JSON `null`) means none was given. **Present means one was given, even when it is `""`**: a daemon MUST answer a present value with no hex digit in it with the error `the fingerprint given is empty; …` and MUST NOT enroll as if none had been given. |
| `known_version` | uint64 | yes | `gate`: the `version` of the gate configuration the caller holds; 0 or absent asks for the configuration whatever its version (§12.2.4, 11 §3). |

### 12.2.4 Response object and ops

`client/daemon/socket.go:42-61`. `old_name` and `renewed` are new in v0.5.15.

| JSON name | Type | omitempty | Meaning |
|---|---|---|---|
| `status` | object (`Status`, §12.2.5) | **no** (always present; a zero `Status` for ops that don't fill it) | Daemon state after the op. |
| `error` | string | yes | Error text; empty/absent on success. |
| `cert_pem` | `[]byte` → base64 (std, padded) | yes | `root`: root CA PEM; `cert`: chain PEM. |
| `key_pem` | `[]byte` → base64 | yes | `cert`: PKCS#8 private key PEM. |
| `name` | string | yes | `root`: root CA subject CN; `cert`: the issued FQDN; `rename`: the node's name after the call. |
| `old_name` | string | yes | **New.** `rename`: the node's name before the call; equal to `name` when the node had that name already. |
| `renewed` | bool | yes | **New.** `rename`: the node certificate was renewed into the new name already (also true when nothing had to change); absent when the renewal is still to come (§12.1.17). |
| `ssh` | object (`SSHCertResponse`, 09) | yes | `sshcert`. |
| `ssh_host` | object (`SSHHostResponse`, 09) | yes | `sshhost`. |
| `gate` | object (`GateConfig`, 11) | yes | `gate`. |
| `unchanged` | bool | yes | `gate` with `known_version`: the configuration is still that version; `gate` is then absent. |
| `release` | object (`ReleaseInfo`, §12.2.6) | yes | `release`. |

Errors are always in-band: the daemon answers every well-formed request with a response
object, and any failure is a non-empty `error` (sometimes alongside a `status`). On the CLI
socket an unknown `cmd` gets `{"status":{…zero…},"error":"unknown command"}`; on the gate socket
every `cmd` other than `gate` gets `{"status":{…zero…},"error":"this socket only answers gate"}`.

**Authorization (normative (drop-in)).** The "Who" column says which CLI-socket callers may run
the op (`authorize` and the table `commands`, `client/daemon/commands.go:12-164,179-197`): **any** = anyone who can connect; **root** =
privileged callers only (§12.2.1). A refused caller gets
`{"status":{…zero…},"error":"this command needs root (run it with sudo)"}`. A replacement daemon
MUST NOT allow more to unprivileged callers than this table (letting a group member pick the
coordinator would let them choose the user CA the managed sshd trusts, 09 §1.1; letting one run
`ssh server unguarded` would expose sshd to the machine's other networks), and SHOULD NOT allow
less, or the v0.5.22 CLI loses commands for group members. (From v0.5.22 on upstream has each op in
one table, with who may call it, how long it may take and what it does: an op that names no caller
besides root is root's. No rule changed with it.)

**Pending enrollment is root's** (`client/daemon/socket.go:183-199`). In every response to an
unprivileged caller, whatever the op, `status.enroll` is reduced to `expires_at` and
`fingerprint`; `user_code` and `verification_url` are sent as empty strings. Whoever enters that
code on the approval page, signed in as themselves, becomes the node's owner, and `status` is
open to the whole CLI group while only root may enroll. A replacement daemon MUST NOT send the
user code or the verification URL of a pending enrollment to an unprivileged caller.

| `cmd` | Who | Request fields | Effect | Response fields set | Errors (text) |
|---|---|---|---|---|---|
| `up` | any, if the node is enrolled and `server`, `ca_file`, `tranche` and `name` are all empty (`fingerprint` does not matter); otherwise root | `server`, `ca_file`, `tranche`, `name`, `fingerprint` | §12.1.3. Returns immediately; enrollment proceeds in the background. | `status` (with `enroll` while waiting); also on errors | `already enrolled with <s>; run subspace logout first`; `already enrolled with the coordinator whose fingerprint is <a>, not <b>; run subspace logout first`; `not enrolled: give --server and --tranche`; `the fingerprint given is empty; …`; `the coordinator sent no fingerprint to compare with the approval page: not enrolling`; `the coordinator's fingerprint is <a>, not the expected <b>: not enrolling`; enrollment-start errors (HTTP/TLS). |
| `down` | any | — | Stop tunnel, remove the unreachable routes beneath the mesh ranges, `up=false`, save (§12.1.4). | `status`, also with the error | (v0.6.0) the save error of §12.1.4; none before |
| `logout` | root | — | Stop tunnel, remove the unreachable routes, end a pending enrollment, discard enrollment and keys, generate new keys, save (§12.1.4). | `status`, also with the error | (v0.6.0) the save error of §12.1.4; none before |
| `status` | any | — | — | `status` | none |
| `root` | any | — | — | `cert_pem` (one `CERTIFICATE` PEM block of the pinned root), `name` (its CN) | `not enrolled` |
| `cert` | root | `name` | Generate ECDSA P-256 key; request a service certificate for `<name>` (20 s timeout; 03); check the answer (§12.1.6). | `cert_pem` (chain, leaf first), `key_pem`, `name` (leaf `DNSNames[0]`) | `the tunnel is down (subspace up)`; coordinator errors; `coordinator returned no certificate`; `coordinator returned a bad certificate: …`; `coordinator returned a certificate for another name or key` |
| `sshcert` | any | `ssh` | Forward to the coordinator (20 s timeout; 09), with `requester` set to the caller's local user, the caller's own touch-window token added, and `approval` passed on only when it was given to this caller (below). | `ssh` (has `certificate`, or `approve_url`+`approval` when touch is pending; never `window_token`) | `missing request`; `the tunnel is down (subspace up)`; coordinator errors |
| `sshhost` | root | `key` | Forward a host-cert request (20 s; 09). | `ssh_host` | `the tunnel is down (subspace up)`; coordinator errors |
| `gate` | any (and the only op on the gate socket) | `known_version` | Fetch this gate node's route table (20 s; 11), or wait for it to change (below). | `gate`, or `unchanged` | `the tunnel is down (subspace up)`; coordinator errors (e.g. node not in a gate tranche) |
| `release` | any with `name` = `check`; otherwise root | `name` (`"check"` or empty) | Fetch and verify the signed release; check its freshness against `<state>/release-sequence` and raise that (10 §3.2, §6.1; a record that can't be read or written gives a warning, §12.2.6); unless `check`, refuse a release older than the daemon (and any release when the daemon's own version can't be ordered and it runs without `--allow-dev-update`, §12.1.10), then put this platform's binary into `<state>/update/`, downloading a delta or the whole file where it has to (§12.1.10 step 5), and verify it (5 min timeout for the whole op; 10). | `release` | `the tunnel is down (subspace up)`; `coordinator: …`; verification errors; `release: the manifest of <v> has no expiry or sequence, and such manifests are not accepted after 2027-06-01` (from that day); `release <v> is older than the running <r>; not downgrading`; `the offered version "<v>" is not a release (vX.Y.Z): not updating` and `this build's version is "<v>", which can't be placed among the releases, …`; `release <v> has no build for <os>/<arch>` |
| `reexec` | root | — | After ~200 ms: stop the tunnel (saved `up` unchanged; a node held to an exit stays held, §12.1.15), remove the CLI socket, `execve` its own binary path with the original argv and environment. On exec failure it re-listens on the CLI socket and restarts the tunnel. | (zero `status`) | `the daemon's binary is missing or not executable` |
| `sshserver` | any with `name` = `status` or empty; root for `on`, `off`, `unguarded` and any other value | `name` = `on`\|`off`\|`unguarded`\|`status`\|"" | `on`/`off`/`unguarded`: set and persist `ssh_server_off` = (`name` is `off`) and `ssh_server_unguarded` = (`name` is `unguarded`), poke the sshd manager (`client/daemon/daemon.go:1232-1248`, §12.1.9). | `status` (also with a save error) | `ssh server: want on, off, unguarded or status`; save errors (v0.6.0: `in effect until the daemon's next start only: it can't be saved: …`) |
| `exit` (new in v0.6.0-next) | **any**, enrolled or not | `name` = node name or FQDN \| `off` \| `status` \| "", `fallback` | `status`/"": none. `off`: clear the exit choice. A name: check it, refuse it unless it can be put into effect now, persist it as `exit_node` with `exit_hold` = not `fallback`, re-apply the current map (`client/daemon/exit.go:448-537`, §12.1.15). | `status` (with the exit fields of §12.2.5), also with every error | `exit node name "<n>": …`, `exit node domain "<n>": …`; `exit node <n> not chosen: <why>`; `the choice of exit node could not be saved, and is not in effect: <error>`; for `off` the save error alone (the exit is off all the same) (§12.1.15) |
| `rename` (new in v0.5.15) | root | `name` = the new node name | Check the name, ask the coordinator to rename this node (20 s), then renew the node certificate into the new name (up to 60 s) (`client/daemon/rename.go:20-59`, §12.1.17). The daemon allows the call 90 s. | `name`, `old_name`, `renewed`; zero `status` | the name errors of §12.1.17; `the tunnel is down (subspace up)`; `the coordinator can't rename nodes yet (it is older than this client); ask an admin (master node rename)`; coordinator errors (03). With an error, `name`, `old_name` and `renewed` are absent. |

Notes:
- `exit` is open to every caller on purpose (`client/daemon/commands.go:140-148`): choosing an
  exit changes where this node's own internet traffic goes, not what the node trusts or serves.
  The choice is the node's, not the caller's: a later `exit` by anyone replaces it. Since `2b5e305`
  that includes holding the node's internet traffic back (a held choice whose exit is not
  available, §12.1.15) and letting it out again (`off`).
- `gate` is the op `midway` uses (`midway/cmd/midway/main.go:82-149`,
  `client/daemon/gate.go:15-144`). **It can be a long-poll.**
  - Without `known_version` (or 0): the daemon fetches the configuration from the coordinator
    and returns it in `gate` at once. It remembers the configuration it returned.
  - With a `known_version` equal to the `version` of the configuration the daemon last
    returned: the daemon long-polls the coordinator for a newer one (one poll shared by all
    such callers, bounded at 75 s; 11 §2.3) and holds the call. It answers with the new
    configuration in `gate` when there is one, with `{"status":{…},"unchanged":true}` when the
    coordinator has none within its poll, and also with `unchanged` after 80 s if the poll is
    still running. An error of the poll is returned as `error`.
  - With any other `known_version`, when the daemon has returned no configuration yet (also
    after `logout`), or when 4 callers are already waiting (both sockets together), it behaves
    as without `known_version`.
  - midway sends `{"cmd":"gate"}` for its first fetch and for `midway routes`, and
    `{"cmd":"gate","known_version":N}` afterwards; it reads `gate`, `unchanged` and `error` and
    treats a response with none of them as an error. It waits 30 s for an answer to the first
    form and 100 s for the second. `midway serve` asks again as soon as a held call is answered
    and otherwise every `--refresh` (30 s by default), on the gate socket unless started with
    `--socket`.
  - A replacement daemon MAY always answer at once; a replacement that holds calls MUST answer
    before midway's 100 s deadline and MUST use `unchanged` only for a request that carried a
    non-zero `known_version`.
- **SSH touch-window tokens are per local user** (`client/daemon/sshwindow.go:14-191`,
  `client/daemon/socket.go:63-81,148-187`). The coordinator returns a `window_token` with a
  certificate a touch approved (09 §4.2.2). The daemon never passes it to the caller: it removes
  `window_token` from every `sshcert` response, and ignores a `window_token` in the request. It
  keeps the token in memory keyed by the caller's uid (from the socket's peer credentials, §12.2.1),
  the request's `target` and its `principal`, for 10 minutes from when it was received (no
  sliding; at most 64 tokens, the one closest to its end making room), and adds it to that same
  caller's later requests for the same target and login that carry no `approval`. A coordinator
  answer that has no certificate to a request that carried the token drops it (the window is
  over). A caller whose uid can't be read gets no token, so every certificate it asks for needs a
  touch. Tokens are forgotten on `logout` and when the daemon exits. So another local user of the
  CLI socket, asking for the same login, gets no token and must have their own request approved.
  A replacement daemon MUST NOT hand a window token to the CLI or let one local user's token serve
  another's request; one that keeps no tokens is compatible, and its users touch for every
  certificate.
- **Pending SSH approvals are per local user too** (since `2b5e305`; security-relevant;
  `client/daemon/sshwindow.go:95-191`). The daemon sets `ssh.requester` in every `sshcert`
  request it forwards to `uid:<n>`, `<n>` being the caller's uid in decimal from the socket's
  peer credentials, and to nothing when the uid can't be read, whatever the caller sent; the
  coordinator keeps each requester's pending approvals apart (09 §4.2). The id of a pending
  approval is in the URL the CLI prints, so other local users can come to know it. The daemon
  therefore notes, for every coordinator answer without a certificate, which uid its `approval`
  id was given to, and passes a request's `approval` on only when that same uid was given that
  id less than 5 minutes ago. Any other `approval` is removed before the request is forwarded:
  the caller is treated as asking anew and gets an approval of its own. The daemon keeps each
  uid's 4 newest ids (a fifth displaces that uid's oldest; one uid's requests never displace
  another's), does not extend an id's 5 minutes when its uid polls with it, forgets an id when a
  certificate is issued for it, and forgets all of them on `logout` and when it exits. Callers
  whose uid can't be read count as one user here. A CLI
  that is polling across a daemon restart is therefore answered with a new `approval` and
  `approve_url`, and MUST show the new URL (§12.1.9). A replacement daemon MUST NOT forward a
  `requester` or a `window_token` that came from the socket, and MUST NOT forward an `approval`
  id for a local user other than the one it was returned to.
- `reexec` never runs a path supplied by the caller (`client/daemon/update.go:337-368`). The gate
  listener stays open across a failed exec; after a successful one the new process recreates both
  sockets. (The new process's other-daemon check, §12.1.2, finds nothing: the old process removed
  the CLI socket before the exec.)
- An op that is not authorized is not run at all; in particular `release` without `check`
  never downloads for an unprivileged caller.
- **Interop note:** an op that doesn't fill `status` still returns `"status"` with Go zero
  values: `{"version":"","enrolled":false,"up":false,"running":false,"ssh_server":{"state":""}}`.

### 12.2.5 `Status` object

`client/daemon/daemon.go:1533-1621`, filled by `statusLocked` and `peersLocked`
(`client/daemon/daemon.go:1657-1782`) and `exitStatusLocked` (`client/daemon/exit.go:539-573`).

| JSON name | Type | Encoding / omit rule | Meaning |
|---|---|---|---|
| `version` | string | always | Daemon version (§12.0): `v0.6.0` for the release, a `git describe` string for a build made between tags. |
| `enrolled` | bool | always | Enrollment completed. |
| `up` | bool | always | Saved "user wants the tunnel up". |
| `running` | bool | always | A tunnel session exists now. |
| `server` | string | omitempty | Coordinator URL. |
| `coordinator_fingerprint` | string | omitempty | The fingerprint (01 §8.6) of the root and coordinator key (the 2727-byte tagged sx1 key, 06 §2.5) this node pinned at enrollment, `XXXX-XXXX-…`; present whenever the node is enrolled, running or not. It is what `subspace up --fingerprint` on another machine should be given. |
| `node` | string | omitempty | Node name from the current map. |
| `fqdn` | string | omitempty | Node FQDN (from enrollment / latest certificate). |
| `tranche` | string | omitempty | From the current map. |
| `owner` | string | omitempty | Owner username from the current map. |
| `mesh_ip` | string | omitempty | IPv4 text. **Interop note:** when a map is present but has no address, this is the string `"invalid IP"` (Go zero `netip.Addr.String()`). |
| `mesh_ip6` | string | omitempty | The map's IPv6 mesh address (`Self.MeshIP6`) in text form, only when valid (unlike `mesh_ip`, never `"invalid IP"`). |
| `datapath` | string | omitempty | `kernel` or `userspace`. |
| `interface` | string | omitempty | Interface name. |
| `port` | uint16 | omitempty | WireGuard port. |
| `map_version` | uint64 | omitempty | Current map version. |
| `map_lease` | time | omitzero; RFC 3339 nano | Map lease expiry. |
| `quarantined` | bool | omitempty | |
| `cert_expires` | time | omitzero | Node certificate `NotAfter`. Set whenever a certificate is held, even when not running. |
| `key_expires` | time | omitzero | Node key expiry from the map. |
| `key_warning` | string | omitempty | English text, set once the node's keys end within 30 days or have ended, naming the day and the command to run on the coordinator (`this node's keys expire in 12 days, on 2026-12-16: extend them on the coordinator before then (master node reauthorize <name>)`; other wordings within 7 days, within 1 day and after expiry) (`client/daemon/keys.go:19-41`). Informative text; parse `key_expires` instead. |
| `dns` | string | omitempty | `<method name> -> <listen addr:port>` when the mesh DNS stub runs. |
| `dns_method` | string | omitempty | DNS hook name (e.g. `/etc/resolv.conf (managed block)`; see 05). |
| `dns_error` | string | omitempty | Why the hook isn't installed. |
| `dns_overwritten` | int | omitempty | Times another program overwrote the DNS config. |
| `dns_all` | bool | omitempty | The stub takes all of the system's queries (04 §14.2): the map has fallback resolvers, or (since `2b5e305`) names are held to an exit node, i.e. internet traffic is routed into the tunnel under a held choice (§12.1.15, 05 §12). In the second case `dns_fallback` may be absent. |
| `dns_fallback` | []string | omitempty | The map's `dns_upstreams` (`ip:port`), tried first, when `dns_all`. |
| `dns_own` | []string | omitempty | The system's own resolvers, tried last, when `dns_all`. |
| `route_errors` | []string | omitempty | One text per mesh address or range that could not be routed to the tunnel interface, with why; traffic for those follows the system's other routes until that is fixed (05). |
| `guard_error` | string | omitempty | Why the node's mesh address is reachable from the machine's other networks, past the mesh policy; empty when it is reachable through the tunnel only. **On every OS** the managed sshd is not started (and one that runs is stopped) while this is set, unless `ssh server unguarded` (§12.1.9; 05, 09 §5.1). (The code comment at `client/daemon/daemon.go:1573-1576` still says "On Linux".) |
| `key_changes` | []string | omitempty | **New in v0.5.18.** The peers left out of the map this node applied because their keys are not the ones their node id was first seen with (04 §10.2): each peer's `name`, or its node id where its entry has no name, sorted. Empty (absent) when the map was taken whole. A CLI SHOULD show it prominently, in every form of its status: it means a signed map showed a known node id with other keys (`client/daemon/daemon.go:1578-1581,1689`). Upstream's shows it in the plain form only (§12.1.5). |
| `exit` | string | omitempty | The exit node chosen with `subspace exit`, whether or not it is in use: with no session the saved `exit_node` (§12.5.1), with one the choice as the session last applied it. Present also when the tunnel is down. |
| `exit_hold` | bool | omitempty | **New since `2b5e305`.** The choice holds: while the exit is not available, internet traffic is kept in the tunnel (§12.1.15). True only together with a non-empty `exit`; with no session it is the saved `exit_hold`. |
| `exit_active` | bool | omitempty | This node's internet traffic goes through that exit now (routes in place, sockets pinned, the exit peer configured; 05 §12). |
| `exit_blocked` | bool | omitempty | **New since `2b5e305`.** Internet traffic is routed into the tunnel and no exit carries it: it goes nowhere until the exit is available again or `subspace exit off` sends it out directly. Never true together with `exit_active`. With both false, internet traffic goes out directly (no exit chosen, the tunnel down, the exit unavailable and not held to, or a choice that can't be put into effect). It can be true with an empty `exit`: the exit was turned off and its routes could not be removed. |
| `exit_error` | string | omitempty | Why the chosen exit is not in use (texts in §12.1.15); empty when it is, when none is chosen, and when the tunnel is down. Informative text: decide by `exit_active` and `exit_blocked`. |
| `exit_warning` | string | omitempty | **New since `2b5e305`.** What is not covered while internet traffic is routed into the tunnel for an exit; one or more of these, joined with `; `: `not everything is held to the exit node: <errors>` (v0.5.18; `IPv6 is not kept off the other interfaces: <error>` up to v0.5.17), where the errors, joined with `; `, are `<prefix> is not routed into the tunnel: …` for an IPv6 route that could not be added and `traffic is not held to the tunnel (a route from the network this node is on can take it out beside the exit): …` for a guard that is not in place (05 §12.2); `names may still be looked up outside the exit node: the mesh DNS stub has not taken over the system's DNS` (a held choice, and `dns_all` is false); `names outside the mesh don't resolve: no resolver is reached through the exit node (the system's are on the local network; the network's own are set with master dns upstreams)` (a held choice in use, and none of the system's and the map's resolvers is reached from the mesh address). Empty otherwise (`client/daemon/exit.go:539-573`). |
| `exit_clients` | int | omitempty | This node is an exit node, forwarding for that many nodes (the IPv4 mesh addresses of the map's `exit_clients` given to the datapath, 04; 0 when the datapath could not take them). |
| `exit_serve_error` | string | omitempty | **New since `2b5e305`.** Why this node is not forwarding for the exit clients its map names (§12.1.15): the kernel-datapath text, the error of installing the exit's table or of turning on IPv4 forwarding, or what the datapath later finds wrong with them (05 §12.3). Empty for a node that is no exit node. |
| `exit_serve_warning` | string | omitempty | **New in v0.5.22.** What this node does without while it forwards for exit clients: `this node's kernel can't limit <what>; one client can fill its table of connections and stop everyone else's`, where `<what>` is `how many connections a client has open and how fast it opens them (nft_connlimit, nft_limit)` or `how fast a client opens connections (nft_limit)` (`client/datapath/exit.go:214-224`, `client/datapath/kernel.go:305-314`; [04 §13.4](04-netmap-and-policy.md)). Empty while `exit_serve_error` is set, and for a node that serves no clients. English text for the user; a CLI SHOULD show it (`client/daemon/daemon.go:1599-1606`, `client/daemon/exit.go:565-572`). |
| `ssh_server` | object | **always** | `{state, port?, binary?, cert_until?, error?}`: `state` ∈ `off`, `starting`, `running`, `restarting` (sshd exited, restart pending), `unavailable`, `error` (`client/sshd/sshd.go:75-82`); `port` uint16 omitempty (it may be 822, the fallback when no port from the default range is free, 09); `binary` omitempty; `cert_until` time omitzero (at most the start of the year 9999, v0.5.22; 09 §5.8); `error` omitempty. When no session: `state:"off"`. When the server is wanted but not yet reported and the node is not quarantined: `starting`. When it is wanted but refused because the mesh address is not shielded: `state:"error"`, `error:"not started: <why> (sudo subspace ssh server unguarded runs it anyway)"` (`client/daemon/daemon.go:1719-1722`). |
| `public_addr` | string | omitempty | The address the coordinator sees this node's syncs come from: the current map's `self.public_addr` (04), as a bare IP address in text form (no port; an IPv4-mapped IPv6 address is given as IPv4). It is the coordinator's claim, and this status field exists only to be shown (§12.1.5). **Omitted** when there is no map, when the map has no such address, and when the address has an IPv6 zone, is the unspecified address (`0.0.0.0`, `::`) or is multicast. Private, loopback, link-local and `100.64.0.0/10` addresses are **not** omitted here (the CLI marks them `not a public address`). The value is the parsed address re-encoded, never the map's text (`client/daemon/daemon.go:1746-1751`). A CLI MUST treat its absence as "not known". |
| `relays` | array of RelayState | omitempty | `client/relaynet/relaynet.go:1512-1521`: `name` string, `priority` uint32, `registered` bool, `udp` bool, `rtt` **int64 nanoseconds** (Go `time.Duration`) omitempty, `mapped` string omitempty (this node's public `ip:port` as that relay sees it, 07), `exhausted_until` time omitzero, `error` string omitempty. Sorted by priority then name. |
| `mapped` | array of string | omitempty | This node's public `ip:port` mappings as relays see them (userspace datapath only). |
| `nat` | string | omitempty | `endpoint-independent`, `symmetric` or `unknown` (07); userspace datapath only (`client/relaynet/relaynet.go:1550-1591`). |
| `executable` | string | omitempty | Absolute path of the daemon binary (trailing ` (deleted)` stripped). Used by `update` and `doctor`. |
| `peers` | array of PeerInfo | omitempty | Below. |
| `enroll` | object | omitempty | While enrollment waits: `user_code` string, `verification_url` string, `expires_at` time (all always present inside), and `fingerprint` string, omitempty (the coordinator fingerprint from `EnrollStartResponse`, `XXXX-XXXX-…` eight groups of four upper-case hex digits; always set, because no enrollment starts without one) (`client/daemon/daemon.go:185-193`). **`user_code` and `verification_url` are `""` in every response to an unprivileged caller** (§12.2.4). |
| `error` | string | omitempty | Last error. While a session exists and has an error, that one is shown instead of the daemon-level one: the first non-empty of the last sync's error, the certificate renewal's, the one from applying the map to the system (which includes `serving as an exit node: …`, `using the exit node: …`, `routing internet traffic into the tunnel: …` and `removing the exit routes: …`; until `2b5e305` the third was `routing to the exit node: …`), and the one about the map itself (`client/daemon/daemon.go:463-472`). |

PeerInfo (`client/daemon/daemon.go:1626-1648`). A map peer that got no address in the mesh's
ranges is not configured and has no entry here (04). PeerInfo has no exit field: which peer is
the exit is only in `status.exit`.

| JSON name | Type | Rule |
|---|---|---|
| `name`, `fqdn`, `tranche`, `mesh_ip` | string | always present. A peer this node may only answer (`may_open` false) can come without name, FQDN and tranche in the map (04): then `fqdn` and `tranche` are `""` and `name` is the peer's mesh address in text form. |
| `may_open` | bool | always: this node may open connections to the peer |
| `ports` | string | omitempty; comma-joined `tcp/22`, `udp/53-54`, `tcp/*` (`*` = 1-65535) |
| `endpoint` | string | omitempty; `ip:port`, or the literal `relay` when the peer is reached through a relay or loopback forwarder |
| `last_handshake` | time | omitzero |
| `pq_established` | time | omitzero |
| `pq_failed` | bool | omitempty |
| `pq_path` | string | omitempty. **New in v0.5.19** (`client/daemon/daemon.go:1637-1640,1768`, `client/pq/pq.go:552-569,1039-1048`). Which way the message came that finished the last key exchange with the peer (06 §7): `wireguard`, from the address WireGuard has a direct path to, on the WireGuard port (06 §7.12); `direct`, any other direct way, i.e. between the exchange's own ports; `relay`, through a relay. Absent while there is no PSK with the peer (none yet, or failed closed). It says how the last exchange went, not how the next one will, and is independent of `path`, which is about WireGuard's packets: a peer with `path:"direct"` can have `pq_path:"relay"`. Informative; no program depends on it. |
| `path` | string | always; `direct`, `punched`, `relay`, `none`. A path found through a punch call (v0.5.16; 07) is `punched` like one found by this node's own probes: no field tells them apart. |
| `relay` | string | omitempty; relay name for `path:"relay"` |
| `path_why` | string | omitempty; why there is no path or why it is the relay (informative text, 07). `idle` with `path:"none"` means nothing is being sent to the peer, which says nothing about its path. |
| `rx_bytes`, `tx_bytes` | uint64 | always. They, and `last_handshake`, go on as they were when the daemon configures a peer anew by itself (v0.5.22; 05; `client/daemon/silent.go:69-108`) |

Example (`status --json`, abbreviated):

```json
{
  "version": "v0.6.0",
  "enrolled": true,
  "up": true,
  "running": true,
  "server": "https://CONTROL_HOST",
  "coordinator_fingerprint": "3F2A-9C01-77B4-E5D6-0A1B-2C3D-4E5F-6071",
  "node": "laptop",
  "fqdn": "laptop.core.mesh.example.net",
  "tranche": "core",
  "owner": "alice",
  "mesh_ip": "10.96.0.5",
  "datapath": "userspace",
  "interface": "subspace0",
  "port": 41820,
  "map_version": 1795165200843,
  "map_lease": "2026-11-20T10:15:00.123456789Z",
  "cert_expires": "2026-11-25T09:00:00Z",
  "key_expires": "2027-05-19T09:00:00Z",
  "dns": "/etc/resolv.conf (managed block) -> 127.77.0.53:53",
  "dns_method": "/etc/resolv.conf (managed block)",
  "exit": "gw",
  "exit_hold": true,
  "exit_active": true,
  "ssh_server": { "state": "running", "port": 41822, "binary": "/usr/sbin/sshd", "cert_until": "2026-11-21T09:00:00Z" },
  "public_addr": "203.0.113.64",
  "relays": [ { "name": "r1", "priority": 10, "registered": true, "udp": true, "rtt": 23000000, "mapped": "203.0.113.64:41820" } ],
  "executable": "/usr/local/bin/subspace",
  "peers": [
    { "name": "db", "fqdn": "db.cloud.mesh.example.net", "tranche": "cloud", "mesh_ip": "10.97.0.2",
      "may_open": true, "ports": "tcp/22,tcp/5432", "endpoint": "198.51.100.7:41820",
      "last_handshake": "2026-11-20T10:13:59Z", "pq_established": "2026-11-20T10:13:41Z",
      "pq_path": "wireguard", "path": "direct", "rx_bytes": 10240, "tx_bytes": 20480 }
  ]
}
```

For this status the plain `subspace status` prints
`public address 203.0.113.64 (seen by coordinator, relay r1)` and
`internet traffic through exit node gw (IPv4; IPv6 is dropped)`.

### 12.2.6 `ReleaseInfo` object

`client/daemon/update.go:25-46`

| JSON name | Type | Rule | Meaning |
|---|---|---|---|
| `running` | string | always | Daemon version. |
| `offered` | string | always | Version in the coordinator's verified manifest. |
| `signed` | object | omitempty | `{manifest, sig_ed25519, sig_mldsa65}`, each `[]byte` → base64 (`core/release/release.go:135-139`; see 10). |
| `staged` | string | omitempty | Absolute path of the verified staged binary (`<state>/update/subspace-<version>`); absent for `check`. |
| `dev_update` | bool | omitempty | The daemon was started with `--allow-dev-update` (§12.1.2): a running version that can't be ordered against releases may be replaced by a release (§12.1.10). |
| `warnings` | array of string | omitempty | Freshness warnings about the offered manifest (expired, old format before 2027-06-01; 10 §3.2; up to v0.5.17 also a lower sequence than offered before, which is now an error of the op) and, **from v0.5.21**, about the record in `<state>/release-sequence` when the daemon could not read or write it (texts: 10 §6.1 step 5); English text for the user. A CLI SHOULD show them. |
| `sequence` | uint64 | omitempty | **New in v0.5.18.** The highest manifest sequence this node has been offered, the offered manifest's included (what `<state>/release-sequence` holds after the op). The CLI passes it to its own freshness check of the manifest it installs (10 §6.2 step 3). Absent from a daemon older than v0.5.18; a CLI then checks as before, without a sequence. |
| `delta` | int64 | omitempty | **New in v0.5.19.** Size in bytes of the delta that the file at `staged` was made with (10 §4.4). Absent (0) for `check`, when the whole file was downloaded, when nothing had to be (the file was there already, or is the daemon's own binary), and from a daemon older than v0.5.19. For display only (§12.1.10 step 5). |

The CLI MUST re-verify `signed` and the staged file itself, and compare the verified manifest's
version with the running one; it MUST NOT trust the daemon's verification
(`client/cmd/subspace/update.go:90-127`).

### 12.2.7 ≤ v0.5.14 binaries on the same host (informative)

The socket's framing, objects and existing ops are those of v0.5.12; v0.6.0-next added the `exit`
op, the `unguarded` value of `sshserver`, and the `Status` fields `exit`, `exit_active`,
`exit_error` and `exit_clients`; what came after that is in §12.2.8. A ≤ v0.5.14 daemon cannot
join a network of v0.5.15 or later at all (it
pins an Ed25519 coordinator key, sends `hyperspace.<mesh_domain>` as SNI, offers an ML-KEM-768
key of 1184 bytes and speaks the old PQ PSK messages; 01, 03, 06 §10), so mixing happens only
while one binary replaces the other on a host:

- **≤ v0.5.14 CLI → daemon of v0.5.15 or later:** the ops it knows work; it ignores the exit fields and
  can't choose an exit or `unguarded`.
- **CLI of v0.5.15 or later → ≤ v0.5.14 daemon:** `subspace exit` and `subspace rename` get `unknown
  command`, `ssh server unguarded` gets `ssh server: want on, off or status`; the rest works.
- **Daemon of v0.5.15 or later on a ≤ v0.5.14 state directory:** the state is reset on load (no `kem_key`,
  §12.5.1): fresh keys, `server` cleared; the node must enroll again. A ≤ v0.5.14 daemon given the
  `state.json` of a later one finds no `mlkem_seed` and can't build its PQ static key.
- **≤ v0.5.14 zeropoint → daemon of v0.5.15 or later:** the daemon's `gate` call is unchanged (11 §3), but the gate
  socket's default group is `midway` (§12.2.1), and a ≤ v0.5.14 zeropoint can't complete a sign-in with
  a coordinator of v0.5.15 or later (other callback path, cookie names and assertion context, 11 §9).

### 12.2.8 A CLI and a daemon on different sides of `2b5e305` (informative)

Before v0.5.15 the redesigned network's nodes ran builds of `fded081` (the v0.6.0-next contract)
or of `2b5e305`; "old" below means such a build, and "new" v0.5.15 or later. v0.5.15 has everything
listed here. What came after it on the socket are five fields that the other side may do without:
`status.key_changes` and `release.sequence` (v0.5.18), `peers[].pq_path` and `release.delta` (v0.5.19), and
`status.exit_serve_warning` (v0.5.22);
an older CLI ignores them, and a newer one reads their absence as "nothing to say". One binary is both CLI and daemon, and `subspace update` replaces it
and restarts the daemon, so the two differ only for the moments in between, or when a second
binary is run by hand.

- **Old CLI → new daemon.** Every op the old CLI sends is answered as before, with these
  differences. Its `subspace exit NODE` carries no `fallback`, so the daemon takes a **held**
  choice (§12.1.15), and refuses a name that can't be put into effect now. The old CLI's exit
  line reads only `exit`, `exit_active`, `exit_error` and `exit_clients`: for a node whose
  traffic is blocked it prints `exit node <NODE> chosen but not in use, traffic goes out
  directly: <exit_error>`, which is not what happens, and it shows neither `exit_warning` nor
  `exit_serve_error`. It has no `--fallback` and no `rename`. Its `subspace ssh` prints the
  first approval URL only; when the daemon answers with another approval (§12.2.4) it polls on
  with the new id without showing its URL, and ends in `approval timed out`. Its `trust install`
  installs the root without the check of §12.1.7.
- **New CLI → old daemon.** `subspace rename` gets `unknown command`. An old daemon ignores
  `fallback` and can't hold: `subspace exit NODE` and `subspace exit --fallback NODE` both give
  the earlier behaviour (out directly while the exit is unavailable), and the daemon takes any
  well-formed name, in the map or not. Its status has no `exit_hold`, so the new CLI prints
  `internet traffic through exit node <NODE> (IPv4; IPv6 is dropped); goes out directly whenever
  <NODE> is unavailable, …` or `exit node <NODE> chosen but NOT in use, internet traffic goes out
  directly: <exit_error>`, which is true of that daemon. `trust install` works (`root` and
  `status` are old ops) and makes its check.
- **New daemon on an old state directory.** `exit_node` without `exit_hold` goes on without
  the hold (§12.1.15). An `sshd/` directory without the `enrollment` file (§12.5.1) loses its
  cached host certificate, user CA, `fqdn` and `tranche` at the first start; the host key stays,
  and the managed sshd starts once the coordinator has answered for a host certificate (09 §5).
- **Old daemon on a new state directory.** It ignores `exit_hold` and writes the state
  without it at its next save, so a held choice becomes one without the hold. It ignores
  `sshd/enrollment` and `ip-forward` and leaves them in place.
- **New daemon, coordinator older than v0.5.15.** `rename` fails with `the coordinator can't
  rename nodes yet …` (§12.1.17). Everything else in this chapter needs nothing new from the
  coordinator.

---

## 12.3 `master` (coordinator)

Source: `master/cmd/master/main.go`, `master/cmd/master/restore.go`,
`master/cmd/master/repair.go`, `master/cmd/master/install.go`,
`master/cmd/master/listen.go`, `master/cmd/master/attestation.go`,
`master/cmd/master/nodeaddrs.go`, `master/hostctl/*.go`. The coordinator binary was `hyperspace`
in ≤ v0.5.14; v0.6.0-next renamed it and everything around it: binary `master`, service user and
group `master`, store `/var/lib/master`, host directory `/etc/master`, environment variables
`MASTER_*`, units `master.service`, `master-backup.service` and `master-backup.timer`, backup files
`master-…ssbk`, output prefix `master:`. Nothing reads the old names. All of this is informative
for interop with clients and relays (they never see the coordinator's CLI), but a from-scratch
coordinator that wants to be operated the same way should follow it; the semantic effects of the
host commands are specified in 13.

### 12.3.1 Top-level commands

`master/cmd/master/main.go:46-101`

| Command | Purpose |
|---|---|
| `init` | Create the store, PKI, KEK and first user, a superadmin (13 §13.4). |
| `serve` | Run the control server. |
| `restore <file>` | Restore an encrypted backup into an empty store directory. |
| `repair` | **New.** Say why the store won't open; with `-accept-lost-commits`, give up the commits it can't read (§12.3.7). |
| `install` | (root) Install binary, service user, units, backup timer, and the two hardware-key files if absent (§12.3.5). |
| `key-policy` | **New.** Check the files `master serve` reads to recognise hardware keys (§12.3.8). |
| `version` | Print `master <version>`. |
| `-h`, `--help`, `help` | Usage, exit 2. |
| anything else | A host command (§12.3.6), or usage + exit 2 if unknown. |

Defaults: store directory `/var/lib/master`; host `.env` file `/etc/master/.env`
(`master/cmd/master/main.go:39-44`).

Whatever the command, when it fails because the store's newest commits can't be read back, the
`master: <error>` line is followed on stderr by a fixed hint that names `master restore` and
`master repair -accept-lost-commits` (§12.3.7; `master/cmd/master/main.go:94-100`).

### 12.3.2 `master init`

`master/cmd/master/main.go:118-230`

| Flag | Default | Meaning |
|---|---|---|
| `-data DIR` | `/var/lib/master` | Store directory. |
| `-env FILE` | `/etc/master/.env` | Host `.env`. |
| `-control-host H` | **required** | `control_host`, the public host name of the control server. |
| `-rp-id R` | = control host | `webauthn_rp_id`. |
| `-mesh-domain D` | **required** | `mesh_domain`. |
| `-mesh-cidr C` | **required** | One IPv4 prefix and optionally one IPv6 ULA prefix, comma-separated. |
| `-gate-domain G` | **required** | `gate_domain`. |
| `-admin USER` | **required** | Username of the first user. It is created with the role **`superadmin`** (`master/db/init.go:17-46`; 13). |
| `-link-ttl D` | `24h` | Lifetime of that user's registration link (max 7 days, 13 §13.4). |
| `-chown USER` | "" | When run as root, chown the store tree and the KEK file to this user (normally `master`). |
| `-hardware-keys MODE` | `enforce` | **New.** The new network's `hardware_keys` setting, `enforce` or `warn`: whether superadmins and admins register and sign in with attested hardware keys of approved models only (13; changed later with `master config set hardware_keys`, §12.3.6). |

**Changed since `2b5e305`:** `-control-host`, `-mesh-domain` and `-gate-domain` had one network's
names compiled in as defaults; they have none now. With any of the five required flags missing
or empty, `init` fails with `init: -control-host, -mesh-domain, -gate-domain, -mesh-cidr and
-admin are required`; a `-hardware-keys` value other than the two gives `init: -hardware-keys:
want enforce or warn`.

Output (informative): `Initialized <dir>: …`; if a KEK was created, the escrow hint naming the
KEK path; a hint listing example `master tranche add` commands; a paragraph on the hardware-key
rule (with `enforce`: `Hardware keys are enforced (hardware_keys = enforce): superadmins and
admins, <admin> included, register and sign in only with attested hardware keys of models you
approve. Before <admin> opens the link below, give master serve the vendors' attestation root
certificates … and the approved models …, and restart it.`; with `warn`: `WARNING: hardware keys
are NOT enforced (hardware_keys = warn): …`); and
`Register <admin>'s security key (valid until <RFC3339>, works once, needs `master serve`
running):` followed by the link on its own indented line.

**Interop note:** with the default `enforce`, the first superadmin's registration link cannot be
used until `serve` runs with at least one attestation root and one approved model (§12.3.3):
until then no key is recognised as a hardware key, and the link's page refuses every key (02).

### 12.3.3 `master serve`

`master/cmd/master/main.go:278-491`, `master/cmd/master/listen.go:199-398`

| Flag | Default | Meaning |
|---|---|---|
| `-data DIR` | `/var/lib/master` | |
| `-env FILE` | `/etc/master/.env` | |
| `-listen ADDR` | `:443` | HTTPS listener. |
| `-http-listen ADDR` | `:80` | ACME HTTP-01 + redirect listener (only when using ACME); empty disables. |
| `-tls-cert FILE`, `-tls-key FILE` | "" | Static certificate for `control_host`; if either is set, ACME is not used and no HTTP listener runs. |
| `-acme-directory URL` | Let's Encrypt v2 production directory | An `https` URL, or one whose host is a loopback address or `localhost` (v0.5.21). With another, `serve` starts, and every order fails and is tried again (`core/acme/client.go:124-149`; 13 §13.8). |
| `-acme-email ADDR` | "" | ACME account contact (`mailto:`). |
| `-dev ADDR` | "" | Development: plain HTTP on a loopback `addr:port`, RP ID `localhost`, origin `http://localhost:<port>`; the node API is unusable (needs TLS). Non-loopback addresses are refused. |
| `-node-api-mesh-only` | false | Refuse node and relay API requests (everything but enrollment) whose TLS SNI is not the coordinator's mesh name **`master.<mesh_domain>`**, with 421 `{"error":"the node API is served only under the mesh certificate (<name>); update this client"}` (`master/coord/meshtls.go:98-109`). Clients and relays of v0.5.15 and later always send the mesh name after enrollment (03), so it refuses none of them; the reference deployment does not set it. |
| `-withhold-from-old-clients` | false | Tell clients that report a version older than v0.5.8 no more about the peers they may only answer than newer clients are told (keys and mesh addresses only). Off, `serve` logs at start that it is off, and `master status` says so (§12.3.6). The reference deployment of v0.6.0 starts `serve` with it (`deploy/next/install-master.sh:193-202`); with every client on v0.5.15 or later it changes nothing they receive (04). |
| `-max-conns N` | 1024 | Connections that showed a current node certificate in the TLS handshake (the node pool) served at once, per listener (the HTTPS listener and the port-80 listener each); anonymous connections can't take these (13 §13.8). One node holds at most 8 of them; a ninth is served as an anonymous connection. Since `2b5e305` the nodes of one owner together hold at most the larger of `N/4` and `min(N, 200)` of them (256 for the default; `nodePerOwner`, `master/cmd/master/listen.go:239-247`), one more being served as an anonymous connection; a connection whose node was deleted, or whose certificate was retired or has run out, gives its place back within 30 s; and one on which a write of a response makes no progress for 2 min is closed (13 §13.8). |
| `-max-conns-per-client N` | 64 | Node-pool connections served at once from one client address (an IPv4 address or an IPv6 /64; a /56 gets twice as many, a /48 or an IPv4 /24 four times). Every node behind one address needs one (13 §13.8). |
| `-max-anon-conns N` | 1024 | Connections without a node certificate (browsers, enrollment, anyone) served at once, per listener; when full, the longest-idle one makes room, or, with none idle, one of the network holding the most. A quarter of it, at least 16, is the room for connections still in their TLS handshake, and a quarter of that (a sixteenth of `N`) is kept for handshakes from addresses that held a node-pool connection within the last hour (per owner, an address for each of its nodes, up to half of that reserve); the addresses are saved in `node-addrs.json` (§12.5.3) and restored at start. Anonymous connections are closed after 15 s without a request, at their first idle moment after 1 min, after 5 min whatever they are doing, when one write of a response makes no progress for 15 s, and (since `2b5e305`, HTTP/1) 2 s after a request was answered without its body having been read, the answer then carrying `Connection: close` (13 §13.8). |
| `-max-anon-conns-per-client N` | 8 | Anonymous connections served at once from one client address, scaled for wider prefixes as `-max-conns-per-client` (a /56 16, a /48 or an IPv4 /24 32). A client's connections still in their handshake may number the larger of this and `-max-conns-per-client`. New connections per client address: a burst of the larger of 64 and `-max-conns-per-client`, then one every 125 ms (four times as many for an IPv4 /24 or an IPv6 /48) (`master/cmd/master/listen.go:199-358`). |
| `-attestation-roots FILE` | "" | PEM file of the security key vendors' attestation root certificates (`CERTIFICATE` blocks; other blocks, and lines outside blocks, are skipped). Together with the models below it says what a **hardware key** is: a newly registered key whose `packed` attestation chains to one of these roots, whose model is approved and which is not backup-eligible (02 §6). Who must use one is the network's `hardware_keys` setting, not this flag (13). Without the flag no key is a hardware key. The file must exist: `-attestation-roots: <read error>`; a block that does not parse: `-attestation-roots: certificate <n>: <parse error>`. **Changed since `2b5e305`:** a file without any certificate is accepted and configures no roots (it was `-attestation-roots: no certificate in <file>`), and the flag by itself no longer makes attestation a condition for every new key (`master/cmd/master/attestation.go:40-122`). |
| `-allowed-aaguids LIST` | "" | With `-attestation-roots`: comma-separated authenticator models (AAGUIDs written as UUIDs, dashes optional, 32 hex digits) that count as hardware keys; entries are trimmed, empty ones skipped, repeats dropped. A bad entry: `-allowed-aaguids: "<s>" is not an AAGUID (32 hex digits)` or `-allowed-aaguids: "<s>" is not an AAGUID: <hex error>`. |
| `-allowed-aaguids-file FILE` | "" | **New since `2b5e305`.** With `-attestation-roots`: a file of such models, added to those of `-allowed-aaguids`. Per line, everything from a `#` on is a comment; the rest is split at commas, spaces and tabs, and each piece is an AAGUID. The file must exist (`-allowed-aaguids-file: <error>`); a bad entry: `-allowed-aaguids-file: <file> line <n>: "<s>" is not an AAGUID (32 hex digits)`. |

Either models flag without `-attestation-roots` is refused: `-allowed-aaguids and
-allowed-aaguids-file need -attestation-roots: an AAGUID that no attestation vouches for is
whatever the client says`. With roots but no model, or a roots file without a certificate, the
server starts and no key can be recognised as a hardware key. `master key-policy` reads the same
three flags without starting anything (§12.3.8). The unit `master install` writes passes
`-attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file
/etc/master/allowed-aaguids` (§12.6.3).

**Limits without a flag (changed in v0.5.22;** `master/cmd/master/listen.go:23-166,281-330`**).** A request's
headers may hold 16 KiB; a connection without a node certificate may have 4 HTTP/2 requests open at a time, one
with a node's current certificate 32; and requests on connections without one are answered half a second later past
100 at once and 20 a second for each client address. What a client meets of it is in 03 §2.1, the rest in 13 §13.8.

**Memory (new in v0.5.22).** Unless `GOMEMLIMIT` is in its environment, `serve` gives the Go runtime a soft limit
of three quarters of the host's memory, or of its control group's limit where that is less (the unit sets one,
§12.6.3), and logs `memory limit` with `soft_mb` (`master/cmd/master/memory.go:13-33`; 13 §13.9.1).

**The hardware-key rule at start** (since `2b5e305`; `applyKeyPolicy`, `reportKeyRule`,
`master/cmd/master/attestation.go:162-250`, called at `master/cmd/master/main.go:364-366`; the
rule itself is in 13). After the flags are read, `serve`:

1. logs at error level `SECURITY: a file that decides which keys count as hardware keys can be
   changed by others` for a roots or models file that, or a directory above which, someone
   other than root and the user `serve` runs as owns or may write (the rule of the start-up
   checks below). This is reported, not refused.
2. gives a store that predates the setting its `hardware_keys` value, once: `enforce` when
   `serve` has at least one attestation root, unless that would leave no superadmin able to sign
   in although one can today (no superadmin has a hardware key, and at least one has a key);
   `warn` otherwise. It logs `this store predates the hardware_keys setting: recorded it as the
   rule stood (enforced only where master serve had attestation roots and a superadmin had a
   hardware key)`. An upgrade therefore never starts refusing keys by itself.
3. says where the rule stands, at every start. Not enforced: error level `SECURITY: the
   hardware-key rule is NOT ENFORCED: superadmins and admins register and sign in with any key
   that verifies them, synced passkeys included`, with the accounts that would be refused.
   Enforced: `hardware keys are enforced for superadmins and admins`; then, as they apply,
   error level `hardware keys are enforced, but this server can't recognise one: no superadmin
   or admin can register a key until it has attestation roots and approved models`, a warning
   `superadmins and admins without a hardware key can't sign in until they register one`, and
   error level `NO SUPERADMIN CAN SIGN IN: hardware keys are enforced and none of them has one`.

Until `2b5e305` the only message was `new security keys need trusted attestation`.

Outside `-dev`, `serve` also makes sure the coordinator's mesh TLS certificate exists and serves
it next to the public one, chosen by SNI (`master/cmd/master/main.go:408-467`; see 01, 03).

**Start-up checks** (`master/cmd/master/main.go:300-305`,
`master/cmd/master/hostcheck.go:20-111`, `master/hostenv/hostenv.go:116-161`). Before anything
is opened, `serve` refuses to start (exit 1, `master: refusing to start: …`) when

- the `.env` file exists and is not a regular file, is writable by group or others
  (`<path> has mode <mode>: group or others may write to it; it must be writable by its owner
  only (chmod 0644 <path>)`), or is owned by neither root nor the user `serve` runs as; a
  missing `.env` is fine;
- the KEK file is not a regular file, does not have mode exactly `0400`
  (`refusing to start: KEK file: <path> has mode <mode>; it must be 0400 (chmod 0400 <path>)`),
  or is not owned by the user `serve` runs as (`… is owned by uid <n>, not by the user master
  runs as (uid <m>)`);
- a directory above the `.env` or the KEK file (after resolving links, up to `/`) belongs to
  someone other than root and the user `serve` runs as, or may be written by group or others
  without being sticky (`<dir> is owned by uid <n>: it must belong to root or to the user master
  runs as (uid <m>)` / `<dir> has mode <mode>: group or others may write to it`);
- the backup upload hook `backup-upload` beside the `.env` (§12.6.3) exists and is not a regular
  file, or is owned by or writable by someone other than root and that user.

Since `2b5e305` `serve`, and every host command that opens the store itself, also stops when the
store's newest commits can't all be read back (`master: store: corrupt data: the newest commits
are damaged or missing: …`, followed by the hint of §12.3.1). Nothing is changed; `master
repair` is the way on (§12.3.7; the store's rule is in 13 §13.3).

The same checks also run before a host command opens the store itself (§12.3.6). `serve` also
logs a warning when the host clock looks wrong (not synchronized, or earlier than the store's
last record; 13), and `unknown variable in .env` for each variable it does not know (a ≤ v0.5.14
`.env` with `HYPERSPACE_*` names gets this, and its settings are not used; §12.5.3).

At start `serve` reads `<data>/node-addrs.json` (if present; a missing or unreadable file means
an empty reserve, logged), saves the node addresses there every minute while serving and once
more at shutdown (`master/cmd/master/nodeaddrs.go:19-91`).

Logs to stderr (Go `slog` text). Exits on SIGINT/SIGTERM with a 10 s graceful shutdown, for which the long polls that
nodes, relays and gates have open are answered at once (503; new in v0.6.0, 03 §5.4). See 13
§13.8 for TLS/ACME behaviour and §13.9 for what runs in the background.

### 12.3.4 `master restore`

`master/cmd/master/main.go:570-644`, `master/cmd/master/restore.go`.
`master restore <file> [-data DIR] [-env FILE] [-newer-than REF [-allow-older]]` (file first
or after flags). Loads the KEK from `.env`, decrypts the backup, writes it as the snapshot of an
empty or absent store directory, then opens the store and unseals the keys to prove the KEK
fits, and records the restore in the store (nodes that renewed their certificate after the
backup may renew again for 7 days, 13). Prints the restored sequence number and root CA name and
ends with `Start the server: systemctl start master`. It does not chown anything; run as the
service user or fix ownership afterwards. Format in 13 §13.3.4.

**(v0.6.0)** The store is put together in `.restore` inside the target directory and moves out of it when it is complete and
the restore recorded in it (`master/cmd/master/restore.go:145-228`). While that directory is there with anything in it, `init`,
`serve`, `repair` and the host commands that open the store refuse: `a restore into <dir> was cut short, or is still running;
if none is, empty the directory, .restore included, and restore again`. New in the output:

- `WARNING: its store sequence is LOWER than the reference's …` when `-newer-than` names a file, the backup's time is not
  older and its sequence is: the backup may come from a copy of the store that still runs;
- `WARNING: restored as it was, but it breaks a rule that is newer than it, so it can't be changed and takes no new node: …`
  for a record that today's checks would refuse;
- that every session has ended and every registration link is void, and which changes made since the backup have to
  be made again.

A backup's file name vouches for nothing, so restore says which backup it is from what the KEK
sealed, and can refuse an old one (`master/cmd/master/restore.go:20-143`):

- It always prints `Backup: store seq <N>, snapshot taken <RFC 3339 UTC> (format <F>).`; for a
  backup with a sealed header (format 2 and later) it fails if the header does not describe the
  snapshot inside (`the backup's header (seq …) does not describe the snapshot inside it (…)`).
- `-newer-than REF`: `REF` is the file name (or path) of a backup as `master backup` names it
  (`master-<YYYYMMDDTHHMMSSZ>-seq<N>.ssbk`; the name of a ≤ v0.5.14 `hyperspace-…` backup is not
  recognized), an RFC 3339 time or a `YYYY-MM-DD` date (UTC), or `seq:N`; anything else is an
  error (`-newer-than "<s>": give a backup file name (master-<time>-seq<N>.ssbk), a time (RFC
  3339 or YYYY-MM-DD) or seq:N`). The backup is **older** than the reference when: for `seq:N`,
  its sequence is below `N`; for a time or a name, its snapshot time is more than 1 minute before
  the reference time (`master/cmd/master/restore.go:67-71`); for a name also when its sequence is
  below the name's and its snapshot time is less than 1 second after the name's time. An older
  backup is refused (`this backup (store seq <N>, taken <t>) is older than the reference <REF>: …
  If it is the one you mean, add -allow-older`); otherwise `Not older than the reference <REF>.`
  is printed.
- `-allow-older` restores an older backup anyway, with a `WARNING:` line. Without `-newer-than`
  it is an error (`-allow-older goes with -newer-than: …`).
- Without `-newer-than` a note says to check that this is the newest backup.

### 12.3.5 `master install`

`master/cmd/master/install.go:172-328`. Root only. Copies itself to `/usr/local/bin/master`
(0755); `useradd --system --home-dir /var/lib/master --shell /sbin/nologin master` if absent;
makes `/var/lib/master` (owner `master`, mode 0700) and `/etc/master` (owner root, group
`master`, mode 0750); since `2b5e305` creates **`/etc/master/attestation-roots.pem`** and
**`/etc/master/allowed-aaguids`** (owner root, group `master`, mode 0640) when nothing is at
their paths; writes three units (§12.6.3) with mode 0644; `systemctl daemon-reload`. It does not
enable or start them.

The two files are what the unit's `ExecStart` hands to `serve` (§12.3.3, §12.6.3), so both must
exist before the unit can start. `install` writes them as comments only: no certificate and no
model, since which vendors and models a network accepts is its operator's choice
(`master/cmd/master/install.go:82-138`). A file that exists is never touched, and a link at the
path is not followed. In `attestation-roots.pem` everything outside `CERTIFICATE` blocks is
ignored; in `allowed-aaguids` a `#` starts a comment and each remaining item is one AAGUID as a
UUID. Until the operator has put at least one certificate and one model in them and restarted
`master`, no key counts as a hardware key.

It ends by printing where those files are (`Hardware keys: master.service starts the server with
-attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file
/etc/master/allowed-aaguids …`) and the next steps on a new host (`master init -chown master
-data /var/lib/master -env /etc/master/.env -admin <you> \`, on a second line `-control-host <host>
-mesh-domain <domain> -gate-domain <domain> -mesh-cidr <cidr>`, then `systemctl enable --now master
master-backup.timer`, and a pointer to docs/deploy-next.md). Up to v0.5.19 the printed `master init` line left out
`-control-host`, `-mesh-domain` and `-gate-domain`, which `init` requires (§12.3.2).

Every file is written through a new temporary file beside the target (`.<name>.new-*`, created
exclusively), synced, renamed over the target, and the directory synced; the two directories
are made without following a link at their path, and their owner and mode are set even when
they existed; `useradd` and `systemctl` are run by their paths in `/usr/sbin`, `/usr/bin`,
`/sbin`, `/bin`, never through `PATH`.

### 12.3.6 Host commands and the local control socket

`master/cmd/master/main.go:493-551`, `master/cmd/master/privs.go:13-73`,
`master/hostctl/hostctl.go`.

Parsing: the command name is one word, or two words if the two-word name is known
(`node list`). Anywhere in the remaining arguments, `-data`/`--data` and `-env`/`--env` (with
a separate value or `=value`) are removed and used locally; everything else is passed to the
command. For `policy set` the CLI reads the file named by the first argument that doesn't start with
`-` and sends its *content* in the path's place, so `-moved` may come before or after the file
(`inlineFile`, `master/cmd/master/main.go:521-525,553-568`; up to v0.5.18 only when the file was the
only argument).

Transport: the CLI first tries the running server's control socket `<data>/control.sock`; if
it cannot connect (2 s), it opens the store directly and runs the command in-process
(`hostctl.ExecuteOffline`; only one process may hold the store lock). Before it opens the store
itself: when run as root and the store directory belongs to another user, it switches the whole
process to that user and group (no supplementary groups; refusing if it could switch back) and
fails if it can't (`the server is not running; running as root in <dir>, which uid <n> owns, is
refused, and switching to that user failed: …`); and it makes the start-up checks of §12.3.3
(`.env`, KEK, their directories, the upload hook), refusing as `serve` does. The output text is
printed to stdout; if the response has an error, `master: <error>` goes to stderr and the exit
status is 1. A command run in-process does not know the flags of a `serve` that is not running;
commands that would report them say so (`status`, below).

Control socket (informative; internal to `master`):

- Path `<data>/control.sock`, mode `0600` inside the `0700` store directory (only the service
  user and root can connect). A stale file is removed at start.
- One request per connection; request and response are single JSON objects; 60 s deadline.
- Request: `{"cmd": "node quarantine", "args": ["web1"], "caller": "root@host"}` (`cmd`
  string, `args` array of strings, `caller` string = `<username>@<hostname>`, or
  `uid<N>@<hostname>` when the user can't be looked up).
- **The server ignores the request's `caller`** and names the audit actor from the
  connection's peer credentials (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS):
  `<username>@<hostname>` of the peer's uid, `uid<N>@<hostname>` when the uid has no name, and
  `unknown@<hostname>` when the credentials can't be read (always on other OSes)
  (`master/hostctl/hostctl.go:162,170-187`, `master/hostctl/peercred_linux.go`,
  `master/hostctl/peercred_darwin.go`, `master/hostctl/peercred_other.go`). The CLI's own
  `caller` is used only when the command runs in-process against the store (no server running).
- Response: `{"output": "...", "error": "..."}` (both omitempty). An undecodable request gets
  `{"error":"bad request"}`.

Command argument parsing (`master/hostctl/hostctl.go:99-134`): flags use Go `flag` with
`ContinueOnError`; positional arguments may appear before, between or after flags. A flag error
returns `<err>\nusage: master <cmd> <usage>`. Wrong positional counts return `usage: …`. An
unknown command name sent on the socket gets `unknown command "<name>"`.

| Command | Usage |
|---|---|
| `status` | (below) |
| `fingerprint` | (**new in v0.5.18**; no arguments; `master/hostctl/commands.go:77-87`) Prints the coordinator fingerprint (01 §8.6), `XXXX-XXXX-…`, and a newline: what a node pins at enrollment with `subspace up --fingerprint` or `relay enroll --fingerprint` (§12.1.3, §12.4.3). It is for scripts that enroll a host from the master host's word instead of the web PKI's (`scripts/deploy-next.sh` reads it for the relay and gate hosts, 08 §9, 11 §7.1). It needs the running server: without one, `fingerprint: needs the running server`. |
| `user add` | `<username> [-role superadmin\|admin\|user\|service] [-display NAME] [-ttl 1h]` (**changed**: `-role`, default `user`, replaces `-admin`; `member` is gone). A role outside the four is refused by the data model: `roles ["<r>"]: want exactly one of superadmin, admin, user, service`. A person gets a registration link as before; a `service` account gets none (`service account <name> added: it never signs in; enroll its nodes with a token`) (`master/hostctl/commands.go:88-114`; roles in 13). |
| `user register-link` | `<username> [-ttl 1h]` |
| `user reset-keys` | `<username> [-ttl 1h]` (**new**): mark every one of the user's security keys removed, end their sessions and links, print `<username>: <n> key(s) removed, sessions and links ended` and a new registration link. A service account is refused (`<name> is a service account: it has no keys`) (`master/hostctl/commands.go:202-235`). |
| `user list` | Table `USER ROLES STATUS KEYS MAY ENROLL INTO`. `KEYS` is `<n> (pq <p>, hardware <h>)`: the user's active keys, how many of them are post-quantum and (new since `2b5e305`) how many are hardware keys; it was `<n> (pq <p>)`. |
| `user tranches` | `<username> [+tranche\|-tranche ...]` |
| `user suspend`, `user resume` | `<username>` |
| `recover` | `<admin-username> [-ttl 1h]`: break-glass registration link for an `admin` or `superadmin` (anyone else is refused). |
| `tranche add` | `<name> -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]` |
| `tranche list` | |
| `node list` | |
| `node quarantine`, `node release`, `node disable`, `node enable`, `node delete` | `<node>` |
| `node rename` | `<node> <new-name>`: prints `<node> is now <new-name>; it renews its certificate automatically`. Since v0.5.15 it is the same rename an owner makes with `subspace rename` (§12.1.17) or on the account page, without their limits: the new name is checked as a new node's name is and refused with the reason (00 §5.2, §5.7; a relay's name may be a top-level domain's; since v0.5.19 also a name that would answer for the short name of a DNS record: `the dns record <r> exists: a node named "<n>" would answer for its short name; delete the record or pick another node name`, `master/db/db.go:1206-1213`, 13), and the node's certificates are revoked at once (13). |
| `node transfer` | `<node> <username>` |
| `node demote` | `<node> <tranche> [-force]`. **`-force` is new in v0.5.22** (`master/hostctl/commands.go:465-505`): when the node's name would answer, from the new tranche, for the short name of a DNS record it doesn't answer for now, the move is refused with `in <tranche> the node would answer for the short name of the dns record <r>[, <r>...], on the nodes that reach it: rename the node first (master node rename), or move it all the same with -force`. With `-force` it is made and prints for each such record `  note: it now answers for the short name of the dns record <r> on the nodes that reach it: use the full name, or rename the node`. Rules: 13 §13.6.4, 04 §5.1. |
| `node reauthorize` | `<node> [-days N]` (let the node's keys expire N days from now; default and most: its tranche's key lifetime; 13). 0 is the same as leaving it out; anything else, a number above 36500 included (v0.5.21), is refused: `-days must be 1 to <most> for a node in tranche <t>` (`master/hostctl/commands.go:1221-1234`) |
| `node restrict` | `<node> [<target>,...\|none]` (set, clear or, with no targets, show the node's `restrict_scope`; targets `self`, `user:NAME`, `group:NAME`, `node:NAME`, `tranche:NAME`; 04, 13) |
| `node exit` | `<node> [<user>,...\|off]` (**new**; `master/hostctl/commands.go:390-442`): with users, make the node an exit node for the nodes of those users (sets `Node.ExitUsers`, replacing the list; 13), with `off` clear it, with neither show it. Prints `<node> is an exit node for the nodes of: <users> (they turn it on with subspace exit <node>)` or `<node> is not an exit node`. Refused: a node whose reported OS is set and not `linux` (`<node> runs <os>: only a Linux node can be an exit node`), an unknown user, a service account (`<user> is a service account: its nodes don't browse the internet`); more than two arguments: `usage: node exit <node> [<user>,...\|off]`. What the maps then carry is in 04. |
| `pinhole add` | `<from-node\|tranche:NAME> <to-node> <ports> -reason TEXT [-expires 30d]`. `-expires` is a whole number of days, `<n>d` with `n` from 1 to 36500 (the upper limit is new in v0.5.21; upstream ignores what follows the leading number: `1.5d` is one day), or a Go duration (`12h`); else `bad duration "<s>"` or Go's own error (`parseDays`, `master/hostctl/commands.go:1078-1091`). |
| `pinhole list` | |
| `pinhole revoke` | `<id-prefix>` |
| `policy show` | |
| `policy set` | `<file.json> [-moved]` (a file holding one JSON policy, entities by name). **v0.5.19** (`master/hostctl/commands.go:597-601,1093-1124`): when a `node:NAME` in the file stands for another node than it did when the policy was last set, the command changes nothing and fails with `rule <n>: node:<name> is another node than before. The one that had the name is now called <x> (<owner>'s, in <tranche>); the one that has it now is <owner>'s, in <tranche>. If the rule is for the first of them, write node:<x>. If every name in the file is the one its node has now, as policy show prints them, run it again with -moved`; with `-moved` every name means the node that has it now. The exact rule, and why what `policy show` prints can always be set, is in 13 §13.6.6. On success it prints `policy updated: <n> rules` and then, for every node the policy names and the one before it did not, a line `  node:<name> is new in it: <owner>'s, in <tranche>, <mesh IPv4>`. **v0.5.18** (`master/coord/policynames.go:149-156,308-391`, `core/policy/policy.go:91-112`): the file is read strictly — exactly one JSON value with nothing but white space after it (`policy JSON: data after the first JSON value`), every object key one of the documented names spelled exactly (`policy JSON: unknown key "<k>"`; Go's decoder alone matches keys whatever their case), none given twice in an object (`policy JSON: key "<k>" given twice`), nested at most 16 deep — so the policy set is the one a reader of the file sees; and a rule with `ssh_as` or `ssh_forwarding` whose ports leave out tcp/22 is refused (`rule <n>: ssh_as and ssh_forwarding need tcp/22 in the rule's ports`; 04 §2.2). A policy stored before these checks still loads. |
| `policy test` | `<from-node> <to-node> <tcp/PORT\|udp/PORT>` |
| `audit` | `[-n 30] [-user NAME]` |
| `ca status` | |
| `ca rotate` | |
| `route add` | `<label> -to NODE:PORT [-https] -access public\|user\|mesh [-users a,b] [-groups g] -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate 10/s] [-jail 20/10m] [-cross-origin] [-compress] [-review 180d] [-gate-node NODE]` (11). A target port 22 is refused: `a route can't target port 22: routes carry HTTP, not SSH` (`master/hostctl/commands.go:731-738`). `-review` is written as `-expires` of `pinhole add` is. The duration of `-jail` is at most 876000h (v0.5.22: `jail "<s>": the duration may be 876000h at most`, `core/model/model.go:838-853`; 13 §13.2.10). Set `-compress` only on a route that gives everyone the same bytes, not on pages behind a sign-in of their own (the usage text says so since v0.5.22; 11). |
| `route list` | |
| `route edit` | `<label> [-paths /p,/q] [-methods GET,POST] [-body-limit N] [-rate 10/s] [-jail 20/10m] [-cross-origin=true\|false] [-compress=true\|false]` (change the rules given; `""` for a default; 13) |
| `route disable`, `route enable`, `route delete` | `<label>` |
| `route renew` | `<label>` |
| `release list` | |
| `release publish` | `<dir>` |
| `release offer` | `<version>` |
| `backup` | `[-dir DIR] [-keep N]` (keep the newest N backups in DIR, default 30, 0: all) |
| `relay list` | |
| `relay show` | `<name>` |
| `relay set` | `<name> --priority N [--serves t1,t2\|all] [--endpoint udp:HOST:PORT]... [--endpoint tls:HOST:PORT]...` |
| `relay disable`, `relay enable` | `<name>` |
| `relay rotate-ticket-key` | `[--overlap 24h]` (new ticket key; relays accept the old one for `--overlap`, 0: refuse it at once; 08) |
| `dns list` | `[-json]` (13 §13.6.11; also overrides of names outside the mesh domain) |
| `dns get` | `<name> [-json]` |
| `dns set` | `<name> <node\|address>[,...] [-comment TEXT] [-tranches t1,t2\|all]` |
| `dns add`, `dns remove` | `<name> <node\|address>...`. These two and `dns set` print, since v0.5.19, a line `  note: node <n> (<owner>'s, in <tranche>) answers for this record's short name on the nodes that reach it: rename the node, or use the full name <record>` for each node that does (`master/hostctl/dns.go:204-215`; 13 §13.6.11). |
| `dns comment` | `<name> <text...>` |
| `dns delete` | `<name>` |
| `dns preview` | `<node>` |
| `dns upstream` | `[set <ip[:port]>[,...] [-comment TEXT] \| default \| off]` |
| `config show` | Prints one `name value` line each for `control_host`, `webauthn_rp_id`, `mesh_domain`, `mesh_cidr`, `gate_domain`, `relay_domain` (`(not set)` when empty) and, new since `2b5e305`, `hardware_keys` (`enforce`, `warn`, or `(not recorded: this store predates the setting; master serve records it at its next start. Not enforced until then)`). |
| `config set` | `relay_domain\|gate_domain <domain>`, or (new since `2b5e305`) `hardware_keys enforce\|warn [-force]` (usage text: `relay_domain\|gate_domain <domain> \| hardware_keys enforce\|warn [-force]   (the only variables that can change after init; restart master after gate_domain)`, `master/hostctl/relay.go:45-46`). Any other variable: `"<name>" can't be changed after init; only relay_domain, gate_domain and hardware_keys can`. `hardware_keys` is described below. |

Semantics are in 13 §13.6. Table outputs use the same `tabwriter` settings as plain
`subspace peers`. No host command changes an existing user's role at `3724ec6` (§12.8).

`status` (`master/hostctl/commands.go:1126-1211`) prints, among the store, sunset, CA and route
lines of 13, a line about `-withhold-from-old-clients` (`master/hostctl/commands.go:1159-1176`):
with no server running, `-withhold-from-old-clients: unknown, no server is running (it is a flag
of master serve); ` followed by `<n> nodes report a client older than v0.5.8: <names>` or `no
node reports a client older than v0.5.8`; from a server running without the flag,
`-withhold-from-old-clients is off; <n> nodes report a client older than v0.5.8: <names>` or
`-withhold-from-old-clients is off, and no node reports a client older than v0.5.8: turn it on
(docs/operations.md, Compatibility switches)`; nothing when the flag is on. Key-expiry lines name
`master node reauthorize <node>`, and an unserved route `master route edit <label> ...`. Since
v0.5.19 it has a line `dns record <record>: node <n> (<owner>'s, in <tranche>) answers for this
record's short name on the nodes that reach it: …`, worded like the note of `dns set`, for each such
pair (`master/hostctl/commands.go:1187-1191`).

Since `2b5e305` `status` also says where the hardware-key rule stands, after the sunset lines
(`keyRuleStatus`, `master/hostctl/keyrule.go:19-56`). `<given>` is `attestation roots: yes|no,
approved models: <n>` from a running server and `attestation roots and approved models: unknown,
no server is running (they are flags of master serve)` otherwise.

- Enforced: `hardware keys for superadmins and admins: enforced (<given>)`, then as they apply
  `  NO KEY CAN REGISTER AS A HARDWARE KEY: the server needs attestation roots and approved models
  (docs/operations.md, Hardware keys)` (a running server without a root or without a model),
  `  without a hardware key, can't sign in: <names> (master recover NAME)` and `  CRITICAL: no
  superadmin has a hardware key; none can sign in`.
- Not enforced: `hardware keys for superadmins and admins: NOT ENFORCED (hardware_keys: <mode>);
  any key that verifies them signs them in (<given>)`, where `<mode>` is `warn` or, in a store
  that has no setting yet, `not recorded yet; master serve records it at its next start`; then
  `  would be refused once enforced: <names, or "nobody">` and `  to enforce: master config set
  hardware_keys enforce (docs/operations.md, Hardware keys)`.

`config set hardware_keys enforce|warn [-force]` (`setHardwareKeys`,
`master/hostctl/keyrule.go:59-103`; the rule is in 13) changes the setting with the commit, with
no restart, sessions included; the audit action is `config.set`. Another value: `hardware_keys
"<v>": want enforce or warn`. The value it already has: `hardware_keys is already <mode>`. To
`warn`: `hardware_keys = warn: the hardware-key rule is NOT enforced; …`. To `enforce`: when no
superadmin has a hardware key although at least one can sign in today, it is refused without
`-force` (`no superadmin has a hardware key: enforcing now locks every superadmin out (<names>
could sign in until now). Have one add a hardware key on the account page first (master status
lists who has none), or enforce anyway with -force and let them back in with: master recover
NAME`); otherwise it prints `hardware_keys = enforce: superadmins and admins register and sign in
with attested hardware keys of approved models only, from now. Their sessions made with other
keys have ended.`, the accounts left without (`Without a hardware key, and refused until they
register one: <names>`, with `master recover NAME` for each), and a line when the server it
talks to has no attestation root or no approved model, or when no server is running.

Every command that prints a registration link (`user add` for a person, `user register-link`,
`user reset-keys`, `recover`) adds, since `2b5e305`, a line under the link when the user is a
superadmin or an admin (`master/hostctl/commands.go:1009-1027`): `<user> must register a hardware
key of an approved model (hardware_keys = enforce).`; or, from a running server that has no
attestation root or no approved model, `WARNING: <user> must register a hardware key
(hardware_keys = enforce), and this server has no attestation roots or no approved models: the
link can't be used until it has both (docs/operations.md, Hardware keys).`; or, when the rule is
not enforced, `<user> is a superadmin or admin, and hardware keys are NOT enforced: any key that
verifies them registers (master status).`

`dns` name arguments (`master/hostctl/dns.go:54-79`): the name is lower-cased and trimmed. A
name written with a trailing dot, and a name equal to or under the mesh domain, is taken as given
(without the dot). Otherwise a single label, or a name whose last label is the name of an
existing tranche (`nas`, `nas.core`), is taken as relative to the mesh domain, which is
appended; anything else (`ad.example.net`) is taken as given, an outside name to override (04
§5.1, 13 §13.2.16).

Output that scripts may rely on (scriptable, informative): `backup` prints exactly the backup
file path and a newline, and nothing else, also when it removed older backups (which goes to the
server's log; `master/hostctl/commands.go:897-908`); the backup systemd unit passes the whole
output to the upload hook as one path (§12.6.3). The file is named
`master-<YYYYMMDDTHHMMSSZ>-seq<N>.ssbk` after the time and store sequence of the snapshot
inside (`master/hostctl/commands.go:887-889`). `policy show` prints the named policy as JSON
indented two spaces.

> Note: docs/spec.md §5 lists the commands above and names what is not built from earlier plans
> (`user delete`, `group` commands, `tranche edit|delete`, `route test`, role changes). Also
> absent, though earlier design documents had them: `config get`, `login`, `user show`, `user key
> list|revoke`, `node show`, `policy edit|check`, `audit --since`, and step-up for mutating
> commands; host commands need no key touch (host-shell access is the trust root, 13 §13.6).

### 12.3.7 `master repair` (new since `2b5e305`)

`master/cmd/master/repair.go:16-89`. `master repair [-data DIR] [-accept-lost-commits]`; a
positional argument fails with `usage: master repair [-data DIR] [-accept-lost-commits]`. It
takes no `-env`: it opens the store without the KEK. Run by root on a store directory that
another user owns, it first switches to that user, as a host command does (§12.3.6; `the store
directory can't be checked: …`, `running as root in <dir>, which uid <n> owns, is refused, and
switching to that user failed: … (run the command as that user)`). Only one process holds the
store, so the server must be stopped.

A store does not open when its newest commits can't all be read back in a way an interrupted
write does not leave: a last log record that is whole and fails its checksum, or a journal that
holds a commit the log lacks (13 §13.3). `serve` and every host command then fail, change
nothing, and print after the error:

```

The store will not open: its newest commits can't all be read back, and
this is not what an interrupted write leaves (the disk, or someone with
access to the store directory, changed a record that was already written).
Nothing has been changed. Either
  - restore the newest backup into an empty directory (master restore), or
  - keep this store and give up the commits it can't read:
        master repair -accept-lost-commits
    (stop the server first). The audit log will show what was given up.
```

- **Without the flag** `repair` opens the store as any start would and says what that finds. A
  store that opens: `The store opens (last commit <N>); there is nothing to repair.`, preceded by
  `An unfinished last log record (<n> bytes; a commit that never completed) was discarded, as at
  any start.` when there was one. A store that does not: the error and the hint above, exit 1.
- **With `-accept-lost-commits`** it opens the store giving up what can't be read, records that
  as one audit row with the action `store.accept-loss` and the actor `host:<user>@<host>`, and
  prints what was given up, of these the lines that apply: `Discarded the log's last record (<n>
  bytes), which failed its checksum.`; `Discarded the journal's last record (<n> bytes), which
  failed its checksum.`; `The journal holds commits up to <N> that the log has lost: their audit
  rows remain, their changes are gone.`; `Given up: commit(s) <a> to <b>. Those numbers are not
  used again.`; and last `Recorded as audit row <N> (store.accept-loss). See `master audit` for
  what the lost commits were, redo what still applies, and start the server.` On a store that
  opens anyway it prints the "nothing to repair" line and records nothing.

What the store then holds, and why the sequence numbers of lost commits are not used again, is
in 13 §13.3.

### 12.3.8 `master key-policy` (new since `2b5e305`)

`master/cmd/master/attestation.go:137-161`. `master key-policy [-attestation-roots FILE]
[-allowed-aaguids LIST] [-allowed-aaguids-file FILE]` reads the three settings exactly as
`master serve` does (§12.3.3), without a store or a server, and prints on stdout

```
attestation roots: <n>, approved models: <m>
```

followed, when either number is 0, by `no key can be recognised as a hardware key until there is
at least one of each`. It exits 0 in both cases. A file that can't be read or parsed, or a models
flag without `-attestation-roots`, gives the error `serve` would give (`master:
-attestation-roots: …`) and exit 1; so do a positional argument (`key-policy: unexpected argument
"<a>"`) and an unknown flag. It is there for install scripts: `serve` does not start on a file it
can't read, so a script checks new files with it before it puts them in place and restarts
(`deploy/next/install-master.sh:158-186`). Scripts MAY rely on the first line's form and on the
exit status.

---

## 12.4 `relay`

Source: `relay/cmd/relay/main.go`, `relay/cmd/relay/install.go`, `relay/state/state.go`.

### 12.4.1 Commands and flags

| Command | Flags (default) |
|---|---|
| `enroll` | `--server URL` (required), `--name NAME` (required, must be a valid DNS label, 13 §13.2.1), `--state DIR` (`$RELAY_STATE` or `/var/lib/relay`), `--ca FILE` (extra PEM CA for the control host's certificate), `--fingerprint FP` (enroll only with the coordinator that has this fingerprint) |
| `serve` | `--state DIR` (`$RELAY_STATE` or `/var/lib/relay`), `--udp ADDR` (`$RELAY_UDP` or `:41900`), `--tls ADDR` (`$RELAY_TLS` or `:443`) |
| `status` | `--state DIR` (as above), `--json` |
| `install` | `--bin PATH` (`/usr/local/bin/relay`), `--state DIR` (`/var/lib/relay`; **not** read from `$RELAY_STATE`) |
| `version` | — |

`--server` is used as given (no `https://` prefixing, unlike `subspace up`).

### 12.4.2 Environment variables (normative (drop-in): the unit and env file set them)

`relay/cmd/relay/main.go:90-95,199-248`. An unset *or empty* variable means the default.
Flags override the variables.

| Variable | Default | Format |
|---|---|---|
| `RELAY_STATE` | `/var/lib/relay` | Directory. |
| `RELAY_UDP` | `:41900` | Go listen address. |
| `RELAY_TLS` | `:443` | Go listen address. |
| `RELAY_DAILY_CAP` | `1GB` | Case-insensitive, trimmed. Optional suffix `TB` (10^12), `GB` (10^9), `MB` (10^6), `KB` (10^3), `B`; integer or decimal number; `0` refuses all relaying. Overflow, negative, `NaN` and infinite values are errors (`relay/engine/usage.go:19-47`). |
| `RELAY_NODE_SHARE` | `25%` | The part of the daily cap the nodes of one owner (the `owner=` of their certificates; 07, 08) may use together: a percentage (`25%`, `100%`) or a fraction (`0.25`), trimmed; must be > 0 and ≤ 1; `NaN` and infinities are refused (`relay/cmd/relay/main.go:564-579`). Below 1 the limit applies. |
| `RELAY_REQUIRE_BIND_CHECK` | **`true`** (it was `false` until `2b5e305`) | A Go `strconv.ParseBool` value (`1`, `t`, `T`, `TRUE`, `true`, `True`, `0`, `f`, `F`, `FALSE`, `false`, `False`). When true the relay delivers over UDP only to addresses a node has confirmed it receives at; a node that can't confirm is served over its TLS stream only (07). Every client since v0.5.8 confirms. `false` is only for a network that still has nodes older than v0.5.8. The reference deployment writes `true` into the env file (`deploy/next/install-relay.sh:114-118`). |
| `RELAY_REFUSE_ANY_RELAY_TICKETS` | **`true`** (it was `false` until `2b5e305`) | A `strconv.ParseBool` value as above. When true the relay refuses a ticket bundle that names no relay with `tickets name no relay; update the client` (07, 08). Clients since v0.5.8 never send one; `false` is only for a network that still has nodes older than v0.5.8. The reference deployment writes `true`. |
| `RELAY_DAY_UTC_OFFSET` | `+09:00` | `Z`, `UTC`, or `±HH`, `±HHMM`, `±HH:MM` with hours ≤ 14 and minutes ≤ 59 (`relay/engine/usage.go:49-77`). The daily cap resets at 00:00 in this fixed offset. |
| `SUBSPACE_UDP_BATCH` | (unset: on) | **New in v0.5.19**, Linux only. `false`, in exactly these five lowercase letters, makes the relay read and write one UDP datagram per system call; every other value, `0`, `no` and `False` included, leaves batching on and is no error (`core/udpio/udpio.go:15-25`; 05 §4.3). There is no flag for it, and `relay serve` does not log it. It goes into `/etc/relay/relay.env`; the file `relay install` writes doesn't mention it. |

A malformed cap, share, offset, bind-check or ticket value makes `serve` fail with `RELAY_DAILY_CAP: …` /
`RELAY_NODE_SHARE: bad share "<s>" (want e.g. 25% or 0.25)` / `RELAY_DAY_UTC_OFFSET: …` /
`RELAY_REQUIRE_BIND_CHECK: want true or false: …` / `RELAY_REFUSE_ANY_RELAY_TICKETS: want true or
false: …`.

At start `serve` logs `relay serving` with, among others, `require_bind_check` and (new)
`refuse_any_relay_tickets`, and, when either is false, the warning `serving clients from before
v0.5.8 on their terms (RELAY_REQUIRE_BIND_CHECK or RELAY_REFUSE_ANY_RELAY_TICKETS is false);
unset them once no such client is left` (`compatSettings`, `relay/cmd/relay/main.go:199-222,297-303`).

**Interop note (changed defaults):** a relay that is started with neither variable set, which is
how `relay install` leaves the env file, applied neither check until `2b5e305` and applies both
from then on. Nothing changes for a network of v0.5.15 or later, whose clients all confirm their binding and
register with the bundle made for the relay. A replacement relay MUST default both to on.

### 12.4.3 `relay enroll`

`relay/cmd/relay/main.go:99-189`. Refuses if `<state>/identity.json` exists (`already enrolled as <fqdn>
(remove <dir>/identity.json to enroll again)`). Creates the state directory (0700). Generates
an ECDSA P-256 identity key, a throwaway X25519 WireGuard public key, and a throwaway keyx static
key made for an all-zero WireGuard key (`keyx.GenerateStatic([32]byte{})`), whose 1701-byte sx1
KEM public key it sends as `mlkem_static_pubkey` (was a throwaway ML-KEM-768 key; 06 §2.4, 02),
and sends `EnrollStart` with `tranche:"relay"` and `datapath:"relay"` (02, 08), 20 s timeout.
Prints:

```
To approve relay "<name>", open

    <verification_url>

and enter the code  <user_code>  (expires 3:04PM).
Waiting for approval...
The approval page must show the same coordinator fingerprint:  <fingerprint>
```

`enroll` fails before printing anything when the coordinator's answer carries no fingerprint
(`the coordinator sent no fingerprint to compare with the approval page: not enrolling`) or one
that differs from `--fingerprint` (`the coordinator's fingerprint is <shown>, not the expected
<given>: not enrolling`; compared on hex digits only, case ignored), so the fingerprint line is
always printed (02 §3.7). **Interop note:** unlike `subspace up` (§12.1.3), `relay enroll
--fingerprint ""` is the same as no flag. It then polls until approval or expiry (SIGINT/SIGTERM
abort), since v0.6.0 also through a 429 or 5xx answer, which ended it before (08 §2.1), as often as the answer
says, but every 60 s at least (v0.5.22; 1 s at most, as before;
`core/api/api.go:99-103`). On success it checks the returned root and coordinator key against the fingerprint shown
(`enrollment: coordinator fingerprint changed during enrollment …: not pinning` on a mismatch),
validates the returned chain and root, writes `identity.json`, and prints `Enrolled as <fqdn>
(node <id>). State in <dir>.` and `Next: give it endpoints and a priority on the coordinator
(master relay set), then run relay serve.`

### 12.4.4 `relay serve`

`relay/cmd/relay/main.go:193-454`. Loads `identity.json` (error `not enrolled: run relay enroll --state <dir>
first` if missing), `usage.json` and `config.json` (both optional). Listens on UDP and TCP;
either listener failing stops the relay. It talks to the coordinator under its mesh TLS name
`master.<mesh_domain>`, trusting only the root pinned at enrollment (`--ca` is used only by
`enroll`; 08). Background work: coordinator sync (long poll, 08), certificate renewal checked
hourly and done when under 3 days remain (also on a 409 from sync; the relay then opens a new
connection to the coordinator, and retries a sync answered 401 once on a new connection, 08
§4.6), and `status.json` rewritten every 5 s and at shutdown. Logs to stderr. SIGINT/SIGTERM
stop it.

Of syncs that fail it logs the first after one that worked (`coordinator sync failed; serving on cached
configuration`), and from v0.5.22 on, for a configuration larger than the 4 MiB a relay reads, an error of
its own, at once and then every hour while it lasts: `the relay configuration is larger than this relay reads; serving on the one
it has: revoked certificates, denylist and ticket keys stay as they are until the coordinator sends a smaller one`
(`relay/cmd/relay/main.go:456-478`; 08). `last_sync_error` in `status.json` has the reason of either.

### 12.4.5 `relay status`

`relay/cmd/relay/main.go:482-550`. Reads only `<state>/status.json` (error `no status in <dir> (relay serve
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
It has a line `serves:        nodes of <n> tranches only (<ids>)` when the coordinator limited
the relay to some tranches (08).

### 12.4.6 `relay install`

`relay/cmd/relay/install.go:100-186`. Linux + root only. Requires an existing user `relay` (it doesn't create
one; the error message gives the `useradd` line). Copies the binary to `--bin` (via `.new` +
rename, 0755) unless already there; creates `/etc/relay` (0755) and writes
`/etc/relay/relay.env` (0644, §12.6.4) **only if absent**; ensures the state directory (0700)
and gives its whole tree to `relay` (links themselves, not what they point to). **(v0.5.19)** It does
so without ever leaving that directory, also when something in it is replaced by a link while `install`
runs, and skips a file that has gone meanwhile (`chownTree`, `relay/cmd/relay/install.go:167-186`): an
upgrade runs as root over the state of a running relay, which owns the directory. An installer that
changes owners as root in a service's directory MUST do the same. Then it writes
`/etc/systemd/system/relay.service` (0644);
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
| `state.json` | 0600 | daemon | The node state (below). Written atomically and durably, in the steps given below (`client/state/state.go:161-249`). JSON indented with **one space**, no newline at the end. |
| `state.json.tmp` | 0600 | daemon | Transient. |
| `flows.json` | 0600 | daemon (userspace datapath) | The userspace packet filter's connection table, handed from one daemon process to the next so that a restart or update does not cut established connections: written when the datapath closes, read **and removed** when the next one opens, ignored when older than 2 minutes, and removed by `down` and `logout`. `{"at": time, "flows": [{"proto", "remote", "local", "exp", "inbound"?, "closing"?, "est"?, "until"?}]}`; internal to the daemon, not an interface (`client/datapath/userspace.go:45-47,122-128,255-266`, `client/filter/filter.go:420-444`; 05). A replacement taking over the state directory MAY ignore and delete it. |
| `sshd/` | 0700 | managed sshd (09) | `ssh_host_ed25519_key` (0600, OpenSSH private key, comment `subspace-managed-sshd`), `ssh_host_ed25519_key.pub` (0644), `ssh_host_ed25519_key-cert.pub` (0644), `user_ca.pub` (0644), `fqdn` (0644, the binding FQDN from the host-certificate response + `\n`, empty line if none), `tranche` (0644, tranche name + `\n`), `enrollment` (0600; **new since `2b5e305`**, below), `sshd_config` (0600), each written via `<name>.tmp` + rename; `sshd.pid` (written by sshd itself, `PidFile`) (`client/sshd/sshd.go`; 09 §5.3). A missing `fqdn` file only forces a new host certificate. `logout` removes the whole directory (§12.1.4). |
| `update/subspace-<version>` | 0600 (dir 0700) | daemon (`release` op) | Staged, verified release binary, to be copied from there, not run. Made as a new file `subspace-<version>.part-<random>` (0600) for every try (v0.5.21), whether it is downloaded, made from a delta or copied from the daemon's own binary, checked against the signed manifest there, and only then renamed; the `.part-<random>` file is removed after an error, and every staging call removes files `*.part*` there that were last written more than 10 minutes ago. The CLI deletes the staged file once it is installed or refused; one that is still there, because an update was broken off, is used by the next one without a download if it passes the check (`client/daemon/update.go:120-129,176-281`, `client/cmd/subspace/update.go:90-136`; 10 §6.1). |
| `macos-dns.json` | 0600 | daemon (macOS, while it takes all queries) | `{"services": {"<network service>": ["<server>", ...]}}`: each service's DNS servers before the takeover (empty: none set); restored and removed on down, by crash recovery and by the DNS watchdog (`client/oshook/darwin_dns.go`; 04 §14.2). |
| `dns-watchdog.lock` | 0600 | DNS watchdog (macOS; **new**) | Empty lock file; the running watchdog holds an exclusive `flock` on it (§12.1.16; `client/oshook/dnswatch.go:48,123-140`). |
| `release-sequence` | 0644 | daemon (`release` op) | The highest manifest `sequence` this node was offered, decimal + `\n`; written through `release-sequence.tmp`, synced (v0.5.21), and a rename whenever an offered manifest's sequence is higher (`client/daemon/update.go:48-110`; 10 §3.2, §6.1). Missing: 0. Unreadable or unparsable: 0 as well, with a warning (v0.5.21, §12.2.6), and written anew when the offered manifest has a sequence. Survives `logout`. A replacement taking over the state directory SHOULD keep it, or it no longer refuses a manifest older than those it was offered (10 §3.2) until it has seen a newer one. |
| `meshtime` (new in v0.5.21; **changed in v0.5.22**) | 0600 | daemon | The mesh's time when the daemon last stopped ([03 §5.10](03-node-api.md)): one line, RFC 3339 in UTC with up to nine decimals, and `\n` (`2026-01-02T03:04:05.123456789Z`). **It counts for one start:** read when the daemon starts and removed at once, whatever it holds, so that a time that was wrong is gone after one run, also if that run is killed (up to v0.5.21 the file stayed). Written when the daemon ends in order, after its session, through `meshtime.tmp` and a rename, not synced, and only if the coordinator told the time in that run (up to v0.5.21 a time taken from the file was written again); never when the daemon is killed or re-executes itself (the `reexec` op). Missing, unreadable, unparsable, or a time before 2025 or from 2200 on: ignored without a word. `logout` leaves it alone (`client/meshtime/file.go:12-52`, `client/daemon/daemon.go:207-208,249-258`). A replacement taking over the state directory MAY ignore or delete it; one that dates its messages by the coordinator's clock SHOULD read it, so that it doesn't date the first ones earlier than its peers have already taken, and then MUST remove it before it goes by it, and MUST NOT write one from a run in which the coordinator told no time. |
| `trusted-root.pem` | 0644 | CLI (`trust install`) | The mesh root `trust install` put in the system trust store (one `CERTIFICATE` PEM block), so that `logout`, `uninstall` and `trust uninstall` remove it (§12.1.4, §12.1.7). Always in the **default** state directory, whatever `--state` the daemon uses. Removed with the root. |
| `resolv.conf.orig` | 0644 | daemon (Linux direct DNS method only) | Copy of `/etc/resolv.conf` before the managed block was written; removed when restored (`client/oshook/linux_dns.go:134-136`; see 04 §14.2, 05). |
| `ip-forward` | 0600 | daemon (a Linux exit node; **new since `2b5e305`**) | A note that the host's IPv4 forwarding (`/proc/sys/net/ipv4/ip_forward`) was off before this node, as an exit node, turned it on: the running boot's id (the content of `/proc/sys/kernel/random/boot_id`, trimmed) + `\n`. Written before forwarding is turned on, and removed when forwarding is turned off again: when the exit role ends, when the datapath closes, or by `service-stopped` and `uninstall`, which read it in the **default** state directory (§12.1.11, §12.1.16). A note that names another boot says nothing about this one and is removed. Forwarding that was already on is not noted and never turned off (`client/datapath/exit.go:29-32,239-361`; 05 §12.3). A replacement taking over the state directory MAY delete it; forwarding then stays as it is. |

Outside the state directory the macOS datapath keeps `/var/run/subspace-pf.token`, the reference
`pfctl -E` returned for the pf guard, so that a later process can release it
(`client/datapath/darwin_pf.go:43-46`; 05).

**`sshd/enrollment` (normative (data-compat); security-relevant).** The host certificate, user CA,
`fqdn` and `tranche` cached in `sshd/` are whatever a coordinator once sent, and are good only
for the enrollment they were sent under. The file names that enrollment in one line: the
lower-case hex SHA-256 of the four byte strings `subspace managed sshd cache v1` (ASCII, no
terminator), the pinned root (`root_ca`, DER), `coordinator_key` and `node_id` (ASCII), each
preceded by its length as an 8-byte big-endian integer, followed by `\n`
(`client/daemon/sshcache.go:16-33`). It is removed before the four files are rewritten and
written after them, so files left half replaced by a crash are under no enrollment
(`client/sshd/sshd.go:508-575`). When a session starts, the daemon reuses the cached four only if
`enrollment` is there and equals the value for the node's present `root_ca`, `coordinator_key`
and `node_id`; otherwise (another value, no file as an older build leaves it, or a node that is
not enrolled) it removes the five files, keeps the host key, and the managed sshd waits for the
coordinator's answer. A replacement client MUST NOT let its sshd trust a cached user CA, or
present a cached host certificate, that was stored under another enrollment than the node's
present one; one that can't tell MUST discard the cache.

**How `state.json` is written (normative (data-compat) for the outcome).** The file holds the node's
keys and is rewritten with every map, so a crash at any moment MUST leave either the old file or the
whole new one. Upstream (`client/state/state.go:161-249`):

1. removes a leftover `state.json.tmp`, creates a new one exclusively, mode 0600, and writes it;
2. makes sure that its contents reach the disk before anything written later does: on macOS with a
   write barrier (`fcntl` `F_BARRIERFSYNC`, 85; **changed in v0.5.19**, it was a full sync, which takes
   several milliseconds each time), on a file system without barriers and on every other OS with
   `fsync` (`client/state/barrier_darwin.go:10-21`, `client/state/barrier_other.go:9-10`);
3. closes it. **If the write, the sync or the close fails, the old `state.json` stays**, the temporary
   file is removed and the save returns the error;
4. renames it over `state.json`;
5. syncs the directory, and with it what step 2 only put in order. Where the file system can't sync a
   directory (`EINVAL`, `ENOTSUP`), `state.json` itself is synced instead; any other error is returned,
   the new file being in place then.

`state.json` fields (`client/state/state.go:35-99`). Unknown fields are ignored on load.

**The order of the fields.** A reader MUST take them in any order. Upstream writes them in this one,
which is the order of the table below: `server`, `ca_file`, `tranche`, `name`, `enrolled`, `up`,
`ssh_server_off`, `ssh_server_unguarded`, `exit_node`, `exit_hold`, `wg_private`, `kem_key`,
`identity_key`, `node_id`, `fqdn`, `cert_chain`, `root_ca`, `coordinator_key`, `netmap`, `kem_keys`,
`pins`, `exit_node_id`. So `pins` and `exit_node_id` are the last two, after `kem_keys`, and
`exit_node_id` does not stand beside `exit_node`. Always there: `server`, `enrolled`, `up`,
`wg_private`, `kem_key`, `identity_key`; the others only when they are not empty, not `false` and not
zero. The keys of `kem_keys` and `pins` are sorted. What upstream writes for an enrolled node with a
held exit (`…`: shortened here):

```json
{
 "server": "https://CONTROL_HOST",
 "tranche": "core",
 "name": "laptop",
 "enrolled": true,
 "up": true,
 "exit_node": "gw",
 "exit_hold": true,
 "wg_private": "…",
 "kem_key": "…",
 "identity_key": "…",
 "node_id": "…",
 "fqdn": "laptop.core.mesh.example.net",
 "cert_chain": [
  "…",
  "…"
 ],
 "root_ca": "…",
 "coordinator_key": "…",
 "netmap": {
  "payload": "…",
  "sig": "…"
 },
 "kem_keys": {
  "k2v6xq4m7b3nqz5wfh2c6r3t7y": "…"
 },
 "pins": {
  "k2v6xq4m7b3nqz5wfh2c6r3t7y": {
   "wg": "Yw3NKWbEM2aRElRIu7JbT/QSpJxzLbLIq8G4WBvXEN0=",
   "kem": "…",
   "seen": "2026-12-21T15:00:00.123456789+09:00"
  }
 },
 "exit_node_id": "k2v6xq4m7b3nqz5wfh2c6r3t7y"
}
```

| JSON name | Type / encoding | omit | Meaning |
|---|---|---|---|
| `server` | string | no | Coordinator URL `https://control_host`. |
| `ca_file` | string | omitempty | Extra CA file path given to `up --ca`. |
| `tranche` | string | omitempty | Tranche requested at enrollment. |
| `name` | string | omitempty | Name requested at enrollment. Since v0.5.15 `subspace rename` sets it to the node's new name (§12.1.17), so that a node that enrolls again asks for the name it had. |
| `enrolled` | bool | no | |
| `up` | bool | no | User wants the tunnel up (restored at daemon start). |
| `ssh_server_off` | bool | omitempty | Managed sshd turned off. |
| `ssh_server_unguarded` | bool | omitempty | **New.** Run the managed sshd even while the mesh address can be reached from the machine's other networks (`subspace ssh server unguarded`, §12.1.9). Not kept by `logout`. |
| `exit_node` | string | omitempty | The exit node chosen with `subspace exit` (§12.1.15): its node name or, since `2b5e305`, its FQDN, as it was given; absent or `""`: none. Not kept by `logout`. |
| `exit_hold` | bool | omitempty | **New since `2b5e305`.** With `exit_node`: while that exit is not available, the node's internet traffic is held back rather than sent out directly. Written `true` with every choice unless `--fallback` was given. **Absent means false:** a choice saved by a build that had no such field goes on without the hold, as it was made. A replacement taking over the state directory MUST read an `exit_node` without `exit_hold` that way, and MUST NOT turn a held choice into one without the hold. Not kept by `logout`. |
| `wg_private` | `[]byte` → base64 | no | 32-byte X25519 WireGuard private key. |
| `kem_key` | `[]byte` → base64 | no | **Replaces `mlkem_seed`.** The node's keyx static key, the private (decapsulation) encoding of its sx1 KEM key: ML-KEM-1024 seed (64) ‖ P-521 scalar (66) = **130 bytes** (06 §2.4). Its public half (1701 bytes) is what enrollment sends and maps carry as `mlkem_static_pubkey`. |
| `identity_key` | `[]byte` → base64 | no | PKCS#8 DER ECDSA P-256 identity key (node certificate key). |
| `node_id` | string | omitempty | |
| `fqdn` | string | omitempty | Updated from `DNSNames[0]` of each renewed certificate. |
| `cert_chain` | array of `[]byte` → base64 | omitempty | DER chain, leaf first. |
| `root_ca` | `[]byte` → base64 | omitempty | DER mesh root pinned at enrollment. |
| `coordinator_key` | `[]byte` → base64 | omitempty | Pinned coordinator identity key: the **tagged sx1 signature public key**, 2-byte suite id ‖ P-521 point ‖ ML-DSA-87 key = 2727 bytes (06 §2.1, §2.5; was a 32-byte Ed25519 key). |
| `netmap` | object (`SignedNetMap`, 04) | omitempty | Last verified signed map (sx1 signature, context `subspace netmap`, 04), re-saved after every accepted map. Its peers may name their KEM key by hash only (04); the keys are then in `kem_keys`. |
| `kem_keys` | object: node id → `[]byte` → base64 | omitempty | Cache of peers' static KEM public keys (1701 bytes each) by node id, from which a map that names keys by hash is completed (03, 04, 06). It is a cache: a missing or mismatching entry is asked for again from the coordinator. |
| `pins` | object: node id → `{"wg": base64, "kem": base64 (omitempty), "seen": RFC 3339 time}` | omitempty | **New in v0.5.18** (`client/state/state.go:79-99`). The keys each peer's node id was first seen with, kept when the peer leaves the map: `wg` is the SHA-256 (32 bytes) of its 32-byte WireGuard public key, `kem` the SHA-256 of its 1701-byte static KEM key (absent until one was seen), `seen` when the id was last in an applied map (moved on at most hourly), by the daemon's clock in its local zone, so with any offset and up to nine decimals. **Not a cache:** a map that shows a pinned id with other keys is applied without that peer (04 §10.2), and nothing but `logout` removes an entry, except that with 4096 entries the one seen longest ago, if more than 90 days ago, makes room for a new id. Written with the state when a map is taken and something in it changed. A replacement taking over the state directory MUST keep the entries and honour them; one that drops them loses the protection for every peer until it has seen it again. Not kept by `logout`. Example entry: `"k2v6xq4m7b3nqz5wfh2c6r3t7y":{"wg":"Yw3NKWbEM2aRElRIu7JbT/QSpJxzLbLIq8G4WBvXEN0=","seen":"2026-12-21T15:00:00Z"}` (the `wg` of the 32 bytes `00 01 … 1f`). |
| `exit_node_id` | string | omitempty | **New in v0.5.18.** The node id of the exit node `exit_node` names: the same name under another id is another machine and is not used until the user chooses it again (§12.1.15). Empty or absent with a choice: none was kept yet (a choice made with the tunnel down, or by a build before v0.5.18), and the first map that has the name supplies it. Saved with the state at the next map taken. Not kept by `logout`. |

**Reset of old-network state (normative (data-compat)).** On load
(`client/state/state.go:101-130`), a `state.json` that parses but whose `kem_key` is **absent or
empty** is from ≤ v0.5.14 (which wrote `mlkem_seed`): nothing in it is valid for the new network.
The daemon then resets it exactly as `logout` does (`State.Reset`,
`client/state/state.go:153-159`: everything is dropped except `server`, `ca_file` and
`ssh_server_off`; fresh WireGuard, KEM and identity keys are generated), and **then also clears
`server`**. The result is a node that is not enrolled, with `ca_file` and `ssh_server_off`
kept; it is written on the next save. Loading does not save (`client/daemon/daemon.go:203-211`):
until something does (an enrollment that completes, `logout`, `subspace exit`, `subspace ssh server …`),
every start of the daemon finds the old file again and resets it again, with new keys each
time. That is harmless, since nothing was enrolled with the keys thrown away (the reset does not
touch `sshd/`, but what is cached there is under no enrollment and is removed when a session
starts, above); a client MAY
instead write the reset state as soon as it has made it. A replacement client taking over a state directory MUST
apply the same rule and MUST NOT try to use the ≤ v0.5.14 keys, pinned key or map. A `kem_key` that
is present but not a valid 130-byte sx1 key is not reset on load; the tunnel then fails to start
(the error comes from loading the key, 06 §2.4).

A replacement client taking over an enrolled v0.6.0 node MUST read these fields with these
encodings. One that does not implement the KEM key cache MUST still tolerate a stored `netmap`
whose peers lack `mlkem_static_pubkey` (treat it as unusable for those peers and sync from
version 0, as the daemon does when a named key is missing: §12.1.2). New keys are generated only
on first start (no file), on `logout`, and by the reset above; re-enrollment never reuses key
material.

### 12.5.2 `relay` state directory (normative (data-compat))

Directory: `--state`/`$RELAY_STATE`, default `/var/lib/relay`, mode 0700. Every file is written
atomically: temporary `.<name>.<random>` (mode 0600), write, fsync, rename, fsync of the
directory. JSON is indented with **two spaces** and ends with `\n` (`relay/state/state.go:221-257`).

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
| `coordinator_key` | base64 | no | The coordinator's tagged sx1 signature public key (2727 bytes, as in §12.5.1; was Ed25519). |
| `enrolled_at` | time | no | UTC. |

The relay keeps no KEM key: the one it enrolled with was thrown away (§12.4.3). An
`identity.json` written by a ≤ v0.5.14 relay holds an Ed25519 `coordinator_key` and a root from the
old network; the relay must be enrolled again (remove `identity.json`, §12.4.3).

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
| `previous_ticket_keys` | array of base64 | omitempty | Retired ticket keys the coordinator still lists while a key rotation overlaps (08). |
| `denylist` | array of base64 | omitempty | WireGuard public keys refused. |
| `revoked_serials` | array of string | omitempty | Hex serials of node certificates refused at registration (08). |
| `serves` | array of string | omitempty | Ids of the tranches whose nodes this relay carries; empty or absent: all (08). |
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
| `serves` (tranche ids carried, absent: all) | array of string | omitempty |
| `last_sync_attempt`, `last_sync_ok` | time | omitzero |
| `last_sync_error` | string | omitempty |
| `cert_not_after` | time | omitzero |
| `registrations` | array (`null` when none) of `{node_id, key (WireGuard public key, base64), udp (omitempty), last_seen (omitzero), expires}` | no |

### 12.5.3 `master` store directory (informative here; formats in 13 §13.3)

`/var/lib/master` (0700, owned by the service user `master`):

| Path | Mode | Content |
|---|---|---|
| `lock` | 0600 | `flock` exclusive lock; held by whichever process has the store open. |
| `snapshot` | (`CreateTemp` 0600) | Framed full-state snapshot (13 §13.3). |
| `log` | 0600 | Framed commit log since the snapshot. |
| `journal` | 0600 | Current segment of the journal tables (audit log, SSH issuance log), framed like the log; rotated at 16 MiB (`master/store/journal.go:22-47`; 13). |
| `journal.NNNNNN` | 0600 | Rotated journal segments (six-digit, growing numbers). The newest 16 are kept, and older ones too while their newest record is less than 30 days old, up to 64 segments in all; when that cap deletes a segment younger than 30 days, the store's health says so (13). `journal.000000` holds audit rows moved out of an older snapshot on first open. |
| `.tmp-*` | | Interrupted atomic writes; deleted at open. |
| `control.sock` | 0600 | Host-command socket while `serve` runs (§12.3.6). |
| `node-addrs.json` | 0600 | **New.** The client addresses nodes connected from (public addresses and node ids), so that the pending-connection reserve for node addresses survives a restart (§12.3.3); JSON array, written through `.node-addrs.json.*` and a rename every minute and at shutdown; read at start (at most 4 MiB); nothing in it is trusted beyond that reserve (`master/cmd/master/nodeaddrs.go:19-74`). |
| `backups/` | 0700 | `master-<YYYYMMDDTHHMMSSZ>-seq<N>.ssbk`, 0600. |
| `releases/` | 0755/0644 | `<version>/manifest.json`, signatures, `<os>-<arch>/<name>` with its gzip copy `<name>.gz` and, **new in v0.5.19**, the deltas to it, `<name>.<SHA-256 of the older binary>.delta` (an empty one: tried, and not worth sending); `current` (version + `\n`). The newest **four** versions are kept (three up to v0.5.18), and the one on offer always. Layout and retention: 10 §5.1; how `serve` makes the deltas: 10 §5.4. |
| `acme/` | 0700 | `acme-account.key` (PKCS#8 PEM), `<control_host lowercased>.pem` (key PEM + chain PEM), 0600 (13 §13.8). |

KEK file: `$MASTER_KEK_FILE` (default `/etc/master/kek`), 64 hex characters + `\n`, mode 0400,
owned by the service user (13 §13.7). The host `.env` (`/etc/master/.env`, 13 §13.11) knows two
variables, `MASTER_KEK_FILE` and `MASTER_CLASSICAL_AUTH_SUNSET` (default `2027-06-30`)
(`master/hostenv/hostenv.go:18-25`); the ≤ v0.5.14 names `HYPERSPACE_KEK_FILE` and
`HYPERSPACE_CLASSICAL_AUTH_SUNSET` are unknown variables (logged, not used). Since `2b5e305`
`/etc/master` also holds the two files that say what a hardware key is,
`attestation-roots.pem` and `allowed-aaguids` (root, group `master`, mode 0640; §12.3.5); the
`hardware_keys` setting itself is in the store (13).

---

## 12.6 Service definitions

### 12.6.1 `subspace` systemd unit (normative (drop-in) for path, name, `ExecStopPost` and `RestartPreventExitStatus`; the rest informative)

Path `/etc/systemd/system/subspace.service`, unit name `subspace`. Exact content
(`client/cmd/subspace/install.go:26-62`); `install --refresh-unit` compares the file
byte-for-byte against this text, so `subspace update` installs it on nodes that had the v0.5.12
unit:

```ini
[Unit]
Description=subspace mesh VPN daemon
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/subspace daemon
# Once the daemon has stopped, whatever stopped it: take away the kernel
# interface, its nftables table and the DNS settings a daemon that was
# killed leaves (a clean stop takes them itself); the unreachable routes
# beneath the mesh ranges stay. "-": a failure here neither fails the unit
# nor holds up the restart.
ExecStopPost=-/usr/local/bin/subspace service-stopped
Restart=always
RestartSec=2
# Exit status 3: another daemon answers on the socket (one run by hand).
# Not started again until someone starts it, once that one has stopped.
RestartPreventExitStatus=3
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
# /etc/ssh: the system sshd's drop-in, user CA and host certificate that
# subspace ssh setup-host wrote, kept bound to the node's current name and
# tranche (or emptied when they can't be).
ReadWritePaths=/run /var/run -/etc/resolv.conf -/etc/ssh

[Install]
WantedBy=multi-user.target
```

Changes from v0.5.12: `ExecStopPost=-… service-stopped` (§12.1.16), `RestartPreventExitStatus=3`
(the exit status of a daemon that found another one answering, §12.1.2), and `-/etc/ssh` in
`ReadWritePaths` (the daemon keeps the `setup-host` files current, §12.1.9). A replacement
daemon run by this unit MUST exit 3 only for that reason (any other failure is restarted after
2 s), and a replacement `service-stopped` MUST leave the tunnel of a daemon that still answers
alone.

The Linux CLI group is `subspace` (created by `install`). Membership lets a user connect to the
CLI socket and run the ops marked "any" in §12.2.4; the others need root. `install` says so, and
that members act for the node with its owner's SSH rights (§12.1.11). The gate socket's group
(`midway`) is not created by `install`.

### 12.6.2 `subspace` launchd plist (macOS)

Path `/Library/LaunchDaemons/dev.teammirae.subspace.plist`, label `dev.teammirae.subspace`
(`client/cmd/subspace/install.go:64-84`). The daemon is started with `-log
/var/log/subspace.log`, the file launchd also opens as its stderr, so that the daemon restricts
and rotates it (§12.1.2). `update` does not rewrite the plist (`--refresh-unit` is Linux only);
`subspace install` writes it and reloads the job (bootout, wait for the old job to exit,
bootstrap with retries; §12.1.11).

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.teammirae.subspace</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/subspace</string><string>daemon</string><string>-log</string><string>/var/log/subspace.log</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/subspace.log</string>
  <key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>
</dict>
</plist>
```

There is no stop hook under launchd: on macOS the DNS watchdog (§12.1.16) puts the system's DNS
back when the daemon dies, and `KeepAlive` restarts it. A daemon that exits 3 because another
one answers (§12.1.2) is restarted by `KeepAlive` and exits 3 again until that one stops.

On macOS the socket group is `admin`, so administrator accounts can use the day-to-day CLI
commands without sudo; root-only ops (§12.2.4) still need sudo.

### 12.6.3 `master` units (informative)

`master/cmd/master/install.go:18-170`. `/etc/systemd/system/master.service` (ordered after, and
wanting, `time-sync.target`: the server judges sessions, certificates and leases by the clock and
checks it at start, §12.3.3). Since `2b5e305` its `ExecStart` names the two hardware-key files
(§12.3.3, §12.3.5) and it carries the relay unit's sandbox (§12.6.4) but for `ProtectClock` and
with `adjtimex` allowed. **New in v0.5.22:** `MemoryMax=75%`, with its comment (`master/cmd/master/install.go:44-47`):

```ini
[Unit]
Description=master (subspace coordinator)
# Started after the clock is synchronized (where a unit such as
# chrony-wait.service orders itself before time-sync.target): the server
# judges sessions, certificates and leases by it, and checks it at start.
After=network-online.target time-sync.target
Wants=network-online.target time-sync.target

[Service]
User=master
Group=master
ExecStart=/usr/local/bin/master serve -data /var/lib/master -env /etc/master/.env -attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file /etc/master/allowed-aaguids
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitCORE=0
# What the server may use of the host's memory. The Go runtime keeps itself
# to three quarters of it (limitMemory); past all of it the kernel ends this
# service, not another one of the host's.
MemoryMax=75%
# The rest of the sandbox is the relay's (relay install), but for two things
# the server does that the relay doesn't: it asks the kernel whether the
# clock is synchronized (adjtimex, read only), so that call is allowed and
# ProtectClock, which would refuse it, is left out (the capability set above
# already keeps the clock from being set); and it serves the control socket
# in its store directory (AF_UNIX).
UMask=0077
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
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
SystemCallFilter=@system-service adjtimex
SystemCallErrorNumber=EPERM
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/master
ReadOnlyPaths=/etc/master

[Install]
WantedBy=multi-user.target
```

A unit written by `master install` of v0.5.21 or earlier has no `MemoryMax`, and one from before `2b5e305` neither
the two flags nor the sandbox lines; `master install` overwrites it. `serve` does not start when a
file the unit names is missing, so whoever writes this unit by other means must create both files too (§12.3.5).

The reference deployment adds two drop-ins in `/etc/systemd/system/master.service.d/`:
`next.conf`, which replaces `ExecStart` with the same command plus `-withhold-from-old-clients`
(`deploy/next/install-master.sh:193-202`), and, since `2b5e305`, `no-imds.conf` with
`IPAddressDeny=169.254.169.254 fd00:ec2::254`, which keeps `serve` from the cloud's instance
metadata service (the backup unit, whose upload hook uses the instance's role, has no such
drop-in). The relay's and midway's units get the same `no-imds.conf` there. **(v0.6.0)** The scripts keep the installed binary as
`<name>.prev` only if it is another one than the new, so a second run doesn't lose what to go back to; and
`install-master.sh` writes `/etc/master/kek` only when what the secret store gave is 64 hexadecimal digits, and enables the
units also on a host that already had a store.

`/etc/systemd/system/master-backup.service` (runs as group `master` with the server's sandbox,
no capabilities, and may write only the store directory; the upload hook runs inside it):

```ini
[Unit]
Description=master encrypted backup (upload is configured in /etc/master/backup-upload)

[Service]
Type=oneshot
User=master
Group=master
ExecStart=/bin/sh -c 'f=$(/usr/local/bin/master backup -data /var/lib/master -env /etc/master/.env) && echo "backup: $f" && if [ -x /etc/master/backup-upload ]; then /etc/master/backup-upload "$f"; fi'
CapabilityBoundingSet=
NoNewPrivileges=true
LimitCORE=0
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/master
ReadOnlyPaths=/etc/master
```

`/etc/systemd/system/master-backup.timer`:

```ini
[Unit]
Description=daily master backup

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

`/etc/master/backup-upload` is an operator-supplied executable hook, called with the backup
path as its only argument (e.g. an object-store upload). `master` never writes it. The unit
passes the whole standard output of `master backup` as that one argument, which is why the
command prints the path and nothing else (§12.3.6). `serve` and in-process host commands refuse
to start when the hook is not a regular file owned and writable only by root or the service user
(§12.3.3). An upload hook that writes outside `/var/lib/master` or uses the host's `/tmp` does not
work under this unit.

### 12.6.4 `relay` unit and env file (informative)

`relay/cmd/relay/install.go:29-98`. `/etc/systemd/system/relay.service`, with `<bin>` and
`<dir>` from the `install` flags (ordered after, and wanting, `time-sync.target`, so the cap day
is not taken from an unsynchronized clock):

```ini
# Installed by "relay install" (docs/relay.md).
[Unit]
Description=subspace relay
Documentation=https://github.com/team-mirae/subspace/blob/main/docs/relay.md
After=network-online.target time-sync.target
Wants=network-online.target time-sync.target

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

`/etc/relay/relay.env` (written only when absent; `relay install` writes no `RELAY_NODE_SHARE`,
so the default 25 % applies, and leaves the two compatibility switches at their default, on;
its comment lines changed with the defaults at `2b5e305`):

```sh
# relay serve settings (docs/relay.md). Restart after editing:
#   systemctl restart relay
# Daily egress cap (1GB = 10^9 bytes; 0 refuses all relaying).
RELAY_DAILY_CAP=1GB
# The cap day's fixed UTC offset (the counter resets at 00:00 here).
RELAY_DAY_UTC_OFFSET=+09:00
RELAY_UDP=:41900
RELAY_TLS=:443
# On unless set to false; false is only for a network that still has
# nodes older than v0.5.8 (docs/relay.md):
# deliver over UDP only to addresses a node has confirmed it receives at
# (older nodes can't, and are served over their TLS connection only),
#RELAY_REQUIRE_BIND_CHECK=false
# and refuse the ticket bundle that names no relay, which only such
# nodes register with.
#RELAY_REFUSE_ANY_RELAY_TICKETS=false
```

An env file written by an earlier `relay install` is kept as it is; it sets neither switch, so
both are on after the upgrade (§12.4.2). The reference deployment then sets `RELAY_DAILY_CAP` to
its own value and writes `RELAY_REQUIRE_BIND_CHECK=true` and
`RELAY_REFUSE_ANY_RELAY_TICKETS=true` into the file (`deploy/next/install-relay.sh:101-118`),
which is what the defaults now are: no client older than v0.5.8 exists in a network of v0.5.15 or
later.

### 12.6.5 `midway` unit (informative; new in v0.6.0-next)

`midway` has no `install` command. The tree holds one unit for it, `deploy/midway.service`
(renamed after the v0.6.0-next contract from `deploy/zeropoint.service`, which ran the
`zeropoint` binary as user `zeropoint`). **Since `2b5e305` the reference deployment installs
that file**: `scripts/deploy-next.sh` copies it next to the binaries and the host script checks
its hash with theirs. Until then the host script wrote a shorter unit of its own (no
`StateDirectory`, `ReadWritePaths=/var/lib/midway`, no `-socket` argument, and of the sandbox
only `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` and `PrivateTmp`).

The host script (`deploy/next/install-midway.sh:94-127`) stops unless `/var/lib/midway` is a
mount point, creates the system group `midway` (before the daemon starts, so the gate socket
gets mode 0660 for it, §12.2.1), a system user `midway` in that group with home
`/var/lib/midway` (owner `midway`, mode 0700) and shell `/sbin/nologin`, runs `subspace
install`, installs `/usr/local/bin/midway` (0755), and installs the unit as
`/etc/systemd/system/midway.service` (0644):

```ini
# The unit midway runs under: scripts/deploy-next.sh build copies this file
# next to the binaries and deploy/next/install-midway.sh installs it.
[Unit]
Description=midway (subspace inbound gate)
After=network-online.target subspace.service
Wants=network-online.target subspace.service

[Service]
User=midway
Group=midway
ExecStart=/usr/local/bin/midway serve -data /var/lib/midway -socket /var/run/subspace-gate.sock
Restart=always
RestartSec=2
StateDirectory=midway
StateDirectoryMode=0700
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
UMask=0077
LimitNOFILE=65536
LimitCORE=0
ProtectSystem=strict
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
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
```

The script also writes the drop-in `/etc/systemd/system/midway.service.d/no-imds.conf`
(`IPAddressDeny=169.254.169.254 fd00:ec2::254`, §12.6.3), and the same one for `subspace.service`. The unit gives `midway serve` the
daemon's default gate socket `/var/run/subspace-gate.sock` and the state directory
`/var/lib/midway` (11), which systemd keeps at mode 0700 (`StateDirectory`). On a new host the
script enrolls the daemon into the gate tranche (`subspace up --server https://CONTROL_HOST
--tranche gate --name NAME`); a later step of `scripts/deploy-next.sh` enables and starts
`midway` once that is approved. A unit that differs satisfies this contract as well; what
matters to the daemon is the group of the gate socket (§12.2.1).

**The bounds of `midway serve` (changed in v0.5.19;** `midway/cmd/midway/main.go:194-214,265-306,319-348`**).** The unit sets none of these, so the defaults apply; the other flags, and what midway does at
each bound, are in 11 §7 and §7.2.

| Flag | Default | Meaning |
|---|---|---|
| `-max-conns N` | 0: what the memory has room for | Most connections the HTTPS listener holds; the HTTP listener holds a quarter of it, at least 1. For 0 it is one for each 112 KiB of the memory bound below, at least 256 and at most 4096 (`DefaultConns`, `midway/gate/memory.go:450-463`; up to v0.5.18 the default was 4096 on every host). A value the operator gives is used as it is; from v0.5.22 on, one above what the memory bound has room for (`ConnRoom`: one for each 112 KiB, at least 256) is used with the warning `-max-conns is above what the memory limit has room for: with that many busy connections the host can run out of memory` at start (`max_conns`, `room_for`, `memory_limit_mb`; `midway/cmd/midway/main.go:265-268`). Negative: `-max-conns <n>: at least 1, or 0 for what the memory has room for`. |
| `-max-memory MIB` (new) | 0: a quarter of the host's | Memory midway may hold before it makes room, in MiB. For 0 it is a quarter of the smaller of `MemTotal` in `/proc/meminfo` and the control group's `memory.max` (cgroup v2), or 512 MiB where neither can be read (`midway/gate/memory.go:439-448`, `core/hostmem/hostmem.go:14-44`). 1 to 63 and negative: `-max-memory <n>: at least 64 (MiB)`. It is where midway begins to hold back requests and to close connections, not a ceiling. |
| `-max-header-bytes N` (new) | 65536 | Most a request's headers may hold; a larger request gets 431 or, over HTTP/2, mostly a closed connection (11 §7.2; the help text says so since v0.5.20). Under 4096: `-max-header-bytes <n>: at least 4096`. |

By default a host of 1 GiB thus has a memory bound of a little under 256 MiB and between 2000 and 2340
connections, and one of 2 GiB or more has 4096. In the environment `midway serve` looks at
one variable, `GOMEMLIMIT` of the Go runtime: unless it is set, midway sets the runtime's soft limit to
one and a half times its bound (`midway/cmd/midway/main.go:277-281`).

The start-up line on stderr is `midway serving` with `addr`, `version` and, new in v0.5.19,
`max_conns` and `memory_limit_mb`, the two bounds in effect, and from v0.5.22 `compress_limit_mb`, what
answers being compressed may hold together: a quarter of the memory bound (11 §7.2). Failed TLS handshakes
are logged as `TLS handshakes failed` with `client`, `count` and `err`, at a bounded rate for each client
(v0.5.22; 11 §7). Whenever midway had to make room it logs the warning `over the memory limit: closed
connections` with `connections` (how many), `held_mb`, `now_mb`
and `limit_mb` (`midway/gate/memory.go:259-264`).

### 12.6.6 Containers (informative)

`deploy/node-container/Dockerfile`: Debian slim, entrypoint `/usr/local/bin/subspace`, command
`daemon -userspace`, volume `/var/lib/subspace`, UDP 41820-41821; run with `--cap-add NET_ADMIN
--device /dev/net/tun`. A container has no systemd unit, so nothing runs `service-stopped`; the
userspace datapath leaves no kernel interface.

`deploy/relay-container/Dockerfile`: user and group `relay` with the uid and gid of the build
argument `RELAY_UID`, which is **required** (the build fails on an empty, zero or non-numeric
value; the relay runs as that uid on the host too, so it must be one no host account uses; the
file suggests 64990; until v0.5.12 it was a fixed 990), env `RELAY_STATE=/var/lib/relay`,
`RELAY_UDP=:41900`, `RELAY_TLS=:8443`, `RELAY_DAILY_CAP=1GB`, `RELAY_DAY_UTC_OFFSET=+09:00`,
command `serve`, run with `--network host` so the relay sees real source addresses. Since
`2b5e305` the two compatibility switches are on without being set (§12.4.2); the file says to
add `-e RELAY_REQUIRE_BIND_CHECK=false` and `-e RELAY_REFUSE_ANY_RELAY_TICKETS=false` only for a
network that still has nodes older than v0.5.8, which one of v0.5.15 or later has not. A state volume
made by an image with uid 990 must be chowned to the new uid first.

---

## 12.7 Docs vs code

The contract follows the code.

- docs/spec.md §5 lists the commands of `master`, `subspace` and `midway` as the code has them
  (§12.1.1, §12.3; midway in 11 §7), names what is not built from earlier plans (`user delete`,
  `group` commands, `tranche edit|delete`, `route test`, role changes), and says host commands
  need no step-up. docs/relay.md lists the `relay` commands and their environment as §12.4
  does. docs/deploy-next.md describes the `master` deployment. Since v0.5.20 §5 writes
  `-control-host`, `-mesh-domain` and `-gate-domain` of `master init` as required, which they are
  (§12.3.2). One difference at `3724ec6`: §5 does not list `master repair`, which docs/operations.md
  describes (§12.3.7).
- docs/spec.md §5 leaves out some of what the client has: `subspace version`; the hidden
  `service-stopped` and `dns-watchdog` (§12.1.16); `up --ca`, `peers --json`,
  `update --timeout` and `ssh setup-host --host-key`; the `--socket` flag of the commands
  that use the daemon socket; and the daemon's `--state`, `--socket`, `--port`,
  `--gate-socket` and `--gate-group` flags (§12.1.1, §12.1.2;
  `client/cmd/subspace/main.go:140-149,246,438`, `client/cmd/subspace/update.go:32`,
  `client/cmd/subspace/ssh.go:268`).
- docs/spec.md §1a ("Privileges") lists `evict-ssh` among the commands that need root;
  `evict-ssh -n`, which only lists the sessions, does not (`client/cmd/subspace/evict.go:33-39`).
  The rest of its split between group members and root is the one the daemon and the CLI
  enforce (§12.1.1, §12.2.4).
- docs/spec.md §10 ("The node daemon") gives the CLI socket's bounds as implemented: 64 KiB
  per request, 10 s to send it, 30 s per call, and 16 root, 32 group and 8 gate connections at
  a time. It does not state the two longer calls: 6 minutes for `release` and 85 s for a held
  `gate` call (§12.2.2).
- docs/spec.md §0 describes the host `.env` as the code reads it: `MASTER_*` variables, parsed
  at startup, unknown variables logged (§12.3.3, §12.5.3; `master/cmd/master/main.go:323`).
  `master` installs no SIGHUP handler; a changed `.env` takes effect at the next start.
- docs/spec.md §3g and §5 describe `master node exit NODE [USER,...|off]` and
  `subspace exit [--fallback] [NODE|off]` as implemented (§12.1.15, §12.3.6), with one
  difference: §3g says a choice is taken only for an exit the map has for this node, and the
  code checks that only while the tunnel runs; with the tunnel down a well-formed name is taken
  unchecked (`client/daemon/exit.go:468-486`).
- docs/spec.md §5 lists `subspace rename NEW`; the daemon gives the call 90 s and the CLI waits
  30 s for it (§12.1.17; `client/daemon/rename.go:16-18`, `client/daemon/socket.go:282-285`).
- `deploy/midway.service` runs `/usr/local/bin/midway serve … -socket
  /var/run/subspace-gate.sock` as user `midway`, matching the daemon's default gate group
  (§12.6.5); since `2b5e305` `deploy/next/install-midway.sh` installs that file instead of
  writing a unit of its own.
- (v0.5.18) docs/spec.md §5 does not list `master fingerprint`; docs/deploy-next.md names it
  where the relay and gate hosts are installed (§12.3.6). docs/spec.md §3d describes `pins` and
  `subspace status` naming a peer whose keys changed, and §8 the commit and toolchain that
  `subspace update` shows, as §12.1.5, §12.1.10 and §12.5.1 have them; docs/operations.md ("The
  master host is compromised") tells an operator to look for the `LEFT OUT (keys changed)` line
  on nodes. docs/spec.md §10 ("Master: enrollment, policy, host commands") states the strict
  reading of `master policy set` as §12.3.6 does.
- (v0.5.19) docs/spec.md §5 has `policy set FILE.json [-moved]` and midway's `-max-header-bytes` and
  `-max-memory`, §8 and docs/operations.md the deltas of `subspace update`, §10 midway's memory bound
  and when `policy set` refuses a name, docs/relay.md the field `pq_path`, all as this chapter has them.
- (v0.5.20) docs/relay.md lists `SUBSPACE_UDP_BATCH` among the relay's variables now, and the `LEFT OUT (keys changed)` line
  that docs/operations.md ("The master host is compromised") tells the operator to look for is shown on a terminal
  too (§12.1.5). docs/spec.md §5 names the commands that show the mascot (§12.1.18).
- (v0.5.21) docs/spec.md §7 has the options of `subspace ssh` and its signals, §8 what `subspace update` says about
  its record and that the installed copy is checked as it is written, and §10 ("The mesh's time") names the
  file `meshtime`, as this chapter has them. §10 says that the daemon writes the file when it stops;
  the code does so at SIGINT and SIGTERM, not before a `reexec` (`client/daemon/update.go:337-368`), after which
  there is none to read. No document gives the limit of 36500 days (§12.3.6).
  docs/operations.md has two new symptoms, the log lines about a node's clock and about the master's (03 §5.10).
- (v0.6.0) docs/operations.md, docs/deploy-next.md and docs/relay.md were changed with the code: what a restore ends and asks to
  be done again, `.prev` on a second run, and the enrollment of a relay that waits. No difference to this chapter was found.
- (v0.5.22) docs/spec.md §3g ("While the daemon is stopped or restarts") has the hold across a restart and who ends it,
  and names `logout` with `exit off`, `down` and `uninstall`; §10 ("The mesh's time") that `meshtime` is read once and
  removed; §3c and §5 `-force` of `master node demote`; §10 ("Master: store, sign-in, listeners") the memory limits;
  docs/operations.md the minute without internet after `systemctl stop`, the warning about an exit's kernel, the
  431 and `oom-kill`: all as this chapter has them. One thing no document says: while a daemon runs whose tunnel is not up
  yet, `subspace exit` says that traffic goes out directly, also in the minute in which it is still held
  (`client/cmd/subspace/main.go:325-327`, §12.1.15).
- The comment on `Status.GuardError` still says the managed sshd is held back "On Linux"
  (`client/daemon/daemon.go:1573-1576`); the code holds it back on every OS (§12.2.5).

## 12.8 Open questions

- `relay enroll --fingerprint ""` counts as no fingerprint given, while `subspace up
  --fingerprint ""` is an error (§12.4.3). Whether the relay should match is open.
- `master init` is still not covered by the `.env`/KEK ownership checks that `serve` and
  in-process host commands make (§12.3.3).
- The macOS plist is not refreshed by `update` (§12.6.2), so plist changes reach existing
  installations only through a new `subspace install`.
- No host command changes an existing user's role: `user add -role` sets it at creation, and the
  role-change quorum rules in `master/identity/identity.go:188-243` (`CheckRoleChange`) are not
  called by any command at `3724ec6`. A host-shell `user add -role superadmin` needs no other
  superadmin's approval. How roles are changed on a running network is open (13).
- `subspace exit` accepts any caller on the CLI socket and the choice is node-wide: one member of
  the CLI group can turn the exit on or off for every user of the node (§12.2.4). Since `2b5e305`
  that member can also leave the node's internet traffic blocked, by a held choice whose exit
  then becomes unavailable, or by one made with the tunnel down for a name that is no exit.
  Whether that is intended beyond "the node's users choose" is not documented.
- A name chosen with the tunnel down is not checked against a map (§12.1.15, §12.7). Whether the
  daemon should check it against the saved map, or again when the tunnel comes up, is open.
- `node exit` refuses a node whose reported OS is set and not `linux`, but accepts a node with no
  reported OS, and does not check the node's datapath; an exit node on the kernel datapath says
  so only in its own status (`exit_serve_error`, §12.1.15).
- `subspace rename`: the CLI's 30 s wait is shorter than the 90 s the daemon allows itself
  (§12.1.17). Which of the two is meant is open.
- When the exit routes can't be removed (`exit_error` `internet traffic still goes into the
  tunnel: …`), the daemon keeps the earlier value of "in use", so `exit_active` may stay true for
  a choice without the hold whose exit has gone. The status of that state is not covered by
  upstream's tests.
