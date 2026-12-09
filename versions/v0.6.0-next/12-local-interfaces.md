<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 12. Local interfaces: CLIs, daemon control socket, state, services

Release: **v0.6.0-next** (source commit `fded081`, branch `next`; no tag). Citations are
`path:LINE` relative to commit `fded081` (branch `next`). Copyright (c) 2026, Mirae Research.

This document covers everything a component exposes *on its own host*: command lines,
the `subspace` daemon's control socket, state directories and files, environment
variables, and the service units the binaries install. Network protocols are in
03–11. The binaries are `subspace` (node daemon and CLI), `master` (the coordinator; it was
`hyperspace` in v0.5.x), `relay`, and `midway` (the inbound gate; it was `zeropoint`, 11).

v0.6.0-next has **no compatibility with v0.5.x**: a node's v0.5.x state is discarded on the
first load (§12.5.1) and the node enrolls again; the coordinator's store, paths, service user,
units and environment variables all have new names (§12.3, §12.5.3, §12.6.3). §12.2.7 says what
a v0.5.x binary on the same host meets.

## 12.0 Normative scope

Not everything here is needed to interoperate over the network. Each section carries one
of these labels:

| Label | Meaning |
|---|---|
| **Normative (drop-in)** | A replacement for this binary MUST keep it, because another v0.6.0-next component or an installed system depends on it. Example: the daemon socket protocol, which `midway` and the `subspace` CLI use. |
| **Normative (data-compat)** | A replacement MUST keep it only if it is to take over existing state (an enrolled node's state directory, a relay's state directory) without re-enrolling. |
| **Informative** | How v0.6.0-next does it: UI text, defaults an operator may override, packaging. A replacement MAY differ. |

Rules that apply to all three binaries (informative unless stated):

- Every binary takes a command word first (`os.Args[1]`). Unknown or missing commands print a
  usage text to stderr and exit **2** (`client/cmd/subspace/main.go:30-111`,
  `relay/cmd/relay/main.go:44-85`, `master/cmd/master/main.go:46-89`).
- Subcommand flags use Go's `flag` package with `ExitOnError`: a flag may be written `-x` or
  `--x`, `-x=v` or `-x v`. Parsing stops at the first non-flag argument unless the command does
  its own parsing (noted below). A bad flag prints the flag usage and exits **2**; `-h`/`--help`
  exits **0**.
- A command that fails prints `<binary>: <error text>` on stderr and exits **1**
  (`client/cmd/subspace/main.go:106-125`, `relay/cmd/relay/main.go:81-84`,
  `master/cmd/master/main.go:85-88`). Success exits **0**. Exceptions are noted below
  (`subspace ssh`, `subspace ping`, `subspace doctor`, and `subspace daemon`, which exits **3**
  when another daemon answers on its socket, §12.1.2). `subspace` prints the error text through
  its terminal escaping (§12.1.14), because the text may quote what a server sent.
- `version` (also `--version`) prints `<binary> <version>` and a newline on stdout. The version
  string is set at link time (`core/core.go:10-12`; `dev` when unset). Builds of branch `next`
  carry a `git describe` string such as `v0.5.14-16-gfded081` (`scripts/deploy-next.sh:43`),
  not a plain release `vX.Y.Z`, so `subspace version` prints e.g. `subspace v0.5.14-16-gfded081`.
  Scripts MAY rely on the `<binary> <version>` form.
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
| `exit [NODE\|off]` | no | `exit` |
| `cert issue <name> [--out DIR]` | **yes** (daemon) | `cert` |
| `trust install\|uninstall` | **yes** (CLI) | `root` |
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

> Note: docs/spec.md §5 lists `subspace whoami`, and `subspace uninstall --trust`;
> v0.6.0-next implements neither flag nor command, but `uninstall` (and `logout`) always remove
> the root `trust install` put in the trust store (§12.1.4). docs/spec.md §1a lists `trust`
> (reading the root) among the commands group members may run; `trust install|uninstall`
> requires root in the CLI before it reads the root.

### 12.1.2 `subspace daemon` (normative (drop-in) for flags used by service units)

`client/cmd/subspace/main.go:127-176`

| Flag | Default | Meaning |
|---|---|---|
| `--state DIR` | `/var/lib/subspace` (Linux), `/var/db/subspace` (macOS) (`client/state/state.go:27-32`) | State directory (§12.5.1). |
| `--socket PATH` | `/var/run/subspace.sock` (`client/daemon/daemon.go:76-77`) | CLI control socket path. |
| `--port N` | `0`, meaning 41820 (`client/datapath/datapath.go:369-370`) | WireGuard UDP port. The PQ exchange uses `N+1` (06 §6.3). |
| `--userspace` | false | Use the userspace datapath even where kernel WireGuard is available. |
| `--kernel` | false | Linux: keep kernel WireGuard even behind NAT. With `--userspace` the daemon exits with `-userspace and -kernel exclude each other`. |
| `--gate-socket PATH` | `/var/run/subspace-gate.sock` (`client/daemon/daemon.go:79-83`) | The socket that answers only `gate` (§12.2.1, 11 §3). Empty disables it. |
| `--gate-group NAME` | **`midway`** (`DefaultGateGroup`, `client/daemon/daemon.go:79-83`; was `zeropoint`) | Group given access (mode 0660) to the gate socket; root only if the group doesn't exist. |
| `-v` | false | Debug logging. |
| `--log FILE` | "" | Log to this file instead of stderr (below). The macOS service passes `-log /var/log/subspace.log` (§12.6.2). |
| `--allow-dev-update` | false | Let `subspace update` replace this build with a release although the build's own version can't be placed among the releases (`dev`, a bare commit); without it such a build refuses to update (§12.1.10, 10). Reported to the CLI as `release.dev_update` (§12.2.6). |

Datapath choice (`client/daemon/daemon.go:1795-1807`, see 05 §8): `--userspace` → userspace;
`--kernel` → kernel; non-Linux → userspace; **Linux behind NAT** (no local address that is
global unicast and not private) → userspace; otherwise kernel (falling back to userspace when
the kernel module is unavailable, 05). Only the userspace datapath can use or be an exit node
(§12.1.15, 05 §12).

**Start (normative (drop-in) for the refusal and the exit status).** In this order
(`client/cmd/subspace/main.go:151-175`, `client/daemon/daemon.go:176-235`):

1. `--userspace` with `--kernel` fails (exit 1).
2. **Another daemon** (`CheckNoOtherDaemon`, `client/daemon/socket.go:353-388`): the daemon
   connects to its own `--socket` path and sends `{"cmd":"status"}` with a 5 s deadline
   (`OtherDaemonTimeout`; 2 s to connect). If any JSON response comes back, another daemon is
   running (one started by hand, or the service) and this one does not start: it prints
   `subspace: another subspace daemon (<version>) answers on <socket> (one run by hand, or the
   service); not starting a second one, which would take over its socket and fight it for the
   interface: stop that one first` and exits with status **3**
   (`client/cmd/subspace/main.go:113-125`). ` (<version>)` is left out when the other daemon's
   `status.version` is empty, longer than 64 bytes, or has a character outside
   `0-9a-zA-Z.-+_`. A socket file nobody listens on (a daemon that was killed), a socket this
   process may not open, and a daemon that does not answer within 5 s count as no daemon. The
   check runs before the macOS DNS watchdog starts and again at the top of `Run`, before
   anything touches the system. The systemd unit does not restart a daemon that exited 3
   (`RestartPreventExitStatus=3`, §12.6.1). Through v0.5.13 a second daemon removed the first
   one's socket and listened in its place. A replacement daemon SHOULD make the same check, and
   MUST answer `status` promptly so that a v0.6.0-next daemon started beside it sees it.
3. The state is loaded (`client/state/state.go:76-105`): `state.json` if present, fresh keys in
   memory if absent (written on the first save). **A state file whose `kem_key` is empty** (one
   written by v0.5.x, which had `mlkem_seed` instead) **is reset**: fresh keys, enrollment
   discarded, `server` cleared (§12.5.1). The node is then not enrolled and needs `subspace up
   --server URL --tranche NAME` again.
4. **macOS only:** the DNS watchdog is started (§12.1.16). If it can't be started the daemon logs
   `no DNS watchdog: if this daemon dies, the system's DNS points at its stub until it is started
   again` and runs without it.
5. `Run`: the other-daemon check again; then whatever an earlier daemon process left of the
   system's DNS configuration is undone (04 §14.2; a failure is only logged); the CLI socket and
   the gate socket are opened (`client/daemon/daemon.go:195-235`; failure to open the gate
   socket is only logged); and, if the saved state is enrolled and `up` is true, the tunnel is
   brought up at once and the cached network map applied if it verifies against the pinned
   coordinator key (`client/daemon/daemon.go:593-614`; with its lease over, or naming KEM keys
   that are not in `kem_keys` (§12.5.1), it is applied in its closed form: this node's address
   and the mesh's ranges and names, no peers; see 04).

A tunnel that can't be brought up is tried again after 1 s, then after twice as long each time,
up to 5 minutes; a session that lasted 1 minute, or an `up` by hand, starts the waits over
(`client/daemon/daemon.go:132-139,451-497`). The exception is a stored node certificate that is
not for the node's own identity key: the tunnel is not started and not retried, and
`status.error` is `the node certificate is not for this node's key; run subspace logout, have
the node deleted on the coordinator (master node delete), then run subspace up again`.

The daemon logs Go `slog` text lines to stderr, or to the `--log` file. It runs until SIGINT or
SIGTERM, then takes the tunnel down (interface, routes, DNS hook, filter; the unreachable routes
beneath the mesh ranges stay, 05) and exits 0. The systemd unit starts it as `subspace daemon`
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

Environment: the daemon reads only `INVOCATION_ID`. When the OS is Linux and `INVOCATION_ID`
is non-empty (the daemon is a systemd service), the managed sshd is started as its own
transient systemd unit rather than as a child process (`client/daemon/wiring.go:198-201`;
see 09). No other environment variable affects the daemon. (The CLI reads `NO_COLOR`, `TERM`,
`LC_ALL`, `LC_CTYPE` and `LANG` for its terminal output, §12.1.5, and `SUDO_UID`/`SUDO_USER` in
`cert issue` and `ssh setup-host`.)

### 12.1.3 `subspace up`

`client/cmd/subspace/main.go:227-284`

| Flag | Default | Meaning |
|---|---|---|
| `--server URL` | "" | Coordinator base URL, `https://control_host`. If the value doesn't start with `https://`, the CLI prepends `https://`. |
| `--tranche NAME` | "" | Tranche to enroll into. |
| `--name NAME` | "" | Node name. Default: derived from the hostname (below). |
| `--ca FILE` | "" | Extra PEM CA file for the coordinator's public TLS certificate (testing). The *daemon* reads this path. |
| `--fingerprint FP` | not given | Enroll only with the coordinator that has this fingerprint (01 §8.6, 02 §3.7; shown by the approval page, the admin page and `subspace status` on an enrolled node). Compared after removing everything but hex digits and upper-casing, so separators and case don't matter. |

**Interop note:** the `https://` prefixing is a plain prefix test, so `--server http://h`
becomes `https://http://h`.

Authorization (§12.2.4): a non-root caller may only bring an **enrolled** node back up with no
`--server`, `--ca`, `--tranche` or `--name`; anything else (including a bare `up` on a node that
is not enrolled) gets `this command needs root (run it with sudo)`.

`--fingerprint` (`client/cmd/subspace/main.go:242-250`, `client/daemon/socket.go:329-343`): the
CLI sends the request field `fingerprint` (§12.2.3) only when the flag was given, and then as
given, empty or not. A given value with no hex digit in it (e.g. `--fingerprint "$FP"` with `FP`
unset) fails in the CLI, and again in the daemon for whatever arrives on the socket, with `the
fingerprint given is empty; give the coordinator's (the approval page and subspace status on an
enrolled node show it), or leave --fingerprint out`. A client MUST NOT treat a fingerprint that
was given but is empty as "none given".

Behaviour (daemon side, `client/daemon/daemon.go:1154-1238`):

1. Already enrolled: if `--server` is given and differs from the saved server, the call fails
   with `already enrolled with <server>; run subspace logout first`. If a fingerprint is given
   and is not the pinned coordinator's, it fails with `already enrolled with the coordinator
   whose fingerprint is <pinned>, not <given>; run subspace logout first`. Otherwise the saved
   `up` flag is set, the tunnel starts (now, whatever retry wait was pending), and
   `--tranche`/`--name` are ignored.
2. Not enrolled, and neither a pending unexpired enrollment with no arguments, nor both
   `--server` and `--tranche`: `not enrolled: give --server and --tranche`. A pending enrollment
   is left as it is. (This is also what a node whose v0.5.x state was reset gets from a bare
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
   (`core/api/coordtls.go:69-88`; normative in 02). It returns at once with `status.enroll` set.
   A goroutine polls for approval until the device code expires
   (`client/daemon/daemon.go:1303-1343`; retries and `Retry-After` in 02 §4). Before pinning
   anything it checks that the root and the coordinator key (the tagged sx1 key, 06 §2.5) in the
   result match the fingerprint shown; on a mismatch it sets `status.error` to `enrollment:
   coordinator fingerprint changed during enrollment (shown <a>, got <b>): not pinning` and
   stays unenrolled (see 02). It also checks that the returned certificate is for the identity
   key the node holds now, and saves nothing otherwise (`enrollment: the node certificate is not
   for this node's key; have the node deleted on the coordinator (master node delete) and run
   subspace up again`); and an approval that arrives for a request the daemon has dropped (a
   `logout`, or a later `up` with other values) is discarded with a log line, never stored.

Default node name (`client/daemon/daemon.go:1271-1299`): take the hostname up to its first `.`;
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
`ssh_server_off` survive a logout; `ssh_server_unguarded` and `exit_node` do not
(`client/state/state.go:128-134`). Both print the status block. `logout` needs a root caller;
`down` does not (§12.2.4).

Both (`client/daemon/daemon.go:1345-1396`) also remove the unreachable routes the datapath put
beneath the mesh ranges (05), which a plain stop, a restart or a crash leaves in place; a
failure is only logged. `logout` also ends an enrollment that is waiting for approval (its
request carries the keys being discarded; a client MUST NOT store the result of an enrollment
started with keys it no longer holds), forgets the gate configuration last handed out, and
forgets every SSH touch-window token it holds (§12.2.4). `down` with no tunnel running undoes a
DNS takeover left behind by a failed start or an earlier process. Both remove `flows.json`
(§12.5.1).

**Host clean-up on `logout`** (`client/cmd/subspace/hostclean.go:62-184`). `logout` is not a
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

`client/cmd/subspace/main.go:341-504`, `client/cmd/subspace/public.go`,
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
- Plain `status` prints one of (`client/cmd/subspace/main.go:378-428`):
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
    [<exit line>]
    [warning: <key_warning>]
    ```
    A peer has a "live session" when its last handshake is less than 3 minutes old. There is
    one `route error:` line per entry of `route_errors`.
  - then `error: <status.error>` if set.
- **The exit line** (`exitLine`, `client/cmd/subspace/main.go:286-302`; new in v0.6.0-next),
  printed only when it is not empty: the parts below that apply, joined with `; `:
  - `internet traffic through exit node <exit> (IPv4; IPv6 is dropped)` when `exit` is set and
    `exit_active` is true;
  - `exit node <exit> chosen but not in use, traffic goes out directly: <exit_error>` when
    `exit` is set and `exit_active` is false;
  - `exit node for <exit_clients> nodes` when `exit_clients` > 0.

  The same text is the output of `subspace exit` (§12.1.15).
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
- The SSH server line (`sshServerLine`, `client/cmd/subspace/main.go:493-504`):
  `ssh server on <binary> port <port> (host certificate until <DateOnly>)` when running,
  `ssh server off (subspace ssh server on)` when off, `ssh server <state>: <error>` or
  `ssh server <state>` otherwise. A managed sshd held back by the guard prints `ssh server
  error: not started: <why> (sudo subspace ssh server unguarded runs it anyway)` (§12.2.5).
- When `dns_all`: `dns: all queries via the mesh stub; other names to <dns_fallback,
  comma-separated>, then this system's own (<dns_own, comma-separated, or "none found">)`
  (`client/cmd/subspace/main.go:402-408`).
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
- The text forms show only the IPv4 mesh address; `mesh_ip6` appears only in `--json`.
- **Styled form** (a terminal; `terminalLook`, `client/cmd/subspace/pretty.go:49-65`): standard
  output counts as a terminal when it is a character device. Colour (SGR sequences, six of the
  16 ANSI colours) is off when `NO_COLOR` is non-empty or `TERM` is `dumb`; glyphs beyond ASCII
  are used only when the first non-empty of `LC_ALL`, `LC_CTYPE`, `LANG` contains `UTF-8` or
  `UTF8` (case ignored). `status` is a header line (`<mark> <fqdn>  <mesh_ip>`, or `not
  enrolled` / `tunnel down` with the command to run) and one row per fact behind a label:
  `tranche`, `tunnel`, `public`, `map`, `cert`, `keys` (followed by the key warning), `peers`,
  `ssh`, `dns`, `routes`, `guard`, `exit` (the exit line, in the warning colour when the chosen
  exit is not in use; `client/cmd/subspace/pretty.go:271-280`), then `error`. The `public` rows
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

`client/cmd/subspace/tools.go:30-156`. Usage `subspace cert issue <name> [--out DIR]`; `<name>`
may come before or after the flags. `--out` defaults to `.`. Writes `<DIR>/<name>.key`
(PKCS#8 `PRIVATE KEY` PEM, mode 0600) and `<DIR>/<name>.crt` (the chain, leaf first, as
`CERTIFICATE` PEM blocks, mode 0644). The key is generated by the daemon (ECDSA P-256) and
passes through the socket. Prints `Issued <fqdn> (valid 7 days; run again to renew): …`.
The `cert` op needs a root caller (§12.2.4), and the daemon refuses a coordinator answer whose
chain is empty (`coordinator returned no certificate`), whose leaf does not parse
(`coordinator returned a bad certificate: …`), or whose leaf has no DNS name or is not for the
key it generated (`coordinator returned a certificate for another name or key`)
(`client/daemon/daemon.go:1653-1689`).

The CLI, which runs as root, checks before anything is issued
(`client/cmd/subspace/tools.go:49-56,77-114`):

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
(`client/cmd/subspace/tools.go:128-156`), so that nothing is written into or through a file or
link already at the target path. A replacement client that writes private keys as root SHOULD
do the same.

### 12.1.7 `subspace trust install|uninstall`

`client/cmd/subspace/tools.go:159-217`. Requires root (checked before contacting the daemon).
Fetches the pinned mesh root with the `root` op and adds it to, or removes it from, the OS
trust store (methods per OS in 05). Accepts `--socket`. The root is also recorded, so that it
can be removed later (`client/cmd/subspace/hostclean.go:27-86`):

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

`client/cmd/subspace/tools.go:220-427`. Prints sections `daemon`, `platform`, `coexistence`,
`clock` (only when the daemon reports a server; it compares the coordinator's HTTP `Date`
header from `HEAD <server>/healthz` with a 5 s timeout; FAIL beyond ±30 s), and a closing
note. Each check line starts with `  ok    `, `  WARN  ` or `  FAIL  `. When the daemon runs, it
also sends a `release` op with `name:"check"` (6-minute call timeout) and prints each freshness
warning of the offered manifest (10 §3.2) as a `WARN` line `release: <text>`, and an error other
than one containing `no release` as `WARN release check: <error>`. Checks added since v0.5.12:

- `FAIL <why>: whoever can write there can replace the daemon, which runs as root` when the
  daemon's binary (`status.executable`) or a directory on the way to it can be changed by
  someone other than root (the `writableBy` rule of §12.1.11;
  `client/cmd/subspace/tools.go:266-271`).
- (Linux) `WARN net.ipv4.ip_unprivileged_port_start=<n>: any local user can listen on the mesh
  DNS stub's port (53) and the managed sshd's fallback port (822); set it to 1024` when
  `/proc/sys/net/ipv4/ip_unprivileged_port_start` is 822 or lower
  (`client/cmd/subspace/tools.go:348-355`).

**Interop note:** `doctor` exits 0 even when checks FAIL. Scripts must grep for `FAIL`.

### 12.1.9 `subspace ssh`

`client/cmd/subspace/ssh.go:30-189,482-675`.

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
the response has no certificate it prints the approval URL once on stderr (`<target> requires a
security-key touch (one also covers your own further logins as this user to this node for 10
minutes). Approve it here:`; the window itself is the coordinator's, and the daemon keeps its
token per local user, 09 §4.2, §12.2.4) and repeats the request every 2 s with `approval` set,
for at most 3 minutes (`approval timed out`). It then sends `status` and refuses to continue
unless the response's `address` is a canonical IP literal equal to a peer's `mesh_ip` and its
`fqdn` is a lowercase DNS name (error texts in 09 §6.2). It runs the system `ssh` as a child
with the key, certificate and a one-line `known_hosts` in a temporary directory (deleted
afterwards), adding `-i`, `-o CertificateFile=…`, `-o IdentitiesOnly=yes`,
`-o UserKnownHostsFile=…`, `-o GlobalKnownHostsFile=/dev/null`, `-o StrictHostKeyChecking=yes`,
`-o HostKeyAlias=<fqdn>`, `-o UpdateHostKeys=no`, `-o PasswordAuthentication=no`,
`-o KbdInteractiveAuthentication=no`, `-l <login>`, and `-p <port>` when the response names a
managed-sshd port, then the passthrough options, then the **safe defaults**
`-o ForwardAgent=no`, `-o ForwardX11=no`, `-o ForwardX11Trusted=no`,
`-o ClearAllForwardings=yes`, `-o GSSAPIDelegateCredentials=no`, `-o Tunnel=no`,
`-o ControlPath=none`, each left out when the command line itself decides it
(`client/cmd/subspace/ssh.go:483-552`): `-A`/`-a` decide ForwardAgent, `-X`/`-x` ForwardX11, `-Y`
both X11 keywords, `-L`/`-R`/`-D` ClearAllForwardings, `-K`/`-k` GSSAPIDelegateCredentials, `-w`
Tunnel, `-S`/`-M` ControlPath, and a `-o` naming the keyword (or `LocalForward`, `RemoteForward`,
`DynamicForward`, `TunnelDevice`, `ControlMaster`, `ControlPersist` for the matching default; case
ignored). Because ssh keeps the first value it reads and reads the command line before any config
file, this overrides a `ForwardAgent yes` or `ForwardX11 yes` in the user's `ssh_config`: a
`subspace ssh` session forwards nothing unless asked for on its command line. Then
`-o ServerAliveInterval=20 -o ServerAliveCountMax=90` (a caller's own `-o` for either wins
because ssh keeps the first value), then `--`, the address and the command. See 09 for the
certificate protocol.

Exit status: **the exit status of `ssh`** (1 if it can't be determined). Errors before `ssh`
starts exit 1 as usual.

`subspace ssh server on|off|unguarded|status [--socket PATH]`
(`client/cmd/subspace/ssh.go:443-480`): sends `sshserver` with `name` = the word (empty =
status), then polls `status` every 250 ms (up to 10 s) until the change has settled (`on` and
`unguarded`: the tunnel is down, or the sshd is `running`, or it reports an error; `off`: no
port), and prints the SSH server line. The choice persists in `state.json` as
`ssh_server_off` and `ssh_server_unguarded` (§12.5.1): `on` sets both false, `off` sets
`ssh_server_off`, `unguarded` sets `ssh_server_unguarded` (and clears `ssh_server_off`). `on`,
`off` and `unguarded` need a root caller; `status` does not. Any other argument prints `usage:
subspace ssh server on|off|unguarded|status [--socket PATH]`.

**`unguarded` (new in v0.6.0-next).** The managed sshd is not started, and one that runs is
stopped, while the node's mesh address can be reached from the machine's other networks
(`status.guard_error`; on Linux the datapath's nftables guard is missing, on macOS the pf anchor
is missing while IP forwarding is on; 05, 09 §5.1). This now holds on every OS (until v0.5.12
macOS only reported it). The daemon re-reads the guard every 5 s and starts or stops the sshd
when it changes (`client/daemon/daemon.go:968-1055`). `ssh server unguarded` is the operator's
acceptance of that exposure: the managed sshd then runs whatever the guard says. It is not kept
by `logout` (§12.1.4).

`subspace ssh setup-host` (`client/cmd/subspace/ssh.go:198-305`, root): flags `--host-key PATH`
(default `/etc/ssh/ssh_host_ed25519_key`), `--mesh-only`, `--socket`. Reads `<host-key>.pub`,
gets a host certificate (`sshhost` op), and writes:

| File | Mode | Content |
|---|---|---|
| `<host-key>-cert.pub` | 0644 | The host certificate line + `\n`. |
| `/etc/ssh/subspace_user_ca.pub` | 0644 | The tranche user CA line + `\n` (`sshd.SystemCAFile`, `client/sshd/system.go:28-30`). |
| `/etc/ssh/sshd_config.d/50-subspace.conf` | 0644 | `sshd.SystemDropInContent` (`client/sshd/system.go:32-42`): `# Managed by subspace (subspace ssh setup-host)`, `HostCertificate <cert file>`, `TrustedUserCAKeys /etc/ssh/subspace_user_ca.pub`, `AuthorizedPrincipalsFile none`, `AuthorizedPrincipalsCommand <echo> %u@<fqdn>`, `AuthorizedPrincipalsCommandUser nobody` (`client/sshd/sshd.go:618-636`), and with `--mesh-only` `ListenAddress <mesh_ip>`. One directive per line. |

The response's `fqdn` is required (`coordinator returned a bad host name "<fqdn>"` when it is
empty or not a valid name). A gate node gets no host certificate (09).

It then runs `sshd -t` with the system's sshd found by path, not through `PATH` (on rejection
the drop-in is put back to what it was before, or removed if there was none: `sshd -t rejected
the config (put the old one back): …`). It also checks what is in effect
(`client/cmd/subspace/ssh.go:270-297,307-440`): the directives must appear in `sshd -T`, and in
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

**The daemon keeps that drop-in current** (`client/daemon/daemon.go:1057-1120`,
`client/sshd/system.go:109-200`; details in 09). While the tunnel runs, the daemon compares a
drop-in that carries the marker and nothing but the directives above with the node's FQDN in
the current map. After a rename or a move to another tranche it fetches a new host certificate
and user CA and rewrites the certificate file, the user CA file and the drop-in for the new name
(a `--mesh-only` `ListenAddress` follows the address configured on the interface); if that
fails it empties the user CA file, so that sshd trusts no subspace certificate until it works
(tried again every 10 minutes); if even that fails it logs an error every try. It also renews
the system sshd's host certificate before it ends. This is why the systemd unit may write
`/etc/ssh` (§12.6.1).

### 12.1.10 `subspace update`

`client/cmd/subspace/update.go`. Flags: `--check`, `--force` (reinstall the same version; never
downgrades), `--timeout D` (default 30s), `--socket`. `--check` works for any caller that can
open the socket; installing needs root (§12.2.4).

1. `release` op with `name:"check"` (6-minute call timeout). Print each entry of
   `release.warnings` on stderr as `warning: <text>` (10 §3.2). Compare offered vs running with
   the release version order (10). The offered version must be a release version (`the offered
   version "<v>" is not a release (vX.Y.Z): not updating`), and a **running** version that can't
   be placed among the releases (`dev`, a bare commit hash) is an error (`this build's version
   is "<v>", which can't be placed among the releases, so there is no telling whether <offered>
   is an upgrade: not updating. …`) unless the response's `release.dev_update` is true (the
   daemon was started with `--allow-dev-update`), in which case the offered release counts as
   newer (`client/daemon/update.go:143-183`). This applies to `--check` too. How a `git
   describe` version of a `next` build (§12.0) is ordered is in 10.
2. `--check`: print `update available: <running> -> <offered> (sudo subspace update)` or
   `up to date: <running> (coordinator offers <offered>)`; exit 0.
3. Offered < running: fail `running X is newer than the offered Y; not downgrading`. Equal and
   no `--force`: print `already up to date: X`, exit 0.
4. Requires root. Reads the daemon's binary path from `status.executable` (must be absolute).
5. `release` op without `name` stages the binary in the daemon's state directory. The daemon
   refuses to stage a manifest whose version is older than its own (`release X is older than
   the running Y; not downgrading`; the same version is allowed for `--force`)
   (`client/daemon/update.go:99-104`, `client/daemon/update.go:168-183`). The CLI verifies the
   signed manifest itself with the compiled-in keys, checks **that** manifest's version against
   the running one again (after refusing, with the staged file deleted, an old-format manifest
   from 2027-06-01, 10 §3.2; older → `release X is older than the running Y; not downgrading`;
   equal without `--force` → `release X is the running version`; either deletes the staged
   file), and re-hashes the staged file (`client/cmd/subspace/update.go:87-120`). The first check
   (step 3) saw only the manifest of the `check` call, which may differ.
6. If someone other than root could replace the target or a directory on the way to it (the
   `writableBy` rule of §12.1.11), print `warning: <why>: whoever can write there can replace
   <target>, which runs as root` on stderr and go on (`client/cmd/subspace/update.go:122-124`).
7. Hard links the current binary to `<target>.prev` (replacing an earlier one), writes the new
   binary to a new file beside the target (`.<name>.new-*`, mode 0755), syncs it, renames it
   over the target, syncs the directory, and deletes the staged file
   (`client/cmd/subspace/update.go:178-196`).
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
   (0644); then (`reloadLaunchd`, `client/cmd/subspace/install.go:309-346`)
   `launchctl bootout system/dev.teammirae.subspace` (errors ignored); wait while
   `launchctl print system/dev.teammirae.subspace` still succeeds (the old job has not exited
   yet), every 200 ms, at most 50 times; then `launchctl bootstrap system <plist>`, up to 5 tries
   1 s apart (a bootstrap while the old job is still going fails with `5: Input/output error`).
   If all fail: `<error> (the daemon is not running: retry with sudo launchctl bootstrap system
   /Library/LaunchDaemons/dev.teammirae.subspace.plist)`.
5. Other OSes: error `install is not supported on <GOOS>`.
6. **Wait for the daemon** (`waitDaemon`, `client/cmd/subspace/install.go:313-331`): send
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

`uninstall` (`client/cmd/subspace/install.go:233-274`):

1. While the daemon still runs, ask it for the mesh root and remove the `setup-host` sshd
   configuration and the installed mesh root exactly as `logout` does (§12.1.4).
2. Linux `systemctl disable --now subspace`, remove the unit, `daemon-reload`; macOS
   `launchctl bootout`, remove the plist; then remove `/var/run/subspace.sock`.
3. **Remove what a dead daemon left** (`removeLeftovers`, `client/cmd/subspace/stopped.go:50-67`):
   the datapath's leftovers (the kernel interface, its nftables table), the unreachable routes
   beneath the mesh ranges of the map saved in the default state directory (only those: the map
   must be present, the node enrolled, and the map's signature valid under the pinned coordinator
   key; `daemon.SavedMeshRanges`, `client/daemon/daemon.go:803-822`; an unreachable route
   elsewhere is someone else's), and the system's DNS settings (using the default state
   directory). A daemon that stopped cleanly has removed all but the unreachable routes itself.
   Prints `removed what the daemon left: <items>` when there was something; failures are a
   `warning:` on stderr.
4. Print `Removed the service, with its interface, its nftables table and the unreachable routes
   beneath the mesh ranges.` (Linux) or `Removed the service (its interface goes with the
   daemon).` (others), followed by ` State and the binary are kept; delete /var/lib/subspace
   (Linux) or /var/db/subspace (macOS) to discard the node's keys.`

A drop-in replacement client SHOULD keep the binary path, unit path and launchd label, because
`update` (§12.1.10) and existing installations rely on them.

`install` creates only the CLI group; the gate socket's group (`midway` by default, §12.2.1)
is created by whoever installs midway (`deploy/next/install-midway.sh:26-29`, §12.6.5), before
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

`client/cmd/subspace/main.go:286-327`, `client/daemon/exit.go:142-172`. Usage
`subspace exit [--socket PATH] [NODE|off]` (Go `flag`: the flag comes first). More than one
argument fails with `usage: subspace exit [NODE|off]`. Any caller that can open the CLI socket
may run it, the CLI group included: the node's users choose where their traffic goes (§12.2.4).

- No argument: `{"cmd":"exit"}` (show).
- `off`: `{"cmd":"exit","name":"off"}`: no exit node; internet traffic goes out directly.
- `NODE`: `{"cmd":"exit","name":"<NODE>"}`: send this node's internet traffic (IPv4) through the
  exit node of that **node name** (the map peer's `name`, not its FQDN). The name must be a valid
  DNS label as the coordinator checks them (`validate.Label`: 1–63 bytes of `a-z`, `0-9` and
  inner `-`, not a reserved label; `core/validate/validate.go:48-63`); the CLI does not
  lowercase it. Otherwise the daemon answers `exit node name "<NODE>": must be 1-63 characters`,
  `exit node name "<NODE>": only lowercase letters, digits and inner hyphens are allowed` or
  `exit node name "<NODE>" is reserved`.

The daemon saves the choice in `state.json:exit_node` (§12.5.1; it survives restarts and `down`,
and `logout` clears it), applies the current map again at once, and answers with the status.
The CLI prints the exit line of §12.1.5, or `no exit node: internet traffic goes out directly`
when that line is empty.

The choice takes effect only while the map is usable (lease valid, not quarantined) and lists a
peer with that name and `exit: true` (04: the coordinator makes a node an exit for the nodes of
users it names with `master node exit`, §12.3.6), and only on the userspace datapath. Otherwise
`status.exit_active` is false and `status.exit_error` says why
(`client/daemon/exit.go:35-107`):

| `exit_error` | When |
|---|---|
| `this datapath can't use an exit node (it needs the userspace one)` | kernel datapath |
| `the map has no exit node <NODE> for this node (master node exit)` | no peer of that name with `exit: true` in the current map |
| the error finding the physical interface, or routing to the exit | `bypass.Default` or the route change failed (05 §12) |
| `""` | the tunnel is not running (no session; `exit_active` is false too) |

What using an exit does to routes, sockets and the peer's allowed IPs is in 05 §12. A node whose
own map makes it an exit (`self.exit`, `exit_clients`, 04) serves as one only on the userspace
datapath; on the kernel datapath the session error says `serving as an exit node: needs the
userspace datapath`. `status.exit_clients` is the number of clients the datapath was given.

**Interop note:** with the tunnel down, an exit that is chosen prints `exit node <NODE> chosen
but not in use, traffic goes out directly: ` with nothing after the colon.

### 12.1.16 Hidden commands: `service-stopped`, `dns-watchdog` (new in v0.6.0-next, informative)

Neither appears in the usage text; both are run by the service machinery, not by people.

**`subspace service-stopped`** (`client/cmd/subspace/stopped.go:19-67`) is the systemd unit's
`ExecStopPost` (§12.6.1): it runs once the daemon has stopped, whatever stopped it. Arguments
fail with `usage: subspace service-stopped`; a non-root caller gets `service-stopped needs
root`. It sends `status` on `/var/run/subspace.sock` with a 5 s deadline; if a daemon answers
(one run by hand), it prints `a daemon answers on /var/run/subspace.sock; leaving its tunnel
alone` and exits 0. Otherwise it removes what a daemon that did not stop cleanly (SIGKILL, a
crash, the OOM killer) left behind, as a clean stop does itself: the kernel WireGuard interface,
the datapath's nftables table, and the system's DNS settings (default state directory), printing
`removed what the daemon left: <items>`. The unreachable routes beneath the mesh ranges stay, so
that nothing leaks until the next start. Under `Restart=always` it runs between the old process
and the new one, which builds all of it again.

**`subspace dns-watchdog STATE_DIR`** (`client/cmd/subspace/main.go:178-203`,
`client/oshook/dnswatch.go:22-45,122-139`), macOS: on start the daemon runs its own binary as
`dns-watchdog <state dir>` in a session of its own, with a pipe as its stdin whose only write end
the daemon holds. The watchdog ignores SIGINT, SIGHUP, SIGTERM and SIGPIPE, takes an exclusive
lock on `<state dir>/dns-watchdog.lock` (mode 0600, created without following a link; it waits
while an earlier watchdog holds it), writes `ready\n` on stdout, and waits for its stdin to end,
which happens when the daemon exits however it exits. It then puts the system's DNS back
(`RestoreDNS`, 04 §14.2) and exits. The daemon waits up to 10 s for `ready`; if it is late, the
daemon logs `DNS watchdog` with `the DNS watchdog is waiting for an earlier one to finish` and
goes on. The argument must be one absolute path (`usage: subspace dns-watchdog STATE_DIR
(started by the daemon)`). On other OSes the daemon does not start it.

---

## 12.2 Daemon control socket (normative (drop-in))

Source: `client/daemon/socket.go`, `client/daemon/daemon.go`, `client/daemon/update.go`,
`client/daemon/exit.go`.

The `subspace` CLI and `midway` (11) talk to the daemon over these sockets. A replacement
client MUST implement them exactly as below, or `midway serve`/`midway routes` on the same
host and the v0.6.0-next CLI stop working. A replacement CLI MUST work against a v0.6.0-next
daemon.

### 12.2.1 Paths, permissions and authorization

The daemon listens on two sockets with the same framing (§12.2.2)
(`client/daemon/daemon.go:195-263`):

| Item | CLI socket | Gate socket |
|---|---|---|
| Path | `/var/run/subspace.sock` on Linux and macOS (`client/daemon/daemon.go:76-77`); `--socket` | `/var/run/subspace-gate.sock` (`client/daemon/daemon.go:79-83`); `--gate-socket`, empty disables it |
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
(`client/daemon/socket.go:124-142`). If the credentials can't be read — always on other OSes
(`client/daemon/peercred_other.go`) — the caller is unprivileged. The authorization table is in
§12.2.4 (`authorize`, `client/daemon/socket.go:56-122`). The gate socket does no credential check:
whoever can open it gets `gate`.

midway's service user SHOULD be in the gate socket's group (`midway`) and needs no access to
the CLI socket (11 §3). A gate host set up for v0.5.x has a `zeropoint` group instead: with the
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
- **Bounds** (`client/daemon/socket.go:160-251`). A daemon MUST bound what one caller can cost
  it; v0.6.0-next does it like this, and a replacement CLI or midway MUST tolerate each of these
  answers:
  - Request size: at most 64 KiB (65536 bytes) is read. A request that is still not a complete
    JSON object after that gets `{"status":{…zero…},"error":"request too large"}` and the
    connection is closed.
  - Time to send the request: 10 s from accept; after that the connection is closed without a
    response.
  - Time to answer: 30 s from the moment the request is decoded; 6 minutes
    (`LongCallTimeout`) when `cmd` is `release` and the caller is authorized; 85 s when `cmd`
    is `gate` with a non-zero `known_version` (the call may be held, §12.2.4).
  - Concurrency: at most 16 connections from privileged callers on the CLI socket, 32 from
    other callers on the CLI socket, and 8 on the gate socket are served at a time, counted
    separately. One more gets `{"status":{…zero…},"error":"the daemon is answering too many
    callers; try again in a moment"}` at once and is closed. A caller that gets this SHOULD
    retry after a short wait.
- The v0.6.0-next CLI uses a 2 s connect timeout and a 30 s (6 min for `release`) call timeout
  (`client/daemon/socket.go:390-415`). A connect failure is reported as `no permission to talk
  to the subspace daemon: run this with sudo, or add your user to the <subspace|admin> group`
  when the socket exists but may not be opened (`EACCES`), and as `cannot reach the subspace
  daemon (is it running?)` otherwise (`client/daemon/socket.go:345-351`).
- Requests on separate connections are served concurrently.

### 12.2.3 Request object

`client/daemon/socket.go:17-37`

| JSON name | Type | omitempty | Meaning |
|---|---|---|---|
| `cmd` | string | no | Op name (§12.2.4). |
| `server` | string | yes | `up`: coordinator URL. |
| `ca_file` | string | yes | `up`: extra CA PEM file path. |
| `tranche` | string | yes | `up`: tranche name. |
| `name` | string | yes | `up`: node name; `cert`: service label; `release`: `"check"` or empty; `sshserver`: `on`/`off`/`unguarded`/`status`/empty; `exit`: a node name, `off`, `status` or empty. |
| `ssh` | object (`SSHCertRequest`) | yes | `sshcert` only. Fields `target`, `principal`, `public_key`, `approval` (omitempty), and `window_token` (omitempty), which the daemon **ignores** on the socket (§12.2.4); see 09. |
| `key` | string | yes | `sshhost`: the sshd public key as an authorized_keys line. |
| `fingerprint` | string, or absent | yes (a Go `*string`: absent when nil) | `up`: the coordinator fingerprint to insist on (§12.1.3). Absent (or JSON `null`) means none was given. **Present means one was given, even when it is `""`**: a daemon MUST answer a present value with no hex digit in it with the error `the fingerprint given is empty; …` and MUST NOT enroll as if none had been given. |
| `known_version` | uint64 | yes | `gate`: the `version` of the gate configuration the caller holds; 0 or absent asks for the configuration whatever its version (§12.2.4, 11 §3). |

### 12.2.4 Response object and ops

`client/daemon/socket.go:39-54`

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
| `unchanged` | bool | yes | `gate` with `known_version`: the configuration is still that version; `gate` is then absent. |
| `release` | object (`ReleaseInfo`, §12.2.6) | yes | `release`. |

Errors are always in-band: the daemon answers every well-formed request with a response
object, and any failure is a non-empty `error` (sometimes alongside a `status`). On the CLI
socket an unknown `cmd` gets `{"status":{…zero…},"error":"unknown command"}`; on the gate socket
every `cmd` other than `gate` gets `{"status":{…zero…},"error":"this socket only answers gate"}`.

**Authorization (normative (drop-in)).** The "Who" column says which CLI-socket callers may run
the op (`client/daemon/socket.go:56-122`): **any** = anyone who can connect; **root** =
privileged callers only (§12.2.1). A refused caller gets
`{"status":{…zero…},"error":"this command needs root (run it with sudo)"}`. A replacement daemon
MUST NOT allow more to unprivileged callers than this table (letting a group member pick the
coordinator would let them choose the user CA the managed sshd trusts, 09 §1.1; letting one run
`ssh server unguarded` would expose sshd to the machine's other networks), and SHOULD NOT allow
less, or the v0.6.0-next CLI loses commands for group members.

**Pending enrollment is root's** (`client/daemon/socket.go:247-263`). In every response to an
unprivileged caller, whatever the op, `status.enroll` is reduced to `expires_at` and
`fingerprint`; `user_code` and `verification_url` are sent as empty strings. Whoever enters that
code on the approval page, signed in as themselves, becomes the node's owner, and `status` is
open to the whole CLI group while only root may enroll. A replacement daemon MUST NOT send the
user code or the verification URL of a pending enrollment to an unprivileged caller.

| `cmd` | Who | Request fields | Effect | Response fields set | Errors (text) |
|---|---|---|---|---|---|
| `up` | any, if the node is enrolled and `server`, `ca_file`, `tranche` and `name` are all empty (`fingerprint` does not matter); otherwise root | `server`, `ca_file`, `tranche`, `name`, `fingerprint` | §12.1.3. Returns immediately; enrollment proceeds in the background. | `status` (with `enroll` while waiting); also on errors | `already enrolled with <s>; run subspace logout first`; `already enrolled with the coordinator whose fingerprint is <a>, not <b>; run subspace logout first`; `not enrolled: give --server and --tranche`; `the fingerprint given is empty; …`; `the coordinator sent no fingerprint to compare with the approval page: not enrolling`; `the coordinator's fingerprint is <a>, not the expected <b>: not enrolling`; enrollment-start errors (HTTP/TLS). |
| `down` | any | — | Stop tunnel, remove the unreachable routes beneath the mesh ranges, `up=false`, save (§12.1.4). | `status` | none |
| `logout` | root | — | Stop tunnel, remove the unreachable routes, end a pending enrollment, discard enrollment and keys, generate new keys, save (§12.1.4). | `status` | none |
| `status` | any | — | — | `status` | none |
| `root` | any | — | — | `cert_pem` (one `CERTIFICATE` PEM block of the pinned root), `name` (its CN) | `not enrolled` |
| `cert` | root | `name` | Generate ECDSA P-256 key; request a service certificate for `<name>` (20 s timeout; 03); check the answer (§12.1.6). | `cert_pem` (chain, leaf first), `key_pem`, `name` (leaf `DNSNames[0]`) | `the tunnel is down (subspace up)`; coordinator errors; `coordinator returned no certificate`; `coordinator returned a bad certificate: …`; `coordinator returned a certificate for another name or key` |
| `sshcert` | any | `ssh` | Forward to the coordinator (20 s timeout; 09), adding the caller's own touch-window token (below). | `ssh` (has `certificate`, or `approve_url`+`approval` when touch is pending; never `window_token`) | `missing request`; `the tunnel is down (subspace up)`; coordinator errors |
| `sshhost` | root | `key` | Forward a host-cert request (20 s; 09). | `ssh_host` | `the tunnel is down (subspace up)`; coordinator errors |
| `gate` | any (and the only op on the gate socket) | `known_version` | Fetch this gate node's route table (20 s; 11), or wait for it to change (below). | `gate`, or `unchanged` | `the tunnel is down (subspace up)`; coordinator errors (e.g. node not in a gate tranche) |
| `release` | any with `name` = `check`; otherwise root | `name` (`"check"` or empty) | Fetch and verify the signed release; check its freshness against `<state>/release-sequence` and raise that (10 §3.2, §6.1); unless `check`, refuse a release older than the daemon (and any release when the daemon's own version can't be ordered and it runs without `--allow-dev-update`, §12.1.10), then download this platform's binary into `<state>/update/` and verify it (5 min timeout; 10). | `release` | `the tunnel is down (subspace up)`; `coordinator: …`; verification errors; `release: the manifest of <v> has no expiry or sequence, and such manifests are not accepted after 2027-06-01` (from that day); `release <v> is older than the running <r>; not downgrading`; `the offered version "<v>" is not a release (vX.Y.Z): not updating` and `this build's version is "<v>", which can't be placed among the releases, …`; `release <v> has no build for <os>/<arch>` |
| `reexec` | root | — | After ~200 ms: stop the tunnel (saved `up` unchanged), remove the CLI socket, `execve` its own binary path with the original argv and environment. On exec failure it re-listens on the CLI socket and restarts the tunnel. | (zero `status`) | `the daemon's binary is missing or not executable` |
| `sshserver` | any with `name` = `status` or empty; root for `on`, `off`, `unguarded` and any other value | `name` = `on`\|`off`\|`unguarded`\|`status`\|"" | `on`/`off`/`unguarded`: set and persist `ssh_server_off` = (`name` is `off`) and `ssh_server_unguarded` = (`name` is `unguarded`), poke the sshd manager (`client/daemon/daemon.go:1124-1139`, §12.1.9). | `status` | `ssh server: want on, off, unguarded or status`; save errors |
| `exit` (new) | **any**, enrolled or not | `name` = node name \| `off` \| `status` \| "" | `status`/"": none. `off`: clear the exit choice. A node name: check it (`validate.Label`), persist it as `exit_node`, re-apply the current map (`client/daemon/exit.go:142-167`, §12.1.15). | `status` (with `exit`, `exit_active`, `exit_error`) | `exit node name "<n>": …` (§12.1.15); save errors (the status is still returned) |

Notes:
- `exit` is open to every caller on purpose (`client/daemon/socket.go:112-113`): choosing an
  exit changes where this node's own internet traffic goes, not what the node trusts or serves.
  The choice is the node's, not the caller's: a later `exit` by anyone replaces it.
- `gate` is the op `midway` uses (`midway/cmd/midway/main.go:77-144`,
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
- **SSH touch-window tokens are per local user** (`client/daemon/sshwindow.go:14-114`,
  `client/daemon/socket.go:124-142,209-251`). The coordinator returns a `window_token` with a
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
- `reexec` never runs a path supplied by the caller (`client/daemon/update.go:197-228`). The gate
  listener stays open across a failed exec; after a successful one the new process recreates both
  sockets. (The new process's other-daemon check, §12.1.2, finds nothing: the old process removed
  the CLI socket before the exec.)
- An op that is not authorized is not run at all; in particular `release` without `check`
  never downloads for an unprivileged caller.
- **Interop note:** an op that doesn't fill `status` still returns `"status"` with Go zero
  values: `{"version":"","enrolled":false,"up":false,"running":false,"ssh_server":{"state":""}}`.

### 12.2.5 `Status` object

`client/daemon/daemon.go:1401-1467`, filled by `statusLocked` and `peersLocked`
(`client/daemon/daemon.go:1499-1620`) and `exitStatusLocked` (`client/daemon/exit.go:169-172`).

| JSON name | Type | Encoding / omit rule | Meaning |
|---|---|---|---|
| `version` | string | always | Daemon version (§12.0; a `git describe` string for `next` builds). |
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
| `dns_all` | bool | omitempty | The stub takes all of the system's queries (04 §14.2). |
| `dns_fallback` | []string | omitempty | The map's `dns_upstreams` (`ip:port`), tried first, when `dns_all`. |
| `dns_own` | []string | omitempty | The system's own resolvers, tried last, when `dns_all`. |
| `route_errors` | []string | omitempty | One text per mesh address or range that could not be routed to the tunnel interface, with why; traffic for those follows the system's other routes until that is fixed (05). |
| `guard_error` | string | omitempty | Why the node's mesh address is reachable from the machine's other networks, past the mesh policy; empty when it is reachable through the tunnel only. **On every OS** the managed sshd is not started (and one that runs is stopped) while this is set, unless `ssh server unguarded` (§12.1.9; 05, 09 §5.1). (The code comment at `client/daemon/daemon.go:1441-1444` still says "On Linux".) |
| `exit` | string | omitempty | **New.** The exit node chosen with `subspace exit` (the saved `exit_node`, §12.5.1), whether or not it is in use; present also when the tunnel is down. |
| `exit_active` | bool | omitempty | **New.** This node's internet traffic goes through that exit now (routes in place, sockets pinned; 05 §12). |
| `exit_error` | string | omitempty | **New.** Why the chosen exit is not in use (§12.1.15); empty when it is, when none is chosen, and when the tunnel is down. |
| `exit_clients` | int | omitempty | **New.** This node is an exit node for that many nodes (the map's `exit_clients` given to the datapath, 04; 0 when the datapath could not take them). |
| `ssh_server` | object | **always** | `{state, port?, binary?, cert_until?, error?}`: `state` ∈ `off`, `starting`, `running`, `restarting` (sshd exited, restart pending), `unavailable`, `error` (`client/sshd/sshd.go:73-80`); `port` uint16 omitempty (it may be 822, the fallback when no port from the default range is free, 09); `binary` omitempty; `cert_until` time omitzero; `error` omitempty. When no session: `state:"off"`. When the server is wanted but not yet reported and the node is not quarantined: `starting`. When it is wanted but refused because the mesh address is not shielded: `state:"error"`, `error:"not started: <why> (sudo subspace ssh server unguarded runs it anyway)"` (`client/daemon/daemon.go:1557-1560`). |
| `public_addr` | string | omitempty | The address the coordinator sees this node's syncs come from: the current map's `self.public_addr` (04), as a bare IP address in text form (no port; an IPv4-mapped IPv6 address is given as IPv4). It is the coordinator's claim, and this status field exists only to be shown (§12.1.5). **Omitted** when there is no map, when the map has no such address, and when the address has an IPv6 zone, is the unspecified address (`0.0.0.0`, `::`) or is multicast. Private, loopback, link-local and `100.64.0.0/10` addresses are **not** omitted here (the CLI marks them `not a public address`). The value is the parsed address re-encoded, never the map's text (`client/daemon/daemon.go:1584-1589`). A CLI MUST treat its absence as "not known". |
| `relays` | array of RelayState | omitempty | `client/relaynet/relaynet.go:1277-1286`: `name` string, `priority` uint32, `registered` bool, `udp` bool, `rtt` **int64 nanoseconds** (Go `time.Duration`) omitempty, `mapped` string omitempty (this node's public `ip:port` as that relay sees it, 07), `exhausted_until` time omitzero, `error` string omitempty. Sorted by priority then name. |
| `mapped` | array of string | omitempty | This node's public `ip:port` mappings as relays see them (userspace datapath only). |
| `nat` | string | omitempty | `endpoint-independent`, `symmetric` or `unknown` (07); userspace datapath only (`client/relaynet/relaynet.go:1315-1356`). |
| `executable` | string | omitempty | Absolute path of the daemon binary (trailing ` (deleted)` stripped). Used by `update` and `doctor`. |
| `peers` | array of PeerInfo | omitempty | Below. |
| `enroll` | object | omitempty | While enrollment waits: `user_code` string, `verification_url` string, `expires_at` time (all always present inside), and `fingerprint` string, omitempty (the coordinator fingerprint from `EnrollStartResponse`, `XXXX-XXXX-…` eight groups of four upper-case hex digits; always set, because no enrollment starts without one) (`client/daemon/daemon.go:166-174`). **`user_code` and `verification_url` are `""` in every response to an unprivileged caller** (§12.2.4). |
| `error` | string | omitempty | Last error. While a session exists and has an error, that one is shown instead of the daemon-level one: the first non-empty of the last sync's error, the certificate renewal's, the one from applying the map to the system (which includes `serving as an exit node: …`, `using the exit node: …` and `routing to the exit node: …`), and the one about the map itself (`client/daemon/daemon.go:419-428`). |

PeerInfo (`client/daemon/daemon.go:1472-1490`). A map peer that got no address in the mesh's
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
| `path` | string | always; `direct`, `punched`, `relay`, `none` |
| `relay` | string | omitempty; relay name for `path:"relay"` |
| `path_why` | string | omitempty; why there is no path or why it is the relay (informative text, 07). `idle` with `path:"none"` means nothing is being sent to the peer, which says nothing about its path. |
| `rx_bytes`, `tx_bytes` | uint64 | always |

Example (`status --json`, abbreviated):

```json
{
  "version": "v0.5.14-16-gfded081",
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
  "exit_active": true,
  "ssh_server": { "state": "running", "port": 41822, "binary": "/usr/sbin/sshd", "cert_until": "2026-11-21T09:00:00Z" },
  "public_addr": "203.0.113.64",
  "relays": [ { "name": "r1", "priority": 10, "registered": true, "udp": true, "rtt": 23000000, "mapped": "203.0.113.64:41820" } ],
  "executable": "/usr/local/bin/subspace",
  "peers": [
    { "name": "db", "fqdn": "db.cloud.mesh.example.net", "tranche": "cloud", "mesh_ip": "10.97.0.2",
      "may_open": true, "ports": "tcp/22,tcp/5432", "endpoint": "198.51.100.7:41820",
      "last_handshake": "2026-11-20T10:13:59Z", "pq_established": "2026-11-20T10:00:01Z",
      "path": "direct", "rx_bytes": 10240, "tx_bytes": 20480 }
  ]
}
```

For this status the plain `subspace status` prints
`public address 203.0.113.64 (seen by coordinator, relay r1)` and
`internet traffic through exit node gw (IPv4; IPv6 is dropped)`.

### 12.2.6 `ReleaseInfo` object

`client/daemon/update.go:22-59`

| JSON name | Type | Rule | Meaning |
|---|---|---|---|
| `running` | string | always | Daemon version. |
| `offered` | string | always | Version in the coordinator's verified manifest. |
| `signed` | object | omitempty | `{manifest, sig_ed25519, sig_mldsa65}`, each `[]byte` → base64 (`core/release/release.go:85-89`; see 10). |
| `staged` | string | omitempty | Absolute path of the verified staged binary (`<state>/update/subspace-<version>`); absent for `check`. |
| `dev_update` | bool | omitempty | The daemon was started with `--allow-dev-update` (§12.1.2): a running version that can't be ordered against releases may be replaced by a release (§12.1.10). |
| `warnings` | array of string | omitempty | Freshness warnings about the offered manifest (expired, lower sequence than offered before, old format before 2027-06-01; 10 §3.2), English text for the user. A CLI SHOULD show them. |

The CLI MUST re-verify `signed` and the staged file itself, and compare the verified manifest's
version with the running one; it MUST NOT trust the daemon's verification
(`client/cmd/subspace/update.go:87-120`).

### 12.2.7 v0.5.x binaries on the same host (informative)

The socket's framing, objects and existing ops are those of v0.5.12; v0.6.0-next added the `exit`
op, the `unguarded` value of `sshserver`, and the `Status` fields `exit`, `exit_active`,
`exit_error` and `exit_clients`. A v0.5.x daemon cannot join a v0.6.0-next network at all (it
pins an Ed25519 coordinator key, sends `hyperspace.<mesh_domain>` as SNI, offers an ML-KEM-768
key of 1184 bytes and speaks the old PQ PSK messages; 01, 03, 06 §10), so mixing happens only
while one binary replaces the other on a host:

- **v0.5.x CLI → v0.6.0-next daemon:** the ops it knows work; it ignores the exit fields and
  can't choose an exit or `unguarded`.
- **v0.6.0-next CLI → v0.5.x daemon:** `subspace exit` gets `unknown command`, `ssh server
  unguarded` gets `ssh server: want on, off or status`; the rest works.
- **v0.6.0-next daemon on a v0.5.x state directory:** the state is reset on load (no `kem_key`,
  §12.5.1): fresh keys, `server` cleared; the node must enroll again. A v0.5.x daemon given a
  v0.6.0-next `state.json` finds no `mlkem_seed` and can't build its PQ static key.
- **v0.5.x zeropoint → v0.6.0-next daemon:** the gate protocol is unchanged (11 §3), but the gate
  socket's default group is now `midway` (§12.2.1).

---

## 12.3 `master` (coordinator)

Source: `master/cmd/master/main.go`, `master/cmd/master/restore.go`,
`master/cmd/master/listen.go`, `master/cmd/master/attestation.go`,
`master/cmd/master/nodeaddrs.go`, `master/hostctl/*.go`. The coordinator binary was `hyperspace`
in v0.5.x; v0.6.0-next renamed it and everything around it: binary `master`, service user and
group `master`, store `/var/lib/master`, host directory `/etc/master`, environment variables
`MASTER_*`, units `master.service`, `master-backup.service` and `master-backup.timer`, backup files
`master-…ssbk`, output prefix `master:`. Nothing reads the old names. All of this is informative
for interop with clients and relays (they never see the coordinator's CLI), but a from-scratch
coordinator that wants to be operated the same way should follow it; the semantic effects of the
host commands are specified in 13.

### 12.3.1 Top-level commands

`master/cmd/master/main.go:46-89`

| Command | Purpose |
|---|---|
| `init` | Create the store, PKI, KEK and first user, a superadmin (13 §13.4). |
| `serve` | Run the control server. |
| `restore <file>` | Restore an encrypted backup into an empty store directory. |
| `install` | (root) Install binary, service user, units, backup timer. |
| `version` | Print `master <version>`. |
| `-h`, `--help`, `help` | Usage, exit 2. |
| anything else | A host command (§12.3.6), or usage + exit 2 if unknown. |

Defaults: store directory `/var/lib/master`; host `.env` file `/etc/master/.env`
(`master/cmd/master/main.go:39-44`).

### 12.3.2 `master init`

`master/cmd/master/main.go:106-206`

| Flag | Default | Meaning |
|---|---|---|
| `-data DIR` | `/var/lib/master` | Store directory. |
| `-env FILE` | `/etc/master/.env` | Host `.env`. |
| `-control-host H` | compiled-in reference-deployment host name | `control_host`. Operators SHOULD always pass it. |
| `-rp-id R` | = control host | `webauthn_rp_id`. |
| `-mesh-domain D` | compiled-in reference-deployment name | `mesh_domain`. |
| `-mesh-cidr C` | **required** | One IPv4 prefix and optionally one IPv6 ULA prefix, comma-separated. |
| `-gate-domain G` | compiled-in reference-deployment name | `gate_domain`. |
| `-admin USER` | **required** | Username of the first user. It is created with the role **`superadmin`** (`master/db/init.go:21-39`; 13). |
| `-link-ttl D` | `24h` | Lifetime of that user's registration link (max 7 days, 13 §13.4). |
| `-chown USER` | "" | When run as root, chown the store tree and the KEK file to this user (normally `master`). |

Output (informative): `Initialized <dir>: …`; if a KEK was created, the escrow hint naming the
KEK path; a hint listing example `master tranche add` commands; and
`Register <admin>'s security key (valid until <RFC3339>, works once, needs `master serve`
running):` followed by the link on its own indented line.

### 12.3.3 `master serve`

`master/cmd/master/main.go:251-464`, `master/cmd/master/listen.go:58-170`

| Flag | Default | Meaning |
|---|---|---|
| `-data DIR` | `/var/lib/master` | |
| `-env FILE` | `/etc/master/.env` | |
| `-listen ADDR` | `:443` | HTTPS listener. |
| `-http-listen ADDR` | `:80` | ACME HTTP-01 + redirect listener (only when using ACME); empty disables. |
| `-tls-cert FILE`, `-tls-key FILE` | "" | Static certificate for `control_host`; if either is set, ACME is not used and no HTTP listener runs. |
| `-acme-directory URL` | Let's Encrypt v2 production directory | |
| `-acme-email ADDR` | "" | ACME account contact (`mailto:`). |
| `-dev ADDR` | "" | Development: plain HTTP on a loopback `addr:port`, RP ID `localhost`, origin `http://localhost:<port>`; the node API is unusable (needs TLS). Non-loopback addresses are refused. |
| `-node-api-mesh-only` | false | Refuse node and relay API requests (everything but enrollment) whose TLS SNI is not the coordinator's mesh name **`master.<mesh_domain>`**, with 421 `{"error":"the node API is served only under the mesh certificate (<name>); update this client"}` (`master/coord/meshtls.go:98-109`). v0.6.0-next clients and relays always send the mesh name after enrollment (03), so it refuses none of them; the reference deployment does not set it. |
| `-withhold-from-old-clients` | false | Tell clients that report a version older than v0.5.8 no more about the peers they may only answer than newer clients are told (keys and mesh addresses only). Off, `serve` logs at start that it is off, and `master status` says so (§12.3.6). The reference deployment of v0.6.0-next starts `serve` with it (`deploy/next/install-master.sh:47-55`); with every client on v0.6.0-next it changes nothing they receive (04). |
| `-max-conns N` | 1024 | Connections that showed a current node certificate in the TLS handshake (the node pool) served at once, per listener (the HTTPS listener and the port-80 listener each); anonymous connections can't take these (13 §13.8). One node holds at most 8 of them; a ninth is served as an anonymous connection. |
| `-max-conns-per-client N` | 64 | Node-pool connections served at once from one client address (an IPv4 address or an IPv6 /64; a /56 gets twice as many, a /48 or an IPv4 /24 four times). Every node behind one address needs one (13 §13.8). |
| `-max-anon-conns N` | 1024 | Connections without a node certificate (browsers, enrollment, anyone) served at once, per listener; when full, the longest-idle one makes room, or, with none idle, one of the network holding the most. A quarter of it, at least 16, is the room for connections still in their TLS handshake, and a quarter of that (a sixteenth of `N`) is kept for handshakes from addresses that held a node-pool connection within the last hour (per owner, an address for each of its nodes, up to half of that reserve); the addresses are saved in `node-addrs.json` (§12.5.3) and restored at start. Anonymous connections are closed after 15 s without a request, at their first idle moment after 1 min, after 5 min whatever they are doing, and when one write of a response makes no progress for 15 s (13 §13.8). |
| `-max-anon-conns-per-client N` | 8 | Anonymous connections served at once from one client address, scaled for wider prefixes as `-max-conns-per-client` (a /56 16, a /48 or an IPv4 /24 32). A client's connections still in their handshake may number the larger of this and `-max-conns-per-client`. New connections per client address: a burst of the larger of 64 and `-max-conns-per-client`, then one every 125 ms (four times as many for an IPv4 /24 or an IPv6 /48) (`master/cmd/master/listen.go:69-129`). |
| `-attestation-roots FILE` | "" | **New.** PEM file of authenticator vendors' attestation root certificates (`CERTIFICATE` blocks; others skipped). With it, a newly registered security key must come with `packed` attestation that chains to one of them; keys registered earlier are not affected (02 §6; who needs such a key, by role, in 13). Errors: `-attestation-roots: <read error>`, `-attestation-roots: certificate <n>: <parse error>`, `-attestation-roots: no certificate in <file>` (`master/cmd/master/attestation.go:17-71`). |
| `-allowed-aaguids LIST` | "" | **New.** With `-attestation-roots`: comma-separated authenticator models (AAGUIDs written as UUIDs, dashes optional, 32 hex digits) a new key must also be. Without `-attestation-roots` it is refused: `-allowed-aaguids needs -attestation-roots: an AAGUID that no attestation vouches for is whatever the client says`. A bad entry: `-allowed-aaguids: "<s>" is not an AAGUID (32 hex digits)`. |

With attestation roots set, `serve` logs `new security keys need trusted attestation` with the
file and the number of models (`master/cmd/master/main.go:332-337`).

Outside `-dev`, `serve` also makes sure the coordinator's mesh TLS certificate exists and serves
it next to the public one, chosen by SNI (`master/cmd/master/main.go:378-443`; see 01, 03).

**Start-up checks** (`master/cmd/master/main.go:272-277`,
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

The same checks also run before a host command opens the store itself (§12.3.6). `serve` also
logs a warning when the host clock looks wrong (not synchronized, or earlier than the store's
last record; 13), and `unknown variable in .env` for each variable it does not know (a v0.5.x
`.env` with `HYPERSPACE_*` names gets this, and its settings are not used; §12.5.3).

At start `serve` reads `<data>/node-addrs.json` (if present; a missing or unreadable file means
an empty reserve, logged), saves the node addresses there every minute while serving and once
more at shutdown (`master/cmd/master/nodeaddrs.go:19-91`).

Logs to stderr (Go `slog` text). Exits on SIGINT/SIGTERM with a 10 s graceful shutdown. See 13
§13.8 for TLS/ACME behaviour and §13.9 for what runs in the background.

### 12.3.4 `master restore`

`master/cmd/master/main.go:528-584`, `master/cmd/master/restore.go`.
`master restore <file> [-data DIR] [-env FILE] [-newer-than REF [-allow-older]]` (file first
or after flags). Loads the KEK from `.env`, decrypts the backup, writes it as the snapshot of an
empty or absent store directory, then opens the store and unseals the keys to prove the KEK
fits, and records the restore in the store (nodes that renewed their certificate after the
backup may renew again for 7 days, 13). Prints the restored sequence number and root CA name and
ends with `Start the server: systemctl start master`. It does not chown anything; run as the
service user or fix ownership afterwards. Format in 13 §13.3.4.

A backup's file name vouches for nothing, so restore says which backup it is from what the KEK
sealed, and can refuse an old one (`master/cmd/master/restore.go:19-135`):

- It always prints `Backup: store seq <N>, snapshot taken <RFC 3339 UTC> (format <F>).`; for a
  backup with a sealed header (format 2 and later) it fails if the header does not describe the
  snapshot inside (`the backup's header (seq …) does not describe the snapshot inside it (…)`).
- `-newer-than REF`: `REF` is the file name (or path) of a backup as `master backup` names it
  (`master-<YYYYMMDDTHHMMSSZ>-seq<N>.ssbk`; the name of a v0.5.x `hyperspace-…` backup is not
  recognized), an RFC 3339 time or a `YYYY-MM-DD` date (UTC), or `seq:N`; anything else is an
  error (`-newer-than "<s>": give a backup file name (master-<time>-seq<N>.ssbk), a time (RFC
  3339 or YYYY-MM-DD) or seq:N`). The backup is **older** than the reference when: for `seq:N`,
  its sequence is below `N`; for a time or a name, its snapshot time is more than 1 minute before
  the reference time (`master/cmd/master/restore.go:66-70`); for a name also when its sequence is
  below the name's and its snapshot time is less than 1 second after the name's time. An older
  backup is refused (`this backup (store seq <N>, taken <t>) is older than the reference <REF>: …
  If it is the one you mean, add -allow-older`); otherwise `Not older than the reference <REF>.`
  is printed.
- `-allow-older` restores an older backup anyway, with a `WARNING:` line. Without `-newer-than`
  it is an error (`-allow-older goes with -newer-than: …`).
- Without `-newer-than` a note says to check that this is the newest backup.

### 12.3.5 `master install`

`master/cmd/master/install.go:79-221`. Root only. Copies itself to `/usr/local/bin/master`
(0755); `useradd --system --home-dir /var/lib/master --shell /sbin/nologin master` if absent;
makes `/var/lib/master` (owner `master`, mode 0700) and `/etc/master` (owner root, group
`master`, mode 0750); writes three units (§12.6.3) with mode 0644; `systemctl daemon-reload`. It
does not enable or start them. It ends by printing the next steps (`master init -chown master
-data /var/lib/master -env /etc/master/.env -admin <you> -mesh-cidr <cidr>`, `systemctl enable
--now master master-backup.timer`, and a pointer to docs/deploy-next.md).

Every file is written through a new temporary file beside the target (`.<name>.new-*`, created
exclusively), synced, renamed over the target, and the directory synced; the two directories
are made without following a link at their path, and their owner and mode are set even when
they existed; `useradd` and `systemctl` are run by their paths in `/usr/sbin`, `/usr/bin`,
`/sbin`, `/bin`, never through `PATH`.

### 12.3.6 Host commands and the local control socket

`master/cmd/master/main.go:466-526`, `master/cmd/master/privs.go:13-73`,
`master/hostctl/hostctl.go`.

Parsing: the command name is one word, or two words if the two-word name is known
(`node list`). Anywhere in the remaining arguments, `-data`/`--data` and `-env`/`--env` (with
a separate value or `=value`) are removed and used locally; everything else is passed to the
command. For `policy set <file>` with exactly one argument, the CLI reads the file and sends
its *content* instead of the path.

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
| `user add` | `<username> [-role superadmin\|admin\|user\|service] [-display NAME] [-ttl 1h]` (**changed**: `-role`, default `user`, replaces `-admin`; `member` is gone). A role outside the four is refused by the data model: `roles ["<r>"]: want exactly one of superadmin, admin, user, service`. A person gets a registration link as before; a `service` account gets none (`service account <name> added: it never signs in; enroll its nodes with a token`) (`master/hostctl/commands.go:69-95`; roles in 13). |
| `user register-link` | `<username> [-ttl 1h]` |
| `user reset-keys` | `<username> [-ttl 1h]` (**new**): mark every one of the user's security keys removed, end their sessions and links, print `<username>: <n> key(s) removed, sessions and links ended` and a new registration link. A service account is refused (`<name> is a service account: it has no keys`) (`master/hostctl/commands.go:180-213`). |
| `user list` | Table `USER ROLES STATUS KEYS MAY ENROLL INTO`. |
| `user tranches` | `<username> [+tranche\|-tranche ...]` |
| `user suspend`, `user resume` | `<username>` |
| `recover` | `<admin-username> [-ttl 1h]`: break-glass registration link for an `admin` or `superadmin` (anyone else is refused). |
| `tranche add` | `<name> -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]` |
| `tranche list` | |
| `node list` | |
| `node quarantine`, `node release`, `node disable`, `node enable`, `node delete` | `<node>` |
| `node rename` | `<node> <new-name>` |
| `node transfer` | `<node> <username>` |
| `node demote` | `<node> <tranche>` |
| `node reauthorize` | `<node> [-days N]` (let the node's keys expire N days from now; default and most: its tranche's key lifetime; 13) |
| `node restrict` | `<node> [<target>,...\|none]` (set, clear or, with no targets, show the node's `restrict_scope`; targets `self`, `user:NAME`, `group:NAME`, `node:NAME`, `tranche:NAME`; 04, 13) |
| `node exit` | `<node> [<user>,...\|off]` (**new**; `master/hostctl/commands.go:370-422`): with users, make the node an exit node for the nodes of those users (sets `Node.ExitUsers`, replacing the list; 13), with `off` clear it, with neither show it. Prints `<node> is an exit node for the nodes of: <users> (they turn it on with subspace exit <node>)` or `<node> is not an exit node`. Refused: a node whose reported OS is set and not `linux` (`<node> runs <os>: only a Linux node can be an exit node`), an unknown user, a service account (`<user> is a service account: its nodes don't browse the internet`); more than two arguments: `usage: node exit <node> [<user>,...\|off]`. What the maps then carry is in 04. |
| `pinhole add` | `<from-node\|tranche:NAME> <to-node> <ports> -reason TEXT [-expires 30d]` |
| `pinhole list` | |
| `pinhole revoke` | `<id-prefix>` |
| `policy show` | |
| `policy set` | `<file.json>` |
| `policy test` | `<from-node> <to-node> <tcp/PORT\|udp/PORT>` |
| `audit` | `[-n 30] [-user NAME]` |
| `ca status` | |
| `ca rotate` | |
| `route add` | `<label> -to NODE:PORT [-https] -access public\|user\|mesh [-users a,b] [-groups g] -paths /p,/q [-methods GET,POST] [-body-limit 1048576] [-rate 10/s] [-jail 20/10m] [-cross-origin] [-compress] [-review 180d] [-gate-node NODE]` (11). A target port 22 is refused: `a route can't target port 22: routes carry HTTP, not SSH` (`master/hostctl/commands.go:709-716`). |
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
| `dns add`, `dns remove` | `<name> <node\|address>...` |
| `dns comment` | `<name> <text...>` |
| `dns delete` | `<name>` |
| `dns preview` | `<node>` |
| `dns upstream` | `[set <ip[:port]>[,...] [-comment TEXT] \| default \| off]` |
| `config show` | |
| `config set` | `relay_domain <domain>` |

Semantics are in 13 §13.6. Table outputs use the same `tabwriter` settings as plain
`subspace peers`. No host command changes an existing user's role at `fded081` (§12.8).

`status` (`master/hostctl/commands.go:1007-1086`) prints, among the store, sunset, CA and route
lines of 13, a line about `-withhold-from-old-clients` (`master/hostctl/commands.go:1039-1056`):
with no server running, `-withhold-from-old-clients: unknown, no server is running (it is a flag
of master serve); ` followed by `<n> nodes report a client older than v0.5.8: <names>` or `no
node reports a client older than v0.5.8`; from a server running without the flag,
`-withhold-from-old-clients is off; <n> nodes report a client older than v0.5.8: <names>` or
`-withhold-from-old-clients is off, and no node reports a client older than v0.5.8: turn it on
(docs/operations.md, Compatibility switches)`; nothing when the flag is on. Key-expiry lines name
`master node reauthorize <node>`, and an unserved route `master route edit <label> ...`.

`dns` name arguments (`master/hostctl/dns.go:53-78`): the name is lower-cased and trimmed. A
name written with a trailing dot, and a name equal to or under the mesh domain, is taken as given
(without the dot). Otherwise a single label, or a name whose last label is the name of an
existing tranche (`nas`, `nas.core`), is taken as relative to the mesh domain, which is
appended; anything else (`ad.example.net`) is taken as given, an outside name to override (04
§5.1, 13 §13.2.16).

Output that scripts may rely on (scriptable, informative): `backup` prints exactly the backup
file path and a newline, and nothing else, also when it removed older backups (which goes to the
server's log; `master/hostctl/commands.go:871-882`); the backup systemd unit passes the whole
output to the upload hook as one path (§12.6.3). The file is named
`master-<YYYYMMDDTHHMMSSZ>-seq<N>.ssbk` after the time and store sequence of the snapshot
inside (`master/hostctl/commands.go:865-867`). `policy show` prints the named policy as JSON
indented two spaces.

> Note: docs/spec.md §5 also lists `config get`, `login`, `user show|delete`, `user key
> list|revoke`, `user list --no-pq`, `group add|members`, `tranche show|edit|delete`,
> `route show|edit|test`, `route add --geo/--deny-anonymizers`, `node show`, `node list
> --tranche/--os`, `policy edit|check`, `ca status|rotate --tranche`, `audit --since`, and
> step-up for mutating commands. v0.6.0-next implements none of these except `route edit` (rules
> only); host commands need no key touch (host-shell access is the trust root, 13 §13.6).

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

`relay/cmd/relay/main.go:87-92,197-229`. An unset *or empty* variable means the default.
Flags override the variables.

| Variable | Default | Format |
|---|---|---|
| `RELAY_STATE` | `/var/lib/relay` | Directory. |
| `RELAY_UDP` | `:41900` | Go listen address. |
| `RELAY_TLS` | `:443` | Go listen address. |
| `RELAY_DAILY_CAP` | `1GB` | Case-insensitive, trimmed. Optional suffix `TB` (10^12), `GB` (10^9), `MB` (10^6), `KB` (10^3), `B`; integer or decimal number; `0` refuses all relaying. Overflow, negative, `NaN` and infinite values are errors (`relay/engine/usage.go:19-47`). |
| `RELAY_NODE_SHARE` | `25%` | The part of the daily cap the nodes of one owner (the `owner=` of their certificates; 07, 08) may use together: a percentage (`25%`, `100%`) or a fraction (`0.25`), trimmed; must be > 0 and ≤ 1; `NaN` and infinities are refused (`relay/cmd/relay/main.go:523-538`). Below 1 the limit applies. |
| `RELAY_REQUIRE_BIND_CHECK` | `false` | A Go `strconv.ParseBool` value (`1`, `t`, `T`, `TRUE`, `true`, `True`, `0`, `f`, `F`, `FALSE`, `false`, `False`). When true the relay delivers over UDP only to addresses a node has confirmed it receives at; a node that can't confirm is served over its TLS stream only (07). Every v0.6.0-next client confirms; the reference deployment sets it to `true` (`deploy/next/install-relay.sh:34-38`). |
| `RELAY_REFUSE_ANY_RELAY_TICKETS` | `false` | A `strconv.ParseBool` value as above. When true the relay refuses a ticket bundle that names no relay with `tickets name no relay; update the client` (07, 08). v0.6.0-next clients never send one; the reference deployment sets it to `true`. |
| `RELAY_DAY_UTC_OFFSET` | `+09:00` | `Z`, `UTC`, or `±HH`, `±HHMM`, `±HH:MM` with hours ≤ 14 and minutes ≤ 59 (`relay/engine/usage.go:49-77`). The daily cap resets at 00:00 in this fixed offset. |

A malformed cap, share, offset, bind-check or ticket value makes `serve` fail with `RELAY_DAILY_CAP: …` /
`RELAY_NODE_SHARE: bad share "<s>" (want e.g. 25% or 0.25)` / `RELAY_DAY_UTC_OFFSET: …` /
`RELAY_REQUIRE_BIND_CHECK: want true or false: …` / `RELAY_REFUSE_ANY_RELAY_TICKETS: want true or
false: …`.

### 12.4.3 `relay enroll`

`relay/cmd/relay/main.go:96-186`. Refuses if `<state>/identity.json` exists (`already enrolled as <fqdn>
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
abort). On success it checks the returned root and coordinator key against the fingerprint shown
(`enrollment: coordinator fingerprint changed during enrollment …: not pinning` on a mismatch),
validates the returned chain and root, writes `identity.json`, and prints `Enrolled as <fqdn>
(node <id>). State in <dir>.` and `Next: give it endpoints and a priority on the coordinator
(master relay set), then run relay serve.`

### 12.4.4 `relay serve`

`relay/cmd/relay/main.go:190-437`. Loads `identity.json` (error `not enrolled: run relay enroll --state <dir>
first` if missing), `usage.json` and `config.json` (both optional). Listens on UDP and TCP;
either listener failing stops the relay. It talks to the coordinator under its mesh TLS name
`master.<mesh_domain>`, trusting only the root pinned at enrollment (`--ca` is used only by
`enroll`; 08). Background work: coordinator sync (long poll, 08), certificate renewal checked
hourly and done when under 3 days remain (also on a 409 from sync; the relay then opens a new
connection to the coordinator, and retries a sync answered 401 once on a new connection, 08
§4.6), and `status.json` rewritten every 5 s and at shutdown. Logs to stderr. SIGINT/SIGTERM
stop it.

### 12.4.5 `relay status`

`relay/cmd/relay/main.go:441-509`. Reads only `<state>/status.json` (error `no status in <dir> (relay serve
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

`relay/cmd/relay/install.go:96-166`. Linux + root only. Requires an existing user `relay` (it doesn't create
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
| `state.json` | 0600 | daemon | The node state (below). Written atomically and durably: any leftover `state.json.tmp` is removed, the new contents are written to a `state.json.tmp` created exclusively with mode 0600, fsynced, renamed over `state.json`, and the directory is fsynced (a file system that can't sync a directory is not an error) (`client/state/state.go:136-198`). JSON indented with **one space**. |
| `state.json.tmp` | 0600 | daemon | Transient. |
| `flows.json` | 0600 | daemon (userspace datapath) | The userspace packet filter's connection table, handed from one daemon process to the next so that a restart or update does not cut established connections: written when the datapath closes, read **and removed** when the next one opens, ignored when older than 2 minutes, and removed by `down` and `logout`. `{"at": time, "flows": [{"proto", "remote", "local", "exp", "inbound"?, "closing"?, "est"?, "until"?}]}`; internal to the daemon, not an interface (`client/datapath/userspace.go:41-43,99-105,214-225`, `client/filter/filter.go:202-226`; 05). A replacement taking over the state directory MAY ignore and delete it. |
| `sshd/` | 0700 | managed sshd (09) | `ssh_host_ed25519_key` (0600, OpenSSH private key, comment `subspace-managed-sshd`), `ssh_host_ed25519_key.pub` (0644), `ssh_host_ed25519_key-cert.pub` (0644), `user_ca.pub` (0644), `fqdn` (0644, the binding FQDN from the host-certificate response + `\n`, empty line if none), `tranche` (0644, tranche name + `\n`), `sshd_config` (0600), each written via `<name>.tmp` + rename; `sshd.pid` (written by sshd itself, `PidFile`) (`client/sshd/sshd.go`; 09 §5.3). A missing `fqdn` file only forces a new host certificate. |
| `update/subspace-<version>` | 0700 (dir 0700) | daemon (`release` op) | Staged, verified release binary; `.part` while downloading (`client/daemon/update.go:105-140`). |
| `macos-dns.json` | 0600 | daemon (macOS, while it takes all queries) | `{"services": {"<network service>": ["<server>", ...]}}`: each service's DNS servers before the takeover (empty: none set); restored and removed on down, by crash recovery and by the DNS watchdog (`client/oshook/darwin_dns.go`; 04 §14.2). |
| `dns-watchdog.lock` | 0600 | DNS watchdog (macOS; **new**) | Empty lock file; the running watchdog holds an exclusive `flock` on it (§12.1.16; `client/oshook/dnswatch.go:47,122-139`). |
| `release-sequence` | 0644 | daemon (`release` op) | The highest manifest `sequence` this node was offered, decimal + `\n`; written through `release-sequence.tmp` and a rename whenever an offered manifest's sequence is higher (10 §3.2, §6.1). Missing or unparsable: 0. Survives `logout`. A replacement taking over the state directory SHOULD keep it, or it loses the lower-sequence warning until the next offer. |
| `trusted-root.pem` | 0644 | CLI (`trust install`) | The mesh root `trust install` put in the system trust store (one `CERTIFICATE` PEM block), so that `logout`, `uninstall` and `trust uninstall` remove it (§12.1.4, §12.1.7). Always in the **default** state directory, whatever `--state` the daemon uses. Removed with the root. |
| `resolv.conf.orig` | 0644 | daemon (Linux direct DNS method only) | Copy of `/etc/resolv.conf` before the managed block was written; removed when restored (`client/oshook/linux_dns.go:130-132`; see 04 §14.2, 05). |

Outside the state directory the macOS datapath keeps `/var/run/subspace-pf.token`, the reference
`pfctl -E` returned for the pf guard, so that a later process can release it
(`client/datapath/darwin_pf.go:41-44`; 05).

`state.json` fields (`client/state/state.go:34-74`). Unknown fields are ignored on load.

| JSON name | Type / encoding | omit | Meaning |
|---|---|---|---|
| `server` | string | no | Coordinator URL `https://control_host`. |
| `ca_file` | string | omitempty | Extra CA file path given to `up --ca`. |
| `tranche` | string | omitempty | Tranche requested at enrollment. |
| `name` | string | omitempty | Name requested at enrollment. |
| `enrolled` | bool | no | |
| `up` | bool | no | User wants the tunnel up (restored at daemon start). |
| `ssh_server_off` | bool | omitempty | Managed sshd turned off. |
| `ssh_server_unguarded` | bool | omitempty | **New.** Run the managed sshd even while the mesh address can be reached from the machine's other networks (`subspace ssh server unguarded`, §12.1.9). Not kept by `logout`. |
| `exit_node` | string | omitempty | **New.** The exit node's name chosen with `subspace exit` (§12.1.15); absent or `""`: none. Not kept by `logout`. |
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

**Reset of old-network state (normative (data-compat)).** On load
(`client/state/state.go:76-105`), a `state.json` that parses but whose `kem_key` is **absent or
empty** is from v0.5.x (which wrote `mlkem_seed`): nothing in it is valid for the new network.
The daemon then resets it exactly as `logout` does (`State.Reset`,
`client/state/state.go:128-134`: everything is dropped except `server`, `ca_file` and
`ssh_server_off`; fresh WireGuard, KEM and identity keys are generated), and **then also clears
`server`**. The result is a node that is not enrolled, with `ca_file` and `ssh_server_off`
kept; it is written on the next save. A replacement client taking over a state directory MUST
apply the same rule and MUST NOT try to use the v0.5.x keys, pinned key or map. A `kem_key` that
is present but not a valid 130-byte sx1 key is not reset on load; the tunnel then fails to start
(the error comes from loading the key, 06 §2.4).

A replacement client taking over an enrolled v0.6.0-next node MUST read these fields with these
encodings. One that does not implement the KEM key cache MUST still tolerate a stored `netmap`
whose peers lack `mlkem_static_pubkey` (treat it as unusable for those peers and sync from
version 0, as the daemon does when a named key is missing: §12.1.2). New keys are generated only
on first start (no file), on `logout`, and by the reset above; re-enrollment never reuses key
material.

### 12.5.2 `relay` state directory (normative (data-compat))

Directory: `--state`/`$RELAY_STATE`, default `/var/lib/relay`, mode 0700. Every file is written
atomically: temporary `.<name>.<random>` (mode 0600), write, fsync, rename, fsync of the
directory. JSON is indented with **two spaces** and ends with `\n` (`relay/state/state.go:167-203`).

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
`identity.json` written by a v0.5.x relay holds an Ed25519 `coordinator_key` and a root from the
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
| `journal` | 0600 | Current segment of the journal tables (audit log, SSH issuance log), framed like the log; rotated at 16 MiB (`master/store/journal.go:20-45`; 13). |
| `journal.NNNNNN` | 0600 | Rotated journal segments (six-digit, growing numbers). The newest 16 are kept, and older ones too while their newest record is less than 30 days old, up to 64 segments in all; when that cap deletes a segment younger than 30 days, the store's health says so (13). `journal.000000` holds audit rows moved out of an older snapshot on first open. |
| `.tmp-*` | | Interrupted atomic writes; deleted at open. |
| `control.sock` | 0600 | Host-command socket while `serve` runs (§12.3.6). |
| `node-addrs.json` | 0600 | **New.** The client addresses nodes connected from (public addresses and node ids), so that the pending-connection reserve for node addresses survives a restart (§12.3.3); JSON array, written through `.node-addrs.json.*` and a rename every minute and at shutdown; read at start (at most 4 MiB); nothing in it is trusted beyond that reserve (`master/cmd/master/nodeaddrs.go:19-74`). |
| `backups/` | 0700 | `master-<YYYYMMDDTHHMMSSZ>-seq<N>.ssbk`, 0600. |
| `releases/` | 0755/0644 | `<version>/manifest.json`, signatures, `<os>-<arch>/<name>`; `current` (version + `\n`) (10). |
| `acme/` | 0700 | `acme-account.key` (PKCS#8 PEM), `<control_host lowercased>.pem` (key PEM + chain PEM), 0600 (13 §13.8). |

KEK file: `$MASTER_KEK_FILE` (default `/etc/master/kek`), 64 hex characters + `\n`, mode 0400,
owned by the service user (13 §13.7). The host `.env` (`/etc/master/.env`, 13 §13.11) knows two
variables, `MASTER_KEK_FILE` and `MASTER_CLASSICAL_AUTH_SUNSET` (default `2027-06-30`)
(`master/hostenv/hostenv.go:18-25`); the v0.5.x names `HYPERSPACE_KEK_FILE` and
`HYPERSPACE_CLASSICAL_AUTH_SUNSET` are unknown variables (logged, not used).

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

`master/cmd/master/install.go:18-77`. `/etc/systemd/system/master.service` (ordered after, and
wanting, `time-sync.target`: the server judges sessions, certificates and leases by the clock and
checks it at start, §12.3.3):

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
ExecStart=/usr/local/bin/master serve -data /var/lib/master -env /etc/master/.env
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitCORE=0
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/master
ReadOnlyPaths=/etc/master

[Install]
WantedBy=multi-user.target
```

The reference deployment adds a drop-in `/etc/systemd/system/master.service.d/next.conf` that
replaces `ExecStart` with the same command plus `-withhold-from-old-clients`
(`deploy/next/install-master.sh:47-55`).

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

`relay/cmd/relay/install.go:29-94`. `/etc/systemd/system/relay.service`, with `<bin>` and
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
so the default 25 % applies, nor `RELAY_REFUSE_ANY_RELAY_TICKETS`):

```sh
# relay serve settings (docs/relay.md). Restart after editing:
#   systemctl restart relay
# Daily egress cap (1GB = 10^9 bytes; 0 refuses all relaying).
RELAY_DAILY_CAP=1GB
# The cap day's fixed UTC offset (the counter resets at 00:00 here).
RELAY_DAY_UTC_OFFSET=+09:00
RELAY_UDP=:41900
RELAY_TLS=:443
# Once no node older than v0.5.8 is left: deliver over UDP only to
# addresses a node has confirmed it receives at (older nodes can't, and
# would be served over their TLS connection only).
#RELAY_REQUIRE_BIND_CHECK=true
```

The reference deployment then sets `RELAY_DAILY_CAP` to its own value and appends
`RELAY_REQUIRE_BIND_CHECK=true` and `RELAY_REFUSE_ANY_RELAY_TICKETS=true`
(`deploy/next/install-relay.sh:28-38`): no client older than v0.5.8 exists in a v0.6.0-next
network.

### 12.6.5 `midway` unit (informative; new in v0.6.0-next)

`midway` has no `install` command. The reference deployment's host script
(`deploy/next/install-midway.sh:26-63`) creates the system group `midway` (before the daemon
starts, so the gate socket gets mode 0660 for it, §12.2.1), a system user `midway` in that group
with home `/var/lib/midway` (owner `midway`, mode 0700) and shell `/sbin/nologin`, runs
`subspace install`, installs `/usr/local/bin/midway` (0755), and writes
`/etc/systemd/system/midway.service`:

```ini
[Unit]
Description=midway (subspace inbound gate)
After=network-online.target subspace.service
Wants=network-online.target

[Service]
User=midway
Group=midway
ExecStart=/usr/local/bin/midway serve -data /var/lib/midway
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/midway
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

`midway serve` uses its default gate socket `/var/run/subspace-gate.sock` and state directory
`/var/lib/midway` (11). On a new host the script enrolls the daemon into the gate tranche
(`subspace up --server https://CONTROL_HOST --tranche gate --name NAME`) and midway starts once
that is approved. `deploy/zeropoint.service` in the tree is the older unit for the `zeropoint`
binary, which no longer exists (§12.7).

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
command `serve`, run with `--network host` so the relay sees real source addresses (add
`-e RELAY_REQUIRE_BIND_CHECK=true -e RELAY_REFUSE_ANY_RELAY_TICKETS=true` for a v0.6.0-next
network). A state volume made by an image with uid 990 must be chowned to the new uid first.

---

## 12.7 Docs vs code

The contract follows the code.

- docs/spec.md still names the coordinator `hyperspace` throughout (its commands, `hyperspace.conf`,
  `HYPERSPACE_KEK_FILE` and `/etc/hyperspace/kek` in §0, `./server`); the code at `fded081` is
  `master` with `MASTER_*` variables and `/etc/master` (§12.3, §12.5.3). docs/deploy-next.md
  describes the `master` deployment.
- docs/spec.md §0 says `.env` is re-read on `SIGHUP`. `master` installs no SIGHUP handler, so
  SIGHUP terminates the process (Go default) and systemd restarts it (`Restart=always`), which
  re-reads `.env` at startup.
- docs/spec.md describes exit nodes only as "advertised routes need admin approval and are
  scope-checked by owner"; the code has `master node exit NODE USERS` (host shell, no approval
  step) and `subspace exit NAME` (§12.1.15, §12.3.6).
- docs/spec.md §5 lists client commands and flags the code does not have (`whoami`,
  `uninstall --trust`) and coordinator commands it does not have (§12.3.6 note).
- `deploy/zeropoint.service` still runs `/usr/local/bin/zeropoint … -socket
  /var/run/subspace-gate.sock` as user `zeropoint`; no such binary is built at `fded081`, and the
  daemon's default gate group is `midway` (§12.6.5).
- The `subspace daemon` flag help for `--gate-socket` still says "zeropoint's route fetch", and
  the comment on `Status.GuardError` still says the managed sshd is held back "On Linux"; the code
  holds it back on every OS (§12.2.5).

## 12.8 Open questions

- `relay enroll --fingerprint ""` counts as no fingerprint given, while `subspace up
  --fingerprint ""` is an error (§12.4.3). Whether the relay should match is open.
- `master init` is still not covered by the `.env`/KEK ownership checks that `serve` and
  in-process host commands make (§12.3.3).
- The macOS plist is not refreshed by `update` (§12.6.2), so plist changes reach existing
  installations only through a new `subspace install`.
- No host command changes an existing user's role: `user add -role` sets it at creation, and the
  role-change quorum rules in `master/identity/identity.go:183-238` (`CheckRoleChange`) are not
  called by any command at `fded081`. A host-shell `user add -role superadmin` needs no other
  superadmin's approval. How roles are changed on a running network is open (13).
- `subspace exit` accepts any caller on the CLI socket and the choice is node-wide: one member of
  the CLI group can turn the exit on or off for every user of the node (§12.2.4). Whether that is
  intended beyond "the node's users choose" is not documented.
- `node exit` refuses a node whose reported OS is set and not `linux`, but accepts a node with no
  reported OS, and does not check the node's datapath; an exit node on the kernel datapath reports
  `serving as an exit node: needs the userspace datapath` only in its own status (§12.1.15).
