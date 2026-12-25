# Testing

berm is tested at two levels: the Go unit and library tests that ship with each
package, and two real integration harnesses that drive the actual daemon image
against live containers, one over a real Docker socket and one against a nested
Podman host. This document records what is proven, what is compile-only, and what
is unproven, honestly.

## Coverage matrix

| Capability | Status | Where |
|---|---|---|
| Client mode, file + env + binary delivery on Docker | proven live | Docker harness |
| Volume mode + turnkey compose convergence on Docker | proven live | Docker harness |
| Hook mode end to end (createContainer, own mount ns, before PID 1) on Podman | proven live | nested-Podman harness |
| A link in the image cannot send a secret to the host | proven live, and L1 with a swap under way | nested-Podman harness, `internal/hook/hook_test.go` |
| A link in an app's volume cannot send its secret into another app's | proven live, and L1 with a swap under way | Docker harness, `internal/delivery/volume_test.go` |
| Client and volume modes on Podman | proven live | nested-Podman harness |
| Peer-auth isolation, adversarial, both runtimes | proven live | both harnesses |
| No-store / no-log / no-plaintext-on-disk, age key never in an app | proven live | both harnesses |
| Every validation failure path (skip and alert to the daemon log) | proven live | Docker harness |
| Rotation staleness (`berm stale` drift) | proven live | Docker harness |
| Runtime fault surfacing (Watch / List / Inspect) via the run seam | proven (L2, fault injection) | `internal/daemon/runtime_faults_test.go` |
| Socket trust models stay distinct (hook request refused on the client socket) | proven (L3 guard with negative fixture, and L2 via the run seam) | `internal/daemon/trustmodel_guard_test.go` |
| Hook delivery over the separate hook socket on Podman | proven live | nested-Podman harness |
| Volume name confined to the volume mount root (`berm.volume`, and the `berm-<service>` default) | proven (L1 parse, L2 start event and reconcile) | `internal/daemon/volumename_test.go` |
| Injection failures log and alert a class, never the error chain or sops stderr | proven (L1 backend exec, L2 fetch path) | `internal/daemon/errclass_test.go` |
| Rootless Podman, daemon + hook end to end | unproven | needs a real rootless Podman host |
| cgroup v1 peer-auth | compile-only (unit fixtures) | live proof is cgroup v2 |

Across the two harnesses the integration campaign found and fixed **five** real
bugs, three on the Docker path and two on the Podman hook path, each in code that
unit tests could not reach. They are detailed in the two "bugs found and fixed"
sections below.

## Unit and library tests

`go test ./...` (in `golang:1.26`, with `GOPRIVATE=github.com/tagwright/*`) runs
the per-package tests. The backend, delivery, wire, label, resolve, peerauth,
hookd, client, cli, and daemon packages carry table and round-trip tests. The
daemon dispatch tests that need real crypto (`internal/daemon`, via
`realOpener`) run for real where `sops` and `age-keygen` are on PATH and skip
cleanly where they are not, so `go test ./...` is green on a bare CI image and
exercises the true SOPS/age path on a developer box with the pinned tools.

The peerauth SO_PEERCRED gates are proven live and documented in
[EMPIRICAL.md](EMPIRICAL.md).

## Level 2 wiring: the run seam and runtime fault injection

The daemon is driven through one production entrypoint, the `daemon.Run(ctx,
Config)` seam. `cmd/berm` wraps it in a handful of lines (load config, select the
runtime, build the opener and the sink, then call `Run`), and the wiring tests
drive that same `Run` with the shared `core/runtime/runtimetest` fake in place of
a live socket. berm's `daemon.Config` is that seam's injected dependency set: it
carries the runtime, the delivery opener (the backend-exec), the beacon sink (the
notifier), and the clock, so main and the tests exercise the same wired path
rather than a hand-rolled double. This replaced berm's former per-package
`fakeRuntime` copy with the one canonical suite fake.

The fake's value over a happy-path double is its per-operation fault knob, and
the wiring tests use it to prove every runtime touch point the daemon relies on
SURFACES a fault rather than swallowing it. All are in
`internal/daemon/runtime_faults_test.go`:

- `TestWatchOnce_RuntimeWatchErrorSurfaces`, `TestReconcileVolumes_ListErrorSurfaces`,
  and `TestHandleStart_InspectErrorSurfaces` inject a Watch, List, or Inspect
  fault at the touch-point method and assert it is logged, never dropped. They
  dereference only the runtime and the logger, so they run everywhere with no
  sops or age on PATH.
- `TestRun_WatchFaultSurfacesEndToEnd`, `TestRun_ReconcileListFaultSurfacesEndToEnd`,
  and `TestRun_StartEventInspectFaultSurfacesEndToEnd` inject the same three
  faults through the real `Run` entrypoint end to end. Each asserts the fault
  surfaces in the running daemon and that the daemon stays alive and shuts down
  cleanly. The Inspect case additionally asserts the daemon does NOT push to a
  container it could not identify (no injection, no alert), the no-silent-partial-
  delivery guarantee.

Status: **proven** (Level 2, in `go test ./...`, no external tools). These lock
in berm's resilient log-and-continue contract for a runtime blip: the
watch reconnects, the reconcile retries next tick, and a start whose inspect
fails is skipped, none of them silently. A mutation that makes any of these three
paths swallow its fault turns the matching test red.

## Level 3 guard: the two socket trust models stay distinct

The client socket is shared with app containers and serves only the fetch
request, whose identity comes from `SO_PEERCRED`. The hook socket is reached only
by the host-side hook and serves only the hook request, whose identity is
presented. A hook request on the client socket would let any app on the shared
socket name another service and receive its secrets, so the daemon refuses a
request on the wrong socket from the frame header alone. All in
`internal/daemon/trustmodel_guard_test.go`:

- `TestGuardSocketTrustModelsStayDistinct` runs the guard on the daemon as built.
  The guard first proves the fixture can be served (a fetch on the client socket
  returns the peer's own secret, and the attacker's exact hook frame returns the
  victim's secret when it arrives on the hook socket), then asserts that the same
  hook frame on the client socket and a fetch on the hook socket each get the
  socket-policy refusal and open no source.
- `TestGuardSocketTrustModelsStayDistinct_NegativeFixture` wires the old
  single-socket dispatch back in (every socket serves every request type) and
  asserts the guard reports both breaches, so removing the refusal turns the
  guard red.
- `TestRun_HookSocketServesOnlyHookFrames` and
  `TestRun_NoHookSocketRefusesEveryHookFrame` drive the real `Run` entrypoint with
  and without `HookSocketPath`, so the production wiring binds each socket with
  its role.
- `TestPolicyRefusalDrainsTheRequest` covers a peer that writes its whole frame
  before reading, as `berm-hook` does: it reads the refusal reason rather than
  failing on a broken pipe.

Status: **proven** (in `go test ./...`, no sops, age or socket needed). The
nested-Podman harness starts the daemon with `--hook-socket` and binds
`/run/berm-hook` for the hook. That change has not been re-run live yet, so the
live hook proof in the nested-Podman section below predates the socket split.

## Integration harness (Docker path)

`test/integration/run.sh` is the real integration harness. It builds the berm
image, generates a fresh age key and real sops-encrypted fixture sources
(dotenv and binary), provisions the age key into the daemon only, runs the
daemon as a `berm-itest-*` container (`pid: host`, docker socket read-only,
`network_mode: none`, ciphertext and key read-only, a private socket volume),
and drives live app containers against it. Every object it creates is prefixed
`berm-itest-` and torn down in a trap that runs even on failure; the run ends
with a leak check over containers, volumes, and networks. There is no host Go
toolchain requirement: all Go builds run in `golang:1.26`.

Run it (needs a live Docker socket, host `sops`, and one-time network egress to
pull base images and build a static `age-keygen`). The berm it starts sees every
container on that Docker, and a berm that is there already sees the harness's, so use
a Docker without other berm containers:

```
bash test/integration/run.sh
```

It prints a PASS/FAIL line per assertion and a final tally, exiting nonzero if
any assertion failed. The most recent full run passed every one, with no leaks.

### Coverage: PROVEN (live, against real containers)

Client mode (the Docker primary):

- A file secret lands on tmpfs at the resolved path, byte-exact to the known
  plaintext, with the numeric owner and octal mode from the labels.
- The non-secret `<KEY>_FILE` pointer env var is set to the tmpfs path.
- An env-delivered secret (with `berm.env.acknowledge`) is present in the app
  process `/proc/1/environ` and ABSENT from `docker inspect`.
- A binary whole-payload delivery is byte-exact on tmpfs.
- Every app has the folder with berm's socket mounted read-only. It gets its secrets
  and can't write in the folder.
- With the shipped file as it was before, writable for the app, the app is served,
  `berm healthz` exits 0 with a note that names that container and not berm's own, and
  the log says it once.
- berm does not start, and says why, when its own mount of the folder is read-only or
  when a folder with something in it is where the socket goes. It starts when a link is
  there.

Volume mode:

- A tmpfs-backed named volume shared daemon/app: the waiter blocks while the
  manifest is absent, the daemon populates the volume, the waiter then unblocks,
  and the app reads its file secret byte-exact from the volume, on tmpfs.
- The shipped turnkey volume compose CONVERGES (regression for the deadlock
  bug below): `docker compose up -d` returns, the manifest waiter exits 0, and
  the gated app starts and reads its secret.

- An app that turns a folder in its volume into a link gets nothing written through
  it. Tried with a link to another app's volume, and with one to a container without
  berm by way of `/proc/PID/root`. `berm healthz` names the app, and with the link
  gone it is served again.

Health:

- The shipped client and volume compose files, with only the images swapped:
  Docker calls berm healthy from the healthcheck in the file, and the app has its
  secret. With the key file moved away `berm healthz` exits 1 and says
  `berm's key is missing` with its path, and with the key back it is healthy
  within six seconds.

Security spine:

- Adversarial peer-auth isolation: container A receives only its own secret and
  never B's, and vice versa. An ungranted cross-service read is refused
  fail-closed (the client exits nonzero, no value delivered), the daemon
  classifies it `ungranted_ref`, it stays sticky in the scheduled digest, and
  the rest of the fleet is still served. A granted cross-service read succeeds.
- No-store / no-log / no-plaintext-on-disk: after a full injection cycle, every
  known plaintext value is absent from the daemon logs, the persisted ledger,
  and the daemon's writable layer; the age key is absent from every app
  container; and the delivered secret sits on tmpfs (statfs). Evidence below.

Failure paths (each a validation error that skips the one container and alerts
to the daemon's log, never a silent empty delivery, never a fleet-wide break. A
failed volume delivery also turns `berm healthz` unhealthy while it stands):

- env without `berm.env.acknowledge` -> `env_no_acknowledge` (sticky).
- env under the volume mechanism -> `env_wrong_mechanism`.
- unknown berm suffix -> `unknown_suffix`.
- cross-prefix conflict (different values) -> `cross_prefix_conflict`.
- missing source -> `missing_source` (sticky).
- bare-source ref against a dotenv source -> `wrong_ref_shape`.
- source/KEY ref against a binary source -> `wrong_ref_shape`.
- Client timeout: a client-mode container that never runs berm-client triggers
  a client-fetch-timeout alert naming the container within BERM_CLIENT_TIMEOUT.

Rotation:

- Staleness: after injection, re-encrypting a source's ciphertext makes
  `berm stale` report the container as drifted (ciphertext-hash comparison) with
  no value exposed.

### Coverage: COMPILE-ONLY / UNPROVEN (Docker harness)

- cgroup v1 is covered by peerauth unit fixtures only; the live Docker proof is
  Docker 29 / cgroup v2 / systemd (see EMPIRICAL.md). The live Podman topologies
  are covered by the nested-podman harness below.

## Integration harness (nested-Podman path)

`test/integration/run-podman.sh` is the second integration harness, the FIRST
live exercise of the Podman runtime, the OCI pre-start HOOK delivery, and the
container-mount-namespace write. Mirroring how ballast proved Podman, it stands
up a throwaway rootful Podman by running `quay.io/podman/stable` (`--privileged`,
for Podman's own nested runtime), loads the berm image into it, installs
`berm-hook` via Podman's `hooks_dir`, and runs the berm daemon (a Podman
container, `--pid host`), the OCI hook, and the app containers INSIDE that
Podman. Every object is prefixed `berm-itest-*` and torn down on exit, with a
final leak check. Run it (needs a live Docker socket, host `sops`, and network
egress to pull `quay.io/podman/stable`, `docker.io/library/busybox` and
`docker.io/library/postgres`, install `podman-compose`, and build a static
`age-keygen`):

```
bash test/integration/run-podman.sh
```

It runs on two Podman images, 5.8.4 with crun 1.28 and 6.2.1 with crun 1.32, since
crun changed the pid it hands a `createContainer` hook in 1.31. Set `PODMAN_IMAGES`
to run it on others. Verified live on both, cgroup v2, every assertion passing.

### Coverage: PROVEN (live, against a real Podman socket and crun-created containers)

Hook mode (the Podman primary), end to end:

- The `berm-hook` OCI hook, installed via `hooks_dir`, fires at the
  `createContainer` stage for a `berm.enable`-annotated container, connects to
  the daemon over the hook-request protocol, and writes the file secret into the
  container's OWN mount namespace, on tmpfs, BEFORE PID 1 (PID 1's first
  instruction already sees the file), byte-exact to the known plaintext, with the
  numeric owner (uid 1000) and mode (0440). The manifest lands on the tmpfs too.
- An image whose `/var/run` links to `/run` gets the secret it asked for under
  `/var/run/app` inside the container, and nothing of it is in memory on the host
  (`/run`, `/dev/shm`, `/tmp`, searched by content and by name). Without the link
  handling the secret lands in the host's `/run`.
- The age key never reaches the app container, and the secret plaintext exists
  ONLY on the tmpfs, never in the app's persistent rootfs (`podman export`).
- Files only: an env declaration under hook mode is refused end to end (the
  resolver + the hook handler refuse env), which fails that one container's start
  loudly (`env_wrong_mechanism`, no silent empty delivery), while the rest of the
  fleet is still served (a fresh files-only hook container still works).

Podman runtime for the other modes:

- An app that has the folder with berm's socket writable is named in a note of
  `berm healthz`, which exits 0. One that has it read-only is served and not named.
- Client mode works under Podman: the daemon selects the Podman runtime
  (`BERM_RUNTIME=podman`), peer-authenticates the caller through the libpod
  cgroup topology (`0::/libpod_parent/libpod-<id>`, exercising peerauth's cgroup
  parsing for real), and delivers the file secret byte-exact on tmpfs.
- Volume mode works under Podman: the daemon watches the live Podman event
  stream, populates the shared tmpfs named volume on the start event, the
  manifest appears as the ready signal, and the app reads its secret byte-exact.
- The shipped example: `podman-compose up -d` on the shipped `podman-compose.yml`,
  with only berm's image swapped, starts its postgres on the secret the hook wrote.
  `berm healthz` is healthy then, names a missing key and recovers when it is back.
  With a wrong key it names the app once the app has asked, and is healthy again
  when the key is right and the app was started again. The same holds for a file that
  has no `BERM_RUNTIME` and whose healthcheck names the heartbeat path of earlier
  releases. Podman runs a healthcheck on a systemd timer, which the nested host
  lacks, so the harness runs the one in the file by hand.
- A wrong key in client mode: the app's fetch fails as it starts, `berm healthz`
  names the app and goes on doing so after its start event, and is healthy when the
  key is right and the app was started again.
- Compose/pod service identity: a hook-mode container with no `berm.name`,
  identified only by a `com.docker.compose.service` annotation, resolves to the
  matching source.

### Coverage: rootless-Podman observations (the architecture's flagged item)

Rootless Podman is exercised best-effort and reported honestly, not asserted
green:

- OBSERVED: the `createContainer` hook FIRES under rootless Podman (it runs as
  uid 0 inside the container user namespace), and the rootless OCI state carries
  the container rootfs path, so berm-hook's createContainer write path applies
  unchanged rootless.
- UNPROVEN (full rootless `berm-hook` -> daemon end to end): the harness daemon
  binds a ROOT-OWNED socket at `/run/berm/berm.sock`, which a rootless hook
  (running as the unprivileged user) cannot connect to. A real rootless deploy
  runs the daemon rootless too, with a user-owned socket. Standing up a fully
  rootless daemon + age-key chain was out of scope for this harness; the rootful
  hook path is fully proven above.

### Bug found and fixed by the nested-Podman pass

The integration streak held: this pass found two real bugs in the hook path,
both in code that unit tests and the Docker harness could not reach.

1. Wrong hook stage and write path. The hook shipped at the `createRuntime` stage
   and wrote via `setns` into `/run/berm` as `/`. Verified live: at
   `createRuntime` the hook fires host-side BEFORE the container mounts exist, so
   the tmpfs the secret must land on is not present and the write cannot reach it.
   Fixed to the `createContainer` stage (the architecture's intended stage), which
   runs the hook inside the container's own mount namespace after the mounts are
   set up but before `pivot_root`, and to write the bundle under the container
   rootfs path the OCI state carries (`WriteFilesUnderRoot`, no setns).
2. Inspect-during-createContainer deadlock. The daemon resolved a hook request by
   inspecting the container over the runtime API. The pre-start hook fires while
   Podman holds the container-creation lock, so the daemon's Inspect of that same
   container deadlocked against the create the hook was blocking (hook timed out,
   container start failed). Fixed by having the hook PRESENT the container's OCI
   annotations (its `berm.*` config, which the runtime hands the hook in the OCI
   state) in the hook request, so the daemon resolves from them without any
   runtime inspect. The daemon still validates the presented config against
   `berm.yml` (files-only, service scoping, owner-plus-grant). Consequence: in
   hook mode the `berm.*` config is set as OCI ANNOTATIONS (not labels), which is
   also what the hook `when` trigger already needs.

## Bugs found and fixed by the Docker integration pass

Every integration pass in this suite has found at least one real bug. The Docker
pass found three (the nested-Podman pass found two more, above, for five across
the campaign), all in paths unit tests could not reach:

1. Empty BERM_SOCKET produced the unparseable Engine API host `unix://`. With no
   BERM_SOCKET set (as the shipped deploy examples run), the core adapter built
   `client.WithHost("unix://" + "")`, so the daemon connected to nothing,
   authenticated no caller (every fetch refused "unauthenticated"), and watched
   no container. Fixed in `SelectRuntime` by falling back to the conventional
   socket path. Regression: `TestSocketOrDefaultNeverEmpty`.
2. Volume-mode turnkey deploy deadlocked. The daemon populated a volume only on
   the app's START event, but the shipped topology gates the app's start on a
   waiter that blocks on the manifest, so the start never fired and
   `docker compose up` hung forever. Fixed by a reconcile pass that populates a
   volume-mode container that has been CREATED but not started (compose creates
   it up front, which core's `List` returns). Regression:
   `TestReconcilePopulatesCreatedButNotStartedVolumeContainer` and the
   `volume-compose` phase in the harness.
3. The shipped `deploy/volume/docker-compose.yml` mounted the app volume
   daemon-side at `/run/berm-volumes/example-app`, but the daemon writes to
   `<DefaultVolumeMountRoot>/<berm.volume>` = `/run/berm/volumes/berm-example-app`.
   The mismatch left the app unpopulated even after fix 2. Fixed the mount path.

## No-store / no-log / no-plaintext-on-disk evidence

The harness's `phase_no_leak` captures this directly. For every known plaintext
value it runs, and asserts zero matches:

```
# daemon logs carry no secret value
docker logs berm-itest-daemon | grep -a -c -- "<value>"          -> 0  (for every value)

# the persisted ledger holds ciphertext hashes and names only, no value
docker run --rm -v berm-itest-state:/s <img> cat /s/ledger.json | grep -a -c -- "<value>"  -> 0
# and it is a real, non-empty ledger:
... | grep -a -c cipher_hash                                     -> > 0

# the daemon's writable layer (docker export excludes the read-only key and
# ciphertext mounts, so this is the container's own filesystem)
docker export berm-itest-daemon | grep -a -c -- "<value>"        -> 0  (for every value)

# the age secret key never appears inside any app container
docker export berm-itest-svca   | grep -a -c 'AGE-SECRET-KEY'    -> 0
docker export berm-itest-svcenv | grep -a -c 'AGE-SECRET-KEY'    -> 0

# the delivered secret sits ONLY on tmpfs
docker exec berm-itest-svca probe statfs /run/berm               -> tmpfs
```

In the most recent run every value grep returned 0 across the daemon log, the
ledger, and the daemon writable layer; the age key returned 0 in every app
container; and every delivery path statfs'd to tmpfs. This is the published
trust argument's empirical basis and is safe for docs/SECURITY to cite.
