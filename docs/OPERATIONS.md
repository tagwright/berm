<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Operations

Deploying and running berm: the three delivery modes, rotating a secret, the CLI
workflows, and the environment globals. The runnable compose files this document
describes are in [../deploy](../deploy).

The daemon image is `ghcr.io/tagwright/berm:00.01.00b4`. The tag matches the
binary's `berm version`.

## What every deployment has in common

- **The age key lives only with the daemon.** It is mounted read-only into the
  berm service and into no app container. A compromised app never obtains the key,
  only its own declared secrets.
- **No daemon egress.** The daemon reads local ciphertext and a local key and
  never phones out, so the examples give it `network_mode: none`. The distroless
  image carries no shell and no network tooling. The runtime setting removes the
  route out. If you later wire beacon push telemetry to a local collector, swap
  `network_mode: none` for an internal (`internal: true`, gateway-less) network
  that reaches only that collector.
- **`pid: host` on the daemon** (client and hook modes). See below.
- **`berm.yml` is structure, not secrets**, so it is safe to commit. The examples
  reuse [../berm.example.yml](../berm.example.yml).
- **Secrets are ciphertext at rest.** The `*.sops.env` and `*.sops.bin` files
  under `BERM_SOURCES_ROOT` are age-encrypted and mounted read-only.

### Why `pid: host`

The daemon authenticates a caller by its socket peer credential and walks `/proc`
in the host PID namespace: `SO_PEERCRED` gives the caller's PID, then
`/proc/<pid>/cgroup` gives the container id, then the runtime gives its labels.
That walk resolves only in the host PID namespace. Without `pid: host` the kernel
reports the peer PID as `0` and the authenticator fails closed: it authenticates
nobody rather than guessing, which is the safe failure but means no secret is
delivered. This was proven live, both the success and the fail-closed, and is
recorded in [EMPIRICAL.md](EMPIRICAL.md). `--cgroupns=host` is **not** required:
under the default private cgroup namespace the peer's cgroup appears in a relative
`/../docker-<id>.scope` form that the parser handles, which keeps the daemon's own
cgroup isolation.

## Provisioning the age key with SOPS at deploy time

The daemon needs the plaintext age key file at the path `berm.yml` names (the
examples use `/run/berm/age/default.key`). Keep the key age-encrypted at rest and
decrypt it into place in your deploy step, the same way the rest of the suite
provisions a daemon's key:

```sh
mkdir -p ./secrets/age
sops -d age-default.key.sops > ./secrets/age/default.key
chmod 0400 ./secrets/age/default.key
```

Never commit the decrypted key. The examples mount `./secrets/age` read-only into
the daemon only. The repo `.gitignore` already excludes `*.key`. The daemon holds
only the path: `sops` reads the key file itself at decrypt time, from the
`SOPS_AGE_KEY_FILE` the backend sets in a minimal subprocess environment. The key
material never enters the berm process and is never passed on argv.

## The three modes

| Mode | Runtime primary | Consumer plumbing | Env-capable |
|---|---|---|---|
| `client` | Docker | `berm-client exec -- <app>` entrypoint, daemon socket shared to the app | yes (double-gated) |
| `hook` | Podman | OCI pre-start hook installed on the host | no |
| `volume` | both | tmpfs named volume plus a waiter service | no |

Env delivery is refused outright in hook and volume mode, because neither can
control the process environment. Env is client-mode only, and even there it needs
the second explicit `berm.env.acknowledge=true` per container.

### Client mode (Docker primary)

Full example: [../deploy/client](../deploy/client). The app's entrypoint is
wrapped as `berm-client exec -- <app>`. On start `berm-client` connects to the
daemon over the shared, peer-authenticated socket, receives only this container's
own declared secrets, delivers them to tmpfs, sets any acknowledged env, and execs
the real process. It is the only mode that can deliver env.

The daemon listens on a socket in a dedicated shared volume, kept separate from
the app's own `/run/berm` tmpfs where delivered files land. This client socket
serves fetch requests only, and it refuses a hook request, so an app on the
shared volume cannot present another container's config:

```yaml
  berm:
    image: ghcr.io/tagwright/berm:00.01.00b4
    command: ["daemon", "--config", "/etc/berm/berm.yml", "--socket", "/run/berm-sock/berm.sock"]
    pid: host
    network_mode: none
    read_only: true
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./berm.yml:/etc/berm/berm.yml:ro
      - ./secrets/sources:/var/lib/berm/sources:ro
      - ./secrets/age:/run/berm/age:ro
      - berm-sock:/run/berm-sock
      - berm-state:/var/lib/berm
    environment:
      BERM_SOURCES_ROOT: /var/lib/berm/sources
      BERM_DEFAULT_DELIVERY: client
    healthcheck:
      test: ["CMD", "berm", "healthz"]
      interval: 10s
      timeout: 5s
      retries: 3
      start_period: 15s
    restart: unless-stopped
```

The app image lifts `berm-client` out of the published image (a static binary, so
no download and no checksum) and wraps its entrypoint. It reaches the daemon
socket through the shared `berm-sock` volume, and `BERM_SOCK` tells the client
where it is:

```yaml
  example-app:
    build: ./app
    labels:
      berm.enable: "true"
      berm.delivery: "client"
      berm.file.pgpass.from: "POSTGRES_PASSWORD"
    environment:
      BERM_SOCK: /run/berm-sock/berm.sock
    volumes:
      - berm-sock:/run/berm-sock:ro
    tmpfs:
      - /run/berm
```

Mount that volume `:ro` in every app. An app only connects to the socket, which
works read-only on Docker and Podman. One that can write in the folder could answer
the other apps in berm's place, see [SECURITY.md](SECURITY.md). berm's own mount
stays writable. Mount the folder and not the socket itself: berm makes a new socket
each time it starts, and an app that holds the old one can't reach it.

Compose files from before 00.01.00b5 had this mount writable. They keep working. Add
`:ro` to that line in each app and run `docker compose up -d`, which recreates those
apps. Until then berm's log says once which containers still have the folder writable,
and `berm healthz` adds a line for each that starts with `berm: note:`. It stays
healthy. berm does not name a container that has a wider folder of the host, such as
all of Docker's volumes, or one that has only the socket itself.

Delivered secrets land on the app's own `/run/berm` tmpfs. A client-mode container
whose fetch never completes within `BERM_CLIENT_TIMEOUT` (default 30s) surfaces a
client-fetch-timeout alert naming the container, so a forgotten wrapper is an alert,
not a container hung forever.

### Hook mode (Podman primary)

Full example and install steps: [../deploy/hook](../deploy/hook). An OCI pre-start
hook writes each berm-enabled container's secret files into the container's own
mount namespace before PID 1. There is no client binary in the app image, no
entrypoint change, and no start race. Files only.

Install `berm-hook` on the host (lift it out of the published image), install the
hook definition, and make sure Podman scans the hooks directory:

```sh
id=$(sudo podman create ghcr.io/tagwright/berm:00.01.00b4)
sudo podman cp "$id":/usr/local/bin/berm-hook /usr/local/bin/berm-hook
sudo podman rm "$id"
sudo chmod 0755 /usr/local/bin/berm-hook

sudo install -D -m 0644 deploy/hook/hooks.d/berm-hook.json \
  /etc/containers/oci/hooks.d/berm-hook.json

sudo mkdir -p /etc/containers
printf '[engine]\nhooks_dir = ["/etc/containers/oci/hooks.d"]\n' \
  | sudo tee -a /etc/containers/containers.conf
```

Two corrections the integration campaign proved live, both reflected in the shipped
hook definition and worth understanding:

- **The stage is `createContainer`, not `createRuntime`.** The hook definition
  ships `"stages": ["createContainer"]`. At `createRuntime` the hook fires
  host-side before the container's mounts exist, so the tmpfs the secret must land
  on is not present. `createContainer` runs the hook inside the container's own
  mount namespace after the mounts are set up but before `pivot_root`, and
  `berm-hook` writes the files under the container rootfs the OCI state names. Every
  link in the image is resolved inside that rootfs, which needs Linux 5.6 or newer on
  the host. On an older kernel the hook says so and the container does not start.
- **The trigger is an OCI annotation, and the daemon resolves from presented
  annotations.** The `when.annotations` match fires the hook only for containers
  carrying the `berm.enable=true` OCI **annotation**. On current Podman a container
  label is not surfaced as an annotation, so a hook-mode container carries its
  whole `berm.*` config in **both** places: as annotations (the trigger, and what
  the daemon delivers from) and as labels (what `berm status`, `berm validate` and
  `berm healthz` see). With `berm.enable` alone as an annotation the hook fails and
  the container does not start. Set annotations with `--annotation KEY=VALUE`
  (`podman run`) or the compose `annotations:` block:

```yaml
  example-app:
    image: docker.io/library/postgres:16
    annotations:
      berm.enable: "true"
      berm.name: "example-app"
      berm.delivery: "hook"
      berm.file.pgpass.from: "POSTGRES_PASSWORD"
    labels:
      berm.enable: "true"
      berm.name: "example-app"
      berm.delivery: "hook"
      berm.file.pgpass.from: "POSTGRES_PASSWORD"
    environment:
      POSTGRES_PASSWORD_FILE: /run/berm/pgpass
    tmpfs:
      - /run/berm
```

The hook presents the container's own OCI annotations in its request, and the
daemon resolves the plan from those without inspecting the container over the
runtime API. It must, because the pre-start hook fires while the runtime holds the
container-creation lock, and a daemon Inspect of that same container would deadlock
against the create the hook is blocking (found live). The daemon still validates
the presented config against `berm.yml`: service scoping, ref shape, owner plus
grants, and files-only. Hook mode cannot set an env var, so point the app at the
file explicitly with the `_FILE` env var (the auto-set pointer is an env var and so
is unavailable in hook mode).

The daemon serves hook requests only on a separate hook socket, which it opens
when started with `--hook-socket` and binds to the host `/run/berm-hook`, so the
host-side hook reaches it at `berm-hook`'s default `/run/berm-hook/berm-hook.sock`.
The client socket refuses a hook request. Keep `/run/berm-hook` host-only: the
hook request presents a container's config rather than proving it, so anything
that can reach the hook socket can ask for any hook-mode container's secrets.
Never mount it into an app, and never place it in a directory or volume an app
shares. A daemon started without `--hook-socket` serves no hook request at all,
which is right for a client-mode or volume-mode deploy.

### Volume mode (both runtimes, no image change)

Full example: [../deploy/volume](../deploy/volume). The daemon populates a
tmpfs-backed **named** volume (a bare tmpfs mount is not shareable between
containers) shared with the app. A waiter service blocks on the atomic appearance
of the delivered manifest, and the app `depends_on` the waiter's clean completion,
which closes the container-start race.

Two things the integration campaign corrected here:

- **The daemon-side mount path must be `/run/berm/volumes/<berm.volume>`.** The
  daemon writes each volume-mode secret to `<DefaultVolumeMountRoot>/<berm.volume>`
  = `/run/berm/volumes/<berm.volume>`, so the daemon-side mount of the app's volume
  must be exactly that path. A mismatch leaves the app unpopulated and the waiter
  blocked forever.
- **The daemon reconciles created-but-not-started containers.** Compose creates the
  app up front and gates its start on the waiter, so the daemon populates a
  volume-mode container that has been created but not yet started, rather than
  waiting for a start event that the waiter is blocking. Without this the shipped
  turnkey compose deadlocked.

The named volume must be tmpfs-backed (`driver_opts: {type: tmpfs, device:
tmpfs}`) so a secret never lands on persistent disk. The daemon refuses a
non-tmpfs target. The waiter can be a tiny busybox polling for the manifest: the
manifest carries names, paths, and ciphertext hashes, never a value, so polling
for it leaks nothing.

## Rotation: recreate to pick up a new secret

There is no live-reload in v1. A persistent in-container agent is deliberately not
built, and live-reload would collide with hard rules like never restarting certain
databases. Rotation follows the recreate-to-pick-up-new-secrets discipline the
rest of the homelab already uses:

1. Edit and re-encrypt the source (`sops <source>.sops.env`, or `sops -e -i` on a
   fresh plaintext file).
2. Recreate the affected container so its secret is re-injected at start:
   - Docker: `docker compose up -d --no-deps <service>`.
   - Podman: recreate the container (`podman-compose up -d`, or recreate the
     unit/quadlet).

To know **what** is stale, the daemon records a ciphertext hash per injection
(nothing secret) and `berm stale` reports which containers hold a source that
changed since their last injection. You recreate on your own schedule, with full
knowledge of what is stale.

## The CLI

All read-only companion commands operate on names, paths, hashes, and structure
only. None decrypts a secret or prints a value. Each takes `--config`
(default `/etc/berm/berm.yml`). `status` and `stale` also take `--ledger`
(default `/var/lib/berm/ledger.json`).

- **`berm validate`** dry-runs the manifest with no injection and no decryption. It
  enumerates every berm-enabled container, resolves each against `berm.yml` the way
  the daemon would, prints what would be delivered (source, key or whole payload,
  target, mechanism, owner, mode) and every validation error with its class, and
  exits nonzero when any container fails. That nonzero exit makes it a pre-deploy CI
  gate.
- **`berm status`** prints a table of every enabled container's injection state:
  service, resolved mechanism, delivery targets, whether the ledger records an
  injection, whether a source has drifted since, and any standing validation error.
  Below the table it surfaces two things prominently so they cannot scroll away: the
  one-time env-exposure warning for every container that delivers env, and every
  sticky secrets-affecting error, held until fixed.
- **`berm stale`** reports which containers hold a source that changed since their
  last injection, and which recreate command to run. It is standalone: it reads the
  persisted ledger and compares each recorded ciphertext hash to the source on disk
  now, without needing the daemon running. A source deleted since injection surfaces
  as loudly as a changed one.
- **`berm suggest <service>`** is the migration on-ramp. Given a service and its
  existing hand-rolled sops-encrypted file, it reads only the cleartext key names
  (sops keeps dotenv keys in cleartext and encrypts only values as `ENC[...]`) and
  prints ready-to-paste berm labels and the matching `berm.yml` sources stanza. File
  delivery is led with. The env-shaped alternative is emitted commented-out and
  annotated as the exposed path. It proposes, you commit: nothing is auto-written. It
  never runs `sops -d`, never decrypts, and never prints a value. The source file
  comes from `--file`, else the `berm.yml` source entry, else the convention
  `<BERM_SOURCES_ROOT>/<service>.sops.env`. The format comes from `--format`, else
  `berm.yml`, else the file extension.
- **`berm healthz`** is the health check, and the one command here that is not
  read-only reporting. It reads what the running daemon last published and exits 1
  when berm's key is missing, when berm can't see the containers or is stuck, or
  when berm could not deliver a container's secrets. It says which. What went wrong
  in the container itself it can't see. It takes `--heartbeat`
  (default `/dev/shm/berm-health/heartbeat`) and `--stale-after` (default `6s`,
  three reconcile intervals). It opens no socket, loads no config, touches no key,
  and decrypts nothing, so like the rest it can never surface a value. See the next
  section.
- **`berm version`** prints the build version.

## Liveness and health checks

`berm status` answers from the on-disk ledger and the runtime listing. Neither
consults the daemon's own reconcile goroutine, so a daemon whose reconcile loop
has hung while its process lives on would still let `status` list containers and
report them healthy. A false liveness signal is worse than none, so the daemon
carries a separate heartbeat that proves the reconcile loop itself is running.

**The heartbeat.** The reconcile loop writes a timestamp to
`/dev/shm/berm-health/heartbeat` after every pass (the reconcile interval is 2s
by default). The write only happens once a pass completes and could list the
containers, so the timestamp advances only while the reconcile goroutine is
actually running and the runtime answers. A pass that hangs (a wedged runtime
socket, say) never reaches the write, so the heartbeat goes stale even though the
process is still alive. The heartbeat holds a timestamp and nothing else. It is
not a secret, so it lives well away from the socket, the age key, and any shared
volume. `/dev/shm` is memory that Docker and Podman give every container, and it
is writable under `read_only: true` too, so it needs no mount of its own. (Up to
00.01.00b4 the heartbeat was in `/run/berm-health`, which needed a tmpfs mount. A
file that still has that mount works, also when its healthcheck names
`--heartbeat /run/berm-health/heartbeat`. You can take both out.)

berm wants an ipc namespace of its own, which it has unless you say otherwise.
With `ipc: host`, `/dev/shm` is the host's, and two berms that share one overwrite
each other's report, so one that is stuck can read healthy.

**The probe.** `berm healthz` exits 0 only when the heartbeat is fresh (younger
than `--stale-after`, three reconcile intervals by default) and no fault stands.
Anything else exits 1. Because the daemon image is distroless and carries no
shell, the healthcheck command must be the berm binary itself, which is exactly
what `healthz` is for. What it can say, each line starting with
`berm: unhealthy:`:

| It says | What it means |
|---|---|
| `berm's key is missing: PATH` | An age key that a container on this host needs, or the only one berm has, is not at the path `berm.yml` gives. A note follows the path if a folder or an empty file is there. |
| `berm can't read its key: PATH: REASON` | The key file is there and berm may not open it. Look at its owner and mode. |
| `berm.yml gives no path for the age key "NAME", which a source uses` | A source names a key that `age_keys` does not list. |
| `berm can't see your containers.` and the runtime's own error | The socket is not mounted, `BERM_RUNTIME` names the other runtime, or the runtime is down. |
| `N standing error(s), berm cannot deliver secrets to:` | One line per container follows, with its service and failure class. A line that ends in `start the container again` stands until you do. |
| `heartbeat at PATH is AGE old` or `ahead of the clock` | berm is stuck. Restart it. |
| `no heartbeat at PATH` | berm has not finished its first pass, or it can't write there. |

The key is checked on every pass, in every delivery mode, whether or not an app
has asked for a secret. berm looks whether the file is there and may be opened,
and does not read it. When the key is back, `healthz` is healthy again within a
few seconds, and in volume mode the delivery that failed for want of it is retried
at once. In client and hook mode a container that asked in the meantime is listed
until you start it again.

A key that is there but wrong can't be told from the right one without a decrypt,
so `healthz` shows it as `class=decrypt_failed` once a container has asked for a
secret, or in volume mode once berm has tried to fill a volume.

One `berm.yml` can serve several hosts that each hold only their own key. So a key
whose sources no container on this host uses, running or stopped, is no fault while
berm has another that works. `healthz` then stays healthy and adds a line that
starts with `berm: note:`. A key that no source uses is not checked at all. The other
note is about a container that can write in the folder with berm's socket, see
[Client mode](#client-mode-docker-primary).

**Failed deliveries and where they alert.** A volume delivery that fails (a
decrypt error, a missing key or source, a refused target) is alerted and logged
once, then left alone until its source or its key file changes, the container
restarts, or five minutes pass, so a standing failure does not repeat every
reconcile tick. In client and hook mode the container asks, so a request that
fails is alerted each time and berm has nothing to retry. It stands until the
container's next good request. A request that berm refuses (a source the service may
not read, a bad label) is no failed delivery and adds nothing here. When the
container's labels hold such an error, berm finds it in the listing and lists it.

`healthz` knows berm's own half only. A container can be without its secrets while
`healthz` is healthy, for example when:

- the hook or `berm-client` got the secret and could not write it, because there is no
  tmpfs at the path or, for the hook, the kernel is too old. Podman prints the hook's
  error and the container does not start. The client's error is in the container's
  own log.
- a client-mode container never runs `berm-client`. berm's log says
  `client fetch timeout`.
- berm can't tell which container is asking, as when `pid: host` is missing in client
  mode. Its log says `peer authentication failed`.
- berm was restarted after a request failed. It forgets that request.

The daemon's alerts go to its own log, not to a paging channel, so on its own a
failed delivery would leave the daemon looking healthy. To make it visible, the
daemon publishes each standing failure (container, service and failure class,
never a value) beside the heartbeat, and `berm healthz` exits nonzero and lists
them while any stand. A container healthcheck on the daemon, and beacon's
`health_status` watch on it, then fires, and `healthz` is healthy again once the
delivery succeeds or the container is removed. No deploy file here gates an
app on the daemon being healthy, so an unhealthy report never blocks another
app's start. If you add such a `depends_on` condition, one container's bad
secret would hold that app back too.

**Wiring it into a deployment.** The three compose files in
[../deploy](../deploy) carry the healthcheck. A compose file written before they
did needs only this in the daemon service, and nothing else changed:

```yaml
    healthcheck:
      test: ["CMD", "berm", "healthz"]
      interval: 10s
      timeout: 5s
      retries: 3
      start_period: 15s
```

`start_period` covers the daemon's first reconcile pass, so a slow start is not
counted as unhealthy. Without the healthcheck you can still ask by hand:
`docker compose exec berm berm healthz`, or the same with `podman-compose`.

## Injection failure classes

A label or `berm.yml` mistake is a validation error with its own class (see
[LABELS.md](LABELS.md)). Any other failure while injecting a container, in the
backend, the runtime, or the write, is logged as `injection failed` with the
container, the service, and a `class`, and alerted with the same fields. The
error text itself is never logged or alerted, because a wrapped error chain is
not value-free by construction, and sops's stderr is not kept at all. The class
is one of `decrypt_failed` (sops exited nonzero: a wrong age key or recipient, a
corrupt file), `source_missing`, `unknown_age_key`, `malformed_plaintext`,
`no_such_key`, `wrong_format`, `env_unsupported`, `not_tmpfs` (the destination is
not tmpfs or ramfs), `kernel_too_old` (volume mode, a secret in a subfolder, a
kernel before Linux 5.6), `timeout`, `canceled`, `permission_denied`, `not_found`
(also a link in a volume that leads out of it), or `internal` for anything else. To see why sops refused a source, decrypt it by
hand with the same key, outside the daemon.

## Environment globals

The small surviving set of `BERM_*` env on the daemon container. They are env, not
committed `berm.yml` fields.

| Variable | Default | Meaning |
|---|---|---|
| `BERM_SOURCES_ROOT` | unset | Root under which relative `file:` paths in `berm.yml` resolve. |
| `BERM_DEFAULT_DELIVERY` | per runtime | Fleet default for `berm.delivery`, itself defaulting per runtime (Docker `client`, Podman `hook`). |
| `BERM_CLIENT_TIMEOUT` | `30s` | Client-mode fetch deadline, past which the container alerts. |
| `BERM_STALE_DIGEST` | off | Enable the scheduled rotation-drift digest. |
| `BERM_DIGEST_SCHEDULE` | `daily` | The digest cadence. |
| `BERM_RUNTIME` | `docker` | Which runtime to drive: `docker` or `podman`. Also decides the per-runtime default delivery when `BERM_DEFAULT_DELIVERY` is unset. When this and `BERM_SOCKET` are both unset and Podman's conventional socket is mounted but Docker's is not, berm drives Podman and logs one line saying so. That does not change the default delivery. |
| `BERM_SOCKET` | conventional path | The container-runtime socket the daemon talks to. When unset, the daemon falls back to the runtime's conventional socket (`/var/run/docker.sock` for Docker, `/run/podman/podman.sock` for Podman) rather than an empty one. |

The daemon's own listen socket (what the client and hook connect to) is separate:
it is set with the `daemon --socket` flag, default `/run/berm/berm.sock`. The
consumer binaries find it via `BERM_SOCK` (client) / `BERM_SOCK` (hook), or their
`--sock` flag, default `/run/berm/berm.sock`. Note the distinction: `BERM_SOCKET`
is the runtime socket the daemon reads. `BERM_SOCK` is where a consumer dials the
daemon.

The consumer binaries also read a few env vars for testing and tuning:
`BERM_CLIENT_TIMEOUT` / `BERM_HOOK_TIMEOUT` (fetch deadlines),
`BERM_MANIFEST_PATH` (the in-container manifest path, default `/run/berm/manifest`),
and `BERM_CLIENT_ALLOW_NONTMPFS=1` / `BERM_HOOK_ALLOW_NONTMPFS=1` to relax the
tmpfs-only destination rule (testing only, never in production).

The daemon does not create the deliberately-cut footguns: there is no global
default source (it would cross-wire secrets on a typo), no fleet-wide injection (a
shared value is a granted shared source each consumer still declares), no global
owner or mode override, and no global env-delivery default (env stays per-container
behind the acknowledgment gate).

## Releases

Images are published to `ghcr.io/tagwright/berm` when a `v*` tag is pushed. After
the first publish, flip the ghcr package's visibility to public once in the GitHub
package settings: a newly created package defaults to private regardless of what
the workflow pushes. The image tag is derived from the raw ref, not a semver
pattern, so the suite's zero-padded non-semver tag (`v00.01.00b1` publishing
`:00.01.00b1`) is not silently dropped in favor of only `:latest`, and it matches
the binary's `berm version`.
