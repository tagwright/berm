#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# berm integration harness (nested-Podman path, chunk 9b).
#
# This is the FIRST live exercise of the Podman runtime, the OCI pre-start HOOK
# delivery, and the container-mount-namespace write that earlier chunks unit
# tested but deferred proving here. It mirrors ballast's nested-podman pattern: a
# throwaway, self-contained rootful Podman is stood up by running
# quay.io/podman/stable (--privileged, for Podman's own nested runtime), and the
# berm daemon, the OCI hook, and the app containers all run INSIDE that Podman.
# There is no dependency on a Podman install on the host running this harness.
#
# Every phase runs on each image in PODMAN_IMAGES. The two differ where the hook is
# concerned: crun up to 1.30 hands a createContainer hook pid 0, and crun 1.31 the
# pid as the container sees it.
#
# It proves, live, against a real Podman socket and real crun-created containers:
#
#   1. HOOK mode end to end. The berm-hook OCI hook is installed via Podman's
#      hooks_dir, fires at the createContainer stage for a berm.enable-annotated
#      container, connects to the daemon over the hook-request protocol, and
#      writes the file secret into the container's OWN mount namespace, on tmpfs,
#      BEFORE PID 1, byte-exact to the known plaintext, with the numeric owner
#      and mode. The age key never reaches the app container.
#   2. Hook files-only. An env declaration under hook mode is refused end to end
#      (resolve + the hook handler refuse env), which fails that one container's
#      start loudly, while the rest of the fleet is still served.
#   3. Podman runtime for the other modes. The daemon selects the Podman runtime
#      (BERM_RUNTIME=podman), and CLIENT mode (peer-authed through the libpod
#      cgroup topology, exercising peerauth's cgroup parsing for real) and VOLUME
#      mode (the waiter/manifest ready-signal, populated off a live Podman start
#      event) both work under Podman.
#   4. Compose/pod identity. A container identified only by a compose SERVICE
#      label (no berm.name) resolves to the matching source under Podman.
#   5. The image cannot send a secret to the host. An image whose /var/run links to
#      /run, as Debian ships it, gets its secret inside the container and the host's
#      own /run stays clean.
#   6. The shipped example. deploy/hook/podman-compose.yml is started as it is, with
#      only berm's image swapped: its example app runs on its secret, and `berm
#      healthz` tells the truth with the key in place, moved away, put back and wrong.
#   7. Rootless observations. A best-effort rootless-Podman hook probe records
#      what does and does not hold without privilege (the architecture's flagged
#      rootless-hook item), documented honestly rather than asserted green.
#
# Every object this script creates is prefixed berm-itest- (Docker container,
# images, volumes; and every Podman object created inside the nested Podman) and
# torn down in a trap that runs on success, failure, or interrupt. There is no
# host Go toolchain requirement: all Go builds run in golang:1.26. Host sops is
# used only to ENCRYPT the throwaway fixtures; the daemon does all decryption. The
# nested Podman needs the network for podman-compose and the example app's image.
#
# Run:  bash test/integration/run-podman.sh [--keep]
#       PODMAN_IMAGES="quay.io/podman/stable:latest" bash test/integration/run-podman.sh
#   --keep   skip cleanup at the end (to debug a failure by hand)

set -uo pipefail

# --- paths and constants ---------------------------------------------------

ITEST="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$ITEST/../.." && pwd)"

# The first has crun 1.28, the second crun 1.31 or newer.
PODMAN_IMAGES="${PODMAN_IMAGES:-quay.io/podman/stable:v5.8.4 quay.io/podman/stable:v6.2.1}"
PODMAN_HOST=berm-itest-podman          # the podman-in-docker container
IMG=berm-itest-podimg:latest           # berm daemon image
APPIMG=berm-itest-podapp:latest        # app image (probe + berm-client on alpine)
DAEMON=berm-itest-daemon               # the daemon, a podman container inside PiD
GOCACHE_VOL=berm-itest-gocache
PODVOL=berm-itest-podvol               # tmpfs named volume for volume mode

SRC="$ITEST/sources-podman"            # generated ciphertext (gitignored)
KEYS="$ITEST/keys-podman"              # generated age key   (gitignored)
OUT="$ITEST/out-podman"                # built helper binaries (gitignored)

# Known plaintext values. The no-leak proof is that none of these appears where
# it must not (a daemon log, an app fs other than the tmpfs target).
V_FILEVAL="fileval-secret-HOOK-33333333"
V_SECRET_A="alpha-secret-CLIENT-11111111"
V_SECRET_V="victor-secret-VOLUME-55555555"
V_COMPOSE="compose-secret-IDENT-77777777"
V_ENVTOKEN="envtoken-secret-EEE-44444444"
V_SHIPPED="shipped-secret-GGG-88888888"

KEEP=0
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

PASS=0
FAIL=0
declare -a FAILED_NAMES=()

ON=""                                  # the Podman version the phases run on
pass() { PASS=$((PASS + 1)); printf 'PASS  [%s] %s\n' "$ON" "$1"; }
fail() { FAIL=$((FAIL + 1)); FAILED_NAMES+=("[$ON] $1"); printf 'FAIL  [%s] %s\n' "$ON" "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; }
info() { printf 'NOTE  %s\n' "$1"; }
assert_eq() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "expected [$2] got [$3]"; fi; }
assert_contains() { if printf '%s' "$2" | grep -qF -- "$3"; then pass "$1"; else fail "$1" "missing [$3]"; fi; }
assert_absent() { if printf '%s' "$2" | grep -qF -- "$3"; then fail "$1" "unexpectedly found [$3]"; else pass "$1"; fi; }
log() { printf '\n=== %s ===\n' "$1"; }

sha_of() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }

# ph runs a podman command inside the nested-Podman host (rootful).
ph() { docker exec "$PODMAN_HOST" podman "$@"; }
# dlogs returns the daemon container's logs (the daemon is a podman container).
dlogs() { docker exec "$PODMAN_HOST" podman logs "$DAEMON" 2>&1; }

# --- cleanup ---------------------------------------------------------------

cleanup() {
  if [ "$KEEP" -eq 1 ]; then
    log "SKIP CLEANUP (--keep)"
    printf 'remove by hand: docker rm -f %s ; docker rmi %s %s ; docker volume rm %s\n' \
      "$PODMAN_HOST" "$IMG" "$APPIMG" "$GOCACHE_VOL"
    return
  fi
  log "CLEANUP"
  # Everything created inside the nested Podman dies with the PiD container, so a
  # single docker rm -f reclaims the daemon, the hook, every app container, the
  # named volume, and the loaded images. Then the Docker-level objects.
  docker rm -f "$PODMAN_HOST" >/dev/null 2>&1 || true
  docker rmi -f "$APPIMG" >/dev/null 2>&1 || true
  if [ "${RM_IMG:-0}" = "1" ]; then docker rmi -f "$IMG" >/dev/null 2>&1 || true; fi
  docker volume rm -f "$GOCACHE_VOL" >/dev/null 2>&1 || true
  rm -rf "$SRC" "$KEYS" "$OUT" 2>/dev/null || true

  log "LEAK CHECK"
  local leaks
  leaks="$(docker ps -aq --filter "name=berm-itest-" 2>/dev/null)"
  leaks="$leaks$(docker volume ls -q --filter "name=berm-itest-" 2>/dev/null | grep -v "^$GOCACHE_VOL$" || true)"
  leaks="$leaks$(docker network ls -q --filter "name=berm-itest-" 2>/dev/null)"
  if [ -n "$leaks" ]; then
    printf 'LEAK: berm-itest-* objects survived cleanup:\n%s\n' "$leaks"
  else
    printf 'no berm-itest-* containers, volumes, or networks survived cleanup\n'
  fi
}
trap cleanup EXIT

# --- setup: build image, app image, helpers, fixtures ----------------------

setup_build() {
  log "SETUP: berm daemon image"
  if ! docker image inspect "$IMG" >/dev/null 2>&1; then
    docker build -t "$IMG" "$REPO" || { echo "berm image build failed"; exit 1; }
  fi
  echo "berm image: $(docker image inspect "$IMG" --format '{{.Id}}' | cut -c8-19)"

  rm -rf "$SRC" "$KEYS" "$OUT"; mkdir -p "$SRC" "$KEYS" "$OUT"

  log "SETUP: build probe + age-keygen (golang:1.26.12, no host Go)"
  docker volume create "$GOCACHE_VOL" >/dev/null 2>&1 || true
  docker run --rm \
    -v "$ITEST/tools/probe":/w -w /w \
    -v "$OUT":/out -v "$GOCACHE_VOL":/go \
    -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
    "golang:1.26.12" go build -o /out/probe . || { echo "probe build failed"; exit 1; }
  docker run --rm \
    -v "$OUT":/out -v "$GOCACHE_VOL":/go \
    -e CGO_ENABLED=0 -e GOBIN=/out -e GOFLAGS=-buildvcs=false \
    "golang:1.26.12" go install filippo.io/age/cmd/age-keygen@v1.2.1 \
    || { echo "age-keygen build failed"; exit 1; }
  [ -x "$OUT/probe" ] && [ -x "$OUT/age-keygen" ] || { echo "helpers missing"; exit 1; }

  log "SETUP: extract berm-client + berm-hook from the image"
  local cid; cid="$(docker create "$IMG")"
  docker cp "$cid":/usr/local/bin/berm-client "$OUT/berm-client" || { docker rm -f "$cid" >/dev/null; echo "berm-client extract failed"; exit 1; }
  docker cp "$cid":/usr/local/bin/berm-hook "$OUT/berm-hook"     || { docker rm -f "$cid" >/dev/null; echo "berm-hook extract failed"; exit 1; }
  docker rm -f "$cid" >/dev/null

  log "SETUP: app image (berm-client + probe on alpine)"
  cat > "$OUT/Dockerfile.app" <<'EOF'
FROM alpine:3.20
COPY berm-client /usr/local/bin/berm-client
COPY probe /usr/local/bin/probe
ENTRYPOINT []
EOF
  docker build -t "$APPIMG" -f "$OUT/Dockerfile.app" "$OUT" || { echo "app image build failed"; exit 1; }
}

setup_fixtures() {
  log "SETUP: age key + encrypted fixture sources"
  "$OUT/age-keygen" -o "$KEYS/default.key" 2>"$KEYS/.keygen.err" || { cat "$KEYS/.keygen.err"; echo "age-keygen failed"; exit 1; }
  RECIP="$(grep -oE 'age1[0-9a-z]+' "$KEYS/default.key" | head -1)"
  [ -n "$RECIP" ] || { echo "no age recipient parsed"; exit 1; }
  echo "age recipient: $RECIP"
  # A key that is there and opens nothing.
  "$OUT/age-keygen" -o "$KEYS/wrong.key" 2>/dev/null || { echo "age-keygen failed"; exit 1; }

  enc_dotenv() { # name  KEY=VAL[,KEY=VAL...]
    local name="$1"; shift
    local plain="$SRC/.$name.plain"; : > "$plain"
    local kv; for kv in "$@"; do printf '%s\n' "$kv" >> "$plain"; done
    sops --config /dev/null -e --age "$RECIP" --input-type dotenv --output-type dotenv "$plain" > "$SRC/$name.sops.env" \
      || { echo "sops encrypt $name failed"; exit 1; }
    rm -f "$plain"
  }
  enc_dotenv svcenv     "FILEVAL=$V_FILEVAL" "ENVTOKEN=$V_ENVTOKEN"
  enc_dotenv svca       "SECRET_A=$V_SECRET_A"
  enc_dotenv svcv       "SECRET_V=$V_SECRET_V"
  enc_dotenv svcompose  "COMPOSE_SECRET=$V_COMPOSE"
  enc_dotenv example-app "POSTGRES_PASSWORD=$V_SHIPPED"
}

# --- setup: stand up nested Podman, install hook, load images --------------

setup_podman() { # image
  log "SETUP: nested Podman ($PODMAN_HOST, $1)"
  docker rm -f "$PODMAN_HOST" >/dev/null 2>&1 || true
  # /run is a tmpfs, as on a real host. A secret that strays there passes the hook's
  # tmpfs check, so without it the phase on links in the image would prove nothing.
  docker run -d --name "$PODMAN_HOST" --privileged --tmpfs /run \
    "$1" sleep infinity >/dev/null || { echo "PiD start failed"; exit 1; }

  local i
  for i in $(seq 1 30); do docker exec "$PODMAN_HOST" podman version >/dev/null 2>&1 && break; sleep 1; done
  ON="podman $(ph version --format '{{.Server.Version}}')"
  echo "$ON  crun: $(docker exec "$PODMAN_HOST" crun --version 2>/dev/null | head -1)"

  log "SETUP: configure hooks_dir + install berm-hook + hook definition"
  # On current Podman the built-in hooks_dir default does not reliably include
  # /etc/containers/oci/hooks.d, so set it explicitly (documented in
  # deploy/hook/README.md).
  docker exec "$PODMAN_HOST" mkdir -p /etc/containers /etc/containers/oci/hooks.d /run/berm /run/berm-hook /run/podman /opt/berm
  # The image turns cgroups off in containers.conf, or since 6.2.1 in a drop-in, and
  # the daemon needs them for --pid host, so both are replaced. The log driver is
  # k8s-file so `podman logs` is readable in this nested env (the default journald
  # driver has no journal to read here). It goes in a drop-in, since from Podman 6
  # the vendor's own drop-in beats containers.conf. All of this is a harness-only
  # concern, not a berm requirement.
  docker exec "$PODMAN_HOST" bash -c 'mkdir -p /etc/containers/containers.conf.d && rm -f /etc/containers/containers.conf.d/*.conf
    printf "[engine]\nhooks_dir = [\"/etc/containers/oci/hooks.d\"]\n" > /etc/containers/containers.conf
    printf "[containers]\nlog_driver = \"k8s-file\"\n" > /etc/containers/containers.conf.d/99-berm-itest.conf'
  docker cp "$OUT/berm-hook" "$PODMAN_HOST":/usr/local/bin/berm-hook
  docker exec "$PODMAN_HOST" chmod 0755 /usr/local/bin/berm-hook
  # Ship the REAL hook definition from the repo (createContainer stage).
  docker cp "$REPO/deploy/hook/hooks.d/berm-hook.json" "$PODMAN_HOST":/etc/containers/oci/hooks.d/berm-hook.json
  echo "installed hook:"; docker exec "$PODMAN_HOST" cat /etc/containers/oci/hooks.d/berm-hook.json

  log "SETUP: load berm + app images into the nested Podman"
  docker save "$IMG"    | docker exec -i "$PODMAN_HOST" podman load >/dev/null || { echo "podman load berm failed"; exit 1; }
  docker save "$APPIMG" | docker exec -i "$PODMAN_HOST" podman load >/dev/null || { echo "podman load app failed"; exit 1; }

  log "SETUP: start the Podman compat API socket (the daemon's runtime socket)"
  docker exec -d "$PODMAN_HOST" podman system service --time=0 unix:///run/podman/podman.sock
  for i in $(seq 1 30); do
    if docker exec "$PODMAN_HOST" test -S /run/podman/podman.sock 2>/dev/null; then break; fi
    sleep 1
  done
  docker exec "$PODMAN_HOST" test -S /run/podman/podman.sock || { echo "podman compat socket never appeared"; docker exec "$PODMAN_HOST" ls -la /run/podman/ 2>&1; exit 1; }
  # Confirm it actually answers.
  docker exec "$PODMAN_HOST" podman --url unix:///run/podman/podman.sock version >/dev/null 2>&1 || { echo "podman compat socket not answering"; exit 1; }
  echo "podman compat socket up"

  log "SETUP: provision fixtures + volume, then start the berm daemon (podman container, pid host)"
  docker cp "$SRC" "$PODMAN_HOST":/opt/berm/sources
  docker cp "$KEYS" "$PODMAN_HOST":/opt/berm/age
  docker cp "$ITEST/berm-podman.yml" "$PODMAN_HOST":/opt/berm/berm.yml
  # The tmpfs named volume for volume mode, mounted into BOTH the daemon (to
  # write) and the app (to read), must exist before the daemon starts.
  ph volume create --opt type=tmpfs --opt device=tmpfs "$PODVOL" >/dev/null

  ph rm -f "$DAEMON" >/dev/null 2>&1 || true
  ph run -d --name "$DAEMON" \
    --pid host \
    -v /run/podman/podman.sock:/run/podman/podman.sock:ro \
    -v /run/berm:/run/berm \
    -v /run/berm-hook:/run/berm-hook \
    -v /opt/berm/sources:/var/lib/berm/sources:ro \
    -v /opt/berm/age:/run/berm/age:ro \
    -v /opt/berm/berm.yml:/etc/berm/berm.yml:ro \
    -v "$PODVOL":/run/berm/volumes/svcvvol \
    -e BERM_RUNTIME=podman \
    -e BERM_SOCKET=/run/podman/podman.sock \
    -e BERM_SOURCES_ROOT=/var/lib/berm/sources \
    "$IMG" daemon --config /etc/berm/berm.yml --socket /run/berm/berm.sock \
      --hook-socket /run/berm-hook/berm-hook.sock >/dev/null \
    || { echo "daemon start failed"; exit 1; }

  for i in $(seq 1 40); do dlogs | grep -q "berm daemon started" && break; sleep 0.3; done
  if ! dlogs | grep -q "berm daemon started"; then
    echo "daemon never reported started; logs:"; dlogs; exit 1
  fi
  echo "daemon up (runtime=podman):"; dlogs | grep -i "berm daemon started" | head -1
}

# ==========================================================================
# PHASE 1: HOOK mode end to end (the write into the mount namespace, live)
# ==========================================================================
phase_hook_happy() {
  log "HOOK: end-to-end file injection into the container's own mount ns before PID 1"
  local NAME=berm-itest-hookapp
  ph rm -f "$NAME" >/dev/null 2>&1 || true
  # In hook mode the whole berm.* config is set as OCI ANNOTATIONS: the trusted
  # hook reads them from the OCI state it is handed and presents them to the
  # daemon, so the daemon never has to inspect the mid-creation container over the
  # runtime API (which would deadlock against the create that the hook blocks).
  # PID 1 records, as its very first act, whether the secret is already present,
  # proving the write happened BEFORE PID 1.
  ph run -d --name "$NAME" \
    --tmpfs /run/berm \
    --annotation berm.enable=true \
    --annotation berm.name=svcenv \
    --annotation berm.delivery=hook \
    --annotation berm.file.tok.from=FILEVAL \
    --annotation berm.file.tok.owner=1000 \
    --annotation berm.file.tok.mode=0440 \
    "$APPIMG" sh -c 'if [ -e /run/berm/tok ]; then echo BERM_BOOT_SAW_TOK; else echo BERM_BOOT_NO_TOK; fi; exec probe hold' \
    >/dev/null 2>"$OUT/hookrun.err"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    fail "hook happy: container started" "podman run rc=$rc: $(cat "$OUT/hookrun.err")"
    return
  fi
  sleep 1
  local st; st="$(ph inspect "$NAME" --format '{{.State.Status}}' 2>/dev/null)"
  if [ "$st" != "running" ]; then
    fail "hook happy: container reached running" "status=$st logs: $(ph logs "$NAME" 2>&1 | tail -5)"
    return
  fi
  pass "hook happy: berm-enabled container started with the OCI hook installed"

  # 1. Written BEFORE PID 1.
  local boot; boot="$(ph logs "$NAME" 2>&1)"
  assert_contains "hook happy: secret present at PID 1's first instruction (written before PID 1)" "$boot" "BERM_BOOT_SAW_TOK"

  # 2. Byte-exact on tmpfs with numeric owner + mode.
  assert_eq "hook happy: file secret byte-exact on the container tmpfs" "$(sha_of "$V_FILEVAL")" "$(ph exec "$NAME" probe sha256 /run/berm/tok 2>/dev/null)"
  assert_eq "hook happy: delivered owner uid + mode (want '1000 0 0440')" "1000 0 0440" "$(ph exec "$NAME" probe stat /run/berm/tok 2>/dev/null)"
  assert_eq "hook happy: delivery dir is tmpfs (own mount ns), not persistent disk" "tmpfs" "$(ph exec "$NAME" probe statfs /run/berm 2>/dev/null)"

  # 3. Manifest landed too.
  ph exec "$NAME" probe has /run/berm/manifest 2>/dev/null && pass "hook happy: manifest written on the container tmpfs" || fail "hook happy: manifest present"

  # 4. The daemon validated the presented id (trusted-injector path), no leak.
  assert_absent "hook happy: no secret value in the daemon log" "$(dlogs)" "$V_FILEVAL"

  # 5. The age key never reaches the app container.
  local ak; ak="$(ph export "$NAME" 2>/dev/null | grep -a -c 'AGE-SECRET-KEY' || true)"
  assert_eq "hook happy: age secret key absent from the app container fs" "0" "$ak"
  # And the plaintext exists ONLY on the tmpfs, nowhere else in the app rootfs
  # (docker/podman export streams the container fs, excluding the tmpfs mount).
  local fx; fx="$(ph export "$NAME" 2>/dev/null | grep -a -c -- "$V_FILEVAL" || true)"
  assert_eq "hook happy: secret plaintext absent from the app's persistent rootfs (tmpfs-only)" "0" "$fx"
}

# ==========================================================================
# PHASE 2: HOOK files-only -- env under hook mode is refused end to end
# ==========================================================================
phase_hook_env_refused() {
  log "HOOK: env declaration under hook mode is refused (files only)"
  local NAME=berm-itest-hookenv
  ph rm -f "$NAME" >/dev/null 2>&1 || true
  # A hook-mode container that also declares an env secret. The resolver refuses
  # env on the hook mechanism, the hook fetch fails, and the createContainer hook
  # returning nonzero fails this container's start -- loud refusal, no silent
  # empty delivery.
  ph run -d --name "$NAME" \
    --tmpfs /run/berm \
    --annotation berm.enable=true \
    --annotation berm.name=svcenv \
    --annotation berm.delivery=hook \
    --annotation berm.env=ENVTOKEN \
    --annotation berm.env.acknowledge=true \
    "$APPIMG" probe hold >/dev/null 2>"$OUT/hookenv.err"
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    pass "hook env: container start REFUSED (hook returned nonzero, no silent empty delivery)"
  else
    local st; st="$(ph inspect "$NAME" --format '{{.State.Status}}' 2>/dev/null)"
    if [ "$st" = "running" ]; then
      fail "hook env: env under hook mode must be refused" "container is running (rc=$rc, status=$st)"
    else
      pass "hook env: container did not run (start refused, status=$st)"
    fi
  fi
  sleep 1
  assert_contains "hook env: daemon classified env_wrong_mechanism" "$(dlogs)" "env_wrong_mechanism"
  assert_absent "hook env: no env secret value in the daemon log" "$(dlogs)" "$V_ENVTOKEN"

  # The fleet still serves: a fresh hook-mode container without env still works.
  local OK=berm-itest-hookafter
  ph rm -f "$OK" >/dev/null 2>&1 || true
  ph run -d --name "$OK" --tmpfs /run/berm \
    --annotation berm.enable=true --annotation berm.name=svcenv --annotation berm.delivery=hook \
    --annotation berm.file.tok.from=FILEVAL \
    "$APPIMG" probe hold >/dev/null 2>&1
  sleep 1
  if [ "$(ph inspect "$OK" --format '{{.State.Status}}' 2>/dev/null)" = "running" ]; then
    assert_eq "hook env: fleet still served (a fresh files-only hook container works)" "$(sha_of "$V_FILEVAL")" "$(ph exec "$OK" probe sha256 /run/berm/tok 2>/dev/null)"
  else
    fail "hook env: fleet still served" "the follow-up hook container did not run"
  fi
}

# ==========================================================================
# PHASE 3: CLIENT mode under Podman (peer-auth via the libpod cgroup topology)
# ==========================================================================
phase_client() {
  log "CLIENT: peer-authed fetch under Podman (SO_PEERCRED -> libpod cgroup -> id)"
  local NAME=berm-itest-client
  ph rm -f "$NAME" >/dev/null 2>&1 || true
  # Mount the daemon's listen socket in; the client fetches and execs the app.
  ph run -d --name "$NAME" \
    -v /run/berm:/run/berm-sock:ro \
    --tmpfs /run/berm \
    -e BERM_SOCK=/run/berm-sock/berm.sock \
    --label berm.enable=true --label berm.name=svca --label berm.delivery=client \
    --label berm.file.a.from=SECRET_A \
    "$APPIMG" berm-client exec -- probe hold >/dev/null 2>"$OUT/clientrun.err"
  sleep 2
  local st; st="$(ph inspect "$NAME" --format '{{.State.Status}}' 2>/dev/null)"
  if [ "$st" != "running" ]; then
    fail "client: container reached running" "status=$st logs: $(ph logs "$NAME" 2>&1 | tail -5); daemon: $(dlogs | tail -5)"
    return
  fi
  pass "client: berm-client fetched-and-exec'd under Podman"
  assert_eq "client: file secret byte-exact on tmpfs (peer-auth resolved the caller)" "$(sha_of "$V_SECRET_A")" "$(ph exec "$NAME" probe sha256 /run/berm/a 2>/dev/null)"
  assert_eq "client: delivered secret on tmpfs" "tmpfs" "$(ph exec "$NAME" probe statfs /run/berm 2>/dev/null)"

  # Document the libpod cgroup shape the daemon parsed (evidence for peerauth).
  local cpid; cpid="$(ph inspect "$NAME" --format '{{.State.Pid}}' 2>/dev/null)"
  local cg; cg="$(docker exec "$PODMAN_HOST" cat "/proc/$cpid/cgroup" 2>/dev/null | tr '\n' ' ')"
  info "client cgroup (PID $cpid, host pid ns): $cg"
}

# ==========================================================================
# PHASE 4: VOLUME mode under Podman (start-event push, manifest ready-signal)
# ==========================================================================
phase_volume() {
  log "VOLUME: tmpfs named volume, populated off a live Podman start event"
  local NAME=berm-itest-volapp
  ph rm -f "$NAME" >/dev/null 2>&1 || true
  ph run -d --name "$NAME" \
    -v "$PODVOL":/run/berm \
    --label berm.enable=true --label berm.name=svcv --label berm.delivery=volume \
    --label berm.volume=svcvvol --label berm.file.v.from=SECRET_V \
    "$APPIMG" probe hold >/dev/null 2>"$OUT/volrun.err"
  sleep 1
  if [ "$(ph inspect "$NAME" --format '{{.State.Status}}' 2>/dev/null)" != "running" ]; then
    fail "volume: app container running" "$(ph logs "$NAME" 2>&1 | tail -3)"
    return
  fi
  # Wait for the daemon to react to the start event and write the manifest.
  local i ok=0
  for i in $(seq 1 30); do
    if ph exec "$NAME" probe has /run/berm/manifest 2>/dev/null; then ok=1; break; fi
    sleep 0.5
  done
  if [ "$ok" -eq 1 ]; then
    pass "volume: daemon populated the shared tmpfs volume (manifest ready-signal appeared)"
  else
    fail "volume: manifest never appeared" "daemon: $(dlogs | tail -6)"
    return
  fi
  assert_eq "volume: app reads its file secret byte-exact from the tmpfs volume" "$(sha_of "$V_SECRET_V")" "$(ph exec "$NAME" probe sha256 /run/berm/v 2>/dev/null)"
  assert_eq "volume: delivered secret on tmpfs" "tmpfs" "$(ph exec "$NAME" probe statfs /run/berm 2>/dev/null)"
}

# ==========================================================================
# PHASE 5: Compose/pod service-identity derivation under Podman
# ==========================================================================
phase_compose_identity() {
  log "IDENTITY: compose SERVICE label (no berm.name) resolves to the matching source"
  local NAME=berm-itest-composed
  ph rm -f "$NAME" >/dev/null 2>&1 || true
  # No berm.name: the service identity must come from the compose service
  # annotation the hook presents (berm's hook-mode identity derivation). The
  # matching berm.yml source is svcompose.
  ph run -d --name "$NAME" \
    --tmpfs /run/berm \
    --annotation berm.enable=true \
    --annotation berm.delivery=hook \
    --annotation com.docker.compose.project=berm-itest \
    --annotation com.docker.compose.service=svcompose \
    --annotation berm.file.c.from=COMPOSE_SECRET \
    "$APPIMG" probe hold >/dev/null 2>"$OUT/idrun.err"
  local rc=$?
  sleep 1
  local st; st="$(ph inspect "$NAME" --format '{{.State.Status}}' 2>/dev/null)"
  if [ "$rc" -ne 0 ] || [ "$st" != "running" ]; then
    fail "identity: compose-identified hook container started" "rc=$rc status=$st err=$(cat "$OUT/idrun.err"); daemon: $(dlogs | tail -5)"
    return
  fi
  assert_eq "identity: resolved svcompose source from the compose service label alone" "$(sha_of "$V_COMPOSE")" "$(ph exec "$NAME" probe sha256 /run/berm/c 2>/dev/null)"
}

# ==========================================================================
# PHASE 6: an image with a link that would lead to the host
# ==========================================================================
phase_image_link() {
  log "HOOK: an image whose /var/run links to /run"
  local NAME=berm-itest-link LINKIMG=berm-itest-linkapp:latest strays
  assert_eq "image link: the host's /run is a tmpfs, so only the hook keeps a secret out" "tmpfs" "$(docker exec "$PODMAN_HOST" stat -f -c %T /run)"
  ph rm -f "$NAME" berm-itest-mklink >/dev/null 2>&1 || true
  ph run --name berm-itest-mklink "$APPIMG" sh -c 'rm -rf /var/run && ln -s /run /var/run' >/dev/null 2>&1
  ph commit -q berm-itest-mklink "$LINKIMG" >/dev/null 2>&1 || { fail "image link: build the image"; return; }
  ph rm -f berm-itest-mklink >/dev/null 2>&1
  ph run -d --name "$NAME" --tmpfs /run/berm --tmpfs /var/run/app \
    --annotation berm.enable=true --annotation berm.name=svcenv --annotation berm.delivery=hook \
    --annotation berm.file.tok.from=FILEVAL --annotation berm.file.tok.path=/var/run/app/tok \
    "$LINKIMG" probe hold >/dev/null 2>"$OUT/link.err"
  assert_eq "image link: the app has its secret where it asked for it" "$(sha_of "$V_FILEVAL")" "$(ph exec "$NAME" probe sha256 /var/run/app/tok 2>/dev/null)"
  # Every place in memory on the host, by content and by name.
  strays="$(docker exec "$PODMAN_HOST" sh -c 'grep -rlF -D skip -- "$1" /run /dev/shm /tmp 2>/dev/null; ls -d /run/app /run/berm/tok /run/berm/manifest 2>/dev/null' sh "$V_FILEVAL")"
  assert_eq "image link: nothing of it is on the host" "" "$strays"
  ph rm -f "$NAME" >/dev/null 2>&1 || true
  docker exec "$PODMAN_HOST" rm -rf /run/app
}

# ==========================================================================
# PHASE 7: CLIENT mode with a wrong key. The app's fetch fails as it starts, and
# its start event reaches the daemon at about the same time.
# ==========================================================================
phase_client_wrong_key() {
  log "HEALTH: client mode with a wrong key"
  local NAME=berm-itest-wrongkey i
  docker exec "$PODMAN_HOST" cp /opt/berm/age/default.key /opt/berm/right.key
  docker exec "$PODMAN_HOST" cp /opt/berm/age/wrong.key /opt/berm/age/default.key
  ph rm -f "$NAME" >/dev/null 2>&1 || true
  ph run -d --name "$NAME" -v /run/berm:/run/berm-sock:ro --tmpfs /run/berm \
    -e BERM_SOCK=/run/berm-sock/berm.sock \
    --label berm.enable=true --label berm.name=svca --label berm.delivery=client \
    --label berm.file.a.from=SECRET_A \
    "$APPIMG" berm-client exec -- probe hold >/dev/null 2>&1
  assert_healthz "client, wrong key: healthz names the app" 1 "service=svca class=decrypt_failed" ph exec "$DAEMON" berm healthz
  sleep 3 # the start event and a pass are behind us
  assert_healthz "client, wrong key: and goes on saying so" 1 "service=svca class=decrypt_failed" ph exec "$DAEMON" berm healthz
  docker exec "$PODMAN_HOST" mv /opt/berm/right.key /opt/berm/age/default.key
  ph start "$NAME" >/dev/null 2>&1
  assert_healthz "client, right key: healthy once the app is started again" 0 "berm: healthy" ph exec "$DAEMON" berm healthz
  assert_eq "client, right key: the app has its secret" "$(sha_of "$V_SECRET_A")" "$(ph exec "$NAME" probe sha256 /run/berm/a 2>/dev/null)"
  ph rm -f "$NAME" >/dev/null 2>&1 || true
}

# ==========================================================================
# PHASE 7b: an app with the folder of berm's socket writable, as files from before
# had it. It is served, and healthz names it in a note.
# ==========================================================================
phase_writable_socket() {
  log "HEALTH: an app that can write in the folder with berm's socket"
  local NAME=berm-itest-writable
  assert_absent "writable socket folder: no note while every app has it read-only" "$(ph exec "$DAEMON" berm healthz 2>&1)" "berm: note:"
  ph run -d --name "$NAME" -v /run/berm:/run/berm-sock --tmpfs /run/berm \
    -e BERM_SOCK=/run/berm-sock/berm.sock \
    --label berm.enable=true --label berm.name=svca --label berm.delivery=client \
    --label berm.file.a.from=SECRET_A \
    "$APPIMG" berm-client exec -- probe hold >/dev/null 2>&1
  assert_healthz "writable socket folder: healthy, with a note" 0 "berm: note: the container \"$NAME\" can write in the folder with berm's socket" ph exec "$DAEMON" berm healthz
  assert_eq "writable socket folder: one note, so none for berm itself" 1 "$(ph exec "$DAEMON" berm healthz 2>&1 | grep -c "berm: note:")"
  assert_eq "writable socket folder: the app has its secret" "$(sha_of "$V_SECRET_A")" "$(ph exec "$NAME" probe sha256 /run/berm/a 2>/dev/null)"
  ph rm -f -t 0 "$NAME" >/dev/null 2>&1 || true
}

# ==========================================================================
# PHASE 8: Rootless-Podman hook probe (best-effort, documented honestly)
# ==========================================================================
phase_rootless() {
  log "ROOTLESS: rootless-Podman hook observations (architecture's flagged item)"
  # The architecture flags one hook-mode item to prototype: rootless-Podman
  # hook friction, specifically whether the createContainer stage is usable
  # without privilege. We record two RELIABLE observations here and mark the full
  # chain UNPROVEN with a precise reason, rather than assert a shaky green.
  #
  # A self-contained shell hook (not berm-hook, so this does not depend on the
  # root-owned daemon socket) records, into a user-writable log, whether it fires
  # at all and whether the OCI state it is handed carries the container rootfs
  # path that berm-hook's write path needs.
  local RL="docker exec -u podman -e XDG_RUNTIME_DIR=/run/user/1000 -e HOME=/home/podman $PODMAN_HOST"
  docker exec "$PODMAN_HOST" bash -c '
    mkdir -p /run/user/1000 && chown podman:podman /run/user/1000
    cat > /usr/local/bin/rootless-probe-hook.sh <<"HOOK"
#!/bin/bash
STATE="$(cat)"
HASROOT=no; printf "%s" "$STATE" | grep -q "\"root\"" && HASROOT=yes
echo "FIRED uid=$(id -u) state_has_root=$HASROOT" >> /home/podman/rootless-hook.log
exit 0
HOOK
    chmod 0755 /usr/local/bin/rootless-probe-hook.sh
    mkdir -p /home/podman/.config/containers/oci/hooks.d
    cat > /home/podman/.config/containers/oci/hooks.d/rootless-probe.json <<"JSON"
{ "version":"1.0.0","hook":{"path":"/usr/local/bin/rootless-probe-hook.sh"},"when":{"annotations":{"^berm\\.enable$":"^true$"}},"stages":["createContainer"] }
JSON
    printf "[containers]\nlog_driver = \"k8s-file\"\n\n[engine]\nhooks_dir = [\"/home/podman/.config/containers/oci/hooks.d\"]\n" > /home/podman/.config/containers/containers.conf
    rm -f /home/podman/rootless-hook.log && touch /home/podman/rootless-hook.log
    chown -R podman:podman /home/podman/.config /home/podman/rootless-hook.log
  ' 2>/dev/null || true

  if ! $RL podman info >/dev/null 2>&1; then
    info "UNPROVEN: rootless podman could not initialize in this nested environment"
    info "  reason: rootless podman needs a user session and subuid/subgid mapping the privileged PiD does not fully provide"
    return
  fi
  # Fully-qualified image so rootless short-name resolution does not prompt; the
  # rootless user pulls into its own per-user image store.
  $RL podman run --rm --annotation berm.enable=true docker.io/library/busybox true >/dev/null 2>&1 || true
  local hooklog; hooklog="$(docker exec "$PODMAN_HOST" cat /home/podman/rootless-hook.log 2>/dev/null)"
  info "rootless hook log: ${hooklog:-<empty>}"
  if printf '%s' "$hooklog" | grep -q "FIRED"; then
    info "OBSERVED (rootless): the createContainer hook FIRES under rootless Podman (runs as uid 0 inside the container user namespace)"
    if printf '%s' "$hooklog" | grep -q "state_has_root=yes"; then
      info "OBSERVED (rootless): the rootless OCI state carries the container rootfs path, so berm-hook's createContainer write path applies unchanged rootless"
    fi
  else
    info "OBSERVED (rootless): the createContainer hook did NOT fire under rootless in this env"
  fi
  info "UNPROVEN (full rootless berm-hook -> daemon end to end): the daemon in this harness binds a ROOT-OWNED socket at /run/berm/berm.sock; a rootless hook runs as the unprivileged user and cannot connect to it. A real rootless deploy runs the daemon rootless too with a user-owned socket. Standing up a fully rootless daemon+age-key chain was out of scope for this harness. The ROOTFUL hook path is fully proven above; the rootless-specific observations are the two OBSERVED lines here."
}

# ==========================================================================
# PHASE 9: deploy/hook/podman-compose.yml as shipped, with only berm's image
# swapped: the example app runs on its secret, and `berm healthz` is right with the
# key in place, moved away, put back, and wrong. Then the same with what an older
# file has: no BERM_RUNTIME, and a healthcheck that names the old heartbeat path.
# ==========================================================================
phase_shipped() {
  log "SHIPPED: deploy/hook as shipped"
  if ! docker exec "$PODMAN_HOST" sh -c 'command -v podman-compose >/dev/null || dnf -y install podman-compose >/dev/null 2>&1'; then
    fail "shipped: podman-compose is not available, so the shipped example was not run"
    return
  fi
  # The shipped berm.yml knows only the example app, so the apps of the other
  # phases would be standing errors to this berm.
  ph rm -fa -t 0 >/dev/null 2>&1 || true
  shipped "as shipped" cat
  shipped "an older file" sed -e '/BERM_RUNTIME/d' -e 's#"berm", "healthz"]#"berm", "healthz", "--heartbeat", "/run/berm-health/heartbeat"]#'
}

shipped() { # name, then the command the compose file is passed through
  local NAME="$1" DIR=/opt/berm-shipped C=berm-itest-h_berm_1 APP=berm-itest-h_example-app_1 i
  local KEY="$DIR/secrets/age/default.key" COMPOSE=(podman-compose -p berm-itest-h -f podman-compose.yml -f override.yml)
  shift
  mkdir -p "$OUT/shipped/secrets/sources" "$OUT/shipped/secrets/age"
  "$@" < "$REPO/deploy/hook/podman-compose.yml" > "$OUT/shipped/podman-compose.yml"
  cp "$SRC/example-app.sops.env" "$OUT/shipped/secrets/sources/"
  cp "$KEYS/default.key" "$OUT/shipped/secrets/age/"
  cp "$KEYS/wrong.key" "$OUT/shipped/"
  cat > "$OUT/shipped/berm.yml" <<'YML'
age_keys:
  default: /run/berm/age/default.key
sources:
  example-app:
    file: example-app.sops.env
YML
  printf 'services:\n  berm:\n    image: %s\n' "$IMG" > "$OUT/shipped/override.yml"
  docker cp "$OUT/shipped" "$PODMAN_HOST":"$DIR"

  docker exec -w "$DIR" "$PODMAN_HOST" "${COMPOSE[@]}" up -d >"$OUT/shipped.log" 2>&1 \
    || fail "shipped, $NAME: podman-compose up" "$(tail -3 "$OUT/shipped.log")"
  assert_eq "shipped, $NAME: the example app has its secret" "$(sha_of "$V_SHIPPED")" "$(ph exec "$APP" sha256sum /run/berm/pgpass 2>/dev/null | cut -d' ' -f1)"
  for i in $(seq 1 30); do ph logs "$APP" 2>&1 | grep -q "init process complete" && break; sleep 1; done
  assert_contains "shipped, $NAME: and postgres takes it and comes up" "$(ph logs "$APP" 2>&1)" "init process complete"
  assert_healthz "shipped, $NAME: healthz says healthy" 0 "berm: healthy" ph exec "$C" berm healthz
  # The healthcheck in the file, run once. Podman's own timer needs systemd, which
  # is not in this nested host.
  assert_healthz "shipped, $NAME: the healthcheck in the file passes" 0 "" ph healthcheck run "$C"

  docker exec "$PODMAN_HOST" mv "$KEY" "$DIR/key.away"
  assert_healthz "shipped, $NAME: key moved away" 1 "berm: unhealthy: berm's key is missing: /run/berm/age/default.key" ph exec "$C" berm healthz
  docker exec "$PODMAN_HOST" mv "$DIR/key.away" "$KEY"
  assert_healthz "shipped, $NAME: key put back" 0 "berm: healthy" ph exec "$C" berm healthz

  docker exec "$PODMAN_HOST" cp "$KEY" "$DIR/key.right"
  docker exec "$PODMAN_HOST" cp "$DIR/wrong.key" "$KEY"
  ph restart -t 1 "$APP" >/dev/null 2>&1
  assert_healthz "shipped, $NAME: a wrong key, once the app has asked" 1 "service=example-app class=decrypt_failed" ph exec "$C" berm healthz
  docker exec "$PODMAN_HOST" mv "$DIR/key.right" "$KEY"
  ph start "$APP" >/dev/null 2>&1
  assert_healthz "shipped, $NAME: the right key, once the app is started again" 0 "berm: healthy" ph exec "$C" berm healthz

  ph rm -f -t 1 "$APP" "$C" >/dev/null 2>&1 || true
  docker exec "$PODMAN_HOST" rm -rf "$DIR"
  rm -rf "$OUT/shipped" "$OUT/shipped.log"
}

# assert_healthz polls a healthz command until it exits as expected and says the
# expected words, for the six seconds berm has to notice a change.
assert_healthz() { # desc expected-rc needle command...
  local desc="$1" want="$2" needle="$3" i out rc
  shift 3
  for i in 1 2 3 4 5 6; do
    out="$("$@" 2>&1)"
    rc=$?
    if [ "$rc" = "$want" ] && printf '%s\n' "$out" | grep -qF -- "$needle"; then
      pass "$desc: $(printf '%s' "$out" | head -1)"
      return
    fi
    sleep 1
  done
  fail "$desc" "rc $rc: $out"
}

# --- main ------------------------------------------------------------------

main() {
  setup_build
  setup_fixtures
  local image
  for image in $PODMAN_IMAGES; do
    setup_podman "$image"
    phase_hook_happy
    phase_hook_env_refused
    phase_client
    phase_volume
    phase_compose_identity
    phase_image_link
    phase_client_wrong_key
    phase_writable_socket
    phase_rootless
    phase_shipped
  done

  log "RESULT"
  printf 'PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
  if [ "$FAIL" -ne 0 ]; then
    printf 'failed assertions:\n'; printf '  - %s\n' "${FAILED_NAMES[@]}"
    return 1
  fi
  printf 'all nested-podman integration assertions passed\n'
  return 0
}

main
RC=$?
exit "$RC"
