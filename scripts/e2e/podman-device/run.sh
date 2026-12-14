#!/usr/bin/env bash
# run.sh — enroll a fresh systemd host that has podman with the hub's own
# install command, and run the hub's payloads there: in rootless podman
# sandboxes (no network, a bridged network, a derived image), on its host, and
# again after withdrawing and re-granting the podman relaxation with --upgrade.
# See README.md.
#
#   BIN=/path/to/static/cloop ./run.sh
#
# The device is a privileged container running systemd as PID 1, built from
# Dockerfile.device: its systemd applies the agent unit's hardening exactly as
# a machine's would. The hub runs here, under WORK with its own HOME and
# CLOOP_HOME, serving TLS on the docker bridge's gateway address with a
# certificate the device is given to trust. Everything is removed afterwards
# except WORK (results.log, hub.log, install.log, agent.log); KEEP=1 leaves the
# device and its images too. Exit status 0 means every check passed.
set -euo pipefail

BIN=${BIN:?BIN names the static cloop under test}
PORT=${PORT:-18554}
KIT=$(cd "$(dirname "$0")" && pwd)
TAG=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
WORK=${WORK:-/tmp/cloop-podman-device-rig-$TAG}
DEVICE=cloop-podman-device-$TAG
DEVICE_IMAGE=cloop-podman-device:rig-$TAG
SBX_IMAGE=localhost/cloop-podman-sbx:rig-$TAG
TOKEN=rig-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
GW=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')
BASE=https://$GW:$PORT
RESULTS=$WORK/results.log
FAILED=0
UNIT_DIR=/etc/systemd/system/cloop-executor.service.d

mkdir -p "$WORK"/{home,hub,proj,tls,share,sbx,device-state}
chmod 0755 "$WORK" "$WORK/share"
# Every local cloop runs here: a cloop started in a project directory opens
# that directory's database, and the rig must open no database but its own.
cd "$WORK"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RESULTS"; }
check() { # check DESCRIPTION CONDITION...
  local what=$1
  shift
  if "$@"; then
    log "PASS $what"
  else
    log "FAIL $what"
    FAILED=1
  fi
}
die() {
  log "ABORT $*"
  exit 1
}

PIDS=()
DEVICE_STARTED=0
teardown() {
  set +e
  if [ "$DEVICE_STARTED" = 1 ]; then
    docker exec "$DEVICE" journalctl -u cloop-executor --no-pager >"$WORK/agent.log" 2>&1
  fi
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  if [ "${KEEP:-0}" != 1 ]; then
    [ "$DEVICE_STARTED" = 1 ] && docker rm -f "$DEVICE" >/dev/null 2>&1
    docker rmi "$DEVICE_IMAGE" "$SBX_IMAGE" >/dev/null 2>&1
    # The agent's podman store, owned by its subordinate IDs.
    rm -rf "$WORK/device-state" "$WORK/share" "$WORK/sbx"
    log "torn down (hub, device $DEVICE, images $DEVICE_IMAGE and $SBX_IMAGE)"
  else
    log "kept device $DEVICE and images $DEVICE_IMAGE $SBX_IMAGE (KEEP=1)"
  fi
}
trap teardown EXIT

HUBENV=(env -i HOME="$WORK/home" CLOOP_HOME="$WORK/home/.cloop" PATH="/usr/local/bin:/usr/bin:/bin"
  CLOOP_UI_TOKEN="$TOKEN" CLOOP_SECRET_KEY="rig-$TOKEN" NO_COLOR=1)
cl() { "${HUBENV[@]}" "$BIN" "$@"; }
api() { # api METHOD PATH [JSON]
  if [ $# -ge 3 ]; then
    curl -sS --cacert "$WORK/tls/cert.pem" -X "$1" -H "Authorization: Bearer $TOKEN" \
      -H 'Content-Type: application/json' --data "$3" "$BASE$2"
  else
    curl -sS --cacert "$WORK/tls/cert.pem" -X "$1" -H "Authorization: Bearer $TOKEN" "$BASE$2"
  fi
}
dev() { docker exec "$DEVICE" "$@"; }
wait_for() { # wait_for DESCRIPTION SECONDS COMMAND...
  local what=$1 secs=$2
  shift 2
  local end=$((SECONDS + secs))
  until "$@" >/dev/null 2>&1; do
    [ $SECONDS -lt $end ] || die "timed out after ${secs}s waiting for $what"
    sleep 1
  done
}
jq_() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
idx() { api GET /api/projects | jq_ "[i for i,p in enumerate(d['projects']) if p['path']=='$WORK/proj'][0]"; }
status_of() { api GET "/api/state?project_idx=$(idx)" | jq_ "[t['status'] for t in d['plan']['tasks'] if t['id']==$1][0]"; }
is_status() { [ "$(status_of "$1")" = "$2" ]; }
add_task() { # add_task TITLE [CONDITION] → id
  local args=(task add --no-ai --auto --desc "$1")
  [ $# -ge 2 ] && args+=(--condition "$2")
  (cd "$WORK/proj" && cl "${args[@]}" "$1" >/dev/null)
  api GET "/api/state?project_idx=$(idx)" | jq_ "max(t['id'] for t in d['plan']['tasks'])"
}
run_project() { api POST "/api/projects/$(idx)/run" '{}' >/dev/null; }
idle() { api GET /api/projects | jq_ "[p for p in d['projects'] if p['path']=='$WORK/proj'][0]['status'] not in ('running','starting','evolving')" | grep -q True; }
executor() { api GET /api/executors | jq_ "[e for e in d['executors'] if e['name']=='podman-device'][0]$1"; }
online() { [ "$(executor "['status']")" = online ]; }
agent_caps() { api GET /api/executors | python3 -c "
import json,sys
e=[e for e in json.load(sys.stdin)['executors'] if e['name']=='podman-device'][0]
c=e.get('agent_capabilities') or {}
print(eval(sys.argv[1]))" "$1"; }
podman_usable() { agent_caps "'podman' in (c.get('container_runtimes') or [])" | grep -q True; }
podman_refused() { agent_caps "'podman' in (c.get('container_runtime_issues') or {})" | grep -q True; }
set_sandbox() { # set_sandbox JSON
  local out
  out=$(api PUT "/api/executors/$DEVICE_ID/sandbox" "$1")
  echo "$out" | grep -q '"error"' && die "sandbox $1 refused: $out"
  return 0
}
# run_tasks EXPECT... — run the project, wait for it to settle, and check each
# "id=status" expectation.
run_tasks() {
  run_project
  local want id st
  for want in "$@"; do
    id=${want%%=*} st=${want#*=}
    wait_for "task $id to become $st" 240 is_status "$id" "$st"
  done
  wait_for "the run to end" 120 idle
}
agent_pid() { dev sh -c 'for p in /proc/[0-9]*; do [ "$(stat -c %U $p 2>/dev/null)" = cloop-executor ] || continue
  tr "\0" " " <$p/cmdline 2>/dev/null | grep -q "^/usr/local/bin/cloop executor agent " && { echo ${p#/proc/}; break; }; done'; }
agent_status() { dev sh -c "grep '^$1:' /proc/$(agent_pid)/status" | awk '{print $2}'; }

log "rig: hub $BASE, device container $DEVICE, work $WORK"
log "cloop under test: $("$BIN" version 2>/dev/null | head -1)"

# ── the hub, over TLS on the docker bridge ─────────────────────────────────
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=cloop-podman-rig \
  -addext "subjectAltName=IP:$GW" -keyout tls/key.pem -out tls/cert.pem >/dev/null 2>&1
(cd "$WORK/proj" && cl init --provider mock --skip-clarify "Run on a podman device" >/dev/null)
(cd "$WORK/hub" && cl init --provider mock --skip-clarify hub >/dev/null)
(cd "$WORK/hub" && exec "${HUBENV[@]}" "$BIN" ui --listen "$GW" --port "$PORT" --no-browser \
  --tls-cert "$WORK/tls/cert.pem" --tls-key "$WORK/tls/key.pem" --projects "$WORK/proj" >"$WORK/hub.log" 2>&1) &
PIDS+=($!)
wait_for "the hub" 60 curl -sf --cacert "$WORK/tls/cert.pem" -H "Authorization: Bearer $TOKEN" "$BASE/api/executors"

# ── the device: systemd and podman from the distribution, nothing else ──────
log "building the device image and the sandbox image"
docker build -q -t "$DEVICE_IMAGE" -f "$KIT/Dockerfile.device" "$KIT" >/dev/null
install -m 0755 "$BIN" "$WORK/sbx/cloop"
printf 'FROM alpine:3.20\nCOPY cloop /usr/local/bin/cloop\n' >"$WORK/sbx/Dockerfile"
docker build -q -t "$SBX_IMAGE" "$WORK/sbx" >/dev/null
docker save "$SBX_IMAGE" -o "$WORK/share/sbx.tar"
install -m 0755 "$BIN" "$WORK/share/cloop"
install -m 0644 "$WORK/tls/cert.pem" "$WORK/share/hub.crt"
chmod 0644 "$WORK/share/sbx.tar"
docker run -d --name "$DEVICE" --hostname podman-device --privileged --cgroupns=private \
  -v "$WORK/share:/rig:ro" -v "$WORK/device-state:/var/lib/cloop-executor" "$DEVICE_IMAGE" >/dev/null
DEVICE_STARTED=1
wait_for "the device's systemd" 60 dev test -S /run/dbus/system_bus_socket
log "device: $(dev sh -c '. /etc/os-release; echo $PRETTY_NAME'), $(dev podman --version), systemd $(dev sh -c 'systemd --version | head -1 | cut -d" " -f2'), $(dev sh -c 'crun --version 2>/dev/null | head -1 || runc --version | head -1')"
# What an operator of a hub behind a private CA does on each device, and a
# cloop that speaks this hub's protocol, which no release of a dev build has.
dev sh -c 'cp /rig/hub.crt /usr/local/share/ca-certificates/cloop-rig.crt && update-ca-certificates >/dev/null 2>&1'
dev install -m 0755 /rig/cloop /usr/local/bin/cloop

# ── enroll with the panel's own install command ─────────────────────────────
ENROLL=$(api POST /api/executors/enroll '{"name":"podman-device"}')
INSTALL=$(echo "$ENROLL" | jq_ "d.get('install_command','')")
[ -n "$INSTALL" ] || die "the hub offered no install command: $ENROLL"
log "install command: $(echo "$INSTALL" | sed "s/CLOOP_ENROLL_BUNDLE='[^']*'/CLOOP_ENROLL_BUNDLE='…'/" | tr '\n' ' ')"
if ! docker exec -e CLOOP_BIN=/usr/local/bin/cloop "$DEVICE" sh -c "$INSTALL" >"$WORK/install.log" 2>&1; then
  cat "$WORK/install.log" >>"$RESULTS"
  die "the install command failed on the device"
fi
check "the installer says it granted rootless podman" grep -q "rootless podman may run payloads" "$WORK/install.log"
check "the podman drop-in is beside the unit" dev test -f "$UNIT_DIR/12-rootless-podman.conf"
check "the service user has subordinate UIDs" dev grep -q '^cloop-executor:' /etc/subuid
check "the service user has subordinate GIDs" dev grep -q '^cloop-executor:' /etc/subgid
log "device subuid: $(dev cat /etc/subuid | tr '\n' ' ')"
wait_for "the device's agent to connect" 90 online
DEVICE_ID=$(executor "['id']")
log "device is executor $DEVICE_ID"
wait_for "podman to be advertised" 60 podman_usable
check "the hub sees podman on the device" podman_usable
if podman_refused; then
  log "FAIL the device still reports a podman issue: $(agent_caps "c['container_runtime_issues']")"
  FAILED=1
else
  log "PASS the device reports no podman issue"
fi
check "the agent runs without no_new_privs (the helpers need it)" test "$(agent_status NoNewPrivs)" = 0
check "its bounding set is the unit's plus the helpers' five" test "$(agent_status CapBnd)" = 00000000002810c2
check "it holds only CAP_NET_ADMIN itself" test "$(agent_status CapEff)" = 0000000000001000
check "its cgroup is delegated to it" test "$(dev stat -c %U /sys/fs/cgroup/system.slice/cloop-executor.service)" = cloop-executor
# systemd 255 starts it in the drop-in's DelegateSubgroup=, so the unit's own
# cgroup, whose children get the controllers, never holds a process.
check "it runs in the unit's supervisor cgroup" \
  test "$(dev cat "/proc/$(agent_pid)/cgroup")" = "0::/system.slice/cloop-executor.service/supervisor"
check "the unit's own cgroup holds no process" \
  test -z "$(dev cat /sys/fs/cgroup/system.slice/cloop-executor.service/cgroup.procs)"
check "its banner says it restricts host payloads itself" \
  sh -c "docker exec $DEVICE journalctl -u cloop-executor --no-pager | grep -q 'host payloads: kept to their project'"

# The image: the driver never pulls, so an operator loads or pulls it into the
# agent user's own store, as that user.
dev runuser -u cloop-executor -- env HOME=/var/lib/cloop-executor XDG_CONFIG_HOME=/var/lib/cloop-executor/.config \
  podman load -q -i /rig/sbx.tar >>"$RESULTS" 2>&1 || die "podman load as cloop-executor failed"
api POST "/api/projects/$(idx)/executor" "{\"executor_id\":\"$DEVICE_ID\"}" >/dev/null

NNP1='$grep -q "^NoNewPrivs:[[:space:]]*1" /proc/self/status'
NNP0='$grep -q "^NoNewPrivs:[[:space:]]*0" /proc/self/status'

# ── 1. rootless podman sandboxes, no network ────────────────────────────────
set_sandbox "{\"mode\":\"container\",\"engine\":\"podman\",\"image\":\"$SBX_IMAGE\",\"network\":\"none\"}"
T1=$(add_task "Plain task in a podman sandbox")
T2=$(add_task "Sandbox has no_new_privs" "$NNP1")
T3=$(add_task "Sandbox has its own PID limit" '$test "$(cat /sys/fs/cgroup/pids.max)" = 1024')
T4=$(add_task "Control: a sandbox without no_new_privs" "$NNP0")
# Where the sandboxes' cgroups are made, sampled while the run lasts.
(for _ in $(seq 1 900); do
  docker exec "$DEVICE" find /sys/fs/cgroup/system.slice/cloop-executor.service -mindepth 1 -maxdepth 3 \
    -type d -name '*libpod*' 2>/dev/null || true
  sleep 0.1
done >"$WORK/cgroups.log" 2>/dev/null) &
SAMPLER=$!
run_tasks "$T1=done" "$T2=done" "$T3=done" "$T4=skipped"
kill "$SAMPLER" 2>/dev/null || true
check "a task ran in a rootless podman sandbox (task $T1)" is_status "$T1" done
check "the sandbox ran with no_new_privs (task $T2)" is_status "$T2" done
check "the sandbox's PID limit was applied (task $T3)" is_status "$T3" done
check "the control task was skipped (task $T4)" is_status "$T4" skipped
check "the sandboxes' cgroups were made inside the agent's unit" test -s "$WORK/cgroups.log"

# ── 2. a bridged network ────────────────────────────────────────────────────
set_sandbox "{\"mode\":\"container\",\"engine\":\"podman\",\"image\":\"$SBX_IMAGE\",\"network\":\"bridge\"}"
T5=$(add_task "Sandbox reaches the Internet by name" '$nslookup example.com >/dev/null 2>&1 && nc -z -w 10 1.1.1.1 443')
run_tasks "$T5=done"
check "a bridged rootless sandbox resolved and connected (task $T5)" is_status "$T5" done

# ── 3. a derived image, built by rootless podman ────────────────────────────
printf 'setup:\n  - echo built > /etc/cloop-rig-built\n' >"$WORK/proj/.cloop/sandbox.yaml"
T6=$(add_task "Sandbox runs on the derived image" '$test -f /etc/cloop-rig-built')
run_tasks "$T6=done"
check "a derived image was built and run (task $T6)" is_status "$T6" done
rm -f "$WORK/proj/.cloop/sandbox.yaml"
AGENT_CGROUP=$(dev cat "/proc/$(agent_pid)/cgroup")
log "after six sandboxes the agent's cgroup is $AGENT_CGROUP"
check "the agent's cgroup does not sink deeper with each sandbox" \
  test "$AGENT_CGROUP" = "0::/system.slice/cloop-executor.service/supervisor"

# ── 4. the device's host ────────────────────────────────────────────────────
# The agent runs without no_new_privs and with user namespaces allowed, for
# podman; a host payload gets neither, and is kept to its project.
PLANT=/var/lib/cloop-executor/.cloop-rig-planted
set_sandbox '{"mode":"host"}'
T7=$(add_task "Host payload has no_new_privs" "$NNP1")
T8=$(add_task "Control: a host payload without no_new_privs" "$NNP0")
T10=$(add_task "Host payload cannot make a user namespace" '$! unshare -U true 2>/dev/null')
T11=$(add_task "Control: a host payload that makes a user namespace" '$unshare -U true 2>/dev/null')
T12=$(add_task "Host payload cannot write the agent's home" "\$! touch $PLANT 2>/dev/null")
run_tasks "$T7=done" "$T8=skipped" "$T10=done" "$T11=skipped" "$T12=done"
check "a host payload ran with no_new_privs although the agent has none (task $T7)" is_status "$T7" done
check "the host control task was skipped (task $T8)" is_status "$T8" skipped
check "a host payload could not make a user namespace (task $T10)" is_status "$T10" done
check "the user-namespace control task was skipped (task $T11)" is_status "$T11" skipped
check "a host payload could not write the agent's home (task $T12)" is_status "$T12" done
check "nothing was planted in the agent's home" dev test ! -e "$PLANT"

# ── 5. withdraw and re-grant on the installed device ───────────────────────
dev cloop executor agent install --upgrade --podman=false >>"$RESULTS" 2>&1 || die "--upgrade --podman=false failed"
check "the withdrawal removed the drop-in" dev test ! -e "$UNIT_DIR/12-rootless-podman.conf"
wait_for "the agent to come back" 90 online
wait_for "the device to refuse podman" 90 podman_refused
ISSUE=$(agent_caps "c['container_runtime_issues']['podman']")
log "podman issue without the grant: $ISSUE"
check "the issue names the command that fixes it" sh -c "echo \"\$0\" | grep -q 'install --upgrade --podman'" "$ISSUE"
check "the agent is back under NoNewPrivileges" test "$(agent_status NoNewPrivs)" = 1
# The control for task 12: without the grant the unit restricts the agent and
# everything it starts, so a host payload is not confined, and can write here.
T13=$(add_task "Control: an unconfined host payload writes the agent's home" "\$touch $PLANT")
run_tasks "$T13=done"
check "without the grant a host payload is not confined (task $T13)" is_status "$T13" done
dev rm -f "$PLANT"
dev cloop executor agent install --upgrade --podman >>"$RESULTS" 2>&1 || die "--upgrade --podman failed"
check "the grant wrote the drop-in back" dev test -f "$UNIT_DIR/12-rootless-podman.conf"
wait_for "the agent to come back" 90 online
wait_for "podman to be advertised again" 90 podman_usable
set_sandbox "{\"mode\":\"container\",\"engine\":\"podman\",\"image\":\"$SBX_IMAGE\",\"network\":\"none\"}"
T9=$(add_task "Podman sandbox after the re-grant" "$NNP1")
run_tasks "$T9=done"
check "a podman sandbox ran after the re-grant (task $T9)" is_status "$T9" done

if [ "$FAILED" = 0 ]; then
  log "ALL CHECKS PASSED"
else
  log "SOME CHECKS FAILED"
fi
exit "$FAILED"
