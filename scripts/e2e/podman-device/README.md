# podman-device: enroll a podman host with the install script, and run there

This kit checks that a device with podman installed runs the hub's container
payloads after nothing but the install command the Executors panel prints. It
runs the whole path for real:

- **The device** is a fresh Ubuntu 24.04 host with systemd as PID 1 and podman,
  crun, netavark and passt from the distribution (`Dockerfile.device`). It runs
  as a privileged container with its own cgroup namespace, so its systemd
  applies the agent unit's hardening, drop-ins included, exactly as a
  machine's would.
- **The hub** runs here, under `WORK` with its own `HOME` and `CLOOP_HOME`,
  serving TLS on the docker bridge's gateway address with a certificate made
  for the run. The device trusts that certificate the way a device of a hub
  behind a private CA does.
- **The install** is the `install_command` that `POST /api/executors/enroll`
  returns, run on the device as root, with `CLOOP_BIN` pointing at the cloop
  under test (no published release speaks a dev build's protocol).

It then checks, in order:

1. The installer wrote `12-rootless-podman.conf` beside the unit and gave
   `cloop-executor` subordinate IDs. The agent runs without no_new_privs, with
   the expected bounding set and only `CAP_NET_ADMIN` effective, in a cgroup
   delegated to it, where systemd started it in the `supervisor` child
   (`DelegateSubgroup=`). The hub sees podman on the device and no issue with
   it.
2. Tasks run in rootless podman sandboxes with no network. Task conditions
   (shell checks the payload runs before its task) show that the sandbox has
   no_new_privs and its own PID limit of 1024. A control task that expects no
   no_new_privs is skipped. A sampler sees the sandboxes' cgroups inside the
   agent's unit, and after six sandboxes the agent is still in
   `cloop-executor.service/supervisor`.
3. A sandbox on a bridged network resolves a name and connects out.
4. A derived image (`setup:` in `.cloop/sandbox.yaml`) is built by rootless
   podman and run.
5. In host mode, a payload runs with no_new_privs although the agent itself
   has none, cannot create a user namespace although the agent may, and
   cannot write the agent's home. The control tasks for the first two are
   skipped.
6. `install --upgrade --podman=false` removes the drop-in, the agent comes
   back under `NoNewPrivileges` and reports podman unusable with the command
   that fixes it, and a host payload, no longer confined, can write the
   agent's home (the control for step 5). `install --upgrade --podman` gives
   the grant back, and a podman sandbox runs again.

## Running it

```bash
CGO_ENABLED=0 go build -o /tmp/cloop-static .
BIN=/tmp/cloop-static scripts/e2e/podman-device/run.sh
```

It needs root (for docker), docker with network access (to build the device
image and fetch its packages), `openssl`, `curl` and `python3`, about 600 MB
of disk where docker keeps its images, and 3 to 6 minutes. Exit status 0
means every check passed. `WORK` (default `/tmp/cloop-podman-device-rig-<tag>`)
keeps `results.log`, `hub.log`, `install.log` and the device's journal as
`agent.log`. Set `PORT` to move the hub off 18554, and `KEEP=1` to leave the
device container and its images for a look around.

The device container is removed at the end, with the two images the run
tagged. The `ubuntu:24.04` base image and docker's build cache for the device
image are left; remove them by ID if you need the space.

## What it found

Run against the first versions of the grant, it found three things the host
experiments behind it had not: crun, which Ubuntu's podman pulls in, calls
`seccomp(2)` itself, so the drop-in also allows `seccomp`; a bridged sandbox on
a host without iptables fails with "netavark: No such file or directory", which
the driver used to report as a socket the agent could not open, because it
quoted the first line of podman's stderr (a log line) rather than podman's own
`Error:` line; and podman's `--cgroups=split`, used at first, moved the agent
one cgroup level deeper with every sandbox (six levels after six), which is why
the agent now lays its cgroup out once and passes podman a fixed
`--cgroup-parent`.
