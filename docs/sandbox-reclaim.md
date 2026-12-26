# Linux sandbox reclamation

With the [pause-less runc shim](sandbox-api.md#linux-sandbox-reclamation), containerd isolates each sandbox in two
cgroup v2 subtrees (control and workload) and a dedicated mount namespace when the runtime can own both cgroups. If the
shim dies, containerd terminates the sandbox processes through `cgroup.kill`. It does not enumerate PIDs, invoke `runc`
again, or kill other processes in the pod. Linux releases the sandbox's private mounts when their last references
disappear. The [Sandbox API](sandbox-api.md) defines the CRI contract.

## Ownership

| Owner | Decision | Lifetime |
| --- | --- | --- |
| Kubelet | Pod cgroup and resource budget | Pod, including any replacement sandbox |
| Containerd | Sandbox identity, recovery record and when to reclaim | Sandbox, independent of a shim connection |
| Sandboxed shim | Admit launches, supervise tasks, deliver exits and hold shared mounts | One shim per sandbox; zero tasks is valid |
| runc | Create a container in its assigned cgroup and namespaces; delete it on normal exit | One container |
| Linux | Terminate cgroup descendants and release unreferenced mounts | Until the last process or reference is gone |

The parent cgroups are inputs. Containerd never treats them as cleanup targets. A replacement sandbox can share the pod
parent without sharing the old sandbox's workload subtree. Control helpers stay outside the pod cgroup so pod resource
limits do not apply to the shim.

```text
control parent (default /system.slice)       kubelet's pod cgroup
└── sandbox control                          └── sandbox workload
    ├── shim                                     ├── setup container or shared PID 1
    └── runc helpers                             ├── task A
                                                 └── task B
```

## Launch contract

During sandbox creation, `ShimManager.StartSandbox` bootstraps the shim with a `LinuxSandboxConfig` extension that
carries only `HostCgroupParent`. Ordinary task starts do not send this extension. (The later `StartSandbox` RPC starts
the sandbox, including shared PID 1 when configured, and opens the task launch gate.) The shim launcher combines
`HostCgroupParent` with the existing runc options (`ShimCgroup` and `SystemdCgroup`). The pod parent is kubelet's
budget. The runtime must not create or kill it.

Controller mount eligibility is separate from final shim placement. Before the sandbox controller isolates its
state-directory mount, it checks two conditions. `HostCgroupParent` must be set, and the runtime name or absolute
`runtime_path` must select `io.containerd.runc.v2` or `containerd-shim-sandboxed-runc-v2`. It then runs the same
`Eligible` check as the shim launcher. When a sandbox is ineligible, the controller leaves mounts unchanged so later
eligible creates still try mount setup. If mount setup fails, the controller logs a warning and lets the launch
continue.

The shim launcher decides placement in this order:

1. Stale bundle record: if `sandbox-reclaim.json` already exists in the bundle, fail the launch and never fall back.
   Recovery uses the bundle record, not the current environment.
2. Pre-claim host support: if `HostCgroupParent` is absent (including from an older daemon), the launcher's effective
   UID is not 0, or unified cgroup v2 is unavailable, keep the existing runc lifecycle.
   (`containerd-shim-sandboxed-runc-v2` itself still requires cgroup v2.)
3. Remapped rootless path: on a remapped rootless host, check all cgroupfs delegation prerequisites first (see
   [Delegation requirements](#delegation-requirements)). If the driver is systemd, `ShimCgroup` is unset or
   `/system.slice`, parent paths are relative or unsafe, or delegation prerequisites are missing, keep the existing runc
   lifecycle. Once the launcher confirms delegation, driver/parent mismatches (such as `.slice` with cgroupfs) or
   overlapping placement fail the launch.
4. Rootful path: on a rootful host, an unset `ShimCgroup` defaults to `/system.slice`. The launcher validates placement
   before it checks parent availability: malformed parent paths, driver/parent mismatches (`.slice` with cgroupfs or
   non-canonical slice with systemd), or overlapping placement (control inside pod parent, or pod parent inside control
   child) fail the launch. It then checks parent availability. An explicitly named `ShimCgroup` that does not exist
   fails the launch. A missing default `/system.slice`, a missing pod parent, a missing `cgroup.kill`, or missing write
   and search access (`W_OK|X_OK`) keeps the existing runc lifecycle.
5. Mount boundary and claims: on an eligible launch, shared mount propagation fails the launch. Otherwise, the launcher
   records both owned children (`PrepareControl`, then `PrepareWorkload`) before it spawns the shim, and `CreateSandbox`
   must match the recorded placement and driver. Any failure after the first claim (`PrepareWorkload`, `clone3`, mounts,
   readiness, or systemd) runs cleanup and fails the launch instead of downgrading.

Preflight checks cannot guarantee that `clone3`, mounts, or the systemd manager will allow the operation. The bundle
lock serializes the two claims with recovery. They are not one atomic filesystem operation.

## Automatic mount boundary

A new mount namespace inherits shared mount relationships. On a node with a shared `/run`, a `shm` tmpfs mount inside
the shim can immediately create a copy on the host. Setting the tmpfs private afterward does not undo that copy. Setting
all of `/` private instead would break Kubernetes volume propagation.

The sandbox controller owns one propagation boundary for its state directory, not one per pod. Before the first eligible
sandbox starts, it isolates `<state>/io.containerd.sandbox.controller.v1.shim`. It reuses a non-shared mount, marks an
existing shared mount at that exact directory private in place, or bind-mounts the directory onto itself and marks the
bind private. Restarts reuse the boundary without stacking mounts.

On an in-place upgrade over a shared parent, a self-bind could hide a running legacy sandbox's namespace pins or shared
memory. The controller refuses that bind while active child mounts exist under the state directory. Drain the legacy
sandboxes that hold mounts under this directory before you start new managed sandboxes. New sandboxes cannot start with
reclamation while the state directory stays on a shared mount. Once those mounts disappear, the next create retries
mount setup automatically without a daemon restart. The controller never changes propagation on `/run` or unrelated
volumes.

The boundary controls which mounts propagate, not which files are visible. Containerd and the shim share the recovery
record and ordinary bundle files. CRI can check bind sources such as `hosts` and the `shm` directory. Only the shim sees
the mounts at `ns/*`, `shm`, and `runtime-state` (a private tmpfs for `runc --root`, never the recovery store).

Each shim still verifies that its containing mount is not shared and that `CreateSandbox` targets the bundle directory
it bootstrapped before it creates pins. On SELinux hosts, the shim labels the private `shm` tmpfs itself. A CRI relabel
of the underlying directory would not label the mount.

## From launch to readiness

1. Start the shim. The launcher creates and records both the control and workload children in `sandbox-reclaim.json`. It
   then passes the open control directory FD to `CLONE_INTO_CGROUP` with `CLONE_NEWNS`. The shim starts inside the
   control cgroup and in its own mount namespace, which removes the post-fork cgroup move window. The launcher waits on
   a readiness pipe until the shim mounts its private `runtime-state` tmpfs.
2. Create the sandbox. Before the shim calls `runc`, it verifies the bundle directory and reopens the recorded workload
   child. That reopen checks the pod parent from `CreateSandbox` and the persisted cgroup driver. Setup and tasks use
   this same child: a directory under cgroupfs, or a nested `.slice` that contains scopes under systemd. Pod metrics
   still come from kubelet's pod parent.
3. Admit tasks. The `StartSandbox` RPC starts the sandbox (including shared PID 1 when configured) and opens the
   in-memory launch gate. Task `Create`, `Start`, and `Exec` hold admission until the RPC completes. The shim supplies
   the workload cgroup path and private `runc` root. `runc` places each container process in its own rootfs and mount
   namespace. A delete of the last task does not close the sandbox.

## Teardown and recovery

### Normal exit

CRI stops tasks and collects exits through the task service. `StopSandbox` closes the launch gate, waits for admitted
operations to drain, and releases sandbox resources. `ShutdownSandbox` ends the shim. Normal task deletion still uses
`runc`. Once the shim disconnects, the same reclaim path removes the empty boundaries and handles any stragglers. The
gate closes at `StopSandbox`, not at the earlier CRI request to stop the first task.

### Lost shim

Live disconnect and daemon-restart restore of an unreachable shim share the same sandbox bundle record. A task
connection close is never authority to kill the sandbox. A managed task's `sandbox-reclaim-task` marker selects task
cleanup only. It unmounts the task rootfs, releases the task bundle, and preserves exit and event rules. The sandbox
record authorizes this sequence:

1. The daemon locks the bundle, reads `sandbox-reclaim.json`, and validates the record before it persists the fence.
   Validation checks the marker version, the `sandbox_id`, the control entry (and optional workload entry), derived
   child names and paths, disjoint placement, and non-zero recorded inodes. A control-only record is valid if creation
   failed before workload setup.
2. The daemon persists `reclaiming: true` so no concurrent or later preparation can succeed for that record.
3. The daemon checks the cgroup v2 environment, then opens and checks each recorded cgroup independently. Each open
   checks that the directory is on `cgroup2fs` and matches the recorded device and inode. An absent cgroup is already
   gone. If one entry fails verification (for example, a replacement cgroup at a reused path), the daemon skips that
   entry, records the error, and reclaims the other verified group.
4. The daemon writes `1` to `cgroup.kill` in each verified subtree. It waits for the control subtree to report
   `populated 0` in `cgroup.events`. Then it writes `1` to `cgroup.kill` in the workload subtree a second time and waits
   for it to empty. A control helper could launch a workload after the first kill, so the second pass runs after the
   last control process exits.
5. The daemon removes verified owned cgroups from the leaves up (workload, then control) and stops the nested systemd
   slice under the systemd driver. It never removes parent cgroups. It returns any recorded verification or removal
   error.
6. After process reclamation succeeds, the daemon runs the shim binary's `delete` subcommand. That `delete` subcommand
   cleans up residual files without a running shim or a working `runc` state directory.

### Incomplete cleanup

An absent cgroup is already gone. An unreadable or invalid record, a cgroup identity mismatch, a kill or removal
failure, or a timeout is an error. On error, containerd keeps the bundle, its work directory, and the record so a later
try can finish cleanup.

Retry works even after the shim leaves the in-memory map. If `Stop` or `Shutdown` finds no registered shim, it calls
`ReclaimIfFenced`. That call resumes only an already fenced record (`reclaiming: true`) and reports errors on unreadable
or invalid records. It leaves a valid, unfenced record (`reclaiming: false`) untouched without a fence or kill, because
a new shim may still start before registration. A failed post-reclaim `delete` also retains the record.

## Code boundaries

- [Sandbox controller](../plugins/sandbox/controller.go) and [runtime v2](../core/runtime/v2/) decide when to recover
  and manage the controller state mount. They own connections, bundle disposal, and event delivery, not cgroup naming or
  systemd policy.
- [Sandbox reclaim](../internal/sandboxreclaim/) owns the recovery record, process boundaries, and Linux cgroup
  operations. `PrepareControl`, `PrepareWorkload`, `Reclaim`, and `ReclaimIfFenced` are the transitions shared across
  processes. The versioned `sandbox-reclaim.json` and its lock live in the sandbox bundle. `sandbox-reclaim-task`
  conveys no kill authority.
- [Shim launcher](../cmd/containerd-shim-sandboxed-runc-v2/manager.go) owns process creation. The
  [sandbox service](../cmd/containerd-shim-sandboxed-runc-v2/sandbox/) owns the live launch gate and private mounts.
  The [task adapter](../cmd/containerd-shim-sandboxed-runc-v2/task.go) applies placement before it delegates to the
  ordinary runc task service. The in-memory gate drains RPCs, while the on-disk fence survives process death.

## Design limitations

- Incomplete publication window: preparation creates a cgroup directory before it atomically records the directory's
  device and inode in `sandbox-reclaim.json`. A crash between directory creation and record publication can leave an
  empty, unrecorded cgroup. Containerd cannot safely adopt that cgroup by name alone.
- Delayed release: uninterruptible (`D`-state) tasks can delay `populated 0` beyond the reclaim timeout. External mount
  references can also delay release of unmounted filesystems.
- State and ownership scope: recovery assumes trusted, host-visible bundle state that survives a daemon restart, not a
  host reboot. CNI, snapshots, metadata, and lifecycle hooks remain with their existing owners. This design adds no new
  `runc` or Kubernetes API.
- Systemd manager scope: the systemd workload driver connects to the host system manager over D-Bus. It identifies a
  workload slice solely by its unit name under kubelet's canonical parent slice. Systemd user-manager delegation is not
  implemented.
- Rootless `exec` budget: `runc` rootless cgroup-join handling can ignore cgroup migration errors on `exec`
  ([runc `setnsProcess` cgroup join](https://github.com/opencontainers/runc/blob/29dd3dc2b13b4123162e5fe132504bb4b15569f1/libcontainer/process_linux.go#L306-L458)).
  This is existing `runc` behavior, not a policy of this design. If migration fails, the `exec` process can stay in the
  sandbox control cgroup instead of the workload cgroup. Do not rely on strict pod-budget containment for rootless
  `exec`. Sandbox teardown still kills it because reclamation kills both the control and workload subtrees.

## Rootless operation

Rootless reclamation supports a daemon that runs as remapped UID 0 in a user namespace with effective `CAP_SYS_ADMIN`
and the **cgroupfs** driver. Non-root daemons without UID 0 in the user namespace, and rootless systemd drivers, keep
the existing runc lifecycle before any claim. A rootful daemon that runs a pod with a user namespace is a different case.

Use one delegated cgroup v2 subtree with the cgroupfs driver (systemd can delegate that subtree for cgroupfs). Place the
daemon in its own leaf, set an explicit delegated `ShimCgroup` outside the pod parent (never `/system.slice`), and have
kubelet supply the pod parent under the same delegation. The delegation can limit the whole runtime, while a
`ShimCgroup` outside the pod parent exempts the shim from the pod's cgroup limits. Keep controller nodes free of
processes when you enable domain controllers. The shim also needs permission to create its mount namespace and mounts.

### Delegation requirements

All preflight conditions below must hold at launch (see [Launch contract](#launch-contract) for fallback and failure
precedence):

- `/sys/fs/cgroup` mounts unified cgroup v2 aligned to the cgroup namespace root (`/`), and the daemon's PID appears in
  its cgroup's `cgroup.procs` under that mount.
- `ShimCgroup` and the pod parent are clean absolute non-root paths, exist as `domain` cgroups (`cgroup.type` is
  `domain`), expose `cgroup.kill`, and allow child creation (`W_OK|X_OK`).
- Both lowest common ancestors (daemon cgroup with `ShimCgroup`, and `ShimCgroup` with pod parent) have writable
  `cgroup.procs`. The kernel requires write access to `cgroup.procs` at the destination and at the lowest common
  ancestor for `CLONE_INTO_CGROUP`
  ([fork placement](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/cgroup/cgroup.c#L7150-L7231))
  and later migrations
  ([placement checks](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/cgroup/cgroup.c#L5656-L5722)).
  With `nsdelegate`, both endpoints must be visible in the cgroup namespace. Two independently delegated units need not
  grant access at their common ancestor.

After the launcher creates each owned child (control and workload), it checks the control files before it admits work.
`cgroup.kill`
([subtree kill](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/cgroup/cgroup.c#L4507-L4575))
and `cgroup.procs` must open for write, and `cgroup.events` must open for read. Failure here triggers cleanup and fails
the launch. A systemd unit with `Delegate=yes`
([systemd delegation](https://systemd.io/CGROUP_DELEGATION/),
[delegated files](https://github.com/systemd/systemd/blob/edac1094f1fda563ca173a78371957876b708c35/src/shared/cgroup-setup.c#L224-L273))
can grant child creation without delegating `cgroup.kill` on the delegation root. With `nsdelegate`, the kernel also
forbids writes to non-delegatable files at a non-init cgroup namespace root
([namespace restrictions](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/cgroup/cgroup.c#L4626-L4638)).
Because the kernel creates child control files with the creator's `fsuid`/`fsgid`
([control file ownership](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/kernel/cgroup/cgroup.c#L4737-L4751)),
the delegate owns the children it creates
([kernel delegation rules](https://docs.kernel.org/admin-guide/cgroup-v2.html#delegation)).

### Recovery and systemd user manager

Recovery uses the same bundle record and kill order. A restarted daemon needs the same cgroup paths, bundle state, and
authority over those cgroups. Lost access after a claim returns an error and preserves the record instead of targeting
an ancestor.

Delegated cgroupfs needs no new privileged helper. The systemd driver through the user manager is not implemented. That
mode would need the owning user manager's D-Bus connection, paths resolved under that manager's delegated root, and a
recoverable manager identity. The current host system-manager connection and unit name alone cannot identify a user's
slice.
