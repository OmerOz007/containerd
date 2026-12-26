//go:build linux

/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package main_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/cgroups/v3"
	sandboxapi "github.com/containerd/containerd/api/runtime/sandbox/v1"
	taskapi "github.com/containerd/containerd/api/runtime/task/v3"
	eventsapi "github.com/containerd/containerd/api/services/ttrpc/events/v1"
	"github.com/containerd/containerd/api/types"
	"github.com/containerd/containerd/api/types/runc/options"
	"github.com/containerd/errdefs"
	"github.com/containerd/ttrpc"
	"github.com/containerd/typeurl/v2"
	"github.com/moby/sys/mountinfo"
	"github.com/moby/sys/user"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/core/events/exchange"
	"github.com/containerd/containerd/v2/core/runtime"
	v2 "github.com/containerd/containerd/v2/core/runtime/v2"
	"github.com/containerd/containerd/v2/core/sandbox"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	ptypes "github.com/containerd/containerd/v2/pkg/protobuf/types"
	"github.com/containerd/containerd/v2/pkg/testutil"
)

// Running these integration tests:
//
// Default rootful (private IPC, cgroupfs):
//
//	sudo go test -v -count=1 ./cmd/containerd-shim-sandboxed-runc-v2 -test.root -run '^TestSandboxReclaim'
//
// Delegated rootless cgroupfs (SystemdCgroup=false; systemd is used only to
// obtain a delegated cgroup v2 subtree for the unprivileged user):
//  1. Start a delegated user scope (e.g. `systemd-run --user --scope -p Delegate=yes`),
//     move the test runner process into a leaf (`<scope>/daemon`), and enable
//     available controllers (`+cpu`, `+memory`, `+pids`) in `<scope>/cgroup.subtree_control`.
//  2. Enter a remapped user namespace with UID 0 mapped to the unprivileged host UID:
//     - Private IPC (default): map UID/GID 0..65535 using authorized subordinate IDs
//     (sandbox setup runs its namespace-pinning container as UID/GID 65535).
//     - Single-ID mapping (`unshare --user --map-root-user --mount`): pass
//     `SANDBOX_RECLAIM_HOST_IPC=1` to explicitly select host IPC (`SCOPE_NODE`).
//  3. Run the test binary with `SANDBOX_RECLAIM_ROOTLESS=1`,
//     `SANDBOX_RECLAIM_CGROUP_PARENT=<scope>`, and `-test.root`.
const (
	reclaimTaskMarker   = "sandbox-reclaim-task"
	testParentMntNSEnv  = "SANDBOX_RECLAIM_PARENT_MNTNS"
	testRestoreHelper   = "SANDBOX_RECLAIM_RESTORE_HELPER"
	testShimBinEnv      = "SANDBOX_RECLAIM_SHIM_BIN"
	testSleeperBinEnv   = "SANDBOX_RECLAIM_SLEEPER_BIN"
	testCgroupParentEnv = "SANDBOX_RECLAIM_CGROUP_PARENT"
	testRootlessEnv     = "SANDBOX_RECLAIM_ROOTLESS"
	testHostIPCEnv      = "SANDBOX_RECLAIM_HOST_IPC"
	testNamespace       = "reclaim-test"
	cgroupRoot          = "/sys/fs/cgroup"
	maxSocketDirLen     = 42
	recoveryWaitTimeout = 20 * time.Second
)

// TestSandboxReclaimCrashDisconnect verifies sandbox reclaim end-to-end
// using the real sandboxed shim, real runc, and real core/runtime/v2.ShimManager
// disconnect recovery after SIGKILLing only the spawned shim.
func TestSandboxReclaimCrashDisconnect(t *testing.T) {
	requireIntegrationPrereqs(t)
	if reexecInIsolatedMountNS(t) {
		return
	}

	env := newIntegrationEnv(t)
	ctx := namespaces.WithNamespace(context.Background(), testNamespace)

	mgr := env.newShimManager()
	live := env.startSandboxWithTwoTasks(t, ctx, mgr)
	env.assertLivePlacementAndMounts(t, live)

	// Snapshot runc invocations before crashing the shim.
	beforeRuncLines := env.runcLogLines(t)
	require.Greater(t, len(beforeRuncLines), 0, "expected runc invocations during sandbox/task startup")

	// Crash ONLY the spawned shim process.
	require.NoError(t, unix.Kill(live.ShimPID, unix.SIGKILL), "SIGKILL shim pid %d", live.ShimPID)

	// Wait for live ShimManager disconnect recovery to reclaim and clean up.
	waitUntil(t, recoveryWaitTimeout, "disconnect recovery", func() error {
		for _, id := range []string{live.SandboxID, live.Task1ID, live.Task2ID} {
			if _, err := mgr.Get(ctx, id); err == nil {
				return fmt.Errorf("shim manager still tracks %s", id)
			}
		}
		if _, err := os.Stat(filepath.Join(cgroupRoot, strings.TrimPrefix(live.ControlCgroup, "/"))); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("control cgroup %s still exists (err=%v)", live.ControlCgroup, err)
		}
		if _, err := os.Stat(filepath.Join(cgroupRoot, strings.TrimPrefix(live.WorkloadCgroup, "/"))); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("workload cgroup %s still exists (err=%v)", live.WorkloadCgroup, err)
		}
		for _, p := range []string{live.SandboxBundle, live.Task1Bundle, live.Task2Bundle} {
			if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("bundle %s still exists (err=%v)", p, err)
			}
		}
		return nil
	})

	env.assertPostCrashInvariants(t, live, beforeRuncLines)
}

// TestSandboxReclaimCrashRestore verifies daemon restart/restore recovery
// (ShimManager.LoadExistingShims) when a sandboxed shim died while containerd
// was not connected, without invoking runc on the crash path.
func TestSandboxReclaimCrashRestore(t *testing.T) {
	requireIntegrationPrereqs(t)
	if reexecInIsolatedMountNS(t) {
		return
	}

	// Subprocess helper mode: start sandbox + 2 tasks inside the caller's
	// isolated mount namespace, write live metadata, and exit without running
	// disconnect cleanup (simulating a containerd restart).
	if metaFile := os.Getenv(testRestoreHelper); metaFile != "" {
		runRestoreSetupHelper(t, metaFile)
		return
	}

	env := newIntegrationEnv(t)
	ctx := namespaces.WithNamespace(context.Background(), testNamespace)

	metaFile := filepath.Join(env.workDir, "restore-meta.json")
	cfgFile := filepath.Join(env.workDir, "restore-cfg.json")
	cfgBytes, err := json.Marshal(restoreHelperConfig{
		WorkDir:     env.workDir,
		StateDir:    env.stateDir,
		RootDir:     env.rootDir,
		SocketDir:   env.socketDir,
		EventsSock:  env.eventsSock,
		ShimBin:     env.shimBin,
		SleeperBin:  env.sleeperBin,
		RuncWrapper: env.runcWrapper,
		ShimParent:  env.shimParent,
		PodParent:   env.podParent,
		HostIPC:     env.hostIPC,
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgFile, cfgBytes, 0o600))

	self, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(self, "-test.v", "-test.root", "-test.run=^TestSandboxReclaimCrashRestore$")
	cmd.Env = append(os.Environ(),
		testRestoreHelper+"="+metaFile,
		"SANDBOX_RECLAIM_RESTORE_CFG="+cfgFile,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("restore setup helper failed: %v\n%s", err, string(out))
	}

	raw, err := os.ReadFile(metaFile)
	require.NoError(t, err)
	var live liveSandbox
	require.NoError(t, json.Unmarshal(raw, &live))

	// Populate the fresh ShimManager's stores as containerd metadata would have.
	env.sandboxStore.put(sandbox.Sandbox{
		ID:      live.SandboxID,
		Runtime: sandbox.RuntimeOpts{Name: env.shimBin},
	})
	env.containerStore.put(containers.Container{
		ID:      live.Task1ID,
		Runtime: containers.RuntimeInfo{Name: env.shimBin},
	})
	env.containerStore.put(containers.Container{
		ID:      live.Task2ID,
		Runtime: containers.RuntimeInfo{Name: env.shimBin},
	})

	env.assertLivePlacementAndMounts(t, &live)

	beforeRuncLines := env.runcLogLines(t)
	require.Greater(t, len(beforeRuncLines), 0, "expected runc invocations during setup")

	// Crash ONLY the spawned shim while no containerd is connected.
	require.NoError(t, unix.Kill(live.ShimPID, unix.SIGKILL), "SIGKILL shim pid %d", live.ShimPID)
	waitProcessDead(t, live.ShimPID, 5*time.Second)

	// Fresh daemon restore path.
	mgr := env.newShimManager()
	require.NoError(t, mgr.LoadExistingShims(ctx, env.stateDir, env.rootDir))

	waitUntil(t, recoveryWaitTimeout, "restore recovery", func() error {
		if _, err := os.Stat(filepath.Join(cgroupRoot, strings.TrimPrefix(live.ControlCgroup, "/"))); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("control cgroup %s still exists (err=%v)", live.ControlCgroup, err)
		}
		if _, err := os.Stat(filepath.Join(cgroupRoot, strings.TrimPrefix(live.WorkloadCgroup, "/"))); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("workload cgroup %s still exists (err=%v)", live.WorkloadCgroup, err)
		}
		for _, p := range []string{live.SandboxBundle, live.Task1Bundle, live.Task2Bundle} {
			if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("bundle %s still exists (err=%v)", p, err)
			}
		}
		return nil
	})

	env.assertPostCrashInvariants(t, &live, beforeRuncLines)
}

// TestSandboxReclaimNormalShutdown verifies ordinary task kill/delete, task
// Shutdown keeping the sandbox alive, and normal StopSandbox/ShutdownSandbox
// convergence with full cgroup and bundle cleanup.
func TestSandboxReclaimNormalShutdown(t *testing.T) {
	requireIntegrationPrereqs(t)
	if reexecInIsolatedMountNS(t) {
		return
	}

	env := newIntegrationEnv(t)
	ctx := namespaces.WithNamespace(context.Background(), testNamespace)

	mgr := env.newShimManager()
	live := env.startSandboxWithTwoTasks(t, ctx, mgr)
	env.assertLivePlacementAndMounts(t, live)

	ttrpcClient, ok := live.sbShim.Client().(*ttrpc.Client)
	require.True(t, ok, "expected *ttrpc.Client")
	taskClient := taskapi.NewTTRPCTaskClient(ttrpcClient)
	sbClient := sandboxapi.NewTTRPCSandboxClient(ttrpcClient)

	// Ordinarily stop and delete the exec process before stopping the tasks.
	_, err := taskClient.Kill(ctx, &taskapi.KillRequest{
		ID:     live.Task1ID,
		ExecID: live.ExecID,
		Signal: uint32(unix.SIGKILL),
	})
	require.NoError(t, err, "kill exec %s", live.ExecID)

	_, err = taskClient.Wait(ctx, &taskapi.WaitRequest{
		ID:     live.Task1ID,
		ExecID: live.ExecID,
	})
	require.NoError(t, err, "wait exec %s", live.ExecID)

	_, err = taskClient.Delete(ctx, &taskapi.DeleteRequest{
		ID:     live.Task1ID,
		ExecID: live.ExecID,
	})
	require.NoError(t, err, "delete exec %s", live.ExecID)
	waitProcessDead(t, live.ExecPID, 5*time.Second)
	require.NoError(t, unix.Kill(live.Task1PID, 0), "task1 should remain alive after exec delete")

	// Ordinarily stop and delete both tasks.
	for _, taskID := range []string{live.Task1ID, live.Task2ID} {
		_, err := taskClient.Kill(ctx, &taskapi.KillRequest{
			ID:     taskID,
			Signal: uint32(unix.SIGKILL),
			All:    true,
		})
		require.NoError(t, err, "kill task %s", taskID)

		_, err = taskClient.Wait(ctx, &taskapi.WaitRequest{ID: taskID})
		require.NoError(t, err, "wait task %s", taskID)

		_, err = taskClient.Delete(ctx, &taskapi.DeleteRequest{ID: taskID})
		require.NoError(t, err, "delete task %s", taskID)

		// Task Shutdown must not kill the sandbox shim.
		_, err = taskClient.Shutdown(ctx, &taskapi.ShutdownRequest{ID: taskID})
		require.NoError(t, err, "shutdown task %s", taskID)

		require.NoError(t, mgr.Delete(ctx, taskID), "shim manager delete task %s", taskID)
	}

	// Sandbox must still respond after task deletions.
	_, err = sbClient.PingSandbox(ctx, &sandboxapi.PingRequest{SandboxID: live.SandboxID})
	require.NoError(t, err, "sandbox should remain alive after ordinary task deletes")

	// Normal sandbox stop + shutdown.
	_, err = sbClient.StopSandbox(ctx, &sandboxapi.StopSandboxRequest{SandboxID: live.SandboxID})
	require.NoError(t, err, "StopSandbox")

	_, err = sbClient.ShutdownSandbox(ctx, &sandboxapi.ShutdownSandboxRequest{SandboxID: live.SandboxID})
	if err != nil && !errors.Is(err, ttrpc.ErrClosed) {
		require.NoError(t, err, "ShutdownSandbox")
	}

	// Delete the sandbox shim from ShimManager (or wait for disconnect cleanup).
	_ = mgr.Delete(ctx, live.SandboxID)

	waitUntil(t, recoveryWaitTimeout, "normal shutdown convergence", func() error {
		if unix.Kill(live.ShimPID, 0) == nil {
			return fmt.Errorf("shim pid %d still alive", live.ShimPID)
		}
		if _, err := os.Stat(filepath.Join(cgroupRoot, strings.TrimPrefix(live.ControlCgroup, "/"))); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("control cgroup %s still exists (err=%v)", live.ControlCgroup, err)
		}
		if _, err := os.Stat(filepath.Join(cgroupRoot, strings.TrimPrefix(live.WorkloadCgroup, "/"))); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("workload cgroup %s still exists (err=%v)", live.WorkloadCgroup, err)
		}
		return nil
	})

	env.assertSiblingsAlive(t)
}

func requireIntegrationPrereqs(t *testing.T) {
	t.Helper()
	testutil.RequiresRoot(t)
	if cgroups.Mode() != cgroups.Unified {
		t.Skip("sandbox reclaim integration test requires cgroup v2 unified hierarchy")
	}
	if _, err := findRunc(); err != nil {
		t.Skipf("runc not available: %v", err)
	}
	_ = parseIntegrationOptions(t)
}

// reexecInIsolatedMountNS re-execs the current test inside a private CLONE_NEWNS
// mount namespace so the test can set up a dedicated private self-bind mount for
// its scratch state directory without modifying host mount propagation or
// leaving global mounts on the host. It records the invoker's mount namespace
// identity so the child can verify it actually runs in a distinct mount
// namespace before touching mount propagation.
func reexecInIsolatedMountNS(t *testing.T) bool {
	t.Helper()
	selfNS, err := os.Readlink("/proc/self/ns/mnt")
	require.NoError(t, err)
	if parentNS := os.Getenv(testParentMntNSEnv); parentNS != "" && parentNS != selfNS {
		return false
	}
	self, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(self, "-test.v", "-test.root", "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), testParentMntNSEnv+"="+selfNS)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Unshareflags: syscall.CLONE_NEWNS,
	}
	out, err := cmd.CombinedOutput()
	if len(out) > 0 {
		t.Logf("\n%s", string(out))
	}
	require.NoError(t, err, "isolated mount-ns test %s failed", t.Name())
	return true
}

type integrationEnv struct {
	workDir     string
	stateDir    string
	rootDir     string
	socketDir   string
	eventsSock  string
	shimBin     string
	sleeperBin  string
	runcWrapper string
	runcLog     string

	cgParent    string
	hostIPC     bool
	cgBase      string
	shimParent  string
	podParent   string
	shimSibling string
	podSibling  string
	shimSibPID  int
	podSibPID   int

	sandboxStore   *memSandboxStore
	containerStore *memContainerStore
	events         *exchange.Exchange
}

type liveSandbox struct {
	SandboxID      string
	Task1ID        string
	Task2ID        string
	ExecID         string
	SandboxBundle  string
	Task1Bundle    string
	Task2Bundle    string
	ShimPID        int
	Task1PID       int
	Task2PID       int
	ExecPID        int
	ControlCgroup  string
	WorkloadCgroup string
	Task1Cgroup    string
	Task2Cgroup    string
	ExecCgroup     string
	HostIPC        bool

	sbShim v2.ShimInstance `json:"-"`
}

type restoreHelperConfig struct {
	WorkDir     string
	StateDir    string
	RootDir     string
	SocketDir   string
	EventsSock  string
	ShimBin     string
	SleeperBin  string
	RuncWrapper string
	ShimParent  string
	PodParent   string
	HostIPC     bool
}

func newIntegrationEnv(t *testing.T) *integrationEnv {
	t.Helper()
	opts := parseIntegrationOptions(t)

	// Verify we are genuinely in a child mount namespace distinct from the
	// invoker before disconnecting outbound mount propagation. Host mount
	// propagation is never touched.
	parentNS := os.Getenv(testParentMntNSEnv)
	selfNS, err := os.Readlink("/proc/self/ns/mnt")
	require.NoError(t, err)
	require.NotEmpty(t, parentNS, "missing parent mount namespace identity")
	require.NotEqual(t, parentNS, selfNS, "refusing to modify mount propagation in invoker mount namespace %s", selfNS)

	require.NoError(t, unix.Mount("", "/", "", unix.MS_REC|unix.MS_SLAVE, ""), "mark / rslave inside isolated test mount namespace")

	workDir := mkShortWorkDir(t)
	stateDir := filepath.Join(workDir, "state")
	rootDir := filepath.Join(workDir, "root")
	socketDir := filepath.Join(workDir, "s")
	binDir := filepath.Join(workDir, "bin")

	require.LessOrEqual(t, len(socketDir), maxSocketDirLen, "socketDir %q exceeds maxSocketDirLen %d", socketDir, maxSocketDirLen)

	for _, d := range []string{stateDir, rootDir, socketDir, binDir} {
		require.NoError(t, os.MkdirAll(d, 0o700))
	}

	// Self-bind stateDir and mark ONLY stateDir private inside this isolated
	// test mount namespace. Bootstrap requires the sandbox bundle's containing
	// mount to be private or slave so shim mounts never propagate out.
	require.NoError(t, unix.Mount(stateDir, stateDir, "", unix.MS_BIND, ""), "self-bind scratch stateDir")
	require.NoError(t, unix.Mount("", stateDir, "", unix.MS_PRIVATE, ""), "mark scratch stateDir private")

	t.Cleanup(func() {
		_ = unix.Unmount(stateDir, unix.MNT_DETACH)
		_ = os.RemoveAll(workDir)
	})

	// Verify stateDir is a non-shared mount in our isolated test mount namespace.
	assertStateMountPrivate(t, stateDir)

	shimBin := resolveOrBuildShim(t, binDir)
	sleeperBin := resolveOrBuildSleeper(t, binDir)

	realRunc, err := findRunc()
	require.NoError(t, err)
	runcLog := filepath.Join(workDir, "runc.log")
	require.NoError(t, os.WriteFile(runcLog, nil, 0o600))
	runcWrapper := filepath.Join(binDir, "runc-wrapper")
	wrapperScript := fmt.Sprintf("#!/bin/sh\nprintf '%%s %%s\\n' \"$$\" \"$*\" >> %q\nexec %q \"$@\"\n", runcLog, realRunc)
	require.NoError(t, os.WriteFile(runcWrapper, []byte(wrapperScript), 0o755))

	eventsSock := filepath.Join(workDir, "events.sock")
	startNoopEventsServer(t, eventsSock)

	env := &integrationEnv{
		workDir:        workDir,
		stateDir:       stateDir,
		rootDir:        rootDir,
		socketDir:      socketDir,
		eventsSock:     eventsSock,
		shimBin:        shimBin,
		sleeperBin:     sleeperBin,
		runcWrapper:    runcWrapper,
		runcLog:        runcLog,
		cgParent:       opts.cgroupParent,
		hostIPC:        opts.hostIPC,
		sandboxStore:   newMemSandboxStore(),
		containerStore: newMemContainerStore(),
		events:         exchange.NewExchange(),
	}
	env.setupCgroupsAndSiblings(t)
	return env
}

// mkShortWorkDir creates an exclusive scratch directory short enough for
// socketDir (<workDir>/s) to stay within maxSocketDirLen (42 bytes).
// Prefers TMPDIR when short enough and usable, otherwise falls back to /var/tmp.
func mkShortWorkDir(t *testing.T) string {
	t.Helper()
	var bases []string
	if tmpDir := os.Getenv("TMPDIR"); tmpDir != "" && filepath.IsAbs(tmpDir) {
		// Reserve space for "/sr-" + random suffix + "/s".
		if len(filepath.Clean(tmpDir))+18 <= maxSocketDirLen {
			bases = append(bases, filepath.Clean(tmpDir))
		}
	}
	bases = append(bases, "/var/tmp")
	for _, base := range bases {
		if dir, err := os.MkdirTemp(base, "sr-"); err == nil {
			if len(filepath.Join(dir, "s")) <= maxSocketDirLen {
				return dir
			}
			_ = os.RemoveAll(dir)
		}
	}
	t.Fatalf("failed to create short exclusive work directory (max socketDir len %d)", maxSocketDirLen)
	return ""
}

func (e *integrationEnv) setupCgroupsAndSiblings(t *testing.T) {
	t.Helper()
	parentRel := "/"
	parentAbs := cgroupRoot
	if e.cgParent != "" {
		parentRel = e.cgParent
		parentAbs = filepath.Join(cgroupRoot, strings.TrimPrefix(parentRel, "/"))
	}
	cgBaseAbs, err := os.MkdirTemp(parentAbs, "ctrd-sr-test-")
	require.NoError(t, err, "create exclusive test cgroup base under %s", parentAbs)
	e.cgBase = path.Join(parentRel, filepath.Base(cgBaseAbs))
	e.shimParent = e.cgBase + "/shim-parent"
	e.podParent = e.cgBase + "/pod-parent"
	e.shimSibling = e.shimParent + "/sibling"
	e.podSibling = e.podParent + "/sibling"

	for _, rel := range []string{e.shimParent, e.podParent, e.shimSibling, e.podSibling} {
		require.NoError(t, os.Mkdir(filepath.Join(cgroupRoot, strings.TrimPrefix(rel, "/")), 0o755))
	}
	// Propagate available controllers only on our exclusive test children so
	// runc can configure container resources without touching the parent cgroup.
	enableSubtreeControllers(t, cgBaseAbs)
	enableSubtreeControllers(t, filepath.Join(cgroupRoot, strings.TrimPrefix(e.podParent, "/")))

	var sibCmds []*exec.Cmd
	startSibling := func(cgRel string) int {
		cmd := exec.Command(e.sleeperBin)
		require.NoError(t, cmd.Start())
		sibCmds = append(sibCmds, cmd)
		procsPath := filepath.Join(cgroupRoot, strings.TrimPrefix(cgRel, "/"), "cgroup.procs")
		require.NoError(t, os.WriteFile(procsPath, []byte(fmt.Sprintf("%d\n", cmd.Process.Pid)), 0o644))
		return cmd.Process.Pid
	}

	e.shimSibPID = startSibling(e.shimSibling)
	e.podSibPID = startSibling(e.podSibling)

	t.Cleanup(func() {
		for _, c := range sibCmds {
			if c.Process != nil {
				_ = c.Process.Kill()
				_, _ = c.Process.Wait()
			}
		}
		removeCgroupTree(cgBaseAbs)
	})
}

func (e *integrationEnv) newShimManager() *v2.ShimManager {
	mgr, err := v2.NewShimManager(&v2.ManagerConfig{
		Store:        e.containerStore,
		Events:       e.events,
		Address:      e.eventsSock,
		TTRPCAddress: e.eventsSock,
		SocketDir:    e.socketDir,
		SandboxStore: e.sandboxStore,
		ShimEnv: []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		},
	})
	if err != nil {
		panic(err)
	}
	return mgr
}

func (e *integrationEnv) startSandboxWithTwoTasks(t *testing.T, ctx context.Context, mgr *v2.ShimManager) *liveSandbox {
	t.Helper()
	suffix := strings.TrimPrefix(filepath.Base(e.workDir), "sr-")
	sandboxID := "sb-" + suffix
	task1ID := "task1-" + suffix
	task2ID := "task2-" + suffix

	runcOpts := &options.Options{
		BinaryName: e.runcWrapper,
		ShimCgroup: e.shimParent,
	}
	runcOptsAny, err := typeurl.MarshalAny(runcOpts)
	require.NoError(t, err)

	sbBundle, err := v2.NewBundle(ctx, e.rootDir, e.stateDir, sandboxID, nil)
	require.NoError(t, err)

	e.sandboxStore.put(sandbox.Sandbox{
		ID:      sandboxID,
		Runtime: sandbox.RuntimeOpts{Name: e.shimBin},
	})

	sbShim, err := mgr.StartSandbox(ctx, sandboxID, sbBundle, runtime.CreateOpts{
		Runtime:        e.shimBin,
		RuntimeOptions: runcOptsAny,
	}, &types.LinuxSandboxConfig{
		HostCgroupParent: e.podParent,
	})
	require.NoError(t, err, "start sandbox shim")

	ttrpcClient, ok := sbShim.Client().(*ttrpc.Client)
	require.True(t, ok, "expected *ttrpc.Client from sandbox shim")
	sbClient := sandboxapi.NewTTRPCSandboxClient(ttrpcClient)
	taskClient := taskapi.NewTTRPCTaskClient(ttrpcClient)

	oomZero := int32(0)
	runcSbCfg, err := typeurl.MarshalAnyToProto(&types.RuncSandboxConfig{
		OomScoreAdj: &oomZero,
	})
	require.NoError(t, err)

	ipcScope := types.LinuxNamespace_SCOPE_SANDBOX
	if e.hostIPC {
		ipcScope = types.LinuxNamespace_SCOPE_NODE
	}

	_, err = sbClient.CreateSandbox(ctx, &sandboxapi.CreateSandboxRequest{
		SandboxID:  sandboxID,
		BundlePath: sbBundle.Path,
		Sandbox: &types.Sandbox{
			SandboxID: sandboxID,
			Extensions: map[string]*ptypes.Any{
				"containerd.types.RuncSandboxConfig": runcSbCfg,
			},
			Config: &types.SandboxConfig{
				Linux: &types.LinuxSandboxConfig{
					HostCgroupParent: e.podParent,
					Namespaces: []*types.LinuxNamespace{
						{Type: string(specs.NetworkNamespace), Scope: types.LinuxNamespace_SCOPE_NODE},
						{Type: string(specs.IPCNamespace), Scope: ipcScope},
						{Type: string(specs.PIDNamespace), Scope: types.LinuxNamespace_SCOPE_CONTAINER},
					},
				},
			},
		},
	})
	require.NoError(t, err, "CreateSandbox")

	startResp, err := sbClient.StartSandbox(ctx, &sandboxapi.StartSandboxRequest{SandboxID: sandboxID})
	require.NoError(t, err, "StartSandbox")

	connResp, err := taskClient.Connect(ctx, &taskapi.ConnectRequest{ID: sandboxID})
	require.NoError(t, err, "task.Connect for shim PID")
	shimPID := int(connResp.GetShimPid())
	require.Greater(t, shimPID, 1, "expected valid shim PID")

	addr, ver := sbShim.Endpoint()

	startTask := func(taskID string) (string, int) {
		rootfsSrc := e.prepareMinimalRootfs(t, taskID)
		spec := buildTaskSpec(taskID, filepath.Join(e.podParent, taskID), startResp.GetAttachments())
		specAny, err := typeurl.MarshalAny(&spec)
		require.NoError(t, err)

		tb, err := v2.NewBundle(ctx, e.rootDir, e.stateDir, taskID, specAny)
		require.NoError(t, err)

		e.containerStore.put(containers.Container{
			ID:      taskID,
			Runtime: containers.RuntimeInfo{Name: e.shimBin},
		})

		_, err = mgr.Start(ctx, taskID, tb, runtime.CreateOpts{
			Spec:           specAny,
			Runtime:        e.shimBin,
			RuntimeOptions: runcOptsAny,
			SandboxID:      sandboxID,
			Address:        addr,
			Version:        uint32(ver),
		})
		require.NoError(t, err, "join task %s to sandbox shim", taskID)

		taskOptsProto, err := typeurl.MarshalAnyToProto(&options.Options{
			BinaryName: e.runcWrapper,
		})
		require.NoError(t, err)

		createResp, err := taskClient.Create(ctx, &taskapi.CreateTaskRequest{
			ID:     taskID,
			Bundle: tb.Path,
			Rootfs: []*types.Mount{
				{
					Type:    "bind",
					Source:  rootfsSrc,
					Options: []string{"rbind", "ro"},
				},
			},
			Options: taskOptsProto,
		})
		require.NoError(t, err, "task.Create %s", taskID)

		startTaskResp, err := taskClient.Start(ctx, &taskapi.StartRequest{ID: taskID})
		require.NoError(t, err, "task.Start %s", taskID)
		pid := int(startTaskResp.GetPid())
		if pid == 0 {
			pid = int(createResp.GetPid())
		}
		require.Greater(t, pid, 1, "expected valid PID for %s", taskID)
		return tb.Path, pid
	}

	task1Bundle, task1PID := startTask(task1ID)
	task2Bundle, task2PID := startTask(task2ID)

	execID := "exec1-" + suffix
	execSpecAny, err := typeurl.MarshalAnyToProto(&specs.Process{
		Terminal: false,
		User:     specs.User{UID: 0, GID: 0},
		Args:     []string{"/sleeper"},
		Env:      []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"},
		Cwd:      "/",
	})
	require.NoError(t, err)
	_, err = taskClient.Exec(ctx, &taskapi.ExecProcessRequest{
		ID:       task1ID,
		ExecID:   execID,
		Terminal: false,
		Spec:     execSpecAny,
	})
	require.NoError(t, err, "task.Exec %s in %s", execID, task1ID)

	startExecResp, err := taskClient.Start(ctx, &taskapi.StartRequest{
		ID:     task1ID,
		ExecID: execID,
	})
	require.NoError(t, err, "task.Start exec %s in %s", execID, task1ID)
	execPID := int(startExecResp.GetPid())
	require.Greater(t, execPID, 1, "expected valid PID for exec %s", execID)
	require.NotEqual(t, task1PID, execPID, "exec PID must be distinct from task1 init PID")

	controlCG := readProcCgroup(t, shimPID)
	task1CG := readProcCgroup(t, task1PID)
	task2CG := readProcCgroup(t, task2PID)
	execCG := readProcCgroup(t, execPID)
	workloadCG := workloadParentUnder(t, e.podParent, task1CG)

	return &liveSandbox{
		SandboxID:      sandboxID,
		Task1ID:        task1ID,
		Task2ID:        task2ID,
		ExecID:         execID,
		SandboxBundle:  sbBundle.Path,
		Task1Bundle:    task1Bundle,
		Task2Bundle:    task2Bundle,
		ShimPID:        shimPID,
		Task1PID:       task1PID,
		Task2PID:       task2PID,
		ExecPID:        execPID,
		ControlCgroup:  controlCG,
		WorkloadCgroup: workloadCG,
		Task1Cgroup:    task1CG,
		Task2Cgroup:    task2CG,
		ExecCgroup:     execCG,
		HostIPC:        e.hostIPC,
		sbShim:         sbShim,
	}
}

func (e *integrationEnv) assertLivePlacementAndMounts(t *testing.T, live *liveSandbox) {
	t.Helper()

	// 1. Real kernel cgroup placement: control under shimParent, workload under podParent.
	require.True(t, isStrictChild(live.ControlCgroup, e.shimParent),
		"shim cgroup %q must be strict descendant of shimParent %q", live.ControlCgroup, e.shimParent)
	require.NotEqual(t, e.shimSibling, live.ControlCgroup)

	require.True(t, isStrictChild(live.Task1Cgroup, e.podParent),
		"task1 cgroup %q must be strict descendant of podParent %q", live.Task1Cgroup, e.podParent)
	require.True(t, isStrictChild(live.Task2Cgroup, e.podParent),
		"task2 cgroup %q must be strict descendant of podParent %q", live.Task2Cgroup, e.podParent)
	require.Equal(t, live.WorkloadCgroup, workloadParentUnder(t, e.podParent, live.Task2Cgroup),
		"both tasks must share the same owned workload group under podParent %q (task1=%q task2=%q)",
		e.podParent, live.Task1Cgroup, live.Task2Cgroup)
	require.Equal(t, live.Task1Cgroup, live.ExecCgroup,
		"exec process cgroup %q must match task1 cgroup %q under workload subtree", live.ExecCgroup, live.Task1Cgroup)
	require.Equal(t, live.Task1Cgroup, readProcCgroup(t, live.ExecPID),
		"live exec pid %d must remain in task1 cgroup %q", live.ExecPID, live.Task1Cgroup)
	require.NotEqual(t, live.ControlCgroup, live.ExecCgroup,
		"exec process must not reside in sandbox control cgroup %q", live.ControlCgroup)
	require.False(t, isStrictChild(live.ExecCgroup, e.shimParent),
		"exec process cgroup %q must not be under shimParent %q", live.ExecCgroup, e.shimParent)
	require.NotEqual(t, e.podSibling, live.WorkloadCgroup)

	// 2. Recovery metadata and regular host-visible attachment files exist in daemon view.
	markerData, err := os.ReadFile(filepath.Join(live.SandboxBundle, sandboxreclaim.Marker))
	require.NoError(t, err, "sandbox reclaim marker must exist")
	var marker struct {
		Version   int    `json:"version"`
		SandboxID string `json:"sandbox_id"`
		Control   struct {
			Path string `json:"path"`
		} `json:"control"`
		Workload struct {
			Path string `json:"path"`
		} `json:"workload"`
	}
	require.NoError(t, json.Unmarshal(markerData, &marker), "sandbox reclaim marker must be valid JSON")
	require.Equal(t, 1, marker.Version, "unexpected sandbox reclaim marker version")
	require.Equal(t, live.SandboxID, marker.SandboxID, "marker sandbox_id mismatch")
	require.Equal(t, live.ControlCgroup, marker.Control.Path, "marker control cgroup mismatch")
	require.Equal(t, live.WorkloadCgroup, marker.Workload.Path, "marker workload cgroup mismatch")

	for _, tb := range []string{live.Task1Bundle, live.Task2Bundle} {
		_, err := os.Stat(filepath.Join(tb, reclaimTaskMarker))
		require.NoError(t, err, "task bundle %s must contain %s marker", tb, reclaimTaskMarker)
	}

	for _, name := range []string{"hostname", "hosts", "resolv.conf"} {
		_, err := os.Stat(filepath.Join(live.SandboxBundle, name))
		require.NoError(t, err, "host-visible attachment/dir %s must exist in sandbox bundle", name)
	}
	for _, name := range []string{"shm", "ns"} {
		_, err := os.Stat(filepath.Join(live.SandboxBundle, name))
		if live.HostIPC {
			require.True(t, errors.Is(err, fs.ErrNotExist), "host-IPC sandbox bundle must not create private %s entry (err=%v)", name, err)
		} else {
			require.NoError(t, err, "host-visible attachment/dir %s must exist in sandbox bundle", name)
		}
	}

	// 3. No sandbox-owned pin, shm, or runtime-state mounts visible outside shim mount namespace,
	// while the shim's own mount namespace holds private runtime-state (and private shm/pins when !HostIPC).
	mounts, err := mountinfo.GetMounts(nil)
	require.NoError(t, err)
	runtimeStatePath := filepath.Join(live.SandboxBundle, "runtime-state")
	shmPath := filepath.Join(live.SandboxBundle, "shm")
	nsPath := filepath.Join(live.SandboxBundle, "ns")
	ipcPinPath := filepath.Join(nsPath, "ipc")
	forbiddenPrefixes := []string{nsPath, shmPath, runtimeStatePath}
	for _, m := range mounts {
		for _, prefix := range forbiddenPrefixes {
			if m.Mountpoint == prefix || strings.HasPrefix(m.Mountpoint, prefix+"/") {
				t.Fatalf("sandbox-owned mount leaked into daemon mount namespace: %s (fstype=%s)", m.Mountpoint, m.FSType)
			}
		}
	}

	shimMountFile, err := os.Open(fmt.Sprintf("/proc/%d/mountinfo", live.ShimPID))
	require.NoError(t, err, "open shim mountinfo for pid %d", live.ShimPID)
	defer shimMountFile.Close()
	shimMounts, err := mountinfo.GetMountsFromReader(shimMountFile, nil)
	require.NoError(t, err, "parse shim mountinfo for pid %d", live.ShimPID)
	var hasPrivateRuntimeState, hasPrivateShm, hasIPCPin bool
	for _, m := range shimMounts {
		switch {
		case m.Mountpoint == runtimeStatePath && m.FSType == "tmpfs":
			hasPrivateRuntimeState = true
		case m.Mountpoint == shmPath && m.FSType == "tmpfs":
			hasPrivateShm = true
		case m.Mountpoint == ipcPinPath:
			hasIPCPin = true
		}
		if live.HostIPC && (m.Mountpoint == shmPath || m.Mountpoint == nsPath || strings.HasPrefix(m.Mountpoint, nsPath+"/")) {
			t.Fatalf("host-IPC sandbox shim must not mount private IPC/pin path: %s (fstype=%s)", m.Mountpoint, m.FSType)
		}
	}
	require.True(t, hasPrivateRuntimeState, "shim pid %d must hold private tmpfs mount at %s", live.ShimPID, runtimeStatePath)
	if !live.HostIPC {
		require.True(t, hasPrivateShm, "private-IPC shim pid %d must hold private tmpfs mount at %s", live.ShimPID, shmPath)
		require.True(t, hasIPCPin, "private-IPC shim pid %d must hold IPC namespace pin at %s", live.ShimPID, ipcPinPath)
	}

	// 4. Both tasks, exec process, and both siblings are alive.
	require.NoError(t, unix.Kill(live.Task1PID, 0), "task1 should be alive")
	require.NoError(t, unix.Kill(live.Task2PID, 0), "task2 should be alive")
	require.NoError(t, unix.Kill(live.ExecPID, 0), "exec process should be alive")
	e.assertSiblingsAlive(t)
}

func (e *integrationEnv) assertPostCrashInvariants(t *testing.T, live *liveSandbox, beforeRuncLines []string) {
	t.Helper()

	// Both tasks, exec process, and the shim must be dead.
	for name, pid := range map[string]int{
		"shim":  live.ShimPID,
		"task1": live.Task1PID,
		"task2": live.Task2PID,
		"exec":  live.ExecPID,
	} {
		err := unix.Kill(pid, 0)
		require.True(t, errors.Is(err, syscall.ESRCH), "%s pid %d should be dead, got err=%v", name, pid, err)
	}

	// Owned cgroups gone; parents intact.
	for _, cg := range []string{live.ControlCgroup, live.WorkloadCgroup, live.Task1Cgroup, live.Task2Cgroup} {
		_, err := os.Stat(filepath.Join(cgroupRoot, strings.TrimPrefix(cg, "/")))
		require.True(t, errors.Is(err, fs.ErrNotExist), "owned cgroup %s must be removed, err=%v", cg, err)
	}
	for _, parent := range []string{e.shimParent, e.podParent} {
		_, err := os.Stat(filepath.Join(cgroupRoot, strings.TrimPrefix(parent, "/")))
		require.NoError(t, err, "parent cgroup %s must remain", parent)
	}

	// Unrelated siblings must remain alive and untouched.
	e.assertSiblingsAlive(t)

	// Zero runc invocations on the crash path.
	afterRuncLines := e.runcLogLines(t)
	if len(afterRuncLines) != len(beforeRuncLines) {
		extra := afterRuncLines[len(beforeRuncLines):]
		t.Fatalf("expected 0 runc invocations on crash recovery path, got %d:\n%s",
			len(extra), strings.Join(extra, "\n"))
	}
}

func (e *integrationEnv) assertSiblingsAlive(t *testing.T) {
	t.Helper()
	require.NoError(t, unix.Kill(e.shimSibPID, 0), "shim-parent sibling pid %d must stay alive", e.shimSibPID)
	require.NoError(t, unix.Kill(e.podSibPID, 0), "pod-parent sibling pid %d must stay alive", e.podSibPID)
	require.Equal(t, e.shimSibling, readProcCgroup(t, e.shimSibPID))
	require.Equal(t, e.podSibling, readProcCgroup(t, e.podSibPID))
}

func (e *integrationEnv) runcLogLines(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(e.runcLog)
	require.NoError(t, err)
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" {
			lines = append(lines, s)
		}
	}
	require.NoError(t, sc.Err())
	return lines
}

func (e *integrationEnv) prepareMinimalRootfs(t *testing.T, taskID string) string {
	t.Helper()
	dir := filepath.Join(e.workDir, "rootfs-"+taskID)
	for _, sub := range []string{"proc", "dev", "dev/pts", "dev/shm", "etc"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o755))
	}
	for _, f := range []string{"etc/hostname", "etc/hosts", "etc/resolv.conf"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, f), nil, 0o644))
	}
	src, err := os.ReadFile(e.sleeperBin)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sleeper"), src, 0o755))
	return dir
}

func runRestoreSetupHelper(t *testing.T, metaFile string) {
	t.Helper()
	cfgBytes, err := os.ReadFile(os.Getenv("SANDBOX_RECLAIM_RESTORE_CFG"))
	require.NoError(t, err)
	var cfg restoreHelperConfig
	require.NoError(t, json.Unmarshal(cfgBytes, &cfg))

	env := &integrationEnv{
		workDir:        cfg.WorkDir,
		stateDir:       cfg.StateDir,
		rootDir:        cfg.RootDir,
		socketDir:      cfg.SocketDir,
		eventsSock:     cfg.EventsSock,
		shimBin:        cfg.ShimBin,
		sleeperBin:     cfg.SleeperBin,
		runcWrapper:    cfg.RuncWrapper,
		shimParent:     cfg.ShimParent,
		podParent:      cfg.PodParent,
		hostIPC:        cfg.HostIPC,
		sandboxStore:   newMemSandboxStore(),
		containerStore: newMemContainerStore(),
		events:         exchange.NewExchange(),
	}

	ctx := namespaces.WithNamespace(context.Background(), testNamespace)
	mgr := env.newShimManager()
	live := env.startSandboxWithTwoTasks(t, ctx, mgr)

	out, err := json.Marshal(live)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(metaFile, out, 0o600))
	// Exit directly so shim keeps running and no disconnect cleanup fires.
	os.Exit(0)
}

func buildTaskSpec(taskID, cgroupsPath string, att *types.SandboxAttachments) specs.Spec {
	mounts := []specs.Mount{
		{Destination: "/proc", Type: "proc", Source: "proc"},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
	}
	for _, m := range att.GetMounts() {
		opts := append([]string{"rbind"}, m.GetOptions()...)
		mounts = append(mounts, specs.Mount{
			Destination: m.GetTarget(),
			Type:        m.GetType(),
			Source:      m.GetSource(),
			Options:     opts,
		})
	}

	nsList := []specs.LinuxNamespace{
		{Type: specs.MountNamespace},
		{Type: specs.PIDNamespace},
	}
	for _, ns := range att.GetLinuxNamespaces() {
		if ns.GetType() == string(specs.IPCNamespace) && ns.GetPath() != "" {
			nsList = append(nsList, specs.LinuxNamespace{
				Type: specs.IPCNamespace,
				Path: ns.GetPath(),
			})
		}
	}

	return specs.Spec{
		Version: specs.Version,
		Root: &specs.Root{
			Path:     "rootfs",
			Readonly: true,
		},
		Process: &specs.Process{
			Terminal: false,
			User:     specs.User{UID: 0, GID: 0},
			Args:     []string{"/sleeper"},
			Env:      []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"},
			Cwd:      "/",
		},
		Mounts: mounts,
		Linux: &specs.Linux{
			CgroupsPath: cgroupsPath,
			Namespaces:  nsList,
		},
	}
}

type integrationOptions struct {
	requireRootless bool
	hostIPC         bool
	cgroupParent    string
}

func parseIntegrationOptions(t *testing.T) integrationOptions {
	t.Helper()
	opts := integrationOptions{
		requireRootless: parseBoolEnv(t, testRootlessEnv),
		hostIPC:         parseBoolEnv(t, testHostIPCEnv),
	}
	if v := strings.TrimSpace(os.Getenv(testCgroupParentEnv)); v != "" {
		opts.cgroupParent = validateDelegatedCgroupParent(t, v)
	}
	remapped := isRemappedUserNS(t)
	if opts.requireRootless {
		require.True(t, remapped, "%s=1 requires a remapped UID 0 user namespace (non-root host UID)", testRootlessEnv)
		require.NotEmpty(t, opts.cgroupParent, "%s=1 requires explicit %s", testRootlessEnv, testCgroupParentEnv)
	}
	if opts.hostIPC {
		require.True(t, remapped, "%s=1 is only valid in a remapped UID 0 user namespace", testHostIPCEnv)
	}
	if remapped {
		require.NotEmpty(t, opts.cgroupParent, "remapped user namespace requires explicit %s", testCgroupParentEnv)
	}
	return opts
}

func parseBoolEnv(t *testing.T, name string) bool {
	t.Helper()
	switch v := strings.TrimSpace(os.Getenv(name)); v {
	case "", "0":
		return false
	case "1":
		return true
	default:
		t.Fatalf("%s must be 0 or 1, got %q", name, v)
		return false
	}
}

func validateDelegatedCgroupParent(t *testing.T, raw string) string {
	t.Helper()
	require.True(t, strings.HasPrefix(raw, "/"), "%s %q must be an absolute cgroup path", testCgroupParentEnv, raw)
	require.False(t, strings.ContainsRune(raw, 0), "%s %q must not contain NUL bytes", testCgroupParentEnv, raw)
	for _, seg := range strings.Split(raw, "/") {
		require.NotEqual(t, "..", seg, "%s %q must not contain traversal segments", testCgroupParentEnv, raw)
	}
	clean := path.Clean(raw)
	require.Equal(t, raw, clean, "%s %q must be a clean cgroup path", testCgroupParentEnv, raw)
	require.NotEqual(t, "/", clean, "%s must name a delegated non-root cgroup", testCgroupParentEnv)
	return clean
}

func isRemappedUserNS(t *testing.T) bool {
	t.Helper()
	uidMap, err := user.CurrentProcessUIDMap()
	require.NoError(t, err, "read current process uid_map")
	for _, m := range uidMap {
		if m.ID == 0 && m.Count > 0 {
			return m.ParentID != 0
		}
	}
	return false
}

func enableSubtreeControllers(t *testing.T, cgDir string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(cgDir, "cgroup.controllers"))
	require.NoError(t, err, "read cgroup.controllers in %s", cgDir)
	for _, ctrl := range strings.Fields(string(b)) {
		if ctrl == "cpu" || ctrl == "memory" || ctrl == "pids" {
			require.NoError(t, os.WriteFile(filepath.Join(cgDir, "cgroup.subtree_control"), []byte("+"+ctrl), 0o644),
				"enable +%s in %s/cgroup.subtree_control", ctrl, cgDir)
		}
	}
}

func assertStateMountPrivate(t *testing.T, stateDir string) {
	t.Helper()
	mounts, err := mountinfo.GetMounts(mountinfo.SingleEntryFilter(stateDir))
	require.NoError(t, err)
	require.Len(t, mounts, 1, "expected dedicated mount on scratch stateDir %s", stateDir)
	require.NotContains(t, mounts[0].Optional, "shared:", "scratch stateDir mount must not be shared")
}

func readProcCgroup(t *testing.T, pid int) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	require.NoError(t, err)
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::")
		}
	}
	t.Fatalf("no unified v2 cgroup line in /proc/%d/cgroup: %q", pid, string(b))
	return ""
}

func isStrictChild(child, parent string) bool {
	p := strings.TrimSuffix(parent, "/")
	return strings.HasPrefix(child, p+"/") && len(child) > len(p)+1
}

// workloadParentUnder returns the immediate child of podParent along cgPath.
func workloadParentUnder(t *testing.T, podParent, cgPath string) string {
	t.Helper()
	p := strings.TrimSuffix(podParent, "/") + "/"
	require.True(t, strings.HasPrefix(cgPath, p), "cgroup %q not under %q", cgPath, podParent)
	rest := strings.TrimPrefix(cgPath, p)
	seg, _, _ := strings.Cut(rest, "/")
	require.NotEmpty(t, seg)
	return strings.TrimSuffix(podParent, "/") + "/" + seg
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if err := fn(); err == nil {
			return
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s: %v", desc, lastErr)
}

func waitProcessDead(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	waitUntil(t, timeout, fmt.Sprintf("pid %d exit", pid), func() error {
		if err := unix.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return fmt.Errorf("pid %d still exists", pid)
	})
}

func removeCgroupTree(root string) {
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return
	}
	var dirs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	// Kill any remaining processes and remove bottom-up.
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.WriteFile(filepath.Join(dirs[i], "cgroup.kill"), []byte("1"), 0o644)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		allGone := true
		for i := len(dirs) - 1; i >= 0; i-- {
			if err := os.Remove(dirs[i]); err != nil && !errors.Is(err, fs.ErrNotExist) {
				allGone = false
			}
		}
		if allGone {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func findRunc() (string, error) {
	if p, err := exec.LookPath("runc"); err == nil {
		return p, nil
	}
	for _, p := range []string{"/usr/local/sbin/runc", "/usr/sbin/runc", "/usr/bin/runc"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("runc binary not found")
}

func findGo() (string, error) {
	for _, p := range []string{"/usr/local/go/bin/go"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return exec.LookPath("go")
}

func resolveOrBuildShim(t *testing.T, binDir string) string {
	t.Helper()
	if p := os.Getenv(testShimBinEnv); p != "" {
		return p
	}
	goBin, err := findGo()
	require.NoError(t, err, "go binary required to build shim (or set %s)", testShimBinEnv)
	out := filepath.Join(binDir, "containerd-shim-sandboxed-runc-v2")
	cmd := exec.Command(goBin, "build", "-mod=vendor", "-o", out, ".")
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, "build sandboxed shim: %s", string(b))
	return out
}

func resolveOrBuildSleeper(t *testing.T, binDir string) string {
	t.Helper()
	if p := os.Getenv(testSleeperBinEnv); p != "" {
		return p
	}
	goBin, err := findGo()
	require.NoError(t, err, "go binary required to build sleeper (or set %s)", testSleeperBinEnv)
	srcDir := filepath.Join(binDir, "sleeper-src")
	require.NoError(t, os.MkdirAll(srcDir, 0o700))
	const sleeperSrc = `package main

import "time"

func main() {
	for {
		time.Sleep(time.Hour)
	}
}
`
	srcPath := filepath.Join(srcDir, "main.go")
	require.NoError(t, os.WriteFile(srcPath, []byte(sleeperSrc), 0o600))
	out := filepath.Join(binDir, "sleeper")
	cmd := exec.Command(goBin, "build", "-o", out, srcPath)
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, "build static sleeper: %s", string(b))
	return out
}

type noopEventsService struct{}

func (noopEventsService) Forward(context.Context, *eventsapi.ForwardRequest) (*ptypes.Empty, error) {
	return &ptypes.Empty{}, nil
}

func startNoopEventsServer(t *testing.T, sockPath string) {
	t.Helper()
	srv, err := ttrpc.NewServer()
	require.NoError(t, err)
	eventsapi.RegisterTTRPCEventsService(srv, noopEventsService{})
	l, err := net.Listen("unix", sockPath)
	require.NoError(t, err)
	go func() {
		_ = srv.Serve(context.Background(), l)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = l.Close()
		_ = os.Remove(sockPath)
	})
}

type memSandboxStore struct {
	mu sync.RWMutex
	m  map[string]sandbox.Sandbox
}

func newMemSandboxStore() *memSandboxStore {
	return &memSandboxStore{m: make(map[string]sandbox.Sandbox)}
}

func (s *memSandboxStore) put(sb sandbox.Sandbox) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[sb.ID] = sb
}

func (s *memSandboxStore) Create(_ context.Context, sb sandbox.Sandbox) (sandbox.Sandbox, error) {
	s.put(sb)
	return sb, nil
}

func (s *memSandboxStore) Update(_ context.Context, sb sandbox.Sandbox, _ ...string) (sandbox.Sandbox, error) {
	s.put(sb)
	return sb, nil
}

func (s *memSandboxStore) Get(_ context.Context, id string) (sandbox.Sandbox, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sb, ok := s.m[id]
	if !ok {
		return sandbox.Sandbox{}, errdefs.ErrNotFound
	}
	return sb, nil
}

func (s *memSandboxStore) List(_ context.Context, _ ...string) ([]sandbox.Sandbox, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]sandbox.Sandbox, 0, len(s.m))
	for _, sb := range s.m {
		out = append(out, sb)
	}
	return out, nil
}

func (s *memSandboxStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}

type memContainerStore struct {
	mu sync.RWMutex
	m  map[string]containers.Container
}

func newMemContainerStore() *memContainerStore {
	return &memContainerStore{m: make(map[string]containers.Container)}
}

func (s *memContainerStore) put(c containers.Container) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[c.ID] = c
}

func (s *memContainerStore) Get(_ context.Context, id string) (containers.Container, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.m[id]
	if !ok {
		return containers.Container{}, errdefs.ErrNotFound
	}
	return c, nil
}

func (s *memContainerStore) List(_ context.Context, _ ...string) ([]containers.Container, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]containers.Container, 0, len(s.m))
	for _, c := range s.m {
		out = append(out, c)
	}
	return out, nil
}

func (s *memContainerStore) Create(_ context.Context, c containers.Container) (containers.Container, error) {
	s.put(c)
	return c, nil
}

func (s *memContainerStore) Update(_ context.Context, c containers.Container, _ ...string) (containers.Container, error) {
	s.put(c)
	return c, nil
}

func (s *memContainerStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}
