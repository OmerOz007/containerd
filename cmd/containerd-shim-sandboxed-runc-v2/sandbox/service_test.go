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

package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	api "github.com/containerd/containerd/api/runtime/sandbox/v1"
	"github.com/containerd/containerd/api/types"
	"github.com/containerd/containerd/api/types/runc/options"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"
	gorunc "github.com/containerd/go-runc"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/cmd/containerd-shim-runc-v2/runc"
	"github.com/containerd/containerd/v2/pkg/shutdown"
	"github.com/containerd/containerd/v2/pkg/sys/reaper"
)

// TestNewServiceSetsMonitor checks that the service does not rely on the task
// service to make go-runc wait through the reaper.
func TestNewServiceSetsMonitor(t *testing.T) {
	prev := gorunc.Monitor
	t.Cleanup(func() { gorunc.Monitor = prev })
	gorunc.Monitor = nil
	_, sd := shutdown.WithShutdown(context.Background())
	NewService(sd)
	assert.Same(t, reaper.Default, gorunc.Monitor)
}

func TestServiceWithoutSandbox(t *testing.T) {
	ctx := context.Background()
	_, sd := shutdown.WithShutdown(ctx)
	s := NewService(sd)

	// Every sandbox scoped call is NotFound until a sandbox is created.
	_, err := s.StartSandbox(ctx, &api.StartSandboxRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotFound(errgrpc.ToNative(err)), "start: %v", err)
	_, err = s.StopSandbox(ctx, &api.StopSandboxRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotFound(errgrpc.ToNative(err)), "stop: %v", err)
	_, err = s.SandboxStatus(ctx, &api.SandboxStatusRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotFound(errgrpc.ToNative(err)), "status: %v", err)
	_, err = s.PingSandbox(ctx, &api.PingRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotFound(errgrpc.ToNative(err)), "ping: %v", err)
	_, err = s.WaitSandbox(ctx, &api.WaitSandboxRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotFound(errgrpc.ToNative(err)), "wait: %v", err)
	_, err = s.SandboxMetrics(ctx, &api.SandboxMetricsRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotFound(errgrpc.ToNative(err)), "metrics: %v", err)

	_, err = s.UpdateSandbox(ctx, &api.UpdateSandboxRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotImplemented(errgrpc.ToNative(err)), "update: %v", err)
	_, err = s.CheckpointSandbox(ctx, &api.CheckpointSandboxRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotImplemented(errgrpc.ToNative(err)), "checkpoint: %v", err)
	_, err = s.RestoreSandbox(ctx, &api.RestoreSandboxRequest{SandboxID: testID})
	assert.True(t, errdefs.IsNotImplemented(errgrpc.ToNative(err)), "restore: %v", err)

	resp, err := s.Platform(ctx, &api.PlatformRequest{SandboxID: testID})
	require.NoError(t, err)
	assert.Equal(t, "linux", resp.GetPlatform().GetOS())

	// Shutting down, even an unknown sandbox, ends the shim.
	select {
	case <-sd.Done():
		t.Fatal("the shim must not shut down before ShutdownSandbox")
	default:
	}
	_, err = s.ShutdownSandbox(ctx, &api.ShutdownSandboxRequest{SandboxID: testID})
	require.NoError(t, err)
	select {
	case <-sd.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("ShutdownSandbox must end the shim")
	}
}

// TestStopRetriesRelease checks that a sandbox is stopped, and Wait returns,
// even when releasing what it holds fails, and that the next stop retries the
// release.
func TestStopRetriesRelease(t *testing.T) {
	ctx := context.Background()
	bundle := t.TempDir()
	// A file where the pin directory belongs makes Cleanup fail.
	pins := filepath.Join(bundle, pinDir)
	require.NoError(t, os.WriteFile(pins, nil, 0o600))
	inst := &instance{cfg: &Config{ID: testID}, bundle: bundle, done: make(chan struct{})}
	s := &Service{}

	require.Error(t, s.stop(ctx, inst))
	assert.True(t, inst.stopped)
	assert.False(t, inst.released)
	select {
	case <-inst.done:
	default:
		t.Fatal("a stopped sandbox must end Wait even if its release failed")
	}

	require.NoError(t, os.Remove(pins))
	require.NoError(t, s.stop(ctx, inst))
	assert.True(t, inst.released)
	require.NoError(t, s.stop(ctx, inst), "stopping a released sandbox is a no-op")
}

func TestSandboxStatusBeforeStart(t *testing.T) {
	ctx := context.Background()
	_, sd := shutdown.WithShutdown(ctx)
	s := NewService(sd)
	s.sandbox = &instance{cfg: &Config{ID: testID}, done: make(chan struct{})}

	// A created sandbox is not ready until it is started.
	status, err := s.SandboxStatus(ctx, &api.SandboxStatusRequest{SandboxID: testID})
	require.NoError(t, err)
	assert.Equal(t, stateNotReady, status.GetState())
	assert.Nil(t, status.GetExitedAt())

	_, err = s.StartSandbox(ctx, &api.StartSandboxRequest{SandboxID: testID})
	require.NoError(t, err)
	status, err = s.SandboxStatus(ctx, &api.SandboxStatusRequest{SandboxID: testID})
	require.NoError(t, err)
	assert.Equal(t, stateReady, status.GetState())
}

func TestShutdownSandboxOther(t *testing.T) {
	ctx := context.Background()
	_, sd := shutdown.WithShutdown(ctx)
	s := NewService(sd)
	s.sandbox = &instance{cfg: &Config{ID: testID}, done: make(chan struct{})}

	// A shutdown meant for another sandbox must neither stop the hosted one
	// nor end the shim.
	_, err := s.ShutdownSandbox(ctx, &api.ShutdownSandboxRequest{SandboxID: "other"})
	assert.True(t, errdefs.IsNotFound(errgrpc.ToNative(err)), "shutdown: %v", err)
	require.NotNil(t, s.sandbox)
	assert.False(t, s.sandbox.stopped)
	select {
	case <-sd.Done():
		t.Fatal("the shim must not shut down for another sandbox")
	default:
	}
}

func TestLifecycleFencingAndDrain(t *testing.T) {
	lc := NewLifecycle("/tmp/bundle/runtime-state")
	assert.True(t, lc.Managed())
	assert.Equal(t, "/tmp/bundle/runtime-state", lc.RuntimeRoot())
	assert.False(t, NewLifecycle("").Managed())

	_, _, err := lc.BeginLaunch()
	require.Error(t, err)
	assert.True(t, errdefs.IsFailedPrecondition(err))

	want := TaskConfig{
		SandboxID:      testID,
		Bundle:         "/tmp/bundle",
		WorkloadParent: "/kubepods/pod1/reclaim",
		RuntimeRoot:    "/tmp/bundle/runtime-state",
	}
	require.NoError(t, lc.MarkReady(want))

	got, release, err := lc.BeginLaunch()
	require.NoError(t, err)
	assert.Equal(t, want, got)

	// BeginStop with canceled context keeps stopping fenced and returns ctx.Err.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, lc.BeginStop(canceledCtx), context.Canceled)
	assert.True(t, lc.IsStopping())

	// New launches are immediately fenced once stopping starts.
	_, _, err = lc.BeginLaunch()
	require.Error(t, err)
	assert.True(t, errdefs.IsFailedPrecondition(err))

	// BeginStop blocks until the in-flight launch releases.
	stopDone := make(chan error, 1)
	go func() {
		stopDone <- lc.BeginStop(context.Background())
	}()
	select {
	case err := <-stopDone:
		t.Fatalf("BeginStop returned before in-flight launch released: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	release()
	release() // idempotent
	select {
	case err := <-stopDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("BeginStop did not return after release")
	}

	// MarkReady after stop is rejected.
	err = lc.MarkReady(want)
	require.Error(t, err)
	assert.True(t, errdefs.IsFailedPrecondition(err))
}

func hostPodCreateRequest(id, bundle, cgroupParent string) *api.CreateSandboxRequest {
	return &api.CreateSandboxRequest{
		SandboxID:  id,
		BundlePath: bundle,
		Sandbox: &types.Sandbox{
			SandboxID: id,
			Config: &types.SandboxConfig{
				Linux: &types.LinuxSandboxConfig{
					HostCgroupParent: cgroupParent,
					Namespaces: []*types.LinuxNamespace{
						{Type: string(specs.NetworkNamespace), Scope: types.LinuxNamespace_SCOPE_NODE},
						{Type: string(specs.IPCNamespace), Scope: types.LinuxNamespace_SCOPE_NODE},
					},
				},
			},
		},
	}
}

func TestCreateSandboxReclaim(t *testing.T) {
	ctx := context.Background()

	t.Run("prepares workload, keeps original pod cgroup for metrics, and fences lifecycle", func(t *testing.T) {
		bundle := t.TempDir()
		t.Chdir(bundle)
		require.NoError(t, runc.WriteOptions(bundle, &options.Options{SystemdCgroup: true}))

		_, sd := shutdown.WithShutdown(ctx)
		s := NewServiceWithLifecycle(sd, NewLifecycle(RuntimeRoot(bundle)))

		var (
			gotBundle  string
			gotID      string
			gotParent  string
			gotSystemd bool
		)
		const (
			origParent     = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice"
			workloadParent = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/kubepods-burstable-pod1-reclaim.slice"
		)
		s.prepareWorkload = func(b, id, podParent string, systemd bool) (string, error) {
			gotBundle, gotID, gotParent, gotSystemd = b, id, podParent, systemd
			return workloadParent, nil
		}

		_, err := s.CreateSandbox(ctx, hostPodCreateRequest(testID, bundle, origParent))
		require.NoError(t, err)
		assert.Equal(t, bundle, gotBundle)
		assert.Equal(t, testID, gotID)
		assert.Equal(t, origParent, gotParent)
		assert.True(t, gotSystemd)
		require.NotNil(t, s.sandbox)
		assert.Equal(t, origParent, s.sandbox.cfg.CgroupParent, "metrics stay on original pod cgroup")
		assert.Equal(t, workloadParent, s.sandbox.workloadParent)
		assert.Equal(t, RuntimeRoot(bundle), s.sandbox.runtimeRoot)
		assert.True(t, s.sandbox.systemdCgroup)

		// Fenced before StartSandbox.
		_, _, err = s.Lifecycle().BeginLaunch()
		require.Error(t, err)
		assert.True(t, errdefs.IsFailedPrecondition(err))

		_, err = s.StartSandbox(ctx, &api.StartSandboxRequest{SandboxID: testID})
		require.NoError(t, err)

		cfg, release, err := s.Lifecycle().BeginLaunch()
		require.NoError(t, err)
		assert.Equal(t, TaskConfig{
			SandboxID:      testID,
			Bundle:         bundle,
			WorkloadParent: workloadParent,
			RuntimeRoot:    RuntimeRoot(bundle),
			SystemdCgroup:  true,
		}, cfg)

		// StopSandbox waits for in-flight launch to release.
		stopDone := make(chan error, 1)
		go func() {
			_, err := s.StopSandbox(ctx, &api.StopSandboxRequest{SandboxID: testID})
			stopDone <- err
		}()
		require.Eventually(t, func() bool { return s.Lifecycle().IsStopping() }, 2*time.Second, 5*time.Millisecond)
		_, _, err = s.Lifecycle().BeginLaunch()
		require.Error(t, err)
		assert.True(t, errdefs.IsFailedPrecondition(err))

		release()
		require.NoError(t, <-stopDone)
	})

	t.Run("validates managed bundle matches bootstrap directory including symlink and HostIPC", func(t *testing.T) {
		bootstrapDir := t.TempDir()
		otherDir := t.TempDir()
		t.Chdir(bootstrapDir)

		_, sd := shutdown.WithShutdown(ctx)
		s := NewServiceWithLifecycle(sd, NewLifecycle(RuntimeRoot(bootstrapDir)))
		prepareCalled := false
		s.prepareWorkload = func(string, string, string, bool) (string, error) {
			prepareCalled = true
			return "/kubepods/pod1/reclaim", nil
		}

		// Mismatched bundle is rejected before PrepareWorkload or setup (even with HostIPC).
		_, err := s.CreateSandbox(ctx, hostPodCreateRequest(testID, otherDir, "/kubepods/pod1"))
		require.Error(t, err)
		assert.True(t, errdefs.IsInvalidArgument(errgrpc.ToNative(err)), "got %v", err)
		assert.False(t, prepareCalled)
		assert.Nil(t, s.sandbox)

		// Equivalent resolved symlink path is accepted.
		linkPath := filepath.Join(t.TempDir(), "bundle-link")
		require.NoError(t, os.Symlink(bootstrapDir, linkPath))
		_, err = s.CreateSandbox(ctx, hostPodCreateRequest(testID, linkPath, "/kubepods/pod1"))
		require.NoError(t, err)
		assert.True(t, prepareCalled)
	})

	t.Run("fenced stopping lifecycle rejects StartSandbox and reports not ready in SandboxStatus", func(t *testing.T) {
		bundle := t.TempDir()
		t.Chdir(bundle)

		_, sd := shutdown.WithShutdown(ctx)
		s := NewServiceWithLifecycle(sd, NewLifecycle(RuntimeRoot(bundle)))
		s.prepareWorkload = func(string, string, string, bool) (string, error) {
			return "/kubepods/pod1/reclaim", nil
		}

		// Case 1: Stop fails during drain after StartSandbox -> SandboxStatus must not report ready.
		_, err := s.CreateSandbox(ctx, hostPodCreateRequest(testID, bundle, "/kubepods/pod1"))
		require.NoError(t, err)
		_, err = s.StartSandbox(ctx, &api.StartSandboxRequest{SandboxID: testID})
		require.NoError(t, err)

		_, release, err := s.Lifecycle().BeginLaunch()
		require.NoError(t, err)
		defer release()

		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		_, err = s.StopSandbox(canceledCtx, &api.StopSandboxRequest{SandboxID: testID})
		require.Error(t, err)
		assert.False(t, s.sandbox.stopped, "stop failed before marking stopped")
		assert.True(t, s.Lifecycle().IsStopping())

		status, err := s.SandboxStatus(ctx, &api.SandboxStatusRequest{SandboxID: testID})
		require.NoError(t, err)
		assert.Equal(t, stateNotReady, status.GetState(), "fenced sandbox must not report ready")

		// StartSandbox must also reject when stopping even though inst.stopped is false.
		_, err = s.StartSandbox(ctx, &api.StartSandboxRequest{SandboxID: testID})
		require.Error(t, err)
		assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)), "got %v", err)

		// Case 2: StartSandbox before first start when lifecycle is stopping must not mark started or touch init.
		_, sd2 := shutdown.WithShutdown(ctx)
		s2 := NewServiceWithLifecycle(sd2, NewLifecycle(RuntimeRoot(bundle)))
		s2.sandbox = &instance{
			cfg:  &Config{ID: testID},
			init: &initProcess{}, // would panic if runtime.Start were invoked
			done: make(chan struct{}),
		}
		require.NoError(t, s2.Lifecycle().BeginStop(ctx))
		_, err = s2.StartSandbox(ctx, &api.StartSandboxRequest{SandboxID: testID})
		require.Error(t, err)
		assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)), "got %v", err)
		assert.False(t, s2.sandbox.started, "stopping sandbox must not be marked started")
	})

	t.Run("rejects prepare failure and driver mismatch", func(t *testing.T) {
		bundle := t.TempDir()
		t.Chdir(bundle)
		require.NoError(t, runc.WriteOptions(bundle, &options.Options{SystemdCgroup: true}))

		_, sd := shutdown.WithShutdown(ctx)
		s := NewServiceWithLifecycle(sd, NewLifecycle(RuntimeRoot(bundle)))
		s.prepareWorkload = func(string, string, string, bool) (string, error) {
			return "", errors.New("boom")
		}
		_, err := s.CreateSandbox(ctx, hostPodCreateRequest(testID, bundle, "/kubepods.slice/pod1.slice"))
		require.Error(t, err)
		assert.Nil(t, s.sandbox)

		// Driver mismatch: systemd=true but non-.slice workload parent.
		s.prepareWorkload = func(string, string, string, bool) (string, error) {
			return "/kubepods/pod1/reclaim", nil
		}
		_, err = s.CreateSandbox(ctx, hostPodCreateRequest(testID, bundle, "/kubepods.slice/pod1.slice"))
		require.Error(t, err)
		assert.True(t, errdefs.IsInvalidArgument(errgrpc.ToNative(err)), "got %v", err)
		assert.Nil(t, s.sandbox)
	})

	t.Run("legacy compat launch without private runtime root skips PrepareWorkload", func(t *testing.T) {
		bundle := t.TempDir()
		_, sd := shutdown.WithShutdown(ctx)
		s := NewServiceWithLifecycle(sd, NewLifecycle(""))
		called := false
		s.prepareWorkload = func(string, string, string, bool) (string, error) {
			called = true
			return "", errors.New("must not be called")
		}
		_, err := s.CreateSandbox(ctx, hostPodCreateRequest(testID, bundle, "/kubepods/pod1"))
		require.NoError(t, err)
		assert.False(t, called)
	})

	t.Run("ShutdownSandbox without sandbox fences subsequent CreateSandbox", func(t *testing.T) {
		bundle := t.TempDir()
		t.Chdir(bundle)
		_, sd := shutdown.WithShutdown(ctx)
		s := NewServiceWithLifecycle(sd, NewLifecycle(RuntimeRoot(bundle)))
		_, err := s.ShutdownSandbox(ctx, &api.ShutdownSandboxRequest{SandboxID: testID})
		require.NoError(t, err)
		_, err = s.CreateSandbox(ctx, hostPodCreateRequest(testID, bundle, "/kubepods/pod1"))
		require.Error(t, err)
		assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)), "got %v", err)
	})
}

// TestStopUninterruptible stops a shared-PID pod that has a process in
// uninterruptible sleep. PID 1 of a PID namespace cannot exit before the other
// processes in the namespace, and SIGKILL does not end the init until the
// blocked process wakes up. Until then StopSandbox returns an error and the
// sandbox stays ready. Once the process wakes up, watchInit stops the sandbox
// and releases the PID namespace.
func TestStopUninterruptible(t *testing.T) {
	ctx, bundle, pins, c := newInit(t)
	_, sd := shutdown.WithShutdown(ctx)
	s := NewService(sd)
	inst := &instance{cfg: &Config{ID: c.id}, bundle: bundle, pins: pins, init: c, done: make(chan struct{})}
	s.sandbox = inst
	_, err := s.StartSandbox(ctx, &api.StartSandboxRequest{SandboxID: c.id})
	require.NoError(t, err)

	pid, wake := blockInNamespace(t, pins.PID)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		s.watchInit(ctx, inst)
	}()
	t.Cleanup(func() {
		wake()
		_, _ = s.StopSandbox(ctx, &api.StopSandboxRequest{SandboxID: c.id})
		select {
		case <-watched:
		case <-time.After(initStopTimeout):
			t.Error("watchInit did not return")
		}
	})

	// The shim gives up before the caller does.
	stopCtx, cancel := context.WithTimeout(ctx, 2*initStopTimeout)
	defer cancel()
	_, err = s.StopSandbox(stopCtx, &api.StopSandboxRequest{SandboxID: c.id})
	require.ErrorContains(t, err, "did not exit after SIGKILL")
	assert.Eventually(t, func() bool {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		return err == nil && strings.Contains(string(stat), ") D ")
	}, 5*time.Second, 10*time.Millisecond, "SIGKILL leaves the blocked process in uninterruptible sleep")
	assert.False(t, c.reaped(), "the init waits for the blocked process")
	status, err := s.SandboxStatus(ctx, &api.SandboxStatusRequest{SandboxID: c.id})
	require.NoError(t, err)
	assert.Equal(t, stateReady, status.GetState(), "the sandbox is not stopped yet")
	var st unix.Statfs_t
	require.NoError(t, unix.Statfs(pins.PID, &st))
	assert.EqualValues(t, unix.NSFS_MAGIC, st.Type, "the PID namespace is still pinned")

	wake()
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	exit, err := s.WaitSandbox(waitCtx, &api.WaitSandboxRequest{SandboxID: c.id})
	require.NoError(t, err, "the sandbox stops once the init exits")
	assert.EqualValues(t, 128+int(unix.SIGKILL), exit.GetExitStatus())
	// watchInit releases the sandbox. Check that before StopSandbox, which
	// retries a failed release.
	assert.Eventually(t, func() bool {
		_, err := os.Lstat(pins.PID)
		return os.IsNotExist(err)
	}, 10*time.Second, 10*time.Millisecond, "the PID namespace pin is removed")

	_, err = s.StopSandbox(ctx, &api.StopSandboxRequest{SandboxID: c.id})
	require.NoError(t, err)
	assertNoMountsUnder(t, bundle)
}

// blockInNamespace starts a process in the PID namespace pinned at pin. The
// process accesses a FUSE filesystem and does not get an answer. SIGKILL puts
// it in uninterruptible sleep, because the test has already read its request.
// blockInNamespace returns the pid of the process and a function that wakes it
// up by closing the FUSE connection. The kernel closes the connection if the
// test process dies.
func blockInNamespace(t *testing.T, pin string) (int, func()) {
	t.Helper()
	fd, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Skipf("FUSE is not available: %v", err)
	}
	dir := t.TempDir()
	wake := sync.OnceFunc(func() { unix.Close(fd) })
	t.Cleanup(func() {
		wake()
		_ = unix.Unmount(dir, unix.MNT_DETACH)
	})
	require.NoError(t, unix.Mount("blocked", dir, "fuse", unix.MS_NOSUID|unix.MS_NODEV,
		fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0", fd)))

	// See struct fuse_in_header, fuse_out_header and fuse_init_out in
	// include/uapi/linux/fuse.h.
	readRequest := func() []byte {
		var n int
		req := make([]byte, 128*1024)
		require.Eventually(t, func() bool {
			n, err = unix.Read(fd, req)
			return err == nil
		}, 10*time.Second, 10*time.Millisecond, "no FUSE request")
		require.GreaterOrEqual(t, n, 40, "a request has a header")
		return req[:n]
	}
	const opInit = 26
	req := readRequest()
	require.EqualValues(t, opInit, binary.NativeEndian.Uint32(req[4:]))
	reply := make([]byte, 16+64)
	binary.NativeEndian.PutUint32(reply, uint32(len(reply)))
	copy(reply[8:16], req[8:16])                    // unique
	binary.NativeEndian.PutUint32(reply[16:], 7)    // major
	binary.NativeEndian.PutUint32(reply[20:], 31)   // minor
	binary.NativeEndian.PutUint32(reply[36:], 4096) // max_write
	_, err = unix.Write(fd, reply)
	require.NoError(t, err)

	// setns(2) with CLONE_NEWPID applies to the children of the calling thread.
	// startReaper reaps the process.
	cmd := exec.Command("stat", filepath.Join(dir, "file"))
	inNamespace(t, pin, unix.CLONE_NEWPID, func() (string, error) { return "", cmd.Start() })
	// Skip the requests of other processes on the host.
	for int(binary.NativeEndian.Uint32(readRequest()[32:])) != cmd.Process.Pid {
	}
	return cmd.Process.Pid, wake
}
