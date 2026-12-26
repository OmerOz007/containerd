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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/containerd/typeurl/v2"
	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/api/types"
	runcoptions "github.com/containerd/containerd/api/types/runc/options"
	"github.com/containerd/containerd/v2/core/sandbox"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	"github.com/containerd/containerd/v2/pkg/testutil"
	"github.com/containerd/containerd/v2/plugins"
)

func TestIsReclaimStateMountEligible(t *testing.T) {
	tests := []struct {
		name        string
		info        sandbox.Sandbox
		runtimePath string
		want        bool
	}{
		{
			name: "runc with nonempty parent",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: plugins.RuntimeRuncV2},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
			},
			want: true,
		},
		{
			name: "runc with empty parent",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: plugins.RuntimeRuncV2},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{}},
			},
			want: false,
		},
		{
			name: "runc with nil config",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: plugins.RuntimeRuncV2},
			},
			want: false,
		},
		{
			name: "unrelated runtime with nonempty parent",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: "io.containerd.kata.v2"},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
			},
			want: false,
		},
		{
			name: "custom runtime with sandboxed runc RuntimePath override",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: "io.containerd.custom.v2"},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
			},
			runtimePath: "/usr/local/bin/containerd-shim-sandboxed-runc-v2",
			want:        true,
		},
		{
			name: "custom runtime with unrelated RuntimePath override",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: "io.containerd.custom.v2"},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
			},
			runtimePath: "/usr/local/bin/containerd-shim-kata-v2",
			want:        false,
		},
		{
			name: "absolute sandboxed runc binary with nonempty parent",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: "/usr/local/bin/containerd-shim-sandboxed-runc-v2"},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
			},
			want: true,
		},
		{
			name: "absolute sandboxed runc binary with empty parent",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: "/usr/local/bin/containerd-shim-sandboxed-runc-v2"},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{}},
			},
			want: false,
		},
		{
			name: "relative sandboxed runc binary rejected",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: "containerd-shim-sandboxed-runc-v2"},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
			},
			want: false,
		},
		{
			name: "absolute unrelated binary with nonempty parent",
			info: sandbox.Sandbox{
				Runtime: sandbox.RuntimeOpts{Name: "/usr/local/bin/containerd-shim-kata-v2"},
				Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			runtimeName := tc.info.Runtime.Name
			if tc.runtimePath != "" {
				runtimeName = tc.runtimePath
			}
			assert.Equal(t, tc.want, isReclaimStateMountEligible(tc.info, runtimeName))
		})
	}
}

func TestControllerPreparePrivateStateMountSerializesAndRetries(t *testing.T) {
	ctx := context.Background()
	info := sandbox.Sandbox{
		ID:      "sb-1",
		Runtime: sandbox.RuntimeOpts{Name: plugins.RuntimeRuncV2},
		Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
	}

	t.Run("serializes concurrent calls and runs once on success", func(t *testing.T) {
		var calls atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		c := &controllerLocal{
			state: t.TempDir(),
			ensureStateMount: func(context.Context, string, sandbox.Sandbox) (bool, error) {
				if calls.Add(1) == 1 {
					close(started)
					<-release
				}
				return true, nil
			},
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			c.preparePrivateStateMount(ctx, info)
		}()
		<-started
		go func() {
			defer wg.Done()
			c.preparePrivateStateMount(ctx, info)
		}()
		close(release)
		wg.Wait()

		assert.Equal(t, int32(1), calls.Load())
		c.preparePrivateStateMount(ctx, info)
		assert.Equal(t, int32(1), calls.Load())
	})

	t.Run("does not cache readiness on ineligible skip so later eligible create retries", func(t *testing.T) {
		var calls atomic.Int32
		c := &controllerLocal{
			state: t.TempDir(),
			ensureStateMount: func(context.Context, string, sandbox.Sandbox) (bool, error) {
				if calls.Add(1) == 1 {
					return false, nil
				}
				return true, nil
			},
		}

		c.preparePrivateStateMount(ctx, info)
		assert.Equal(t, int32(1), calls.Load())
		assert.False(t, c.stateMountReady)

		c.preparePrivateStateMount(ctx, info)
		assert.Equal(t, int32(2), calls.Load())
		assert.True(t, c.stateMountReady)

		c.preparePrivateStateMount(ctx, info)
		assert.Equal(t, int32(2), calls.Load())
	})

	t.Run("retries after error until success", func(t *testing.T) {
		var calls atomic.Int32
		c := &controllerLocal{
			state: t.TempDir(),
			ensureStateMount: func(context.Context, string, sandbox.Sandbox) (bool, error) {
				if calls.Add(1) == 1 {
					return false, unix.EPERM
				}
				return true, nil
			},
		}

		c.preparePrivateStateMount(ctx, info)
		assert.Equal(t, int32(1), calls.Load())
		assert.False(t, c.stateMountReady)

		c.preparePrivateStateMount(ctx, info)
		assert.Equal(t, int32(2), calls.Load())
		assert.True(t, c.stateMountReady)

		c.preparePrivateStateMount(ctx, info)
		assert.Equal(t, int32(2), calls.Load())
	})
}

func TestSandboxReclaimEligibleOptions(t *testing.T) {
	t.Run("nil options use zero defaults", func(t *testing.T) {
		var gotCtrl, gotPod, gotID string
		var gotSystemd bool
		ok := sandboxReclaimEligibleWith(sandbox.Sandbox{
			ID:     "sb-nil-opts",
			Config: &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
		}, func(controlParent, podParent, id string, systemd bool) (bool, error) {
			gotCtrl, gotPod, gotID, gotSystemd = controlParent, podParent, id, systemd
			return true, nil
		})
		require.True(t, ok)
		assert.Equal(t, "", gotCtrl)
		assert.Equal(t, "/kubepods.slice/pod1", gotPod)
		assert.Equal(t, "sb-nil-opts", gotID)
		assert.False(t, gotSystemd)
	})

	t.Run("runc options forward ShimCgroup and SystemdCgroup", func(t *testing.T) {
		optsAny, err := typeurl.MarshalAny(&runcoptions.Options{
			ShimCgroup:    "/user.slice/user-1000.slice/ctrl",
			SystemdCgroup: true,
		})
		require.NoError(t, err)

		var gotCtrl, gotPod, gotID string
		var gotSystemd bool
		ok := sandboxReclaimEligibleWith(sandbox.Sandbox{
			ID:      "sb-runc-opts",
			Runtime: sandbox.RuntimeOpts{Options: optsAny},
			Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/user.slice/pod1"}},
		}, func(controlParent, podParent, id string, systemd bool) (bool, error) {
			gotCtrl, gotPod, gotID, gotSystemd = controlParent, podParent, id, systemd
			return true, nil
		})
		require.True(t, ok)
		assert.Equal(t, "/user.slice/user-1000.slice/ctrl", gotCtrl)
		assert.Equal(t, "/user.slice/pod1", gotPod)
		assert.Equal(t, "sb-runc-opts", gotID)
		assert.True(t, gotSystemd)
	})

	t.Run("unrelated options skip without calling eligible", func(t *testing.T) {
		otherAny, err := typeurl.MarshalAny(&types.SandboxConfig{})
		require.NoError(t, err)

		called := false
		ok := sandboxReclaimEligibleWith(sandbox.Sandbox{
			ID:      "sb-other-opts",
			Runtime: sandbox.RuntimeOpts{Options: otherAny},
			Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
		}, func(string, string, string, bool) (bool, error) {
			called = true
			return true, nil
		})
		assert.False(t, ok)
		assert.False(t, called)
	})

	t.Run("ineligible or error returns false", func(t *testing.T) {
		info := sandbox.Sandbox{
			ID:     "sb-inelig",
			Config: &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
		}
		assert.False(t, sandboxReclaimEligibleWith(info, func(string, string, string, bool) (bool, error) {
			return false, nil
		}))
		assert.False(t, sandboxReclaimEligibleWith(info, func(string, string, string, bool) (bool, error) {
			return false, errors.New("invalid placement")
		}))
	})
}

func TestEnsurePrivateStateMountSkipsUnsupportedHost(t *testing.T) {
	info := sandbox.Sandbox{
		ID:     "sb-unsupported",
		Config: &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
	}
	if ok, err := sandboxreclaim.Eligible("", info.Config.GetLinux().GetHostCgroupParent(), info.ID, false); err == nil && ok {
		t.Skip("sandbox placement is eligible on this host")
	}
	// An invalid state path would fail resolveControllerStateDir if mount work ran.
	ready, err := ensurePrivateStateMountForSandbox(context.Background(), "/", info)
	require.NoError(t, err)
	assert.False(t, ready)
}

func TestResolveControllerStateDir(t *testing.T) {
	base := t.TempDir()
	realParent := filepath.Join(base, "real-run", "containerd")
	realState := filepath.Join(realParent, "io.containerd.sandbox.controller.v1.shim")
	require.NoError(t, os.MkdirAll(realState, 0o700))

	got, err := resolveControllerStateDir(realState)
	require.NoError(t, err)
	expected, err := filepath.EvalSymlinks(realState)
	require.NoError(t, err)
	assert.Equal(t, expected, got)

	// Parent alias (like /var/run -> /run) resolves cleanly while verifying the leaf.
	aliasParent := filepath.Join(base, "var-run")
	require.NoError(t, os.Symlink(filepath.Join(base, "real-run"), aliasParent))
	aliasedState := filepath.Join(aliasParent, "containerd", "io.containerd.sandbox.controller.v1.shim")
	got, err = resolveControllerStateDir(aliasedState)
	require.NoError(t, err)
	assert.Equal(t, expected, got)

	// Symlinked controller leaf must be rejected so it cannot redirect to /run or /.
	symlinkLeaf := filepath.Join(base, "symlink-leaf")
	require.NoError(t, os.Symlink(realParent, symlinkLeaf))
	_, err = resolveControllerStateDir(symlinkLeaf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlinked")

	// Root filesystem and non-directories must be rejected.
	_, err = resolveControllerStateDir("/")
	require.Error(t, err)

	plainFile := filepath.Join(base, "not-a-dir")
	require.NoError(t, os.WriteFile(plainFile, nil, 0o600))
	_, err = resolveControllerStateDir(plainFile)
	require.Error(t, err)
}

func TestEnsurePrivateStateMountRollbackAndErrors(t *testing.T) {
	state := filepath.Join(t.TempDir(), "io.containerd.sandbox.controller.v1.shim")
	require.NoError(t, os.MkdirAll(state, 0o700))
	realState, err := resolveControllerStateDir(state)
	require.NoError(t, err)

	t.Run("rolls back self-bind when MS_PRIVATE fails", func(t *testing.T) {
		var unmounted string
		ops := stateMountOps{
			getMounts: func() ([]*mountinfo.Info, error) {
				return []*mountinfo.Info{{Mountpoint: "/", Optional: "shared:1"}}, nil
			},
			mount: func(source, target, fstype string, flags uintptr, data string) error {
				if flags == unix.MS_BIND {
					return nil
				}
				if flags == unix.MS_PRIVATE {
					return unix.EINVAL
				}
				return fmt.Errorf("unexpected mount flags %#x", flags)
			},
			unmount: func(target string, flags int) error {
				unmounted = target
				return nil
			},
		}
		err := ensurePrivateStateMountWith(context.Background(), state, ops)
		require.ErrorIs(t, err, unix.EINVAL)
		assert.Equal(t, realState, unmounted, "self-bind mount must be rolled back on MS_PRIVATE failure")
	})

	t.Run("rootless EPERM reports clear privilege requirement", func(t *testing.T) {
		ops := stateMountOps{
			getMounts: func() ([]*mountinfo.Info, error) {
				return []*mountinfo.Info{{Mountpoint: "/", Optional: "shared:1"}}, nil
			},
			mount: func(string, string, string, uintptr, string) error {
				return unix.EPERM
			},
			unmount: func(string, int) error {
				t.Fatal("unmount must not be called when bind mount failed")
				return nil
			},
		}
		err := ensurePrivateStateMountWith(context.Background(), state, ops)
		require.ErrorIs(t, err, unix.EPERM)
		assert.Contains(t, err.Error(), "CAP_SYS_ADMIN")
	})

	t.Run("already non-shared parent is a no-op", func(t *testing.T) {
		ops := stateMountOps{
			getMounts: func() ([]*mountinfo.Info, error) {
				return []*mountinfo.Info{{Mountpoint: "/", Optional: "master:1"}}, nil
			},
			mount: func(string, string, string, uintptr, string) error {
				t.Fatal("mount must not be called when containing mount is already non-shared")
				return nil
			},
			unmount: func(string, int) error {
				t.Fatal("unmount must not be called")
				return nil
			},
		}
		require.NoError(t, ensurePrivateStateMountWith(context.Background(), state, ops))
	})

	t.Run("refuses self-bind when active child mount exists", func(t *testing.T) {
		ops := stateMountOps{
			getMounts: func() ([]*mountinfo.Info, error) {
				return []*mountinfo.Info{
					{Mountpoint: "/", Optional: "shared:1"},
					{Mountpoint: filepath.Join(realState, "k8s.io", "sb-1", "shm"), Optional: "shared:2"},
				}, nil
			},
			mount: func(string, string, string, uintptr, string) error {
				t.Fatal("mount must not be called when active child mount exists")
				return nil
			},
			unmount: func(string, int) error { return nil },
		}
		err := ensurePrivateStateMountWith(context.Background(), state, ops)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "active child mount")
	})
}

func countMountsAt(t *testing.T, target string) int {
	t.Helper()
	mounts, err := mountinfo.GetMounts(nil)
	require.NoError(t, err)
	n := 0
	for _, m := range mounts {
		if m.Mountpoint == target {
			n++
		}
	}
	return n
}

// TestEnsurePrivateStateMountHelperProcess runs inside an isolated mount
// namespace spawned by TestEnsurePrivateStateMountIsolated via Unshareflags.
func TestEnsurePrivateStateMountHelperProcess(t *testing.T) {
	scenario := os.Getenv("TEST_AUTOMOUNT_SCENARIO")
	if scenario == "" {
		return
	}
	workDir := os.Getenv("TEST_AUTOMOUNT_WORKDIR")
	require.NotEmpty(t, workDir)

	parentNS := os.Getenv("TEST_AUTOMOUNT_PARENT_MNTNS")
	require.NotEmpty(t, parentNS)
	selfNS, err := os.Readlink("/proc/self/ns/mnt")
	require.NoError(t, err)
	require.NotEqual(t, parentNS, selfNS, "helper must run in an isolated mount namespace")

	// Create a shared parent mount + peer mirror inside workDir to exercise real
	// Linux mount propagation without touching host mounts.
	sharedParent := filepath.Join(workDir, "shared-run")
	peerMirror := filepath.Join(workDir, "peer-run")
	require.NoError(t, os.MkdirAll(sharedParent, 0o700))
	require.NoError(t, os.MkdirAll(peerMirror, 0o700))
	require.NoError(t, unix.Mount("tmpfs", sharedParent, "tmpfs", 0, "size=8m"))
	require.NoError(t, unix.Mount("", sharedParent, "", unix.MS_SHARED, ""))
	require.NoError(t, unix.Mount(sharedParent, peerMirror, "", unix.MS_BIND, ""))

	state := filepath.Join(sharedParent, "io.containerd.sandbox.controller.v1.shim")
	sibling := filepath.Join(sharedParent, "other-tree")
	require.NoError(t, os.MkdirAll(state, 0o700))
	require.NoError(t, os.MkdirAll(sibling, 0o700))

	ctx := context.Background()

	switch scenario {
	case "shared-parent-automount":
		require.NoError(t, ensurePrivateStateMount(ctx, state))

		mounts, err := mountinfo.GetMounts(nil)
		require.NoError(t, err)
		cmState := sandboxreclaim.FindContainingMount(state, mounts)
		require.NotNil(t, cmState)
		assert.Equal(t, state, cmState.Mountpoint)
		assert.False(t, sandboxreclaim.IsSharedMount(cmState), "state mount must be private")

		cmParent := sandboxreclaim.FindContainingMount(sharedParent, mounts)
		require.NotNil(t, cmParent)
		assert.True(t, sandboxreclaim.IsSharedMount(cmParent), "parent mount propagation must be preserved")

		// Unrelated sibling tree still propagates to peerMirror.
		siblingVol := filepath.Join(sibling, "vol")
		require.NoError(t, os.MkdirAll(siblingVol, 0o700))
		require.NoError(t, unix.Mount("tmpfs", siblingVol, "tmpfs", 0, "size=1m"))
		peerVol := filepath.Join(peerMirror, "other-tree", "vol")
		mounted, err := mountinfo.Mounted(peerVol)
		require.NoError(t, err)
		assert.True(t, mounted, "unrelated shared sibling must still propagate")

		// Mounts inside state do NOT propagate to peerMirror.
		privateTarget := filepath.Join(state, "sb-1", "runtime-state")
		require.NoError(t, os.MkdirAll(privateTarget, 0o700))
		require.NoError(t, unix.Mount("tmpfs", privateTarget, "tmpfs", 0, "size=1m"))
		peerPrivate := filepath.Join(peerMirror, "io.containerd.sandbox.controller.v1.shim", "sb-1", "runtime-state")
		mounted, err = mountinfo.Mounted(peerPrivate)
		require.NoError(t, err)
		assert.False(t, mounted, "mounts under private state must not propagate to peer")

	case "restart-idempotent-with-nested-mounts":
		require.NoError(t, ensurePrivateStateMount(ctx, state))
		require.Equal(t, 1, countMountsAt(t, state))

		nested := filepath.Join(state, "k8s.io", "sb-1", "shm")
		require.NoError(t, os.MkdirAll(nested, 0o700))
		require.NoError(t, unix.Mount("tmpfs", nested, "tmpfs", 0, "size=1m"))
		marker := filepath.Join(nested, "alive.txt")
		require.NoError(t, os.WriteFile(marker, []byte("ok"), 0o600))

		// Second setup (restart) must not stack a mount and must not hide nested mounts.
		require.NoError(t, ensurePrivateStateMount(ctx, state))
		assert.Equal(t, 1, countMountsAt(t, state), "restart must not stack mounts")
		mounted, err := mountinfo.Mounted(nested)
		require.NoError(t, err)
		assert.True(t, mounted, "nested mount must remain mounted after restart")
		data, err := os.ReadFile(marker)
		require.NoError(t, err)
		assert.Equal(t, "ok", string(data))

	case "existing-shared-mountpoint-in-place":
		// Pre-existing dedicated mount at state that is currently shared, with a nested mount.
		require.NoError(t, unix.Mount("tmpfs", state, "tmpfs", 0, "size=4m"))
		require.NoError(t, unix.Mount("", state, "", unix.MS_SHARED, ""))
		existingFile := filepath.Join(state, "existing.txt")
		require.NoError(t, os.WriteFile(existingFile, []byte("keep"), 0o600))
		nested := filepath.Join(state, "child")
		require.NoError(t, os.MkdirAll(nested, 0o700))
		require.NoError(t, unix.Mount("tmpfs", nested, "tmpfs", 0, "size=1m"))

		require.NoError(t, ensurePrivateStateMount(ctx, state))
		assert.Equal(t, 1, countMountsAt(t, state), "must not stack on existing state mountpoint")

		mounts, err := mountinfo.GetMounts(nil)
		require.NoError(t, err)
		cm := sandboxreclaim.FindContainingMount(state, mounts)
		require.NotNil(t, cm)
		assert.Equal(t, state, cm.Mountpoint)
		assert.False(t, sandboxreclaim.IsSharedMount(cm))

		data, err := os.ReadFile(existingFile)
		require.NoError(t, err)
		assert.Equal(t, "keep", string(data))
		mounted, err := mountinfo.Mounted(nested)
		require.NoError(t, err)
		assert.True(t, mounted)

	case "existing-active-child-mount-fails-safe":
		// Legacy active mount under state while state itself is not yet a mountpoint.
		legacyShm := filepath.Join(state, "k8s.io", "legacy-sb", "shm")
		require.NoError(t, os.MkdirAll(legacyShm, 0o700))
		require.NoError(t, unix.Mount("tmpfs", legacyShm, "tmpfs", 0, "size=1m"))
		legacyFile := filepath.Join(legacyShm, "legacy.txt")
		require.NoError(t, os.WriteFile(legacyFile, []byte("legacy"), 0o600))

		err := ensurePrivateStateMount(ctx, state)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "active child mount")
		assert.Equal(t, 0, countMountsAt(t, state), "must not self-bind over active child mounts")

		mounted, merr := mountinfo.Mounted(legacyShm)
		require.NoError(t, merr)
		assert.True(t, mounted, "legacy mount must stay visible")
		data, rerr := os.ReadFile(legacyFile)
		require.NoError(t, rerr)
		assert.Equal(t, "legacy", string(data))

		// Once the legacy child mount is drained, retrying succeeds without restart.
		require.NoError(t, unix.Unmount(legacyShm, 0))
		require.NoError(t, ensurePrivateStateMount(ctx, state))
		assert.Equal(t, 1, countMountsAt(t, state))

	default:
		t.Fatalf("unknown scenario %q", scenario)
	}
}

func TestEnsurePrivateStateMountIsolated(t *testing.T) {
	testutil.RequiresRoot(t)

	parentNS, err := os.Readlink("/proc/self/ns/mnt")
	require.NoError(t, err)

	scenarios := []string{
		"shared-parent-automount",
		"restart-idempotent-with-nested-mounts",
		"existing-shared-mountpoint-in-place",
		"existing-active-child-mount-fails-safe",
	}

	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			workDir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.v", "-test.run=^TestEnsurePrivateStateMountHelperProcess$")
			cmd.Env = append(os.Environ(),
				"TEST_AUTOMOUNT_SCENARIO="+scenario,
				"TEST_AUTOMOUNT_WORKDIR="+workDir,
				"TEST_AUTOMOUNT_PARENT_MNTNS="+parentNS,
			)
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Unshareflags: unix.CLONE_NEWNS,
			}
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				t.Fatalf("isolated mountns scenario %s failed (exit %d):\n%s", scenario, exitErr.ExitCode(), string(out))
			}
			require.NoError(t, err, "output:\n%s", string(out))
		})
	}
}
