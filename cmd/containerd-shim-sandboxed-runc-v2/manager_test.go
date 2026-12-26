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

package main

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	bootapi "github.com/containerd/containerd/api/runtime/bootstrap/v1"
	"github.com/containerd/containerd/api/types"
	"github.com/containerd/containerd/api/types/runc/options"
	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/cmd/containerd-shim-sandboxed-runc-v2/sandbox"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/shim"
	"github.com/containerd/containerd/v2/pkg/testutil"
	"github.com/containerd/containerd/v2/plugins"
)

type forbiddenLegacyShim struct {
	t *testing.T
}

func (f forbiddenLegacyShim) Name() string { return plugins.RuntimeRuncV2 }
func (f forbiddenLegacyShim) Start(context.Context, *bootapi.BootstrapParams) (*bootapi.BootstrapResult, error) {
	f.t.Fatal("legacy Start must not be called")
	return nil, nil
}
func (f forbiddenLegacyShim) Stop(context.Context, string) (shim.StopStatus, error) {
	f.t.Fatal("legacy Stop must not be called")
	return shim.StopStatus{}, nil
}
func (f forbiddenLegacyShim) Info(context.Context, io.Reader) (*types.RuntimeInfo, error) {
	f.t.Fatal("legacy Info must not be called")
	return nil, nil
}

func TestManagerName(t *testing.T) {
	assert.Equal(t, plugins.RuntimeRuncV2, newManager().Name())
}

func TestStopCleansUpTheBundle(t *testing.T) {
	// "shim delete" in a sandbox bundle removes what the sandbox created and
	// leaves what containerd created. The runc task cleanup that runs first
	// finds no container there and only logs about it.
	root := t.TempDir()
	const id = "sandbox-id"
	bundle := filepath.Join(root, id)
	require.NoError(t, os.MkdirAll(filepath.Join(bundle, "ns"), 0o700))
	require.NoError(t, os.Mkdir(filepath.Join(bundle, "rootfs"), 0o700))
	for _, f := range []string{"hostname", "hosts", "resolv.conf", filepath.Join("ns", "ipc"), filepath.Join("ns", "uts")} {
		require.NoError(t, os.WriteFile(filepath.Join(bundle, f), nil, 0o600))
	}
	t.Chdir(bundle)

	_, err := newManager().Stop(namespaces.WithNamespace(context.Background(), "test"), id)
	require.NoError(t, err)

	for _, f := range []string{"hostname", "hosts", "resolv.conf", "ns"} {
		_, err := os.Stat(filepath.Join(bundle, f))
		assert.True(t, os.IsNotExist(err), "%s should be gone", f)
	}
	_, err = os.Stat(filepath.Join(bundle, "rootfs"))
	assert.NoError(t, err, "what containerd created is left alone")
}

func TestConsumePrivateMountReadyFD(t *testing.T) {
	filtered, fd, found, err := consumePrivateMountReadyFD([]string{"-namespace", "k8s.io", "-id", "sb-1", "start"})
	require.NoError(t, err)
	assert.False(t, found)
	assert.Equal(t, []string{"-namespace", "k8s.io", "-id", "sb-1", "start"}, filtered)

	filtered, fd, found, err = consumePrivateMountReadyFD([]string{"-namespace", "k8s.io", privateMountReadyFDFlag + "4", "-id", "sb-1"})
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, 4, fd)
	assert.Equal(t, []string{"-namespace", "k8s.io", "-id", "sb-1"}, filtered)

	_, _, _, err = consumePrivateMountReadyFD([]string{privateMountReadyFDFlag + "2"})
	require.Error(t, err)

	_, _, _, err = consumePrivateMountReadyFD([]string{privateMountReadyFDFlag + "abc"})
	require.Error(t, err)

	_, _, _, err = consumePrivateMountReadyFD([]string{privateMountReadyFDFlag + "4", privateMountReadyFDFlag + "5"})
	require.Error(t, err)

	out, err := bootstrapPrivateMounts([]string{"-namespace", "k8s.io", "-id", "sb-1", "delete"})
	require.NoError(t, err)
	assert.Equal(t, []string{"-namespace", "k8s.io", "-id", "sb-1", "delete"}, out)
	assert.Empty(t, sandbox.PrivateRuntimeRoot())
}

func TestWaitReclaimReady(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		defer r.Close()
		_, err = io.WriteString(w, "OK\n")
		require.NoError(t, err)
		require.NoError(t, w.Close())
		assert.NoError(t, waitReclaimReady(context.Background(), r))
	})

	t.Run("error", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		defer r.Close()
		_, err = io.WriteString(w, "ERR:shared parent")
		require.NoError(t, err)
		require.NoError(t, w.Close())
		err = waitReclaimReady(context.Background(), r)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "shared parent")
	})

	t.Run("eof", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		defer r.Close()
		require.NoError(t, w.Close())
		require.Error(t, waitReclaimReady(context.Background(), r))
	})

	t.Run("canceled", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		defer r.Close()
		defer w.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		assert.ErrorIs(t, waitReclaimReady(ctx, r), context.Canceled)
	})
}

func TestStopManagedSandboxMalformedMarkerSkipsLegacy(t *testing.T) {
	root := t.TempDir()
	const id = "sb-bad-marker"
	bundle := filepath.Join(root, id)
	require.NoError(t, os.MkdirAll(bundle, 0o700))
	marker := filepath.Join(bundle, sandboxreclaim.Marker)
	require.NoError(t, os.WriteFile(marker, []byte("{not-json"), 0o600))
	t.Chdir(bundle)

	m := &manager{legacy: forbiddenLegacyShim{t: t}}
	_, err := m.Stop(namespaces.WithNamespace(context.Background(), "test"), id)
	require.Error(t, err)
	_, statErr := os.Stat(marker)
	assert.NoError(t, statErr, "malformed marker must not be deleted on failure")
}

func TestStopManagedTaskSkipsLegacyAndUnmountsRootfs(t *testing.T) {
	t.Run("skips legacy runc without root", func(t *testing.T) {
		root := t.TempDir()
		const id = "task-managed"
		bundle := filepath.Join(root, id)
		require.NoError(t, os.MkdirAll(filepath.Join(bundle, "rootfs"), 0o700))
		marker := filepath.Join(bundle, sandboxreclaim.TaskMarker)
		require.NoError(t, os.WriteFile(marker, nil, 0o600))
		t.Chdir(bundle)

		m := &manager{legacy: forbiddenLegacyShim{t: t}}
		st, err := m.Stop(namespaces.WithNamespace(context.Background(), "test"), id)
		require.NoError(t, err)
		assert.Equal(t, 128+int(unix.SIGKILL), st.ExitStatus)
		_, statErr := os.Stat(marker)
		assert.NoError(t, statErr, "task marker should remain for bundle deletion")
	})

	t.Run("unmounts task rootfs with root", func(t *testing.T) {
		testutil.RequiresRoot(t)
		root := t.TempDir()
		const id = "task-managed-mount"
		bundle := filepath.Join(root, id)
		rootfs := filepath.Join(bundle, "rootfs")
		require.NoError(t, os.MkdirAll(rootfs, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(bundle, sandboxreclaim.TaskMarker), nil, 0o600))
		require.NoError(t, unix.Mount("tmpfs", rootfs, "tmpfs", 0, "size=1m"))
		t.Cleanup(func() { _ = mount.UnmountAll(rootfs, unix.MNT_DETACH) })
		t.Chdir(bundle)

		m := &manager{legacy: forbiddenLegacyShim{t: t}}
		_, err := m.Stop(namespaces.WithNamespace(context.Background(), "test"), id)
		require.NoError(t, err)

		mounted, err := mountinfo.Mounted(rootfs)
		require.NoError(t, err)
		assert.False(t, mounted, "managed task Stop must unmount rootfs")
	})
}

func TestStopManagedSandboxReclaimsAndCleansExternalFiles(t *testing.T) {
	testutil.RequiresRoot(t)

	parentRel := fmt.Sprintf("/containerd-bootstrap-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	parentDir := filepath.Join("/sys/fs/cgroup", parentRel)
	require.NoError(t, os.Mkdir(parentDir, 0o755))
	t.Cleanup(func() { _ = os.Remove(parentDir) })

	base := t.TempDir()
	const id = "sb-reclaim-stop"
	bundle := filepath.Join(base, "owner", "test", id)
	require.NoError(t, os.MkdirAll(filepath.Join(bundle, "ns"), 0o700))
	require.NoError(t, os.MkdirAll(sandbox.RuntimeRoot(bundle), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(bundle, "hostname"), []byte("pod\n"), 0o600))

	setupRootfs := filepath.Join(base, "sandboxed-runc", "owner", "test", id)
	require.NoError(t, os.MkdirAll(setupRootfs, 0o700))

	cgFD, err := sandboxreclaim.PrepareControl(bundle, id, parentRel)
	require.NoError(t, err)
	require.NoError(t, cgFD.Close())

	t.Chdir(bundle)
	m := &manager{legacy: forbiddenLegacyShim{t: t}}
	st, err := m.Stop(namespaces.WithNamespace(context.Background(), "test"), id)
	require.NoError(t, err)
	assert.Equal(t, 128+int(unix.SIGKILL), st.ExitStatus)

	// Control cgroup should be removed (parentDir should now be empty).
	entries, err := os.ReadDir(parentDir)
	require.NoError(t, err)
	for _, e := range entries {
		assert.False(t, e.IsDir(), "control child cgroup %s should be removed", e.Name())
	}

	// Residual external files and setup rootfs should be removed; marker remains.
	for _, p := range []string{filepath.Join(bundle, "hostname"), filepath.Join(bundle, "ns"), sandbox.RuntimeRoot(bundle), setupRootfs} {
		_, statErr := os.Stat(p)
		assert.ErrorIs(t, statErr, fs.ErrNotExist, "%s should be removed", p)
	}
	_, statErr := os.Stat(filepath.Join(bundle, sandboxreclaim.Marker))
	assert.NoError(t, statErr, "reclaim marker must remain for bundle deletion")
}

func TestStartReclaimFailsClosedOnSharedMount(t *testing.T) {
	testutil.RequiresRoot(t)

	podRel := fmt.Sprintf("/containerd-bootstrap-pod-%d-%d", os.Getpid(), time.Now().UnixNano())
	podDir := filepath.Join("/sys/fs/cgroup", podRel)
	require.NoError(t, os.Mkdir(podDir, 0o755))
	t.Cleanup(func() { _ = os.Remove(podDir) })

	sharedDir := t.TempDir()
	require.NoError(t, unix.Mount(sharedDir, sharedDir, "", unix.MS_BIND, ""))
	t.Cleanup(func() { _ = mount.UnmountAll(sharedDir, unix.MNT_DETACH) })
	require.NoError(t, unix.Mount("", sharedDir, "", unix.MS_SHARED, ""))

	const id = "sb-shared-start"
	bundle := filepath.Join(sharedDir, id)
	require.NoError(t, os.MkdirAll(bundle, 0o700))
	t.Chdir(bundle)

	// Use a relative socketDir inside bundle so the unix socket path stays under UNIX_PATH_MAX.
	socketDir := "s"
	require.NoError(t, os.MkdirAll(filepath.Join(bundle, socketDir), 0o700))
	params := &bootapi.BootstrapParams{
		InstanceID:            id,
		ContainerdGrpcAddress: "c.sock",
		SocketDir:             &socketDir,
	}
	require.NoError(t, params.AddExtension(&types.LinuxSandboxConfig{HostCgroupParent: podRel}))
	ctx := namespaces.WithNamespace(context.Background(), "test")
	_, err := newManager().Start(ctx, params)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "non-shared dedicated state mount")

	_, statErr := os.Stat(filepath.Join(bundle, sandboxreclaim.Marker))
	assert.ErrorIs(t, statErr, fs.ErrNotExist, "failed start on shared mount must not leave a marker")
}

func TestStartNeverDowngradesOnStaleMarkerOrMalformedParent(t *testing.T) {
	t.Run("malformed ShimCgroup returns error instead of downgrading", func(t *testing.T) {
		testutil.RequiresRoot(t)
		bundle := t.TempDir()
		socketDir := "s"
		require.NoError(t, os.MkdirAll(filepath.Join(bundle, socketDir), 0o700))
		t.Chdir(bundle)

		params := &bootapi.BootstrapParams{
			InstanceID:            "sb-bad-parent",
			ContainerdGrpcAddress: "c.sock",
			SocketDir:             &socketDir,
		}
		require.NoError(t, params.AddExtension(&types.LinuxSandboxConfig{HostCgroupParent: "/kubepods/pod1"}))
		require.NoError(t, params.AddExtension(&options.Options{ShimCgroup: "relative/not-allowed"}))

		_, err := newManager().Start(namespaces.WithNamespace(context.Background(), "test"), params)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid control cgroup parent")
	})

	t.Run("overlapping ShimCgroup and HostCgroupParent returns error instead of downgrading", func(t *testing.T) {
		testutil.RequiresRoot(t)
		bundle := t.TempDir()
		socketDir := "s"
		require.NoError(t, os.MkdirAll(filepath.Join(bundle, socketDir), 0o700))
		t.Chdir(bundle)

		params := &bootapi.BootstrapParams{
			InstanceID:            "sb-overlap",
			ContainerdGrpcAddress: "c.sock",
			SocketDir:             &socketDir,
		}
		require.NoError(t, params.AddExtension(&types.LinuxSandboxConfig{HostCgroupParent: "/kubepods/pod1"}))
		require.NoError(t, params.AddExtension(&options.Options{ShimCgroup: "/kubepods/pod1"}))

		_, err := newManager().Start(namespaces.WithNamespace(context.Background(), "test"), params)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must not be inside pod cgroup parent")
	})

	t.Run("stale marker returns explicit error without starting a second shim", func(t *testing.T) {
		bundle := t.TempDir()
		socketDir := "s"
		require.NoError(t, os.MkdirAll(filepath.Join(bundle, socketDir), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(bundle, sandboxreclaim.Marker), []byte(`{"version":1}`), 0o600))
		t.Chdir(bundle)

		params := &bootapi.BootstrapParams{
			InstanceID:            "sb-stale",
			ContainerdGrpcAddress: "c.sock",
			SocketDir:             &socketDir,
		}
		_, err := newManager().Start(namespaces.WithNamespace(context.Background(), "test"), params)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "stale reclaim marker")
	})
}
