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
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	"github.com/containerd/containerd/v2/pkg/testutil"
)

func TestPrivateRuntimeRootDefaultAndRuntimeRoot(t *testing.T) {
	assert.Empty(t, PrivateRuntimeRoot(), "legacy/unbootstrapped process has empty PrivateRuntimeRoot")
	assert.Equal(t, "/var/run/sandbox/runtime-state", RuntimeRoot("/var/run/sandbox"))
}

func TestShmMountDataSELinuxLabel(t *testing.T) {
	const podLabel = "system_u:object_r:container_file_t:s0:c1,c2"
	cfg := &Config{ShmSize: 1 << 20, SelinuxMountLabel: podLabel}

	assert.Equal(t,
		`mode=1777,size=1048576,context="system_u:object_r:container_file_t:s0:c1,c2"`,
		shmMountData(cfg, true, true),
		"the shim applies the pod mount label to private shm on SELinux hosts",
	)
	assert.Equal(t,
		"mode=1777,size=1048576",
		shmMountData(cfg, true, false),
		"non-SELinux host omits context option to avoid EINVAL",
	)
	assert.Equal(t,
		"mode=1777,size=1048576",
		shmMountData(&Config{ShmSize: 1 << 20}, true, true),
		"empty mount label omits context option",
	)
	assert.Equal(t,
		"mode=1777,size=1048576",
		shmMountData(cfg, false, true),
		"host-visible shm keeps existing mount options",
	)
}

func TestFindContainingMountAndShared(t *testing.T) {
	mounts := []*mountinfo.Info{
		{Mountpoint: "/", Optional: "shared:1"},
		{Mountpoint: "/run", Optional: "shared:2"},
		{Mountpoint: "/run/containerd", Optional: "shared:3"},
		{Mountpoint: "/run/containerd", Optional: ""}, // stacked private mount on top
		{Mountpoint: "/run/containerd2", Optional: "shared:4"},
	}

	m := sandboxreclaim.FindContainingMount("/run/containerd/task/sb-1", mounts)
	require.NotNil(t, m)
	assert.Equal(t, "/run/containerd", m.Mountpoint)
	assert.False(t, sandboxreclaim.IsSharedMount(m), "topmost stacked private mount should win")

	m = sandboxreclaim.FindContainingMount("/run/containerd2/sb-1", mounts)
	require.NotNil(t, m)
	assert.Equal(t, "/run/containerd2", m.Mountpoint)
	assert.True(t, sandboxreclaim.IsSharedMount(m))

	assert.False(t, sandboxreclaim.IsSharedMount(&mountinfo.Info{Optional: ""}))
	assert.False(t, sandboxreclaim.IsSharedMount(&mountinfo.Info{Optional: "master:10"}))
	assert.False(t, sandboxreclaim.IsSharedMount(&mountinfo.Info{Optional: "unbindable"}))
	assert.True(t, sandboxreclaim.IsSharedMount(&mountinfo.Info{Optional: "shared:10"}))
	assert.True(t, sandboxreclaim.IsSharedMount(&mountinfo.Info{Optional: "shared:11 master:10"}))
}

// TestPrivateMountHelperProcess is invoked as an isolated CLONE_NEWNS
// subprocess by TestPrivateMountsIsolatedSubprocess.
func TestPrivateMountHelperProcess(t *testing.T) {
	mode := os.Getenv("TEST_PRIVATE_MOUNT_MODE")
	if mode == "" {
		return
	}
	bundle := os.Getenv("TEST_PRIVATE_MOUNT_BUNDLE")
	sharedVol := os.Getenv("TEST_PRIVATE_MOUNT_SHARED_VOL")

	switch mode {
	case "fail-shared":
		if err := SetupPrivateMounts(bundle); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		os.Exit(0)

	case "private-ok":
		if err := SetupPrivateMounts(bundle); err != nil {
			fmt.Fprintf(os.Stderr, "SetupPrivateMounts: %v\n", err)
			os.Exit(1)
		}
		if PrivateRuntimeRoot() == "" {
			fmt.Fprintln(os.Stderr, "expected PrivateRuntimeRoot to be set after SetupPrivateMounts")
			os.Exit(1)
		}
		// Write inside the private runtime-state tmpfs.
		if err := os.WriteFile(filepath.Join(RuntimeRoot(bundle), "runc-state.json"), []byte(`{"id":"sb"}`), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write runtime-state: %v\n", err)
			os.Exit(1)
		}
		// Create host-visible files and private shm tmpfs.
		if _, err := setupFiles(bundle, &Config{ID: "sb-1", Hostname: "pod-host", ShmSize: 1 << 20}); err != nil {
			fmt.Fprintf(os.Stderr, "setupFiles: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(filepath.Join(bundle, "shm", "private-shm-file"), []byte("secret"), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write shm: %v\n", err)
			os.Exit(1)
		}
		// Create a host-visible pin path with a private namespace bind mount.
		nsDir := filepath.Join(bundle, pinDir)
		if err := os.MkdirAll(nsDir, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir ns: %v\n", err)
			os.Exit(1)
		}
		ipcPin := filepath.Join(nsDir, "ipc")
		if err := os.WriteFile(ipcPin, nil, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "create ipc pin: %v\n", err)
			os.Exit(1)
		}
		if err := unix.Mount("/proc/self/ns/ipc", ipcPin, "", unix.MS_BIND, ""); err != nil {
			fmt.Fprintf(os.Stderr, "bind ipc pin: %v\n", err)
			os.Exit(1)
		}
		// Verify unrelated shared volume propagation child -> host.
		fromChild := filepath.Join(sharedVol, "from-child")
		if err := unix.Mount("tmpfs", fromChild, "tmpfs", 0, "size=1m"); err != nil {
			fmt.Fprintf(os.Stderr, "mount from-child: %v\n", err)
			os.Exit(1)
		}

		// Notify parent we are ready for host-side assertions.
		fmt.Println("READY")

		// Wait for parent to mount from-host and instruct us to check it.
		scanner := bufio.NewScanner(os.Stdin)
		if !scanner.Scan() {
			os.Exit(1)
		}
		fromHost := filepath.Join(sharedVol, "from-host")
		mounted, err := mountinfo.Mounted(fromHost)
		if err != nil || !mounted {
			fmt.Fprintf(os.Stderr, "expected host mount at %s to propagate into child (mounted=%v, err=%v)\n", fromHost, mounted, err)
			os.Exit(1)
		}
		// The live shim still needs its private runtime state after cleanup.
		if err := Cleanup(context.Background(), bundle); err != nil {
			fmt.Fprintf(os.Stderr, "in-shim Cleanup: %v\n", err)
			os.Exit(1)
		}
		rtMounted, err := mountinfo.Mounted(RuntimeRoot(bundle))
		if err != nil || !rtMounted {
			fmt.Fprintf(os.Stderr, "expected runtime-state to remain mounted during in-shim Cleanup (mounted=%v, err=%v)\n", rtMounted, err)
			os.Exit(1)
		}
		fmt.Println("DONE")
		os.Exit(0)
	}
}

func TestPrivateMountsIsolatedSubprocess(t *testing.T) {
	testutil.RequiresRoot(t)

	t.Run("shared parent fails closed", func(t *testing.T) {
		sharedDir := t.TempDir()
		require.NoError(t, unix.Mount(sharedDir, sharedDir, "", unix.MS_BIND, ""))
		t.Cleanup(func() { _ = mount.UnmountAll(sharedDir, unix.MNT_DETACH) })
		require.NoError(t, unix.Mount("", sharedDir, "", unix.MS_SHARED, ""))

		bundle := filepath.Join(sharedDir, "sb-shared")
		require.NoError(t, os.MkdirAll(bundle, 0o700))

		cmd := exec.Command(os.Args[0], "-test.run=^TestPrivateMountHelperProcess$")
		cmd.Env = append(os.Environ(),
			"TEST_PRIVATE_MOUNT_MODE=fail-shared",
			"TEST_PRIVATE_MOUNT_BUNDLE="+bundle,
		)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWNS,
		}
		out, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		require.ErrorAs(t, err, &exitErr)
		assert.Equal(t, 2, exitErr.ExitCode(), "output: %s", string(out))
		assert.Contains(t, string(out), "non-shared dedicated state mount")

		// No mount should have propagated to host, and sharedDir remains shared.
		mounted, err := mountinfo.Mounted(RuntimeRoot(bundle))
		if err != nil {
			assert.True(t, errors.Is(err, fs.ErrNotExist))
		} else {
			assert.False(t, mounted)
		}
		mounts, err := mountinfo.GetMounts(nil)
		require.NoError(t, err)
		realShared, err := filepath.EvalSymlinks(sharedDir)
		require.NoError(t, err)
		cm := sandboxreclaim.FindContainingMount(realShared, mounts)
		require.NotNil(t, cm)
		assert.True(t, sandboxreclaim.IsSharedMount(cm), "shared parent propagation must be unchanged")
	})

	t.Run("dedicated private state mount isolates sandbox mounts and preserves shared volumes", func(t *testing.T) {
		stateDir := t.TempDir()
		require.NoError(t, unix.Mount(stateDir, stateDir, "", unix.MS_BIND, ""))
		t.Cleanup(func() { _ = mount.UnmountAll(stateDir, unix.MNT_DETACH) })
		require.NoError(t, unix.Mount("", stateDir, "", unix.MS_PRIVATE, ""))

		sharedVol := t.TempDir()
		require.NoError(t, unix.Mount(sharedVol, sharedVol, "", unix.MS_BIND, ""))
		t.Cleanup(func() { _ = mount.UnmountAll(sharedVol, unix.MNT_DETACH) })
		require.NoError(t, unix.Mount("", sharedVol, "", unix.MS_SHARED, ""))

		fromChild := filepath.Join(sharedVol, "from-child")
		fromHost := filepath.Join(sharedVol, "from-host")
		require.NoError(t, os.Mkdir(fromChild, 0o700))
		require.NoError(t, os.Mkdir(fromHost, 0o700))
		t.Cleanup(func() {
			_ = mount.UnmountAll(fromHost, unix.MNT_DETACH)
			_ = mount.UnmountAll(fromChild, unix.MNT_DETACH)
		})

		bundle := filepath.Join(stateDir, "sb-private")
		require.NoError(t, os.MkdirAll(bundle, 0o700))
		markerPath := filepath.Join(bundle, "sandbox-reclaim.json")
		require.NoError(t, os.WriteFile(markerPath, []byte(`{"id":"sb-private"}`), 0o600))

		cmd := exec.Command(os.Args[0], "-test.run=^TestPrivateMountHelperProcess$")
		cmd.Env = append(os.Environ(),
			"TEST_PRIVATE_MOUNT_MODE=private-ok",
			"TEST_PRIVATE_MOUNT_BUNDLE="+bundle,
			"TEST_PRIVATE_MOUNT_SHARED_VOL="+sharedVol,
		)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWNS,
		}
		stdin, err := cmd.StdinPipe()
		require.NoError(t, err)
		stdout, err := cmd.StdoutPipe()
		require.NoError(t, err)
		var stderr strings.Builder
		cmd.Stderr = &stderr

		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		})

		scanner := bufio.NewScanner(stdout)
		require.True(t, scanner.Scan(), "child exited before READY, stderr: %s", stderr.String())
		require.Equal(t, "READY", scanner.Text(), "stderr: %s", stderr.String())

		// Host MUST see regular bundle files and mountpoint directories/pin paths.
		hostnameBytes, err := os.ReadFile(filepath.Join(bundle, "hostname"))
		require.NoError(t, err)
		assert.Equal(t, "pod-host\n", string(hostnameBytes))
		_, err = os.Stat(filepath.Join(bundle, "hosts"))
		assert.NoError(t, err)
		_, err = os.Stat(filepath.Join(bundle, "resolv.conf"))
		assert.NoError(t, err)
		_, err = os.Stat(RuntimeRoot(bundle))
		assert.NoError(t, err)
		_, err = os.Stat(filepath.Join(bundle, "shm"))
		assert.NoError(t, err)
		_, err = os.Stat(filepath.Join(bundle, pinDir, "ipc"))
		assert.NoError(t, err)

		// Host MUST NOT see private mounts or files inside them.
		for _, p := range []string{RuntimeRoot(bundle), filepath.Join(bundle, "shm"), filepath.Join(bundle, pinDir, "ipc")} {
			mounted, merr := mountinfo.Mounted(p)
			require.NoError(t, merr, "mountinfo.Mounted(%s)", p)
			assert.False(t, mounted, "mount at %s must not propagate to host", p)
		}
		_, err = os.Stat(filepath.Join(RuntimeRoot(bundle), "runc-state.json"))
		assert.ErrorIs(t, err, fs.ErrNotExist)
		_, err = os.Stat(filepath.Join(bundle, "shm", "private-shm-file"))
		assert.ErrorIs(t, err, fs.ErrNotExist)

		// Unrelated shared volume propagation child -> host MUST work.
		mounted, err := mountinfo.Mounted(fromChild)
		require.NoError(t, err)
		assert.True(t, mounted, "unrelated shared volume mount from child must propagate to host")

		// Unrelated shared volume propagation host -> child MUST work.
		require.NoError(t, unix.Mount("tmpfs", fromHost, "tmpfs", 0, "size=1m"))
		_, err = fmt.Fprintln(stdin, "GO")
		require.NoError(t, err)
		require.NoError(t, stdin.Close())

		require.True(t, scanner.Scan(), "child exited before DONE, stderr: %s", stderr.String())
		require.Equal(t, "DONE", scanner.Text(), "stderr: %s", stderr.String())
		require.NoError(t, cmd.Wait(), "stderr: %s", stderr.String())

		// Host-side Cleanup after child exits removes runtime-state and leaves marker.
		require.NoError(t, Cleanup(context.Background(), bundle))
		_, err = os.Stat(RuntimeRoot(bundle))
		assert.ErrorIs(t, err, fs.ErrNotExist)
		_, err = os.Stat(markerPath)
		assert.NoError(t, err, "reclaim marker must be left for bundle deletion")
	})
}
