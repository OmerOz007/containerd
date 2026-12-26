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
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	bootapi "github.com/containerd/containerd/api/runtime/bootstrap/v1"
	"github.com/containerd/containerd/api/types"
	"github.com/containerd/containerd/v2/core/events/exchange"
	v2 "github.com/containerd/containerd/v2/core/runtime/v2"
	"github.com/containerd/containerd/v2/core/sandbox"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/protobuf/proto"
	"github.com/containerd/containerd/v2/plugins"
)

func TestControllerCreateBootstrapFailureMarkerProtection(t *testing.T) {
	t.Run("preserves malformed reclaim marker on bootstrap failure", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")

		// Fake shim binary simulates a bootstrap failure after writing a reclaim
		// marker whose reclaim fails (malformed JSON).
		shimBin := filepath.Join(t.TempDir(), "containerd-shim-bootfail-v2")
		script := fmt.Sprintf("#!/bin/sh\nprintf '{bad-json' > %q\nexit 1\n", sandboxreclaim.Marker)
		require.NoError(t, os.WriteFile(shimBin, []byte(script), 0o755))

		shims, err := v2.NewShimManager(&v2.ManagerConfig{Events: exchange.NewExchange()})
		require.NoError(t, err)
		c := &controllerLocal{
			root:  workDir,
			state: stateDir,
			shims: shims,
		}

		err = c.Create(ctx, sandbox.Sandbox{
			ID:      "sb-bootfail",
			Runtime: sandbox.RuntimeOpts{Name: shimBin},
		})
		require.Error(t, err)

		bundlePath := filepath.Join(stateDir, "test", "sb-bootfail")
		require.FileExists(t, filepath.Join(bundlePath, sandboxreclaim.Marker))
	})

	t.Run("deletes unmanaged bundle on bootstrap failure", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")

		shimBin := filepath.Join(t.TempDir(), "containerd-shim-plainfail-v2")
		require.NoError(t, os.WriteFile(shimBin, []byte("#!/bin/sh\nexit 1\n"), 0o755))

		shims, err := v2.NewShimManager(&v2.ManagerConfig{Events: exchange.NewExchange()})
		require.NoError(t, err)
		c := &controllerLocal{
			root:  workDir,
			state: stateDir,
			shims: shims,
		}

		err = c.Create(ctx, sandbox.Sandbox{
			ID:      "sb-plainfail",
			Runtime: sandbox.RuntimeOpts{Name: shimBin},
		})
		require.Error(t, err)

		bundlePath := filepath.Join(stateDir, "test", "sb-plainfail")
		require.NoDirExists(t, bundlePath)
	})
}

func TestControllerStopShutdownPreservedManagedSandbox(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	workDir := filepath.Join(root, "work")

	shims, err := v2.NewShimManager(&v2.ManagerConfig{Events: exchange.NewExchange()})
	require.NoError(t, err)
	c := &controllerLocal{
		root:  workDir,
		state: stateDir,
		shims: shims,
	}

	// Preserved managed bundle left behind after a failed reclaim (shim absent from shims map).
	bundle, err := v2.NewBundle(ctx, workDir, stateDir, "sb-preserved", nil)
	require.NoError(t, err)
	markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
	require.NoError(t, os.WriteFile(markerPath, []byte(`{bad-json`), 0o600))

	// Stop and Shutdown must propagate the retained reclaim failure and keep the marker.
	require.Error(t, c.Stop(ctx, "sb-preserved"))
	require.FileExists(t, markerPath)

	require.Error(t, c.Shutdown(ctx, "sb-preserved"))
	require.FileExists(t, markerPath)

	// Unmanaged NotFound behavior is unchanged.
	require.NoError(t, c.Stop(ctx, "sb-missing"))
	require.ErrorIs(t, c.Shutdown(ctx, "sb-missing"), errdefs.ErrNotFound)

	// Invalid IDs preserve NotFound behavior without path traversal.
	require.NoError(t, c.Stop(ctx, "../sb-preserved"))
	require.ErrorIs(t, c.Shutdown(ctx, "../sb-preserved"), errdefs.ErrNotFound)
}

func TestControllerCreateBootstrapExtensionAndMountEligibility(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	workDir := filepath.Join(root, "work")

	stdinDump := filepath.Join(t.TempDir(), "bootstrap.bin")
	shimBin := filepath.Join(t.TempDir(), "containerd-shim-capture-v2")
	script := fmt.Sprintf("#!/bin/sh\ncat > %q\nexit 1\n", stdinDump)
	require.NoError(t, os.WriteFile(shimBin, []byte(script), 0o755))

	shims, err := v2.NewShimManager(&v2.ManagerConfig{Events: exchange.NewExchange()})
	require.NoError(t, err)

	mountCalls := 0
	failMount := true
	c := &controllerLocal{
		root:  workDir,
		state: stateDir,
		shims: shims,
		ensureStateMount: func(context.Context, string, sandbox.Sandbox) (bool, error) {
			mountCalls++
			if failMount {
				return false, unix.EPERM
			}
			return true, nil
		},
	}

	// 1. Unrelated runtime with unrelated RuntimePath must not trigger mount setup.
	err = c.Create(ctx, sandbox.Sandbox{
		ID:      "sb-kata",
		Runtime: sandbox.RuntimeOpts{Name: "io.containerd.kata.v2"},
		Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod1"}},
	}, sandbox.WithRuntimePath(shimBin))
	require.Error(t, err)
	require.Equal(t, 0, mountCalls)

	// 1b. Custom runtime name with RuntimePath override pointing to containerd-shim-sandboxed-runc-v2
	//     triggers mount setup (and still launches shim on EPERM).
	sandboxedBin := filepath.Join(t.TempDir(), sandboxedRuncShimBinary)
	require.NoError(t, os.WriteFile(sandboxedBin, []byte(script), 0o755))
	err = c.Create(ctx, sandbox.Sandbox{
		ID:      "sb-custom-override",
		Runtime: sandbox.RuntimeOpts{Name: "io.containerd.custom.v2"},
		Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod0"}},
	}, sandbox.WithRuntimePath(sandboxedBin))
	require.Error(t, err)
	require.Equal(t, 1, mountCalls)

	// 2. Runc sandbox with empty parent must not trigger mount setup or add LinuxSandboxConfig extension.
	err = c.Create(ctx, sandbox.Sandbox{
		ID:      "sb-empty-parent",
		Runtime: sandbox.RuntimeOpts{Name: plugins.RuntimeRuncV2},
		Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{}},
	}, sandbox.WithRuntimePath(shimBin))
	require.Error(t, err)
	require.Equal(t, 1, mountCalls)
	raw, err := os.ReadFile(stdinDump)
	require.NoError(t, err)
	var params bootapi.BootstrapParams
	require.NoError(t, proto.Unmarshal(raw, &params))
	var gotCfg types.LinuxSandboxConfig
	found, err := params.FindExtension(&gotCfg)
	require.NoError(t, err)
	require.False(t, found)

	// 3. Eligible runc sandbox triggers mount setup; EPERM (rootless) does not block shim launch,
	//    and only HostCgroupParent is forwarded in BootstrapParams.
	shmSize := uint64(64 << 20)
	err = c.Create(ctx, sandbox.Sandbox{
		ID:      "sb-eligible-1",
		Runtime: sandbox.RuntimeOpts{Name: plugins.RuntimeRuncV2},
		Config: &types.SandboxConfig{
			Linux: &types.LinuxSandboxConfig{
				HostCgroupParent:    "/kubepods.slice/pod1",
				SelinuxProcessLabel: "system_u:system_r:container_t:s0",
				SelinuxMountLabel:   "system_u:object_r:container_file_t:s0",
				DevShmSizeBytes:     &shmSize,
			},
		},
	}, sandbox.WithRuntimePath(shimBin))
	require.Error(t, err)
	require.Equal(t, 2, mountCalls)

	raw, err = os.ReadFile(stdinDump)
	require.NoError(t, err)
	var params2 bootapi.BootstrapParams
	require.NoError(t, proto.Unmarshal(raw, &params2))
	var gotCfg2 types.LinuxSandboxConfig
	found, err = params2.FindExtension(&gotCfg2)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "/kubepods.slice/pod1", gotCfg2.HostCgroupParent)
	require.Empty(t, gotCfg2.SelinuxProcessLabel)
	require.Empty(t, gotCfg2.SelinuxMountLabel)
	require.Nil(t, gotCfg2.DevShmSizeBytes)

	// 4. Subsequent eligible Create retries mount setup after prior failure and caches once succeeded.
	failMount = false
	err = c.Create(ctx, sandbox.Sandbox{
		ID:      "sb-eligible-2",
		Runtime: sandbox.RuntimeOpts{Name: plugins.RuntimeRuncV2},
		Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod2"}},
	}, sandbox.WithRuntimePath(shimBin))
	require.Error(t, err)
	require.Equal(t, 3, mountCalls)

	err = c.Create(ctx, sandbox.Sandbox{
		ID:      "sb-eligible-3",
		Runtime: sandbox.RuntimeOpts{Name: plugins.RuntimeRuncV2},
		Config:  &types.SandboxConfig{Linux: &types.LinuxSandboxConfig{HostCgroupParent: "/kubepods.slice/pod3"}},
	}, sandbox.WithRuntimePath(shimBin))
	require.Error(t, err)
	require.Equal(t, 3, mountCalls)
}
