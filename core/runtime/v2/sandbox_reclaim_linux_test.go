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

package v2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	eventstypes "github.com/containerd/containerd/api/events"
	bootapi "github.com/containerd/containerd/api/runtime/bootstrap/v1"
	apitypes "github.com/containerd/containerd/api/types"
	"github.com/containerd/ttrpc"
	"github.com/containerd/typeurl/v2"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/core/events/exchange"
	"github.com/containerd/containerd/v2/core/runtime"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/protobuf/proto"
	"github.com/containerd/containerd/v2/pkg/timeout"
)

func withStubReclaim(t *testing.T, fn func(context.Context, string, string) (bool, error)) {
	t.Helper()
	orig := sandboxReclaimFn
	sandboxReclaimFn = fn
	t.Cleanup(func() {
		sandboxReclaimFn = orig
	})
}

func withStubReclaimIfFenced(t *testing.T, fn func(context.Context, string, string) (bool, error)) {
	t.Helper()
	orig := sandboxReclaimIfFencedFn
	sandboxReclaimIfFencedFn = fn
	t.Cleanup(func() {
		sandboxReclaimIfFencedFn = orig
	})
}

func validUnfencedMarkerJSON(id string) []byte {
	sum := sha256.Sum256([]byte(id))
	leaf := "sbr-ctrl-" + hex.EncodeToString(sum[:8])
	return []byte(fmt.Sprintf(
		`{"version":1,"sandbox_id":%q,"control":{"parent":"/system.slice","leaf":%q,"path":"/system.slice/%s","inode":12345,"device":1}}`,
		id, leaf, leaf,
	))
}

func writeFakeShimScript(t *testing.T, script string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "containerd-shim-fake-v2")
	require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755))
	return p
}

func TestCleanupAfterDeadShimReclaimsBeforeBinaryDelete(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	root := t.TempDir()
	bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-1", nil)
	require.NoError(t, err)

	markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
	require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1}`), 0o600))

	orderFile := filepath.Join(t.TempDir(), "order.log")
	shimBin := writeFakeShimScript(t, fmt.Sprintf(`
if [ ! -f %q ]; then
	echo "missing-marker" >> %q
	exit 1
fi
echo "binary-delete" >> %q
exit 0
`, markerPath, orderFile, orderFile))

	withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
		require.Equal(t, bundle.Path, bPath)
		require.Equal(t, "sb-1", id)
		require.FileExists(t, markerPath)
		f, err := os.OpenFile(orderFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		require.NoError(t, err)
		_, err = f.WriteString("reclaim\n")
		require.NoError(t, err)
		require.NoError(t, f.Close())
		return true, nil
	})

	b := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
	cleanupAfterDeadShim(ctx, bundle.ID, runtime.NewNSMap[ShimInstance](), exchange.NewExchange(), b)

	data, err := os.ReadFile(orderFile)
	require.NoError(t, err)
	require.Equal(t, "reclaim\nbinary-delete\n", string(data))
	require.NoDirExists(t, bundle.Path)
}

func TestCleanupAfterDeadShimReclaimFailurePreservesMarker(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	root := t.TempDir()
	bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-fail", nil)
	require.NoError(t, err)

	markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
	require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1}`), 0o600))

	ranBinary := filepath.Join(t.TempDir(), "ran")
	shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))

	reclaimCalls := 0
	withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
		reclaimCalls++
		return true, errors.New("cgroup still populated")
	})

	b := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
	cleanupAfterDeadShim(ctx, bundle.ID, runtime.NewNSMap[ShimInstance](), exchange.NewExchange(), b)

	require.Equal(t, 1, reclaimCalls)
	require.NoFileExists(t, ranBinary)
	require.FileExists(t, markerPath)

	// Fallback bundle.Delete must also preserve the marker and not re-run reclaim.
	require.Error(t, bundle.Delete())
	require.Equal(t, 1, reclaimCalls)
	require.FileExists(t, markerPath)
}

func TestLoadExistingShimsManagedSandboxRestore(t *testing.T) {
	t.Run("reclaim succeeds before binary delete", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")
		bundle, err := NewBundle(ctx, workDir, stateDir, "sb-restore-ok", nil)
		require.NoError(t, err)

		markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
		require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1}`), 0o600))

		orderFile := filepath.Join(t.TempDir(), "order.log")
		shimBin := writeFakeShimScript(t, fmt.Sprintf("echo binary-delete >> %q\nexit 0", orderFile))
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, "shim-binary-path"), []byte(shimBin), 0o600))
		require.NoError(t, writeBootstrapParams(filepath.Join(bundle.Path, "bootstrap.json"), &bootapi.BootstrapResult{
			Version:  3,
			Protocol: "ttrpc",
			Address:  "unix://" + filepath.Join(bundle.Path, "dead.sock"),
		}))

		withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
			if bPath != bundle.Path {
				return false, nil
			}
			f, err := os.OpenFile(orderFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			require.NoError(t, err)
			_, err = f.WriteString("reclaim\n")
			require.NoError(t, err)
			require.NoError(t, f.Close())
			return true, nil
		})

		m := &ShimManager{
			containers:   fakeContainerStore{},
			sandboxStore: fakeSandboxStore{},
			shims:        runtime.NewNSMap[ShimInstance](),
			events:       exchange.NewExchange(),
		}
		require.NoError(t, m.LoadExistingShims(ctx, stateDir, workDir))

		data, err := os.ReadFile(orderFile)
		require.NoError(t, err)
		require.Equal(t, "reclaim\nbinary-delete\n", string(data))
		require.NoDirExists(t, bundle.Path)
	})

	t.Run("malformed marker fails real reclaim and survives loadShims bundle.Delete fallback", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")
		bundle, err := NewBundle(ctx, workDir, stateDir, "sb-restore-malformed", nil)
		require.NoError(t, err)

		markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
		require.NoError(t, os.WriteFile(markerPath, []byte(`{not-valid-json`), 0o600))

		ranBinary := filepath.Join(t.TempDir(), "ran")
		shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, "shim-binary-path"), []byte(shimBin), 0o600))
		require.NoError(t, writeBootstrapParams(filepath.Join(bundle.Path, "bootstrap.json"), &bootapi.BootstrapResult{
			Version:  3,
			Protocol: "ttrpc",
			Address:  "unix://" + filepath.Join(bundle.Path, "dead.sock"),
		}))

		m := &ShimManager{
			containers:   fakeContainerStore{},
			sandboxStore: fakeSandboxStore{},
			shims:        runtime.NewNSMap[ShimInstance](),
			events:       exchange.NewExchange(),
		}
		require.NoError(t, m.LoadExistingShims(ctx, stateDir, workDir))

		require.NoFileExists(t, ranBinary)
		require.FileExists(t, markerPath)
	})

	t.Run("missing shim-binary-path after bootstrap crash still reclaims or preserves marker", func(t *testing.T) {
		for _, failReclaim := range []bool{false, true} {
			name := "reclaim-ok"
			if failReclaim {
				name = "reclaim-fail"
			}
			t.Run(name, func(t *testing.T) {
				ctx := namespaces.WithNamespace(context.Background(), "test")
				root := t.TempDir()
				stateDir := filepath.Join(root, "state")
				workDir := filepath.Join(root, "work")
				bundle, err := NewBundle(ctx, workDir, stateDir, "sb-boot-crash", nil)
				require.NoError(t, err)

				markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
				require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1}`), 0o600))

				called := false
				withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
					if bPath != bundle.Path {
						return false, nil
					}
					called = true
					if failReclaim {
						return true, errors.New("reclaim failed")
					}
					return true, nil
				})

				m := &ShimManager{
					containers:   fakeContainerStore{},
					sandboxStore: fakeSandboxStore{},
					shims:        runtime.NewNSMap[ShimInstance](),
					events:       exchange.NewExchange(),
				}
				require.NoError(t, m.LoadExistingShims(ctx, stateDir, workDir))
				require.True(t, called)
				if failReclaim {
					require.FileExists(t, markerPath)
				} else {
					require.NoDirExists(t, bundle.Path)
				}
			})
		}
	})
}

func TestJoinedManagedTaskSkipsShimBinaryAndPreservesEvents(t *testing.T) {
	t.Run("disconnect publishes exit and delete events without invoking shim binary", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "task-1", nil)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, "sandbox"), []byte("sb-1"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, sandboxreclaim.TaskMarker), nil, 0o600))

		ranBinary := filepath.Join(t.TempDir(), "ran-runc-shim")
		shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))

		reclaimCalls := 0
		withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
			reclaimCalls++
			// Task bundle has no sandbox-reclaim.json, so Reclaim must report unmanaged
			// and never touch any sandbox.
			require.Equal(t, bundle.Path, bPath)
			return false, nil
		})

		ex := exchange.NewExchange()
		subCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		evCh, errCh := ex.Subscribe(subCtx)

		rt := runtime.NewNSMap[ShimInstance]()
		require.NoError(t, rt.Add(ctx, &shim{bundle: bundle}))

		b := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
		cleanupAfterDeadShim(ctx, bundle.ID, rt, ex, b)

		require.Equal(t, 1, reclaimCalls)
		require.NoFileExists(t, ranBinary)
		require.NoDirExists(t, bundle.Path)
		require.NoDirExists(t, filepath.Join(root, "work", "test", "task-1"))

		var topics []string
		for range 2 {
			select {
			case env := <-evCh:
				topics = append(topics, env.Topic)
				if env.Topic == runtime.TaskExitEventTopic {
					var ev eventstypes.TaskExit
					require.NoError(t, typeurl.UnmarshalTo(env.Event, &ev))
					require.Equal(t, "task-1", ev.ContainerID)
					require.Equal(t, uint32(255), ev.ExitStatus)
				}
			case err := <-errCh:
				require.NoError(t, err)
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for events, got %v", topics)
			}
		}
		require.Equal(t, []string{runtime.TaskExitEventTopic, runtime.TaskDeleteEventTopic}, topics)
	})

	t.Run("normal task delete already recorded does not duplicate events or invoke shim binary", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "task-2", nil)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, sandboxreclaim.TaskMarker), nil, 0o600))

		ranBinary := filepath.Join(t.TempDir(), "ran-runc-shim")
		shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))

		ex := exchange.NewExchange()
		subCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		evCh, _ := ex.Subscribe(subCtx)

		s := &shim{bundle: bundle}
		s.recordTaskDeleteResult(&runtime.Exit{Pid: 42, Status: 0, Timestamp: time.Now()})
		rt := runtime.NewNSMap[ShimInstance]()
		require.NoError(t, rt.Add(ctx, s))

		b := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
		cleanupAfterDeadShim(ctx, bundle.ID, rt, ex, b)

		require.NoFileExists(t, ranBinary)
		require.NoDirExists(t, bundle.Path)
		select {
		case env := <-evCh:
			t.Fatalf("unexpected duplicate event: %s", env.Topic)
		case <-time.After(50 * time.Millisecond):
		}
	})

	t.Run("restore of dead joined managed task with differing runtime binary skips binary delete", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")
		bundle, err := NewBundle(ctx, workDir, stateDir, "task-restore", nil)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, "sandbox"), []byte("sb-1"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, sandboxreclaim.TaskMarker), nil, 0o600))
		require.NoError(t, writeBootstrapParams(filepath.Join(bundle.Path, "bootstrap.json"), &bootapi.BootstrapResult{
			Version:  3,
			Protocol: "ttrpc",
			Address:  "unix://" + filepath.Join(bundle.Path, "dead.sock"),
		}))

		ranBinary := filepath.Join(t.TempDir(), "ran-different-runc-shim")
		differingBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))

		m := &ShimManager{
			containers:   fakeContainerStore{runtime: differingBin},
			sandboxStore: fakeSandboxStore{},
			shims:        runtime.NewNSMap[ShimInstance](),
			events:       exchange.NewExchange(),
		}
		require.NoError(t, m.LoadExistingShims(ctx, stateDir, workDir))

		require.NoFileExists(t, ranBinary)
		require.NoDirExists(t, bundle.Path)
	})
}

func TestBundleDeleteBootstrapFailureReclaim(t *testing.T) {
	t.Run("reclaim succeeds on direct bundle delete", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-boot-ok", nil)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, sandboxreclaim.Marker), []byte(`{"version":1}`), 0o600))

		called := false
		withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
			called = true
			require.Equal(t, bundle.Path, bPath)
			require.Equal(t, "sb-boot-ok", id)
			return true, nil
		})

		require.NoError(t, bundle.Delete())
		require.True(t, called)
		require.NoDirExists(t, bundle.Path)
	})

	t.Run("reclaim failure preserves marker on direct bundle delete", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-boot-fail", nil)
		require.NoError(t, err)
		markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
		require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1}`), 0o600))

		withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
			return true, errors.New("still alive")
		})

		require.Error(t, bundle.Delete())
		require.FileExists(t, markerPath)
	})

	t.Run("unmanaged bundle deletes normally without creating reclaim artifacts", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "plain-bundle", nil)
		require.NoError(t, err)

		require.NoError(t, bundle.Delete())
		require.NoDirExists(t, bundle.Path)
	})
}

func TestReclaimErrorWithManagedFalsePreservesBundle(t *testing.T) {
	t.Run("cleanupAfterDeadShim and bundle.Delete preserve bundle on (false, err)", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-unmanaged-err", nil)
		require.NoError(t, err)

		ranBinary := filepath.Join(t.TempDir(), "ran")
		shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))

		reclaimCalls := 0
		withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
			reclaimCalls++
			return false, errors.New("lock timeout before marker write")
		})

		b := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
		cleanupAfterDeadShim(ctx, bundle.ID, runtime.NewNSMap[ShimInstance](), exchange.NewExchange(), b)

		require.Equal(t, 1, reclaimCalls)
		require.NoFileExists(t, ranBinary)
		require.DirExists(t, bundle.Path)

		require.Error(t, bundle.Delete())
		require.Equal(t, 1, reclaimCalls)
		require.DirExists(t, bundle.Path)
	})

	t.Run("bundle.Delete fallback preserves bundle while preparation lock is held", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")
		bundle, err := NewBundle(ctx, workDir, stateDir, "sb-prep-inflight", nil)
		require.NoError(t, err)

		// Simulate PrepareControl holding sandbox-reclaim.lock before writing
		// sandbox-reclaim.json.
		lockPath := filepath.Join(bundle.Path, "sandbox-reclaim.lock")
		lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
		require.NoError(t, err)
		require.NoError(t, unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		locked := true
		t.Cleanup(func() {
			if locked {
				_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
				_ = lockFile.Close()
			}
		})

		prevTimeout := timeout.Get(cleanupTimeout)
		timeout.Set(cleanupTimeout, 150*time.Millisecond)
		t.Cleanup(func() {
			timeout.Set(cleanupTimeout, prevTimeout)
		})

		// Uses the real sandboxreclaim.Reclaim: returns (false, err) on lock timeout
		// before marker write, so bundle.Delete must fail and preserve the bundle.
		require.Error(t, bundle.Delete())
		require.DirExists(t, bundle.Path)
		require.FileExists(t, lockPath)

		// Once preparation releases the lock without writing a marker, a fresh
		// Bundle.Delete succeeds and cleans up the bundle.
		require.NoError(t, unix.Flock(int(lockFile.Fd()), unix.LOCK_UN))
		require.NoError(t, lockFile.Close())
		locked = false

		freshBundle, err := LoadBundle(ctx, stateDir, "sb-prep-inflight")
		require.NoError(t, err)
		require.NoError(t, freshBundle.Delete())
		require.NoDirExists(t, bundle.Path)
	})

	t.Run("os.OpenRoot failure preserves bundle", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory permission checks")
		}
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-openroot-err", nil)
		require.NoError(t, err)

		require.NoError(t, os.Chmod(bundle.Path, 0o000))
		t.Cleanup(func() {
			_ = os.Chmod(bundle.Path, 0o700)
		})

		ranBinary := filepath.Join(t.TempDir(), "ran")
		shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))

		b := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
		cleanupAfterDeadShim(ctx, bundle.ID, runtime.NewNSMap[ShimInstance](), exchange.NewExchange(), b)

		require.NoFileExists(t, ranBinary)
		require.Error(t, bundle.Delete())
		require.DirExists(t, bundle.Path)
	})
}

func TestShimDeleteManagedSandboxNormalShutdownAndFailure(t *testing.T) {
	for _, failReclaim := range []bool{false, true} {
		name := "normal-shutdown-reclaim-ok"
		if failReclaim {
			name = "shutdown-reclaim-fail-preserves-marker"
		}
		t.Run(name, func(t *testing.T) {
			ctx := namespaces.WithNamespace(context.Background(), "test")
			root := t.TempDir()
			bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-shutdown", nil)
			require.NoError(t, err)
			markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
			require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1}`), 0o600))

			ranBinary := filepath.Join(t.TempDir(), "ran")
			shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))

			var mu sync.Mutex
			reclaimCalls := 0
			withStubReclaim(t, func(_ context.Context, bPath, id string) (bool, error) {
				mu.Lock()
				reclaimCalls++
				mu.Unlock()
				if failReclaim {
					return true, errors.New("reclaim failed")
				}
				return true, nil
			})

			address := fmt.Sprintf("@containerd-sandbox-reclaim-test-%d-%d", os.Getpid(), time.Now().UnixNano())
			listener, err := net.Listen("unix", address)
			require.NoError(t, err)
			server, err := ttrpc.NewServer()
			require.NoError(t, err)
			go func() { _ = server.Serve(ctx, listener) }()
			t.Cleanup(func() { _ = server.Close() })

			deleteAction := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
			dial := func(string, time.Duration) (net.Conn, error) { return net.Dial("unix", address) }
			params := &bootapi.BootstrapResult{Version: CurrentShimVersion, Protocol: "ttrpc", Address: "unix://" + address}
			conn, err := makeConnection(ctx, bundle.ID, params, func() {
				cleanupAfterDeadShim(context.WithoutCancel(ctx), bundle.ID, runtime.NewNSMap[ShimInstance](), exchange.NewExchange(), deleteAction)
			}, dial)
			require.NoError(t, err)

			s := &shim{bundle: bundle, client: conn, version: CurrentShimVersion}
			delErr := s.Delete(ctx)

			mu.Lock()
			calls := reclaimCalls
			mu.Unlock()
			require.Equal(t, 1, calls)

			if failReclaim {
				require.Error(t, delErr)
				require.NoFileExists(t, ranBinary)
				require.FileExists(t, markerPath)
			} else {
				require.NoError(t, delErr)
				require.FileExists(t, ranBinary)
				require.NoDirExists(t, bundle.Path)
			}
		})
	}
}

func TestCleanupWorkDirsPreservesManagedStateOnly(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	workDir := filepath.Join(root, "work")

	// Preserved managed sandbox whose reclaim fails on restore (malformed marker).
	managedBundle, err := NewBundle(ctx, workDir, stateDir, "sb-preserved", nil)
	require.NoError(t, err)
	markerPath := filepath.Join(managedBundle.Path, sandboxreclaim.Marker)
	require.NoError(t, os.WriteFile(markerPath, []byte(`{bad-json`), 0o600))
	require.NoError(t, writeBootstrapParams(filepath.Join(managedBundle.Path, "bootstrap.json"), &bootapi.BootstrapResult{
		Version:  3,
		Protocol: "ttrpc",
		Address:  "unix://" + filepath.Join(managedBundle.Path, "dead.sock"),
	}))

	// Unmanaged orphan working directory with no state dir.
	orphanWorkDir := filepath.Join(workDir, "test", "orphan-unmanaged")
	require.NoError(t, os.MkdirAll(orphanWorkDir, 0o700))

	// Unmanaged dead bundle whose state dir is deleted during loadShims.
	plainBundle, err := NewBundle(ctx, workDir, stateDir, "plain-dead", nil)
	require.NoError(t, err)
	require.NoError(t, writeBootstrapParams(filepath.Join(plainBundle.Path, "bootstrap.json"), &bootapi.BootstrapResult{
		Version:  3,
		Protocol: "ttrpc",
		Address:  "unix://" + filepath.Join(plainBundle.Path, "dead.sock"),
	}))

	m := &ShimManager{
		containers:   fakeContainerStore{},
		sandboxStore: fakeSandboxStore{},
		shims:        runtime.NewNSMap[ShimInstance](),
		events:       exchange.NewExchange(),
	}
	require.NoError(t, m.LoadExistingShims(ctx, stateDir, workDir))

	// Preserved managed sandbox keeps state dir, marker, and work dir.
	require.FileExists(t, markerPath)
	require.DirExists(t, filepath.Join(workDir, "test", "sb-preserved"))

	// Unmanaged orphan and dead bundle work dirs are cleaned up as before.
	require.NoDirExists(t, orphanWorkDir)
	require.NoDirExists(t, plainBundle.Path)
	require.NoDirExists(t, filepath.Join(workDir, "test", "plain-dead"))
}

func TestCleanupPreservedSandboxRetryAndGuards(t *testing.T) {
	t.Run("retry fails then succeeds without restart", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")
		bundle, err := NewBundle(ctx, workDir, stateDir, "sb-retry", nil)
		require.NoError(t, err)

		markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
		require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1}`), 0o600))

		orderFile := filepath.Join(t.TempDir(), "order.log")
		shimBin := writeFakeShimScript(t, fmt.Sprintf("echo binary-delete >> %q\nexit 0", orderFile))
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, "shim-binary-path"), []byte(shimBin), 0o600))

		failReclaim := true
		reclaimStub := func(_ context.Context, bPath, id string) (bool, error) {
			require.Equal(t, bundle.Path, bPath)
			require.Equal(t, "sb-retry", id)
			if failReclaim {
				return true, errors.New("cgroup busy")
			}
			f, err := os.OpenFile(orderFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			require.NoError(t, err)
			_, err = f.WriteString("reclaim\n")
			require.NoError(t, err)
			require.NoError(t, f.Close())
			return true, nil
		}
		withStubReclaim(t, reclaimStub)
		withStubReclaimIfFenced(t, reclaimStub)

		m := &ShimManager{
			containers:   fakeContainerStore{},
			sandboxStore: fakeSandboxStore{},
			shims:        runtime.NewNSMap[ShimInstance](),
			events:       exchange.NewExchange(),
		}

		// Initial disconnect fails reclaim and removes shim from m.shims.
		b := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
		cleanupAfterDeadShim(ctx, bundle.ID, m.shims, m.events, b)
		require.FileExists(t, markerPath)
		require.DirExists(t, filepath.Join(workDir, "test", "sb-retry"))

		// First retry still fails and keeps bundle + marker + workdir intact.
		found, err := m.CleanupPreservedSandbox(ctx, stateDir, "sb-retry")
		require.True(t, found)
		require.Error(t, err)
		require.NoFileExists(t, orderFile)
		require.FileExists(t, markerPath)
		require.DirExists(t, filepath.Join(workDir, "test", "sb-retry"))

		// Second retry succeeds without containerd restart and reconciles via binary.Delete.
		failReclaim = false
		found, err = m.CleanupPreservedSandbox(ctx, stateDir, "sb-retry")
		require.True(t, found)
		require.NoError(t, err)

		data, err := os.ReadFile(orderFile)
		require.NoError(t, err)
		require.Equal(t, "reclaim\nbinary-delete\n", string(data))
		require.NoDirExists(t, bundle.Path)
		require.NoDirExists(t, filepath.Join(workDir, "test", "sb-retry"))
	})

	t.Run("does not affect live registered shim or unrelated unmanaged bundle", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")

		liveBundle, err := NewBundle(ctx, workDir, stateDir, "sb-live", nil)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(liveBundle.Path, sandboxreclaim.Marker), []byte(`{"version":1}`), 0o600))

		unmanagedBundle, err := NewBundle(ctx, workDir, stateDir, "sb-unmanaged", nil)
		require.NoError(t, err)

		m := &ShimManager{
			shims:  runtime.NewNSMap[ShimInstance](),
			events: exchange.NewExchange(),
		}
		require.NoError(t, m.shims.Add(ctx, &shim{bundle: liveBundle}))

		// Live shim must never be touched.
		found, err := m.CleanupPreservedSandbox(ctx, stateDir, "sb-live")
		require.False(t, found)
		require.NoError(t, err)
		require.DirExists(t, liveBundle.Path)

		// Unmanaged bundle must not be deleted or reported as managed.
		found, err = m.CleanupPreservedSandbox(ctx, stateDir, "sb-unmanaged")
		require.False(t, found)
		require.NoError(t, err)
		require.DirExists(t, unmanagedBundle.Path)
	})

	t.Run("unfenced starting sandbox before m.shims.Add is untouched by real ReclaimIfFenced", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")

		startingBundle, err := NewBundle(ctx, workDir, stateDir, "sb-starting", nil)
		require.NoError(t, err)
		markerPath := filepath.Join(startingBundle.Path, sandboxreclaim.Marker)
		require.NoError(t, os.WriteFile(markerPath, validUnfencedMarkerJSON("sb-starting"), 0o600))

		ranBinary := filepath.Join(t.TempDir(), "ran")
		shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))
		require.NoError(t, os.WriteFile(filepath.Join(startingBundle.Path, "shim-binary-path"), []byte(shimBin), 0o600))

		m := &ShimManager{
			shims:  runtime.NewNSMap[ShimInstance](),
			events: exchange.NewExchange(),
		}

		// Uses real sandboxreclaim.ReclaimIfFenced: unfenced valid record must not be killed or deleted.
		found, err := m.CleanupPreservedSandbox(ctx, stateDir, "sb-starting")
		require.False(t, found)
		require.NoError(t, err)
		require.NoFileExists(t, ranBinary)
		require.FileExists(t, markerPath)
		require.DirExists(t, filepath.Join(workDir, "test", "sb-starting"))
	})

	t.Run("binary.Delete failure retains retry state on retry and on restore", func(t *testing.T) {
		ctx := namespaces.WithNamespace(context.Background(), "test")
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		workDir := filepath.Join(root, "work")
		bundle, err := NewBundle(ctx, workDir, stateDir, "sb-bindel-fail", nil)
		require.NoError(t, err)

		markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
		require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1,"reclaiming":true}`), 0o600))

		failFlag := filepath.Join(t.TempDir(), "fail-delete")
		require.NoError(t, os.WriteFile(failFlag, nil, 0o600))
		shimBin := writeFakeShimScript(t, fmt.Sprintf("if [ -f %q ]; then exit 1; fi\nexit 0", failFlag))
		require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, "shim-binary-path"), []byte(shimBin), 0o600))
		require.NoError(t, writeBootstrapParams(filepath.Join(bundle.Path, "bootstrap.json"), &bootapi.BootstrapResult{
			Version:  3,
			Protocol: "ttrpc",
			Address:  "unix://" + filepath.Join(bundle.Path, "dead.sock"),
		}))

		reclaimOK := func(_ context.Context, bPath, id string) (bool, error) {
			return bPath == bundle.Path, nil
		}
		withStubReclaim(t, reclaimOK)
		withStubReclaimIfFenced(t, reclaimOK)

		m := &ShimManager{
			containers:   fakeContainerStore{},
			sandboxStore: fakeSandboxStore{},
			shims:        runtime.NewNSMap[ShimInstance](),
			events:       exchange.NewExchange(),
		}

		// On restore, Reclaim succeeds but binary.Delete fails: bundle, marker, and workdir must be retained.
		require.NoError(t, m.LoadExistingShims(ctx, stateDir, workDir))
		require.FileExists(t, markerPath)
		require.DirExists(t, filepath.Join(workDir, "test", "sb-bindel-fail"))

		// Retry while binary.Delete still fails must return error and retain bundle.
		found, err := m.CleanupPreservedSandbox(ctx, stateDir, "sb-bindel-fail")
		require.True(t, found)
		require.Error(t, err)
		require.FileExists(t, markerPath)
		require.DirExists(t, filepath.Join(workDir, "test", "sb-bindel-fail"))

		// Once binary.Delete succeeds, retry cleans up bundle and workdir without restart.
		require.NoError(t, os.Remove(failFlag))
		found, err = m.CleanupPreservedSandbox(ctx, stateDir, "sb-bindel-fail")
		require.True(t, found)
		require.NoError(t, err)
		require.NoDirExists(t, bundle.Path)
		require.NoDirExists(t, filepath.Join(workDir, "test", "sb-bindel-fail"))
	})

	t.Run("rejects invalid ids and namespaces", func(t *testing.T) {
		stateDir := t.TempDir()
		m := &ShimManager{shims: runtime.NewNSMap[ShimInstance]()}

		ctx := namespaces.WithNamespace(context.Background(), "test")
		found, err := m.CleanupPreservedSandbox(ctx, stateDir, "../escape")
		require.False(t, found)
		require.NoError(t, err)

		badNsCtx := namespaces.WithNamespace(context.Background(), "../escape")
		found, err = m.CleanupPreservedSandbox(badNsCtx, stateDir, "sb-1")
		require.False(t, found)
		require.NoError(t, err)
	})
}

func TestReconcileStoppedManagedSandboxDuringOnClose(t *testing.T) {
	for _, failReclaim := range []bool{false, true} {
		name := "waits-for-onclose-and-succeeds"
		if failReclaim {
			name = "waits-for-onclose-and-propagates-failure"
		}
		t.Run(name, func(t *testing.T) {
			ctx := namespaces.WithNamespace(context.Background(), "test")
			root := t.TempDir()
			stateDir := filepath.Join(root, "state")
			workDir := filepath.Join(root, "work")
			bundle, err := NewBundle(ctx, workDir, stateDir, "sb-stop-race", nil)
			require.NoError(t, err)

			markerPath := filepath.Join(bundle.Path, sandboxreclaim.Marker)
			require.NoError(t, os.WriteFile(markerPath, []byte(`{"version":1,"reclaiming":true}`), 0o600))
			shimBin := writeFakeShimScript(t, "exit 0")
			require.NoError(t, os.WriteFile(filepath.Join(bundle.Path, "shim-binary-path"), []byte(shimBin), 0o600))

			onCloseStarted := make(chan struct{})
			releaseOnClose := make(chan struct{})
			var once sync.Once
			reclaimStub := func(_ context.Context, bPath, id string) (bool, error) {
				if bPath != bundle.Path {
					return false, nil
				}
				once.Do(func() {
					close(onCloseStarted)
					<-releaseOnClose
				})
				if failReclaim {
					return true, errors.New("reclaim failed")
				}
				return true, nil
			}
			withStubReclaim(t, reclaimStub)
			withStubReclaimIfFenced(t, reclaimStub)

			address := fmt.Sprintf("@containerd-stop-race-test-%d-%d", os.Getpid(), time.Now().UnixNano())
			listener, err := net.Listen("unix", address)
			require.NoError(t, err)
			server, err := ttrpc.NewServer()
			require.NoError(t, err)
			go func() { _ = server.Serve(ctx, listener) }()
			t.Cleanup(func() { _ = server.Close() })

			m := &ShimManager{
				shims:  runtime.NewNSMap[ShimInstance](),
				events: exchange.NewExchange(),
			}
			deleteAction := m.newShimBinary(bundle, shimBin)
			dial := func(string, time.Duration) (net.Conn, error) { return net.Dial("unix", address) }
			params := &bootapi.BootstrapResult{Version: CurrentShimVersion, Protocol: "ttrpc", Address: "unix://" + address}
			conn, err := makeConnection(ctx, bundle.ID, params, func() {
				cleanupAfterDeadShim(context.WithoutCancel(ctx), bundle.ID, m.shims, m.events, deleteAction)
				m.shims.Delete(ctx, bundle.ID)
			}, dial)
			require.NoError(t, err)

			s := &shim{bundle: bundle, client: conn, version: CurrentShimVersion}
			require.NoError(t, m.shims.Add(ctx, s))

			// Trigger disconnect so onClose is in flight while Stop sees ErrUnavailable/ErrClosed.
			require.NoError(t, conn.Close())
			<-onCloseStarted

			done := make(chan error, 1)
			go func() {
				done <- m.ReconcileStoppedManagedSandbox(ctx, s, stateDir, ttrpc.ErrClosed)
			}()

			// Must not return early while onClose is still running.
			select {
			case err := <-done:
				t.Fatalf("ReconcileStoppedManagedSandbox returned before onClose finished: %v", err)
			case <-time.After(50 * time.Millisecond):
			}

			close(releaseOnClose)
			err = <-done
			if failReclaim {
				require.Error(t, err)
				require.FileExists(t, markerPath)
			} else {
				require.NoError(t, err)
				require.NoDirExists(t, bundle.Path)
			}
		})
	}
}

func TestBinaryDeleteFailsClosedOnNonRegularTaskMarker(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	root := t.TempDir()
	bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "task-symlink", nil)
	require.NoError(t, err)

	target := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.WriteFile(target, nil, 0o600))
	require.NoError(t, os.Symlink(target, filepath.Join(bundle.Path, sandboxreclaim.TaskMarker)))

	ranBinary := filepath.Join(t.TempDir(), "ran")
	shimBin := writeFakeShimScript(t, fmt.Sprintf("touch %q\nexit 0", ranBinary))

	b := shimBinary(bundle, shimBinaryConfig{runtime: shimBin})
	_, err = b.Delete(ctx)
	require.Error(t, err)
	require.NoFileExists(t, ranBinary)
}

func TestStartSandboxBootstrapExtension(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	stdinDump := filepath.Join(t.TempDir(), "bootstrap.bin")
	shimBin := writeFakeShimScript(t, fmt.Sprintf("cat > %q\nexit 1", stdinDump))

	m, err := NewShimManager(&ManagerConfig{Events: exchange.NewExchange()})
	require.NoError(t, err)

	readParams := func(t *testing.T) *bootapi.BootstrapParams {
		t.Helper()
		raw, err := os.ReadFile(stdinDump)
		require.NoError(t, err)
		var params bootapi.BootstrapParams
		require.NoError(t, proto.Unmarshal(raw, &params))
		return &params
	}

	t.Run("StartSandbox forwards only HostCgroupParent", func(t *testing.T) {
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-ext", nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = bundle.Delete() })

		shmSize := uint64(32 << 20)
		_, err = m.StartSandbox(ctx, bundle.ID, bundle, runtime.CreateOpts{Runtime: shimBin}, &apitypes.LinuxSandboxConfig{
			HostCgroupParent:    "/kubepods.slice/pod-abc",
			SelinuxProcessLabel: "label",
			DevShmSizeBytes:     &shmSize,
		})
		require.Error(t, err)

		params := readParams(t)
		var got apitypes.LinuxSandboxConfig
		found, err := params.FindExtension(&got)
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, "/kubepods.slice/pod-abc", got.HostCgroupParent)
		require.Empty(t, got.SelinuxProcessLabel)
		require.Nil(t, got.DevShmSizeBytes)
	})

	t.Run("StartSandbox with empty parent omits extension", func(t *testing.T) {
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "sb-no-parent", nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = bundle.Delete() })

		_, err = m.StartSandbox(ctx, bundle.ID, bundle, runtime.CreateOpts{Runtime: shimBin}, &apitypes.LinuxSandboxConfig{})
		require.Error(t, err)

		params := readParams(t)
		var got apitypes.LinuxSandboxConfig
		found, err := params.FindExtension(&got)
		require.NoError(t, err)
		require.False(t, found)
	})

	t.Run("ordinary Start omits LinuxSandboxConfig extension", func(t *testing.T) {
		root := t.TempDir()
		bundle, err := NewBundle(ctx, filepath.Join(root, "work"), filepath.Join(root, "state"), "task-plain", nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = bundle.Delete() })

		_, err = m.Start(ctx, bundle.ID, bundle, runtime.CreateOpts{Runtime: shimBin})
		require.Error(t, err)

		params := readParams(t)
		var got apitypes.LinuxSandboxConfig
		found, err := params.FindExtension(&got)
		require.NoError(t, err)
		require.False(t, found)
	})
}
