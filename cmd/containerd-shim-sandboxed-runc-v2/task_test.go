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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	taskAPI "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/containerd/api/types/runc/options"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"
	"github.com/containerd/plugin"
	"github.com/containerd/plugin/registry"
	"github.com/containerd/typeurl/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/containerd/containerd/v2/cmd/containerd-shim-sandboxed-runc-v2/sandbox"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	ptypes "github.com/containerd/containerd/v2/pkg/protobuf/types"
)

// shuttingDown counts the Shutdown calls that reach the wrapped task service.
type shuttingDown struct {
	taskAPI.TTRPCTaskService
	calls int
}

func (s *shuttingDown) Shutdown(context.Context, *taskAPI.ShutdownRequest) (*ptypes.Empty, error) {
	s.calls++
	return &ptypes.Empty{}, nil
}

func TestShutdownKeepsTheShimRunning(t *testing.T) {
	inner := &shuttingDown{}
	svc := &taskService{TTRPCTaskService: inner}

	// containerd sends Shutdown after every task deletion; the shared task
	// service would exit the shim once no container is left. The sandbox
	// shim must stay up for its pod.
	_, err := svc.Shutdown(context.Background(), &taskAPI.ShutdownRequest{ID: "container"})
	require.NoError(t, err)
	assert.Equal(t, 0, inner.calls, "the shared task service must not see the shutdown")
}

type fakeTaskService struct {
	taskAPI.TTRPCTaskService
	createCalls int
	startCalls  int
	execCalls   int
	deleteCalls int
	killCalls   int
	lastCreate  *taskAPI.CreateTaskRequest
	onCreate    func(context.Context, *taskAPI.CreateTaskRequest) (*taskAPI.CreateTaskResponse, error)
	onStart     func(context.Context, *taskAPI.StartRequest) (*taskAPI.StartResponse, error)
	onExec      func(context.Context, *taskAPI.ExecProcessRequest) (*ptypes.Empty, error)
}

func (f *fakeTaskService) Create(ctx context.Context, r *taskAPI.CreateTaskRequest) (*taskAPI.CreateTaskResponse, error) {
	f.createCalls++
	f.lastCreate = r
	if f.onCreate != nil {
		return f.onCreate(ctx, r)
	}
	return &taskAPI.CreateTaskResponse{Pid: 42}, nil
}

func (f *fakeTaskService) Start(ctx context.Context, r *taskAPI.StartRequest) (*taskAPI.StartResponse, error) {
	f.startCalls++
	if f.onStart != nil {
		return f.onStart(ctx, r)
	}
	return &taskAPI.StartResponse{Pid: 42}, nil
}

func (f *fakeTaskService) Exec(ctx context.Context, r *taskAPI.ExecProcessRequest) (*ptypes.Empty, error) {
	f.execCalls++
	if f.onExec != nil {
		return f.onExec(ctx, r)
	}
	return &ptypes.Empty{}, nil
}

func (f *fakeTaskService) Delete(context.Context, *taskAPI.DeleteRequest) (*taskAPI.DeleteResponse, error) {
	f.deleteCalls++
	return &taskAPI.DeleteResponse{}, nil
}

func (f *fakeTaskService) Kill(context.Context, *taskAPI.KillRequest) (*ptypes.Empty, error) {
	f.killCalls++
	return &ptypes.Empty{}, nil
}

func writeBundleSpec(t *testing.T, bundle string, raw string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(bundle, "config.json"), []byte(raw), 0o600))
}

func marshalOptions(t *testing.T, opts *options.Options) *ptypes.Any {
	t.Helper()
	anyOpts, err := typeurl.MarshalAnyToProto(opts)
	require.NoError(t, err)
	return anyOpts
}

func TestTaskLegacyCompatPreservesBehavior(t *testing.T) {
	ctx := context.Background()
	bundle := t.TempDir()
	origSpec := `{"ociVersion":"1.1.0","linux":{"cgroupsPath":"/kubepods/pod1/ctr1"}}`
	writeBundleSpec(t, bundle, origSpec)

	inner := &fakeTaskService{}
	svc := &taskService{
		TTRPCTaskService: inner,
		lifecycle:        sandbox.NewLifecycle(""), // legacy compat launch: empty private root
	}

	req := &taskAPI.CreateTaskRequest{
		ID:      "ctr1",
		Bundle:  bundle,
		Options: marshalOptions(t, &options.Options{Root: "/host/runc"}),
	}
	_, err := svc.Create(ctx, req)
	require.NoError(t, err)
	_, err = svc.Start(ctx, &taskAPI.StartRequest{ID: "ctr1"})
	require.NoError(t, err)
	_, err = svc.Exec(ctx, &taskAPI.ExecProcessRequest{ID: "ctr1", ExecID: "exec1"})
	require.NoError(t, err)

	assert.Equal(t, 1, inner.createCalls)
	assert.Equal(t, 1, inner.startCalls)
	assert.Equal(t, 1, inner.execCalls)
	assert.Same(t, req, inner.lastCreate)
	assert.NoFileExists(t, filepath.Join(bundle, sandboxreclaim.TaskMarker))
	gotSpec, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	require.NoError(t, err)
	assert.Equal(t, origSpec, string(gotSpec))
}

func TestTaskReclaimFencing(t *testing.T) {
	ctx := context.Background()
	lc := sandbox.NewLifecycle("/run/private/runtime-state")
	inner := &fakeTaskService{}
	svc := &taskService{
		TTRPCTaskService: inner,
		lifecycle:        lc,
	}

	bundle := t.TempDir()
	writeBundleSpec(t, bundle, `{"ociVersion":"1.1.0","linux":{}}`)

	// Before sandbox ready: Create, Start, Exec are fenced; Delete/Kill still pass through.
	_, err := svc.Create(ctx, &taskAPI.CreateTaskRequest{ID: "ctr1", Bundle: bundle})
	assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)), "create before ready: %v", err)
	_, err = svc.Start(ctx, &taskAPI.StartRequest{ID: "ctr1"})
	assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)), "start before ready: %v", err)
	_, err = svc.Exec(ctx, &taskAPI.ExecProcessRequest{ID: "ctr1", ExecID: "e1"})
	assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)), "exec before ready: %v", err)
	assert.Equal(t, 0, inner.createCalls+inner.startCalls+inner.execCalls)

	_, err = svc.Kill(ctx, &taskAPI.KillRequest{ID: "ctr1"})
	require.NoError(t, err)
	_, err = svc.Delete(ctx, &taskAPI.DeleteRequest{ID: "ctr1"})
	require.NoError(t, err)
	assert.Equal(t, 1, inner.killCalls)
	assert.Equal(t, 1, inner.deleteCalls)

	// Mark ready and verify concurrent stop drains in-flight Start and fences new launches.
	require.NoError(t, lc.MarkReady(sandbox.TaskConfig{
		SandboxID:      "pod1",
		Bundle:         t.TempDir(),
		WorkloadParent: "/kubepods/pod1/reclaim",
		RuntimeRoot:    "/run/private/runtime-state",
	}))

	entered := make(chan struct{})
	proceed := make(chan struct{})
	inner.onStart = func(context.Context, *taskAPI.StartRequest) (*taskAPI.StartResponse, error) {
		close(entered)
		<-proceed
		return &taskAPI.StartResponse{Pid: 99}, nil
	}

	startDone := make(chan error, 1)
	go func() {
		_, err := svc.Start(ctx, &taskAPI.StartRequest{ID: "ctr1"})
		startDone <- err
	}()
	<-entered

	stopDone := make(chan error, 1)
	go func() {
		stopDone <- lc.BeginStop(ctx)
	}()
	require.Eventually(t, lc.IsStopping, 2*time.Second, 5*time.Millisecond)

	// New launches during stop fail immediately.
	_, err = svc.Create(ctx, &taskAPI.CreateTaskRequest{ID: "ctr2", Bundle: bundle})
	assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)))
	_, err = svc.Exec(ctx, &taskAPI.ExecProcessRequest{ID: "ctr1", ExecID: "e2"})
	assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)))

	select {
	case err := <-stopDone:
		t.Fatalf("BeginStop completed while Start was still in flight: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(proceed)
	require.NoError(t, <-startDone)
	require.NoError(t, <-stopDone)

	// After stop: launches remain fenced, but Delete/Kill still work for CRI cleanup.
	_, err = svc.Start(ctx, &taskAPI.StartRequest{ID: "ctr1"})
	assert.True(t, errdefs.IsFailedPrecondition(errgrpc.ToNative(err)))
	_, err = svc.Delete(ctx, &taskAPI.DeleteRequest{ID: "ctr1"})
	require.NoError(t, err)
	assert.Equal(t, 2, inner.deleteCalls)
}

func TestTaskCreateReclaimCgroupfsAndSpecPreservation(t *testing.T) {
	ctx := context.Background()
	privateRoot := filepath.Join(t.TempDir(), "runtime-state")
	lc := sandbox.NewLifecycle(privateRoot)
	require.NoError(t, lc.MarkReady(sandbox.TaskConfig{
		SandboxID:      "pod-1",
		Bundle:         t.TempDir(),
		WorkloadParent: "/kubepods/burstable/pod1/reclaim-abc",
		RuntimeRoot:    privateRoot,
		SystemdCgroup:  false,
	}))

	bundle := t.TempDir()
	writeBundleSpec(t, bundle, `{
		"ociVersion": "1.1.0",
		"hostname": "pod-host",
		"annotations": {"io.kubernetes.cri.sandbox-id": "pod-1"},
		"x-custom-top": {"nested": [1, 2, true]},
		"linux": {
			"cgroupsPath": "/kubepods/burstable/pod1/ctr1",
			"namespaces": [{"type": "ipc", "path": "/run/pod/ns/ipc"}],
			"x-custom-linux": "keep-me"
		}
	}`)

	markerPresentAtCreate := false
	inner := &fakeTaskService{
		onCreate: func(_ context.Context, _ *taskAPI.CreateTaskRequest) (*taskAPI.CreateTaskResponse, error) {
			_, err := os.Stat(filepath.Join(bundle, sandboxreclaim.TaskMarker))
			markerPresentAtCreate = err == nil
			return &taskAPI.CreateTaskResponse{Pid: 100}, nil
		},
	}
	svc := &taskService{
		TTRPCTaskService: inner,
		lifecycle:        lc,
	}

	origOpts := &options.Options{
		BinaryName:  "runc",
		Root:        "/host/runc",
		NoPivotRoot: true,
		IoUid:       1000,
	}
	req := &taskAPI.CreateTaskRequest{
		ID:      "ctr1",
		Bundle:  bundle,
		Options: marshalOptions(t, origOpts),
	}
	_, err := svc.Create(ctx, req)
	require.NoError(t, err)
	assert.True(t, markerPresentAtCreate, "task marker must be written before inner Create runs")

	// Verify options passed to inner Create use private root and preserve other fields.
	require.NotNil(t, inner.lastCreate)
	passedOpts, err := decodeTaskOptions(inner.lastCreate.Options)
	require.NoError(t, err)
	assert.Equal(t, privateRoot, passedOpts.Root)
	assert.Equal(t, "runc", passedOpts.BinaryName)
	assert.True(t, passedOpts.NoPivotRoot)
	assert.Equal(t, uint32(1000), passedOpts.IoUid)
	assert.False(t, passedOpts.SystemdCgroup)

	// Verify original caller request options were not mutated.
	callerOpts, err := decodeTaskOptions(req.Options)
	require.NoError(t, err)
	assert.Equal(t, "/host/runc", callerOpts.Root)

	// Verify config.json cgroupsPath was rewritten and all other fields (including unknown) were preserved.
	raw, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	assert.Equal(t, "1.1.0", doc["ociVersion"])
	assert.Equal(t, "pod-host", doc["hostname"])
	assert.Equal(t, map[string]any{"io.kubernetes.cri.sandbox-id": "pod-1"}, doc["annotations"])
	assert.Equal(t, map[string]any{"nested": []any{float64(1), float64(2), true}}, doc["x-custom-top"])

	linuxDoc, ok := doc["linux"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "/kubepods/burstable/pod1/reclaim-abc/ctr1", linuxDoc["cgroupsPath"])
	assert.Equal(t, "keep-me", linuxDoc["x-custom-linux"])
	assert.Equal(t, []any{map[string]any{"type": "ipc", "path": "/run/pod/ns/ipc"}}, linuxDoc["namespaces"])

	// Verify task marker exists as a regular file.
	fi, err := os.Lstat(filepath.Join(bundle, sandboxreclaim.TaskMarker))
	require.NoError(t, err)
	assert.True(t, fi.Mode().IsRegular())
}

func TestTaskCreateReclaimSystemd(t *testing.T) {
	ctx := context.Background()
	privateRoot := filepath.Join(t.TempDir(), "runtime-state")
	lc := sandbox.NewLifecycle(privateRoot)
	require.NoError(t, lc.MarkReady(sandbox.TaskConfig{
		SandboxID:      "pod-sysd",
		Bundle:         t.TempDir(),
		WorkloadParent: "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/kubepods-burstable-pod1-reclaim.slice",
		RuntimeRoot:    privateRoot,
		SystemdCgroup:  true,
	}))

	bundle := t.TempDir()
	writeBundleSpec(t, bundle, `{
		"ociVersion": "1.1.0",
		"linux": {
			"cgroupsPath": "kubepods-burstable-pod1.slice:cri-containerd:ctr1"
		}
	}`)

	inner := &fakeTaskService{}
	svc := &taskService{
		TTRPCTaskService: inner,
		lifecycle:        lc,
	}
	_, err := svc.Create(ctx, &taskAPI.CreateTaskRequest{
		ID:      "ctr1",
		Bundle:  bundle,
		Options: marshalOptions(t, &options.Options{SystemdCgroup: true, Root: "/host/runc"}),
	})
	require.NoError(t, err)

	passedOpts, err := decodeTaskOptions(inner.lastCreate.Options)
	require.NoError(t, err)
	assert.True(t, passedOpts.SystemdCgroup)
	assert.Equal(t, privateRoot, passedOpts.Root)

	raw, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	require.NoError(t, err)
	var doc struct {
		Linux struct {
			CgroupsPath string `json:"cgroupsPath"`
		} `json:"linux"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	assert.Equal(t, "kubepods-burstable-pod1-reclaim.slice:cri-containerd:ctr1", doc.Linux.CgroupsPath)
}

func TestTaskCreateReclaimRejectsDriverMismatchAndUnsupportedPaths(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name           string
		sandboxSystemd bool
		workloadParent string
		taskOpts       *options.Options
		specJSON       string
		wantErr        bool
	}{
		{
			name:           "task systemd true vs sandbox cgroupfs",
			sandboxSystemd: false,
			workloadParent: "/kubepods/pod1/reclaim",
			taskOpts:       &options.Options{SystemdCgroup: true},
			specJSON:       `{"ociVersion":"1.1.0","linux":{}}`,
			wantErr:        true,
		},
		{
			name:           "task systemd false vs sandbox systemd",
			sandboxSystemd: true,
			workloadParent: "/kubepods.slice/kubepods-pod1-reclaim.slice",
			taskOpts:       &options.Options{SystemdCgroup: false},
			specJSON:       `{"ociVersion":"1.1.0","linux":{}}`,
			wantErr:        true,
		},
		{
			name:           "task nil options vs sandbox systemd",
			sandboxSystemd: true,
			workloadParent: "/kubepods.slice/kubepods-pod1-reclaim.slice",
			taskOpts:       nil,
			specJSON:       `{"ociVersion":"1.1.0","linux":{}}`,
			wantErr:        true,
		},
		{
			name:           "cgroupfs with systemd spec cgroupsPath",
			sandboxSystemd: false,
			workloadParent: "/kubepods/pod1/reclaim",
			taskOpts:       &options.Options{SystemdCgroup: false},
			specJSON:       `{"ociVersion":"1.1.0","linux":{"cgroupsPath":"kubepods-pod1.slice:cri-containerd:ctr1"}}`,
			wantErr:        true,
		},
		{
			name:           "cgroupfs with relative spec cgroupsPath",
			sandboxSystemd: false,
			workloadParent: "/kubepods/pod1/reclaim",
			taskOpts:       &options.Options{SystemdCgroup: false},
			specJSON:       `{"ociVersion":"1.1.0","linux":{"cgroupsPath":"pod1/ctr1"}}`,
			wantErr:        true,
		},
		{
			name:           "cgroupfs with root spec cgroupsPath",
			sandboxSystemd: false,
			workloadParent: "/kubepods/pod1/reclaim",
			taskOpts:       &options.Options{SystemdCgroup: false},
			specJSON:       `{"ociVersion":"1.1.0","linux":{"cgroupsPath":"/"}}`,
			wantErr:        true,
		},
		{
			name:           "cgroupfs with traversal spec cgroupsPath",
			sandboxSystemd: false,
			workloadParent: "/kubepods/pod1/reclaim",
			taskOpts:       &options.Options{SystemdCgroup: false},
			specJSON:       `{"ociVersion":"1.1.0","linux":{"cgroupsPath":"/kubepods/../etc"}}`,
			wantErr:        true,
		},
		{
			name:           "systemd with cgroupfs spec cgroupsPath",
			sandboxSystemd: true,
			workloadParent: "/kubepods.slice/kubepods-pod1-reclaim.slice",
			taskOpts:       &options.Options{SystemdCgroup: true},
			specJSON:       `{"ociVersion":"1.1.0","linux":{"cgroupsPath":"/kubepods/pod1/ctr1"}}`,
			wantErr:        true,
		},
		{
			name:           "systemd with malformed spec cgroupsPath",
			sandboxSystemd: true,
			workloadParent: "/kubepods.slice/kubepods-pod1-reclaim.slice",
			taskOpts:       &options.Options{SystemdCgroup: true},
			specJSON:       `{"ociVersion":"1.1.0","linux":{"cgroupsPath":"not-a-slice:cri-containerd:ctr1"}}`,
			wantErr:        true,
		},
		{
			name:           "missing linux section allowed and populated",
			sandboxSystemd: false,
			workloadParent: "/kubepods/pod1/reclaim",
			taskOpts:       &options.Options{SystemdCgroup: false},
			specJSON:       `{"ociVersion":"1.1.0"}`,
			wantErr:        false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			privateRoot := filepath.Join(t.TempDir(), "runtime-state")
			lc := sandbox.NewLifecycle(privateRoot)
			require.NoError(t, lc.MarkReady(sandbox.TaskConfig{
				SandboxID:      "pod1",
				Bundle:         t.TempDir(),
				WorkloadParent: tc.workloadParent,
				RuntimeRoot:    privateRoot,
				SystemdCgroup:  tc.sandboxSystemd,
			}))
			bundle := t.TempDir()
			writeBundleSpec(t, bundle, tc.specJSON)

			inner := &fakeTaskService{}
			svc := &taskService{
				TTRPCTaskService: inner,
				lifecycle:        lc,
			}
			var anyOpts *ptypes.Any
			if tc.taskOpts != nil {
				anyOpts = marshalOptions(t, tc.taskOpts)
			}
			_, err := svc.Create(ctx, &taskAPI.CreateTaskRequest{
				ID:      "ctr1",
				Bundle:  bundle,
				Options: anyOpts,
			})
			if tc.wantErr {
				require.Error(t, err)
				assert.True(t, errdefs.IsInvalidArgument(errgrpc.ToNative(err)), "got %v", err)
				assert.Equal(t, 0, inner.createCalls)
				assert.NoFileExists(t, filepath.Join(bundle, sandboxreclaim.TaskMarker))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 1, inner.createCalls)
			assert.FileExists(t, filepath.Join(bundle, sandboxreclaim.TaskMarker))
		})
	}
}

func TestTaskPluginLifecycleOrdering(t *testing.T) {
	graph := registry.Graph(func(*plugin.Registration) bool { return false })
	var lcIdx, sbIdx, taskIdx = -1, -1, -1
	for i, p := range graph {
		switch {
		case p.Type == "io.containerd.internal.v1" && p.ID == sandbox.LifecyclePluginID:
			lcIdx = i
		case p.Type == "io.containerd.ttrpc.v1" && p.ID == "sandbox":
			sbIdx = i
		case p.Type == "io.containerd.ttrpc.v1" && p.ID == "task":
			taskIdx = i
		}
	}
	require.GreaterOrEqual(t, lcIdx, 0, "lifecycle plugin must be registered")
	require.Greater(t, sbIdx, lcIdx, "sandbox plugin must initialize after lifecycle")
	require.Greater(t, taskIdx, lcIdx, "task plugin must initialize after lifecycle")
}
