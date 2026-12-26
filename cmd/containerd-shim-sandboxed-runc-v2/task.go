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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"

	taskAPI "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/containerd/api/types/runc/options"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"
	"github.com/containerd/plugin"
	"github.com/containerd/plugin/registry"
	"github.com/containerd/ttrpc"
	"github.com/containerd/typeurl/v2"
	"google.golang.org/protobuf/proto"

	"github.com/containerd/containerd/v2/cmd/containerd-shim-runc-v2/task"
	"github.com/containerd/containerd/v2/cmd/containerd-shim-sandboxed-runc-v2/sandbox"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	ptypes "github.com/containerd/containerd/v2/pkg/protobuf/types"
	"github.com/containerd/containerd/v2/pkg/shim"
	"github.com/containerd/containerd/v2/pkg/shutdown"
	"github.com/containerd/containerd/v2/plugins"
)

// The containers of the pod run through the task service of
// containerd-shim-runc-v2, wrapped here so that the sandbox owns the shim
// lifetime. containerd sends the task Shutdown RPC after every task deletion,
// and the shared task service exits the shim as soon as no container is left.
// That is right for a shim that exists for its tasks and wrong for a shim whose
// sandbox outlives them: a pod with no containers is still a pod. Here Shutdown
// is acknowledged and ignored; the shim exits when its sandbox is shut down
// (see the sandbox package).
//
// In legacy compatibility launches (no private runtime state), every other RPC
// passes straight through. When the shim owns private runtime state and
// kernel-enforced cgroup boundaries (see docs/sandbox-reclaim.md), Create,
// Start and Exec are fenced by the shared sandbox lifecycle, and Create binds
// each task to the sandbox's derived workload cgroup, private runc root, and
// task marker before delegating to the wrapped task service.

func init() {
	registry.Register(&plugin.Registration{
		Type: plugins.TTRPCPlugin,
		ID:   "task",
		Requires: []plugin.Type{
			plugins.EventPlugin,
			plugins.InternalPlugin,
		},
		InitFn: func(ic *plugin.InitContext) (any, error) {
			pp, err := ic.GetByID(plugins.EventPlugin, "publisher")
			if err != nil {
				return nil, err
			}
			ss, err := ic.GetByID(plugins.InternalPlugin, "shutdown")
			if err != nil {
				return nil, err
			}
			lc, err := ic.GetByID(plugins.InternalPlugin, sandbox.LifecyclePluginID)
			if err != nil {
				return nil, err
			}
			svc, err := task.NewTaskService(ic.Context, pp.(shim.Publisher), ss.(shutdown.Service))
			if err != nil {
				return nil, err
			}
			return &taskService{
				TTRPCTaskService: svc,
				lifecycle:        lc.(*sandbox.Lifecycle),
			}, nil
		},
	})
}

// taskService is the task service of containerd-shim-runc-v2 with the shim
// lifetime taken out of its hands. When the shared sandbox lifecycle owns
// private runtime state, it also fences task launches against sandbox
// lifecycle and binds tasks to the sandbox's private runtime root and workload
// cgroup.
type taskService struct {
	taskAPI.TTRPCTaskService
	lifecycle *sandbox.Lifecycle
}

var _ shim.TTRPCService = (*taskService)(nil)

var taskConfigTempSeq atomic.Uint64

func (s *taskService) managed() bool {
	return s.lifecycle != nil && s.lifecycle.Managed()
}

// RegisterTTRPC implements shim.TTRPCService.
func (s *taskService) RegisterTTRPC(server *ttrpc.Server) error {
	taskAPI.RegisterTTRPCTaskService(server, s)
	return nil
}

// Create enforces sandbox reclaim placement, private runc root, task marker,
// and lifecycle fencing when the shim owns private runtime state.
func (s *taskService) Create(ctx context.Context, r *taskAPI.CreateTaskRequest) (*taskAPI.CreateTaskResponse, error) {
	if !s.managed() {
		return s.TTRPCTaskService.Create(ctx, r)
	}
	cfg, release, err := s.lifecycle.BeginLaunch()
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	defer release()

	bundle := r.GetBundle()
	if bundle == "" || !filepath.IsAbs(bundle) {
		return nil, errgrpc.ToGRPCf(errdefs.ErrInvalidArgument, "task %q bundle %q must be an absolute path", r.GetID(), bundle)
	}
	if cfg.RuntimeRoot == "" {
		return nil, errgrpc.ToGRPCf(errdefs.ErrFailedPrecondition, "sandbox %q has empty private runtime root", cfg.SandboxID)
	}
	opts, err := decodeTaskOptions(r.GetOptions())
	if err != nil {
		return nil, errgrpc.ToGRPC(err)
	}
	if opts.GetSystemdCgroup() != cfg.SystemdCgroup {
		return nil, errgrpc.ToGRPCf(errdefs.ErrInvalidArgument, "task %q systemd cgroup driver (%t) does not match sandbox (%t)", r.GetID(), opts.GetSystemdCgroup(), cfg.SystemdCgroup)
	}
	cgPath, err := sandbox.CgroupsPath(cfg.WorkloadParent, r.GetID(), cfg.SystemdCgroup)
	if err != nil {
		return nil, errgrpc.ToGRPCf(err, "task %q workload cgroups path", r.GetID())
	}
	if err := prepareTaskBundle(bundle, cgPath, cfg.SystemdCgroup); err != nil {
		return nil, errgrpc.ToGRPC(err)
	}

	opts.Root = cfg.RuntimeRoot
	anyOpts, err := typeurl.MarshalAnyToProto(opts)
	if err != nil {
		return nil, errgrpc.ToGRPCf(err, "failed to marshal task options")
	}
	req := proto.Clone(r).(*taskAPI.CreateTaskRequest)
	req.Options = anyOpts
	return s.TTRPCTaskService.Create(ctx, req)
}

// Start fences container/exec process starts when the shim owns private
// runtime state.
func (s *taskService) Start(ctx context.Context, r *taskAPI.StartRequest) (*taskAPI.StartResponse, error) {
	if s.managed() {
		_, release, err := s.lifecycle.BeginLaunch()
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		defer release()
	}
	return s.TTRPCTaskService.Start(ctx, r)
}

// Exec fences exec process creation when the shim owns private runtime state.
func (s *taskService) Exec(ctx context.Context, r *taskAPI.ExecProcessRequest) (*ptypes.Empty, error) {
	if s.managed() {
		_, release, err := s.lifecycle.BeginLaunch()
		if err != nil {
			return nil, errgrpc.ToGRPC(err)
		}
		defer release()
	}
	return s.TTRPCTaskService.Exec(ctx, r)
}

// Shutdown acknowledges the request and keeps the shim running: the sandbox
// decides when the shim exits.
func (s *taskService) Shutdown(context.Context, *taskAPI.ShutdownRequest) (*ptypes.Empty, error) {
	return &ptypes.Empty{}, nil
}

func decodeTaskOptions(anyOpts typeurl.Any) (*options.Options, error) {
	if anyOpts == nil || len(anyOpts.GetValue()) == 0 {
		return &options.Options{}, nil
	}
	v, err := typeurl.UnmarshalAny(anyOpts)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal task options: %w: %w", err, errdefs.ErrInvalidArgument)
	}
	if v == nil {
		return &options.Options{}, nil
	}
	opts, ok := v.(*options.Options)
	if !ok {
		return nil, fmt.Errorf("unsupported task options type %T: %w", v, errdefs.ErrInvalidArgument)
	}
	return opts, nil
}

// prepareTaskBundle validates and rewrites <bundle>/config.json to use cgPath
// while preserving all other OCI spec fields (including unknown fields), and
// writes the managed task marker file before launch.
func prepareTaskBundle(bundle, cgPath string, systemd bool) error {
	root, err := os.OpenRoot(bundle)
	if err != nil {
		return fmt.Errorf("failed to open task bundle %q: %w", bundle, err)
	}
	defer root.Close()

	const configName = "config.json"
	fi, err := root.Lstat(configName)
	if err != nil {
		return fmt.Errorf("failed to stat %s: %w", configName, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file: %w", configName, errdefs.ErrInvalidArgument)
	}
	data, err := root.ReadFile(configName)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", configName, err)
	}
	updated, err := rewriteSpecCgroupsPath(data, cgPath, systemd)
	if err != nil {
		return err
	}

	mode := fi.Mode().Perm()
	if mode == 0 {
		mode = 0o600
	}
	tmpName := fmt.Sprintf(".%s.tmp.%d.%d", configName, os.Getpid(), taskConfigTempSeq.Add(1))
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("failed to create temp %s: %w", configName, err)
	}
	if _, err := f.Write(updated); err != nil {
		f.Close()
		_ = root.Remove(tmpName)
		return fmt.Errorf("failed to write temp %s: %w", configName, err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("failed to close temp %s: %w", configName, err)
	}
	if err := root.Rename(tmpName, configName); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("failed to replace %s: %w", configName, err)
	}
	return sandboxreclaim.MarkTask(bundle)
}

func rewriteSpecCgroupsPath(data []byte, cgPath string, systemd bool) ([]byte, error) {
	var spec map[string]json.RawMessage
	if err := json.Unmarshal(data, &spec); err != nil || spec == nil {
		return nil, fmt.Errorf("invalid OCI config.json: %w", errdefs.ErrInvalidArgument)
	}
	linuxMap := make(map[string]json.RawMessage)
	if rawLinux, ok := spec["linux"]; ok && !isJSONNull(rawLinux) {
		if err := json.Unmarshal(rawLinux, &linuxMap); err != nil || linuxMap == nil {
			return nil, fmt.Errorf("invalid linux section in OCI config.json: %w", errdefs.ErrInvalidArgument)
		}
	}
	if rawCG, ok := linuxMap["cgroupsPath"]; ok && !isJSONNull(rawCG) {
		var existing string
		if err := json.Unmarshal(rawCG, &existing); err != nil {
			return nil, fmt.Errorf("invalid linux.cgroupsPath in OCI config.json: %w", errdefs.ErrInvalidArgument)
		}
		if err := validateExistingCgroupsPath(existing, systemd); err != nil {
			return nil, err
		}
	}
	rawCGPath, err := json.Marshal(cgPath)
	if err != nil {
		return nil, err
	}
	linuxMap["cgroupsPath"] = rawCGPath
	rawLinux, err := json.Marshal(linuxMap)
	if err != nil {
		return nil, err
	}
	spec["linux"] = rawLinux
	return json.Marshal(spec)
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func validateExistingCgroupsPath(p string, systemd bool) error {
	if p == "" {
		return nil
	}
	if strings.ContainsRune(p, 0) {
		return fmt.Errorf("invalid linux.cgroupsPath %q: %w", p, errdefs.ErrInvalidArgument)
	}
	if systemd {
		if strings.HasPrefix(p, "/") {
			return fmt.Errorf("linux.cgroupsPath %q is a cgroupfs path under systemd cgroup driver: %w", p, errdefs.ErrInvalidArgument)
		}
		parts := strings.Split(p, ":")
		if len(parts) != 3 || !strings.HasSuffix(parts[0], ".slice") {
			return fmt.Errorf("unsupported systemd linux.cgroupsPath %q: %w", p, errdefs.ErrInvalidArgument)
		}
		for _, part := range parts {
			if part == "" || part == "." || part == ".." || strings.Contains(part, "/") {
				return fmt.Errorf("unsupported systemd linux.cgroupsPath %q: %w", p, errdefs.ErrInvalidArgument)
			}
		}
		return nil
	}
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("unsupported cgroupfs linux.cgroupsPath %q: %w", p, errdefs.ErrInvalidArgument)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("linux.cgroupsPath %q must not contain traversal segments: %w", p, errdefs.ErrInvalidArgument)
		}
	}
	if path.Clean(p) == "/" {
		return fmt.Errorf("linux.cgroupsPath %q must not be root: %w", p, errdefs.ErrInvalidArgument)
	}
	return nil
}
