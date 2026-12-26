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
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/containerd/log"
	"github.com/containerd/typeurl/v2"
	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"

	runcoptions "github.com/containerd/containerd/api/types/runc/options"
	"github.com/containerd/containerd/v2/core/sandbox"
	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
)

type stateMountOps struct {
	getMounts func() ([]*mountinfo.Info, error)
	mount     func(source, target, fstype string, flags uintptr, data string) error
	unmount   func(target string, flags int) error
}

func defaultStateMountOps() stateMountOps {
	return stateMountOps{
		getMounts: func() ([]*mountinfo.Info, error) { return mountinfo.GetMounts(nil) },
		mount:     unix.Mount,
		unmount:   unix.Unmount,
	}
}

// ensurePrivateStateMount establishes a non-shared mount boundary on the
// sandbox controller's own state directory. It reuses an existing non-shared
// boundary without stacking mounts on restart, and refuses to self-bind over
// active child mounts that would be hidden.
func ensurePrivateStateMount(ctx context.Context, state string) error {
	return ensurePrivateStateMountWith(ctx, state, defaultStateMountOps())
}

// ensurePrivateStateMountForSandbox checks whether info is eligible for
// kernel-enforced sandbox reclamation and, if so, establishes the controller's
// private state mount boundary. It returns (false, nil) without mutating mounts
// when the host or sandbox is ineligible so later eligible creates still retry.
func ensurePrivateStateMountForSandbox(ctx context.Context, state string, info sandbox.Sandbox) (bool, error) {
	if !sandboxReclaimEligible(info) {
		return false, nil
	}
	if err := ensurePrivateStateMount(ctx, state); err != nil {
		return false, err
	}
	return true, nil
}

func sandboxReclaimEligible(info sandbox.Sandbox) bool {
	return sandboxReclaimEligibleWith(info, sandboxreclaim.Eligible)
}

func sandboxReclaimEligibleWith(info sandbox.Sandbox, eligible func(controlParent, podParent, id string, systemd bool) (bool, error)) bool {
	var runcOpts runcoptions.Options
	if opts := info.Runtime.Options; opts != nil && (opts.GetTypeUrl() != "" || len(opts.GetValue()) > 0) {
		if err := typeurl.UnmarshalTo(opts, &runcOpts); err != nil {
			return false
		}
	}
	ok, err := eligible(
		runcOpts.GetShimCgroup(),
		info.Config.GetLinux().GetHostCgroupParent(),
		info.ID,
		runcOpts.GetSystemdCgroup(),
	)
	return err == nil && ok
}

func resolveControllerStateDir(state string) (string, error) {
	if state == "" {
		return "", errors.New("sandbox controller state directory is empty")
	}
	cleanState := filepath.Clean(state)
	if cleanState == "/" {
		return "", errors.New("refusing to change mount propagation on root filesystem /")
	}
	// Verify the controller leaf itself is a real directory, never a symlink
	// that could redirect mount operations to /run or another mountpoint.
	fi, err := os.Lstat(cleanState)
	if err != nil {
		return "", fmt.Errorf("stat sandbox controller state %s: %w", cleanState, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing to mount symlinked sandbox controller state %s", cleanState)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("sandbox controller state %s is not a directory", cleanState)
	}
	// Resolve parent aliases (e.g. /var/run -> /run) so mountinfo prefix
	// matching sees the canonical path while keeping the verified leaf.
	realParent, err := filepath.EvalSymlinks(filepath.Dir(cleanState))
	if err != nil {
		return "", fmt.Errorf("resolve parent of sandbox controller state %s: %w", cleanState, err)
	}
	realState := filepath.Join(filepath.Clean(realParent), filepath.Base(cleanState))
	if realState == "/" {
		return "", errors.New("refusing to change mount propagation on root filesystem /")
	}
	return realState, nil
}

func ensurePrivateStateMountWith(ctx context.Context, state string, ops stateMountOps) error {
	realState, err := resolveControllerStateDir(state)
	if err != nil {
		return err
	}

	mounts, err := ops.getMounts()
	if err != nil {
		return fmt.Errorf("read mountinfo: %w", err)
	}
	containing := sandboxreclaim.FindContainingMount(realState, mounts)
	if containing == nil {
		return fmt.Errorf("no containing mount found for sandbox controller state %s", realState)
	}
	if !sandboxreclaim.IsSharedMount(containing) {
		return nil
	}

	// If state is already its own mountpoint, make it private in place without
	// stacking another mount on top of it.
	if containing.Mountpoint == realState {
		if err := ops.mount("", realState, "", unix.MS_PRIVATE, ""); err != nil {
			return wrapMountPermErr("mark existing sandbox controller state mount private", realState, err)
		}
		log.G(ctx).WithField("state", realState).Debug("marked existing sandbox controller state mount private")
		return nil
	}

	// Do not self-bind over active child mounts: a non-recursive bind hides them,
	// and a recursive bind leaves the original child mounts pinned underneath.
	if child := findChildMount(realState, mounts); child != nil {
		return fmt.Errorf(
			"cannot establish private mount at %s on shared mount %s while active child mount %s exists",
			realState, containing.Mountpoint, child.Mountpoint,
		)
	}

	if err := ops.mount(realState, realState, "", unix.MS_BIND, ""); err != nil {
		return wrapMountPermErr("bind-mount sandbox controller state", realState, err)
	}
	if err := ops.mount("", realState, "", unix.MS_PRIVATE, ""); err != nil {
		if uerr := ops.unmount(realState, 0); uerr != nil {
			if derr := ops.unmount(realState, unix.MNT_DETACH); derr != nil {
				return errors.Join(
					wrapMountPermErr("mark sandbox controller state private", realState, err),
					fmt.Errorf("rollback self-bind mount %s: %w", realState, derr),
				)
			}
		}
		return wrapMountPermErr("mark sandbox controller state private", realState, err)
	}
	log.G(ctx).WithField("state", realState).Debug("established private mount boundary for sandbox controller state")
	return nil
}

func wrapMountPermErr(action, path string, err error) error {
	if errors.Is(err, unix.EPERM) {
		return fmt.Errorf("%s %s (requires CAP_SYS_ADMIN or a pre-configured non-shared state mount): %w", action, path, err)
	}
	return fmt.Errorf("%s %s: %w", action, path, err)
}

func findChildMount(path string, mounts []*mountinfo.Info) *mountinfo.Info {
	prefix := path + "/"
	for _, m := range mounts {
		if strings.HasPrefix(m.Mountpoint, prefix) {
			return m
		}
	}
	return nil
}
