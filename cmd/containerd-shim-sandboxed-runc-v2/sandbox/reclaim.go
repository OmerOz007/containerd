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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
)

const (
	// runtimeStateDir holds the private tmpfs used as runc's --root when
	// kernel-enforced sandbox boundaries are active.
	runtimeStateDir = "runtime-state"
)

// privateRuntimeRoot is set once during child shim bootstrap before serving
// RPCs; it is empty for legacy shims without private runtime state.
var privateRuntimeRoot string

// PrivateRuntimeRoot returns the sandbox-private runc state root initialized
// for this shim process, or empty when running in legacy mode.
func PrivateRuntimeRoot() string {
	return privateRuntimeRoot
}

// RuntimeRoot returns the sandbox-private runc state root path under bundle.
func RuntimeRoot(bundle string) string {
	return filepath.Join(bundle, runtimeStateDir)
}

// ValidatePrivateMountParent verifies that bundle lives on a non-shared
// containing mount so mounts created under bundle stay private to the shim's
// mount namespace without altering propagation of shared host mounts like /run.
func ValidatePrivateMountParent(bundle string) error {
	_, err := resolvePrivateMountParent(bundle)
	return err
}

func resolvePrivateMountParent(bundle string) (string, error) {
	if bundle == "" {
		return "", errors.New("sandbox bundle path is empty")
	}
	realBundle, err := filepath.EvalSymlinks(bundle)
	if err != nil {
		return "", fmt.Errorf("resolve sandbox bundle %s: %w", bundle, err)
	}
	realBundle = filepath.Clean(realBundle)

	mounts, err := mountinfo.GetMounts(nil)
	if err != nil {
		return "", fmt.Errorf("read mountinfo: %w", err)
	}
	containing := sandboxreclaim.FindContainingMount(realBundle, mounts)
	if containing == nil {
		return "", fmt.Errorf("no containing mount found for sandbox bundle %s", realBundle)
	}
	if sandboxreclaim.IsSharedMount(containing) {
		return "", fmt.Errorf(
			"sandbox reclaim requires %s to be on a non-shared dedicated state mount (containing mount %s has propagation %q)",
			realBundle, containing.Mountpoint, containing.Optional,
		)
	}
	return realBundle, nil
}

// SetupPrivateMounts establishes the sandbox's private mount boundaries inside
// the shim's CLONE_NEWNS mount namespace before serving RPCs. Regular bundle
// files remain on the host-visible directory; only sandbox-owned mounts are
// private to this namespace.
func SetupPrivateMounts(bundle string) error {
	realBundle, err := resolvePrivateMountParent(bundle)
	if err != nil {
		return err
	}

	root, err := os.OpenRoot(realBundle)
	if err != nil {
		return fmt.Errorf("open sandbox bundle %s: %w", realBundle, err)
	}
	defer root.Close()

	if err := root.Mkdir(runtimeStateDir, 0o700); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("create runtime state dir: %w", err)
		}
		fi, lerr := root.Lstat(runtimeStateDir)
		if lerr != nil {
			return fmt.Errorf("stat runtime state dir: %w", lerr)
		}
		if !fi.IsDir() || fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("runtime state path %s is not a directory", RuntimeRoot(realBundle))
		}
	}

	runtimeRoot := RuntimeRoot(realBundle)
	if err := unix.Mount("tmpfs", runtimeRoot, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0700"); err != nil {
		return fmt.Errorf("mount private runtime state tmpfs at %s: %w", runtimeRoot, err)
	}
	if err := unix.Mount("", runtimeRoot, "", unix.MS_PRIVATE, ""); err != nil {
		_ = unix.Unmount(runtimeRoot, unix.MNT_DETACH)
		return fmt.Errorf("mark runtime state tmpfs private at %s: %w", runtimeRoot, err)
	}
	privateRuntimeRoot = runtimeRoot
	return nil
}
