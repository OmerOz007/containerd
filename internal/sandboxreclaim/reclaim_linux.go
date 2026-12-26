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

package sandboxreclaim

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/containerd/cgroups/v3"
	"github.com/containerd/errdefs"
	"golang.org/x/sys/unix"
)

const (
	// Marker is the filename persisted in a managed sandbox bundle recording
	// the owned control and workload cgroup identities.
	Marker = "sandbox-reclaim.json"
	// TaskMarker is the filename written in a joined task bundle to indicate
	// that the task is owned by a reclaim-managed sandbox.
	TaskMarker = "sandbox-reclaim-task"

	lockFileName         = "sandbox-reclaim.lock"
	defaultControlParent = "/system.slice"
	cgroupRoot           = "/sys/fs/cgroup"
	recordVersion        = 1

	defaultReclaimTimeout = 10 * time.Second
	rmdirRetryTimeout     = 2 * time.Second
)

type record struct {
	Version    int          `json:"version"`
	SandboxID  string       `json:"sandbox_id"`
	Reclaiming bool         `json:"reclaiming,omitempty"`
	Control    *cgroupEntry `json:"control,omitempty"`
	Workload   *cgroupEntry `json:"workload,omitempty"`
}

type cgroupEntry struct {
	Parent      string `json:"parent"`
	Leaf        string `json:"leaf"`
	Path        string `json:"path"`
	Inode       uint64 `json:"inode"`
	Device      uint64 `json:"device"`
	Systemd     bool   `json:"systemd,omitempty"`
	SystemdUnit string `json:"systemd_unit,omitempty"`
}

// PrepareControl creates the dedicated cgroup v2 control child under parent
// (defaulting to /system.slice), persists its validated identity in the sandbox
// bundle, and returns an O_DIRECTORY file descriptor for SysProcAttr.CgroupFD.
func PrepareControl(bundle, id, parent string) (*os.File, error) {
	if bundle == "" {
		return nil, fmt.Errorf("empty sandbox bundle path: %w", errdefs.ErrInvalidArgument)
	}
	if id == "" {
		return nil, fmt.Errorf("empty sandbox id: %w", errdefs.ErrInvalidArgument)
	}
	if parent == "" {
		parent = defaultControlParent
	}
	if err := verifyParentPath(parent); err != nil {
		return nil, fmt.Errorf("invalid control cgroup parent %q: %w", parent, err)
	}
	if err := checkEnvironment(); err != nil {
		return nil, err
	}

	parentFD, err := openCgroupDir(parent)
	if err != nil {
		return nil, fmt.Errorf("open control cgroup parent %q: %w", parent, err)
	}
	defer unix.Close(parentFD)

	root, err := os.OpenRoot(bundle)
	if err != nil {
		return nil, fmt.Errorf("open sandbox bundle %q: %w", bundle, err)
	}
	defer root.Close()

	unlock, err := lockBundle(context.Background(), root)
	if err != nil {
		return nil, err
	}
	defer unlock()

	leaf := controlLeafName(id)
	expectedPath := path.Join(parent, leaf)

	existing, exists, err := readRecord(root)
	if err != nil {
		return nil, fmt.Errorf("read existing reclaim marker: %w", err)
	}
	if exists {
		if err := validateRecord(existing, id); err != nil {
			return nil, fmt.Errorf("invalid existing reclaim marker: %w", err)
		}
		if existing.Reclaiming {
			return nil, fmt.Errorf("sandbox %q is fenced for reclaim: %w", id, errdefs.ErrFailedPrecondition)
		}
		if existing.Control.Parent != parent || existing.Control.Path != expectedPath {
			return nil, fmt.Errorf("reclaim marker control path mismatch (have %q, want %q): %w", existing.Control.Path, expectedPath, errdefs.ErrFailedPrecondition)
		}
		fd, err := openValidatedCgroupDir(existing.Control)
		if err != nil {
			return nil, fmt.Errorf("reopen control cgroup %q: %w", existing.Control.Path, err)
		}
		return os.NewFile(uintptr(fd), filepath.Join(cgroupRoot, existing.Control.Path)), nil
	}

	if err := unix.Mkdirat(parentFD, leaf, 0o755); err != nil {
		return nil, fmt.Errorf("create control cgroup %q: %w", expectedPath, err)
	}
	leafFD, st, err := openNewCgroupChild(parentFD, leaf, expectedPath)
	if err != nil {
		_ = unix.Unlinkat(parentFD, leaf, unix.AT_REMOVEDIR)
		return nil, err
	}

	rec := &record{
		Version:   recordVersion,
		SandboxID: id,
		Control: &cgroupEntry{
			Parent: parent,
			Leaf:   leaf,
			Path:   expectedPath,
			Inode:  st.Ino,
			Device: uint64(st.Dev),
		},
	}
	if err := writeRecordAtomic(root, rec); err != nil {
		_ = unix.Close(leafFD)
		_ = unix.Unlinkat(parentFD, leaf, unix.AT_REMOVEDIR)
		return nil, fmt.Errorf("persist reclaim marker: %w", err)
	}

	return os.NewFile(uintptr(leafFD), filepath.Join(cgroupRoot, expectedPath)), nil
}

// PrepareWorkload creates the dedicated cgroup v2 workload child under
// podParent, records its validated identity in the sandbox bundle before setup,
// and returns the effective workload parent path to pass to sandbox.cgroupsPath.
func PrepareWorkload(bundle, id, podParent string, systemd bool) (string, error) {
	if bundle == "" {
		return "", fmt.Errorf("empty sandbox bundle path: %w", errdefs.ErrInvalidArgument)
	}
	if id == "" {
		return "", fmt.Errorf("empty sandbox id: %w", errdefs.ErrInvalidArgument)
	}
	if podParent == "" {
		return "", fmt.Errorf("empty pod cgroup parent: %w", errdefs.ErrInvalidArgument)
	}
	leaf, expectedPath, systemdUnit, err := deriveWorkloadTarget(podParent, id, systemd)
	if err != nil {
		return "", err
	}

	if err := checkEnvironment(); err != nil {
		return "", err
	}

	parentFD, err := openCgroupDir(podParent)
	if err != nil {
		return "", fmt.Errorf("open pod cgroup parent %q: %w", podParent, err)
	}
	defer unix.Close(parentFD)

	root, err := os.OpenRoot(bundle)
	if err != nil {
		return "", fmt.Errorf("open sandbox bundle %q: %w", bundle, err)
	}
	defer root.Close()

	unlock, err := lockBundle(context.Background(), root)
	if err != nil {
		return "", err
	}
	defer unlock()

	rec, exists, err := readRecord(root)
	if err != nil {
		return "", fmt.Errorf("read reclaim marker: %w", err)
	}
	if !exists {
		return "", fmt.Errorf("reclaim marker missing before workload prepare: %w", errdefs.ErrFailedPrecondition)
	}
	if err := validateRecord(rec, id); err != nil {
		return "", fmt.Errorf("invalid reclaim marker: %w", err)
	}
	if rec.Reclaiming {
		return "", fmt.Errorf("sandbox %q is fenced for reclaim: %w", id, errdefs.ErrFailedPrecondition)
	}
	if err := validatePlacementDisjoint(rec.Control.Parent, rec.Control.Path, podParent); err != nil {
		return "", err
	}

	if rec.Workload != nil {
		if rec.Workload.Parent != podParent || rec.Workload.Systemd != systemd || rec.Workload.Path != expectedPath {
			return "", fmt.Errorf("reclaim marker workload mismatch (have %q systemd=%v, want %q systemd=%v): %w",
				rec.Workload.Path, rec.Workload.Systemd, expectedPath, systemd, errdefs.ErrFailedPrecondition)
		}
		fd, err := openValidatedCgroupDir(rec.Workload)
		if err != nil {
			return "", fmt.Errorf("validate existing workload cgroup %q: %w", rec.Workload.Path, err)
		}
		_ = unix.Close(fd)
		return rec.Workload.Path, nil
	}

	var st unix.Stat_t
	if systemd {
		// Refuse to take over a pre-existing slice directory.
		var existingStat unix.Stat_t
		if err := unix.Fstatat(parentFD, leaf, &existingStat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			return "", fmt.Errorf("workload slice %q already exists: %w", expectedPath, errdefs.ErrAlreadyExists)
		} else if !errors.Is(err, unix.ENOENT) {
			return "", fmt.Errorf("stat workload slice %q: %w", expectedPath, err)
		}

		if err := startSystemdSlice(context.Background(), systemdUnit); err != nil {
			return "", err
		}
		leafFD, leafStat, err := openNewCgroupChild(parentFD, leaf, expectedPath)
		if err != nil {
			_ = stopSystemdSlice(context.Background(), systemdUnit)
			return "", err
		}
		_ = unix.Close(leafFD)
		st = leafStat
	} else {
		if err := unix.Mkdirat(parentFD, leaf, 0o755); err != nil {
			return "", fmt.Errorf("create workload cgroup %q: %w", expectedPath, err)
		}
		leafFD, leafStat, err := openNewCgroupChild(parentFD, leaf, expectedPath)
		if err != nil {
			_ = unix.Unlinkat(parentFD, leaf, unix.AT_REMOVEDIR)
			return "", err
		}
		if err := propagateSubtreeControllers(parentFD, leafFD); err != nil {
			_ = unix.Close(leafFD)
			_ = unix.Unlinkat(parentFD, leaf, unix.AT_REMOVEDIR)
			return "", fmt.Errorf("enable controllers on workload cgroup %q: %w", expectedPath, err)
		}
		_ = unix.Close(leafFD)
		st = leafStat
	}

	rec.Workload = &cgroupEntry{
		Parent:      podParent,
		Leaf:        leaf,
		Path:        expectedPath,
		Inode:       st.Ino,
		Device:      uint64(st.Dev),
		Systemd:     systemd,
		SystemdUnit: systemdUnit,
	}
	if err := writeRecordAtomic(root, rec); err != nil {
		if systemd {
			_ = stopSystemdSlice(context.Background(), systemdUnit)
		} else {
			_ = unix.Unlinkat(parentFD, leaf, unix.AT_REMOVEDIR)
		}
		return "", fmt.Errorf("persist workload reclaim marker: %w", err)
	}

	return rec.Workload.Path, nil
}

// Reclaim fences and reclaims the owned control and workload cgroups recorded
// in bundle. It returns (false, nil) when the bundle is not reclaim-managed
// (no marker), and (true, err) for managed bundles including on malformed
// marker or reclaim errors. The marker file is left in place for bundle removal.
func Reclaim(ctx context.Context, bundle, id string) (bool, error) {
	return reclaim(ctx, bundle, id, false)
}

// ReclaimIfFenced reclaims a managed sandbox only if its marker is already
// fenced (reclaiming=true). If the marker is valid and not fenced, it returns
// (false, nil) without fencing or killing. Malformed markers return (true, err);
// absent markers return (false, nil).
func ReclaimIfFenced(ctx context.Context, bundle, id string) (bool, error) {
	return reclaim(ctx, bundle, id, true)
}

func reclaim(ctx context.Context, bundle, id string, fencedOnly bool) (bool, error) {
	if bundle == "" {
		return false, nil
	}
	root, err := os.OpenRoot(bundle)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open sandbox bundle %q: %w", bundle, err)
	}
	defer root.Close()

	// Avoid creating a lock file in unmanaged bundles.
	unlock, locked, err := tryLockExistingBundle(ctx, root)
	if err != nil {
		// If the marker exists, this bundle is managed even if locking failed.
		if markerPresent(root) {
			return true, err
		}
		return false, err
	}
	if !locked {
		if !markerPresent(root) {
			return false, nil
		}
		unlock, err = lockBundle(ctx, root)
		if err != nil {
			return true, err
		}
	}
	defer unlock()

	rec, exists, err := readRecord(root)
	if err != nil {
		return true, fmt.Errorf("read reclaim marker: %w", err)
	}
	if !exists {
		return false, nil
	}
	if err := validateRecord(rec, id); err != nil {
		return true, fmt.Errorf("invalid reclaim marker: %w", err)
	}
	if fencedOnly && !rec.Reclaiming {
		return false, nil
	}

	// Fence before killing so no concurrent or subsequent Prepare can admit new groups.
	if !rec.Reclaiming {
		rec.Reclaiming = true
		if err := writeRecordAtomic(root, rec); err != nil {
			return true, fmt.Errorf("persist reclaim fence: %w", err)
		}
	}

	if err := checkEnvironment(); err != nil {
		return true, err
	}

	opCtx, cancel := withBoundedTimeout(ctx, defaultReclaimTimeout)
	defer cancel()

	// Open and validate both owned cgroups (missing cgroup is already gone).
	// If one entry has a stale inode mismatch, refuse to touch it while still
	// reclaiming the other validated entry.
	var errs []error
	ctrlFD, ctrlPresent, err := openForReclaim(rec.Control)
	if err != nil {
		errs = append(errs, fmt.Errorf("validate control cgroup %q: %w", rec.Control.Path, err))
	} else if ctrlPresent {
		defer unix.Close(ctrlFD)
	}

	var workFD int
	var workPresent bool
	if rec.Workload != nil {
		workFD, workPresent, err = openForReclaim(rec.Workload)
		if err != nil {
			errs = append(errs, fmt.Errorf("validate workload cgroup %q: %w", rec.Workload.Path, err))
		} else if workPresent {
			defer unix.Close(workFD)
		}
	}

	// 1. Kill both control and workload cgroups.
	if ctrlPresent {
		if err := killCgroupFD(ctrlFD); err != nil {
			return true, errors.Join(append(errs, fmt.Errorf("kill control cgroup %q: %w", rec.Control.Path, err))...)
		}
	}
	if workPresent {
		if err := killCgroupFD(workFD); err != nil {
			return true, errors.Join(append(errs, fmt.Errorf("kill workload cgroup %q: %w", rec.Workload.Path, err))...)
		}
	}

	// 2. Wait for control cgroup to become unpopulated so no shim/helper can launch new work.
	if ctrlPresent {
		if err := waitUnpopulated(opCtx, ctrlFD); err != nil {
			return true, errors.Join(append(errs, fmt.Errorf("wait control cgroup %q unpopulated: %w", rec.Control.Path, err))...)
		}
	}

	// 3. Re-kill workload cgroup to catch any delayed launch before control drained.
	if workPresent {
		if err := killCgroupFD(workFD); err != nil {
			return true, errors.Join(append(errs, fmt.Errorf("re-kill workload cgroup %q: %w", rec.Workload.Path, err))...)
		}
		// 4. Wait for workload cgroup to become empty.
		if err := waitUnpopulated(opCtx, workFD); err != nil {
			return true, errors.Join(append(errs, fmt.Errorf("wait workload cgroup %q unpopulated: %w", rec.Workload.Path, err))...)
		}
	}

	// 5. Remove owned descendants bottom up, then owned leaves (never parents).
	// Only remove/stop an entry whose cgroup identity was confirmed present above.
	if workPresent {
		if err := removeOwnedEntry(opCtx, rec.Workload, workFD); err != nil {
			errs = append(errs, fmt.Errorf("remove workload cgroup %q: %w", rec.Workload.Path, err))
		}
	}
	if ctrlPresent {
		if err := removeOwnedEntry(opCtx, rec.Control, ctrlFD); err != nil {
			errs = append(errs, fmt.Errorf("remove control cgroup %q: %w", rec.Control.Path, err))
		}
	}

	return true, errors.Join(errs...)
}

// MarkTask idempotently creates the presence-only task marker in bundle without
// following symlinks.
func MarkTask(bundle string) error {
	if bundle == "" {
		return fmt.Errorf("empty task bundle path: %w", errdefs.ErrInvalidArgument)
	}
	root, err := os.OpenRoot(bundle)
	if err != nil {
		return fmt.Errorf("open task bundle %q: %w", bundle, err)
	}
	defer root.Close()

	f, err := root.OpenFile(TaskMarker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		return f.Close()
	}
	if !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create task marker: %w", err)
	}
	info, lerr := root.Lstat(TaskMarker)
	if lerr != nil {
		return fmt.Errorf("stat existing task marker: %w", lerr)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("task marker %q is not a regular file: %w", TaskMarker, errdefs.ErrInvalidArgument)
	}
	return nil
}

// IsManagedTask reports whether bundle is a reclaim-managed task bundle: it
// contains a regular TaskMarker file and does not contain the sandbox Marker.
func IsManagedTask(bundle string) (bool, error) {
	if bundle == "" {
		return false, nil
	}
	root, err := os.OpenRoot(bundle)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open bundle %q: %w", bundle, err)
	}
	defer root.Close()

	if _, err := root.Lstat(Marker); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("stat sandbox marker: %w", err)
	}

	info, err := root.Lstat(TaskMarker)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat task marker: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("task marker %q is not a regular file: %w", TaskMarker, errdefs.ErrInvalidArgument)
	}
	return true, nil
}

// HasState reports whether bundle contains sandbox reclaim state (the sandbox
// Marker or lock file). A TaskMarker alone does not count as sandbox state.
func HasState(bundle string) (bool, error) {
	if bundle == "" {
		return false, nil
	}
	root, err := os.OpenRoot(bundle)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open bundle %q: %w", bundle, err)
	}
	defer root.Close()

	for _, name := range []string{Marker, lockFileName} {
		if _, err := root.Lstat(name); err == nil {
			return true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("stat %q: %w", name, err)
		}
	}
	return false, nil
}

// Eligible reports whether this host and process can establish kernel-enforced
// sandbox boundaries under controlParent (defaulting to /system.slice on
// rootful hosts) and podParent using the requested cgroup driver. Unsupported
// hosts return (false, nil) before applying reclaim-only placement validation
// so upstream runc behavior is retained. On rootful hosts, malformed or
// overlapping placements return an error rather than downgrading. On remapped
// rootless hosts, actual cgroupfs delegation authority (writable domain parents
// and LCA cgroup.procs) is verified before imposing reclaim placement errors.
func Eligible(controlParent, podParent, id string, systemd bool) (bool, error) {
	mode := currentHostMode()
	if mode == hostUnsupported {
		return false, nil
	}
	var del *delegationState
	if mode == hostDelegatedRootless {
		if !isRootlessInputValid(controlParent, podParent, id, systemd) {
			return false, nil
		}
		var ok bool
		del, ok = probeDelegationState()
		if !ok {
			return false, nil
		}
	}
	return eligible(mode, controlParent, podParent, id, systemd, del)
}

func isRootlessInputValid(controlParent, podParent, id string, systemd bool) bool {
	return !systemd && controlParent != "" && controlParent != defaultControlParent && podParent != "" && id != ""
}

func eligible(mode hostMode, controlParent, podParent, id string, systemd bool, del *delegationState) (bool, error) {
	if mode == hostUnsupported {
		return false, nil
	}
	checkParent := checkParentEligible
	if del != nil && del.checkParent != nil {
		checkParent = del.checkParent
	}

	if mode == hostDelegatedRootless {
		if del == nil || !isRootlessInputValid(controlParent, podParent, id, systemd) {
			return false, nil
		}
		if verifyParentPath(controlParent) != nil || verifyParentPath(podParent) != nil {
			return false, nil
		}
		for _, p := range []string{controlParent, podParent} {
			ok, err := checkParent(p, true)
			if err != nil || !ok || !del.isDomain(p) {
				return false, nil
			}
		}
		if !del.writableProcs(lowestCommonAncestor(del.selfCgroup, controlParent)) ||
			!del.writableProcs(lowestCommonAncestor(controlParent, podParent)) {
			return false, nil
		}
		if _, _, _, err := deriveWorkloadTarget(podParent, id, false); err != nil {
			return false, err
		}
		controlPath := path.Join(controlParent, controlLeafName(id))
		if err := validatePlacementDisjoint(controlParent, controlPath, podParent); err != nil {
			return false, err
		}
		return true, nil
	}

	explicitControl := controlParent != ""
	if !explicitControl {
		controlParent = defaultControlParent
	}
	if err := verifyParentPath(controlParent); err != nil {
		return false, fmt.Errorf("invalid control cgroup parent %q: %w", controlParent, err)
	}
	if id == "" {
		return false, fmt.Errorf("empty sandbox id: %w", errdefs.ErrInvalidArgument)
	}
	if _, _, _, err := deriveWorkloadTarget(podParent, id, systemd); err != nil {
		return false, err
	}
	controlPath := path.Join(controlParent, controlLeafName(id))
	if err := validatePlacementDisjoint(controlParent, controlPath, podParent); err != nil {
		return false, err
	}

	ok, err := checkParent(controlParent, !explicitControl)
	if err != nil || !ok {
		return ok, err
	}
	return checkParent(podParent, true)
}

func checkParentEligible(cgParent string, allowMissing bool) (bool, error) {
	parentDir := filepath.Join(cgroupRoot, cgParent)
	fi, err := os.Stat(parentDir)
	if err != nil {
		if allowMissing && errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return false, nil
		}
		return false, fmt.Errorf("stat cgroup parent %q: %w", cgParent, err)
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("cgroup parent %q is not a directory: %w", cgParent, errdefs.ErrInvalidArgument)
	}
	if _, err := os.Stat(filepath.Join(parentDir, "cgroup.kill")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return false, nil
		}
		return false, fmt.Errorf("check cgroup.kill under %q: %w", cgParent, err)
	}
	if err := unix.Access(parentDir, unix.W_OK|unix.X_OK); err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EROFS) {
			return false, nil
		}
		return false, fmt.Errorf("check access to cgroup parent %q: %w", cgParent, err)
	}
	return true, nil
}

func cgroupContains(ancestor, desc string) bool {
	return ancestor == desc || strings.HasPrefix(desc, ancestor+"/")
}

func validatePlacementDisjoint(controlParent, controlPath, podParent string) error {
	if cgroupContains(podParent, controlParent) || cgroupContains(podParent, controlPath) {
		return fmt.Errorf("control cgroup %q must not be inside pod cgroup parent %q: %w", controlPath, podParent, errdefs.ErrInvalidArgument)
	}
	if cgroupContains(controlPath, podParent) {
		return fmt.Errorf("pod cgroup parent %q must not be inside owned control cgroup %q: %w", podParent, controlPath, errdefs.ErrInvalidArgument)
	}
	return nil
}

func checkEnvironment() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("sandbox reclaim requires rootful Linux: %w", errdefs.ErrNotImplemented)
	}
	if cgroups.Mode() != cgroups.Unified {
		return fmt.Errorf("sandbox reclaim requires cgroup v2 unified hierarchy: %w", errdefs.ErrNotImplemented)
	}
	var stfs unix.Statfs_t
	if err := unix.Statfs(cgroupRoot, &stfs); err != nil {
		return fmt.Errorf("statfs %s: %w", cgroupRoot, err)
	}
	if stfs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("%s is not cgroup2fs: %w", cgroupRoot, errdefs.ErrNotImplemented)
	}
	return nil
}

func verifyParentPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("cgroup path must be absolute: %w", errdefs.ErrInvalidArgument)
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("cgroup path contains NUL: %w", errdefs.ErrInvalidArgument)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("cgroup path must be clean: %w", errdefs.ErrInvalidArgument)
	}
	if p == "/" {
		return fmt.Errorf("root cgroup is not allowed: %w", errdefs.ErrInvalidArgument)
	}
	if p == cgroupRoot || strings.HasPrefix(p, cgroupRoot+"/") {
		return fmt.Errorf("cgroup path must not include %s prefix: %w", cgroupRoot, errdefs.ErrInvalidArgument)
	}
	return nil
}

func idHash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:8])
}

func controlLeafName(id string) string {
	return "sbr-ctrl-" + idHash(id)
}

func workloadCgroupfsLeafName(id string) string {
	return "sbr-work-" + idHash(id)
}

func validateRecord(rec *record, id string) error {
	if rec == nil {
		return fmt.Errorf("nil record: %w", errdefs.ErrInvalidArgument)
	}
	if rec.Version != recordVersion {
		return fmt.Errorf("unsupported reclaim marker version %d: %w", rec.Version, errdefs.ErrInvalidArgument)
	}
	if rec.SandboxID == "" {
		return fmt.Errorf("empty sandbox_id in reclaim marker: %w", errdefs.ErrInvalidArgument)
	}
	if id == "" || rec.SandboxID != id {
		return fmt.Errorf("sandbox_id mismatch (marker=%q, expected=%q): %w", rec.SandboxID, id, errdefs.ErrInvalidArgument)
	}
	if rec.Control == nil {
		return fmt.Errorf("missing control cgroup entry in reclaim marker: %w", errdefs.ErrInvalidArgument)
	}
	if err := validateControlEntry(rec.Control, rec.SandboxID); err != nil {
		return err
	}
	if rec.Workload != nil {
		if err := validateWorkloadEntry(rec.Workload, rec.SandboxID); err != nil {
			return err
		}
		if err := validatePlacementDisjoint(rec.Control.Parent, rec.Control.Path, rec.Workload.Parent); err != nil {
			return err
		}
	}
	return nil
}

func validateControlEntry(e *cgroupEntry, id string) error {
	if err := verifyParentPath(e.Parent); err != nil {
		return fmt.Errorf("invalid control parent %q: %w", e.Parent, err)
	}
	if e.Systemd || e.SystemdUnit != "" {
		return fmt.Errorf("control cgroup cannot use systemd unit: %w", errdefs.ErrInvalidArgument)
	}
	wantLeaf := controlLeafName(id)
	if e.Leaf != wantLeaf {
		return fmt.Errorf("unexpected control leaf %q (want %q): %w", e.Leaf, wantLeaf, errdefs.ErrInvalidArgument)
	}
	wantPath := path.Join(e.Parent, wantLeaf)
	if e.Path != wantPath {
		return fmt.Errorf("unexpected control path %q (want %q): %w", e.Path, wantPath, errdefs.ErrInvalidArgument)
	}
	if e.Inode == 0 {
		return fmt.Errorf("missing control cgroup inode: %w", errdefs.ErrInvalidArgument)
	}
	return nil
}

func deriveWorkloadTarget(podParent, id string, systemd bool) (leaf, fullPath, systemdUnit string, err error) {
	if err := verifyParentPath(podParent); err != nil {
		return "", "", "", fmt.Errorf("invalid workload parent %q: %w", podParent, err)
	}
	if systemd {
		leaf, err = workloadSliceName(podParent, id)
		if err != nil {
			return "", "", "", err
		}
		systemdUnit = leaf
	} else {
		if strings.HasSuffix(path.Base(podParent), ".slice") {
			return "", "", "", fmt.Errorf("cgroupfs driver cannot use systemd slice parent %q: %w", podParent, errdefs.ErrInvalidArgument)
		}
		leaf = workloadCgroupfsLeafName(id)
	}
	return leaf, path.Join(podParent, leaf), systemdUnit, nil
}

func validateWorkloadEntry(e *cgroupEntry, id string) error {
	wantLeaf, wantPath, wantUnit, err := deriveWorkloadTarget(e.Parent, id, e.Systemd)
	if err != nil {
		return err
	}
	if e.SystemdUnit != wantUnit {
		return fmt.Errorf("unexpected workload systemd_unit %q (want %q): %w", e.SystemdUnit, wantUnit, errdefs.ErrInvalidArgument)
	}
	if e.Leaf != wantLeaf {
		return fmt.Errorf("unexpected workload leaf %q (want %q): %w", e.Leaf, wantLeaf, errdefs.ErrInvalidArgument)
	}
	if e.Path != wantPath {
		return fmt.Errorf("unexpected workload path %q (want %q): %w", e.Path, wantPath, errdefs.ErrInvalidArgument)
	}
	if e.Inode == 0 {
		return fmt.Errorf("missing workload cgroup inode: %w", errdefs.ErrInvalidArgument)
	}
	return nil
}

func openCgroupDir(cgPath string) (int, error) {
	full := filepath.Join(cgroupRoot, cgPath)
	fd, err := unix.Open(full, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := verifyCgroup2FD(fd); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func openNewCgroupChild(parentFD int, leaf, fullPath string) (int, unix.Stat_t, error) {
	fd, err := unix.Openat(parentFD, leaf, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, fmt.Errorf("open cgroup %q: %w", fullPath, err)
	}
	if err := verifyCgroup2FD(fd); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, fmt.Errorf("verify cgroup2fs for %q: %w", fullPath, err)
	}
	if err := verifyOwnedCgroupControlFiles(fd); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, fmt.Errorf("fstat cgroup %q: %w", fullPath, err)
	}
	return fd, st, nil
}

func openValidatedCgroupDir(e *cgroupEntry) (int, error) {
	fd, err := openCgroupDir(e.Path)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if st.Ino != e.Inode || (e.Device != 0 && uint64(st.Dev) != e.Device) {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("cgroup %q identity mismatch (got dev=%d ino=%d, want dev=%d ino=%d): %w",
			e.Path, st.Dev, st.Ino, e.Device, e.Inode, errdefs.ErrFailedPrecondition)
	}
	return fd, nil
}

func openForReclaim(e *cgroupEntry) (int, bool, error) {
	fd, err := openValidatedCgroupDir(e)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return -1, false, nil
		}
		return -1, false, err
	}
	return fd, true, nil
}

func verifyCgroup2FD(fd int) error {
	var stfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &stfs); err != nil {
		return err
	}
	if stfs.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("not on cgroup2fs: %w", errdefs.ErrNotImplemented)
	}
	return nil
}

func verifyOwnedCgroupControlFiles(dirFD int) error {
	killFD, err := unix.Openat(dirFD, "cgroup.kill", unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("kernel lacks cgroup.kill support: %w", errdefs.ErrNotImplemented)
		}
		return fmt.Errorf("open cgroup.kill for write: %w", err)
	}
	_ = unix.Close(killFD)

	eventsFD, err := unix.Openat(dirFD, "cgroup.events", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open cgroup.events for read: %w", err)
	}
	_ = unix.Close(eventsFD)

	procsFD, err := unix.Openat(dirFD, "cgroup.procs", unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open cgroup.procs for write: %w", err)
	}
	_ = unix.Close(procsFD)
	return nil
}

// propagateSubtreeControllers enables controllers that are active on parentFD
// and available in leafFD on leafFD only. It never modifies parentFD.
func propagateSubtreeControllers(parentFD, leafFD int) error {
	parentActive, err := readFieldsAt(parentFD, "cgroup.subtree_control")
	if err != nil {
		return err
	}
	if len(parentActive) == 0 {
		return nil
	}
	leafAvailList, err := readFieldsAt(leafFD, "cgroup.controllers")
	if err != nil {
		return err
	}
	leafAvail := make(map[string]struct{}, len(leafAvailList))
	for _, c := range leafAvailList {
		leafAvail[c] = struct{}{}
	}
	var toEnable []string
	for _, c := range parentActive {
		if _, ok := leafAvail[c]; ok {
			toEnable = append(toEnable, "+"+c)
		}
	}
	if len(toEnable) == 0 {
		return nil
	}
	return writeFileAt(leafFD, "cgroup.subtree_control", []byte(strings.Join(toEnable, " ")))
}

func readFieldsAt(dirFD int, name string) ([]string, error) {
	b, err := readFileAt(dirFD, name)
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(b)), nil
}

func readFileAt(dirFD int, name string) ([]byte, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	return io.ReadAll(f)
}

func writeFileAt(dirFD int, name string, data []byte) error {
	fd, err := unix.Openat(dirFD, name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

func isCgroupGone(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENODEV)
}

func killCgroupFD(dirFD int) error {
	err := writeFileAt(dirFD, "cgroup.kill", []byte("1"))
	if isCgroupGone(err) {
		return nil
	}
	return err
}

func isPopulated(dirFD int) (bool, error) {
	b, err := readFileAt(dirFD, "cgroup.events")
	if err != nil {
		if isCgroupGone(err) {
			return false, nil
		}
		return false, err
	}
	s := bufio.NewScanner(strings.NewReader(string(b)))
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) == 2 && fields[0] == "populated" {
			return fields[1] != "0", nil
		}
	}
	return false, fmt.Errorf("populated field missing in cgroup.events")
}

func waitUnpopulated(ctx context.Context, dirFD int) error {
	delay := 5 * time.Millisecond
	lastKill := time.Now()
	for {
		pop, err := isPopulated(dirFD)
		if err != nil {
			return err
		}
		if !pop {
			return nil
		}
		if time.Since(lastKill) >= 100*time.Millisecond {
			_ = killCgroupFD(dirFD)
			lastKill = time.Now()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
			if delay < 50*time.Millisecond {
				delay *= 2
				if delay > 50*time.Millisecond {
					delay = 50 * time.Millisecond
				}
			}
		}
	}
}

func removeOwnedEntry(ctx context.Context, e *cgroupEntry, dirFD int) error {
	if e.Systemd {
		_ = removeDescendantsBottomUp(ctx, dirFD)
		if err := stopSystemdSlice(ctx, e.SystemdUnit); err != nil {
			// If the directory is already gone, stopping an already-inactive slice is harmless.
			if vfd, ok, verr := openForReclaim(e); verr == nil {
				if !ok {
					return nil
				}
				_ = unix.Close(vfd)
			}
			return err
		}
		// Clean up any residual directory if systemd left the validated cgroup behind.
		fd, ok, err := openForReclaim(e)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		defer unix.Close(fd)
		if err := removeDescendantsBottomUp(ctx, fd); err != nil {
			return err
		}
		return rmdirLeaf(ctx, e)
	}

	if err := removeDescendantsBottomUp(ctx, dirFD); err != nil {
		return err
	}
	return rmdirLeaf(ctx, e)
}

func removeDescendantsBottomUp(ctx context.Context, dirFD int) error {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dirFile := os.NewFile(uintptr(dupFD), "cgroup-dir")
	defer dirFile.Close()

	// Ensure directory offset is at start before reading entries.
	if _, err := unix.Seek(dupFD, 0, io.SeekStart); err != nil {
		return err
	}
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		if isCgroupGone(err) {
			return nil
		}
		return err
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		childFD, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if isCgroupGone(err) {
				continue
			}
			return err
		}
		if err := verifyCgroup2FD(childFD); err != nil {
			_ = unix.Close(childFD)
			return err
		}
		recErr := removeDescendantsBottomUp(ctx, childFD)
		_ = unix.Close(childFD)
		if recErr != nil {
			return recErr
		}
		if err := unlinkDirRetry(ctx, dirFD, name); err != nil {
			return err
		}
	}
	return nil
}

func rmdirLeaf(ctx context.Context, e *cgroupEntry) error {
	parentFD, err := openCgroupDir(e.Parent)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer unix.Close(parentFD)

	// Re-verify the leaf inode before unlinking so we never unlink a replaced cgroup.
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, e.Leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Ino != e.Inode || (e.Device != 0 && uint64(st.Dev) != e.Device) {
		return fmt.Errorf("cgroup %q changed before removal: %w", e.Path, errdefs.ErrFailedPrecondition)
	}
	return unlinkDirRetry(ctx, parentFD, e.Leaf)
}

func unlinkDirRetry(ctx context.Context, parentFD int, name string) error {
	opCtx, cancel := withBoundedTimeout(ctx, rmdirRetryTimeout)
	defer cancel()

	delay := 10 * time.Millisecond
	for {
		err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
		if err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		if !errors.Is(err, unix.EBUSY) && !errors.Is(err, unix.EAGAIN) {
			return err
		}
		select {
		case <-opCtx.Done():
			return fmt.Errorf("rmdir %q: %w (last error: %v)", name, opCtx.Err(), err)
		case <-time.After(delay):
			if delay < 100*time.Millisecond {
				delay *= 2
			}
		}
	}
}

func markerPresent(root *os.Root) bool {
	_, err := root.Lstat(Marker)
	return err == nil
}

func readRecord(root *os.Root) (*record, bool, error) {
	info, err := root.Lstat(Marker)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, true, err
	}
	if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("reclaim marker %q is not a regular file: %w", Marker, errdefs.ErrInvalidArgument)
	}
	f, err := root.Open(Marker)
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, true, err
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, true, fmt.Errorf("decode reclaim marker: %w", err)
	}
	return &rec, true, nil
}

func writeRecordAtomic(root *os.Root, rec *record) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmpName := fmt.Sprintf(".%s.tmp.%d.%d", Marker, os.Getpid(), time.Now().UnixNano())
	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	if err := root.Rename(tmpName, Marker); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	if dir, err := root.Open("."); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func tryLockExistingBundle(ctx context.Context, root *os.Root) (func(), bool, error) {
	unlock, err := lockBundleWithFlags(ctx, root, os.O_RDONLY)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return unlock, true, nil
}

func lockBundle(ctx context.Context, root *os.Root) (func(), error) {
	return lockBundleWithFlags(ctx, root, os.O_RDWR|os.O_CREATE)
}

func lockBundleWithFlags(ctx context.Context, root *os.Root, flags int) (func(), error) {
	f, err := root.OpenFile(lockFileName, flags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open reclaim lock: %w", err)
	}
	if err := flockFile(ctx, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}, nil
}

func flockFile(ctx context.Context, f *os.File) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return fmt.Errorf("flock reclaim lock: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func withBoundedTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= d {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, d)
}
