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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/cgroups/v3"
	"github.com/moby/sys/mountinfo"
	"github.com/moby/sys/user"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/pkg/testutil"
)

func TestVerifyParentPath(t *testing.T) {
	valid := []string{
		"/system.slice",
		"/kubepods/burstable/pod123",
		"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123.slice",
		"/a",
	}
	for _, p := range valid {
		if err := verifyParentPath(p); err != nil {
			t.Errorf("verifyParentPath(%q) unexpected error: %v", p, err)
		}
	}

	invalid := []string{
		"",
		"/",
		"relative",
		"relative/path",
		"/trailing/",
		"/a/../b",
		"/a//b",
		"/sys/fs/cgroup",
		"/sys/fs/cgroup/system.slice",
		"/bad\x00path",
	}
	for _, p := range invalid {
		if err := verifyParentPath(p); err == nil {
			t.Errorf("verifyParentPath(%q) expected error, got nil", p)
		}
	}
}

func TestValidateSystemdSliceParent(t *testing.T) {
	valid := []string{
		"/kubepods.slice",
		"/kubepods.slice/kubepods-burstable.slice",
		"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod123_456.slice",
	}
	for _, p := range valid {
		base, err := validateSystemdSliceParent(p)
		if err != nil {
			t.Errorf("validateSystemdSliceParent(%q) unexpected error: %v", p, err)
		}
		if base != path.Base(p) {
			t.Errorf("validateSystemdSliceParent(%q) = %q, want %q", p, base, path.Base(p))
		}
		unit, err := workloadSliceName(p, "sandbox-1")
		if err != nil {
			t.Errorf("workloadSliceName(%q) unexpected error: %v", p, err)
		}
		if !strings.HasSuffix(unit, ".slice") || !strings.HasPrefix(unit, strings.TrimSuffix(base, ".slice")+"-sbr") {
			t.Errorf("unexpected derived slice name %q for parent %q", unit, p)
		}
	}

	invalid := []string{
		"",
		"/",
		"/kubepods",
		"/.slice",
		"/kubepods.slice/other.slice",
		"/a.slice/a--b.slice",
		"/a/b.slice",
	}
	for _, p := range invalid {
		if _, err := validateSystemdSliceParent(p); err == nil {
			t.Errorf("validateSystemdSliceParent(%q) expected error, got nil", p)
		}
	}
}

func TestReclaimAbsentAndMalformed(t *testing.T) {
	ctx := context.Background()

	// Missing bundle directory.
	managed, err := Reclaim(ctx, filepath.Join(t.TempDir(), "does-not-exist"), "sb-1")
	if managed || err != nil {
		t.Fatalf("missing bundle: got (%v, %v), want (false, nil)", managed, err)
	}

	// Unmanaged bundle without marker must return (false, nil) and leave no lock file.
	unmanaged := t.TempDir()
	managed, err = Reclaim(ctx, unmanaged, "sb-1")
	if managed || err != nil {
		t.Fatalf("unmanaged bundle: got (%v, %v), want (false, nil)", managed, err)
	}
	if _, err := os.Lstat(filepath.Join(unmanaged, lockFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unmanaged bundle should not create lock file, stat err: %v", err)
	}

	// Malformed JSON marker.
	malformedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(malformedDir, Marker), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	managed, err = Reclaim(ctx, malformedDir, "sb-1")
	if !managed || err == nil {
		t.Fatalf("malformed marker: got (%v, %v), want (true, non-nil)", managed, err)
	}
	if _, err := os.Lstat(filepath.Join(malformedDir, Marker)); err != nil {
		t.Fatalf("marker should remain after failed reclaim: %v", err)
	}

	// Symlink marker.
	symlinkDir := t.TempDir()
	if err := os.Symlink("/etc/hosts", filepath.Join(symlinkDir, Marker)); err != nil {
		t.Fatal(err)
	}
	managed, err = Reclaim(ctx, symlinkDir, "sb-1")
	if !managed || err == nil {
		t.Fatalf("symlink marker: got (%v, %v), want (true, non-nil)", managed, err)
	}

	// Invalid record cases: wrong version, mismatched id, tampered leaf/path, driver mismatch.
	cases := []struct {
		name string
		rec  record
		id   string
	}{
		{
			name: "wrong version",
			rec: record{
				Version:   99,
				SandboxID: "sb-1",
				Control:   &cgroupEntry{Parent: "/system.slice", Leaf: controlLeafName("sb-1"), Path: path.Join("/system.slice", controlLeafName("sb-1")), Inode: 1},
			},
			id: "sb-1",
		},
		{
			name: "sandbox id mismatch",
			rec: record{
				Version:   recordVersion,
				SandboxID: "sb-other",
				Control:   &cgroupEntry{Parent: "/system.slice", Leaf: controlLeafName("sb-other"), Path: path.Join("/system.slice", controlLeafName("sb-other")), Inode: 1},
			},
			id: "sb-1",
		},
		{
			name: "tampered control path",
			rec: record{
				Version:   recordVersion,
				SandboxID: "sb-1",
				Control:   &cgroupEntry{Parent: "/system.slice", Leaf: controlLeafName("sb-1"), Path: "/system.slice", Inode: 1},
			},
			id: "sb-1",
		},
		{
			name: "tampered control leaf",
			rec: record{
				Version:   recordVersion,
				SandboxID: "sb-1",
				Control:   &cgroupEntry{Parent: "/system.slice", Leaf: "arbitrary.service", Path: "/system.slice/arbitrary.service", Inode: 1},
			},
			id: "sb-1",
		},
		{
			name: "cgroupfs workload with slice parent",
			rec: record{
				Version:   recordVersion,
				SandboxID: "sb-1",
				Control:   &cgroupEntry{Parent: "/system.slice", Leaf: controlLeafName("sb-1"), Path: path.Join("/system.slice", controlLeafName("sb-1")), Inode: 1},
				Workload:  &cgroupEntry{Parent: "/kubepods.slice", Leaf: workloadCgroupfsLeafName("sb-1"), Path: path.Join("/kubepods.slice", workloadCgroupfsLeafName("sb-1")), Inode: 2, Systemd: false},
			},
			id: "sb-1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data, err := json.Marshal(tc.rec)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, Marker), data, 0o600); err != nil {
				t.Fatal(err)
			}
			managed, err := Reclaim(ctx, dir, tc.id)
			if !managed || err == nil {
				t.Fatalf("case %q: got (%v, %v), want (true, non-nil)", tc.name, managed, err)
			}
		})
	}
}

func TestPrepareValidation(t *testing.T) {
	dir := t.TempDir()
	if _, err := PrepareControl("", "sb-1", "/system.slice"); err == nil {
		t.Error("expected error for empty bundle")
	}
	if _, err := PrepareControl(dir, "", "/system.slice"); err == nil {
		t.Error("expected error for empty id")
	}
	if _, err := PrepareControl(dir, "sb-1", "/"); err == nil {
		t.Error("expected error for root control parent")
	}
	if _, err := PrepareControl(dir, "sb-1", "relative"); err == nil {
		t.Error("expected error for relative control parent")
	}
	if _, err := PrepareWorkload(dir, "sb-1", "", false); err == nil {
		t.Error("expected error for empty pod parent")
	}
	if _, err := PrepareWorkload(dir, "sb-1", "/", false); err == nil {
		t.Error("expected error for root pod parent")
	}
	if _, err := PrepareWorkload(dir, "sb-1", "/kubepods.slice", false); err == nil {
		t.Error("expected error for cgroupfs driver with .slice pod parent")
	}
	if _, err := PrepareWorkload(dir, "sb-1", "/kubepods/pod1", true); err == nil {
		t.Error("expected error for systemd driver with non-.slice pod parent")
	}
}

// requireKernelTest gates privileged cgroup v2 kernel tests behind -test.root.
func requireKernelTest(t *testing.T) {
	t.Helper()
	testutil.RequiresRoot(t)
	if cgroups.Mode() != cgroups.Unified {
		t.Skip("requires unified cgroup v2")
	}
}

// createTestCgroupRoot creates a disposable parent cgroup under /sys/fs/cgroup
// and removes only that subtree in t.Cleanup.
func createTestCgroupRoot(t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf("/sbr-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	full := filepath.Join(cgroupRoot, name)
	if err := os.Mkdir(full, 0o755); err != nil {
		t.Fatalf("create disposable test cgroup %s: %v", full, err)
	}
	t.Cleanup(func() {
		cleanupCgroupSubtree(t, full)
	})
	return name
}

func cleanupCgroupSubtree(t *testing.T, full string) {
	t.Helper()
	if _, err := os.Stat(full); errors.Is(err, os.ErrNotExist) {
		return
	}
	_ = os.WriteFile(filepath.Join(full, "cgroup.kill"), []byte("1"), 0)
	fd, err := unix.Open(full, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = waitUnpopulated(ctx, fd)
		_ = removeDescendantsBottomUp(ctx, fd)
		cancel()
		_ = unix.Close(fd)
	}
	for i := 0; i < 20; i++ {
		if err := os.Remove(full); err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Errorf("failed to remove disposable test cgroup %s", full)
}

func spawnInCgroupFD(t *testing.T, cgFD *os.File, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    int(cgFD.Fd()),
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %v in cgroup fd: %v", args, err)
	}
	return cmd
}

func spawnInCgroupPath(t *testing.T, cgPath string, args ...string) *exec.Cmd {
	t.Helper()
	fd, err := openCgroupDir(cgPath)
	if err != nil {
		t.Fatalf("open cgroup %s: %v", cgPath, err)
	}
	f := os.NewFile(uintptr(fd), cgPath)
	defer f.Close()
	return spawnInCgroupFD(t, f, args...)
}

func procCgroupPath(t *testing.T, pid int) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/cgroup: %v", pid, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimPrefix(line, "0::")
		}
	}
	t.Fatalf("no unified cgroup entry in /proc/%d/cgroup: %q", pid, string(b))
	return ""
}

func waitCmdDead(t *testing.T, cmd *exec.Cmd, timeout time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		t.Fatalf("process %d did not exit within %v", cmd.Process.Pid, timeout)
	}
}

func TestKernelCgroupfsLifecycleAndReclaim(t *testing.T) {
	requireKernelTest(t)

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	podParent := path.Join(rootCG, "pod-parent")
	siblingCG := path.Join(podParent, "sibling")

	// Enable pids controller on rootCG -> podParent to verify controller propagation
	// onto the new workload group without modifying podParent.
	_ = os.WriteFile(filepath.Join(cgroupRoot, rootCG, "cgroup.subtree_control"), []byte("+pids"), 0)
	for _, p := range []string{ctrlParent, podParent} {
		if err := os.Mkdir(filepath.Join(cgroupRoot, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(cgroupRoot, podParent, "cgroup.subtree_control"), []byte("+pids"), 0)
	if err := os.Mkdir(filepath.Join(cgroupRoot, siblingCG), 0o755); err != nil {
		t.Fatal(err)
	}

	// Start unaffected sibling process.
	siblingCmd := spawnInCgroupPath(t, siblingCG, "sleep", "300")
	t.Cleanup(func() {
		_ = siblingCmd.Process.Kill()
		_ = siblingCmd.Wait()
	})

	bundle := t.TempDir()
	id := "sandbox-kernel-1"

	ctrlFile, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	ctrlCmd := spawnInCgroupFD(t, ctrlFile, "sleep", "300")
	_ = ctrlFile.Close()

	wantCtrlPath := path.Join(ctrlParent, controlLeafName(id))
	if got := procCgroupPath(t, ctrlCmd.Process.Pid); got != wantCtrlPath {
		t.Fatalf("control process cgroup = %q, want %q", got, wantCtrlPath)
	}

	workPath, err := PrepareWorkload(bundle, id, podParent, false)
	if err != nil {
		t.Fatalf("PrepareWorkload: %v", err)
	}
	wantWorkPath := path.Join(podParent, workloadCgroupfsLeafName(id))
	if workPath != wantWorkPath {
		t.Fatalf("PrepareWorkload = %q, want %q", workPath, wantWorkPath)
	}

	// Verify pids controller propagated to workload cgroup.
	subCtrl, err := os.ReadFile(filepath.Join(cgroupRoot, workPath, "cgroup.subtree_control"))
	if err != nil {
		t.Fatalf("read workload subtree_control: %v", err)
	}
	if !strings.Contains(string(subCtrl), "pids") {
		t.Fatalf("expected pids in workload subtree_control, got %q", string(subCtrl))
	}

	// Create nested descendants under workload cgroup and spawn processes.
	desc1 := path.Join(workPath, "ctr-1")
	desc2 := path.Join(workPath, "ctr-1", "sub")
	if err := os.Mkdir(filepath.Join(cgroupRoot, desc1), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(cgroupRoot, desc2), 0o755); err != nil {
		t.Fatal(err)
	}
	workCmd1 := spawnInCgroupPath(t, desc2, "sleep", "300")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	managed, err := Reclaim(ctx, bundle, id)
	if !managed || err != nil {
		t.Fatalf("Reclaim: got (%v, %v), want (true, nil)", managed, err)
	}

	waitCmdDead(t, ctrlCmd, 3*time.Second)
	waitCmdDead(t, workCmd1, 3*time.Second)

	// Owned cgroups must be gone, parents must remain.
	for _, gone := range []string{wantCtrlPath, workPath} {
		if _, err := os.Stat(filepath.Join(cgroupRoot, gone)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be removed, stat err: %v", gone, err)
		}
	}
	for _, keep := range []string{ctrlParent, podParent, siblingCG} {
		if _, err := os.Stat(filepath.Join(cgroupRoot, keep)); err != nil {
			t.Fatalf("expected %s to remain, stat err: %v", keep, err)
		}
	}

	// Sibling process must still be alive.
	if err := unix.Kill(siblingCmd.Process.Pid, 0); err != nil {
		t.Fatalf("sibling process %d should still be alive: %v", siblingCmd.Process.Pid, err)
	}

	// Marker must still exist for bundle deletion.
	if _, err := os.Stat(filepath.Join(bundle, Marker)); err != nil {
		t.Fatalf("marker should remain in bundle after reclaim: %v", err)
	}

	// Repeated Reclaim must be idempotent.
	managed, err = Reclaim(ctx, bundle, id)
	if !managed || err != nil {
		t.Fatalf("repeated Reclaim: got (%v, %v), want (true, nil)", managed, err)
	}

	// Fenced PrepareControl and PrepareWorkload must fail.
	if f, err := PrepareControl(bundle, id, ctrlParent); err == nil {
		_ = f.Close()
		t.Fatal("PrepareControl succeeded after reclaim fence")
	}
	if _, err := PrepareWorkload(bundle, id, podParent, false); err == nil {
		t.Fatal("PrepareWorkload succeeded after reclaim fence")
	}
}

func TestKernelDelayedLaunchAndDescendants(t *testing.T) {
	requireKernelTest(t)

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	podParent := path.Join(rootCG, "pod-parent")
	for _, p := range []string{ctrlParent, podParent} {
		if err := os.Mkdir(filepath.Join(cgroupRoot, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	bundle := t.TempDir()
	id := "sandbox-delayed-launch"

	ctrlFile, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	workPath, err := PrepareWorkload(bundle, id, podParent, false)
	if err != nil {
		_ = ctrlFile.Close()
		t.Fatalf("PrepareWorkload: %v", err)
	}

	desc := path.Join(workPath, "delayed-ctr")
	if err := os.Mkdir(filepath.Join(cgroupRoot, desc), 0o755); err != nil {
		_ = ctrlFile.Close()
		t.Fatal(err)
	}

	// Spawn a shell in control cgroup that traps SIGTERM and spawns a background
	// child into the workload descendant cgroup.
	procsFile := filepath.Join(cgroupRoot, desc, "cgroup.procs")
	script := fmt.Sprintf(`trap '' TERM; (echo $$ > %q && exec sleep 300) & wait`, procsFile)
	ctrlCmd := spawnInCgroupFD(t, ctrlFile, "/bin/sh", "-c", script)
	_ = ctrlFile.Close()

	// Wait briefly until workload descendant is populated.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(procsFile)
		if len(strings.TrimSpace(string(b))) > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	managed, err := Reclaim(ctx, bundle, id)
	if !managed || err != nil {
		t.Fatalf("Reclaim: got (%v, %v), want (true, nil)", managed, err)
	}

	waitCmdDead(t, ctrlCmd, 3*time.Second)
	if _, err := os.Stat(filepath.Join(cgroupRoot, workPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected workload cgroup %s removed, stat err: %v", workPath, err)
	}
}

func TestKernelStaleInodeSafety(t *testing.T) {
	requireKernelTest(t)

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	podParent := path.Join(rootCG, "pod-parent")
	for _, p := range []string{ctrlParent, podParent} {
		if err := os.Mkdir(filepath.Join(cgroupRoot, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	bundle := t.TempDir()
	id := "sandbox-stale-inode"

	ctrlFile, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	ctrlCmd := spawnInCgroupFD(t, ctrlFile, "sleep", "300")
	_ = ctrlFile.Close()

	workPath, err := PrepareWorkload(bundle, id, podParent, false)
	if err != nil {
		t.Fatalf("PrepareWorkload: %v", err)
	}

	// Replace the workload directory so it gets a new inode and a foreign process.
	workFull := filepath.Join(cgroupRoot, workPath)
	if err := os.Remove(workFull); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(workFull, 0o755); err != nil {
		t.Fatal(err)
	}
	foreignCmd := spawnInCgroupPath(t, workPath, "sleep", "300")
	t.Cleanup(func() {
		_ = foreignCmd.Process.Kill()
		_ = foreignCmd.Wait()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	managed, err := Reclaim(ctx, bundle, id)
	if !managed || err == nil {
		t.Fatalf("Reclaim with stale inode: got (%v, %v), want (true, non-nil)", managed, err)
	}

	// Foreign process in the replacement workload cgroup must survive.
	if err := unix.Kill(foreignCmd.Process.Pid, 0); err != nil {
		t.Fatalf("foreign process %d in replacement cgroup was killed: %v", foreignCmd.Process.Pid, err)
	}
	// The valid control cgroup is still reclaimed.
	waitCmdDead(t, ctrlCmd, 3*time.Second)
	wantCtrlPath := path.Join(ctrlParent, controlLeafName(id))
	if _, err := os.Stat(filepath.Join(cgroupRoot, wantCtrlPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected valid control cgroup %s to be reclaimed, stat err: %v", wantCtrlPath, err)
	}
}

func TestKernelPrepareDuplicatesAndConcurrency(t *testing.T) {
	requireKernelTest(t)

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	podParent := path.Join(rootCG, "pod-parent")
	for _, p := range []string{ctrlParent, podParent} {
		if err := os.Mkdir(filepath.Join(cgroupRoot, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Refuse takeover of pre-existing unrecorded control directory.
	preID := "sandbox-preexisting"
	if err := os.Mkdir(filepath.Join(cgroupRoot, ctrlParent, controlLeafName(preID)), 0o755); err != nil {
		t.Fatal(err)
	}
	if f, err := PrepareControl(t.TempDir(), preID, ctrlParent); err == nil {
		_ = f.Close()
		t.Fatal("PrepareControl should refuse to take over pre-existing unrecorded cgroup")
	}

	// Duplicate PrepareControl & PrepareWorkload are idempotent.
	bundle := t.TempDir()
	id := "sandbox-dup"
	f1, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl 1: %v", err)
	}
	_ = f1.Close()
	f2, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl 2: %v", err)
	}
	_ = f2.Close()

	w1, err := PrepareWorkload(bundle, id, podParent, false)
	if err != nil {
		t.Fatalf("PrepareWorkload 1: %v", err)
	}
	w2, err := PrepareWorkload(bundle, id, podParent, false)
	if err != nil {
		t.Fatalf("PrepareWorkload 2: %v", err)
	}
	if w1 != w2 {
		t.Fatalf("PrepareWorkload mismatch: %q vs %q", w1, w2)
	}

	// Concurrent Reclaim calls serialize cleanly.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			managed, err := Reclaim(ctx, bundle, id)
			if !managed {
				errs[idx] = fmt.Errorf("goroutine %d: managed=false", idx)
				return
			}
			errs[idx] = err
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("concurrent Reclaim[%d]: %v", i, err)
		}
	}

	// Race PrepareWorkload vs Reclaim: must never leak a workload cgroup after reclaim.
	raceBundle := t.TempDir()
	raceID := "sandbox-race"
	rf, err := PrepareControl(raceBundle, raceID, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl race: %v", err)
	}
	_ = rf.Close()

	start := make(chan struct{})
	var prepErr, reclaimErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, prepErr = PrepareWorkload(raceBundle, raceID, podParent, false)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, reclaimErr = Reclaim(ctx, raceBundle, raceID)
	}()
	close(start)
	wg.Wait()

	if reclaimErr != nil {
		t.Fatalf("race Reclaim failed: %v", reclaimErr)
	}
	// Either PrepareWorkload ran before Reclaim (and Reclaim removed the workload cgroup)
	// or Reclaim fenced first (and PrepareWorkload failed without creating it).
	workFull := filepath.Join(cgroupRoot, podParent, workloadCgroupfsLeafName(raceID))
	if _, err := os.Stat(workFull); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workload cgroup %s leaked after PrepareWorkload vs Reclaim race (prepErr=%v, statErr=%v)", workFull, prepErr, err)
	}
}

func TestKernelBootstrapFailureControlOnlyReclaim(t *testing.T) {
	requireKernelTest(t)

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	if err := os.Mkdir(filepath.Join(cgroupRoot, ctrlParent), 0o755); err != nil {
		t.Fatal(err)
	}

	bundle := t.TempDir()
	id := "sandbox-bootstrap-fail"
	ctrlFile, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	ctrlCmd := spawnInCgroupFD(t, ctrlFile, "sleep", "300")
	_ = ctrlFile.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	managed, err := Reclaim(ctx, bundle, id)
	if !managed || err != nil {
		t.Fatalf("Reclaim control-only: got (%v, %v), want (true, nil)", managed, err)
	}
	waitCmdDead(t, ctrlCmd, 3*time.Second)
	if _, err := os.Stat(filepath.Join(cgroupRoot, ctrlParent, controlLeafName(id))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control cgroup still exists after reclaim: %v", err)
	}
}

func TestKernelSystemdNestedSliceReclaim(t *testing.T) {
	requireKernelTest(t)

	// Verify systemd D-Bus is reachable on this host before running.
	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Skip("systemd-run not installed")
	}

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	if err := os.Mkdir(filepath.Join(cgroupRoot, ctrlParent), 0o755); err != nil {
		t.Fatal(err)
	}

	parentSlice := fmt.Sprintf("sbrtest%d%d.slice", os.Getpid(), time.Now().UnixNano()%100000)
	parentPath := "/" + parentSlice
	if err := startSystemdSlice(context.Background(), parentSlice); err != nil {
		t.Skipf("systemd dbus unavailable: %v", err)
	}
	t.Cleanup(func() {
		_ = stopSystemdSlice(context.Background(), parentSlice)
		if _, err := os.Stat(filepath.Join(cgroupRoot, parentPath)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("disposable parent slice %s not cleaned up: %v", parentSlice, err)
		}
	})

	// Start a sibling scope directly under parentSlice that must stay alive.
	siblingScope := fmt.Sprintf("sbrtestsib%d.scope", os.Getpid())
	siblingCmd := exec.Command("systemd-run", "--scope", "--unit="+siblingScope, "--slice="+parentSlice, "--", "sleep", "300")
	if err := siblingCmd.Start(); err != nil {
		t.Fatalf("start sibling scope: %v", err)
	}
	t.Cleanup(func() {
		_ = stopSystemdSlice(context.Background(), siblingScope)
		_ = siblingCmd.Process.Kill()
		_ = siblingCmd.Wait()
	})

	bundle := t.TempDir()
	id := "sandbox-systemd-1"
	ctrlFile, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	ctrlCmd := spawnInCgroupFD(t, ctrlFile, "sleep", "300")
	_ = ctrlFile.Close()

	workPath, err := PrepareWorkload(bundle, id, parentPath, true)
	if err != nil {
		t.Fatalf("PrepareWorkload(systemd=true): %v", err)
	}
	childSlice := path.Base(workPath)
	t.Cleanup(func() {
		_ = stopSystemdSlice(context.Background(), childSlice)
	})

	// Refuse takeover of a pre-existing unrecorded nested slice.
	preID := "sandbox-systemd-preexisting"
	preSlice, err := workloadSliceName(parentPath, preID)
	if err != nil {
		t.Fatal(err)
	}
	if err := startSystemdSlice(context.Background(), preSlice); err != nil {
		t.Fatalf("start pre-existing slice: %v", err)
	}
	t.Cleanup(func() {
		_ = stopSystemdSlice(context.Background(), preSlice)
	})
	preBundle := t.TempDir()
	pf, err := PrepareControl(preBundle, preID, ctrlParent)
	if err != nil {
		t.Fatal(err)
	}
	_ = pf.Close()
	t.Cleanup(func() {
		_, _ = Reclaim(context.Background(), preBundle, preID)
	})
	if _, err := PrepareWorkload(preBundle, preID, parentPath, true); err == nil {
		t.Fatal("PrepareWorkload should refuse to take over pre-existing unrecorded slice")
	}

	// Run a live workload scope inside childSlice.
	workScope := fmt.Sprintf("sbrtestwork%d.scope", os.Getpid())
	workCmd := exec.Command("systemd-run", "--scope", "--unit="+workScope, "--slice="+childSlice, "--", "sleep", "300")
	if err := workCmd.Start(); err != nil {
		t.Fatalf("start workload scope: %v", err)
	}
	// Wait until the workload slice is populated.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(filepath.Join(cgroupRoot, workPath, "cgroup.events"))
		if strings.Contains(string(b), "populated 1") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	managed, err := Reclaim(ctx, bundle, id)
	if !managed || err != nil {
		t.Fatalf("Reclaim(systemd): got (%v, %v), want (true, nil)", managed, err)
	}

	waitCmdDead(t, ctrlCmd, 3*time.Second)
	waitCmdDead(t, workCmd, 3*time.Second)

	if _, err := os.Stat(filepath.Join(cgroupRoot, workPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected nested slice %s removed after reclaim, stat err: %v", workPath, err)
	}

	// Sibling scope and parent slice must still exist and be alive.
	if _, err := os.Stat(filepath.Join(cgroupRoot, parentPath)); err != nil {
		t.Fatalf("parent slice %s should still exist: %v", parentPath, err)
	}
	if err := unix.Kill(siblingCmd.Process.Pid, 0); err != nil {
		t.Fatalf("sibling scope process %d should still be alive: %v", siblingCmd.Process.Pid, err)
	}

	// Repeated Reclaim must be idempotent.
	managed, err = Reclaim(ctx, bundle, id)
	if !managed || err != nil {
		t.Fatalf("repeated Reclaim(systemd): got (%v, %v), want (true, nil)", managed, err)
	}
}

func TestIsCgroupGone(t *testing.T) {
	for _, err := range []error{
		unix.ENOENT,
		unix.ENODEV,
		os.ErrNotExist,
		fmt.Errorf("wrapped: %w", unix.ENODEV),
	} {
		if !isCgroupGone(err) {
			t.Errorf("isCgroupGone(%v) = false, want true", err)
		}
	}
	for _, err := range []error{nil, unix.EPERM, unix.EBUSY, unix.EINVAL} {
		if isCgroupGone(err) {
			t.Errorf("isCgroupGone(%v) = true, want false", err)
		}
	}
}

func TestKernelRemovedCgroupFD(t *testing.T) {
	requireKernelTest(t)

	rootCG := createTestCgroupRoot(t)
	childCG := path.Join(rootCG, "deactivated")
	childFull := filepath.Join(cgroupRoot, childCG)
	if err := os.Mkdir(childFull, 0o755); err != nil {
		t.Fatal(err)
	}

	dirFD, err := openCgroupDir(childCG)
	if err != nil {
		t.Fatalf("openCgroupDir: %v", err)
	}
	defer unix.Close(dirFD)

	if err := os.Remove(childFull); err != nil {
		t.Fatalf("rmdir %s: %v", childFull, err)
	}

	// killCgroupFD and isPopulated must treat deactivated/removed cgroups as gone.
	if err := killCgroupFD(dirFD); err != nil {
		t.Fatalf("killCgroupFD on removed cgroup: %v", err)
	}
	pop, err := isPopulated(dirFD)
	if err != nil || pop {
		t.Fatalf("isPopulated on removed cgroup: got (%v, %v), want (false, nil)", pop, err)
	}
}

func TestKernelSystemdStaleSliceNotStopped(t *testing.T) {
	requireKernelTest(t)

	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Skip("systemd-run not installed")
	}

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	if err := os.Mkdir(filepath.Join(cgroupRoot, ctrlParent), 0o755); err != nil {
		t.Fatal(err)
	}

	parentSlice := fmt.Sprintf("sbrteststale%d%d.slice", os.Getpid(), time.Now().UnixNano()%100000)
	parentPath := "/" + parentSlice
	if err := startSystemdSlice(context.Background(), parentSlice); err != nil {
		t.Skipf("systemd dbus unavailable: %v", err)
	}
	t.Cleanup(func() {
		_ = stopSystemdSlice(context.Background(), parentSlice)
	})

	bundle := t.TempDir()
	id := "sandbox-systemd-stale"
	ctrlFile, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	_ = ctrlFile.Close()

	workPath, err := PrepareWorkload(bundle, id, parentPath, true)
	if err != nil {
		t.Fatalf("PrepareWorkload(systemd=true): %v", err)
	}
	childSlice := path.Base(workPath)
	t.Cleanup(func() {
		_ = stopSystemdSlice(context.Background(), childSlice)
	})

	// Stop the original slice and recreate a same-name replacement slice (new inode)
	// with a live process. Reclaim must NOT stop the replacement slice.
	if err := stopSystemdSlice(context.Background(), childSlice); err != nil {
		t.Fatalf("stop original slice: %v", err)
	}
	if err := startSystemdSlice(context.Background(), childSlice); err != nil {
		t.Fatalf("start replacement slice: %v", err)
	}
	replScope := fmt.Sprintf("sbrtestrepl%d.scope", os.Getpid())
	replCmd := exec.Command("systemd-run", "--scope", "--unit="+replScope, "--slice="+childSlice, "--", "sleep", "300")
	if err := replCmd.Start(); err != nil {
		t.Fatalf("start replacement scope: %v", err)
	}
	t.Cleanup(func() {
		_ = stopSystemdSlice(context.Background(), replScope)
		_ = replCmd.Process.Kill()
		_ = replCmd.Wait()
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(filepath.Join(cgroupRoot, workPath, "cgroup.events"))
		if strings.Contains(string(b), "populated 1") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	managed, err := Reclaim(ctx, bundle, id)
	if !managed || err == nil {
		t.Fatalf("Reclaim with stale systemd slice: got (%v, %v), want (true, non-nil)", managed, err)
	}

	// Replacement slice and its process must still be alive.
	if _, err := os.Stat(filepath.Join(cgroupRoot, workPath)); err != nil {
		t.Fatalf("replacement slice %s should not have been stopped: %v", workPath, err)
	}
	if err := unix.Kill(replCmd.Process.Pid, 0); err != nil {
		t.Fatalf("replacement scope process %d was killed: %v", replCmd.Process.Pid, err)
	}
}

func TestMarkerHelpers(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")

	// Missing / empty paths.
	for _, p := range []string{"", missing} {
		if ok, err := IsManagedTask(p); ok || err != nil {
			t.Errorf("IsManagedTask(%q) = (%v, %v), want (false, nil)", p, ok, err)
		}
		if ok, err := HasState(p); ok || err != nil {
			t.Errorf("HasState(%q) = (%v, %v), want (false, nil)", p, ok, err)
		}
	}
	if err := MarkTask(""); err == nil {
		t.Error("MarkTask(\"\") expected error")
	}

	// Clean task bundle: MarkTask is idempotent, IsManagedTask=true, HasState=false.
	taskDir := t.TempDir()
	if err := MarkTask(taskDir); err != nil {
		t.Fatalf("MarkTask 1: %v", err)
	}
	if err := MarkTask(taskDir); err != nil {
		t.Fatalf("MarkTask 2 (idempotent): %v", err)
	}
	if ok, err := IsManagedTask(taskDir); !ok || err != nil {
		t.Fatalf("IsManagedTask(taskDir) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := HasState(taskDir); ok || err != nil {
		t.Fatalf("HasState(taskDir with TaskMarker only) = (%v, %v), want (false, nil)", ok, err)
	}

	// Sandbox Marker present alongside TaskMarker: IsManagedTask=false, HasState=true.
	if err := os.WriteFile(filepath.Join(taskDir, Marker), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := IsManagedTask(taskDir); ok || err != nil {
		t.Fatalf("IsManagedTask(with sandbox Marker) = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := HasState(taskDir); !ok || err != nil {
		t.Fatalf("HasState(with sandbox Marker) = (%v, %v), want (true, nil)", ok, err)
	}

	// Lock file alone counts as sandbox state.
	lockOnlyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(lockOnlyDir, lockFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := HasState(lockOnlyDir); !ok || err != nil {
		t.Fatalf("HasState(lock file only) = (%v, %v), want (true, nil)", ok, err)
	}

	// Symlink or directory at TaskMarker must fail closed for both MarkTask and IsManagedTask.
	symDir := t.TempDir()
	if err := os.Symlink("/etc/hosts", filepath.Join(symDir, TaskMarker)); err != nil {
		t.Fatal(err)
	}
	if err := MarkTask(symDir); err == nil {
		t.Error("MarkTask on symlink expected error")
	}
	if ok, err := IsManagedTask(symDir); ok || err == nil {
		t.Errorf("IsManagedTask on symlink = (%v, %v), want (false, non-nil)", ok, err)
	}

	dirMarker := t.TempDir()
	if err := os.Mkdir(filepath.Join(dirMarker, TaskMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := MarkTask(dirMarker); err == nil {
		t.Error("MarkTask on directory expected error")
	}
	if ok, err := IsManagedTask(dirMarker); ok || err == nil {
		t.Errorf("IsManagedTask on directory = (%v, %v), want (false, non-nil)", ok, err)
	}
}

func TestReclaimIfFencedUnit(t *testing.T) {
	ctx := context.Background()

	// Absent marker -> (false, nil) without creating lock file.
	empty := t.TempDir()
	if managed, err := ReclaimIfFenced(ctx, empty, "sb-1"); managed || err != nil {
		t.Fatalf("absent marker: got (%v, %v), want (false, nil)", managed, err)
	}
	if ok, err := HasState(empty); ok || err != nil {
		t.Fatalf("HasState after absent ReclaimIfFenced: got (%v, %v), want (false, nil)", ok, err)
	}

	// Malformed marker -> (true, err).
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, Marker), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if managed, err := ReclaimIfFenced(ctx, bad, "sb-1"); !managed || err == nil {
		t.Fatalf("malformed marker: got (%v, %v), want (true, non-nil)", managed, err)
	}

	// Valid unfenced marker -> (false, nil), must NOT set reclaiming=true.
	unfenced := t.TempDir()
	rec := record{
		Version:   recordVersion,
		SandboxID: "sb-1",
		Control: &cgroupEntry{
			Parent: "/system.slice",
			Leaf:   controlLeafName("sb-1"),
			Path:   path.Join("/system.slice", controlLeafName("sb-1")),
			Inode:  12345,
		},
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unfenced, Marker), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if managed, err := ReclaimIfFenced(ctx, unfenced, "sb-1"); managed || err != nil {
		t.Fatalf("valid unfenced marker: got (%v, %v), want (false, nil)", managed, err)
	}
	after, err := os.ReadFile(filepath.Join(unfenced, Marker))
	if err != nil {
		t.Fatal(err)
	}
	var got record
	if err := json.Unmarshal(after, &got); err != nil {
		t.Fatal(err)
	}
	if got.Reclaiming {
		t.Fatal("ReclaimIfFenced must not fence an unfenced marker")
	}
}

func TestKernelReclaimIfFenced(t *testing.T) {
	requireKernelTest(t)

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	podParent := path.Join(rootCG, "pod-parent")
	for _, p := range []string{ctrlParent, podParent} {
		if err := os.Mkdir(filepath.Join(cgroupRoot, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	bundle := t.TempDir()
	id := "sandbox-if-fenced"

	ctrlFile, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	ctrlCmd := spawnInCgroupFD(t, ctrlFile, "sleep", "300")
	_ = ctrlFile.Close()
	t.Cleanup(func() {
		_ = ctrlCmd.Process.Kill()
		_ = ctrlCmd.Wait()
	})

	workPath, err := PrepareWorkload(bundle, id, podParent, false)
	if err != nil {
		t.Fatalf("PrepareWorkload: %v", err)
	}
	workCmd := spawnInCgroupPath(t, workPath, "sleep", "300")
	t.Cleanup(func() {
		_ = workCmd.Process.Kill()
		_ = workCmd.Wait()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Unfenced: ReclaimIfFenced must return (false, nil) without killing live sandbox.
	if managed, err := ReclaimIfFenced(ctx, bundle, id); managed || err != nil {
		t.Fatalf("ReclaimIfFenced(unfenced): got (%v, %v), want (false, nil)", managed, err)
	}
	if err := unix.Kill(ctrlCmd.Process.Pid, 0); err != nil {
		t.Fatalf("control process should still be alive: %v", err)
	}
	if err := unix.Kill(workCmd.Process.Pid, 0); err != nil {
		t.Fatalf("workload process should still be alive: %v", err)
	}

	// Simulate a previously fenced marker (e.g. interrupted reclaim) and retry via ReclaimIfFenced.
	root, err := os.OpenRoot(bundle)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok, err := readRecord(root)
	if err != nil || !ok {
		root.Close()
		t.Fatalf("readRecord: ok=%v err=%v", ok, err)
	}
	rec.Reclaiming = true
	if err := writeRecordAtomic(root, rec); err != nil {
		root.Close()
		t.Fatal(err)
	}
	root.Close()

	if managed, err := ReclaimIfFenced(ctx, bundle, id); !managed || err != nil {
		t.Fatalf("ReclaimIfFenced(fenced): got (%v, %v), want (true, nil)", managed, err)
	}
	waitCmdDead(t, ctrlCmd, 3*time.Second)
	waitCmdDead(t, workCmd, 3*time.Second)
	if _, err := os.Stat(filepath.Join(cgroupRoot, workPath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected workload cgroup removed after fenced reclaim, stat err: %v", err)
	}
}

func TestClassifyHostUIDMap(t *testing.T) {
	if got := classifyHostUIDMap([]user.IDMap{{ID: 0, ParentID: 0, Count: 4294967295}}); got != hostRootful {
		t.Errorf("identity root = %v, want hostRootful", got)
	}
	if got := classifyHostUIDMap([]user.IDMap{{ID: 0, ParentID: 1000, Count: 1}}); got != hostDelegatedRootless {
		t.Errorf("remapped root = %v, want hostDelegatedRootless", got)
	}
	if got := classifyHostUIDMap(nil); got != hostUnsupported {
		t.Errorf("empty UID map = %v, want hostUnsupported", got)
	}
}

func TestValidatePlacementDisjoint(t *testing.T) {
	id := "sb-disjoint"
	ctrlPath := func(parent string) string { return path.Join(parent, controlLeafName(id)) }

	valid := [][2]string{
		{"/system.slice", "/kubepods/pod1"},
		{"/delegated/shims", "/delegated/kubepods/pod1"},
		{"/delegated", "/delegated/pod1"},
		{"/pod2", "/pod"},
		{"/pod", "/pod2"},
	}
	for _, tc := range valid {
		if err := validatePlacementDisjoint(tc[0], ctrlPath(tc[0]), tc[1]); err != nil {
			t.Errorf("validatePlacementDisjoint(%q, %q) unexpected error: %v", tc[0], tc[1], err)
		}
	}

	invalid := [][2]string{
		{"/kubepods/pod1", "/kubepods/pod1"},
		{"/kubepods/pod1/shims", "/kubepods/pod1"},
		{"/system.slice", ctrlPath("/system.slice")},
		{"/system.slice", path.Join(ctrlPath("/system.slice"), "nested")},
	}
	for _, tc := range invalid {
		if err := validatePlacementDisjoint(tc[0], ctrlPath(tc[0]), tc[1]); err == nil {
			t.Errorf("validatePlacementDisjoint(%q, %q) expected error", tc[0], tc[1])
		}
	}
}

func TestValidateRecordRejectsNestedPlacement(t *testing.T) {
	id := "sb-nested-rec"
	rec := &record{
		Version:   recordVersion,
		SandboxID: id,
		Control: &cgroupEntry{
			Parent: "/kubepods/pod1/shims",
			Leaf:   controlLeafName(id),
			Path:   path.Join("/kubepods/pod1/shims", controlLeafName(id)),
			Inode:  101,
		},
		Workload: &cgroupEntry{
			Parent: "/kubepods/pod1",
			Leaf:   workloadCgroupfsLeafName(id),
			Path:   path.Join("/kubepods/pod1", workloadCgroupfsLeafName(id)),
			Inode:  102,
		},
	}
	if err := validateRecord(rec, id); err == nil {
		t.Fatal("validateRecord must reject control inside pod budget")
	}
}

func TestEligiblePreflight(t *testing.T) {
	invalidCases := []struct {
		name    string
		ctrl    string
		pod     string
		systemd bool
	}{
		{"relative control parent", "relative", "/kubepods/pod1", false},
		{"cgroupfs with slice pod parent", "/system.slice", "/kubepods.slice", false},
		{"systemd with non-slice pod parent", "/system.slice", "/kubepods/pod1", true},
		{"equal control and pod parents", "/kubepods/pod1", "/kubepods/pod1", false},
		{"control inside pod budget", "/kubepods/pod1/shims", "/kubepods/pod1", false},
	}

	// Unsupported hosts retain upstream behavior without failing on reclaim-only
	// placement rules.
	for _, tc := range invalidCases {
		ok, err := eligible(hostUnsupported, tc.ctrl, tc.pod, "sb-1", tc.systemd, nil)
		if err != nil || ok {
			t.Errorf("unsupported host %s: got (%v, %v), want (false, nil)", tc.name, ok, err)
		}
	}

	// Supported hosts reject malformed or overlapping placements rather than downgrading.
	for _, tc := range invalidCases {
		if _, err := eligible(hostRootful, tc.ctrl, tc.pod, "sb-1", tc.systemd, nil); err == nil {
			t.Errorf("supported host %s: expected error", tc.name)
		}
	}

	t.Run("root preflight absent pod falls back and real disjoint parents succeed", func(t *testing.T) {
		requireKernelTest(t)
		rootParent := createTestCgroupRoot(t)
		ctrlParent := path.Join(rootParent, "ctrl")
		podParent := path.Join(rootParent, "pod")
		for _, p := range []string{ctrlParent, podParent} {
			if err := os.Mkdir(filepath.Join(cgroupRoot, p), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", p, err)
			}
		}

		// Absent pod directory => legacy fallback before claim.
		ok, err := Eligible(ctrlParent, path.Join(rootParent, "does-not-exist"), "sb-1", false)
		if err != nil || ok {
			t.Fatalf("Eligible(absent pod) = (%v, %v), want (false, nil)", ok, err)
		}

		// Both disjoint parents present and writable => eligible.
		ok, err = Eligible(ctrlParent, podParent, "sb-1", false)
		if err != nil || !ok {
			t.Fatalf("Eligible(valid disjoint) = (%v, %v), want (true, nil)", ok, err)
		}

		// Malformed/overlapping on supported root host still returns error.
		if _, err := Eligible(podParent, podParent, "sb-1", false); err == nil {
			t.Fatal("Eligible(equal parents) expected error on supported host")
		}
	})
}

func TestKernelPrepareWorkloadRejectsMismatchAndNesting(t *testing.T) {
	requireKernelTest(t)
	rootParent := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootParent, "ctrl")
	podParent := path.Join(rootParent, "pod")
	otherPod := path.Join(rootParent, "pod2")
	for _, p := range []string{ctrlParent, podParent, otherPod} {
		if err := os.Mkdir(filepath.Join(cgroupRoot, p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
	}

	bundle := t.TempDir()
	id := "sb-mismatch"

	ctrlFD, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	_ = ctrlFD.Close()
	t.Cleanup(func() {
		_, _ = Reclaim(context.Background(), bundle, id)
	})

	// Pod parent equal to control parent must fail.
	if _, err := PrepareWorkload(bundle, id, ctrlParent, false); err == nil {
		t.Fatal("PrepareWorkload must reject podParent == controlParent")
	}

	// First valid PrepareWorkload succeeds.
	workPath, err := PrepareWorkload(bundle, id, podParent, false)
	if err != nil {
		t.Fatalf("PrepareWorkload 1: %v", err)
	}

	// Repeat with same podParent/driver succeeds (CreateSandbox reopening launcher claim).
	gotPath, err := PrepareWorkload(bundle, id, podParent, false)
	if err != nil || gotPath != workPath {
		t.Fatalf("PrepareWorkload 2 = (%q, %v), want (%q, nil)", gotPath, err, workPath)
	}

	// Repeat with mismatched podParent must fail.
	if _, err := PrepareWorkload(bundle, id, otherPod, false); err == nil {
		t.Fatal("PrepareWorkload must reject mismatched podParent")
	}
}

func TestLowestCommonAncestor(t *testing.T) {
	tests := []struct {
		a, b, want string
	}{
		{"/delegated/daemon", "/delegated/shims", "/delegated"},
		{"/delegated/shims", "/delegated/kubepods/pod1", "/delegated"},
		{"/", "/shims", "/"},
		{"/shims", "/", "/"},
		{"/a/b", "/a/b/c", "/a/b"},
		{"/a/b", "/a/b", "/a/b"},
		{"/pod", "/pod2", "/"},
		{"/u1/shims", "/u2/pod1", "/"},
	}
	for _, tc := range tests {
		if got := lowestCommonAncestor(tc.a, tc.b); got != tc.want {
			t.Errorf("lowestCommonAncestor(%q, %q) = %q, want %q", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestDelegationPathAndMountChecks(t *testing.T) {
	if !isAlignedCgroup2Mount(&mountinfo.Info{Mountpoint: cgroupRoot, FSType: "cgroup2", Root: "/"}) {
		t.Error("expected aligned cgroup2 mount")
	}
	for _, m := range []*mountinfo.Info{
		nil,
		{Mountpoint: cgroupRoot, FSType: "cgroup2", Root: "/user.slice"},
		{Mountpoint: "/other", FSType: "cgroup2", Root: "/"},
		{Mountpoint: cgroupRoot, FSType: "tmpfs", Root: "/"},
	} {
		if isAlignedCgroup2Mount(m) {
			t.Errorf("expected misaligned mount %+v to be rejected", m)
		}
	}

	for _, p := range []string{"/", "/delegated/daemon", "/user.slice/u1"} {
		if !isValidNamespaceCgroupPath(p) {
			t.Errorf("expected valid namespace path %q", p)
		}
	}
	for _, p := range []string{"", "relative", "/..", "/../outside", "/a/../b", "/a/"} {
		if isValidNamespaceCgroupPath(p) {
			t.Errorf("expected invalid namespace path %q", p)
		}
	}

	procsFile := filepath.Join(t.TempDir(), "cgroup.procs")
	if err := os.WriteFile(procsFile, []byte("12\n42\n99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !procsContainsPID(procsFile, "42") {
		t.Error("expected procsContainsPID to find PID 42")
	}
	if procsContainsPID(procsFile, "4") {
		t.Error("expected procsContainsPID not to match partial PID 4")
	}
}

func TestEligibleDelegatedRootless(t *testing.T) {
	const (
		ctrl = "/delegated/shims"
		pod  = "/delegated/kubepods/pod1"
		id   = "sb-rootless"
	)
	newState := func() *delegationState {
		parents := map[string]bool{ctrl: true, pod: true}
		writableProcs := map[string]bool{"/delegated": true, "/delegated/daemon": true, ctrl: true, pod: true}
		return &delegationState{
			selfCgroup:    "/delegated/daemon",
			checkParent:   func(p string, _ bool) (bool, error) { return parents[p], nil },
			isDomain:      func(p string) bool { return parents[p] },
			writableProcs: func(p string) bool { return writableProcs[p] },
		}
	}

	if ok, err := eligible(hostDelegatedRootless, ctrl, pod, id, false, newState()); err != nil || !ok {
		t.Fatalf("valid delegation: got (%v, %v), want (true, nil)", ok, err)
	}

	// cgroupns rooted at delegation root.
	rootDel := newState()
	rootDel.selfCgroup = "/"
	rootDel.writableProcs = func(p string) bool { return p == "/" || p == "/delegated" }
	if ok, err := eligible(hostDelegatedRootless, ctrl, pod, id, false, rootDel); err != nil || !ok {
		t.Fatalf("cgroupns root delegation: got (%v, %v), want (true, nil)", ok, err)
	}

	// systemd, empty controlParent, /system.slice, nil delegationState => legacy (false, nil).
	for _, tc := range []struct {
		name    string
		ctrl    string
		systemd bool
		del     *delegationState
	}{
		{"systemd", ctrl, true, newState()},
		{"empty ctrl", "", false, newState()},
		{"system.slice", "/system.slice", false, newState()},
		{"nil state", ctrl, false, nil},
	} {
		if ok, err := eligible(hostDelegatedRootless, tc.ctrl, pod, id, tc.systemd, tc.del); ok || err != nil {
			t.Errorf("%s: got (%v, %v), want (false, nil)", tc.name, ok, err)
		}
	}

	// Threaded / non-domain parent => legacy before claim.
	threaded := newState()
	threaded.isDomain = func(p string) bool { return p != pod }
	if ok, err := eligible(hostDelegatedRootless, ctrl, pod, id, false, threaded); ok || err != nil {
		t.Errorf("threaded pod parent: got (%v, %v), want (false, nil)", ok, err)
	}

	// Unwritable LCA cgroup.procs for launcher->control or control->workload => legacy.
	disjointLauncher := newState()
	disjointLauncher.selfCgroup = "/other/daemon"
	if ok, err := eligible(hostDelegatedRootless, ctrl, pod, id, false, disjointLauncher); ok || err != nil {
		t.Errorf("unwritable launcher->control LCA: got (%v, %v), want (false, nil)", ok, err)
	}
	disjointPod := newState()
	disjointPod.checkParent = func(string, bool) (bool, error) { return true, nil }
	disjointPod.isDomain = func(string) bool { return true }
	if ok, err := eligible(hostDelegatedRootless, ctrl, "/other/pod1", id, false, disjointPod); ok || err != nil {
		t.Errorf("unwritable control->workload LCA: got (%v, %v), want (false, nil)", ok, err)
	}

	// Missing parent => legacy.
	if ok, err := eligible(hostDelegatedRootless, ctrl, "/delegated/missing", id, false, newState()); ok || err != nil {
		t.Errorf("missing pod parent: got (%v, %v), want (false, nil)", ok, err)
	}

	// Unauthorized/undelegated remapped host with invalid legacy inputs or overlaps
	// must retain legacy behavior (false, nil) rather than erroring.
	noDelegation := &delegationState{
		selfCgroup:    "/delegated/daemon",
		checkParent:   func(string, bool) (bool, error) { return false, nil },
		isDomain:      func(string) bool { return false },
		writableProcs: func(string) bool { return false },
	}
	for _, tc := range []struct{ ctrl, pod string }{
		{"relative", pod},
		{ctrl, "relative-pod"},
		{ctrl, "/delegated/pod.slice"},
		{pod, pod},
		{pod + "/shims", pod},
	} {
		if ok, err := eligible(hostDelegatedRootless, tc.ctrl, tc.pod, id, false, noDelegation); ok || err != nil {
			t.Errorf("undelegated legacy input ctrl=%q pod=%q: got (%v, %v), want (false, nil)", tc.ctrl, tc.pod, ok, err)
		}
	}

	// Unsafe/relative path on an otherwise delegated host is not probed and returns legacy.
	if ok, err := eligible(hostDelegatedRootless, "relative", pod, id, false, newState()); ok || err != nil {
		t.Errorf("relative ctrl on delegated host: got (%v, %v), want (false, nil)", ok, err)
	}

	// Verified delegation with .slice parent or overlapping parents returns terminal error.
	delegatedAll := &delegationState{
		selfCgroup:    "/delegated/daemon",
		checkParent:   func(string, bool) (bool, error) { return true, nil },
		isDomain:      func(string) bool { return true },
		writableProcs: func(string) bool { return true },
	}
	for _, tc := range []struct{ ctrl, pod string }{
		{ctrl, "/delegated/pod.slice"},
		{pod, pod},
		{pod + "/shims", pod},
	} {
		if _, err := eligible(hostDelegatedRootless, tc.ctrl, tc.pod, id, false, delegatedAll); err == nil {
			t.Errorf("delegated invalid placement ctrl=%q pod=%q: expected error", tc.ctrl, tc.pod)
		}
	}
}
