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
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestVerifyKernelKernfsDeactivatedENODEV verifies that the host Linux kernel
// returns ENODEV when writing to a cgroup.kill file descriptor opened before
// the cgroup directory was removed (kernfs deactivation).
func TestVerifyKernelKernfsDeactivatedENODEV(t *testing.T) {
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

	// Open cgroup.kill before rmdir to observe kernfs deactivation (ENODEV).
	killFD, err := unix.Openat(dirFD, "cgroup.kill", unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("openat cgroup.kill: %v", err)
	}
	defer unix.Close(killFD)

	if err := os.Remove(childFull); err != nil {
		t.Fatalf("rmdir %s: %v", childFull, err)
	}

	if _, err := unix.Write(killFD, []byte("1")); !errors.Is(err, unix.ENODEV) {
		t.Fatalf("expected ENODEV writing deactivated cgroup.kill fd, got: %v", err)
	}
}

// TestVerifySystemdNestedSliceInodeStability verifies that the host systemd
// preserves the workload nested slice cgroup inode across an empty interval
// after a short-lived scope exits (as occurs for non-SharedPID setup containers).
func TestVerifySystemdNestedSliceInodeStability(t *testing.T) {
	requireKernelTest(t)

	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Skip("systemd-run not installed")
	}

	rootCG := createTestCgroupRoot(t)
	ctrlParent := path.Join(rootCG, "ctrl-parent")
	if err := os.Mkdir(filepath.Join(cgroupRoot, ctrlParent), 0o755); err != nil {
		t.Fatal(err)
	}

	parentSlice := fmt.Sprintf("sbrverify%d%d.slice", os.Getpid(), time.Now().UnixNano()%100000)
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

	bundle := t.TempDir()
	id := "sandbox-systemd-inode-verify"
	ctrlFile, err := PrepareControl(bundle, id, ctrlParent)
	if err != nil {
		t.Fatalf("PrepareControl: %v", err)
	}
	_ = ctrlFile.Close()
	t.Cleanup(func() {
		_, _ = Reclaim(context.Background(), bundle, id)
	})

	workPath, err := PrepareWorkload(bundle, id, parentPath, true)
	if err != nil {
		t.Fatalf("PrepareWorkload(systemd=true): %v", err)
	}
	childSlice := path.Base(workPath)
	t.Cleanup(func() {
		_ = stopSystemdSlice(context.Background(), childSlice)
	})

	var stBefore unix.Stat_t
	if err := unix.Stat(filepath.Join(cgroupRoot, workPath), &stBefore); err != nil {
		t.Fatalf("stat workload slice before scope: %v", err)
	}
	if out, err := exec.Command("systemd-run", "--scope", "--slice="+childSlice, "--", "/bin/true").CombinedOutput(); err != nil {
		t.Fatalf("run short-lived scope in %s: %v (%s)", childSlice, err, string(out))
	}
	time.Sleep(150 * time.Millisecond)

	var stAfter unix.Stat_t
	if err := unix.Stat(filepath.Join(cgroupRoot, workPath), &stAfter); err != nil {
		t.Fatalf("workload slice disappeared after empty scope exited: %v", err)
	}
	if stBefore.Ino != stAfter.Ino {
		t.Fatalf("workload slice inode changed across empty interval: %d -> %d", stBefore.Ino, stAfter.Ino)
	}
}
