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
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	cgroupsv2 "github.com/containerd/cgroups/v3/cgroup2"
	"github.com/moby/sys/mountinfo"
	"github.com/moby/sys/user"
	"golang.org/x/sys/unix"
)

type hostMode int

const (
	hostUnsupported hostMode = iota
	hostRootful
	hostDelegatedRootless
)

type delegationState struct {
	selfCgroup    string
	checkParent   func(cgPath string, allowMissing bool) (bool, error)
	isDomain      func(cgPath string) bool
	writableProcs func(cgPath string) bool
}

func currentHostMode() hostMode {
	if os.Geteuid() != 0 || checkEnvironment() != nil {
		return hostUnsupported
	}
	uidMap, err := user.CurrentProcessUIDMap()
	if err != nil {
		return hostUnsupported
	}
	return classifyHostUIDMap(uidMap)
}

func classifyHostUIDMap(uidMap []user.IDMap) hostMode {
	for _, m := range uidMap {
		if m.ID == 0 && m.Count > 0 {
			if m.ParentID == 0 {
				return hostRootful
			}
			return hostDelegatedRootless
		}
	}
	return hostUnsupported
}

func probeDelegationState() (*delegationState, bool) {
	if !hasEffectiveCapSysAdmin() {
		return nil, false
	}
	mounts, err := mountinfo.GetMounts(nil)
	if err != nil || !isAlignedCgroup2Mount(FindContainingMount(cgroupRoot, mounts)) {
		return nil, false
	}
	selfCg, err := cgroupsv2.PidGroupPath(os.Getpid())
	if err != nil || !isValidNamespaceCgroupPath(selfCg) {
		return nil, false
	}
	if !procsContainsPID(filepath.Join(cgroupRoot, selfCg, "cgroup.procs"), strconv.Itoa(os.Getpid())) {
		return nil, false
	}
	return &delegationState{
		selfCgroup:  selfCg,
		checkParent: checkParentEligible,
		isDomain: func(cgPath string) bool {
			b, err := os.ReadFile(filepath.Join(cgroupRoot, cgPath, "cgroup.type"))
			return err == nil && strings.TrimSpace(string(b)) == "domain"
		},
		writableProcs: func(cgPath string) bool {
			return unix.Access(filepath.Join(cgroupRoot, cgPath, "cgroup.procs"), unix.W_OK) == nil
		},
	}, true
}

func hasEffectiveCapSysAdmin() bool {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return false
	}
	const bit = uint32(1) << (unix.CAP_SYS_ADMIN % 32)
	return data[unix.CAP_SYS_ADMIN/32].Effective&bit != 0
}

func isAlignedCgroup2Mount(m *mountinfo.Info) bool {
	return m != nil && m.Mountpoint == cgroupRoot && m.FSType == "cgroup2" && m.Root == "/"
}

func isValidNamespaceCgroupPath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\x00') {
		return false
	}
	if p == "/.." || strings.HasPrefix(p, "/../") {
		return false
	}
	return path.Clean(p) == p
}

func procsContainsPID(procsPath, pidStr string) bool {
	f, err := os.Open(procsPath)
	if err != nil {
		return false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) == pidStr {
			return true
		}
	}
	return false
}

func lowestCommonAncestor(a, b string) string {
	for cur := a; ; cur = path.Dir(cur) {
		if cur == "/" || cgroupContains(cur, b) {
			return cur
		}
	}
}
