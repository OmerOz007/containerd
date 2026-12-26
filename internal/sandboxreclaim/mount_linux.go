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
	"strings"

	"github.com/moby/sys/mountinfo"
)

// FindContainingMount returns the topmost mount entry in mounts whose
// mountpoint is the longest prefix of path.
func FindContainingMount(path string, mounts []*mountinfo.Info) *mountinfo.Info {
	var best *mountinfo.Info
	for _, m := range mounts {
		mp := m.Mountpoint
		if mp == "/" || path == mp || strings.HasPrefix(path, mp+"/") {
			if best == nil || len(mp) >= len(best.Mountpoint) {
				best = m
			}
		}
	}
	return best
}

// IsSharedMount reports whether m participates in a shared peer group.
func IsSharedMount(m *mountinfo.Info) bool {
	for _, field := range strings.Fields(m.Optional) {
		if strings.HasPrefix(field, "shared:") {
			return true
		}
	}
	return false
}
