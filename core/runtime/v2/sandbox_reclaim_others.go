//go:build !linux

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

import "context"

func isManagedTaskBundle(bundlePath string) (bool, error) { return false, nil }

func markManagedTaskBundle(sandboxBundlePath, taskBundlePath string) error { return nil }

func reclaimManagedSandbox(ctx context.Context, b *Bundle, id string) (bool, error) {
	return false, nil
}

func ensureManagedSandboxReclaimed(b *Bundle) error { return nil }

func hasPreservedManagedState(bundlePath string) bool { return false }

func (m *ShimManager) CleanupPreservedSandbox(ctx context.Context, stateDir, id string) (bool, error) {
	return false, nil
}

func (m *ShimManager) ReconcileStoppedManagedSandbox(ctx context.Context, s ShimInstance, stateDir string, stopErr error) error {
	return nil
}
