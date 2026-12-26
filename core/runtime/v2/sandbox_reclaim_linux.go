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

import (
	"context"
	"fmt"

	"github.com/containerd/containerd/v2/internal/sandboxreclaim"
	"github.com/containerd/containerd/v2/pkg/identifiers"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/timeout"
)

var (
	sandboxReclaimFn         = sandboxreclaim.Reclaim
	sandboxReclaimIfFencedFn = sandboxreclaim.ReclaimIfFenced
)

func isManagedTaskBundle(bundlePath string) (bool, error) {
	return sandboxreclaim.IsManagedTask(bundlePath)
}

func markManagedTaskBundle(sandboxBundlePath, taskBundlePath string) error {
	hasState, err := sandboxreclaim.HasState(sandboxBundlePath)
	if err != nil {
		return err
	}
	if !hasState {
		return nil
	}
	return sandboxreclaim.MarkTask(taskBundlePath)
}

func reclaimManagedSandbox(ctx context.Context, b *Bundle, id string) (bool, error) {
	return reclaimManagedSandboxWith(ctx, b, id, sandboxReclaimFn)
}

func reclaimManagedSandboxWith(ctx context.Context, b *Bundle, id string, fn func(context.Context, string, string) (bool, error)) (bool, error) {
	if b == nil || b.Path == "" {
		return false, nil
	}
	managed, err := fn(ctx, b.Path, id)
	if err != nil {
		b.reclaimState.Store(reclaimFailed)
		return managed, err
	}
	b.reclaimState.Store(reclaimSucceeded)
	return managed, nil
}

// ensureManagedSandboxReclaimed prevents deleting a managed sandbox bundle
// (or one with preparation in flight) until its cgroups have been reclaimed,
// preserving the bundle and marker on failure so a later retry or restart can
// finish cleanup.
func ensureManagedSandboxReclaimed(b *Bundle) error {
	if b == nil || b.Path == "" {
		return nil
	}
	switch b.reclaimState.Load() {
	case reclaimSucceeded:
		return nil
	case reclaimFailed:
		return fmt.Errorf("sandbox reclaim failed for %s; preserving bundle", b.ID)
	}
	ctx, cancel := timeout.WithContext(context.Background(), cleanupTimeout)
	defer cancel()
	_, err := reclaimManagedSandbox(ctx, b, b.ID)
	return err
}

// hasPreservedManagedState reports whether bundlePath holds preserved managed
// sandbox state whose working directory must not be swept as an orphan.
func hasPreservedManagedState(bundlePath string) bool {
	hasState, err := sandboxreclaim.HasState(bundlePath)
	if err != nil {
		return true
	}
	return hasState
}

// CleanupPreservedSandbox retries reclaim and post-reclaim cleanup only for a
// previously fenced (or invalid-marker) managed sandbox bundle preserved in
// stateDir. Unfenced valid starts and live registered shims are left untouched.
func (m *ShimManager) CleanupPreservedSandbox(ctx context.Context, stateDir, id string) (bool, error) {
	if m == nil || stateDir == "" {
		return false, nil
	}
	if err := identifiers.Validate(id); err != nil {
		return false, nil
	}
	ns, err := namespaces.NamespaceRequired(ctx)
	if err != nil {
		return false, nil
	}
	if err := identifiers.Validate(ns); err != nil {
		return false, nil
	}
	if m.shims != nil {
		if _, err := m.shims.Get(ctx, id); err == nil {
			return false, nil
		}
	}

	bundle, err := LoadBundle(ctx, stateDir, id)
	if err != nil {
		return false, nil
	}

	rctx, rcancel := timeout.WithContext(ctx, cleanupTimeout)
	managed, rerr := reclaimManagedSandboxWith(rctx, bundle, id, sandboxReclaimIfFencedFn)
	rcancel()
	if rerr != nil {
		return true, rerr
	}
	if !managed {
		return false, nil
	}

	runtimeName := readShimBinaryPath(ctx, bundle.Path)
	if runtimeName == "" {
		runtimeName = m.metadataRuntimeName(ctx, id)
	}
	if runtimeName != "" {
		runtimeName = m.resolveLoadRuntime(ctx, id, runtimeName)
		binaryCall := m.newShimBinary(bundle, runtimeName)
		dctx, dcancel := timeout.WithContext(ctx, cleanupTimeout)
		_, derr := binaryCall.Delete(dctx)
		dcancel()
		if derr != nil {
			bundle.reclaimState.Store(reclaimFailed)
			return true, derr
		}
		return true, nil
	}

	if err := bundle.Delete(); err != nil {
		return true, err
	}
	return true, nil
}

// ReconcileStoppedManagedSandbox waits for an in-flight disconnect cleanup on a
// managed sandbox shim after StopSandbox failed with Unavailable/closed, then
// retries any preserved fenced bundle so Stop never falsely reports success.
func (m *ShimManager) ReconcileStoppedManagedSandbox(ctx context.Context, s ShimInstance, stateDir string, stopErr error) error {
	if m == nil || s == nil {
		return nil
	}
	hasState, err := sandboxreclaim.HasState(s.Bundle())
	if err != nil {
		return fmt.Errorf("check sandbox reclaim state %s: %w", s.ID(), err)
	}
	if !hasState {
		return nil
	}
	if c, ok := s.Client().(onCloseWaiter); ok {
		wctx, cancel := timeout.WithContext(ctx, cleanupTimeout)
		werr := c.UserOnCloseWait(wctx)
		cancel()
		if werr != nil {
			return fmt.Errorf("waiting for disconnected sandbox %s cleanup: %w", s.ID(), werr)
		}
		if _, err := m.CleanupPreservedSandbox(ctx, stateDir, s.ID()); err != nil {
			return err
		}
		return nil
	}
	return stopErr
}
