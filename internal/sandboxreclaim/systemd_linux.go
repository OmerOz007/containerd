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
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/containerd/errdefs"
	systemdDbus "github.com/coreos/go-systemd/v22/dbus"
)

const (
	systemdUnitMaxLen = 255
	systemdOpTimeout  = 10 * time.Second
)

// validateSystemdSliceParent validates that podParent is a canonical expanded
// systemd slice path (e.g. "/kubepods.slice/kubepods-burstable.slice") and
// returns its base slice unit name.
func validateSystemdSliceParent(podParent string) (string, error) {
	if err := verifyParentPath(podParent); err != nil {
		return "", err
	}
	base := path.Base(podParent)
	if !strings.HasSuffix(base, ".slice") || base == ".slice" {
		return "", fmt.Errorf("systemd cgroup driver requires a .slice parent path, got %q: %w", podParent, errdefs.ErrInvalidArgument)
	}
	expanded, err := expandSlicePath(base)
	if err != nil {
		return "", fmt.Errorf("invalid systemd slice parent %q: %w", podParent, err)
	}
	if expanded != podParent {
		return "", fmt.Errorf("systemd slice parent %q is not canonical (expected %q): %w", podParent, expanded, errdefs.ErrInvalidArgument)
	}
	return base, nil
}

// expandSlicePath expands a systemd slice unit name (e.g. "a-b-c.slice") into
// its canonical cgroup v2 path ("/a.slice/a-b.slice/a-b-c.slice").
func expandSlicePath(slice string) (string, error) {
	if !strings.HasSuffix(slice, ".slice") || slice == ".slice" {
		return "", fmt.Errorf("invalid slice name %q: %w", slice, errdefs.ErrInvalidArgument)
	}
	if strings.ContainsAny(slice, "/\\\x00") {
		return "", fmt.Errorf("invalid characters in slice name %q: %w", slice, errdefs.ErrInvalidArgument)
	}
	prefix := strings.TrimSuffix(slice, ".slice")
	parts := strings.Split(prefix, "-")
	var b strings.Builder
	for i, part := range parts {
		if part == "" {
			return "", fmt.Errorf("empty component in slice name %q: %w", slice, errdefs.ErrInvalidArgument)
		}
		b.WriteByte('/')
		b.WriteString(strings.Join(parts[:i+1], "-"))
		b.WriteString(".slice")
	}
	return b.String(), nil
}

// workloadSliceName derives the nested systemd slice unit name for id under
// the validated canonical parent slice path.
func workloadSliceName(podParent, id string) (string, error) {
	base, err := validateSystemdSliceParent(podParent)
	if err != nil {
		return "", err
	}
	prefix := strings.TrimSuffix(base, ".slice")
	unit := prefix + "-sbr" + idHash(id) + ".slice"
	if len(unit) > systemdUnitMaxLen {
		return "", fmt.Errorf("derived systemd slice name %q exceeds %d bytes: %w", unit, systemdUnitMaxLen, errdefs.ErrInvalidArgument)
	}
	return unit, nil
}

func startSystemdSlice(ctx context.Context, unit string) error {
	opCtx, cancel := withBoundedTimeout(ctx, systemdOpTimeout)
	defer cancel()

	conn, err := systemdDbus.NewWithContext(opCtx)
	if err != nil {
		return fmt.Errorf("connect to systemd dbus: %w", err)
	}
	defer conn.Close()

	ch := make(chan string, 1)
	if _, err := conn.StartUnitContext(opCtx, unit, "replace", ch); err != nil {
		return fmt.Errorf("start systemd slice %q: %w", unit, err)
	}
	select {
	case res := <-ch:
		if res != "done" {
			return fmt.Errorf("start systemd slice %q finished with status %q", unit, res)
		}
		return nil
	case <-opCtx.Done():
		return fmt.Errorf("waiting for systemd slice %q to start: %w", unit, opCtx.Err())
	}
}

func stopSystemdSlice(ctx context.Context, unit string) error {
	opCtx, cancel := withBoundedTimeout(ctx, systemdOpTimeout)
	defer cancel()

	conn, err := systemdDbus.NewWithContext(opCtx)
	if err != nil {
		return fmt.Errorf("connect to systemd dbus: %w", err)
	}
	defer conn.Close()

	ch := make(chan string, 1)
	if _, err := conn.StopUnitContext(opCtx, unit, "replace", ch); err != nil {
		return fmt.Errorf("stop systemd slice %q: %w", unit, err)
	}
	select {
	case res := <-ch:
		if res != "done" {
			return fmt.Errorf("stop systemd slice %q finished with status %q", unit, res)
		}
		return nil
	case <-opCtx.Done():
		return fmt.Errorf("waiting for systemd slice %q to stop: %w", unit, opCtx.Err())
	}
}
