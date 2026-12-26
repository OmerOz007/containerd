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

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	runcC "github.com/containerd/go-runc"
	"github.com/containerd/log"
	"golang.org/x/sys/unix"

	"github.com/containerd/containerd/v2/cmd/containerd-shim-runc-v2/process"
	"github.com/containerd/containerd/v2/cmd/containerd-shim-runc-v2/runc"
	"github.com/containerd/containerd/v2/cmd/containerd-shim-sandboxed-runc-v2/sandbox"
	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/shim"
)

// privateMountReadyFDFlag is an internal argv sentinel passed only by
// manager.Start when launching a shim child with CLONE_NEWNS + CLONE_INTO_CGROUP.
// It is consumed from os.Args before shim.RunShim parses flags.
const privateMountReadyFDFlag = "-private-mount-ready-fd="

// consumePrivateMountReadyFD extracts and removes privateMountReadyFDFlag from
// args so pkg/shim never sees it.
func consumePrivateMountReadyFD(args []string) (filtered []string, fd int, found bool, err error) {
	filtered = make([]string, 0, len(args))
	for _, a := range args {
		if val, ok := strings.CutPrefix(a, privateMountReadyFDFlag); ok {
			if found {
				return nil, -1, false, errors.New("duplicate private mount readiness flag")
			}
			n, convErr := strconv.Atoi(val)
			if convErr != nil || n < 3 {
				return nil, -1, false, fmt.Errorf("invalid private mount readiness fd %q", val)
			}
			fd = n
			found = true
			continue
		}
		filtered = append(filtered, a)
	}
	return filtered, fd, found, nil
}

// bootstrapPrivateMounts sets up the shim's private mount boundaries when
// launched with privateMountReadyFDFlag, then signals manager.Start on that pipe.
func bootstrapPrivateMounts(args []string) ([]string, error) {
	filtered, fd, found, err := consumePrivateMountReadyFD(args)
	if err != nil {
		return args, err
	}
	if !found {
		return filtered, nil
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return filtered, fmt.Errorf("stat private mount readiness fd %d: %w", fd, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return filtered, fmt.Errorf("private mount readiness fd %d is not a pipe", fd)
	}
	readyFile := os.NewFile(uintptr(fd), "shim-ready")
	defer readyFile.Close()

	cwd, setupErr := os.Getwd()
	if setupErr == nil {
		setupErr = sandbox.SetupPrivateMounts(cwd)
	}
	if setupErr != nil {
		_, _ = fmt.Fprintf(readyFile, "ERR:%s", setupErr.Error())
	} else {
		_, _ = io.WriteString(readyFile, "OK\n")
	}
	return filtered, setupErr
}

func waitReclaimReady(ctx context.Context, r *os.File) error {
	type result struct {
		data []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, 4096))
		ch <- result{data: data, err: err}
	}()

	select {
	case <-ctx.Done():
		_ = r.Close()
		<-ch
		return ctx.Err()
	case res := <-ch:
		if res.err != nil {
			return fmt.Errorf("read shim private mount readiness: %w", res.err)
		}
		msg := string(res.data)
		if msg == "OK\n" {
			return nil
		}
		if detail, ok := strings.CutPrefix(msg, "ERR:"); ok {
			return fmt.Errorf("shim private mount setup failed: %s", strings.TrimSpace(detail))
		}
		return errors.New("shim exited before completing private mount setup")
	}
}

func stopManagedTask(ctx context.Context, bundle string) shim.StopStatus {
	fallbackExitedAt := time.Now()
	if err := mount.UnmountRecursive(filepath.Join(bundle, "rootfs"), 0); err != nil {
		log.G(ctx).WithError(err).Warn("failed to cleanup rootfs mount")
	}

	exitEvent, exitErr := runc.ReadExitStatus(bundle)
	if exitErr == nil {
		return shim.StopStatus{
			ExitedAt:   exitEvent.Timestamp,
			ExitStatus: exitEvent.Status,
			Pid:        exitEvent.Pid,
		}
	}
	if !errors.Is(exitErr, os.ErrNotExist) {
		log.G(ctx).WithError(exitErr).Warn("failed to read recorded exit status")
	}

	pid, pidErr := runcC.ReadPidFile(filepath.Join(bundle, process.InitPidFile))
	if pidErr != nil {
		log.G(ctx).WithError(pidErr).Warn("failed to read init pid file")
		pid = 0
	}
	return shim.StopStatus{
		ExitedAt:   fallbackExitedAt,
		ExitStatus: 128 + int(unix.SIGKILL),
		Pid:        pid,
	}
}
