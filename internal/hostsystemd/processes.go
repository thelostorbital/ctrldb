// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

// RunningProcesses joins service invocation evidence with original proc
// descriptors and pinned executable bytes. It does not prove socket-directory
// custody or authorize mutations; host operation ownership is still required.
type RunningProcesses struct {
	running   *RunningUnits
	runtime   *hostruntime.Installation
	processes []processObservation
}
type processObservation interface {
	Revalidate(context.Context) error
	Close()
}

func (r *RunningUnits) ObserveProcesses(ctx context.Context, installed *hostruntime.Installation) (*RunningProcesses, error) {
	if installed == nil || r == nil || r.loaded == nil || installed.SHA256() != r.loaded.files.RuntimeSHA256() || installed.Revalidate(ctx) != nil {
		return nil, errManager
	}
	result, err := r.observeProcesses(ctx, func(ctx context.Context, pid uint32, binary string, args []string, cgroup string) (processObservation, error) {
		return installed.ObserveProcess(ctx, pid, binary, args, cgroup)
	})
	if err != nil {
		return nil, err
	}
	result.runtime = installed
	if result.Revalidate(ctx) != nil {
		result.Close()
		return nil, errManager
	}
	return result, nil
}
func (r *RunningUnits) observeProcesses(ctx context.Context, observe func(context.Context, uint32, string, []string, string) (processObservation, error)) (*RunningProcesses, error) {
	if observe == nil || r.Revalidate(ctx) != nil {
		return nil, errManager
	}
	result := &RunningProcesses{running: r}
	good := false
	defer func() {
		if !good {
			result.Close()
		}
	}()
	for _, receipt := range r.receipts {
		var expected execCommand
		for _, p := range definitionProperties(r.loaded.files, receipt.Unit, r.loaded.directory) {
			if p.Name == "ExecStartEx" {
				expected = p.Value.([]execCommand)[0]
			}
		}
		observation, err := observe(ctx, receipt.MainPID, expected.Path, expected.Args, "/system.slice/"+receipt.Unit)
		if observation != nil {
			result.processes = append(result.processes, observation)
		}
		if err != nil || observation == nil || observation.Revalidate(ctx) != nil || r.Revalidate(ctx) != nil {
			return nil, errManager
		}
	}
	for _, p := range result.processes {
		if p.Revalidate(ctx) != nil {
			return nil, errManager
		}
	}
	if r.Revalidate(ctx) != nil {
		return nil, errManager
	}
	good = true
	return result, nil
}
func (r *RunningProcesses) Close() {
	if r == nil {
		return
	}
	for _, p := range r.processes {
		p.Close()
	}
}
func (r *RunningProcesses) Revalidate(ctx context.Context) error {
	if r == nil || r.runtime == nil || len(r.processes) != 2 || r.running.Revalidate(ctx) != nil || r.runtime.Revalidate(ctx) != nil {
		return errManager
	}
	for _, p := range r.processes {
		if p.Revalidate(ctx) != nil {
			return errManager
		}
	}
	return r.running.Revalidate(ctx)
}
func (r *RunningProcesses) OpenEngine(ctx context.Context) (*hostdocker.Client, error) {
	if r.Revalidate(ctx) != nil {
		return nil, errManager
	}
	client, err := r.running.OpenEngine(ctx)
	if err != nil {
		return nil, errManager
	}
	if r.Revalidate(ctx) != nil {
		client.Close()
		return nil, errManager
	}
	return client, nil
}
