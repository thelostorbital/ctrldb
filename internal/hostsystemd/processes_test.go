// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

type processProof struct{ closed, fail bool }

func (p *processProof) Close() { p.closed = true }
func (p *processProof) Revalidate(ctx context.Context) error {
	if p.closed || p.fail {
		return errors.New("process drift")
	}
	return ctx.Err()
}
func TestRunningProcessesBindExactServicesAndClosePartialObservations(t *testing.T) {
	for _, fault := range []string{"", "first process", "second process", "restart", "previous process drift"} {
		t.Run(fault, func(t *testing.T) {
			l, b, j := startupFixture(t)
			r, err := l.StartUnits(context.Background(), j)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			var proofs []*processProof
			result, err := r.observeProcesses(context.Background(), func(_ context.Context, pid uint32, binary string, args []string, cgroup string) (processObservation, error) {
				index := len(proofs)
				receipt := r.Receipts()[index]
				wantBinary := "/usr/bin/containerd"
				wantArg := "--config=" + l.files.StackDirectory() + "/engine/containerd.toml"
				if index == 1 {
					wantBinary = "/usr/bin/dockerd"
					wantArg = "--config-file=" + l.files.StackDirectory() + "/engine/daemon.json"
				}
				wantArgs := []string{wantBinary, wantArg}
				if index == 1 {
					wantArgs = append(wantArgs, "--containerd-plugins-namespace="+filepath.Base(l.files.StackDirectory())+"-plugins")
				}
				if pid != receipt.MainPID || binary != wantBinary || !slices.Equal(args, wantArgs) || cgroup != "/system.slice/"+receipt.Unit {
					t.Fatal("process observation not bound to sealed service")
				}
				p := &processProof{}
				proofs = append(proofs, p)
				if fault == "first process" || (fault == "second process" && index == 1) {
					return p, errors.New("observation failed")
				}
				if fault == "restart" {
					b.mu.Lock()
					b.startup.running[receipt.Unit]++
					b.mu.Unlock()
				}
				if fault == "previous process drift" && index == 1 {
					proofs[0].fail = true
				}
				return p, nil
			})
			if fault == "" {
				if err != nil || result == nil || len(proofs) != 2 {
					t.Fatal("valid process observations rejected", err)
				}
				for _, p := range proofs {
					if p.closed {
						t.Fatal("valid observation prematurely closed")
					}
				}
				result.Close()
			} else if err == nil || result != nil {
				t.Fatal("invalid process observations accepted")
			}
			for _, p := range proofs {
				if !p.closed {
					t.Fatal("partial process observation leaked")
				}
			}
		})
	}
}
