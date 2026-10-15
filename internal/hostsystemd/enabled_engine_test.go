// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostsystemd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestInspectEnabledEngineBindsCurrentProcessesWithoutMutation(t *testing.T) {
	for _, fault := range []string{"", "disabled", "wrong bytes", "missing link", "first process", "second process", "process drift", "runtime drift", "restart", "invocation drift", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			r, b, j := enableFixture(t)
			if _, _, err := r.EnableAtBoot(context.Background(), j); err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			files, directory := r.loaded.files, r.loaded.directory
			runtime := &processProof{}
			var proofs []*processProof
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			b.mu.Lock()
			b.calls = nil
			if fault == "disabled" {
				b.boot.enabled = false
			}
			b.mu.Unlock()
			if fault == "wrong bytes" {
				if err := os.Chmod(filepath.Join(directory, files.UnitName()), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(directory, files.UnitName()), []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "missing link" {
				if err := os.Remove(engineBootLink(directory, files.UnitName()).Path); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "canceled" {
				cancel()
			}
			e, err := r.loaded.namespace.client.inspectEnabledEngine(ctx, files, directory, runtime, func(_ context.Context, pid uint32, binary string, args []string, cgroup string) (processObservation, error) {
				index := len(proofs)
				unit := files.ContainerdUnitName()
				want := "/usr/bin/containerd"
				wantArgs := []string{want, "--config=" + files.StackDirectory() + "/engine/containerd.toml"}
				if index == 1 {
					unit = files.UnitName()
					want = "/usr/bin/dockerd"
					wantArgs = []string{want, "--config-file=" + files.StackDirectory() + "/engine/daemon.json", "--containerd-plugins-namespace=" + filepath.Base(files.StackDirectory()) + "-plugins"}
				}
				if pid != r.receipts[index].MainPID || binary != want || !slices.Equal(args, wantArgs) || cgroup != "/system.slice/"+unit {
					t.Fatal("process observation not bound to exact invocation")
				}
				p := &processProof{}
				proofs = append(proofs, p)
				if fault == "first process" || (fault == "second process" && index == 1) {
					return p, errors.New("failed")
				}
				if fault == "process drift" && index == 1 {
					proofs[0].fail = true
				}
				if fault == "runtime drift" {
					runtime.fail = true
				}
				b.mu.Lock()
				if fault == "restart" {
					b.startup.running[unit]++
				}
				if fault == "invocation drift" {
					b.startup.fault = "changed invocation"
				}
				b.mu.Unlock()
				return p, nil
			})
			if fault == "" {
				if err != nil || e == nil || len(proofs) != 2 || e.Revalidate(ctx) != nil {
					t.Fatal("valid current engine refused", err)
				}
				e.Close()
			} else if err == nil || e != nil {
				t.Fatal("invalid engine accepted")
			}
			for _, p := range proofs {
				if !p.closed {
					t.Fatal("process descriptor leaked")
				}
			}
			if runtime.closed {
				t.Fatal("caller-owned runtime closed")
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			for _, method := range b.calls {
				if !slices.Contains([]string{"GetNameOwner", "GetConnectionUnixUser", "GetConnectionUnixProcessID", "Get", "ListUnitFilesByPatterns", "GetUnit"}, method) {
					t.Error("observation made unexpected call", method)
				}
			}
		})
	}
}

func TestEnabledEngineRejectsDriftAndFencesObservation(t *testing.T) {
	for _, fault := range []string{"link replaced", "unit replaced", "process", "runtime", "PID", "invocation"} {
		t.Run(fault, func(t *testing.T) {
			r, b, j := enableFixture(t)
			if _, _, err := r.EnableAtBoot(context.Background(), j); err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			runtime := &processProof{}
			var proofs []*processProof
			e, err := r.loaded.namespace.client.inspectEnabledEngine(context.Background(), r.loaded.files, r.loaded.directory, runtime, func(context.Context, uint32, string, []string, string) (processObservation, error) {
				p := &processProof{}
				proofs = append(proofs, p)
				return p, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			link := engineBootLink(r.loaded.directory, r.loaded.files.UnitName())
			switch fault {
			case "link replaced":
				if err := os.Rename(link.Path, link.Path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(link.Source, link.Path); err != nil {
					t.Fatal(err)
				}
			case "unit replaced":
				if err := os.Rename(link.Source, link.Source+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(link.Source, r.loaded.files.ServiceUnit(), 0400); err != nil {
					t.Fatal(err)
				}
			case "process":
				proofs[0].fail = true
			case "runtime":
				runtime.fail = true
			case "PID":
				b.mu.Lock()
				b.startup.running[r.loaded.files.ContainerdUnitName()]++
				b.mu.Unlock()
			case "invocation":
				b.mu.Lock()
				b.startup.fault = "changed invocation"
				b.mu.Unlock()
			}
			if e.Revalidate(context.Background()) == nil {
				t.Fatal("drift accepted")
			}
			for _, p := range proofs {
				if !p.closed {
					t.Fatal("failure did not close descriptor")
				}
				p.fail = false
			}
			runtime.fail = false
			if e.Revalidate(context.Background()) == nil {
				t.Fatal("failed observation revived")
			}
		})
	}
}

func TestEnabledEngineConnectionBindsFreshObservedInvocation(t *testing.T) {
	for _, fault := range []string{"", "wrong peer", "restart", "process", "nil peer", "disconnect", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			r, b, j := enableFixture(t)
			if _, _, err := r.EnableAtBoot(context.Background(), j); err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			var proofs []*processProof
			e, err := r.loaded.namespace.client.inspectEnabledEngine(context.Background(), r.loaded.files, r.loaded.directory, &processProof{}, func(context.Context, uint32, string, []string, string) (processObservation, error) {
				p := &processProof{}
				proofs = append(proofs, p)
				return p, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			peer := &observedEnginePeer{pid: r.receipts[1].MainPID}
			err = e.connectEngine(ctx, func(_ context.Context, socket string, pid uint32) (enginePeer, error) {
				if socket != r.loaded.files.Socket() || pid != peer.pid {
					t.Fatal("wrong socket target")
				}
				switch fault {
				case "wrong peer":
					peer.pid++
				case "restart":
					b.mu.Lock()
					b.startup.running[r.loaded.files.UnitName()]++
					b.mu.Unlock()
				case "process":
					proofs[0].fail = true
				case "nil peer":
					return nil, nil
				case "disconnect":
					return peer, errors.New("failed")
				case "cancel":
					cancel()
				}
				return peer, nil
			})
			if fault == "" {
				if err != nil || peer.closed {
					t.Fatal("valid connection refused", err)
				}
			} else if err == nil || (!peer.closed && fault != "nil peer") {
				t.Fatal("failed connection accepted or leaked")
			}
		})
	}
}

func TestEnabledEngineZeroValueRefuses(t *testing.T) {
	for _, e := range []*EnabledEngine{nil, {}} {
		if e.Revalidate(context.Background()) == nil {
			t.Fatal("zero observation accepted")
		}
		if c, err := e.OpenEngine(context.Background()); err == nil || c != nil {
			t.Fatal("zero observation opened engine")
		}
		e.Close()
	}
}
