// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runtimeTransferFixture(t *testing.T) (*os.Root, []executable, []byte) {
	t.Helper()
	source, files := runtimeFixture(t)
	var data []byte
	for _, file := range files {
		raw, err := source.ReadFile(strings.TrimPrefix(file.Path, "/"))
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, raw...)
	}
	return source, files, data
}
func TestRuntimeTransferWritesOnlyExactCatalogBytes(t *testing.T) {
	_, files, data := runtimeTransferFixture(t)
	target := runtimeDestination(t)
	a := &installTestAuthority{}
	got, err := receive(context.Background(), target, bytes.NewReader(data), files, strings.Repeat("a", 64), uint32(os.Geteuid()), uint32(os.Getegid()), a)
	if err != nil {
		t.Fatal(err)
	}
	if got.Revalidate(context.Background()) != nil {
		t.Fatal("staged tree verification")
	}
	for _, receipt := range a.receipts {
		if receipt.Schema != "HostRuntimeStagedV1" {
			t.Fatal("staging claimed installation")
		}
	}
	replay := &installTestAuthority{}
	if _, err := receive(context.Background(), target, bytes.NewReader(data), files, strings.Repeat("a", 64), uint32(os.Geteuid()), uint32(os.Getegid()), replay); err == nil || replay.started {
		t.Fatal("staging replay")
	}
}
func TestRuntimeTransferRefusesPartialOrUnapprovedInput(t *testing.T) {
	for _, fault := range []string{"hash", "short", "extra", "occupied", "intent", "canceled", "revoked", "record", "foreign-directory"} {
		t.Run(fault, func(t *testing.T) {
			_, files, data := runtimeTransferFixture(t)
			target := runtimeDestination(t)
			a := &installTestAuthority{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "hash":
				data[0] ^= 1
			case "short":
				data = data[:len(data)-1]
			case "extra":
				data = append(data, 'x')
			case "occupied":
				if target.WriteFile("keep", []byte("foreign"), 0600) != nil {
					t.Fatal("fixture")
				}
			case "intent":
				a.before = func() error { return errors.New("refused") }
			case "canceled":
				cancel()
			case "revoked":
				a.check = func() error { return errors.New("lost") }
			case "record":
				a.record = func() error { return errors.New("journal lost") }
			case "foreign-directory":
				a.before = func() error { return os.Symlink(t.TempDir(), filepath.Join(target.Name(), "usr")) }
			}
			if _, err := receive(ctx, target, bytes.NewReader(data), files, strings.Repeat("a", 64), uint32(os.Geteuid()), uint32(os.Getegid()), a); err == nil {
				t.Fatal("invalid transfer accepted")
			}
			if fault == "hash" {
				info, err := target.Lstat("usr/bin/containerd")
				if err != nil || info.Mode().Perm() != 0600 {
					t.Fatal("bad bytes became executable")
				}
			}
			if fault == "occupied" {
				raw, err := target.ReadFile("keep")
				if err != nil || string(raw) != "foreign" || a.started {
					t.Fatal("foreign tree changed")
				}
			}
			if fault == "intent" || fault == "canceled" || fault == "revoked" {
				f, err := target.Open(".")
				if err != nil {
					t.Fatal(err)
				}
				names, _ := f.Readdirnames(-1)
				_ = f.Close()
				if len(names) != 0 {
					t.Fatal("unapproved writes")
				}
			}
		})
	}
}
func TestRuntimePayloadUsesReviewedTreeAndRefusesDrift(t *testing.T) {
	source, files, data := runtimeTransferFixture(t)
	checked := inspectFixture(t, source, files)
	p := &Payload{source: checked, size: int64(len(data))}
	var out bytes.Buffer
	if p.WriteTo(context.Background(), &out) != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatal("payload stream")
	}
	if source.Chmod("usr/bin/containerd", 0777) != nil {
		t.Fatal("fixture")
	}
	if p.WriteTo(context.Background(), io.Discard) == nil {
		t.Fatal("changed source accepted")
	}
	p.Close()
	if p.WriteTo(context.Background(), io.Discard) == nil {
		t.Fatal("closed payload accepted")
	}
	if _, err := ReviewPayload(context.Background(), source.Name()); err == nil {
		t.Fatal("synthetic bytes accepted by production catalog")
	}
	for _, stack := range []string{"relative", "/tmp/ctrldb-example", "/opt/../opt/ctrldb-example"} {
		if _, err := SourceDirectory(stack); err == nil {
			t.Fatal("invalid source scope")
		}
	}
	if dir, err := SourceDirectory("/opt/ctrldb-example"); err != nil || dir != "/opt/ctrldb-example/.runtime-"+CatalogSHA256() {
		t.Fatal("unbound runtime source")
	}
}
