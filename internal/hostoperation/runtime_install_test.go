// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

func runtimeAuthorityFixture(t *testing.T) (*Claim, *runtimeInstallAuthority, []hostruntime.InstallTarget) {
	t.Helper()
	root, request, key, now := fixture(t)
	c, err := acquireOnHost(context.Background(), root, request, key, now, fixtureMetadataClient())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	a, err := c.authorizeRuntimeInstall(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Executables []hostruntime.InstallTarget `json:"executables"`
	}
	if err := json.Unmarshal(hostruntime.CatalogJSON(), &catalog); err != nil {
		t.Fatal(err)
	}
	return c, a, catalog.Executables
}
func TestRuntimeInstallAuthorityRecordsOrderedBoundEffects(t *testing.T) {
	c, a, targets := runtimeAuthorityFixture(t)
	if a.Revalidate(context.Background()) == nil {
		t.Fatal("authority before intent")
	}
	if err := a.BeforeInstall(context.Background(), hostruntime.CatalogSHA256(), targets); err != nil {
		t.Fatal(err)
	}
	if _, err := c.root.Stat("runtime.install.intent.json"); err != nil {
		t.Fatal("missing durable intent")
	}
	if err := a.Revalidate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartStep(context.Background(), c.record.Request.Scripts[0], time.Now().UTC()); err == nil {
		t.Fatal("step overlapped runtime installation")
	}
	for i, target := range targets {
		r := hostruntime.InstallReceipt{Schema: "HostRuntimeInstalledV1", CatalogSHA256: hostruntime.CatalogSHA256(), Target: target, ObservedAt: time.Now().UTC()}
		if err := a.RecordInstalled(context.Background(), r); err != nil {
			t.Fatal(err)
		}
		if _, err := c.root.Stat(runtimeInstallReceiptName(i)); err != nil {
			t.Fatal("lost installed file evidence")
		}
	}
	if a.BeforeInstall(context.Background(), hostruntime.CatalogSHA256(), targets) == nil {
		t.Fatal("replayed intent")
	}
	if _, err := c.authorizeRuntimeInstall(context.Background()); err == nil {
		t.Fatal("second installer acquired claim")
	}
	if _, err := c.root.Stat("runtime.install.result.json"); !os.IsNotExist(err) {
		t.Fatal("receipts invented complete installation")
	}
}
func TestRuntimeInstallAuthorityRejectsWrongPlanOrExistingRecords(t *testing.T) {
	for _, fault := range []string{"digest", "path", "size", "missing", "duplicate", "directory", "existing result", "existing receipt", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			c, a, targets := runtimeAuthorityFixture(t)
			digest := hostruntime.CatalogSHA256()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "digest":
				digest = strings.Repeat("0", 64)
			case "path":
				targets[0].Path = "/usr/bin/foreign"
			case "size":
				targets[0].Size++
			case "missing":
				targets = targets[1:]
			case "duplicate":
				targets = append(targets, targets[0])
			case "directory":
				targets = append([]hostruntime.InstallTarget{{Path: "/etc", Directory: true}}, targets...)
			case "existing result":
				if err := c.root.WriteFile("runtime.install.result.json", []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "existing receipt":
				if err := c.root.WriteFile(runtimeInstallReceiptName(0), []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			}
			if a.BeforeInstall(ctx, digest, targets) == nil {
				t.Fatal("invalid installation admitted")
			}
			if _, err := c.root.Stat("runtime.install.intent.json"); !os.IsNotExist(err) {
				t.Fatal("refusal wrote intent")
			}
			if a.BeforeInstall(context.Background(), hostruntime.CatalogSHA256(), targets) == nil {
				t.Fatal("refused intent reused")
			}
		})
	}
}
func TestRuntimeInstallAuthorityPreservesReceiptAfterExpiry(t *testing.T) {
	c, a, targets := runtimeAuthorityFixture(t)
	if err := a.BeforeInstall(context.Background(), hostruntime.CatalogSHA256(), targets); err != nil {
		t.Fatal(err)
	}
	r := hostruntime.InstallReceipt{Schema: "HostRuntimeInstalledV1", CatalogSHA256: hostruntime.CatalogSHA256(), Target: targets[0], ObservedAt: time.Now().UTC()}
	wrong := r
	wrong.Target = targets[1]
	if a.RecordInstalled(context.Background(), wrong) == nil {
		t.Fatal("out-of-order receipt accepted")
	}
	c.record.Request.ExpiresAt = time.Now().Add(-time.Second)
	if a.Revalidate(context.Background()) == nil {
		t.Fatal("expired approval authorizes installation")
	}
	if err := a.RecordInstalled(context.Background(), r); err != nil {
		t.Fatal("lost known effect after expiry", err)
	}
	if a.RecordInstalled(context.Background(), r) == nil {
		t.Fatal("duplicate receipt accepted")
	}
}
