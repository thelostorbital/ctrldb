// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func engineFixture(t *testing.T) (*Claim, host.EngineFiles, time.Time) {
	t.Helper()
	root, request, key, now := fixture(t)
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	request.EngineSHA256 = files.SHA256()
	return acquire(t, root, request, key, now), files, now
}

func TestEngineStagesApprovedFilesWithDurableUnactivatedReceipt(t *testing.T) {
	c, files, now := engineFixture(t)
	staged, err := c.stageEngine(context.Background(), files, now, os.Geteuid(), os.Getegid())
	if err != nil {
		t.Fatal(err)
	}
	defer staged.Close()
	if err := staged.Verify(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"engine/daemon.json", "engine/" + files.UnitName(), "engine/containerd.toml", "engine/" + files.ContainerdUnitName()} {
		info, err := c.root.Lstat(name)
		if err != nil || info.Mode().Perm() != 0400 || !info.Mode().IsRegular() {
			t.Fatal("unprotected engine configuration")
		}
	}
	var receipt struct {
		Schema    string `json:"schema"`
		Engine    string `json:"engineSHA256"`
		Activated bool   `json:"activated"`
	}
	data, err := c.root.ReadFile("engine.result.json")
	if err != nil || json.Unmarshal(data, &receipt) != nil || receipt.Schema != "HostEngineReceiptV1" || receipt.Engine != files.SHA256() || receipt.Activated {
		t.Fatal("missing or overstated engine receipt")
	}
	if _, err := c.stageEngine(context.Background(), files, now, os.Geteuid(), os.Getegid()); err == nil {
		t.Fatal("replayed engine configuration installation")
	}
	copy := *staged
	copy.Close()
	if staged.Verify(context.Background(), now) == nil {
		t.Fatal("copied handle did not invalidate verification")
	}
	if _, err := c.root.Stat("engine/daemon.json"); err != nil {
		t.Fatal("close deleted configuration evidence")
	}
}

func TestEngineRefusalDoesNotCreateConfiguration(t *testing.T) {
	for _, mode := range []string{"digest", "expired", "canceled", "active", "zero", "release"} {
		t.Run(mode, func(t *testing.T) {
			c, files, now := engineFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "digest":
				layout, _ := hostlayout.New("/opt/ctrldb-other", "/srv/example-data")
				files, _ = host.RenderEngine(layout)
			case "expired":
				now = now.Add(time.Hour)
			case "canceled":
				cancel()
			case "active":
				if _, err := c.StartStep(ctx, c.record.Request.Scripts[0], now); err != nil {
					t.Fatal(err)
				}
			case "zero":
				files = host.EngineFiles{}
			case "release":
				if err := c.root.Remove("bin"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := c.stageEngine(ctx, files, now, os.Geteuid(), os.Getegid()); err == nil {
				t.Fatal("unsafe engine staging admitted")
			}
			for _, name := range []string{"engine", "engine.intent.json"} {
				if _, err := c.root.Lstat(name); !os.IsNotExist(err) {
					t.Fatal("refusal created configuration or intent")
				}
			}
		})
	}
}

func TestEngineExistingDirectoryPreservedAndIntentFencesRetry(t *testing.T) {
	c, files, now := engineFixture(t)
	if err := c.root.Mkdir("engine", 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.root.WriteFile("engine/existing", []byte("synthetic-existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.stageEngine(context.Background(), files, now, os.Geteuid(), os.Getegid()); err == nil {
		t.Fatal("adopted existing engine directory")
	}
	data, err := c.root.ReadFile("engine/existing")
	if err != nil || string(data) != "synthetic-existing" {
		t.Fatal("changed existing content")
	}
	if _, err := c.root.Stat("engine.intent.json"); err != nil {
		t.Fatal("missing dispatch intent")
	}
	if _, err := c.root.Stat("engine.result.json"); !os.IsNotExist(err) {
		t.Fatal("invented successful staging")
	}
	if _, err := c.stageEngine(context.Background(), files, now, os.Geteuid(), os.Getegid()); err == nil {
		t.Fatal("retried blocked installation")
	}
}

func TestEngineVerificationRejectsDrift(t *testing.T) {
	for _, mode := range []string{"contents", "permissions", "replacement", "directory", "release"} {
		t.Run(mode, func(t *testing.T) {
			c, files, now := engineFixture(t)
			s, err := c.stageEngine(context.Background(), files, now, os.Geteuid(), os.Getegid())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			switch mode {
			case "contents":
				if err := c.root.Chmod("engine/daemon.json", 0600); err != nil {
					t.Fatal(err)
				}
				if err := c.root.WriteFile("engine/daemon.json", []byte(strings.Repeat("x", len(files.DaemonJSON()))), 0600); err != nil {
					t.Fatal(err)
				}
				if err := c.root.Chmod("engine/daemon.json", 0400); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := c.root.Chmod("engine/daemon.json", 0644); err != nil {
					t.Fatal(err)
				}
			case "replacement":
				if err := c.root.Remove("engine/daemon.json"); err != nil {
					t.Fatal(err)
				}
				if err := c.root.WriteFile("engine/daemon.json", files.DaemonJSON(), 0400); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := c.root.Chmod("engine", 0755); err != nil {
					t.Fatal(err)
				}
			case "release":
				if err := c.root.Remove("bin"); err != nil {
					t.Fatal(err)
				}
			}
			if s.Verify(context.Background(), now) == nil {
				t.Fatal("changed engine or executable release accepted")
			}
		})
	}
}

func TestEngineProductionStagingRequiresSupportedRoot(t *testing.T) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" && os.Geteuid() == 0 {
		t.Skip("test verifies unsupported-host refusal")
	}
	c, files, now := engineFixture(t)
	if _, err := c.StageEngine(context.Background(), files, now); err == nil {
		t.Fatal("unsupported host staged root engine")
	}
	if _, err := c.root.Stat("engine.intent.json"); !os.IsNotExist(err) {
		t.Fatal("refusal created intent")
	}
}
