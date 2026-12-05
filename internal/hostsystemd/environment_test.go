// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"strings"
	"testing"
)

func TestManagerEnvironmentPolicy(t *testing.T) {
	for _, entries := range [][]string{nil, {}, {"LANG=C.UTF-8"}, {"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=en_US.UTF-8", "LANGUAGE=en_US:en"}} {
		if !safeManagerEnvironment(entries) {
			t.Fatalf("supported environment rejected: %v", entries)
		}
	}
	for _, entry := range []string{"LD_PRELOAD=/foreign/library", "LD_LIBRARY_PATH=/foreign", "LD_AUDIT=/foreign", "GODEBUG=synthetic", "GOTRACEBACK=crash", "DOCKER_HOST=tcp://foreign.invalid", "CONTAINERD_ADDRESS=/foreign/socket", "HTTP_PROXY=http://foreign.invalid", "XDG_RUNTIME_DIR=/foreign", "SSL_CERT_FILE=/foreign", "NOTIFY_SOCKET=/foreign", "LOCPATH=/foreign", "LC_UNKNOWN=C", "LANG", "LANG=", "=C", "LANG=C\n", "LANG=../locale", "PATH=relative:/usr/bin", "PATH=/usr/bin::/bin", "PATH=/usr/../bin", "PATH=/usr/bin\n", "PATH="} {
		t.Run(strings.Split(entry, "=")[0], func(t *testing.T) {
			if safeManagerEnvironment([]string{entry}) {
				t.Fatal("unsafe environment accepted")
			}
		})
	}
	for _, entries := range [][]string{{"LANG=C", "LANG=C"}, {"LANG=C", "LANG=en_US.UTF-8"}, {"LANG=" + strings.Repeat("a", 129)}, make([]string, 33), {"PATH=/" + strings.Repeat("a", 4096)}} {
		if safeManagerEnvironment(entries) {
			t.Fatal("ambiguous or oversized environment accepted")
		}
	}
}
func TestEmptyNamespaceEnvironmentDrift(t *testing.T) {
	b := defaultBus(t)
	c := openFixture(t, b)
	files := fixtureFiles(t)
	n, err := c.DiscoverEmptyNamespace(context.Background(), files)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.environment = []string{"LD_PRELOAD=synthetic-sensitive-value"}
	b.mu.Unlock()
	if err := n.Revalidate(context.Background()); err == nil || strings.Contains(err.Error(), "synthetic-sensitive") {
		t.Fatal("empty namespace retained unsafe environment or leaked its value")
	}
	if _, err := c.DiscoverEmptyNamespace(context.Background(), files); err == nil {
		t.Fatal("fresh discovery admitted unsafe environment")
	}
}
func TestEnvironmentRejectionPreventsDiscoveryAndLoading(t *testing.T) {
	for _, fault := range []string{"unsafe", "duplicate", "wrong type", "denied"} {
		t.Run(fault, func(t *testing.T) {
			n, b, j := loadFixture(t)
			b.mu.Lock()
			switch fault {
			case "unsafe":
				b.environment = []string{"LD_PRELOAD=synthetic-sensitive-value"}
			case "duplicate":
				b.environment = []string{"LANG=C", "LANG=C"}
			case "wrong type":
				b.environmentWrongType = true
			case "denied":
				b.environmentDenied = true
			}
			b.mu.Unlock()
			if n.Revalidate(context.Background()) == nil {
				t.Fatal("unsafe manager retained namespace")
			}
			if _, err := n.loadInstalled(context.Background(), b.definitions.files, j, b.definitions.directory); err == nil || strings.Contains(err.Error(), "synthetic-sensitive") {
				t.Fatal("unsafe load admitted or leaked environment")
			}
			if j.before != 0 {
				t.Fatal("unsafe environment consumed mutation authority")
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			for _, method := range b.calls {
				if method == "LoadUnit" || method == "RefUnit" {
					t.Fatal("unsafe environment caused mutation")
				}
			}
		})
	}
}
func TestEnvironmentDriftBetweenUnitsPreservesFirstReceipt(t *testing.T) {
	n, b, j := loadFixture(t)
	j.recordHook = func() { b.mu.Lock(); b.environment = []string{"LD_LIBRARY_PATH=/foreign"}; b.mu.Unlock() }
	if _, err := n.loadInstalled(context.Background(), b.definitions.files, j, b.definitions.directory); err == nil {
		t.Fatal("continued after manager environment drift")
	}
	if len(j.receipts) != 1 || !j.receipts[0].SettingsVerified {
		t.Fatal("lost verified first-unit outcome")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.definitions.loaded[b.definitions.files.UnitName()] || b.definitions.refs[b.definitions.files.ContainerdUnitName()] != 1 {
		t.Fatal("unexpected manager mutation after drift")
	}
}
func TestLoadedDefinitionRevalidationIncludesGlobalEnvironment(t *testing.T) {
	n, b, j := loadFixture(t)
	loaded, err := n.loadInstalled(context.Background(), b.definitions.files, j, b.definitions.directory)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	b.mu.Lock()
	b.environment = []string{"HTTP_PROXY=http://foreign.invalid"}
	b.mu.Unlock()
	if loaded.Revalidate(context.Background()) == nil {
		t.Fatal("changed global environment retained loaded proof")
	}
}
