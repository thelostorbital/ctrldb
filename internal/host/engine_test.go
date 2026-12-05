// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

func TestEngineHasOnlyPrivateBackendAndIndependentState(t *testing.T) {
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	e, err := RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(e.DaemonJSON(), &config); err != nil {
		t.Fatal(err)
	}
	hosts, ok := config["hosts"].([]any)
	if !ok || len(hosts) != 1 || hosts[0] != "unix:///run/ctrldb-example-engine/engine.sock" || config["group"] != "root" {
		t.Fatal("backend socket exposed")
	}
	if config["data-root"] != "/var/lib/ctrldb-example-engine/docker" || config["exec-root"] != "/run/ctrldb-example-engine/exec" || config["pidfile"] != "/run/ctrldb-example-engine/dockerd.pid" {
		t.Fatal("daemon state not independent")
	}
	for _, key := range []string{"metrics-addr", "authorization-plugins", "insecure-registries"} {
		if _, ok := config[key]; ok {
			t.Fatalf("unexpected ambient backend: %s", key)
		}
	}
	for _, key := range []string{"iptables", "ip6tables", "ip-forward", "ip-masq", "userland-proxy"} {
		if config[key] != false {
			t.Fatalf("daemon may change host networking: %s", key)
		}
	}
	if config["bridge"] != "none" || config["storage-driver"] != "overlay2" || config["features"].(map[string]any)["containerd-snapshotter"] != false {
		t.Fatal("implicit host network or image-store defaults")
	}
	execOptions, ok := config["exec-opts"].([]any)
	if !ok || len(execOptions) != 1 || execOptions[0] != "native.cgroupdriver=systemd" {
		t.Fatal("implicit cgroup driver")
	}
	if config["init-path"] != "/usr/libexec/docker/docker-init" {
		t.Fatal("unpinned container init executable")
	}
	if config["containerd"] != "/run/ctrldb-example-engine/containerd.sock" {
		t.Fatal("Docker can select an ambient runtime")
	}
	if config["containerd-namespace"] != "ctrldb-example" {
		t.Fatal("shared container namespace")
	}
	// Both JSON spellings are unusable in the pinned daemon: plural is
	// silently ignored; singular is rejected by its flag-based validator.
	for _, key := range []string{"containerd-plugin-namespace", "containerd-plugins-namespace"} {
		if _, present := config[key]; present {
			t.Fatal("plugin namespace must use the supported CLI flag")
		}
	}
	unit := string(e.ServiceUnit())
	for _, required := range []string{"Environment=PATH=/usr/bin:/usr/sbin\n", "User=root\n", "Group=root\n", "UMask=0077\n", "RuntimeDirectoryMode=0700\n", "StateDirectoryMode=0700\n", "RequiresMountsFor=/opt/ctrldb-example /srv/example-data\n", "ExecStart=/usr/bin/dockerd --config-file=/opt/ctrldb-example/engine/daemon.json --containerd-plugins-namespace=ctrldb-example-plugins\n", "Restart=no\n", "Requires=ctrldb-example-containerd.service\n"} {
		if !strings.Contains(unit, required) {
			t.Fatalf("missing backend protection: %s", required)
		}
	}
	for _, forbidden := range []string{"fd://", "tcp://", "docker.socket", "ExecReload=", "EnvironmentFile=", "Conflicts="} {
		if strings.Contains(unit, forbidden) {
			t.Fatalf("unsafe shared service dependency: %s", forbidden)
		}
	}
	for _, line := range []string{`root = "/var/lib/ctrldb-example-engine/containerd"`, `state = "/run/ctrldb-example-engine/containerd"`, `address = "/run/ctrldb-example-engine/containerd.sock"`, `address = "/run/ctrldb-example-engine/containerd.ttrpc"`, `tcp_address = ""`, `imports = []`} {
		if !strings.Contains(string(e.ContainerdTOML()), line) {
			t.Fatalf("private runtime config missing: %s", line)
		}
	}
	if !strings.Contains(string(e.ContainerdUnit()), "ExecStart=/usr/bin/containerd --config=/opt/ctrldb-example/engine/containerd.toml\n") {
		t.Fatal("runtime uses default configuration")
	}
	if strings.Contains(string(e.ContainerdTOML()), "plugin_dir") {
		t.Fatal("runtime config contains unsupported legacy plugin setting")
	}
	if e.Socket() != hosts[0].(string)[7:] || e.UnitName() != "ctrldb-example-engine.service" {
		t.Fatal("rendered path contract differs")
	}
}

func TestEngineIdentityBindsLayoutAndReturnedBytesAreCopies(t *testing.T) {
	layout, _ := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	first, err := RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	again, err := RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	if first.SHA256() != again.SHA256() || !bytes.Equal(first.DaemonJSON(), again.DaemonJSON()) {
		t.Fatal("unstable engine identity")
	}
	for _, paths := range [][2]string{{"/opt/ctrldb-other", "/srv/example-data"}, {"/opt/ctrldb-example", "/srv/other-data"}} {
		changed, _ := hostlayout.New(paths[0], paths[1])
		other, err := RenderEngine(changed)
		if err != nil || other.SHA256() == first.SHA256() {
			t.Fatal("layout change retained approval")
		}
	}
	daemon, service := first.DaemonJSON(), first.ServiceUnit()
	daemon[0] = '!'
	service[0] = '!'
	if !bytes.Equal(first.DaemonJSON(), again.DaemonJSON()) || !bytes.Equal(first.ServiceUnit(), again.ServiceUnit()) {
		t.Fatal("returned bytes changed approved configuration")
	}
	if _, err := RenderEngine(hostlayout.Layout{}); err == nil {
		t.Fatal("zero layout accepted")
	}
}

func TestEngineRefusesDataMountOverlappingRuntimeState(t *testing.T) {
	layout, err := hostlayout.New("/opt/ctrldb-example", "/var/lib/ctrldb-example-engine")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RenderEngine(layout); err == nil {
		t.Fatal("database and runtime state share a directory")
	}
}

func TestEngineApprovalBindsRuntimeCatalog(t *testing.T) {
	layout, _ := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	e, err := RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	if e.RuntimeSHA256() != hostruntime.CatalogSHA256() {
		t.Fatal("engine omitted runtime identity")
	}
	document := struct{ Schema, Stack, DataMount, Daemon, Service, Containerd, ContainerdService, RuntimeSHA256 string }{"HostEngineFilesV1", e.StackDirectory(), layout.DataMount(), string(e.DaemonJSON()), string(e.ServiceUnit()), string(e.ContainerdTOML()), string(e.ContainerdUnit()), e.RuntimeSHA256()}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(encoded)
	if e.SHA256() != hex.EncodeToString(sum[:]) {
		t.Fatal("approval identity does not bind runtime bytes")
	}
	document.RuntimeSHA256 = strings.Repeat("0", 64)
	encoded, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	changed := sha256.Sum256(encoded)
	if e.SHA256() == hex.EncodeToString(changed[:]) {
		t.Fatal("runtime change retained approval")
	}
}
