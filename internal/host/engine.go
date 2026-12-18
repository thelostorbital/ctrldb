// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

// EngineFiles describes a dedicated root-owned daemon. Rendering is not proof
// that these settings are installed, active, or exclusive. Before starting,
// installation must verify unit/directory custody and data-disk mount identity.
// After starting, it must verify the effective unit, absence of overrides,
// process command line and private socket access before permitting container work.
// In particular systemd must never adopt or chown an unowned existing directory.
type EngineFiles struct {
	layout                                         hostlayout.Layout
	daemon, service, containerd, containerdService []byte
	runtimeSHA256                                  string
	digest                                         string
}

func (e EngineFiles) DaemonJSON() []byte         { return append([]byte(nil), e.daemon...) }
func (e EngineFiles) ServiceUnit() []byte        { return append([]byte(nil), e.service...) }
func (e EngineFiles) ContainerdTOML() []byte     { return append([]byte(nil), e.containerd...) }
func (e EngineFiles) ContainerdUnit() []byte     { return append([]byte(nil), e.containerdService...) }
func (e EngineFiles) ContainerdUnitName() string { return e.layout.StackName() + "-containerd.service" }
func (e EngineFiles) ContainerdSocket() string {
	return path.Join(e.RuntimeDirectory(), "containerd.sock")
}
func (e EngineFiles) RuntimeSHA256() string  { return e.runtimeSHA256 }
func (e EngineFiles) SHA256() string         { return e.digest }
func (e EngineFiles) DataMount() string      { return e.layout.DataMount() }
func (e EngineFiles) StackDirectory() string { return e.layout.StackDirectory() }
func (e EngineFiles) UnitName() string       { return e.layout.StackName() + "-engine.service" }
func (e EngineFiles) RuntimeDirectory() string {
	return path.Join("/run", e.layout.StackName()+"-engine")
}
func (e EngineFiles) StateDirectory() string {
	return path.Join("/var/lib", e.layout.StackName()+"-engine")
}

// DockerRootDirectory is below the private systemd state directory because
// dockerd assigns its own data-root permissions during startup. Its permission
// changes must not alter the enclosing directory's required 0700 protection.
func (e EngineFiles) DockerRootDirectory() string {
	return path.Join(e.StateDirectory(), "docker")
}
func (e EngineFiles) Socket() string { return path.Join(e.RuntimeDirectory(), "engine.sock") }

// RenderEngine deliberately avoids the packaged docker.socket and shared
// containerd service. An explicit companion service prevents Docker from auto-
// detecting a system containerd socket when its address is unspecified.
// All supported containers use host networking; the daemon does not create a
// bridge or modify host firewall/forwarding settings. The classic overlay2 store
// is explicit rather than relying on the Docker 29 image-store default.
// References: https://docs.docker.com/reference/cli/dockerd/ and the tagged Moby
// contrib/init/systemd/docker.service. These settings still require live proof.
func RenderEngine(layout hostlayout.Layout) (EngineFiles, error) {
	if !layout.Valid() {
		return EngineFiles{}, errors.New("invalid private engine layout")
	}
	e := EngineFiles{layout: layout, runtimeSHA256: hostruntime.CatalogSHA256()}
	if layout.DataMount() == e.StateDirectory() {
		return EngineFiles{}, errors.New("database mount overlaps private engine state")
	}
	config := map[string]any{
		"hosts": []string{"unix://" + e.Socket()}, "group": "root",
		"containerd": e.ContainerdSocket(),
		"data-root":  e.DockerRootDirectory(), "exec-root": path.Join(e.RuntimeDirectory(), "exec"),
		"pidfile": path.Join(e.RuntimeDirectory(), "dockerd.pid"),
		// The pinned daemon mismatches its plugin namespace JSON tag and flag
		// validation. Set that namespace through the explicit ExecStart flag.
		"containerd-namespace": layout.StackName(),
		"bridge":               "none", "iptables": false, "ip6tables": false, "ip-forward": false, "ip-masq": false, "userland-proxy": false,
		"storage-driver": "overlay2", "features": map[string]bool{"containerd-snapshotter": false, "cdi": false},
		"exec-opts":       []string{"native.cgroupdriver=systemd"},
		"default-runtime": "runc", "default-cgroupns-mode": "private", "default-ipc-mode": "private",
		"no-new-privileges": true, "live-restore": true, "experimental": false,
		"log-driver": "json-file", "log-opts": map[string]string{"max-size": "10m", "max-file": "3"},
		"max-concurrent-downloads": 1, "max-concurrent-uploads": 1, "max-download-attempts": 1,
		"shutdown-timeout": 60,
		"init-path":        "/usr/libexec/docker/docker-init",
	}
	var err error
	e.daemon, err = json.Marshal(config)
	if err != nil {
		return EngineFiles{}, errors.New("private engine configuration encoding failed")
	}
	// No ExecReload, EnvironmentFile, fd://, shared containerd, or automatic
	// restart path. A lost daemon connection preserves the operation fence.
	// RequiresMountsFor orders configured mounts, but is not device identity proof.
	e.service = []byte(fmt.Sprintf(`[Unit]
Description=CtrlDB private container engine
Wants=network-online.target
After=network-online.target nss-lookup.target %s
Requires=%s
RequiresMountsFor=%s %s

[Service]
Type=notify
NotifyAccess=main
User=root
Group=root
UMask=0077
RuntimeDirectory=%s-engine
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
StateDirectory=%s-engine
StateDirectoryMode=0700
Environment=PATH=/usr/bin:/usr/sbin
UnsetEnvironment=DOCKER_HOST DOCKER_DRIVER DOCKER_RAMDISK DOCKER_TLS_VERIFY DOCKER_CERT_PATH DOCKER_TMPDIR HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy
ExecStart=/usr/bin/dockerd --config-file=%s/engine/daemon.json --containerd-plugins-namespace=%s-plugins
TimeoutStartSec=120
TimeoutStopSec=120
Restart=no
Delegate=yes
TasksMax=infinity
LimitNPROC=infinity
LimitCORE=0
KillMode=process
OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
`, e.ContainerdUnitName(), e.ContainerdUnitName(), layout.StackDirectory(), layout.DataMount(), layout.StackName(), layout.StackName(), layout.StackDirectory(), layout.StackName()))
	e.containerd = []byte(fmt.Sprintf(`version = 3
root = %q
state = %q
imports = []
disabled_plugins = ["io.containerd.grpc.v1.cri", "io.containerd.cri.v1.images", "io.containerd.cri.v1.runtime", "io.containerd.nri.v1.nri"]
[grpc]
address = %q
tcp_address = ""
uid = 0
gid = 0
[ttrpc]
address = %q
uid = 0
gid = 0
[debug]
address = ""
[metrics]
address = ""
`, path.Join(e.StateDirectory(), "containerd"), path.Join(e.RuntimeDirectory(), "containerd"), e.ContainerdSocket(), path.Join(e.RuntimeDirectory(), "containerd.ttrpc")))
	e.containerdService = []byte(fmt.Sprintf(`[Unit]
Description=CtrlDB private container runtime
After=network.target
RequiresMountsFor=%s %s

[Service]
Type=notify
NotifyAccess=main
User=root
Group=root
UMask=0077
RuntimeDirectory=%s-engine
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
StateDirectory=%s-engine
StateDirectoryMode=0700
Environment=PATH=/usr/bin:/usr/sbin
ExecStart=/usr/bin/containerd --config=%s/engine/containerd.toml
TimeoutStartSec=120
TimeoutStopSec=120
Restart=no
Delegate=yes
TasksMax=infinity
LimitNPROC=infinity
LimitCORE=0
KillMode=process
OOMScoreAdjust=-500
`, layout.StackDirectory(), layout.DataMount(), layout.StackName(), layout.StackName(), layout.StackDirectory()))
	canonical, err := json.Marshal(struct{ Schema, Stack, DataMount, Daemon, Service, Containerd, ContainerdService, RuntimeSHA256 string }{"HostEngineFilesV1", layout.StackDirectory(), layout.DataMount(), string(e.daemon), string(e.service), string(e.containerd), string(e.containerdService), e.runtimeSHA256})
	if err != nil {
		return EngineFiles{}, errors.New("private engine identity encoding failed")
	}
	sum := sha256.Sum256(canonical)
	e.digest = hex.EncodeToString(sum[:])
	return e, nil
}
