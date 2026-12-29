// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"bytes"
	"context"
	"encoding/json"
	"path"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// FreshEngine is a read-only observation, not permission to create a workload.
// Host process/socket custody and exclusive claim authority remain mandatory.
type FreshEngine struct {
	Schema       string    `json:"schema"`
	DaemonID     string    `json:"daemonId"`
	EngineSHA256 string    `json:"engineSHA256"`
	PeerPID      uint32    `json:"peerPid"`
	ObservedAt   time.Time `json:"observedAt"`
}

// VerifyFresh checks effective configuration and an empty workload namespace on
// this original connection. It never removes foreign work or reconnects. The
// caller must hold exclusive host operation ownership throughout these reads.
func (c *Client) VerifyFresh(ctx context.Context, files host.EngineFiles) (FreshEngine, error) {
	good := false
	defer func() {
		if !good {
			c.Close()
		}
	}()
	if c == nil || ctx == nil || ctx.Err() != nil || files.SHA256() == "" || c.PeerPID() <= 1 {
		return FreshEngine{}, errEngine
	}
	checkInfo := func() error {
		data, err := c.get(ctx, api+"/info")
		if err != nil {
			return errEngine
		}
		return verifyEngineInfo(data, files, c.daemonID, true)
	}
	if checkInfo() != nil {
		return FreshEngine{}, errEngine
	}
	for _, endpoint := range []string{"/containers/json?all=true", "/images/json?all=true", "/plugins"} {
		data, err := c.get(ctx, api+endpoint)
		if err != nil || !emptyArray(data, false) {
			return FreshEngine{}, errEngine
		}
	}
	data, err := c.get(ctx, api+"/volumes")
	if err != nil {
		return FreshEngine{}, errEngine
	}
	volumes, err := object(data, "Volumes Warnings")
	if err != nil || !emptyArray(volumes["Volumes"], true) || !emptyArray(volumes["Warnings"], true) {
		return FreshEngine{}, errEngine
	}
	if checkInfo() != nil || ctx.Err() != nil {
		return FreshEngine{}, errEngine
	}
	good = true
	return FreshEngine{"HostFreshEngineV1", c.daemonID, files.SHA256(), c.PeerPID(), walltime.Now()}, nil
}

// VerifyConfiguration rechecks settings on the pinned connection after images
// and jobs have been created. It does not infer workload custody from counters.
func (c *Client) VerifyConfiguration(ctx context.Context, files host.EngineFiles) error {
	if c == nil || ctx == nil || files.SHA256() == "" {
		return errEngine
	}
	data, err := c.get(ctx, api+"/info")
	if err != nil || verifyEngineInfo(data, files, c.daemonID, false) != nil {
		c.Close()
		return errEngine
	}
	return nil
}

func verifyEngineInfo(data []byte, files host.EngineFiles, daemon string, fresh bool) error {
	info, err := object(data, infoKeys)
	if err != nil {
		return errEngine
	}
	for key, want := range map[string]string{"ID": daemon, "DockerRootDir": files.DockerRootDirectory(), "Driver": "overlay2", "LoggingDriver": "json-file", "CgroupDriver": "systemd", "CgroupVersion": "2", "DefaultRuntime": "runc", "OSType": "linux", "InitBinary": "/usr/libexec/docker/docker-init", "HttpProxy": "", "HttpsProxy": "", "NoProxy": ""} {
		var got string
		if field(info, key, &got) != nil || got != want {
			return errEngine
		}
	}
	for key, want := range map[string]bool{"LiveRestoreEnabled": true, "ExperimentalBuild": false, "Debug": false, "MemoryLimit": true, "PidsLimit": true, "CpuCfsQuota": true, "CpuCfsPeriod": true} {
		var got bool
		if field(info, key, &got) != nil || got != want {
			return errEngine
		}
	}
	counts := make(map[string]int64)
	for _, key := range []string{"Containers", "ContainersRunning", "ContainersPaused", "ContainersStopped", "Images"} {
		var count int64
		if field(info, key, &count) != nil || count < 0 || count > 1000000 || (fresh && count != 0) {
			return errEngine
		}
		counts[key] = count
	}
	if counts["Containers"] != counts["ContainersRunning"]+counts["ContainersPaused"]+counts["ContainersStopped"] {
		return errEngine
	}

	containerd, err := object(info["Containerd"], "Address Namespaces")
	if err != nil {
		return errEngine
	}
	var address string
	if field(containerd, "Address", &address) != nil || address != files.ContainerdSocket() {
		return errEngine
	}
	namespaces, err := object(containerd["Namespaces"], "Containers Plugins")
	if err != nil {
		return errEngine
	}
	for key, want := range map[string]string{"Containers": path.Base(files.StackDirectory()), "Plugins": path.Base(files.StackDirectory()) + "-plugins"} {
		var got string
		if field(namespaces, key, &got) != nil || got != want {
			return errEngine
		}
	}
	swarm, err := object(info["Swarm"], "NodeID NodeAddr LocalNodeState ControlAvailable Error RemoteManagers Nodes Managers Cluster Warnings")
	if err != nil {
		return errEngine
	}
	var state string
	if field(swarm, "LocalNodeState", &state) != nil || state != "inactive" {
		return errEngine
	}
	for _, key := range []string{"NodeID", "NodeAddr", "Error"} {
		var value string
		if field(swarm, key, &value) != nil || value != "" {
			return errEngine
		}
	}
	var control bool
	if field(swarm, "ControlAvailable", &control) != nil || control || !emptyArray(swarm["RemoteManagers"], true) {
		return errEngine
	}
	if _, present := swarm["Cluster"]; present {
		return errEngine
	}
	for _, key := range []string{"Nodes", "Managers"} {
		if _, present := swarm[key]; present {
			var count int64
			if field(swarm, key, &count) != nil || count != 0 {
				return errEngine
			}
		}
	}
	if warnings, present := swarm["Warnings"]; present && !emptyArray(warnings, true) {
		return errEngine
	}
	plugins, err := object(info["Plugins"], "Volume Network Authorization Log")
	if err != nil || !emptyArray(plugins["Authorization"], true) {
		return errEngine
	}
	var options []string
	if field(info, "SecurityOptions", &options) != nil {
		return errEngine
	}
	needed := map[string]bool{"name=seccomp,profile=builtin": false, "name=cgroupns": false, "name=no-new-privileges": false, "name=apparmor,profile=default": false}
	seen := map[string]bool{}
	for _, option := range options {
		if seen[option] {
			return errEngine
		}
		seen[option] = true
		if _, required := needed[option]; required {
			needed[option] = true
		} else {
			return errEngine
		}
	}
	for _, present := range needed {
		if !present {
			return errEngine
		}
	}
	return nil
}
func emptyArray(data []byte, nullable bool) bool {
	wrapped := append([]byte(`{"items":`), data...)
	wrapped = append(wrapped, '}')
	obj, err := object(wrapped, "items")
	if err != nil {
		return false
	}
	var entries []json.RawMessage
	if nullable && bytes.Equal(bytes.TrimSpace(obj["items"]), []byte("null")) {
		return true
	}
	return field(obj, "items", &entries) == nil && len(entries) == 0
}
