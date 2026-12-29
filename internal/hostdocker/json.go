// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

// Field names are pinned to the official Engine API 1.52 specification:
// https://docs.docker.com/reference/api/engine/version/v1.52.yaml
// Unconsumed fields remain opaque and never enter observations or errors.
const versionKeys = "Platform Components Version ApiVersion MinAPIVersion GitCommit GoVersion Os Arch KernelVersion Experimental BuildTime"
const infoKeys = "ID Containers ContainersRunning ContainersPaused ContainersStopped Images Driver DriverStatus DockerRootDir Plugins MemoryLimit SwapLimit CpuCfsPeriod CpuCfsQuota CPUShares CPUSet PidsLimit OomKillDisable IPv4Forwarding Debug NFd NGoroutines SystemTime LoggingDriver CgroupDriver CgroupVersion NEventsListener KernelVersion OperatingSystem OSVersion OSType Architecture NCPU MemTotal IndexServerAddress RegistryConfig GenericResources HttpProxy HttpsProxy NoProxy Name Labels ExperimentalBuild ServerVersion Runtimes DefaultRuntime Swarm LiveRestoreEnabled Isolation InitBinary ContainerdCommit RuncCommit InitCommit SecurityOptions ProductLicense DefaultAddressPools FirewallBackend DiscoveredDevices Warnings CDISpecDirs Containerd"
const inspectKeys = "Id Created Path Args State Image ResolvConfPath HostnamePath HostsPath LogPath Name RestartCount Driver Platform ImageManifestDescriptor MountLabel ProcessLabel AppArmorProfile ExecIDs HostConfig GraphDriver Storage SizeRw SizeRootFs Mounts Config NetworkSettings"
const hostKeys = "Binds ContainerIDFile LogConfig NetworkMode PortBindings RestartPolicy AutoRemove VolumeDriver VolumesFrom Mounts ConsoleSize Annotations CapAdd CapDrop CgroupnsMode Dns DnsOptions DnsSearch ExtraHosts GroupAdd IpcMode Cgroup Links OomScoreAdj PidMode Privileged PublishAllPorts ReadonlyRootfs SecurityOpt StorageOpt Tmpfs UTSMode UsernsMode ShmSize Sysctls Runtime Isolation MaskedPaths ReadonlyPaths CpuShares Memory CgroupParent BlkioWeight BlkioWeightDevice BlkioDeviceReadBps BlkioDeviceWriteBps BlkioDeviceReadIOps BlkioDeviceWriteIOps CpuPeriod CpuQuota CpuRealtimePeriod CpuRealtimeRuntime CpusetCpus CpusetMems Devices DeviceCgroupRules DeviceRequests MemoryReservation MemorySwap MemorySwappiness NanoCpus OomKillDisable Init PidsLimit Ulimits CpuCount CpuPercent IOMaximumIOps IOMaximumBandwidth"
const stateKeys = "Status Running Paused Restarting OOMKilled Dead Pid ExitCode Error StartedAt FinishedAt Health"

func object(data []byte, allowed string) (map[string]json.RawMessage, error) {
	if len(data) == 0 || len(data) > responseLimit || !utf8.Valid(data) {
		return nil, errEngine
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if scanJSON(d, 0) != nil {
		return nil, errEngine
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errEngine
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(data, &result) != nil || result == nil {
		return nil, errEngine
	}
	for key := range result {
		if !strings.Contains(" "+allowed+" ", " "+key+" ") || strings.ContainsAny(key, " \t\r\n") {
			return nil, errEngine
		}
	}
	return result, nil
}

func field(obj map[string]json.RawMessage, name string, target any) error {
	value, found := obj[name]
	if !found || bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, target) != nil {
		return errEngine
	}
	return nil
}

// Bound nesting and reject duplicate keys even inside unconsumed fields, before
// encoding/json can silently choose one of two conflicting provider values.
func scanJSON(d *json.Decoder, depth int) error {
	if depth > 32 {
		return errEngine
	}
	token, err := d.Token()
	if err != nil {
		return errEngine
	}
	delim, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	seen := make(map[string]bool)
	if delim != '{' && delim != '[' {
		return errEngine
	}
	for d.More() {
		if delim == '{' {
			keyToken, err := d.Token()
			key, valid := keyToken.(string)
			if err != nil || !valid || seen[key] {
				return errEngine
			}
			seen[key] = true
		}
		if scanJSON(d, depth+1) != nil {
			return errEngine
		}
	}
	end, err := d.Token()
	if err != nil || (delim == '{' && end != json.Delim('}')) || (delim == '[' && end != json.Delim(']')) {
		return errEngine
	}
	return nil
}
