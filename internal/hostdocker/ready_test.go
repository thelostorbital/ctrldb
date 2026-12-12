// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func readyFiles(t *testing.T) host.EngineFiles {
	t.Helper()
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	return files
}
func readyInfo() map[string]any {
	return map[string]any{
		"ID": "fictional-daemon-id", "DockerRootDir": "/var/lib/ctrldb-example-engine/docker", "Driver": "overlay2", "LoggingDriver": "json-file", "CgroupDriver": "systemd", "CgroupVersion": "2", "DefaultRuntime": "runc", "OSType": "linux", "InitBinary": "/usr/libexec/docker/docker-init", "HttpProxy": "", "HttpsProxy": "", "NoProxy": "",
		"LiveRestoreEnabled": true, "ExperimentalBuild": false, "Debug": false, "MemoryLimit": true, "PidsLimit": true, "CpuCfsQuota": true, "CpuCfsPeriod": true,
		"Containers": 0, "ContainersRunning": 0, "ContainersPaused": 0, "ContainersStopped": 0, "Images": 0,
		"Containerd":      map[string]any{"Address": "/run/ctrldb-example-engine/containerd.sock", "Namespaces": map[string]any{"Containers": "ctrldb-example", "Plugins": "ctrldb-example-plugins"}},
		"Swarm":           map[string]any{"LocalNodeState": "inactive", "NodeID": "", "NodeAddr": "", "Error": "", "ControlAvailable": false, "RemoteManagers": nil},
		"Plugins":         map[string]any{"Volume": []string{"local"}, "Network": []string{"host", "null"}, "Authorization": nil, "Log": []string{"json-file"}},
		"SecurityOptions": []string{"name=seccomp,profile=builtin", "name=cgroupns", "name=no-new-privileges", "name=apparmor,profile=default"},
		"Warnings":        []string{"synthetic-sensitive-warning"},
	}
}
func TestFreshEngineChecksConfigurationAndUnfilteredInventories(t *testing.T) {
	files := readyFiles(t)
	var requests []string
	var mu sync.Mutex
	path, connections := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("readiness attempted mutation")
		}
		mu.Lock()
		requests = append(requests, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.RequestURI() {
		case "/version":
			_, _ = fmt.Fprint(w, versionResponse)
		case api + "/info":
			_ = json.NewEncoder(w).Encode(readyInfo())
		case api + "/containers/json?all=true", api + "/images/json?all=true", api + "/plugins":
			_, _ = fmt.Fprint(w, "[]")
		case api + "/volumes":
			_, _ = fmt.Fprint(w, `{"Volumes":null,"Warnings":null}`)
		default:
			t.Error("unexpected readiness request", r.URL.RequestURI())
			w.WriteHeader(400)
		}
	})
	client, err := openFixture(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	proof, err := client.VerifyFresh(context.Background(), files)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Schema != "HostFreshEngineV1" || proof.DaemonID != "fictional-daemon-id" || proof.EngineSHA256 != files.SHA256() || proof.PeerPID != 42 || proof.ObservedAt.IsZero() || strings.Contains(fmt.Sprintf("%+v", proof), "sensitive") {
		t.Fatal("invalid or unredacted readiness receipt")
	}
	want := []string{"/version", api + "/info", api + "/info", api + "/containers/json?all=true", api + "/images/json?all=true", api + "/plugins", api + "/volumes", api + "/info"}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(requests, want) || connections.Load() != 1 {
		t.Fatal("incomplete inventory or reconnected", requests)
	}
}
func TestEngineConfigurationRejectsWrongOrAmbiguousSettings(t *testing.T) {
	for _, fault := range []string{"root", "outer state root", "driver", "containerd", "namespace", "daemon", "cgroup", "live restore", "security", "duplicate security", "swarm", "contradictory swarm", "counts", "missing", "null", "unknown", "proxy"} {
		t.Run(fault, func(t *testing.T) {
			info := readyInfo()
			switch fault {
			case "root":
				info["DockerRootDir"] = "/var/lib/docker"
			case "outer state root":
				info["DockerRootDir"] = "/var/lib/ctrldb-example-engine"
			case "driver":
				info["Driver"] = "overlayfs"
			case "containerd":
				info["Containerd"].(map[string]any)["Address"] = "/run/containerd/containerd.sock"
			case "namespace":
				info["Containerd"].(map[string]any)["Namespaces"].(map[string]any)["Containers"] = "moby"
			case "daemon":
				info["ID"] = "another-daemon"
			case "cgroup":
				info["CgroupVersion"] = "1"
			case "live restore":
				info["LiveRestoreEnabled"] = false
			case "security":
				info["SecurityOptions"] = []string{"name=rootless"}
			case "duplicate security":
				info["SecurityOptions"] = append(info["SecurityOptions"].([]string), "name=cgroupns")
			case "swarm":
				info["Swarm"].(map[string]any)["LocalNodeState"] = "active"
			case "contradictory swarm":
				info["Swarm"].(map[string]any)["ControlAvailable"] = true
			case "counts":
				info["ContainersRunning"] = 1
			case "missing":
				delete(info, "MemoryLimit")
			case "null":
				info["Debug"] = nil
			case "unknown":
				info["Unrecognized"] = true
			case "proxy":
				info["HttpProxy"] = "http://example.invalid"
			}
			data, err := json.Marshal(info)
			if err != nil {
				t.Fatal(err)
			}
			if verifyEngineInfo(data, readyFiles(t), "fictional-daemon-id", false) == nil {
				t.Fatal("unsafe effective configuration accepted")
			}
		})
	}
}
func TestFreshEngineRefusesForeignWorkAndDoesNotReconnect(t *testing.T) {
	for _, fault := range []string{"container", "image", "plugin", "volume", "volume warning", "malformed inventory", "late workload"} {
		t.Run(fault, func(t *testing.T) {
			infos := 0
			path, connections := socketServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/version":
					_, _ = fmt.Fprint(w, versionResponse)
				case api + "/info":
					infos++
					info := readyInfo()
					if fault == "late workload" && infos == 3 {
						info["Containers"] = 1
						info["ContainersStopped"] = 1
					}
					_ = json.NewEncoder(w).Encode(info)
				case api + "/volumes":
					result := map[string]any{"Volumes": nil, "Warnings": nil}
					if fault == "volume" {
						result["Volumes"] = []any{map[string]any{"Name": "foreign"}}
					}
					if fault == "volume warning" {
						result["Warnings"] = []string{"unknown volume state"}
					}
					_ = json.NewEncoder(w).Encode(result)
				default:
					if fault == "malformed inventory" {
						_, _ = fmt.Fprint(w, "null")
						return
					}
					if (fault == "container" && r.URL.Path == api+"/containers/json") || (fault == "image" && r.URL.Path == api+"/images/json") || (fault == "plugin" && r.URL.Path == api+"/plugins") {
						_, _ = fmt.Fprint(w, "[{}]")
					} else {
						_, _ = fmt.Fprint(w, "[]")
					}
				}
			})
			client, err := openFixture(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err := client.VerifyFresh(context.Background(), readyFiles(t)); err == nil {
				t.Fatal("foreign or ambiguous workload accepted")
			}
			if client.VerifyConfiguration(context.Background(), readyFiles(t)) == nil {
				t.Fatal("failed readiness connection reused")
			}
			if connections.Load() != 1 {
				t.Fatal("reconnected after readiness failure")
			}
		})
	}
}
func TestConfigurationVerificationAllowsOwnedWorkloadCounters(t *testing.T) {
	info := readyInfo()
	info["Containers"] = 1
	info["ContainersRunning"] = 1
	info["Images"] = 2
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if verifyEngineInfo(data, readyFiles(t), "fictional-daemon-id", false) != nil {
		t.Fatal("valid ongoing configuration refused")
	}
	if verifyEngineInfo(data, readyFiles(t), "fictional-daemon-id", true) == nil {
		t.Fatal("nonempty engine accepted as fresh")
	}
}
