// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
)

const configKeys = "Hostname Domainname User AttachStdin AttachStdout AttachStderr ExposedPorts Tty OpenStdin StdinOnce Env Cmd Healthcheck ArgsEscaped Image Volumes WorkingDir Entrypoint NetworkDisabled OnBuild Labels StopSignal StopTimeout Shell"

// verifyCreated refuses an altered or previously started container. It compares
// the approved fixed job and pinned image configuration, not just labels/name.
// Raw provider configuration may contain secrets and is never returned.
func verifyCreated(data []byte, j Job, r CreationReceipt) error {
	return verifyCreatedRecipe(data, j.body, j.Name(), "/usr/bin/mongosh", r)
}

// Both recipes are immutable private values; callers cannot supply arbitrary
// expected mounts or commands through an exported verification capability.
func verifyCreatedRecipe(data, body []byte, expectedName, entrypoint string, r CreationReceipt) error {
	return verifyContainerRecipe(data, body, expectedName, entrypoint, r, "created")
}
func verifyContainerRecipe(data, body []byte, expectedName, entrypoint string, r CreationReceipt, expectedStatus string) error {
	return verifyContainerRecipeState(data, body, expectedName, entrypoint, r, expectedStatus, false)
}

// Maintenance may observe an explicitly stopped fixed service with its original
// unless-stopped policy. Ordinary job completion continues to require policy no.
func verifyContainerRecipeState(data, body []byte, expectedName, entrypoint string, r CreationReceipt, expectedStatus string, maintained bool) error {
	if maintained && ((expectedStatus != "exited" && expectedStatus != "running") || (entrypoint != "/usr/bin/mongod" && entrypoint != "pbm-agent")) {
		return errEngine
	}
	if expectedStatus != "created" && expectedStatus != "running" && expectedStatus != "exited" {
		return errEngine
	}
	var expected map[string]json.RawMessage
	if json.Unmarshal(body, &expected) != nil {
		return errEngine
	}
	var reference string
	if json.Unmarshal(expected["Image"], &reference) != nil {
		return errEngine
	}
	var configDigest string
	switch reference {
	case host.MongoImage:
		configDigest = host.MongoImageConfigDigest
	case host.PBMImage:
		configDigest = host.PBMImageConfigDigest
	default:
		return errEngine
	}
	observed, err := parseInspect(data, r.ContainerID, r.DaemonID)
	if err != nil || observed.Status() != expectedStatus {
		return errEngine
	}
	obj, err := object(data, inspectKeys)
	if err != nil {
		return errEngine
	}
	var image, name, platform string
	var restarts int
	var execs []string
	if field(obj, "Image", &image) != nil || image != configDigest || field(obj, "Name", &name) != nil || name != "/"+expectedName || field(obj, "Platform", &platform) != nil || platform != "linux" || field(obj, "RestartCount", &restarts) != nil || restarts != 0 || json.Unmarshal(obj["ExecIDs"], &execs) != nil || len(execs) != 0 {
		return errEngine
	}
	state, err := readState(obj["State"])
	if err != nil || state.OOMKilled || state.Error != "" || state.ExitCode != 0 {
		return errEngine
	}
	start, startErr := time.Parse(time.RFC3339Nano, state.StartedAt)
	finish, finishErr := time.Parse(time.RFC3339Nano, state.FinishedAt)
	if startErr != nil || finishErr != nil {
		return errEngine
	}
	if expectedStatus == "exited" {
		if _, exited := observed.Exit(); (!exited && !maintained) || finish.IsZero() || finish.Before(start) || finish.After(time.Now()) {
			return errEngine
		}
	} else if !finish.IsZero() && (!maintained || !finish.Before(start)) {
		// Docker keeps the previous run's finish time when a container starts
		// again; only a service under maintenance may have run before.
		return errEngine
	}
	if expectedStatus != "created" {
		if start.IsZero() || start.Before(observed.createdAt) || start.After(time.Now()) {
			return errEngine
		}
	} else if !start.IsZero() {
		return errEngine
	}
	actualConfig, err := object(obj["Config"], configKeys)
	if err != nil {
		return errEngine
	}
	actualHost, err := object(obj["HostConfig"], hostKeys)
	if err != nil {
		return errEngine
	}
	expectedPath, _ := json.Marshal(entrypoint)
	if !sameJSON(obj["Path"], expectedPath) || !sameJSON(obj["Args"], expected["Cmd"]) {
		return errEngine
	}
	for _, key := range []string{"Image", "Entrypoint", "Cmd", "User", "WorkingDir", "AttachStdout", "AttachStderr", "OpenStdin", "StdinOnce", "Tty", "Labels", "Volumes", "ExposedPorts"} {
		// Docker Config.ExposedPorts has omitempty. Only a recipe with no
		// declared ports may accept that field's absence; other omissions fail.
		if _, present := actualConfig[key]; !present && key == "ExposedPorts" && bytes.Equal(expected[key], []byte("null")) {
			continue
		}
		if !sameJSON(actualConfig[key], expected[key]) {
			return errEngine
		}
	}
	health, err := object(actualConfig["Healthcheck"], "Test Interval Timeout StartPeriod StartInterval Retries")
	if err != nil || !sameJSON(health["Test"], []byte(`["NONE"]`)) {
		return errEngine
	}
	if !sameEnvironment(actualConfig["Env"], expected["Env"]) {
		return errEngine
	}
	var expectedHost map[string]json.RawMessage
	if json.Unmarshal(expected["HostConfig"], &expectedHost) != nil {
		return errEngine
	}
	if maintained {
		var policy struct {
			Name              string
			MaximumRetryCount int
		}
		if json.Unmarshal(expectedHost["RestartPolicy"], &policy) != nil || policy.Name != "unless-stopped" || policy.MaximumRetryCount != 0 {
			return errEngine
		}
	}
	for key, want := range expectedHost {
		if !sameJSON(actualHost[key], want) {
			return errEngine
		}
	}
	// These fields could add access or mounts outside the fixed recipe. Empty
	// and null collections are equivalent here; nonempty values never are.
	for _, key := range []string{"Binds", "VolumesFrom", "CapAdd", "Devices", "DeviceRequests", "DeviceCgroupRules", "PortBindings", "Links", "ExtraHosts", "Dns", "DnsOptions", "DnsSearch", "GroupAdd", "Sysctls", "StorageOpt"} {
		// API 1.52 omits these two empty maps (Moby HostConfig omitempty).
		// Other missing access-control fields remain invalid.
		if _, present := actualHost[key]; !present && (key == "Sysctls" || key == "StorageOpt") {
			continue
		}
		if !emptyCollection(actualHost[key]) {
			return errEngine
		}
	}
	var mounts []jobMount
	if json.Unmarshal(expectedHost["Mounts"], &mounts) != nil {
		return errEngine
	}
	return verifyReportedMounts(obj["Mounts"], mounts)
}

func sameJSON(actual, want []byte) bool {
	var a, b any
	if len(actual) == 0 || json.Unmarshal(actual, &a) != nil || json.Unmarshal(want, &b) != nil {
		return false
	}
	encodedA, errA := json.Marshal(a)
	encodedB, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(encodedA, encodedB)
}

func sameEnvironment(actual, want []byte) bool {
	decode := func(data []byte) (map[string]string, bool) {
		var values []string
		if json.Unmarshal(data, &values) != nil || len(values) == 0 {
			return nil, false
		}
		result := make(map[string]string, len(values))
		for _, value := range values {
			key, item, ok := strings.Cut(value, "=")
			if !ok || key == "" {
				return nil, false
			}
			if _, duplicate := result[key]; duplicate {
				return nil, false
			}
			result[key] = item
		}
		return result, true
	}
	a, okA := decode(actual)
	b, okB := decode(want)
	if !okA || !okB || len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if other, exists := b[key]; !exists || other != value {
			return false
		}
	}
	return true
}

func emptyCollection(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	var value any
	if json.Unmarshal(data, &value) != nil {
		return false
	}
	switch v := value.(type) {
	case nil:
		return true
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	default:
		return false
	}
}

func verifyReportedMounts(data []byte, expected []jobMount) error {
	var mounts []json.RawMessage
	if json.Unmarshal(data, &mounts) != nil || len(mounts) < len(expected) {
		return errEngine
	}
	binds := make(map[string]jobMount, len(expected))
	for _, m := range expected {
		binds[m.Target] = m
	}
	seen := make(map[string]bool)
	for _, raw := range mounts {
		m, err := object(raw, "Type Name Source Destination Driver Mode RW Propagation")
		if err != nil {
			return errEngine
		}
		var kind, source, destination, propagation string
		var rw bool
		if field(m, "Type", &kind) != nil || field(m, "Source", &source) != nil || field(m, "Destination", &destination) != nil || field(m, "RW", &rw) != nil || field(m, "Propagation", &propagation) != nil || seen[destination] {
			return errEngine
		}
		seen[destination] = true
		for _, key := range []string{"Name", "Driver"} {
			if raw, exists := m[key]; exists && !sameJSON(raw, []byte(`""`)) {
				return errEngine
			}
		}
		switch kind {
		case "bind":
			want, ok := binds[destination]
			if !ok || source != want.Source || rw == want.ReadOnly || propagation != "rprivate" {
				return errEngine
			}
			mode := []byte(`"rw"`)
			if want.ReadOnly {
				mode = []byte(`"ro"`)
			}
			if raw, exists := m["Mode"]; exists && !sameJSON(raw, []byte(`""`)) && !sameJSON(raw, mode) {
				return errEngine
			}
			delete(binds, destination)
		case "tmpfs":
			if source != "" || !rw || propagation != "" || (destination != "/tmp" && destination != "/data/db" && destination != "/data/configdb") {
				return errEngine
			}
		default:
			return errEngine
		}
	}
	if len(binds) != 0 {
		return errEngine
	}
	return nil
}
