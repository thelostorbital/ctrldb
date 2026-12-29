// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func teardownComputePath(value string) string {
	for _, prefix := range []string{"https://www.googleapis.com/compute/v1/", "https://compute.googleapis.com/compute/v1/"} {
		if path, ok := strings.CutPrefix(value, prefix); ok {
			return path
		}
	}
	return ""
}

// Every attached disk must be part of this review and still be the recorded
// incarnation. Automatic deletion stays disabled: disks have their own steps.
func teardownInstanceDisks(read func(teardownTarget) (teardownObservation, error), base teardownTarget, vm provision.TeardownResource, resources []provision.TeardownResource, raw []byte) error {
	var instance struct {
		Zone  string `json:"zone"`
		Disks []struct {
			Source     string `json:"source"`
			AutoDelete *bool  `json:"autoDelete"`
		} `json:"disks"`
	}
	if json.Unmarshal(raw, &instance) != nil || instance.Disks == nil || teardownComputePath(instance.Zone) != "projects/"+base.Project+"/zones/"+vm.Location {
		return errTeardown
	}
	expected := map[string]provision.TeardownResource{}
	for _, r := range resources {
		if r.Kind != "compute-disk" {
			continue
		}
		if r.Location != vm.Location {
			return errTeardown
		}
		path := "projects/" + base.Project + "/zones/" + r.Location + "/disks/" + r.Name
		if _, exists := expected[path]; exists {
			return errTeardown
		}
		expected[path] = r
	}
	if len(instance.Disks) != len(expected) {
		return errTeardown
	}
	for _, attached := range instance.Disks {
		path := teardownComputePath(attached.Source)
		r, ok := expected[path]
		if !ok || attached.AutoDelete == nil || *attached.AutoDelete {
			return errTeardown
		}
		delete(expected, path)
		target, err := teardownReadTarget(base, r)
		if err != nil {
			return errTeardown
		}
		observation, err := read(target)
		var disk struct {
			ID      string   `json:"id"`
			Name    string   `json:"name"`
			Created string   `json:"creationTimestamp"`
			Zone    string   `json:"zone"`
			Users   []string `json:"users"`
		}
		if err != nil || !observation.Exists || json.Unmarshal(observation.Resource, &disk) != nil || disk.ID != r.ID || disk.Name != r.Name || !teardownSameTime(disk.Created, r.Created) || teardownComputePath(disk.Zone) != "projects/"+base.Project+"/zones/"+r.Location || len(disk.Users) != 1 || teardownComputePath(disk.Users[0]) != "projects/"+base.Project+"/zones/"+vm.Location+"/instances/"+vm.Name {
			return errTeardown
		}
	}
	return nil
}
