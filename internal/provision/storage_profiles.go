// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"time"
)

// BucketStorageProfile records the intended pricing-relevant bucket shape.
// It is neither an observed bucket nor proof of retention, IAM, custody or
// cleanup. Protection and lifecycle settings require separate review; quantities
// must include every billed version and retention tail in the forecast interval.
// Archive transitions are not priced as STANDARD storage by this profile.
type BucketStorageProfile struct {
	ResourceID            string `json:"resourceId"`
	Name                  string `json:"name"`
	Project               string `json:"project"`
	Location              string `json:"location"`
	LocationType          string `json:"locationType"`
	DefaultStorageClass   string `json:"defaultStorageClass"`
	HierarchicalNamespace bool   `json:"hierarchicalNamespace"`
	Autoclass             bool   `json:"autoclass"`
}

func renderBucketStorageProfiles(resources []Resource) ([]BucketStorageProfile, error) {
	profiles := make([]BucketStorageProfile, 0, 4)
	for _, id := range []string{"audit", "control", "backup", "dr-backup"} {
		count := 0
		for _, r := range resources {
			if r.ID == id {
				if r.Kind != observation.ResourceBucket || r.Name == "" || r.Project == "" || r.Location == "" {
					return nil, rejected("storage profile resource")
				}
				count++
				profiles = append(profiles, BucketStorageProfile{ResourceID: id, Name: r.Name, Project: r.Project, Location: r.Location, LocationType: "region", DefaultStorageClass: "STANDARD"})
			}
		}
		if count != 1 {
			return nil, rejected("storage profile requires exactly one named bucket")
		}
	}
	return profiles, nil
}

// StorageProfiles returns only profiles saved in the immutable plan. An older
// plan must be regenerated to use a pricing profile it did not originally review.
func (p Plan) StorageProfiles(at time.Time) ([]BucketStorageProfile, error) {
	review, err := p.Review(at)
	if err != nil || review.Validity != "current" {
		return nil, rejected("storage profile review unavailable or expired")
	}
	var wire planWire
	if json.Unmarshal(p.encoded, &wire) != nil || len(wire.StorageProfiles) != 4 {
		return nil, rejected("saved storage profiles missing")
	}
	return wire.StorageProfiles, nil
}
