// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestStorageProfilesBindEveryBucketAndIndependentDRLocation(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	profiles, err := p.StorageProfiles(r.Now)
	if err != nil || len(profiles) != 4 {
		t.Fatal(err)
	}
	review, err := p.Review(r.Now)
	if err != nil {
		t.Fatal(err)
	}
	home := ""
	dr := ""
	for _, v := range profiles {
		if v.LocationType != "region" || v.DefaultStorageClass != "STANDARD" || v.HierarchicalNamespace || v.Autoclass {
			t.Fatal("unpriced shape")
		}
		found := false
		for _, resource := range review.Resources {
			if resource.ID == v.ResourceID {
				found = resource.Name == v.Name && resource.Project == v.Project && resource.Location == v.Location
			}
		}
		if !found {
			t.Fatal("profile detached from bucket")
		}
		if v.ResourceID == "backup" {
			home = v.Location
		}
		if v.ResourceID == "dr-backup" {
			dr = v.Location
		}
	}
	if home == "" || dr == "" || home == dr {
		t.Fatal("DR region not independent")
	}
	profiles[0].Name = "foreign"
	again, err := p.StorageProfiles(r.Now)
	if err != nil || again[0].Name == "foreign" {
		t.Fatal("aliased profile")
	}
	if _, err := p.StorageProfiles(r.Now.Add(time.Hour)); err == nil {
		t.Fatal("expired profile accepted")
	}
}
func TestStorageProfilesRejectRehashedDriftAndPreserveOldPlans(t *testing.T) {
	r, _ := requestFixture(t)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*BucketStorageProfile){func(v *BucketStorageProfile) { v.Name = "foreign" }, func(v *BucketStorageProfile) { v.Project = "other-project" }, func(v *BucketStorageProfile) { v.Location = "asia-south1" }, func(v *BucketStorageProfile) { v.DefaultStorageClass = "ARCHIVE" }, func(v *BucketStorageProfile) { v.LocationType = "dual-region" }, func(v *BucketStorageProfile) { v.Autoclass = true }, func(v *BucketStorageProfile) { v.HierarchicalNamespace = true }} {
		var w planWire
		if err := json.Unmarshal(p.JSON(), &w); err != nil {
			t.Fatal(err)
		}
		mutate(&w.StorageProfiles[0])
		if _, err := Parse(rehashNetworkPlan(t, w)); err == nil {
			t.Fatal("rehashed storage change accepted")
		}
	}
	var w planWire
	if err := json.Unmarshal(p.JSON(), &w); err != nil {
		t.Fatal(err)
	}
	w.StorageProfiles = w.StorageProfiles[:3]
	if _, err := Parse(rehashNetworkPlan(t, w)); err == nil {
		t.Fatal("partial profile set accepted")
	}
	w.StorageProfiles = nil
	old := rehashNetworkPlan(t, w)
	parsed, err := Parse(old)
	if err != nil || !bytes.Equal(old, parsed.JSON()) {
		t.Fatal("old plan changed", err)
	}
	if _, err := parsed.StorageProfiles(r.Now); err == nil {
		t.Fatal("old plan gained profiles")
	}
}
