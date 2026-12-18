// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"bytes"
	"testing"
	"time"
)

func TestDiskReviewDetachmentAndValidity(t *testing.T) {
	r, _ := requestFixture(t)
	r.BootImage = diskImageFixture(t, r)
	p, err := Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"boot-disk", "data-disk"} {
		request, err := p.DiskRequest(id, r.Now)
		if err != nil {
			t.Fatal(err)
		}
		original := p.JSON()
		request.Body[0] = '!'
		request.CreationPermissions[0].Permission = "changed"
		if request.ExpectedImage != nil {
			request.ExpectedImage.ID = "changed"
		}
		again, err := p.DiskRequest(id, r.Now)
		if err != nil || again.Body[0] != '{' || again.CreationPermissions[0].Permission == "changed" || !bytes.Equal(original, p.JSON()) {
			t.Fatal("mutable review")
		}
	}
	review, _ := p.Review(r.Now)
	for _, at := range []time.Time{time.Time{}, r.Now.Add(-time.Second), review.ExpiresAt} {
		if _, err := p.DiskRequest("boot-disk", at); err == nil {
			t.Fatal("invalid time accepted")
		}
	}
	if _, err := p.DiskRequest("foreign", r.Now); err == nil {
		t.Fatal("unknown disk accepted")
	}
	if _, err := (Plan{}).DiskRequest("boot-disk", r.Now); err == nil {
		t.Fatal("empty plan accepted")
	}
}
