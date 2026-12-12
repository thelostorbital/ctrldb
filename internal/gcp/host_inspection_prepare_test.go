// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"testing"
	"time"
)

func TestHostInspectionPreparationRefusesMissingAuthority(t *testing.T) {
	for _, client := range []*ReadClient{nil, {}, {clock: func() time.Time { return time.Now().UTC() }, boundary: &processBoundary{}}} {
		result, err := client.PrepareOriginalVMMaintenanceReview(context.Background(), OriginalVMMaintenancePreparationOptions{})
		if err == nil || result.Released || len(result.Preview.JSON()) != 0 {
			t.Fatal("missing authority accepted")
		}
	}
	for _, completion := range []*hostInspectionPreparationCompletion{nil, {}} {
		if data, err := completion.result(time.Now().UTC()); err == nil || len(data) != 0 {
			t.Fatal("unissued completion accepted")
		}
	}
}
