// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
	"time"
)

func TestMaintenanceConcreteReceiptCommandRefusalPoisonsSession(t *testing.T) {
	for _, kind := range []string{"begin", "empty refresh", "invalid session refresh"} {
		t.Run(kind, func(t *testing.T) {
			s := &maintenanceControllerSession{}
			var err error
			switch kind {
			case "begin":
				err = s.begin(time.Now().UTC())
			case "empty refresh":
				err = s.refresh(nil, time.Now().UTC())
			default:
				err = s.refresh([]byte(`{}`), time.Now().UTC())
			}
			if err == nil || !s.failed {
				t.Fatal("refusal left session reusable")
			}
		})
	}
	var missing *maintenanceControllerSession
	if missing.begin(time.Now().UTC()) == nil || missing.refresh(nil, time.Now().UTC()) == nil {
		t.Fatal("nil session accepted")
	}
}
