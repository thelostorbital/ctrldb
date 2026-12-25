// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestMaintenanceStepsNeverChangeACommand(t *testing.T) {
	saved := kernelLog
	kernelLog = filepath.Join(t.TempDir(), "absent")
	defer func() { kernelLog = saved }()
	if line := maintenanceStepLine("stop-services", "pbm signalled", 1500*time.Millisecond); line != "<3>ctrldb-agent maintenance: stop-services: pbm signalled at 1500 ms\n" {
		t.Fatal("unexpected step line", line)
	}
	refused := errors.New("refused")
	for _, want := range []error{nil, refused} {
		calls := 0
		receipt, err := timedMaintenanceCommand(func(_ context.Context, command MaintenanceCommand) (any, error) {
			calls++
			return command.Kind, want
		})(context.Background(), MaintenanceCommand{Kind: "finish"})
		if receipt != "finish" || !errors.Is(err, want) || calls != 1 {
			t.Fatal("reporting changed the command", receipt, err, calls)
		}
	}
}
