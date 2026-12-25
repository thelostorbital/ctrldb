// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"time"
)

// kernelLog is where a maintenance session reports its fixed step names and
// durations. The kernel copies them to the VM's serial console, which stays
// readable when a refused session has closed. The lines hold no identifiers,
// paths, errors or evidence, and a failed write changes nothing.
var kernelLog = "/dev/kmsg"

func logMaintenanceStep(command, step string, elapsed time.Duration) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return
	}
	file, err := os.OpenFile(kernelLog, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer func() { _ = file.Close() }()
	_, _ = file.WriteString(maintenanceStepLine(command, step, elapsed))
}

// Priority 3 is printed on the console at every usual log level.
func maintenanceStepLine(command, step string, elapsed time.Duration) string {
	return fmt.Sprintf("<3>ctrldb-agent maintenance: %s: %s at %d ms\n", command, step, elapsed.Milliseconds())
}

// maintenanceSteps starts a clock for one command's fixed step names.
func maintenanceSteps(command string) func(step string) {
	started := time.Now()
	return func(step string) { logMaintenanceStep(command, step, time.Since(started)) }
}

// timedMaintenanceCommand reports how long each accepted command took. The
// kind is one of the protocol's fixed names (maintenanceProtocol.accepts).
func timedMaintenanceCommand(execute func(context.Context, MaintenanceCommand) (any, error)) func(context.Context, MaintenanceCommand) (any, error) {
	return func(ctx context.Context, command MaintenanceCommand) (any, error) {
		step := maintenanceSteps(command.Kind)
		receipt, err := execute(ctx, command)
		if err != nil {
			step("refused")
		} else {
			step("done")
		}
		return receipt, err
	}
}
