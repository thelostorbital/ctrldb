// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

// LiveApplyRefusal is the exact message every apply invocation prints until
// execution/recovery integration and provider deletion safety are complete.
// Local envelope confirmation cannot bypass this independent execution gate.
const LiveApplyRefusal = "live apply not authorized in this build"

func (run *invocation) apply(_ []string) int {
	run.errorf("%s", LiveApplyRefusal)
	return ExitPreconditionFailed
}
