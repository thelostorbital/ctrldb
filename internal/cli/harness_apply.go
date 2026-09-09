// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

// LiveApplyRefusal is the exact message every apply invocation prints until
// M1-09b wires live adapters, the live T8 verifier, and the section 6 packet
// approval. No flag, environment variable, or plan can bypass it.
const LiveApplyRefusal = "live apply not authorized in this build"

func (run *invocation) apply(_ []string) int {
	run.errorf("%s", LiveApplyRefusal)
	return ExitPreconditionFailed
}
