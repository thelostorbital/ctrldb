// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

// The fake gcloud fixture still answers these identity commands for the
// emulated official clients; production no longer renders them.

func authArguments(ctx commandContext) []string {
	return globalArguments(ctx, "auth", "list", "--filter=account="+ctx.account, "--format=json(account)")
}

func configurationArguments(ctx commandContext) []string {
	return globalArguments(ctx, "config", "list", "--format=json(core.account,core.project,auth.impersonate_service_account)")
}

func projectArguments(ctx commandContext) []string {
	return globalArguments(ctx, "projects", "describe", ctx.project, "--format=json(projectId,projectNumber,lifecycleState)")
}

// objectURL is the gs:// form fixtures use to key pinned object reads.
func objectURL(bucket string, object string) string { return "gs://" + bucket + "/" + object }
