// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	_ "embed"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed iam_sdk_delete.py
var sdkIAMRoleDeleteProgram string

type sdkIAMRoleDeleteTarget struct {
	Account string `json:"account"`
	Project string `json:"project"`
	RoleID  string `json:"roleId"`
	Etag    string `json:"etag"`
}

func (t sdkIAMRoleDeleteTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && iamRoleIDPattern.MatchString(t.RoleID) && iamEtagPattern.MatchString(t.Etag)
}
func isSDKRoleDelete(args []string) bool {
	return len(args) >= 3 && equalStrings(args[:3], []string{"iam", "roles", "delete"})
}
func parseSDKRoleDelete(args []string) (sdkIAMRoleDeleteTarget, error) {
	invalid := iamError(IAMFailureInvalid, "conditional role deletion")
	if len(args) != 10 || !isSDKRoleDelete(args) {
		return sdkIAMRoleDeleteTarget{}, invalid
	}
	values := map[string]string{}
	for _, arg := range args[4:] {
		k, v, _ := strings.Cut(arg, "=")
		if _, ok := values[k]; ok {
			return sdkIAMRoleDeleteTarget{}, invalid
		}
		values[k] = v
	}
	quiet, ok := values["--quiet"]
	if !ok || quiet != "" || values["--verbosity"] != "error" || values["--format"] != strings.TrimPrefix(iamRoleFields, "--format=") {
		return sdkIAMRoleDeleteTarget{}, invalid
	}
	t := sdkIAMRoleDeleteTarget{values["--account"], values["--project"], args[3], values["--etag"]}
	for _, key := range []string{"--account", "--project", "--etag", "--format", "--quiet", "--verbosity"} {
		delete(values, key)
	}
	if len(values) != 0 || !t.valid() {
		return sdkIAMRoleDeleteTarget{}, invalid
	}
	return t, nil
}

// Reuse the pinned interpreter discovery already used by the storage adapter;
// only fixed typed programs are admitted by this IAM boundary.
type iamSDKBoundary struct{ runtime storageSDKBoundary }

func (b *iamSDKBoundary) prepareRoleDeletion(ctx context.Context) error {
	return b.runtime.prepareBucketCreation(ctx)
}
func (b *iamSDKBoundary) Run(ctx context.Context, request runner.Request) (runner.Result, error) {
	if isSDKIAMContext(request.Arguments) {
		target, err := parseSDKIAMContext(request.Arguments)
		if err != nil {
			return runner.Result{}, err
		}
		if err := b.prepareIAMContext(ctx); err != nil {
			return runner.Result{}, err
		}
		b.runtime.mutex.Lock()
		runtime := b.runtime.runtime
		b.runtime.mutex.Unlock()
		return b.runtime.process.runSDKIAMContext(ctx, request, runtime, target)
	}
	if !isSDKRoleDelete(request.Arguments) {
		return b.runtime.process.Run(ctx, request)
	}
	target, err := parseSDKRoleDelete(request.Arguments)
	if err != nil {
		return runner.Result{}, err
	}
	b.runtime.mutex.Lock()
	runtime := b.runtime.runtime
	b.runtime.mutex.Unlock()
	return b.runtime.process.runSDKRoleDelete(ctx, request, runtime, target)
}
