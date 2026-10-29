// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"regexp"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/runner"
)

func googleInstanceAbsenceFilter(name string) string {
	escaped := strings.ReplaceAll(regexp.QuoteMeta(name), "-", `\-`)
	return `name eq ".*\b` + escaped + `\b.*"`
}

// The legacy name search is project-wide, including instances in other zones.
// Retain its short duplicate window and non-lock mutation invalidation.
func (c *ReadClient) readInstanceAbsence(ctx context.Context, common commandContext, name string) ([]byte, error) {
	target := struct {
		Identity googleIdentityTarget
		Name     string
	}{googleIdentityTarget{common.account, common.project, common.projectNumber}, name}
	if c == nil || ctx == nil || ctx.Err() != nil || !iamHumanAccountPattern.MatchString(common.account) || !iamProjectIDPattern.MatchString(common.project) || !validNetworkID(common.projectNumber) || !networkNamePattern.MatchString(name) || c.commandTimeout <= 0 || c.commandTimeout > readTimeout {
		return nil, googleInstanceInventoryFailure()
	}
	if c.googleIdentity == nil {
		return c.run(ctx, "VM absence", globalArguments(common, "compute", "instances", "list", exactNameFilter(name), "--format=json(id,name,zone)"))
	}
	result, err := c.reusedReadFor(ctx, "google-instance-absence", target, nil, readDedupWindow, func() (runner.Result, error) {
		bounded, cancel := context.WithTimeout(ctx, c.commandTimeout)
		defer cancel()
		raw, err := c.googleIdentity.selectedInstanceInventory(bounded, target.Identity, name)
		return runner.Result{Stdout: raw}, err
	})
	return result.Stdout, err
}
