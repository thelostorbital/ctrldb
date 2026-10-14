// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"time"
)

// IAM evaluation of a resource this apply has just created can lag its
// creation (live 2026-10-14: a subnet's parent-network permission was
// refused seconds after the network was created and granted a minute
// later). A permission read that completes with a refusal is therefore
// repeated a bounded number of times inside its own deadline. A read that
// fails, or a refusal that persists, is returned as observed; identity and
// dependency brackets around the read stay single and strict. Nothing is
// written meanwhile.
var (
	permissionSettleAttempts = 6
	permissionSettleDelay    = 10 * time.Second
)

func settleGrant[T interface{ granted() bool }](ctx context.Context, clock func() time.Time, until time.Time, read func() (T, error)) (T, error) {
	var result T
	var err error
	for i := 0; i < permissionSettleAttempts; i++ {
		if i > 0 && (ctx.Err() != nil || !clock().UTC().Add(permissionSettleDelay).Before(until) || waitAcquisitionAccess(ctx, permissionSettleDelay) != nil) {
			break
		}
		if result, err = read(); err != nil || result.granted() {
			return result, err
		}
	}
	return result, nil
}
