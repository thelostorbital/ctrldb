// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"net/http"
	"net/netip"
	"time"
)

// The initial supported service uses one NIC and its GCE-reported hostname.
// Bind checks surround the reads with the original project/VM/disk identity.
// This does not authorize DNS changes, grant application access or replace the
// controller's exact VPC/subnet/firewall and provider disk-incarnation checks.
func verifyMongoNetwork(ctx context.Context, client *http.Client, request Request, address netip.Addr) error {
	defer phaseSince(ctx, "mongo-network", time.Now())
	if ctx == nil || client == nil || !address.Is4() || !address.IsPrivate() || ctx.Err() != nil {
		return errHostIdentity
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if verifyHostIdentity(ctx, client, request) != nil {
		return errHostIdentity
	}
	nics, err := metadataValue(ctx, client, "instance/network-interfaces/")
	if err != nil || nics != "0/\n" {
		return errHostIdentity
	}
	ip, err := metadataValue(ctx, client, "instance/network-interfaces/0/ip")
	if err != nil || ip != address.String() {
		return errHostIdentity
	}
	hostname, err := metadataValue(ctx, client, "instance/hostname")
	if err != nil || hostname != request.MemberDNS || verifyHostIdentity(ctx, client, request) != nil {
		return errHostIdentity
	}
	for _, expected := range []struct{ key, value string }{
		{"instance/network-interfaces/", nics},
		{"instance/network-interfaces/0/ip", ip},
		{"instance/hostname", hostname},
	} {
		again, err := metadataValue(ctx, client, expected.key)
		if err != nil || again != expected.value {
			return errHostIdentity
		}
	}
	return nil
}
