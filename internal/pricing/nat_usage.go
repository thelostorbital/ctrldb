// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"encoding/json"
	"math/big"
)

// PublicNATUsage explicitly forecasts one interval with constant assigned-VM
// and external-address counts. Address allocation and traffic are assumptions,
// not facts inferred from AUTO_ONLY. Processed traffic includes both directions.
// Outbound network transfer and logging must be estimated separately.
// Above 32 assigned VMs the provider uses a different capped gateway charge;
// that larger topology is outside this single-node release profile.
type PublicNATUsage struct {
	Seconds       int64 `json:"seconds"`
	AssignedVMs   int64 `json:"assignedVMs"`
	ExternalIPs   int64 `json:"externalIPs"`
	InboundBytes  int64 `json:"inboundBytes"`
	OutboundBytes int64 `json:"outboundBytes"`
}

// BaseQuantity preserves exact aggregate seconds/bytes, including values larger
// than int64. Zero traffic does not erase allocated address or VM-time charges.
func (u PublicNATUsage) BaseQuantity(product PublicNATProduct) (json.Number, string, error) {
	if u.Seconds <= 0 || u.AssignedVMs < 0 || u.AssignedVMs > 32 || u.ExternalIPs < 0 || u.InboundBytes < 0 || u.OutboundBytes < 0 || (u.AssignedVMs > 0 && u.ExternalIPs == 0) || (u.AssignedVMs == 0 && (u.InboundBytes > 0 || u.OutboundBytes > 0)) {
		return "", "", ErrInvalidCatalogExpression
	}
	switch product {
	case PublicNATGateway:
		return json.Number(new(big.Int).Mul(big.NewInt(u.AssignedVMs), big.NewInt(u.Seconds)).String()), "s", nil
	case PublicNATIP:
		return json.Number(new(big.Int).Mul(big.NewInt(u.ExternalIPs), big.NewInt(u.Seconds)).String()), "s", nil
	case PublicNATData:
		return json.Number(new(big.Int).Add(big.NewInt(u.InboundBytes), big.NewInt(u.OutboundBytes)).String()), "By", nil
	default:
		return "", "", ErrUnpricedSelection
	}
}
