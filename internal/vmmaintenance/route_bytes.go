// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package vmmaintenance

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

const MaxRouteBytes = 4096

var routeHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var errRouteBytes = errors.New("invalid VM maintenance route byte evidence")

// RouteBytes reports bounded, generation-specific comparison of every selected
// current home/DR recovery object. The controller must derive it from fresh
// provider reads; parsing or receiving this document grants no stop authority.
type RouteBytes struct {
	Schema              string    `json:"schema"`
	HistorySHA256       string    `json:"historySHA256"`
	InputSHA256         string    `json:"inputSHA256"`
	ByteReceiptSHA256   string    `json:"byteReceiptSHA256"`
	HomeRouteSHA256     string    `json:"homeRouteSHA256"`
	SelectedPairsSHA256 string    `json:"selectedPairsSHA256"`
	VerifiedPairsSHA256 string    `json:"verifiedPairsSHA256"`
	Objects             int       `json:"objects"`
	DownloadedBytes     int64     `json:"downloadedBytes"`
	ObservedAt          time.Time `json:"observedAt"`
	CompletedAt         time.Time `json:"completedAt"`
	ValidUntil          time.Time `json:"validUntil"`
}

func (v RouteBytes) ValidAt(now time.Time) bool {
	if v.Schema != "OriginalVMMaintenanceRouteBytesV1" || v.Objects < 4 || v.Objects > 20000 ||
		v.DownloadedBytes < int64(2*v.Objects) || v.DownloadedBytes > 1<<40 ||
		now.IsZero() || now.Location() != time.UTC ||
		v.ObservedAt.IsZero() || v.ObservedAt.Location() != time.UTC ||
		v.CompletedAt.IsZero() || v.CompletedAt.Location() != time.UTC ||
		v.ValidUntil.IsZero() || v.ValidUntil.Location() != time.UTC ||
		v.CompletedAt.Before(v.ObservedAt) || v.ValidUntil.After(v.ObservedAt.Add(MaxRouteBytesLifetime)) ||
		v.ValidUntil.Before(v.CompletedAt) || now.Before(v.CompletedAt) || !now.Before(v.ValidUntil) {
		return false
	}
	for _, value := range []string{v.HistorySHA256, v.InputSHA256, v.ByteReceiptSHA256, v.HomeRouteSHA256,
		v.SelectedPairsSHA256, v.VerifiedPairsSHA256} {
		if !routeHashPattern.MatchString(value) {
			return false
		}
	}
	return true
}

func (v RouteBytes) Matches(history, input, receipt string, now time.Time) bool {
	return v.ValidAt(now) && v.HistorySHA256 == history && v.InputSHA256 == input && v.ByteReceiptSHA256 == receipt
}

// ParseRouteBytes requires exact canonical JSON, so unknown, duplicate,
// trailing or non-UTC representations cannot become durable evidence.
func ParseRouteBytes(raw []byte, now time.Time) (RouteBytes, error) {
	if len(raw) == 0 || len(raw) > MaxRouteBytes {
		return RouteBytes{}, errRouteBytes
	}
	var v RouteBytes
	if json.Unmarshal(raw, &v) != nil {
		return RouteBytes{}, errRouteBytes
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) || !v.ValidAt(now) {
		return RouteBytes{}, errRouteBytes
	}
	return v, nil
}

// MaxRouteBytesLifetime bounds a route-bytes proof's validity from its
// observation (owner decision 2026-12-06; was five minutes), on the
// controller and the host: the fresh provider check that must follow it
// takes about four minutes at live provider speed.
const MaxRouteBytesLifetime = 10 * time.Minute
