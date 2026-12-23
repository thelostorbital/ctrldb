// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package walltime reads the clock for values that become durable records.
package walltime

import "time"

// Now returns the current UTC time without Go's monotonic clock reading.
// Records are written as JSON, which drops that reading, and are then compared
// with the original value using ==. A plain time.Now().UTC() never equals its
// own saved copy: every real service stop refused for that reason, just before
// its first signal (live attempts 171 to 179).
func Now() time.Time { return time.Now().UTC().Round(0) }
