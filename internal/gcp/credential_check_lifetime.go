// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import "time"

// credentialCheckLifetime is how long the checks a short-lived login
// certificate depends on stay fresh: login permissions, the OS Login profile,
// the VM host key, the disk attachment binding and the disk resize permission
// (owner decision 2026-12-05; previously one minute). Collecting them all
// takes about 90-120 s at live provider speed, and each must still be fresh
// when the certificate is requested. Other evidence keeps its own limits.
const credentialCheckLifetime = 3 * time.Minute
