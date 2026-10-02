// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package provision

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

//go:embed boot_announcement.py
var bootAnnouncementProgram string

// The nonce is a public review binding, never a credential or proof of root.
// Deterministic derivation lets Parse reconstruct the exact reviewed payload.
func bootAnnouncementNonce(c config.ProvisioningConfiguration, account, inventory string, created time.Time) (string, error) {
	if c.Revision() == "" || account == "" || inventory == "" || created.IsZero() {
		return "", rejected("bootstrap announcement scope")
	}
	binding, err := json.Marshal([]string{"CtrlDBBootstrapAnnouncementV1", c.Revision(), account, inventory, created.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return "", rejected("bootstrap announcement binding")
	}
	digest := sha256.Sum256(binding)
	return hex.EncodeToString(digest[:]), nil
}

func bootAnnouncement(c config.ProvisioningConfiguration, account, inventory string, created time.Time) (string, error) {
	nonce, err := bootAnnouncementNonce(c, account, inventory, created)
	if err != nil {
		return "", err
	}
	quote := func(value string) string { raw, _ := json.Marshal(value); return string(raw) }
	// Isolated Python ignores inherited Python environment variables and paths.
	script := "#!/bin/sh\nset -eu\numask 077\nexec /usr/bin/python3 -I - <<'CTRLDB_BOOTSTRAP_PY'\n"
	script += fmt.Sprintf("PROJECT=%s\nZONE=%s\nNAME=%s\nNONCE=%s\n", quote(c.Project()), quote(c.Zone()), quote(c.Instance()), quote(nonce))
	return script + bootAnnouncementProgram + "\nCTRLDB_BOOTSTRAP_PY\n", nil
}
