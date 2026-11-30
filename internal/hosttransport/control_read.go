// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// ControlReadTarget binds a read-only permission check to the original VM and
// control bucket. When present, the fixed check must succeed as the attached
// VM identity before the SSH shell can execute the host command. No controller
// credentials or tokens cross the SSH connection.
type ControlReadTarget = hostoperation.ControlReadTarget

// installedAgent is the signed release's agent. Its bytes are pinned by the
// release manifest digest in the path, which installation readback verifies.
func installedAgent(r Request) string {
	return r.Stack + "/.release-" + r.ReleaseSHA256 + "/ctrldb-agent"
}

// controlReadCommand prefixes an installed-host command with the installed
// agent's fixed control-object read. Both interpolations are validated: the
// agent path from the request pattern checks and the target as canonical
// base64, with no shell metacharacters. The command suffix is one of this
// package's fixed commands. Before installation, ctrldb-bootstrap performs the
// same check itself (see InstallBootstrap).
func controlReadCommand(r Request, command string) (string, error) {
	if r.ControlRead == nil || command == "" {
		return "", errSession
	}
	encoded, err := hostoperation.EncodeControlReadTarget(*r.ControlRead)
	if err != nil {
		return "", errSession
	}
	return "/usr/bin/sudo -n -- " + installedAgent(r) + " control-read --target " + encoded + " && " + command, nil
}
