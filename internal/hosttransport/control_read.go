// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

// ControlReadTarget binds a read-only permission check to the original VM and
// control bucket. When present, the fixed check must succeed as the attached
// VM identity before the SSH shell can execute the host command. No controller
// credentials or tokens cross the SSH connection.
type ControlReadTarget struct {
	Control        hostlock.Target `json:"control"`
	InstanceID     string          `json:"instanceId"`
	Instance       string          `json:"instance"`
	Zone           string          `json:"zone"`
	ServiceAccount string          `json:"serviceAccount"`
}

var controlReadName = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
var controlReadZone = regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]$`)
var controlReadAccount = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

func (t ControlReadTarget) Valid() bool {
	id, err := strconv.ParseUint(t.InstanceID, 10, 64)
	local, suffix, found := strings.Cut(t.ServiceAccount, "@")
	return t.Control.Valid() && err == nil && id > 0 && strconv.FormatUint(id, 10) == t.InstanceID &&
		controlReadName.MatchString(t.Instance) && controlReadZone.MatchString(t.Zone) && found &&
		controlReadAccount.MatchString(local) && suffix == t.Control.Project+".iam.gserviceaccount.com"
}

//go:embed control_read.py
var controlReadProgram []byte

func controlReadCommand(t ControlReadTarget, command string) (string, error) {
	if !t.Valid() || command == "" {
		return "", errSession
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return "", errSession
	}
	// Both interpolations are base64, with no shell metacharacters. The command
	// suffix is one of this package's fixed, independently validated commands.
	return `/usr/bin/python3 -I -c 'import base64;exec(base64.b64decode("` + base64.StdEncoding.EncodeToString(controlReadProgram) + `"))' ` + base64.StdEncoding.EncodeToString(raw) + " && " + command, nil
}
