// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"slices"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
)

// Verify the unchanged parsed definition plus a live notify-service invocation.
// PID and InvocationID are reread to reject a restart during the observation.
// startStatusMatches accepts the command status of the running process, or no
// status at all: a manager reload, as package updates run, keeps MainPID and
// ExecMainPID (checked by the caller) but clears this per-command copy. A
// partial status is refused.
func startStatusMatches(cmd execCommand, pid uint32) bool {
	return cmd.PID == pid && cmd.StartRealtime != 0 && cmd.StartMonotonic != 0 ||
		cmd.PID == 0 && cmd.StartRealtime == 0 && cmd.StartMonotonic == 0
}

func checkRunningDefinition(ctx context.Context, c *Client, files host.EngineFiles, name, directory string) (uint32, string, error) {
	return checkRunningBootDefinition(ctx, c, files, name, directory, false)
}
func checkRunningBootDefinition(ctx context.Context, c *Client, files host.EngineFiles, name, directory string, enabled bool) (uint32, string, error) {
	fail := func() (uint32, string, error) { return 0, "", errManager }
	obj := c.state.conn.Object(c.state.owner.Load().(string), unitPath(name))
	get := func(iface, key string) (dbus.Variant, error) {
		var v dbus.Variant
		err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, iface, key).Store(&v)
		return v, err
	}
	for _, p := range definitionProperties(files, name, directory) {
		switch p.Name {
		case "ActiveState", "SubState", "MainPID", "ExecMainPID", "ExecStartEx":
			continue
		}
		if enabled && name == files.UnitName() && p.Name == "UnitFileState" {
			// This property may be cached until daemon-reload. The manager
			// file listing and exact filesystem link are checked separately.
			continue
		}
		v, err := get(p.Interface, p.Name)
		if err != nil || !matchesProperty(v, p.Value) || c.state.untrusted.Load() {
			return fail()
		}
	}
	unit, svc := service+".Unit", service+".Service"
	for _, p := range []unitProperty{{unit, "ActiveState", "active"}, {unit, "SubState", "running"}, {svc, "Result", "success"}, {svc, "ControlGroup", "/system.slice/" + name}} {
		v, err := get(p.Interface, p.Name)
		if err != nil || !matchesProperty(v, p.Value) {
			return fail()
		}
	}
	pidV, err := get(svc, "MainPID")
	if err != nil {
		return fail()
	}
	pid, ok := pidV.Value().(uint32)
	if !ok || pid <= 1 {
		return fail()
	}
	execPID, err := get(svc, "ExecMainPID")
	if err != nil || !matchesProperty(execPID, pid) {
		return fail()
	}
	invocationV, err := get(unit, "InvocationID")
	if err != nil {
		return fail()
	}
	bytes, ok := invocationV.Value().([]byte)
	if !ok {
		return fail()
	}
	invocation := invocationHex(bytes)
	if invocation == "" {
		return fail()
	}
	value, err := get(svc, "ExecStartEx")
	if err != nil || value.Signature() != dbus.SignatureOf([]execCommand{}) {
		return fail()
	}
	var commands []execCommand
	if value.Store(&commands) != nil || len(commands) != 1 {
		return fail()
	}
	var expected execCommand
	for _, p := range definitionProperties(files, name, directory) {
		if p.Name == "ExecStartEx" {
			expected = p.Value.([]execCommand)[0]
		}
	}
	cmd := commands[0]
	if cmd.Path != expected.Path || !slices.Equal(cmd.Args, expected.Args) || !slices.Equal(cmd.Flags, expected.Flags) || !startStatusMatches(cmd, pid) || cmd.ExitRealtime != 0 || cmd.ExitMonotonic != 0 || cmd.Code != 0 || cmd.Status != 0 {
		return fail()
	}
	again, err := get(svc, "MainPID")
	if err != nil || !matchesProperty(again, pid) {
		return fail()
	}
	again, err = get(unit, "InvocationID")
	if err != nil {
		return fail()
	}
	final, ok := again.Value().([]byte)
	if !ok || invocationHex(final) != invocation || ctx.Err() != nil || c.state.untrusted.Load() {
		return fail()
	}
	return pid, invocation, nil
}
