// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"path"
	"strings"

	"github.com/godbus/dbus/v5"
)

// Manager.Environment is systemd's effective global service environment (which
// includes DefaultEnvironment and set-environment), not PID1's entire environ.
// Unit EnvironmentFiles/PassEnvironment/PAMName are separately required empty.
// A unit's explicit PATH overrides this global PATH. Only locale settings may
// otherwise pass this policy; unknown settings stop, never modify, the manager.
// https://raw.githubusercontent.com/systemd/systemd/v255/src/core/dbus-manager.c
func (c *Client) checkEnvironment(ctx context.Context) error {
	var value dbus.Variant
	call := c.state.conn.Object(c.state.owner.Load().(string), managerPath).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, manager, "Environment")
	if call.Store(&value) != nil || value.Signature() != dbus.SignatureOf([]string{}) || c.state.untrusted.Load() || ctx.Err() != nil {
		return errManager
	}
	entries, ok := value.Value().([]string)
	if !ok || !safeManagerEnvironment(entries) {
		return errManager
	}
	return nil
}
func safeManagerEnvironment(entries []string) bool {
	if len(entries) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if len(entry) > 4096 {
			return false
		}
		key, value, ok := strings.Cut(entry, "=")
		if !ok || seen[key] || value == "" {
			return false
		}
		seen[key] = true
		switch key {
		case "PATH":
			for _, part := range strings.Split(value, ":") {
				if !path.IsAbs(part) || path.Clean(part) != part || strings.ContainsAny(part, "\x00\r\n\t ") {
					return false
				}
			}
		case "LANG", "LANGUAGE", "LC_ALL", "LC_ADDRESS", "LC_COLLATE", "LC_CTYPE", "LC_IDENTIFICATION", "LC_MEASUREMENT", "LC_MESSAGES", "LC_MONETARY", "LC_NAME", "LC_NUMERIC", "LC_PAPER", "LC_TELEPHONE", "LC_TIME":
			if len(value) > 128 {
				return false
			}
			for _, b := range []byte(value) {
				if (b < 'a' || b > 'z') && (b < 'A' || b > 'Z') && (b < '0' || b > '9') && !strings.ContainsRune("_.:@-", rune(b)) {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}
