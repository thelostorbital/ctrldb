// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostsystemd

import (
	"context"
	"math"
	"path/filepath"
	"slices"

	"github.com/godbus/dbus/v5"
	"github.com/thelostorbital/ctrldb/internal/host"
)

type environmentFile struct {
	Path          string
	IgnoreMissing bool
}

type unitJob struct {
	ID   uint32
	Path dbus.ObjectPath
}
type execCommand struct {
	Path                                                       string
	Args, Flags                                                []string
	StartRealtime, StartMonotonic, ExitRealtime, ExitMonotonic uint64
	PID                                                        uint32
	Code, Status                                               int32
}
type unitProperty struct {
	Interface, Name string
	Value           any
}

// Verify settings systemd actually parsed, not just the source file checksum.
// The global manager environment is verified separately during discovery and
// revalidation. Runtime, mount and process isolation are still required to start.
func checkDefinition(ctx context.Context, c *Client, files host.EngineFiles, name, directory string) error {
	object := c.state.conn.Object(c.state.owner.Load().(string), unitPath(name))
	for _, property := range definitionProperties(files, name, directory) {
		var value dbus.Variant
		call := object.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, property.Interface, property.Name)
		if call.Store(&value) != nil || !matchesProperty(value, property.Value) || c.state.untrusted.Load() || ctx.Err() != nil {
			return errManager
		}
	}
	return nil
}
func definitionProperties(files host.EngineFiles, name, directory string) []unitProperty {
	state, binary, arg := "static", "/usr/bin/containerd", "--config="+files.StackDirectory()+"/engine/containerd.toml"
	unset := []string{}
	if name == files.UnitName() {
		state, binary, arg = "disabled", "/usr/bin/dockerd", "--config-file="+files.StackDirectory()+"/engine/daemon.json"
		unset = []string{"DOCKER_HOST", "DOCKER_DRIVER", "DOCKER_RAMDISK", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_TMPDIR", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"}
	}
	args := []string{binary, arg}
	if name == files.UnitName() {
		args = append(args, "--containerd-plugins-namespace="+filepath.Base(files.StackDirectory())+"-plugins")
	}
	unit, svc := service+".Unit", service+".Service"
	properties := []unitProperty{
		{unit, "Id", name}, {unit, "Names", []string{name}}, {unit, "Following", ""},
		{unit, "LoadState", "loaded"}, {unit, "ActiveState", "inactive"}, {unit, "SubState", "dead"},
		{unit, "FragmentPath", filepath.Join(directory, name)}, {unit, "SourcePath", ""},
		{unit, "DropInPaths", []string{}}, {unit, "Transient", false}, {unit, "UnitFileState", state},
		{unit, "Job", unitJob{0, dbus.ObjectPath("/")}},
		{svc, "Type", "notify"}, {svc, "NotifyAccess", "main"}, {svc, "User", "root"}, {svc, "Group", "root"},
		{svc, "Delegate", true}, {svc, "TasksMax", uint64(math.MaxUint64)}, {svc, "LimitNPROC", uint64(math.MaxUint64)}, {svc, "LimitCORE", uint64(0)}, {svc, "OOMScoreAdjust", int32(-500)}, {svc, "TimeoutStartUSec", uint64(120000000)}, {svc, "TimeoutStopUSec", uint64(120000000)},
		{svc, "DynamicUser", false}, {svc, "Restart", "no"}, {svc, "KillMode", "process"},
		{svc, "MainPID", uint32(0)}, {svc, "ControlPID", uint32(0)}, {svc, "ExecMainPID", uint32(0)},
		{svc, "UMask", uint32(0077)}, {svc, "RuntimeDirectoryMode", uint32(0700)}, {svc, "StateDirectoryMode", uint32(0700)},
		{svc, "RuntimeDirectory", []string{filepath.Base(files.RuntimeDirectory())}},
		{svc, "StateDirectory", []string{filepath.Base(files.StateDirectory())}},
		{svc, "RuntimeDirectoryPreserve", "yes"}, {svc, "RootDirectory", ""}, {svc, "RootImage", ""},
		{svc, "Environment", []string{"PATH=/usr/bin:/usr/sbin"}},
		{svc, "EnvironmentFiles", []environmentFile{}}, {svc, "PassEnvironment", []string{}}, {svc, "PAMName", ""},
		{svc, "UnsetEnvironment", unset},
		{svc, "ExecStartEx", []execCommand{{Path: binary, Args: args, Flags: []string{}}}},
	}
	for _, name := range []string{"ExecConditionEx", "ExecStartPreEx", "ExecStartPostEx", "ExecReloadEx", "ExecStopEx", "ExecStopPostEx"} {
		properties = append(properties, unitProperty{svc, name, []execCommand{}})
	}
	return properties
}
func matchesProperty(value dbus.Variant, expected any) bool {
	if value.Signature() != dbus.SignatureOf(expected) {
		return false
	}
	switch want := expected.(type) {
	case string:
		got, ok := value.Value().(string)
		return ok && got == want
	case bool:
		got, ok := value.Value().(bool)
		return ok && got == want
	case uint32:
		got, ok := value.Value().(uint32)
		return ok && got == want
	case uint64:
		got, ok := value.Value().(uint64)
		return ok && got == want
	case int32:
		got, ok := value.Value().(int32)
		return ok && got == want
	case []string:
		got, ok := value.Value().([]string)
		return ok && slices.Equal(got, want)
	case []environmentFile:
		var got []environmentFile
		return value.Store(&got) == nil && slices.Equal(got, want)
	case unitJob:
		var got unitJob
		return value.Store(&got) == nil && got == want
	case []execCommand:
		var got []execCommand
		if value.Store(&got) != nil || len(got) != len(want) {
			return false
		}
		for i, command := range got {
			other := want[i]
			if command.Path != other.Path || !slices.Equal(command.Args, other.Args) || !slices.Equal(command.Flags, other.Flags) || command.StartRealtime != other.StartRealtime || command.StartMonotonic != other.StartMonotonic || command.ExitRealtime != other.ExitRealtime || command.ExitMonotonic != other.ExitMonotonic || command.PID != other.PID || command.Code != other.Code || command.Status != other.Status {
				return false
			}
		}
		return true
	default:
		return false
	}
}
