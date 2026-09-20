// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"encoding/json"
	"time"
)

// Observation contains only validated, non-secret state. A stopped process is
// not proof of database success, operation ownership, or permission to delete.
// The operator must retain exclusive control of the daemon: another authorized
// Docker client can start an exited container after an observation.
type Observation struct {
	id, daemon, status               string
	exitCode                         int
	exited                           bool
	createdAt, startedAt, finishedAt time.Time
}

func (o Observation) ContainerID() string { return o.id }
func (o Observation) DaemonID() string    { return o.daemon }
func (o Observation) Status() string      { return o.status }

// Exit reports a terminal process observation only for a non-restarting,
// normally exited container without active exec instances. It never releases
// a durable operation claim; script results and mutation outcomes need their
// own verification. The zero value does not report an exit.
func (o Observation) Exit() (code int, observed bool) { return o.exitCode, o.exited }

// Inspect accepts a full canonical container ID, never a name or short ID.
func (c *Client) Inspect(ctx context.Context, id string) (Observation, error) {
	if !fullID.MatchString(id) {
		return Observation{}, errEngine
	}
	data, err := c.get(ctx, api+"/containers/"+id+"/json")
	if err != nil {
		return Observation{}, err
	}
	observation, err := parseInspect(data, id, c.daemonID)
	if err != nil {
		c.Close()
		return Observation{}, errEngine
	}
	return observation, nil
}

type processState struct {
	Status                                       string
	Running, Paused, Restarting, OOMKilled, Dead bool
	Pid, ExitCode                                int
	Error, StartedAt, FinishedAt                 string
}

func parseInspect(data []byte, id, daemon string) (Observation, error) {
	obj, err := object(data, inspectKeys)
	if err != nil {
		return Observation{}, errEngine
	}
	var actual, created string
	var execIDs []string
	if field(obj, "Id", &actual) != nil || actual != id || field(obj, "Created", &created) != nil {
		return Observation{}, errEngine
	}
	// ExecIDs is explicitly nullable in API 1.52. Missing is not equivalent to
	// the daemon reporting no exec instances.
	if raw, exists := obj["ExecIDs"]; !exists || json.Unmarshal(raw, &execIDs) != nil {
		return Observation{}, errEngine
	}
	state, err := readState(obj["State"])
	if err != nil {
		return Observation{}, errEngine
	}
	host, err := object(obj["HostConfig"], hostKeys)
	if err != nil {
		return Observation{}, errEngine
	}
	restart, err := object(host["RestartPolicy"], "Name MaximumRetryCount")
	var policy string
	var retries int
	if err != nil || field(restart, "Name", &policy) != nil || field(restart, "MaximumRetryCount", &retries) != nil || retries < 0 {
		return Observation{}, errEngine
	}
	switch policy {
	case "no", "always", "unless-stopped", "on-failure":
	default:
		return Observation{}, errEngine
	}
	if policy != "on-failure" && retries != 0 {
		return Observation{}, errEngine
	}
	createdAt, err := time.Parse(time.RFC3339Nano, created)
	if err != nil || createdAt.IsZero() {
		return Observation{}, errEngine
	}
	observation := Observation{id: id, daemon: daemon, status: state.Status, exitCode: state.ExitCode, createdAt: createdAt}
	if state.Status == "exited" {
		start, startErr := time.Parse(time.RFC3339Nano, state.StartedAt)
		finish, finishErr := time.Parse(time.RFC3339Nano, state.FinishedAt)
		if startErr != nil || finishErr != nil || start.IsZero() || start.Before(createdAt) || finish.Before(start) {
			return Observation{}, errEngine
		}
		observation.startedAt, observation.finishedAt = start, finish
		observation.exited = policy == "no" && len(execIDs) == 0 && !state.OOMKilled && state.Error == ""
	}
	return observation, nil
}

func readState(data []byte) (processState, error) {
	obj, err := object(data, stateKeys)
	var s processState
	if err != nil {
		return s, errEngine
	}
	fields := map[string]any{"Status": &s.Status, "Running": &s.Running, "Paused": &s.Paused,
		"Restarting": &s.Restarting, "OOMKilled": &s.OOMKilled, "Dead": &s.Dead,
		"Pid": &s.Pid, "ExitCode": &s.ExitCode, "Error": &s.Error,
		"StartedAt": &s.StartedAt, "FinishedAt": &s.FinishedAt}
	for name, target := range fields {
		if field(obj, name, target) != nil {
			return s, errEngine
		}
	}
	if s.Pid < 0 || s.ExitCode < 0 || s.ExitCode > 255 {
		return s, errEngine
	}
	var valid bool
	switch s.Status {
	case "created", "exited":
		valid = !s.Running && !s.Paused && !s.Restarting && !s.Dead && s.Pid == 0
	case "running":
		valid = s.Running && !s.Paused && !s.Restarting && !s.Dead && s.Pid > 0
	case "paused":
		valid = s.Running && s.Paused && !s.Restarting && !s.Dead && s.Pid > 0
	case "restarting":
		valid = s.Restarting && !s.Paused && !s.Dead
	case "dead":
		valid = s.Dead && !s.Running && !s.Paused && !s.Restarting
	case "removing":
		valid = !s.Running && !s.Paused && !s.Restarting
	}
	if !valid {
		return s, errEngine
	}
	return s, nil
}
