// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const logResponseLimit = 16 << 10
const stdoutLimit = 4096

// CompletionAuthority validates the exact fixed script result and durably
// records it with the matching start and process-exit observation. Raw output
// must never be logged before canonical result validation succeeds.
type CompletionAuthority interface {
	RecordCompleted(context.Context, CompletionReceipt, []byte) error
}

type CompletionReceipt struct {
	Schema                     string    `json:"schema"`
	DaemonID                   string    `json:"daemonId"`
	ContainerID                string    `json:"containerId"`
	JobSHA256                  string    `json:"jobSHA256"`
	ProviderCreatedAt          time.Time `json:"providerCreatedAt"`
	ProcessStartedAt           time.Time `json:"processStartedAt"`
	ProcessFinishedAt          time.Time `json:"processFinishedAt"`
	ObservedAt                 time.Time `json:"observedAt"`
	ExitCode                   int       `json:"exitCode"`
	StdoutSHA256               string    `json:"stdoutSHA256"`
	ProviderQuiescenceVerified bool      `json:"providerQuiescenceVerified"`
}

// CompletedJob has a durably validated script result and matching process exit.
// The container and its mounts still exist; cleanup and claim release require
// further checks. Failed script results may also be recorded successfully.
type CompletedJob struct {
	started StartedJob
	receipt CompletionReceipt
}

func (j CompletedJob) Receipt() CompletionReceipt { return j.receipt }

// Collect polls the existing container without restarting or stopping it. A
// deadline while still running leaves the same operation outstanding. Once
// exit is observed, failed collection/recording requires investigation, not retry.
// Even after approval expiry, observation may continue within the caller's bound.
func (j StartedJob) Collect(ctx context.Context, maximum time.Duration) (CompletedJob, error) {
	if ctx == nil || maximum <= 0 || maximum > 5*time.Minute || j.created.execution == nil || j.created.client == nil || j.receipt.Schema != "HostContainerStartV1" {
		return CompletedJob{}, errors.New("invalid bounded container observation")
	}
	ctx, cancel := context.WithTimeout(ctx, maximum)
	defer cancel()
	state := j.created.execution
	select {
	case state.observationGate <- struct{}{}:
		defer func() { <-state.observationGate }()
	case <-ctx.Done():
		return CompletedJob{}, errors.New("container observation interrupted; preserve claim")
	}
	if state.completionAttempted {
		return CompletedJob{}, errors.New("container completion already attempted")
	}
	authority, ok := state.authority.(CompletionAuthority)
	if !ok {
		return CompletedJob{}, errors.New("missing durable container completion authority")
	}
	observation, err := j.awaitExit(ctx)
	if err != nil {
		if ctx.Err() == nil {
			state.completionAttempted = true
		}
		return CompletedJob{}, err
	}
	state.completionAttempted = true
	client := j.created.client
	raw, err := client.exchangeResponse(ctx, http.MethodGet, api+"/containers/"+j.receipt.ContainerID+"/logs?follow=false&stderr=true&stdout=true&tail=all&timestamps=false", nil, http.StatusOK, nil, true, logResponseLimit)
	if err != nil {
		return CompletedJob{}, errors.New("container logs unavailable; preserve claim and investigate")
	}
	defer clear(raw)
	stdout, err := decodeJobLogs(raw)
	if err != nil {
		return CompletedJob{}, err
	}
	defer clear(stdout)
	after, err := client.Inspect(ctx, j.receipt.ContainerID)
	if err != nil || after != observation {
		return CompletedJob{}, errors.New("container changed during log collection; preserve claim and investigate")
	}
	sum := sha256.Sum256(stdout)
	receipt := CompletionReceipt{"HostContainerCompletionV1", j.receipt.DaemonID, j.receipt.ContainerID, j.receipt.JobSHA256, observation.createdAt, observation.startedAt, observation.finishedAt, walltime.Now(), observation.exitCode, hex.EncodeToString(sum[:]), false}
	recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer recordCancel()
	if err := authority.RecordCompleted(recordCtx, receipt, stdout); err != nil {
		return CompletedJob{}, errors.New("container result not durably verified; preserve claim and investigate")
	}
	return CompletedJob{started: j, receipt: receipt}, nil
}

func (j StartedJob) awaitExit(ctx context.Context) (Observation, error) {
	for {
		if ctx.Err() != nil {
			return Observation{}, errors.New("container exit not observed before deadline; preserve claim")
		}
		observed, err := j.created.client.Inspect(ctx, j.receipt.ContainerID)
		if err != nil {
			return Observation{}, errors.New("container execution observation unavailable; preserve claim")
		}
		if !observed.createdAt.Equal(j.receipt.ProviderCreatedAt) {
			return Observation{}, errors.New("container creation identity changed")
		}
		if _, exited := observed.Exit(); exited {
			if observed.startedAt.After(j.receipt.ObservedAt) {
				return Observation{}, errors.New("container restarted after recorded start")
			}
			return observed, nil
		}
		if observed.Status() != "running" {
			return Observation{}, errors.New("container is not in the expected execution state; preserve claim")
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return Observation{}, errors.New("container exit not observed before deadline; preserve claim")
		case <-timer.C:
		}
	}
}

// Fixed non-TTY jobs produce Docker's eight-byte framed stream. Stderr or
// unknown channels are not interpreted as success and never escape in errors.
func decodeJobLogs(data []byte) ([]byte, error) {
	stdout := make([]byte, 0, stdoutLimit)
	valid := false
	defer func() {
		if !valid {
			clear(stdout)
		}
	}()
	frames := 0
	for len(data) != 0 {
		frames++
		if frames > 128 || len(data) < 8 || data[0] != 1 || data[1] != 0 || data[2] != 0 || data[3] != 0 {
			return nil, errors.New("unexpected container log stream; preserve claim")
		}
		size := uint64(binary.BigEndian.Uint32(data[4:8]))
		if size == 0 || size > uint64(len(data)-8) || size > uint64(stdoutLimit-len(stdout)) {
			return nil, errors.New("truncated or excessive container output; preserve claim")
		}
		stdout = append(stdout, data[8:8+int(size)]...)
		data = data[8+int(size):]
	}
	if len(stdout) == 0 {
		return nil, errors.New("container script result missing; preserve claim")
	}
	valid = true
	return stdout, nil
}
