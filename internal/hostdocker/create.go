// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// CreationAuthority is supplied by the durable host operation, never by a CLI
// read-only command. BeforeCreate must consume its single-use approval, freshly
// verify claim/host/staged inputs, and fsync intent before returning. RecordCreated
// must fsync the authoritative receipt. Neither method may call this client.
// An implementation must refuse reuse even if a previous response was lost.
type CreationAuthority interface {
	BeforeCreate(context.Context, Job, string) error
	RecordCreated(context.Context, CreationReceipt) error
}

// CreationReceipt reports the identity returned by POST /containers/create.
// It is not proof that the container ran, that its mounts match, or that it may
// be removed. Warning text is deliberately excluded because it can hold paths
// or sensitive provider details.
type CreationReceipt struct {
	Schema      string    `json:"schema"`
	DaemonID    string    `json:"daemonId"`
	ContainerID string    `json:"containerId"`
	JobSHA256   string    `json:"jobSHA256"`
	Name        string    `json:"name"`
	ObservedAt  time.Time `json:"observedAt"`
	Warnings    int       `json:"warnings"`
}

// CreationEvidenceError preserves a returned provider identity when the job
// cannot proceed. Its receipt is investigation evidence only, never authority
// to start or delete. The caller should retain it in its outer audit record.
type CreationEvidenceError struct {
	receipt CreationReceipt
	message string
}

func (e *CreationEvidenceError) Error() string            { return e.message }
func (e *CreationEvidenceError) Receipt() CreationReceipt { return e.receipt }

// CreatedJob cannot be reconstructed from a name/label or user-supplied ID.
// Its identity comes from this connection's creation response and durable
// receipt. Starting and deleting require additional independent checks.
type CreatedJob struct {
	client    *Client
	job       Job
	receipt   CreationReceipt
	execution *executionState
}

func (j CreatedJob) Receipt() CreationReceipt { return j.receipt }

// CreateJob issues exactly one creation request for an immutable fixed job. It
// does not pull an image, start a container, adopt a name conflict, or retry.
// The approved image must already exist locally for linux/amd64. An ambiguous
// outcome preserves the operation claim; do not search by name and delete.
func CreateJob(ctx context.Context, c *Client, j Job, authority CreationAuthority) (CreatedJob, error) {
	if ctx == nil || c == nil || c.done == nil || authority == nil || j.digest == "" || len(j.body) == 0 || !time.Now().Before(j.request.ExpiresAt) {
		return CreatedJob{}, errors.New("missing or expired host job creation authority")
	}
	ctx, cancel := context.WithDeadline(ctx, j.request.ExpiresAt)
	defer cancel()
	query := url.Values{"name": {j.name}, "platform": {"linux/amd64"}}
	data, err := c.exchange(ctx, http.MethodPost, api+"/containers/create?"+query.Encode(), j.body, http.StatusCreated,
		func(current context.Context) error { return authority.BeforeCreate(current, j, c.daemonID) })
	if err != nil {
		return CreatedJob{}, errors.New("host job creation not verified; preserve claim and investigate")
	}
	obj, err := object(data, "Id Warnings")
	var id string
	if err != nil || field(obj, "Id", &id) != nil || !fullID.MatchString(id) {
		c.Close()
		return CreatedJob{}, errors.New("host job creation identity ambiguous; preserve claim and investigate")
	}
	// The API schema requires a warnings array. Preserve a proven returned ID
	// even if warning shape is unexpected, by recording an unsafe sentinel.
	warnings := -1
	var values []string
	if field(obj, "Warnings", &values) == nil {
		warnings = len(values)
	}
	receipt := CreationReceipt{"HostContainerCreationV1", c.daemonID, id, j.digest, j.name, walltime.Now(), warnings}
	// A canceled dispatch context cannot erase an already observed provider ID.
	// This bounded recording phase grants no permission for another mutation.
	recordCtx, recordCancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer recordCancel()
	if err := authority.RecordCreated(recordCtx, receipt); err != nil {
		c.Close()
		return CreatedJob{}, &CreationEvidenceError{receipt: receipt, message: "host job creation receipt not durable; preserve claim and investigate"}
	}
	if warnings != 0 {
		c.Close()
		return CreatedJob{}, &CreationEvidenceError{receipt: receipt, message: "host job created with unverified warnings; preserve claim and investigate"}
	}
	return CreatedJob{client: c, job: j, receipt: receipt, execution: &executionState{authority: authority, observationGate: make(chan struct{}, 1)}}, nil
}
