// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostlock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/thelostorbital/ctrldb/internal/domain"
)

var ErrHeldUnavailable = errors.New("host maintenance ownership unavailable or discontinuous")
var heldProject = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
var heldOperation = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
var heldPlan = regexp.MustCompile(`^plan-[0-9a-f]{16}$`)
var heldHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var heldSession = regexp.MustCompile(`^[0-9a-f]{32}$`)
var heldWorkstation = regexp.MustCompile(`^ws-[0-9a-f]{32}$`)
var heldHostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
var heldPrincipal = regexp.MustCompile(`^[^[:space:]@]+@[^[:space:]@]+$`)

// This closed reader mirrors the deployment-held control.LockRecordV2 wire.
// Keep the cross-package writer/reader test with any schema change. Bootstrap,
// released and future unknown workflows cannot authorize host maintenance.
type heldWire struct {
	Schema                  string      `json:"schema"`
	Project                 string      `json:"project"`
	Environment             string      `json:"environment"`
	State                   string      `json:"state"`
	WorkflowID              string      `json:"workflowId,omitempty"`
	OperationID             string      `json:"operationId,omitempty"`
	PlanID                  string      `json:"planId,omitempty"`
	PlanV1Hash              string      `json:"planV1Hash,omitempty"`
	PlanDocumentSHA256      string      `json:"planDocumentSha256,omitempty"`
	ContractHash            string      `json:"contractHash,omitempty"`
	EnvelopeSHA256          string      `json:"envelopeSha256,omitempty"`
	EnvelopeBindingSHA256   string      `json:"envelopeBindingSha256,omitempty"`
	AcquisitionID           string      `json:"acquisitionId,omitempty"`
	Holder                  *heldHolder `json:"holder,omitempty"`
	AcquiredAt              *time.Time  `json:"acquiredAt,omitempty"`
	HeartbeatAt             *time.Time  `json:"heartbeatAt,omitempty"`
	LeaseUntil              *time.Time  `json:"leaseUntil,omitempty"`
	AuthorizationValidUntil *time.Time  `json:"authorizationValidUntil,omitempty"`
	ExcludesHostAutomations bool        `json:"excludesHostAutomations"`
	Readers                 []string    `json:"readers"`
	Client                  *heldClient `json:"client,omitempty"`
	CLIVersion              string      `json:"cliVersion"`
	RecordSHA256            string      `json:"recordSha256"`
}
type heldHolder struct {
	Account       string `json:"account"`
	Impersonated  string `json:"impersonated,omitempty"`
	WorkstationID string `json:"workstationId"`
	Hostname      string `json:"hostname"`
	PID           int64  `json:"pid"`
	SessionID     string `json:"sessionId"`
}
type heldClient struct {
	Schema            string `json:"schema"`
	HeartbeatSequence uint64 `json:"heartbeatSequence"`
}

// Held is parsed content, not provider evidence or mutation authority. The
// caller must read the exact independently selected bucket/object with provider
// generation and integrity checks, and match acquisition/review/session scope.
type Held struct {
	wire                heldWire
	digest, acquisition string
	observedAt          time.Time
}

func (h Held) SHA256() string            { return h.digest }
func (h Held) AcquisitionSHA256() string { return h.acquisition }
func (h Held) OperationID() string       { return h.wire.OperationID }
func (h Held) WorkflowID() string        { return h.wire.WorkflowID }

// ValidUntil never extends beyond either the lease or the approved operation.
func (h Held) ValidUntil() time.Time {
	if h.digest == "" || h.wire.LeaseUntil == nil || h.wire.AuthorizationValidUntil == nil {
		return time.Time{}
	}
	until := *h.wire.LeaseUntil
	if h.wire.AuthorizationValidUntil.Before(until) {
		until = *h.wire.AuthorizationValidUntil
	}
	return until
}
func (h Held) Fresh(now time.Time) bool {
	return h.digest != "" && !now.IsZero() && now.Location() == time.UTC && !now.Before(h.observedAt) && now.Before(h.ValidUntil())
}

// Continues requires an unbroken, still-live prior observation of this exact
// acquisition. Equal sequence requires byte identity; advancing sequence must
// advance heartbeat time. An observed expiry cannot be revived by a new record.
func (h Held) Continues(previous Held, now time.Time) bool {
	if !h.Fresh(now) || !previous.Fresh(now) || h.acquisition != previous.acquisition || h.observedAt.Before(previous.observedAt) {
		return false
	}
	if h.wire.Client.HeartbeatSequence == previous.wire.Client.HeartbeatSequence {
		return h.digest == previous.digest
	}
	return h.wire.Client.HeartbeatSequence > previous.wire.Client.HeartbeatSequence && h.wire.HeartbeatAt.After(*previous.wire.HeartbeatAt)
}

// ContinuesAcrossSeal is Continues for a VM restart's resume. The VM was
// sealed (about to stop) holding previous, so previous need only have been
// live at sealedAt: while the VM is down the controller's lock watcher, which
// cancels the restart on its first missed renewal, proves the lease never
// lapsed (owner decision 6 Dec 2026). The new observation must still be this
// exact acquisition, live now and renewed after previous; a different holder
// or a later acquisition is refused as before.
func (h Held) ContinuesAcrossSeal(previous Held, sealedAt, now time.Time) bool {
	if !h.Fresh(now) || !previous.Fresh(sealedAt) || sealedAt.After(now) || h.acquisition != previous.acquisition || h.observedAt.Before(previous.observedAt) {
		return false
	}
	if h.wire.Client.HeartbeatSequence == previous.wire.Client.HeartbeatSequence {
		return h.digest == previous.digest
	}
	return h.wire.Client.HeartbeatSequence > previous.wire.Client.HeartbeatSequence && h.wire.HeartbeatAt.After(*previous.wire.HeartbeatAt)
}

func ParseHeld(raw []byte, project, environment string, now time.Time) (Held, error) {
	fail := func() (Held, error) { return Held{}, ErrHeldUnavailable }
	if len(raw) == 0 || len(raw) > 64<<10 || !heldProject.MatchString(project) || !environmentPattern.MatchString(environment) || now.IsZero() || now.Location() != time.UTC {
		return fail()
	}
	var r heldWire
	if json.Unmarshal(raw, &r) != nil || r.Schema != "ctrldb.ctrlboard.dev/lock/v2" || r.Project != project || r.Environment != environment || r.State != "held" || !domain.DeploymentWorkflowID(r.WorkflowID) || !heldOperation.MatchString(r.OperationID) || !heldPlan.MatchString(r.PlanID) || !heldSession.MatchString(r.AcquisitionID) || r.AcquisitionID == strings.Repeat("0", 32) || !r.ExcludesHostAutomations || r.Readers == nil || len(r.Readers) != 0 || r.CLIVersion == "" || r.Client == nil || r.Client.Schema != "ctrldb.ctrlboard.dev/lock-client/v1" || r.Client.HeartbeatSequence == 0 {
		return fail()
	}
	for _, hash := range []string{r.PlanV1Hash, r.PlanDocumentSHA256, r.ContractHash, r.EnvelopeSHA256, r.EnvelopeBindingSHA256, r.RecordSHA256} {
		if !heldHash.MatchString(hash) {
			return fail()
		}
	}
	h := r.Holder
	if h == nil || !validHeldPrincipal(h.Account) || (h.Impersonated != "" && !validHeldPrincipal(h.Impersonated)) || !heldWorkstation.MatchString(h.WorkstationID) || len(h.Hostname) > 253 || !heldHostname.MatchString(h.Hostname) || h.PID < 1 || h.PID > 2147483647 || !heldSession.MatchString(h.SessionID) || h.SessionID == strings.Repeat("0", 32) {
		return fail()
	}
	for _, at := range []*time.Time{r.AcquiredAt, r.HeartbeatAt, r.LeaseUntil, r.AuthorizationValidUntil} {
		if at == nil || at.IsZero() || at.Location() != time.UTC {
			return fail()
		}
	}
	if r.HeartbeatAt.Before(*r.AcquiredAt) || r.HeartbeatAt.After(now) || !r.LeaseUntil.Equal(r.HeartbeatAt.Add(300*time.Second)) || !now.Before(*r.LeaseUntil) || !now.Before(*r.AuthorizationValidUntil) {
		return fail()
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, raw) {
		return fail()
	}
	sealed := r.RecordSHA256
	r.RecordSHA256 = ""
	unsigned, err := json.Marshal(r)
	if err != nil || lockDigest(unsigned) != sealed {
		return fail()
	}
	r.RecordSHA256 = sealed
	identity := r
	identity.RecordSHA256, identity.CLIVersion = "", ""
	identity.HeartbeatAt, identity.LeaseUntil, identity.Client = nil, nil, nil
	bound, err := json.Marshal(identity)
	if err != nil {
		return fail()
	}
	return Held{r, lockDigest(raw), lockDigest(bound), now}, nil
}
func lockDigest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func validHeldPrincipal(value string) bool {
	if len(value) > 254 || !heldPrincipal.MatchString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
