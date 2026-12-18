// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"net/url"
	"strings"
	"time"
	"unicode"
)

// ApplicationRotationLifecycle makes lifecycle consent explicit. The initial
// contract supports manual restart and the documented 24-hour grace (or an
// explicit immediate lock). Every field is required in canonical review JSON;
// parsing never inserts defaults or turns preparation consent into handover.
type ApplicationRotationLifecycle struct {
	RestartMode           string                           `json:"restartMode"`
	WaitForRestartSeconds int                              `json:"waitForRestartSeconds"`
	AllowIdle             bool                             `json:"allowIdle"`
	RetirementMode        string                           `json:"retirementMode"`
	GraceHours            int                              `json:"graceHours"`
	HealthChecks          []ApplicationRotationHealthCheck `json:"healthChecks"`
	HealthTimeoutSeconds  int                              `json:"healthTimeoutSeconds"`
}

// ApplicationRotationHealthCheck contains only a non-secret HTTPS target.
// Execution must separately enforce the approved destination and TLS identity;
// this validation is not permission to follow redirects or attach credentials.
type ApplicationRotationHealthCheck struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Expect int    `json:"expect"`
}

// ValidFor checks a proposed policy and consent duration before any inspection.
// It neither creates evidence nor grants execution authority.
func (p ApplicationRotationLifecycle) ValidFor(duration time.Duration) bool {
	at := time.Unix(1, 0).UTC()
	maximum, valid := rotationReviewLifetime(ApplicationRotationReview{
		Schema: "ApplicationRotationReviewV2", Lifecycle: &p,
		CreatedAt: at, ValidUntil: at.Add(duration),
	})
	return valid && duration <= maximum
}

func rotationReviewLifetime(v ApplicationRotationReview) (time.Duration, bool) {
	switch v.Schema {
	case "ApplicationRotationReviewV1":
		return 30 * time.Minute, v.Lifecycle == nil
	case "ApplicationRotationReviewV2":
		p := v.Lifecycle
		if p == nil || p.RestartMode != "manual" || p.WaitForRestartSeconds < 30 || p.WaitForRestartSeconds > 3600 || p.HealthTimeoutSeconds < 1 || p.HealthTimeoutSeconds > 300 || len(p.HealthChecks) < 1 || len(p.HealthChecks) > 8 {
			return 0, false
		}
		if (p.RetirementMode != "after-grace" || p.GraceHours != 24) && (p.RetirementMode != "lock-now" || p.GraceHours != 0) {
			return 0, false
		}
		// Restart and connection convergence each have the reviewed wait limit.
		// Preparation, proof, publication and retirement consume seven minutes;
		// the post-handover health budget is separate. Grace is delegated work,
		// never an extension of this interactive approval's lifetime.
		minimum := time.Duration(2*p.WaitForRestartSeconds+p.HealthTimeoutSeconds)*time.Second + 7*time.Minute
		if v.ValidUntil.Sub(v.CreatedAt) < minimum {
			return 0, false
		}
		names, targets := map[string]bool{}, map[string]bool{}
		for _, check := range p.HealthChecks {
			if !rotationReviewEnvironment.MatchString(check.Name) || names[check.Name] || targets[check.URL] || !rotationHealthURL(check.URL) || check.Expect != 200 {
				return 0, false
			}
			names[check.Name], targets[check.URL] = true, true
		}
		return 4 * time.Hour, true
	default:
		return 0, false
	}
}

func rotationHealthURL(raw string) bool {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "?#%\\") {
		return false
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII {
			return false
		}
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.String() == raw
}
