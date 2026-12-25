// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	troubleshooter "google.golang.org/api/policytroubleshooter/v3beta"
)

const googleContextIAMProjection = "accessTuple(principal,fullResourceName,permission,conditionContext(resource)),overallAccessState,allowPolicyExplanation(allowAccessState),denyPolicyExplanation(denyAccessState),pabPolicyExplanation(principalAccessBoundaryAccessState)"

type googleContextIAMTuple struct {
	googleProjectIAMTuple
	Context struct {
		Resource struct {
			Name    string `json:"name"`
			Service string `json:"service"`
			Type    string `json:"type"`
		} `json:"resource"`
	} `json:"conditionContext"`
}

func (r backupAccessReader) googleContextIAM(ctx context.Context, target sdkIAMContextTarget) (runner.Result, error) {
	if r.client == nil || r.client.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !target.valid() || runner.ValidateRequest(r.request) != nil {
		return runner.Result{}, errBackupDeny
	}
	environment, err := runner.EnvironmentStrings(r.request)
	if err != nil || r.request.Executable != r.client.boundary.configuredExecutable || !equalStrings(environment, r.client.boundary.environment) {
		return runner.Result{}, errBackupDeny
	}
	bounded, cancel := context.WithTimeout(ctx, r.request.Timeout)
	defer cancel()
	raw, err := r.client.googleIdentity.contextIAM(bounded, target)
	if err != nil || int64(len(raw)) > r.request.StdoutLimitBytes || bounded.Err() != nil {
		return runner.Result{}, errBackupDeny
	}
	return runner.Result{Stdout: raw}, nil
}

// A single observation retains the legacy five-delay,31-second wait budget.
// Only an explicit quota response can consume it. A request that timed out
// in the client (troubleshooterAttemptTimeout) is retried at once, at most
// troubleshooterTimeoutRetries times: the call only reads, and one of 7,648
// live calls (attempt 124, 11 Dec 2026) hung for the whole 30-second client
// timeout, which ended that apply, while the rest took 2.2 s at the median
// and 3.2 s at the 99th percentile. All other failures stop. A 500, 502, 503
// or 504 answer reaches this loop only after providerReadRetry, beneath every
// official client, has resent the identical request twice.
type googleContextIAMRetry struct {
	attempts int
	waited   time.Duration
	timeouts int
}

// troubleshootPaced dispatches one Troubleshooter read under the shared pacer
// and repeats it only as googleContextIAMRetry allows (a quota 429 with bounded
// backoff, or a client timeout), waiting outside the per-attempt HTTP timeout.
// Live attempt 136 (12 Dec 2026) stopped at control storage when one
// project-permission read without this handling was refused with 429 after
// 14 of the controller's own requests in 61 s.
func troubleshootPaced(ctx context.Context, project string, call *troubleshooter.IamTroubleshootCall) (*troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaTroubleshootIamPolicyResponse, error) {
	var retry googleContextIAMRetry
	for {
		if err := sharedTroubleshooterPacer.wait(ctx, project); err != nil {
			return nil, err
		}
		result, err := call.Do()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil {
			return result, nil
		}
		delay, ok := retry.delay(err)
		if !ok {
			return nil, err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

// troubleshooterAttemptTimeout bounds one Troubleshooter HTTP attempt.
const troubleshooterAttemptTimeout = 15 * time.Second

// troubleshooterTimeoutRetries is how many timed-out attempts one
// observation may repeat.
const troubleshooterTimeoutRetries = 2

func (b *googleContextIAMRetry) delay(err error) (time.Duration, bool) {
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		if b.timeouts >= troubleshooterTimeoutRetries {
			return 0, false
		}
		b.timeouts++
		return 0, true
	}
	var apiError *googleapi.Error
	if !errors.As(err, &apiError) || apiError.Code != 429 || b.attempts >= 5 {
		return 0, false
	}
	delay := time.Second << b.attempts
	values := apiError.Header.Values("Retry-After")
	if len(values) > 0 {
		if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > 2 {
			return 0, false
		}
		for _, digit := range values[0] {
			if digit < '0' || digit > '9' {
				return 0, false
			}
		}
		seconds, err := strconv.Atoi(values[0])
		if err != nil {
			return 0, false
		}
		if requested := time.Duration(seconds) * time.Second; requested > delay {
			delay = requested
		}
	}
	if b.waited+delay > 31*time.Second {
		return 0, false
	}
	b.attempts++
	b.waited += delay
	return delay, true
}

func (r *googleIdentityReader) contextIAM(ctx context.Context, target sdkIAMContextTarget) ([]byte, error) {
	if !target.valid() {
		return nil, errBackupDeny
	}
	identity := googleIdentityTarget{target.Account, target.Project, target.ProjectNumber}
	creds, err := r.identityCredentials(ctx, identity)
	if err != nil {
		return nil, err
	}
	defer r.closeIdle()
	if _, err = r.readWithCredentials(ctx, identity, creds); err != nil {
		return nil, err
	}
	var retry googleContextIAMRetry
	return r.contextIAMWithCredentials(ctx, target, creds, &retry)
}

func (r *googleIdentityReader) contextIAMWithCredentials(ctx context.Context, target sdkIAMContextTarget, creds *auth.Credentials, retry *googleContextIAMRetry) ([]byte, error) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleContextIAMHTTP{base: r.base, target: target}
	client, err := httptransport.NewClient(&httptransport.Options{
		Credentials: auth.NewCredentials(&auth.CredentialsOptions{TokenProvider: creds.TokenProvider}), Headers: http.Header{"X-Goog-User-Project": []string{target.Project}}, DisableTelemetry: true, UniverseDomain: "googleapis.com", Logger: logger, BaseRoundTripper: transport,
	})
	if err != nil {
		return nil, errBackupDeny
	}
	client.Timeout = troubleshooterAttemptTimeout
	client.CheckRedirect = noGoogleIdentityRedirect
	api, err := troubleshooter.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint("https://policytroubleshooter.googleapis.com/"), option.WithLogger(logger))
	if err != nil {
		return nil, errBackupDeny
	}
	p := target.Probe
	request := &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaTroubleshootIamPolicyRequest{AccessTuple: &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaAccessTuple{
		Principal: p.Principal, FullResourceName: p.FullResourceName, Permission: p.Permission,
		ConditionContext: &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaConditionContext{Resource: &troubleshooter.GoogleCloudPolicytroubleshooterIamV3betaConditionContextResource{Name: p.ResourceName, Service: p.ResourceService, Type: p.ResourceType}},
	}}
	for {
		// Every attempt, including quota retries, shares the SDK workers' pacing.
		// Waiting is bounded by the caller context, outside the per-attempt HTTP timeout.
		if sharedTroubleshooterPacer.wait(ctx, target.Project) != nil {
			return nil, errBackupDeny
		}
		result, err := api.Iam.Troubleshoot(request).Fields(googleContextIAMProjection).Context(ctx).Do()
		if ctx.Err() != nil {
			return nil, errBackupDeny
		}
		if err == nil {
			if result == nil || len(transport.canonical) == 0 {
				return nil, errBackupDeny
			}
			return transport.canonical, nil
		}
		delay, ok := retry.delay(err)
		if !ok {
			return nil, errBackupDeny
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errBackupDeny
		case <-timer.C:
		}
	}
}

type googleContextIAMHTTP struct {
	base      http.RoundTripper
	target    sdkIAMContextTarget
	canonical []byte
}

func (t *googleContextIAMHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google contextual IAM transport rejected")
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != "policytroubleshooter.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v3beta/iam:troubleshoot" || req.Method != http.MethodPost || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Body == nil || !t.target.valid() {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 3 || len(q["fields"]) != 1 || q.Get("fields") != googleContextIAMProjection || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" {
		return nil, invalid
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, readStdoutLimit+1))
	closeErr := req.Body.Close()
	var input struct {
		Tuple googleContextIAMTuple `json:"accessTuple"`
	}
	if err != nil || closeErr != nil || len(body) > readStdoutLimit || decodeVersionJSON(body, &input) != nil || !backupAuditExactJSON(body, "accessTuple principal fullResourceName permission conditionContext resource name service type") {
		return nil, invalid
	}
	p := t.target.Probe
	if input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != p.ResourceService || input.Tuple.Context.Resource.Type != p.ResourceType {
		return nil, invalid
	}
	forwarded := req.Clone(req.Context())
	forwarded.Body = io.NopCloser(bytes.NewReader(body))
	response, err := t.base.RoundTrip(forwarded)
	if err != nil || response == nil || response.Body == nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, readStdoutLimit+1))
	_ = response.Body.Close()
	if err != nil || len(raw) > readStdoutLimit || req.Context().Err() != nil {
		return nil, invalid
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		var wire struct {
			Tuple   googleContextIAMTuple `json:"accessTuple"`
			Overall string                `json:"overallAccessState"`
			Allow   struct {
				State string `json:"allowAccessState"`
			} `json:"allowPolicyExplanation"`
			Deny struct {
				State string `json:"denyAccessState"`
			} `json:"denyPolicyExplanation"`
			PAB struct {
				State string `json:"principalAccessBoundaryAccessState"`
			} `json:"pabPolicyExplanation"`
		}
		if decodeVersionJSON(raw, &wire) != nil || !backupAuditExactJSON(raw, "accessTuple principal fullResourceName permission conditionContext resource name service type overallAccessState allowPolicyExplanation allowAccessState denyPolicyExplanation denyAccessState pabPolicyExplanation principalAccessBoundaryAccessState") {
			return nil, invalid
		}
		var result diskLabelIAMWire
		result.Context = wire.Tuple.Context
		result.Decision = projectIAMDecision{Overall: wire.Overall, Allow: wire.Allow.State, Deny: wire.Deny.State, Boundary: wire.PAB.State}
		result.Decision.Tuple.Principal = wire.Tuple.Principal
		result.Decision.Tuple.Resource = wire.Tuple.Resource
		result.Decision.Tuple.Permission = wire.Tuple.Permission
		canonical, err := json.Marshal(result)
		if err != nil {
			return nil, invalid
		}
		if _, err = parseIAMContextWire(canonical, t.target); err != nil {
			return nil, invalid
		}
		t.canonical = canonical
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}
