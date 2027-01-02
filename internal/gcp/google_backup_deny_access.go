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
	"slices"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/httptransport"
	"github.com/thelostorbital/ctrldb/internal/runner"
	"google.golang.org/api/option"
	troubleshooter "google.golang.org/api/policytroubleshooter/v3beta"
)

func (r backupAccessReader) googleBackupDenyAccess(ctx context.Context, target sdkBackupDenyAccessTarget) (runner.Result, error) {
	if r.client == nil || r.client.googleIdentity == nil || ctx == nil || ctx.Err() != nil || !target.explains() || runner.ValidateRequest(r.request) != nil {
		return runner.Result{}, errBackupDeny
	}
	environment, err := runner.EnvironmentStrings(r.request)
	if err != nil || r.request.Executable != r.client.boundary.configuredExecutable || !equalStrings(environment, r.client.boundary.environment) {
		return runner.Result{}, errBackupDeny
	}
	targetJSON, err := json.Marshal(target)
	if err != nil || len(targetJSON) > 128<<10 {
		return runner.Result{}, errBackupDeny
	}
	bounded, cancel := context.WithTimeout(ctx, r.request.Timeout)
	defer cancel()
	raw, err := r.client.googleIdentity.backupDenyAccess(bounded, target)
	if err != nil || len(raw) > 128<<10 || int64(len(raw)) > r.request.StdoutLimitBytes || bounded.Err() != nil {
		return runner.Result{}, errBackupDeny
	}
	return runner.Result{Stdout: raw}, nil
}

func (r *googleIdentityReader) backupDenyAccess(ctx context.Context, target sdkBackupDenyAccessTarget) ([]byte, error) {
	if !target.explains() {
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
	return r.backupDenyAccessWithCredentials(ctx, target, creds, &retry)
}

func (r *googleIdentityReader) backupDenyAccessWithCredentials(ctx context.Context, target sdkBackupDenyAccessTarget, creds *auth.Credentials, retry *googleContextIAMRetry) ([]byte, error) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	transport := &googleBackupDenyAccessHTTP{base: r.base, target: target}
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
		result, err := api.Iam.Troubleshoot(request).Fields(googleBackupDenyAccessProjection).Context(ctx).Do()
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

// Keep the complete selected policy and condition explanation as raw JSON.
// Re-encoding Google structs can drop explicit zero/false values or policy fields.
const googleBackupDenyAccessProjection = "accessTuple(principal,fullResourceName,permission,conditionContext(resource)),overallAccessState,allowPolicyExplanation(allowAccessState),denyPolicyExplanation(denyAccessState,permissionDeniable,explainedResources(fullResourceName,denyAccessState,explainedPolicies(policy,denyAccessState,ruleExplanations(denyAccessState,combinedDeniedPermission(permissionMatchingState),combinedDeniedPrincipal(membership),combinedExceptionPermission(permissionMatchingState),combinedExceptionPrincipal(membership),condition(expression),conditionExplanation)))),pabPolicyExplanation(principalAccessBoundaryAccessState)"

type googleBackupDenyAccessHTTP struct {
	base      http.RoundTripper
	target    sdkBackupDenyAccessTarget
	canonical []byte
}

func (t *googleBackupDenyAccessHTTP) RoundTrip(req *http.Request) (*http.Response, error) {
	invalid := errors.New("google contextual IAM transport rejected")
	if req == nil || req.URL == nil || req.URL.Scheme != "https" || req.URL.Host != "policytroubleshooter.googleapis.com" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.EscapedPath() != "/v3beta/iam:troubleshoot" || req.Method != http.MethodPost || (req.Host != "" && req.Host != req.URL.Host) || req.Context().Err() != nil || req.Body == nil || !t.target.explains() {
		return nil, invalid
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(q) != 3 || len(q["fields"]) != 1 || q.Get("fields") != googleBackupDenyAccessProjection || len(q["alt"]) != 1 || q.Get("alt") != "json" || len(q["prettyPrint"]) != 1 || q.Get("prettyPrint") != "false" {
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
		canonical, err := projectGoogleBackupDenyAccess(raw, t.target)
		if err != nil {
			return nil, invalid
		}
		t.canonical = canonical
	}
	response.Body = io.NopCloser(bytes.NewReader(raw))
	return response, nil
}

// These objects are the explicit API field projection, not policy bodies. The
// selected policy remains untouched for the caller's original-UID comparison.
func googleDenyProjectionObject(raw []byte, keys string) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if decodeVersionJSON(raw, &object) != nil || object == nil {
		return nil, errBackupDeny
	}
	for key := range object {
		if !slices.Contains(strings.Fields(keys), key) {
			return nil, errBackupDeny
		}
	}
	return object, nil
}

func googleDenyProjectionString(raw []byte) (string, error) {
	var value string
	if json.Unmarshal(raw, &value) != nil || value == "" {
		return "", errBackupDeny
	}
	return value, nil
}

func projectGoogleBackupDenyAccess(raw []byte, target sdkBackupDenyAccessTarget) ([]byte, error) {
	if !target.explains() {
		return nil, errBackupDeny
	}
	w, err := googleDenyProjectionObject(raw, "accessTuple overallAccessState allowPolicyExplanation denyPolicyExplanation pabPolicyExplanation")
	if err != nil {
		return nil, err
	}
	var tuple googleContextIAMTuple
	if decodeVersionJSON(w["accessTuple"], &tuple) != nil || !backupAuditExactJSON(w["accessTuple"], "principal fullResourceName permission conditionContext resource name service type") {
		return nil, errBackupDeny
	}
	var evaluation diskLabelIAMWire
	evaluation.Context = tuple.Context
	evaluation.Decision.Tuple = tuple.googleProjectIAMTuple
	if evaluation.Decision.Overall, err = googleDenyProjectionString(w["overallAccessState"]); err != nil {
		return nil, err
	}
	for _, field := range []struct {
		object, state string
		dest          *string
	}{
		{"allowPolicyExplanation", "allowAccessState", &evaluation.Decision.Allow},
		{"pabPolicyExplanation", "principalAccessBoundaryAccessState", &evaluation.Decision.Boundary},
	} {
		object, err := googleDenyProjectionObject(w[field.object], field.state)
		if err != nil {
			return nil, err
		}
		*field.dest, err = googleDenyProjectionString(object[field.state])
		if err != nil {
			return nil, err
		}
	}
	deny, err := googleDenyProjectionObject(w["denyPolicyExplanation"], "denyAccessState permissionDeniable explainedResources")
	if err != nil || string(bytes.TrimSpace(deny["permissionDeniable"])) != "true" {
		return nil, errBackupDeny
	}
	if evaluation.Decision.Deny, err = googleDenyProjectionString(deny["denyAccessState"]); err != nil {
		return nil, err
	}
	evaluationJSON, err := json.Marshal(evaluation)
	if err != nil {
		return nil, errBackupDeny
	}
	if _, err = parseIAMContextWire(evaluationJSON, target.sdkIAMContextTarget); err != nil {
		return nil, err
	}
	var resources []json.RawMessage
	if json.Unmarshal(deny["explainedResources"], &resources) != nil || resources == nil {
		return nil, errBackupDeny
	}
	if len(resources) == 0 || len(resources) > 32 {
		return nil, errBackupDeny
	}
	projectedResources := make([]backupWriterResourceWire, 0, len(resources))
	for _, rawResource := range resources {
		resource, err := googleDenyProjectionObject(rawResource, "fullResourceName denyAccessState explainedPolicies")
		if err != nil {
			return nil, err
		}
		name, _ := googleDenyProjectionString(resource["fullResourceName"])
		resourceDeny, err := googleDenyProjectionString(resource["denyAccessState"])
		if err != nil {
			return nil, err
		}
		var policies []json.RawMessage
		if value, exists := resource["explainedPolicies"]; exists {
			if json.Unmarshal(value, &policies) != nil || policies == nil {
				return nil, errBackupDeny
			}
		}
		if len(policies) > 500 {
			return nil, errBackupDeny
		}
		projectedPolicies := make([]json.RawMessage, 0, len(policies))
		for _, rawPolicy := range policies {
			policy, err := googleDenyProjectionObject(rawPolicy, "policy denyAccessState ruleExplanations")
			if err != nil {
				return nil, err
			}
			var body map[string]json.RawMessage
			if value, exists := policy["policy"]; exists {
				if json.Unmarshal(value, &body) != nil || body == nil {
					return nil, errBackupDeny
				}
			}
			policyName, _ := googleDenyProjectionString(body["name"])
			policyDeny, err := googleDenyProjectionString(policy["denyAccessState"])
			if err != nil {
				return nil, err
			}
			selected := policyName != "" && (policyName == target.PolicyName || policyName == target.OtherPolicyName)
			// Another policy's members are never kept. Its rule states and
			// conditions are, when the provider could not decide it and explains
			// every one of its rules.
			undecided := false
			if !selected && backupWriterUnknownDeny(policyDeny) {
				var all, explained []json.RawMessage
				undecided = json.Unmarshal(body["rules"], &all) == nil && json.Unmarshal(policy["ruleExplanations"], &explained) == nil && len(all) != 0 && len(all) == len(explained)
			}
			originalPolicy := json.RawMessage(`null`)
			projectedRules := make([]json.RawMessage, 0)
			if selected {
				originalPolicy, err = canonicalGoogleDenyJSON(policy["policy"])
				if err != nil {
					return nil, err
				}
			}
			if selected || undecided {
				var rules []json.RawMessage
				if value, exists := policy["ruleExplanations"]; exists {
					if json.Unmarshal(value, &rules) != nil || rules == nil {
						return nil, errBackupDeny
					}
				}
				for _, rawRule := range rules {
					rule, err := googleDenyProjectionObject(rawRule, "denyAccessState combinedDeniedPermission combinedDeniedPrincipal combinedExceptionPermission combinedExceptionPrincipal condition conditionExplanation")
					if err != nil {
						return nil, err
					}
					state, err := googleDenyProjectionString(rule["denyAccessState"])
					if err != nil {
						return nil, err
					}
					condition := rule["conditionExplanation"]
					if len(condition) == 0 {
						condition = json.RawMessage(`{}`)
					}
					condition, err = canonicalGoogleDenyJSON(condition)
					if err != nil {
						return nil, err
					}
					projected := map[string]string{"deny": state}
					for _, field := range []struct{ object, state, out string }{
						{"combinedDeniedPermission", "permissionMatchingState", "permission"},
						{"combinedDeniedPrincipal", "membership", "principal"},
						{"combinedExceptionPermission", "permissionMatchingState", "exceptionPermission"},
						{"combinedExceptionPrincipal", "membership", "exceptionPrincipal"},
						{"condition", "expression", "condition"},
					} {
						value := ""
						if rawObject, exists := rule[field.object]; exists {
							object, err := googleDenyProjectionObject(rawObject, field.state)
							if err != nil {
								return nil, err
							}
							if rawValue, exists := object[field.state]; exists {
								if json.Unmarshal(rawValue, &value) != nil || string(bytes.TrimSpace(rawValue)) == "null" {
									return nil, errBackupDeny
								}
							}
						}
						projected[field.out] = value
					}
					encoded, err := json.Marshal(struct {
						Deny                string          `json:"deny"`
						Permission          string          `json:"permission"`
						Principal           string          `json:"principal"`
						ExceptionPermission string          `json:"exceptionPermission"`
						ExceptionPrincipal  string          `json:"exceptionPrincipal"`
						Condition           string          `json:"condition"`
						Explanation         json.RawMessage `json:"conditionExplanation"`
					}{projected["deny"], projected["permission"], projected["principal"], projected["exceptionPermission"], projected["exceptionPrincipal"], projected["condition"], condition})
					if err != nil {
						return nil, err
					}
					projectedRules = append(projectedRules, encoded)
				}
			}
			encoded, err := json.Marshal(backupWriterPolicyWire{policyName, policyDeny, originalPolicy, projectedRules})
			if err != nil {
				return nil, err
			}
			projectedPolicies = append(projectedPolicies, encoded)
		}
		projectedResources = append(projectedResources, backupWriterResourceWire{name, resourceDeny, projectedPolicies})
	}
	result, err := json.Marshal(map[string]any{"evaluation": json.RawMessage(evaluationJSON), "permissionDeniable": true, "resources": projectedResources})
	if err != nil || len(result) > 128<<10 {
		return nil, errBackupDeny
	}
	return result, nil
}

// The legacy apitools JSON encoder sorts object keys recursively and omits
// null object members. Preserve that representation without typed SDK
// serialization dropping false/zero fields. The provider reports a condition it
// could not evaluate as "value": null (live attempt 109, 9 Dec 2026); the
// legacy evidence and the writer proof represent it as an absent value.
func canonicalGoogleDenyJSON(raw []byte) (json.RawMessage, error) {
	var value any
	if decodeVersionJSON(raw, &value) != nil {
		return nil, errBackupDeny
	}
	encoded, err := json.Marshal(withoutGoogleDenyNulls(value))
	if err != nil {
		return nil, errBackupDeny
	}
	return encoded, nil
}

func withoutGoogleDenyNulls(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, member := range v {
			if member == nil {
				delete(v, key)
				continue
			}
			v[key] = withoutGoogleDenyNulls(member)
		}
	case []any:
		for i, element := range v {
			v[i] = withoutGoogleDenyNulls(element)
		}
	}
	return value
}
