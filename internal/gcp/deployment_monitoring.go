// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/runner"
)

//go:embed monitoring_insert.py
var monitoringInsertProgram string

//go:embed monitoring_policies.py
var sdkMonitoringPoliciesProgram string

//go:embed monitoring_published.py
var sdkMonitoringPublishedProgram string

var errDeploymentMonitoring = errors.New("alert installation incomplete; preserve records and investigate; nothing is retried or replaced")

var monitoringEnvironment = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// alertingChargesFrom is the earliest documented start of alert policy
// charges (per metric reference and per returned point). The forecast does
// not price them, so installation refuses from that date until it does.
// https://cloud.google.com/products/observability/pricing#pricing-for-alerting
var alertingChargesFrom = time.Date(2027, 9, 1, 0, 0, 0, 0, time.UTC)

// DeploymentMonitoring reports the installed policy set and any protection
// gaps. Policy presence is not delivery proof; the delivery test is separate.
type DeploymentMonitoring struct {
	Schema         string   `json:"schema"`
	PoliciesSHA256 string   `json:"policiesSHA256"`
	VM             string   `json:"vm"`
	Policies       []string `json:"policies"`
	Channels       []string `json:"channels"`
	CreatedEmail   []string `json:"createdEmailChannels"`
	ProtectionGaps []string `json:"protectionGaps"`
}

type sdkMonitoringInsertTarget struct {
	Account   string          `json:"account"`
	Project   string          `json:"project"`
	Kind      string          `json:"kind"`
	RequestID string          `json:"requestId"`
	Body      json.RawMessage `json:"body"`
}

func (t sdkMonitoringInsertTarget) valid() bool {
	if !accountPattern.MatchString(t.Account) || !runProjectPattern.MatchString(t.Project) || !diskInsertRequestID.MatchString(t.RequestID) || len(t.Body) == 0 || len(t.Body) > 64<<10 {
		return false
	}
	if t.Kind == "metric-descriptor" {
		for _, d := range hostoperation.MetricDescriptors() {
			if bytes.Equal(t.Body, metricDescriptorBody(d)) {
				return true
			}
		}
		return false
	}
	var body struct {
		Type       string            `json:"type"`
		Labels     map[string]string `json:"labels"`
		UserLabels map[string]string `json:"userLabels"`
	}
	if json.Unmarshal(t.Body, &body) != nil || body.UserLabels["managed_by"] != "ctrldb" || !monitoringEnvironment.MatchString(body.UserLabels["environment"]) {
		return false
	}
	switch t.Kind {
	case "alert-channel":
		address, err := mail.ParseAddress(body.Labels["email_address"])
		return body.Type == "email" && len(body.Labels) == 1 && err == nil && address.Address == body.Labels["email_address"]
	case "alert-policy":
		return body.Type == "" && body.Labels == nil && body.UserLabels["service"] == "mongodb" && body.UserLabels["check"] != ""
	}
	return false
}

type metricLabel struct {
	Key       string `json:"key"`
	ValueType string `json:"valueType"`
}

type metricDescriptorProjection struct {
	Type       string        `json:"type"`
	MetricKind string        `json:"metricKind"`
	ValueType  string        `json:"valueType"`
	Labels     []metricLabel `json:"labels"`
}

func (d metricDescriptorProjection) equal(o metricDescriptorProjection) bool {
	// The provider does not promise label order.
	byKey := func(l []metricLabel) []metricLabel {
		l = slices.Clone(l)
		slices.SortFunc(l, func(a, b metricLabel) int { return strings.Compare(a.Key, b.Key) })
		return l
	}
	return d.Type == o.Type && d.MetricKind == o.MetricKind && d.ValueType == o.ValueType && slices.Equal(byKey(d.Labels), byKey(o.Labels))
}

func metricDescriptorProjectionOf(d hostoperation.MetricDescriptor) metricDescriptorProjection {
	labels := []metricLabel{}
	for _, key := range d.Labels {
		labels = append(labels, metricLabel{key, "STRING"})
	}
	return metricDescriptorProjection{d.Type, "GAUGE", "DOUBLE", labels}
}

// metricDescriptorBody is the exact create body for one host gauge.
func metricDescriptorBody(d hostoperation.MetricDescriptor) []byte {
	short := strings.TrimPrefix(d.Type, hostoperation.MetricPrefix)
	p := metricDescriptorProjectionOf(d)
	raw, _ := json.Marshal(struct {
		metricDescriptorProjection
		DisplayName string `json:"displayName"`
		Description string `json:"description"`
	}{p, "CtrlDB " + short, "CtrlDB host-published health gauge"})
	return raw
}

type monitoringPoliciesTarget struct {
	Account       string `json:"account"`
	Project       string `json:"project"`
	ProjectNumber string `json:"projectNumber"`
	Environment   string `json:"environment"`
}

func (t monitoringPoliciesTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && iamUniqueIDPattern.MatchString(t.ProjectNumber) && monitoringEnvironment.MatchString(t.Environment)
}

type monitoringPublishedTarget struct {
	Account       string `json:"account"`
	Project       string `json:"project"`
	ProjectNumber string `json:"projectNumber"`
	VM            string `json:"vm"`
}

var monitoringVMLabel = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?:[1-9][0-9]{0,19}$`)

func (t monitoringPublishedTarget) valid() bool {
	return accountPattern.MatchString(t.Account) && runProjectPattern.MatchString(t.Project) && iamUniqueIDPattern.MatchString(t.ProjectNumber) && monitoringVMLabel.MatchString(t.VM)
}

type monitoringPublication struct {
	descriptors map[string]metricDescriptorProjection
	heartbeat   time.Time
}

// parseMonitoringPublished accepts only the fixed projection for this VM.
func parseMonitoringPublished(raw []byte, t monitoringPublishedTarget) (monitoringPublication, error) {
	var w struct {
		monitoringPublishedTarget
		Schema      string                       `json:"schema"`
		Descriptors []metricDescriptorProjection `json:"descriptors"`
		Heartbeat   *string                      `json:"heartbeat"`
	}
	out := monitoringPublication{descriptors: map[string]metricDescriptorProjection{}}
	if !t.valid() || len(raw) > 256<<10 || json.Unmarshal(raw, &w) != nil || w.Schema != "MonitoringPublishedV1" || w.monitoringPublishedTarget != t || w.Descriptors == nil || len(w.Descriptors) > 50 {
		return out, errDeploymentMonitoring
	}
	for _, d := range w.Descriptors {
		if !strings.HasPrefix(d.Type, hostoperation.MetricPrefix) || out.descriptors[d.Type].Type != "" {
			return out, errDeploymentMonitoring
		}
		if d.Labels == nil {
			d.Labels = []metricLabel{}
		}
		out.descriptors[d.Type] = d
	}
	if w.Heartbeat != nil {
		at, err := time.Parse(time.RFC3339Nano, *w.Heartbeat)
		if err != nil {
			return out, errDeploymentMonitoring
		}
		out.heartbeat = at.UTC()
	}
	return out, nil
}

// monitoringPollInterval paces the read-only wait for host publication.
var monitoringPollInterval = 30 * time.Second

// monitoringPublicationWait bounds descriptor propagation. The first host
// heartbeat is not awaited by apply; provision verify observes it.
const monitoringPublicationWait = 10 * time.Minute

// monitoringHeartbeatFresh is how recent a heartbeat must be for verify: two
// five-minute health timer runs plus publication delay.
const monitoringHeartbeatFresh = 15 * time.Minute

type monitoringInsert func(kind, name string, body []byte) ([]byte, error)

// monitoringOperations are the provider reads and the single admitted
// mutation used by the installation core; the gated caller binds them to the
// original lock, SDK runtime and journal.
type monitoringOperations struct {
	now       func() time.Time
	wait      func(context.Context, time.Duration) error
	stage     func(string)
	published func() (monitoringPublication, error)
	channels  func() ([]monitoringChannel, error)
	policies  func() ([]map[string]any, error)
	insert    monitoringInsert
}

func waitMonitoring(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errDeploymentMonitoring
	case <-timer.C:
		return nil
	}
}

// ensureHostMetrics makes every host gauge exist before a policy names it:
// matching descriptors are reused, absent ones created once each, and any
// different existing descriptor refuses. It then waits, read-only, until every
// descriptor is visible, because a policy cannot name an unknown metric.
func ensureHostMetrics(ctx context.Context, ops monitoringOperations) error {
	ops.stage("monitoring metric descriptors")
	first, err := ops.published()
	if err != nil {
		return errDeploymentMonitoring
	}
	for i, d := range hostoperation.MetricDescriptors() {
		if existing, ok := first.descriptors[d.Type]; ok {
			if !existing.equal(metricDescriptorProjectionOf(d)) {
				return errDeploymentMonitoring
			}
			continue
		}
		raw, err := ops.insert("metric-descriptor", fmt.Sprintf("descriptor-%02d", i+1), metricDescriptorBody(d))
		if err != nil {
			return err
		}
		var created struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(raw, &created) != nil || created.Type != d.Type {
			return errDeploymentMonitoring
		}
	}
	ops.stage("monitoring descriptor propagation")
	deadline := ops.now().Add(monitoringPublicationWait)
	for {
		seen, err := ops.published()
		if err != nil {
			return errDeploymentMonitoring
		}
		now := ops.now()
		ready := true
		for _, d := range hostoperation.MetricDescriptors() {
			got, ok := seen.descriptors[d.Type]
			if ok && !got.equal(metricDescriptorProjectionOf(d)) {
				return errDeploymentMonitoring
			}
			ready = ready && ok
		}
		if ready {
			return nil
		}
		if !now.Add(monitoringPollInterval).Before(deadline) {
			return errDeploymentMonitoring
		}
		if err := ops.wait(ctx, monitoringPollInterval); err != nil {
			return err
		}
	}
}

// parseManagedPolicies accepts only the fixed projection for this environment.
func parseManagedPolicies(raw []byte, t monitoringPoliciesTarget) ([]map[string]any, error) {
	var w struct {
		monitoringPoliciesTarget
		Schema   string           `json:"schema"`
		Policies []map[string]any `json:"policies"`
	}
	if !t.valid() || len(raw) > 2<<20 || json.Unmarshal(raw, &w) != nil || w.Schema != "MonitoringPoliciesV1" || w.monitoringPoliciesTarget != t || w.Policies == nil || len(w.Policies) > 200 {
		return nil, errDeploymentMonitoring
	}
	for _, p := range w.Policies {
		labels, _ := p["userLabels"].(map[string]any)
		name, _ := p["name"].(string)
		if labels["managed_by"] != "ctrldb" || labels["environment"] != t.Environment || !strings.HasPrefix(name, "projects/") {
			return nil, errDeploymentMonitoring
		}
	}
	return w.Policies, nil
}

// jsonContains reports whether every field of want appears unchanged in got.
// Arrays must match element by element; the provider may only add fields.
func jsonContains(want, got any) bool {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for key, value := range w {
			got, present := g[key]
			// Proto3 JSON omits zero values such as a 0 threshold.
			if !present && jsonZero(value) {
				continue
			}
			if !present || !jsonContains(value, got) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !jsonContains(w[i], g[i]) {
				return false
			}
		}
		return true
	default:
		// JSON scalars only; distinct dynamic types compare unequal.
		return want == got
	}
}

func jsonZero(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case float64:
		return x == 0
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	}
	return false
}

func monitoringEmails(manifest []byte) ([]string, error) {
	var w struct {
		Spec struct {
			Monitoring struct {
				Channels struct {
					Email []string `json:"email"`
				} `json:"channels"`
			} `json:"monitoring"`
		} `json:"spec"`
	}
	if json.Unmarshal(manifest, &w) != nil || len(w.Spec.Monitoring.Channels.Email) == 0 || len(w.Spec.Monitoring.Channels.Email) > 15 {
		return nil, errDeploymentMonitoring
	}
	return w.Spec.Monitoring.Channels.Email, nil
}

// installMonitoring creates the reviewed alert policies for the activated VM
// under the original lock. Existing matching email channels are referenced,
// missing ones created once; any existing managed policy for the environment
// refuses installation, because policies are never adopted or replaced here.
func (r *approvedDeploymentPrerequisites) installMonitoring(ctx context.Context) (result DeploymentMonitoring, err error) {
	if r == nil || r.provider == nil || ctx == nil || ctx.Err() != nil {
		return result, errDeploymentMonitoring
	}
	p := r.provider
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed || p.monitoringStarted || p.phase != "host-activated" || p.escrow == nil {
		return result, errDeploymentMonitoring
	}
	p.monitoringStarted = true
	if !p.owner.store.read.clock().UTC().Before(alertingChargesFrom) {
		return result, errDeploymentMonitoring
	}
	defer func() {
		if err != nil {
			p.failed = true
			_ = p.owner.manager.Stop(context.Background())
			err = fmt.Errorf("%w; %s", err, p.stage)
		}
	}()
	g := p.owner.storage.gate
	c := p.owner.store.read
	config := p.escrow.configuration
	scope := g.approval.Scope()
	p.stage = "monitoring identity and permissions"
	common, _, err := c.readSDKIdentity(ctx, p.owner.store.runtime, commandContext{account: scope.Account, project: scope.Project, zone: p.instanceTarget.Zone})
	if err != nil || common.projectNumber != g.guard.ProjectNumber {
		return result, errDeploymentMonitoring
	}
	reader, err := c.prepareBackupAccessReader(ctx, common)
	if err != nil {
		return result, err
	}
	var probes []backupAccessProbe
	for _, permission := range []string{"monitoring.metricDescriptors.create", "monitoring.metricDescriptors.list", "monitoring.timeSeries.list", "monitoring.notificationChannels.create", "monitoring.alertPolicies.create", "monitoring.alertPolicies.list"} {
		probes = append(probes, backupAccessProbe{Probe: IAMProbe{StepID: "monitoring", Principal: scope.Account, Permission: permission, FullResourceName: "//cloudresourcemanager.googleapis.com/projects/" + scope.Project, ResourceName: "projects/" + scope.Project, ResourceType: "cloudresourcemanager.googleapis.com/Project", ResourceService: "cloudresourcemanager.googleapis.com"}, Expectation: backupAccessGranted})
	}
	if _, err := reader.readDecisions(ctx, probes); err != nil {
		return result, err
	}
	insert := func(kind, name string, body []byte) ([]byte, error) {
		id, err := newMonitoringRequestID()
		if err != nil {
			return nil, err
		}
		target := sdkMonitoringInsertTarget{Account: scope.Account, Project: scope.Project, Kind: kind, RequestID: id, Body: body}
		if !target.valid() {
			return nil, errDeploymentMonitoring
		}
		// Every mutation is separately admitted against current ownership,
		// the original policy seeds and the approved cost bound.
		evidence, err := p.owner.binding.Observe(ctx)
		if err != nil {
			return nil, errDeploymentMonitoring
		}
		if p.until, err = p.admitResource(ctx, scope, "monitoring-"+name, id, target, evidence); err != nil {
			return nil, err
		}
		if g.journal.write("monitoring-"+name+"-intent", target) != nil || !p.current(ctx) {
			return nil, errDeploymentMonitoring
		}
		p.stage = "monitoring " + name + " single dispatch"
		var raw []byte
		if c.googleIdentity != nil {
			raw, err = c.googleIdentity.insertMonitoring(ctx, target)
		} else {
			raw, err = c.boundary.insertMonitoring(ctx, p.owner.store.runtime, target)
		}
		// The returned bytes are recorded before parsing, even when uncertain.
		if recordErr := g.journal.write("monitoring-"+name+"-result", struct {
			Response  json.RawMessage
			Succeeded bool
		}{json.RawMessage(validJSONOrNull(raw)), err == nil}); recordErr != nil || err != nil {
			return nil, errDeploymentMonitoring
		}
		var want, got any
		if json.Unmarshal(body, &want) != nil || json.Unmarshal(raw, &got) != nil {
			return nil, errDeploymentMonitoring
		}
		// Descriptors are compared after normalization by the readback.
		if kind != "metric-descriptor" && !jsonContains(want, got) {
			return nil, errDeploymentMonitoring
		}
		return raw, nil
	}
	identity := p.instanceObservation.identity
	publishedTarget := monitoringPublishedTarget{Account: common.account, Project: common.project, ProjectNumber: common.projectNumber, VM: identity.Name + ":" + identity.ID}
	channelTarget := monitoringChannelsTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: common.projectNumber}
	policyTarget := monitoringPoliciesTarget{Account: scope.Account, Project: scope.Project, ProjectNumber: common.projectNumber, Environment: config.Environment()}
	if !publishedTarget.valid() || !channelTarget.valid() || !policyTarget.valid() {
		return result, errDeploymentMonitoring
	}
	ops := monitoringOperations{
		now:   func() time.Time { return c.clock().UTC() },
		wait:  waitMonitoring,
		stage: func(stage string) { p.stage = stage },
		published: func() (monitoringPublication, error) {
			request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 256 << 10, StderrLimitBytes: readStderrLimit}
			out, err := c.boundary.runSDKMonitoringPublished(ctx, request, p.owner.store.runtime, publishedTarget)
			if err != nil || out.Stderr.String() != "" {
				return monitoringPublication{}, errDeploymentMonitoring
			}
			return parseMonitoringPublished(out.Stdout, publishedTarget)
		},
		channels: func() ([]monitoringChannel, error) {
			inventory, err := c.observeMonitoringChannels(ctx, channelTarget)
			return inventory.channels, err
		},
		policies: func() ([]map[string]any, error) {
			request := runner.Request{Executable: c.executable, Environment: append([]runner.EnvironmentVariable(nil), c.environment...), Timeout: c.commandTimeout, StdoutLimitBytes: 2 << 20, StderrLimitBytes: readStderrLimit}
			out, err := c.boundary.runSDKMonitoringPolicies(ctx, request, p.owner.store.runtime, policyTarget)
			if err != nil || out.Stderr.String() != "" {
				return nil, errDeploymentMonitoring
			}
			return parseManagedPolicies(out.Stdout, policyTarget)
		},
		insert: insert,
	}
	result, err = installMonitoringPolicies(ctx, ops, config, common.projectNumber, identity.ID)
	if err != nil {
		return result, err
	}
	result.VM = publishedTarget.VM
	if g.journal.write("monitoring-installed", result) != nil || !p.current(ctx) {
		return result, errDeploymentMonitoring
	}
	p.phase = "monitoring-installed"
	return result, nil
}

// installMonitoringPolicies is the provider-neutral installation: host gauges
// first, then email channel mapping, then the reviewed policies
// for the original VM, each verified by an independent readback.
func installMonitoringPolicies(ctx context.Context, ops monitoringOperations, config config.ProvisioningConfiguration, projectNumber, instanceID string) (result DeploymentMonitoring, err error) {
	if err := ensureHostMetrics(ctx, ops); err != nil {
		return result, err
	}
	emails, err := monitoringEmails(config.Manifest().JSON())
	if err != nil {
		return result, err
	}
	ops.stage("monitoring channel inventory")
	channels, err := ops.channels()
	if err != nil {
		return result, errDeploymentMonitoring
	}
	mapping := map[string]string{}
	var missing []string
	for _, email := range emails {
		var matches []string
		for _, channel := range channels {
			if channel.emailConfigurationMatches(email) {
				matches = append(matches, channel.name)
			}
		}
		switch len(matches) {
		case 0:
			missing = append(missing, email)
		case 1:
			mapping[email] = matches[0]
		default:
			// Ambiguous destinations are never chosen between automatically.
			return result, errDeploymentMonitoring
		}
	}
	for i, email := range missing {
		body, _ := json.Marshal(map[string]any{"type": "email", "displayName": "CtrlDB " + config.Environment() + " alerts " + email, "labels": map[string]string{"email_address": email}, "userLabels": map[string]string{"managed_by": "ctrldb", "environment": config.Environment()}, "enabled": true})
		raw, err := ops.insert("alert-channel", fmt.Sprintf("channel-%02d", i+1), body)
		if err != nil {
			return result, err
		}
		var created struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &created) != nil || !strings.HasPrefix(created.Name, "projects/") {
			return result, errDeploymentMonitoring
		}
		mapping[email] = created.Name
		result.CreatedEmail = append(result.CreatedEmail, created.Name)
	}
	if len(missing) > 0 {
		ops.stage("monitoring created channel readback")
		channels, err = ops.channels()
		if err != nil {
			return result, errDeploymentMonitoring
		}
		for _, email := range missing {
			found := false
			for _, channel := range channels {
				found = found || (channel.name == mapping[email] && channel.emailConfigurationMatches(email))
			}
			if !found {
				return result, errDeploymentMonitoring
			}
		}
	}
	ops.stage("monitoring policy rendering")
	rendered, err := host.RenderProvisionedMonitoring(config, host.MonitoringTarget{ProjectNumber: projectNumber, InstanceID: instanceID}, host.MonitoringChannels{Email: mapping})
	if err != nil {
		return result, errDeploymentMonitoring
	}
	var review struct {
		ProtectionGaps []string
		Policies       []struct {
			Check string
			Body  json.RawMessage
		}
	}
	if json.Unmarshal(rendered.JSON(), &review) != nil || len(review.Policies) == 0 {
		return result, errDeploymentMonitoring
	}
	ops.stage("monitoring managed policy absence")
	existing, err := ops.policies()
	if err != nil || len(existing) != 0 {
		return result, errDeploymentMonitoring
	}
	created := map[string]string{}
	for _, policy := range review.Policies {
		raw, err := ops.insert("alert-policy", "policy-"+policy.Check, policy.Body)
		if err != nil {
			return result, err
		}
		var name struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &name) != nil || !strings.HasPrefix(name.Name, "projects/") {
			return result, errDeploymentMonitoring
		}
		created[policy.Check] = name.Name
		result.Policies = append(result.Policies, name.Name)
	}
	ops.stage("monitoring installed policy readback")
	listed, err := ops.policies()
	if err != nil || len(listed) != len(review.Policies) {
		return result, errDeploymentMonitoring
	}
	for _, policy := range review.Policies {
		var want any
		_ = json.Unmarshal(policy.Body, &want)
		matched := 0
		for _, got := range listed {
			if got["name"] == created[policy.Check] && jsonContains(want, got) {
				matched++
			}
		}
		if matched != 1 {
			return result, errDeploymentMonitoring
		}
	}
	for _, name := range mapping {
		result.Channels = append(result.Channels, name)
	}
	slices.Sort(result.Channels)
	result.Schema, result.PoliciesSHA256, result.ProtectionGaps = "DeploymentMonitoringV2", rendered.SHA256(), review.ProtectionGaps
	if result.ProtectionGaps == nil {
		result.ProtectionGaps = []string{}
	}
	return result, nil
}

func validJSONOrNull(raw []byte) []byte {
	if json.Valid(raw) {
		return bytes.Clone(raw)
	}
	return []byte("null")
}

func newMonitoringRequestID() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errDeploymentMonitoring
	}
	nonce[6], nonce[8] = (nonce[6]&15)|64, (nonce[8]&63)|128
	return fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:]), nil
}
