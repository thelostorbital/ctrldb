// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/retention"
)

type retentionReaderFunc func(context.Context, gcp.RetentionOptions) (gcp.DeploymentRetention, error)

func (f retentionReaderFunc) PreviewRetention(ctx context.Context, o gcp.RetentionOptions) (gcp.DeploymentRetention, error) {
	return f(ctx, o)
}

func cliRetentionFixture(t *testing.T) gcp.DeploymentRetention {
	t.Helper()
	at := fixedNow.Add(-time.Minute)
	policy := retention.Policy{DailyDays: 7, WeeklyWeeks: 4, MonthlyMonths: 12, VerificationMaxAgeDays: 7}
	p, err := retention.Build(policy, retention.Snapshot{Prefix: "example/pbm", ObservedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	r := gcp.DeploymentRetention{Schema: "DeploymentRetentionV1", Environment: "staging", Project: "example-project", OperationID: "op-1111111111111111", ObservedAt: at, ValidUntil: fixedNow.Add(time.Minute), Policy: policy, Preview: p, ForecastSeconds: 86400, NewBytesPerBucket: 0, Limitations: []string{"non-Standard capacity unpriced; no deletion authority"}}
	for _, name := range []string{"example-backup", "example-dr"} {
		r.Buckets = append(r.Buckets, gcp.RetentionBucketSummary{Name: name, Generation: "123456789", Location: "us-central1", ObjectGenerations: 1, LiveBytes: 1, OtherClassBytes: 1})
	}
	return r
}

func retentionCLIArgs(t *testing.T) []string {
	a := statusCLIArgs(t)
	return append(append([]string{"retention", "preview"}, a[1:]...), "--forecast-seconds", "86400", "--new-bytes-per-bucket", "0")
}

func TestRetentionCLIReportsLimitationsAndExplicitAssumptions(t *testing.T) {
	reader := retentionReaderFunc(func(_ context.Context, o gcp.RetentionOptions) (gcp.DeploymentRetention, error) {
		if o.ApplyOperationID != "op-1111111111111111" || o.ForecastSeconds != 86400 || o.NewBytesPerBucket != 0 || o.Directory.Path() == "" {
			t.Fatal("wrong explicit inputs")
		}
		return cliRetentionFixture(t), nil
	})
	a := retentionCLIArgs(t)
	r := runCLI(t, Providers{Retention: reader}, fixedNow, a...)
	if r.code != ExitOK || !strings.Contains(r.stdout, "No deletion is authorized") || !strings.Contains(r.stdout, "forecast unavailable") || !strings.Contains(r.stdout, "not verified here") {
		t.Fatal(r)
	}
	r = runCLI(t, Providers{Retention: reader}, fixedNow, append(a, "--json")...)
	var report gcp.DeploymentRetention
	if r.code != ExitOK || json.Unmarshal([]byte(r.stdout), &report) != nil || !report.FreshAt(fixedNow) {
		t.Fatal(r)
	}
}

func TestRetentionCLIRejectsUnusableReports(t *testing.T) {
	for _, fault := range []string{"expired", "future", "operation", "duration", "growth", "authority", "policy", "decision", "bucket", "negative", "cost", "missing-limitations", "error"} {
		t.Run(fault, func(t *testing.T) {
			reader := retentionReaderFunc(func(context.Context, gcp.RetentionOptions) (gcp.DeploymentRetention, error) {
				r := cliRetentionFixture(t)
				switch fault {
				case "expired":
					r.ValidUntil = fixedNow
				case "future":
					r.ObservedAt = fixedNow.Add(time.Second)
				case "operation":
					r.OperationID = "op-2222222222222222"
				case "duration":
					r.ForecastSeconds++
				case "growth":
					r.NewBytesPerBucket++
				case "authority":
					r.DeletionAuthorized = true
				case "policy":
					r.Policy.DailyDays++
				case "decision":
					r.Preview.OverdueBackups++
				case "bucket":
					r.Buckets[1].Name = r.Buckets[0].Name
				case "negative":
					r.Buckets[0].NoncurrentBytes = -1
				case "cost":
					r.Buckets[0].OtherClassBytes = 0
				case "missing-limitations":
					r.Limitations = nil
				case "error":
					return r, errors.New("unavailable")
				}
				return r, nil
			})
			r := runCLI(t, Providers{Retention: reader}, fixedNow, append(retentionCLIArgs(t), "--json")...)
			if r.code != ExitPreconditionFailed || r.stdout != "" {
				t.Fatal(r)
			}
		})
	}
}

func TestRetentionCLIRequiresForecastInputsBeforeProvider(t *testing.T) {
	reader := retentionReaderFunc(func(context.Context, gcp.RetentionOptions) (gcp.DeploymentRetention, error) {
		t.Fatal("invalid input reached provider")
		return gcp.DeploymentRetention{}, nil
	})
	valid := retentionCLIArgs(t)
	for _, a := range [][]string{{"retention"}, {"retention", "delete"}, valid[:len(valid)-2], append(append([]string(nil), valid...), "--forecast-seconds", "31622401"), append(append([]string(nil), valid...), "--new-bytes-per-bucket", "-1")} {
		r := runCLI(t, Providers{Retention: reader}, fixedNow, a...)
		if r.code != ExitUsage || r.stdout != "" {
			t.Fatal(r)
		}
	}
}
