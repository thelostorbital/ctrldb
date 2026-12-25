// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func serviceStopJournalFixture(t *testing.T, action ...string) (*maintenanceSession, *os.Root, *os.Root, maintenanceProviderBoundaryRecord) {
	t.Helper()
	s, root, dir, provider := providerBoundaryJournalFixture(t, action...)
	file, err := s.writeMaintenanceStageFile(maintenanceProviderBoundaryName, provider)
	if err != nil {
		t.Fatal(err)
	}
	s.providerBoundaryFile = file
	created := provider.RecordedAt.Add(-time.Hour)
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	recipe := hostdocker.MongoServiceRequest{Layout: layout, ClaimSHA256: strings.Repeat("c", 64),
		BundleSHA256: strings.Repeat("d", 64), OperationID: s.intent.OperationID, ExpiresAt: created.Add(time.Minute).Truncate(time.Second)}
	mongo, err := hostdocker.RenderMongoService(recipe, created)
	if err != nil {
		t.Fatal(err)
	}
	pbm, err := hostdocker.RenderPBMService(hostdocker.PBMServiceRequest(recipe), created)
	if err != nil {
		t.Fatal(err)
	}
	service := func(kind, id, name, digest string) maintenanceService {
		prefix := "HostMongoService"
		if kind == "pbm" {
			prefix = "HostPBMService"
		}
		creation := hostdocker.ServiceCreationReceipt{Schema: prefix + "CreationV1", DaemonID: "fictional-daemon", ContainerID: strings.Repeat(id, 64),
			ServiceSHA256: digest, Name: name, ObservedAt: created}
		return maintenanceService{creation, hostdocker.ServiceStartReceipt{Schema: prefix + "StartV1", Creation: creation, ProviderCreatedAt: created, ObservedAt: created, ProviderAcknowledged: true}}
	}
	s.services = &maintenanceServices{pbm: service("pbm", "a", pbm.Name(), pbm.SHA256()),
		mongo: service("mongodb", "b", mongo.Name(), mongo.SHA256()), mongoRecipe: mongo, pbmRecipe: pbm,
		files: map[string]enrollmentFileRecord{}}
	for name, receipt := range map[string]any{
		"mongo.service.create.result.json": struct {
			Schema      string                            `json:"schema"`
			ClaimSHA256 string                            `json:"claimSHA256"`
			Receipt     hostdocker.ServiceCreationReceipt `json:"receipt"`
		}{"HostMongoServiceCreationResultV1", recipe.ClaimSHA256, s.services.mongo.creation},
		"mongo.service.start.result.json": struct {
			Schema      string                         `json:"schema"`
			ClaimSHA256 string                         `json:"claimSHA256"`
			Receipt     hostdocker.ServiceStartReceipt `json:"receipt"`
		}{"HostMongoServiceStartResultV1", recipe.ClaimSHA256, s.services.mongo.started},
		"pbm.service.create.result.json": s.services.pbm.creation,
		"pbm.service.start.result.json":  s.services.pbm.started,
	} {
		raw, err := json.Marshal(receipt)
		if err != nil || writeStageRecord(root, name, receipt) != nil {
			t.Fatal("service evidence fixture", err)
		}
		info, err := root.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		s.services.files[name] = enrollmentFileRecord{data: raw, identity: info}
	}
	if s.services.revalidate(root) != nil {
		t.Fatal("service file pins")
	}
	if s.checkJournal() != nil {
		t.Fatal("provider fixture invalid")
	}
	return s, root, dir, provider
}

func serviceStopRecordFixture(t *testing.T, s *maintenanceSession, index int) (maintenanceServiceStopIntentRecord, maintenanceServiceStopSignalRecord, maintenanceServiceStoppedRecord) {
	t.Helper()
	var provider maintenanceProviderBoundaryRecord
	if !decodeAutomationRecord(s.providerBoundaryFile.data, &provider) {
		t.Fatal("provider fixture")
	}
	at := provider.RecordedAt.Add(time.Second)
	if index == 1 {
		var prior maintenanceServiceStoppedRecord
		if s.serviceStopFiles[0][2] == nil || !decodeAutomationRecord(s.serviceStopFiles[0][2].data, &prior) {
			t.Fatal("PBM completion fixture")
		}
		at = prior.RecordedAt.Add(time.Second)
	}
	original, kind, signal, schema, ok := s.expectedServiceStop(index)
	if !ok {
		t.Fatal("service fixture")
	}
	until := provider.ValidUntil
	if s.request.request.ValidUntil.Before(until) {
		until = s.request.request.ValidUntil
	}
	running := hostdocker.ServiceRunningReceipt{Schema: schema, Creation: original.creation, ProviderCreatedAt: original.started.ProviderCreatedAt,
		ProviderStartedAt: original.started.ProviderCreatedAt.Add(time.Second), PID: 456 + index, ObservedAt: at}
	intent := maintenanceServiceStopIntentRecord{"HostMaintenanceServiceStopIntentV1", s.intent.OperationID, s.request.SHA256(), maintenanceDigest(s.providerBoundaryFile.data),
		s.serviceStopPrevious(index), hostdocker.ServiceStopIntent{Schema: "HostServiceStopIntentV1", Service: kind, DaemonPID: 123, Running: running, Signal: signal, ExpiresAt: until.Truncate(time.Second)}, at.Add(time.Second)}
	intentRaw, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	ack := maintenanceServiceStopSignalRecord{"HostMaintenanceServiceStopSignalV1", s.intent.OperationID, maintenanceDigest(intentRaw),
		hostdocker.ServiceStopSignalReceipt{Schema: "HostServiceStopSignalV1", Intent: intent.Intent, AcknowledgedAt: at.Add(2 * time.Second)}, at.Add(3 * time.Second)}
	ackRaw, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	stopped := maintenanceServiceStoppedRecord{"HostMaintenanceServiceStoppedV1", s.intent.OperationID, maintenanceDigest(ackRaw),
		hostdocker.ServiceStoppedReceipt{Schema: "HostServiceStoppedV1", Signal: ack.Receipt, ProviderFinishedAt: at.Add(4 * time.Second), ObservedAt: at.Add(5 * time.Second)}, at.Add(6 * time.Second)}
	return intent, ack, stopped
}

func writeServiceStopFixture(t *testing.T, s *maintenanceSession, index, count int) (maintenanceServiceStopIntentRecord, maintenanceServiceStopSignalRecord, maintenanceServiceStoppedRecord) {
	t.Helper()
	intent, signal, stopped := serviceStopRecordFixture(t, s, index)
	for stage, record := range []any{intent, signal, stopped} {
		if stage >= count {
			break
		}
		file, err := s.writeMaintenanceStageFile(maintenanceServiceStopNames[index][stage], record)
		if err != nil {
			t.Fatal(err)
		}
		s.serviceStopFiles[index][stage] = file
		if s.checkJournal() != nil {
			t.Fatal("valid service stop journal refused", index, stage)
		}
	}
	return intent, signal, stopped
}

func TestMaintenanceServiceStopJournalRequiresOriginalOrderedIncarnations(t *testing.T) {
	s, root, _, provider := serviceStopJournalFixture(t)
	var route maintenanceRouteBytesRecord
	if !decodeAutomationRecord(s.routeBytesFile.data, &route) {
		t.Fatal("route fixture")
	}
	bounded := func(until time.Time) time.Time {
		for _, bound := range []time.Time{s.request.request.ValidUntil, route.Route.ValidUntil} {
			if bound.Before(until) {
				until = bound
			}
		}
		return until.Truncate(time.Second)
	}
	// The provider check must be valid when the stop command starts; both
	// signals and exits may outlast it by MaxMaintenanceServiceExitWait, within
	// the request and the route bytes (owner decision 2026-12-23).
	exit, err := s.admitServiceStop(provider.RecordedAt)
	if err != nil || !exit.Equal(bounded(provider.ValidUntil.Add(MaxMaintenanceServiceExitWait))) {
		t.Fatal("fresh bounded recovery refused", err)
	}
	if _, err := s.admitServiceStop(provider.ValidUntil); err == nil {
		t.Fatal("expired provider check admitted a stop command")
	}
	if again, err := s.serviceExitDeadline(provider.RecordedAt); err != nil || !again.Equal(exit) {
		t.Fatal("clean-exit wait not bounded by the request", err)
	}
	if provider.ValidUntil.Before(exit) {
		if _, err := s.serviceExitDeadline(provider.ValidUntil); err != nil {
			t.Fatal("clean-exit wait ended with the provider check", err)
		}
	}
	if _, err := s.serviceExitDeadline(exit); err == nil {
		t.Fatal("clean-exit wait outlived its bound")
	}
	first, signal, stopped := writeServiceStopFixture(t, s, 0, 3)
	second, _, _ := writeServiceStopFixture(t, s, 1, 3)
	if s.checkJournal() != nil || noMaintenanceFence(root) {
		t.Fatal("verified service stops cleared the fence")
	}
	for _, index := range []int{0, 1} {
		original := first
		if index == 1 {
			original = second
		}
		for name, alter := range map[string]func(*maintenanceServiceStopIntentRecord){
			"service swap": func(v *maintenanceServiceStopIntentRecord) { v.Intent.Service = "foreign" },
			"force kill":   func(v *maintenanceServiceStopIntentRecord) { v.Intent.Signal = "SIGKILL" },
			"wrong container": func(v *maintenanceServiceStopIntentRecord) {
				v.Intent.Running.Creation.ContainerID = strings.Repeat("0", 64)
			},
			"wrong creation": func(v *maintenanceServiceStopIntentRecord) {
				v.Intent.Running.ProviderCreatedAt = v.Intent.Running.ProviderCreatedAt.Add(time.Second)
			},
			"future start": func(v *maintenanceServiceStopIntentRecord) {
				v.Intent.Running.ProviderStartedAt = v.RecordedAt.Add(time.Hour)
			},
			"invalid PID":      func(v *maintenanceServiceStopIntentRecord) { v.Intent.Running.PID = 1 },
			"wrong preceding":  func(v *maintenanceServiceStopIntentRecord) { v.PreviousSHA256 = strings.Repeat("0", 64) },
			"wrong provider":   func(v *maintenanceServiceStopIntentRecord) { v.ProviderBoundarySHA256 = strings.Repeat("0", 64) },
			"expired deadline": func(v *maintenanceServiceStopIntentRecord) { v.Intent.ExpiresAt = v.RecordedAt.Truncate(time.Second) },
			"long deadline": func(v *maintenanceServiceStopIntentRecord) {
				v.Intent.ExpiresAt = provider.ValidUntil.Add(MaxMaintenanceServiceExitWait + 2*time.Second).Truncate(time.Second)
			},
			"signal after its deadline": func(v *maintenanceServiceStopIntentRecord) { v.RecordedAt = v.Intent.ExpiresAt },
		} {
			t.Run(name+original.Intent.Service, func(t *testing.T) {
				bad := original
				alter(&bad)
				if s.validServiceStopIntent(index, bad) {
					t.Fatal("invalid service stop intent accepted")
				}
			})
		}
	}
	badSecond := second
	badSecond.Intent.DaemonPID++
	if s.validServiceStopIntent(1, badSecond) {
		t.Fatal("MongoDB stop moved to another daemon incarnation")
	}
	badSignal := signal
	badSignal.Receipt.Intent.Signal = "SIGKILL"
	if validMaintenanceServiceSignal(badSignal, first, signal.IntentSHA256) {
		t.Fatal("changed signal accepted")
	}
	badStopped := stopped
	badStopped.Receipt.ObservedAt = signal.RecordedAt.Add(-time.Nanosecond)
	if validMaintenanceServiceStopped(badStopped, signal, stopped.SignalSHA256) {
		t.Fatal("exit observation predates the durable signal result")
	}
	// MongoDB may not advance on an acknowledgement alone.
	s.serviceStopFiles[0][2] = nil
	if s.validServiceStopIntent(1, second) || s.checkJournal() == nil {
		t.Fatal("MongoDB stop accepted without a durable PBM exit")
	}
}

func TestMaintenanceServiceStopJournalPinsEveryOutcomeFile(t *testing.T) {
	for _, fault := range []string{"missing", "replaced", "extra"} {
		for _, stage := range []int{0, 1, 2} {
			t.Run(fault+maintenanceServiceStopNames[0][stage], func(t *testing.T) {
				s, root, dir, _ := serviceStopJournalFixture(t)
				writeServiceStopFixture(t, s, 0, 3)
				name := maintenanceServiceStopNames[0][stage]
				var err error
				switch fault {
				case "missing":
					err = dir.Remove(name)
				case "replaced":
					err = dir.Rename(name, "saved")
					if err == nil {
						err = dir.WriteFile(name, s.serviceStopFiles[0][stage].data, 0600)
					}
				case "extra":
					err = dir.WriteFile("foreign.json", []byte(`{}`), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				if s.checkJournal() == nil || noMaintenanceFence(root) {
					t.Fatal("changed stop journal retained or fence cleared")
				}
			})
		}
	}
}

func TestMaintenanceServiceSignalOutcomeSurvivesLostAuthorityWithoutRetry(t *testing.T) {
	s, root, _, _ := serviceStopJournalFixture(t)
	intent, signal, _ := writeServiceStopFixture(t, s, 0, 1)
	a := &maintenanceServiceStopAuthority{session: s, index: 0, until: intent.Intent.ExpiresAt, intent: &intent.Intent, beforeAttempted: true}
	s.failed = true
	// The dispatcher has already lost authority. The primitive supplies a
	// separate bounded outcome-recording context, not permission for a retry.
	if err := a.RecordServiceStopSignal(context.Background(), signal.Receipt); err != nil || s.serviceStopFiles[0][1] == nil || s.serviceStopFiles[0][2] != nil {
		t.Fatal("acknowledged signal was lost after authority expiry", err)
	}
	if a.RecordServiceStopSignal(context.Background(), signal.Receipt) == nil || a.RevalidateServiceStop(context.Background(), intent.Intent) == nil ||
		a.BeforeServiceStop(context.Background(), intent.Intent) == nil || noMaintenanceFence(root) || s.checkJournal() != nil {
		t.Fatal("outcome recording granted a retry or removed the fence")
	}
}

func TestMaintenanceServiceStoppedOutcomeRequiresExactAcknowledgement(t *testing.T) {
	for _, fault := range []string{"none", "foreign signal", "expired observation", "cancelled"} {
		t.Run(fault, func(t *testing.T) {
			s, root, _, _ := serviceStopJournalFixture(t)
			intent, _, stopped := writeServiceStopFixture(t, s, 0, 2)
			a := &maintenanceServiceStopAuthority{session: s, index: 0, until: intent.Intent.ExpiresAt, intent: &intent.Intent, beforeAttempted: true, signalRecordAttempted: true}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "foreign signal":
				stopped.Receipt.Signal.Intent.Running.PID++
			case "expired observation":
				stopped.Receipt.ObservedAt = intent.Intent.ExpiresAt
			case "cancelled":
				cancel()
			}
			err := a.RecordServiceStopped(ctx, stopped.Receipt)
			if (err == nil) != (fault == "none") || (s.serviceStopFiles[0][2] != nil) != (fault == "none") || noMaintenanceFence(root) {
				t.Fatal("incorrect stopped outcome admission", fault, err)
			}
			if a.RecordServiceStopped(context.Background(), stopped.Receipt) == nil {
				t.Fatal("outcome recording retried")
			}
		})
	}
}

// Live attempts would next have refused at the engine stop: its recheck of
// both stopped services used the permit to signal, which had expired.
func TestMaintenanceStoppedServiceEvidenceOutlivesTheSignalPermit(t *testing.T) {
	s, _, _, _ := serviceStopJournalFixture(t)
	intent, signal, _ := writeServiceStopFixture(t, s, 0, 2)
	a := &maintenanceServiceStopAuthority{session: s, index: 0, until: intent.RecordedAt, intent: &intent.Intent}
	if a.stoppedEvidence(context.Background(), intent.Intent, signal.RecordedAt) == nil {
		t.Fatal("stop evidence accepted before a durable clean exit")
	}
	s, _, _, _ = serviceStopJournalFixture(t)
	intent, _, stopped := writeServiceStopFixture(t, s, 0, 3)
	a.session, a.intent = s, &intent.Intent
	if err := a.stoppedEvidence(context.Background(), intent.Intent, stopped.RecordedAt); err != nil {
		t.Fatal("durable clean exit refused after the permit expired", err)
	}
	other := intent.Intent
	other.Running.PID++
	if a.stoppedEvidence(context.Background(), intent.Intent, s.request.request.ValidUntil) == nil {
		t.Fatal("clean exit accepted without a live request")
	}
	if a.stoppedEvidence(context.Background(), other, stopped.RecordedAt) == nil {
		t.Fatal("another incarnation's clean exit accepted")
	}
	if a.RevalidateServiceStopped(context.Background(), intent.Intent) == nil {
		t.Fatal("stop evidence accepted without native custody")
	}
}

func TestMaintenanceServiceStopMissingNativeCustodyCannotWriteIntent(t *testing.T) {
	s, root, dir, _ := serviceStopJournalFixture(t)
	intent, _, _ := serviceStopRecordFixture(t, s, 0)
	a := &maintenanceServiceStopAuthority{session: s, index: 0, until: intent.Intent.ExpiresAt}
	if a.BeforeServiceStop(context.Background(), intent.Intent) == nil || s.serviceStopFiles[0][0] != nil {
		t.Fatal("missing native authority wrote a stop intent")
	}
	if result, err := s.stopServices(context.Background()); err == nil || result.Schema != "" || !s.failed || s.serviceStopFiles[0][0] != nil {
		t.Fatal("missing native custody admitted a signal")
	}
	if _, err := dir.Lstat(maintenanceServiceStopNames[0][0]); !os.IsNotExist(err) || noMaintenanceFence(root) {
		t.Fatal("refused stop changed the durable fence")
	}
}
