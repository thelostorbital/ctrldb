// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
)

// This opt-in test mutates ONLY a separately ledgered disposable host. The outer
// harness must prove exact VM/disk creation custody, mount the owned data disk,
// authenticate artifact hashes, and arrange VM/disk cleanup before dispatch.
// It uses public host APIs, not fixture/native-observation substitutes. This is
// host integration evidence; it is NOT CLI/controller-lock/database acceptance.
// Successful initialization jobs are removed through their guarded cleanup.
// Steady-state daemons and files remain for the outer identity-bound cleanup.
func TestNativeClaimedEnginePreparation(t *testing.T) {
	if os.Getenv("CTRLDB_NATIVE_ENGINE_PREPARE") != "1" {
		t.Skip("requires separately owned disposable GCE host")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("requires root Linux amd64")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	layout, err := hostlayout.New(os.Getenv("CTRLDB_NATIVE_STACK"), os.Getenv("CTRLDB_NATIVE_MOUNT"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := host.RenderEngine(layout)
	if err != nil || files.SHA256() != os.Getenv("CTRLDB_NATIVE_ENGINE_SHA256") {
		t.Fatal("engine differs from outer reviewed test plan")
	}
	key := nativeEngineInput(t, "CTRLDB_NATIVE_RELEASE_KEY", 16<<10)
	if nativeHash(key) != os.Getenv("CTRLDB_NATIVE_RELEASE_KEY_SHA256") {
		t.Fatal("release key differs from outer reviewed test plan")
	}
	archive := nativeEngineInput(t, "CTRLDB_NATIVE_RELEASE_ARCHIVE", 65<<20)
	if nativeHash(archive) != os.Getenv("CTRLDB_NATIVE_RELEASE_ARCHIVE_SHA256") {
		t.Fatal("release archive differs from outer reviewed test plan")
	}
	bundle, err := hostinstall.ReadArchive(ctx, key, bytes.NewReader(archive))
	if err != nil || bundle.Digest() != os.Getenv("CTRLDB_NATIVE_BUNDLE_SHA256") {
		t.Fatal("signed release not verified", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request := Request{
		FilesystemUUID: os.Getenv("CTRLDB_NATIVE_UUID"), OperationID: os.Getenv("CTRLDB_NATIVE_OPERATION"),
		Project: os.Getenv("CTRLDB_NATIVE_PROJECT"), Zone: os.Getenv("CTRLDB_NATIVE_ZONE"), InstanceID: os.Getenv("CTRLDB_NATIVE_INSTANCE_ID"),
		BootDevice: os.Getenv("CTRLDB_NATIVE_BOOT"), DataDevice: os.Getenv("CTRLDB_NATIVE_DEVICE"),
		ManifestSHA256: os.Getenv("CTRLDB_NATIVE_MANIFEST_SHA256"), PlanSHA256: os.Getenv("CTRLDB_NATIVE_PLAN_SHA256"),
		BundleSHA256: bundle.Digest(), EngineSHA256: files.SHA256(),
		ReplicaSet: "nativeProof", MemberDNS: os.Getenv("CTRLDB_NATIVE_MEMBER_DNS"), Scripts: []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}, ExpiresAt: now.Add(25 * time.Minute),
	}
	var storageDesired host.PBMStorageConfiguration
	var storagePublic ed25519.PublicKey
	var storageSigner ed25519.PrivateKey
	if os.Getenv("CTRLDB_NATIVE_PBM_STORAGE_STEPS") == "1" {
		storageDesired = nativeStorageConfiguration(t, request)
		storagePublic, storageSigner, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal("native storage fixture signer", err)
		}
		defer clear(storageSigner)
		request.PBMControllerKeySHA256 = nativeHash(storagePublic)
	}
	address, err := netip.ParseAddr(os.Getenv("CTRLDB_NATIVE_PRIVATE_IP"))
	if err != nil || !address.Is4() || !address.IsPrivate() {
		t.Fatal("missing reviewed native private IP")
	}
	prepared, err := PrepareInitialization(ctx, request, files, address, os.Getenv("CTRLDB_RUNTIME_PACKAGE_ROOT"), now, 24*time.Hour, 18*time.Hour)
	if err != nil {
		t.Fatal("host material preparation", err)
	}
	defer func() { _ = prepared.Close() }()
	request, err = prepared.Request()
	if err != nil {
		t.Fatal(err)
	}
	metadata := metadataClient()
	defer metadata.CloseIdleConnections()
	if verifyHostIdentity(ctx, metadata, request) != nil {
		t.Fatal("native instance/attachment identity unverified")
	}
	volume, err := hostvolume.Inspect(ctx, layout, request.DataDevice, request.FilesystemUUID)
	if err != nil {
		t.Fatal("native volume unverified", err)
	}
	defer volume.Close()
	// Neither Mkdir nor InstallFirst adopts existing host files.
	if err := os.Mkdir(layout.StackDirectory(), 0700); err != nil {
		t.Fatal("native stack already exists or cannot be created", err)
	}
	root, err := os.OpenRoot(layout.StackDirectory())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	t.Log("phase: signed bundle installation")
	if _, err := hostinstall.InstallFirst(ctx, root, bundle); err != nil {
		t.Fatal(err)
	}
	// This locally signed fixture verifies host admission mechanics only; it
	// is not evidence of a real controller ownership/approval issuer.
	admittedAt := time.Now().UTC()
	public, signer, admission := admissionFixture(t, request, admittedAt)
	verified := signAdmission(t, public, signer, admission, admittedAt)
	claim, err := prepared.Acquire(ctx, root, verified, key, admittedAt)
	if err != nil {
		t.Fatal("native claim acquisition", err)
	}
	defer func() { _ = claim.Close() }()
	stopRefresh := nativeControllerRefresh(t, ctx, claim, signer, cancel)
	defer stopRefresh()
	if other, err := AcquireAdmitted(ctx, root, verified, key, time.Now().UTC()); err == nil || other != nil {
		t.Fatal("second native operator admitted")
	}
	t.Log("phase: production coordinator runtime, engine, Mongo initialization, cleanup and PBM heartbeat")
	initialized, err := prepared.Initialize(ctx)
	if err != nil {
		t.Fatal("native coordinated initialization", err)
	}
	defer initialized.Close()
	if initialized.runtimeSHA256 != hostruntime.CatalogSHA256() || initialized.ready.Revalidate(ctx) != nil || claim.active != request.Scripts[len(request.Scripts)-1] {
		t.Fatal("coordinator lost original runtime, Mongo readiness or final fence")
	}
	if repeated, err := prepared.Initialize(ctx); err == nil || repeated != nil {
		t.Fatal("native coordinated initialization replayed")
	}
	if repeated, err := initialized.engine.PrepareFirstJob(ctx, initialized.inputs); err == nil || repeated != nil {
		t.Fatal("native job admission replayed")
	}
	if _, err := initialized.job.Next(ctx); err == nil {
		t.Fatal("native final job admitted an extra step")
	}
	if _, err := initialized.job.StartPBM(ctx, initialized.pbmInputs); err == nil {
		t.Fatal("native PBM startup replayed")
	}
	if _, err := initialized.pbm.VerifyHeartbeat(ctx); err == nil {
		t.Fatal("native PBM heartbeat attempt replayed")
	}
	originalHeartbeat := initialized.heartbeat
	originalEvidence := bytes.Clone(initialized.pbm.authority.heartbeatEvidence.data)
	heartbeat, err := initialized.HeartbeatReceipt(ctx)
	if err != nil {
		t.Fatal("coordinator heartbeat receipt unavailable", err)
	}
	if initialized.heartbeat != originalHeartbeat || !bytes.Equal(originalEvidence, initialized.pbm.authority.heartbeatEvidence.data) || !heartbeatContinues(originalHeartbeat, heartbeat.First) || len(initialized.pbm.authority.heartbeatReportEvidence.data) == 0 {
		t.Fatal("report lost original evidence or failed to record fresh observations")
	}
	if _, err := initialized.HeartbeatReceipt(ctx); err == nil {
		t.Fatal("heartbeat report replayed")
	}
	if heartbeat.First.StorageHealthy || heartbeat.Second.StorageHealthy {
		t.Fatal("native unconfigured backup storage unexpectedly healthy")
	}
	if os.Getenv("CTRLDB_NATIVE_PBM_INSPECTION_TIMING") == "1" {
		nativePBMInspectionTiming(t, ctx, initialized.pbm)
	}
	storageComplete := false
	if storageSigner != nil {
		nativeStorageSteps(t, ctx, initialized, storageDesired, storagePublic, storageSigner)
		storageComplete = true
	}
	// All initialization scripts and their original job cleanup must succeed.
	// Backup protection and controller integration remain separate.
	result := struct {
		Schema                  string `json:"schema"`
		EngineSHA256            string `json:"engineSHA256"`
		RuntimeSHA256           string `json:"runtimeSHA256"`
		ClaimSHA256             string `json:"claimSHA256"`
		FirstJobAdmitted        bool   `json:"firstJobAdmitted"`
		MongoReady              bool   `json:"mongoReady"`
		JobExecuted             bool   `json:"jobExecuted"`
		JobContainerRemoved     bool   `json:"jobContainerRemoved"`
		InitializationJobs      int    `json:"initializationJobs"`
		PBMProcessRunning       bool   `json:"pbmProcessRunning"`
		PBMHeartbeatVerified    bool   `json:"pbmHeartbeatVerified"`
		PBMStorageStepsVerified bool   `json:"pbmStorageStepsVerified"`
		CLIAcceptance           bool   `json:"cliAcceptance"`
	}{"NativeClaimedEnginePreparationV1", files.SHA256(), initialized.runtimeSHA256, claim.Digest(), true, true, true, true, len(request.Scripts), true, true, storageComplete, false}
	if err := writeStageRecord(root, "native.engine.result.json", result); err != nil {
		t.Fatal(err)
	}
	t.Log("native Mongo initialization, job cleanup, original PBM process and advancing heartbeat verified; backup protection and CLI integration incomplete; claim retained")
}

// Diagnostic only: exercise the production revalidation first, with the same
// job lock and deadline as storage admission. Subsequent component timings may
// benefit from warm caches and must not be presented as admission evidence.
// No storage permit is issued and no backup configuration is written.
func nativePBMInspectionTiming(t *testing.T, parent context.Context, pbm *StartedPBM) {
	t.Helper()
	pbm.authority.job.mu.Lock()
	defer pbm.authority.job.mu.Unlock()
	measure := func(name string, limit time.Duration, check func(context.Context) error) error {
		ctx, cancel := context.WithTimeout(parent, limit)
		defer cancel()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		started := time.Now()
		err := check(ctx)
		elapsed := time.Since(started)
		runtime.ReadMemStats(&after)
		t.Logf("native PBM timing: phase=%s elapsed=%s success=%t context=%v allocatedBytes=%d collections=%d", name, elapsed, err == nil, ctx.Err(), after.TotalAlloc-before.TotalAlloc, after.NumGC-before.NumGC)
		return err
	}
	if err := measure("full-revalidation", 40*time.Second, pbm.Revalidate); err != nil {
		t.Error("native PBM revalidation failed within storage admission deadline")
	}
	for _, phase := range []struct {
		name  string
		check func(context.Context) error
	}{
		{"inputs", func(ctx context.Context) error { return pbm.inputs.Verify(ctx, time.Now().UTC()) }},
		{"inspection", func(ctx context.Context) error {
			_, err := pbm.started.InspectRunning(ctx)
			return err
		}},
		{"records", func(ctx context.Context) error {
			c := pbm.inputs.inputs.claim
			c.mu.Lock()
			defer c.mu.Unlock()
			if err := ctx.Err(); err != nil {
				return err
			}
			return pbm.authority.verifyRecordsLocked()
		}},
	} {
		if err := measure(phase.name, 2*time.Minute, phase.check); err != nil {
			t.Errorf("native PBM diagnostic phase %s failed", phase.name)
		}
	}
	if os.Getenv("CTRLDB_NATIVE_PBM_STORAGE_WORKLOAD_TIMING") == "1" && !t.Failed() {
		// The successful storage path invokes pbmStorageAuthority.check seven
		// times, with two full process revalidations per check. Measure only
		// that read-only subset under the shared outer deadline. This omits
		// record/permit checks and database operations, so even success cannot
		// establish that ConfigureStorage fits its budget. No storage authority,
		// permit, intent or database mutation is created by this measurement.
		completed, deadlineReached := 0, false
		err := measure("storage-revalidation-subset", 40*time.Second, func(ctx context.Context) error {
			for completed < 14 {
				if err := pbm.Revalidate(ctx); err != nil {
					deadlineReached = ctx.Err() == context.DeadlineExceeded && parent.Err() == nil
					return err
				}
				completed++
			}
			return nil
		})
		t.Logf("native PBM storage subset: completed=%d required=14 deadlineReached=%t storageAcceptance=false", completed, deadlineReached)
		// Deadline exhaustion is the diagnostic result we are measuring, not
		// a successful storage operation or a reason to retry any mutation.
		if err != nil && !deadlineReached {
			t.Error("native PBM storage subset refused before its diagnostic deadline")
		}
	}
}

func nativeHash(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func nativeEngineInput(t *testing.T, name string, maximum int64) []byte {
	t.Helper()
	file, err := os.Open(os.Getenv(name))
	if err != nil {
		t.Fatal("native input unavailable", name)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maximum {
		t.Fatal("invalid native input", name)
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(data)) != info.Size() {
		t.Fatal("incomplete native input", name)
	}
	return data
}

// Local test signer only: this exercises the host's refresh mechanics, not the
// controller's independent lock/approval checks. Never use it as an issuer.
func nativeControllerRefresh(t *testing.T, parent context.Context, claim *Claim, signer ed25519.PrivateKey, interrupt context.CancelFunc) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	result := make(chan error, 1)
	origin, digest, expires := claim.controller.origin, claim.Digest(), claim.record.Request.ExpiresAt
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for sequence := uint64(1); ; sequence++ {
			select {
			case <-ctx.Done():
				result <- nil
				return
			case <-ticker.C:
			}
			now := time.Now().UTC()
			until := now.Add(30 * time.Second)
			if expires.Before(until) {
				until = expires
			}
			proof := ControllerOwnershipProof{"HostControllerOwnershipV1", digest, origin, origin, sequence, now, until}
			document, err := json.Marshal(proof)
			if err == nil {
				err = claim.RefreshControllerOwnership(ctx, document, ed25519.Sign(signer, document), now)
			}
			if err != nil {
				if ctx.Err() != nil {
					result <- nil
				} else {
					result <- err
					interrupt()
				}
				return
			}
		}
	}()
	return func() {
		cancel()
		if err := <-result; err != nil {
			t.Error("native fixture ownership refresh failed", err)
		}
	}
}
