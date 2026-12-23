// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

const bootRunsDirectory = "boot-runs"

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var bootSteps = [...]string{
	"intent", "load-intent", "load-containerd", "load-engine",
	"start-intent", "containerd-intent", "containerd-queued",
	"containerd-completed", "engine-intent", "engine-queued",
	"engine-completed", "health", "complete",
}

type bootStep struct {
	Schema              string                     `json:"schema"`
	BootID              string                     `json:"bootId"`
	AuthorizationSHA256 string                     `json:"authorizationSHA256"`
	EngineSHA256        string                     `json:"engineSHA256"`
	Step                string                     `json:"step"`
	Manager             string                     `json:"manager,omitempty"`
	Unit                string                     `json:"unit,omitempty"`
	Load                *hostsystemd.LoadReceipt   `json:"load,omitempty"`
	Start               *hostsystemd.StartReceipt  `json:"start,omitempty"`
	Health              *DatabaseHealthObservation `json:"health,omitempty"`
	ObservedAt          time.Time                  `json:"observedAt"`
}

func currentBootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", errBootAuthorization
	}
	id := strings.TrimSuffix(string(raw), "\n")
	if len(raw) != 37 || !bootIDPattern.MatchString(id) {
		return "", errBootAuthorization
	}
	return id, nil
}

// An unfinished or foreign prior run blocks a new boot. Only an exact full
// history from an older kernel boot is eligible to precede a new attempt.
func inspectPriorBootRuns(root *os.Root, bootID, authorizationSHA string, files host.EngineFiles) error {
	return inspectBootRuns(root, bootID, authorizationSHA, files, false)
}

// currentBootAuthorized permits work on the original activation boot, or on
// a later boot only after its exact startup history is durably complete.
func currentBootAuthorized(root *os.Root, activation activationHistory, proof *SignedBootAuthorization) error {
	if root == nil || proof == nil || !bootIDPattern.MatchString(activation.bootID) || activation.revalidate(root) != nil {
		return errBootAuthorization
	}
	id, err := currentBootID()
	if err != nil {
		return errBootAuthorization
	}
	c := proof.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		return errBootAuthorization
	}
	files, err := host.RenderEngine(layout)
	if err != nil || files.SHA256() != c.EngineSHA256 || files.RuntimeSHA256() != c.RuntimeSHA256 {
		return errBootAuthorization
	}
	return currentBootAuthorizedAt(root, activation.bootID, id, proof.SHA256(), files)
}

func currentBootAuthorizedAt(root *os.Root, activationID, currentID, authorizationSHA string, files host.EngineFiles) error {
	if !bootIDPattern.MatchString(activationID) || !bootIDPattern.MatchString(currentID) {
		return errBootAuthorization
	}
	return inspectBootRuns(root, currentID, authorizationSHA, files, currentID != activationID)
}

func inspectBootRuns(root *os.Root, bootID, authorizationSHA string, files host.EngineFiles, requireCurrent bool) error {
	if root == nil || !bootIDPattern.MatchString(bootID) || !hashPattern.MatchString(authorizationSHA) || files.SHA256() == "" || verifyVisibleBootRoot(root) != nil {
		return errBootAuthorization
	}
	parent, err := openBootRuns(root)
	if errors.Is(err, fs.ErrNotExist) {
		if !requireCurrent {
			return nil
		}
		return errBootAuthorization
	}
	if err != nil {
		return errBootAuthorization
	}
	defer func() { _ = parent.Close() }()
	parentInfo, err := parent.Stat(".")
	if err != nil {
		return errBootAuthorization
	}
	opened, err := parent.Open(".")
	if err != nil {
		return errBootAuthorization
	}
	entries, readErr := opened.ReadDir(4097)
	closeErr := opened.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) > 4096 {
		return errBootAuthorization
	}
	foundCurrent := false
	for _, entry := range entries {
		if !bootIDPattern.MatchString(entry.Name()) || (!requireCurrent && entry.Name() == bootID) || !entry.IsDir() {
			return errBootAuthorization
		}
		if entry.Name() == bootID {
			foundCurrent = true
		}
		childInfo, err := parent.Lstat(entry.Name())
		if err != nil {
			return errBootAuthorization
		}
		child, err := openBootRun(parent, entry.Name())
		if err != nil {
			return errBootAuthorization
		}
		valid := verifyBootHistory(child, entry.Name(), authorizationSHA, files, walltime.Now()) == nil
		closeErr := child.Close()
		childAfter, afterErr := parent.Lstat(entry.Name())
		if !valid || closeErr != nil || afterErr != nil || !os.SameFile(childInfo, childAfter) {
			return errBootAuthorization
		}
	}
	parentAfter, err := root.Lstat(bootRunsDirectory)
	if err != nil || !os.SameFile(parentInfo, parentAfter) || verifyVisibleBootRoot(root) != nil || (requireCurrent && !foundCurrent) {
		return errBootAuthorization
	}
	return nil
}

func openBootRuns(root *os.Root) (*os.Root, error) {
	return openRootOwnedDirectory(root, bootRunsDirectory)
}
func openBootRun(parent *os.Root, id string) (*os.Root, error) {
	if !bootIDPattern.MatchString(id) {
		return nil, errBootAuthorization
	}
	return openRootOwnedDirectory(parent, id)
}
func openRootOwnedDirectory(root *os.Root, name string) (*os.Root, error) {
	if root == nil {
		return nil, errBootAuthorization
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode() != os.ModeDir|0700 {
		return nil, errBootAuthorization
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, errBootAuthorization
	}
	opened, err := child.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !hostfs.RootOwnedByCurrentUser(child) {
		_ = child.Close()
		return nil, errBootAuthorization
	}
	return child, nil
}
func bootStepName(index int) string {
	return strconv.Itoa(index/10) + strconv.Itoa(index%10) + "-" + bootSteps[index] + ".json"
}

func readBootSteps(child *os.Root) ([]bootStep, error) {
	handle, err := child.Open(".")
	if err != nil {
		return nil, errBootAuthorization
	}
	entries, readErr := handle.ReadDir(len(bootSteps) + 1)
	closeErr := handle.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) != len(bootSteps) {
		return nil, errBootAuthorization
	}
	names := map[string]bool{}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || names[entry.Name()] {
			return nil, errBootAuthorization
		}
		names[entry.Name()] = true
	}
	steps := make([]bootStep, len(bootSteps))
	for i := range bootSteps {
		name := bootStepName(i)
		if !names[name] {
			return nil, errBootAuthorization
		}
		raw, err := readEnrollmentFile(child, name, 8192)
		if err != nil || !decodeAutomationRecord(raw, &steps[i]) {
			return nil, errBootAuthorization
		}
	}
	return steps, nil
}

func verifyBootHistory(child *os.Root, id, authorizationSHA string, files host.EngineFiles, now time.Time) error {
	if child == nil || !bootIDPattern.MatchString(id) || now.IsZero() || now.Location() != time.UTC {
		return errBootAuthorization
	}
	steps, err := readBootSteps(child)
	if err != nil {
		return errBootAuthorization
	}
	return verifyBootSteps(steps, id, authorizationSHA, files, now)
}

func verifyBootSteps(steps []bootStep, id, authorizationSHA string, files host.EngineFiles, now time.Time) error {
	if len(steps) != len(bootSteps) || !bootIDPattern.MatchString(id) || !hashPattern.MatchString(authorizationSHA) ||
		files.SHA256() == "" || now.IsZero() || now.Location() != time.UTC {
		return errBootAuthorization
	}
	manager := ""
	previous := time.Time{}
	names := []string{files.ContainerdUnitName(), files.UnitName()}
	loads := []hostsystemd.LoadReceipt{}
	completed := []hostsystemd.StartReceipt{}
	var queued *hostsystemd.StartReceipt
	for i, step := range steps {
		if step.Schema != "HostBootStepV1" || step.BootID != id || step.AuthorizationSHA256 != authorizationSHA || step.EngineSHA256 != files.SHA256() || step.Step != bootSteps[i] || step.ObservedAt.IsZero() || step.ObservedAt.Location() != time.UTC || step.ObservedAt.Before(previous) || step.ObservedAt.After(now) {
			return errBootAuthorization
		}
		previous = step.ObservedAt
		if i == 0 && step.Manager != "" {
			return errBootAuthorization
		}
		if i == 1 {
			if !managerIdentity.MatchString(step.Manager) || len(step.Manager) > 128 {
				return errBootAuthorization
			}
			manager = step.Manager
		} else if i > 1 && step.Manager != manager {
			return errBootAuthorization
		}
		switch i {
		case 0, 1, 4, 12:
			if step.Unit != "" || step.Load != nil || step.Start != nil || step.Health != nil {
				return errBootAuthorization
			}
		case 2, 3:
			name := names[i-2]
			if step.Unit != name || step.Load == nil || !step.Load.ValidFor(files) || step.Load.Unit != name || step.Load.Manager != manager || !step.Load.Referenced || !step.Load.SettingsVerified || !step.Load.ObservedAt.Equal(step.ObservedAt) || step.Start != nil || step.Health != nil {
				return errBootAuthorization
			}
			loads = append(loads, *step.Load)
		case 5, 8:
			name := names[(i-5)/3]
			if step.Unit != name || step.Load != nil || step.Start != nil || step.Health != nil {
				return errBootAuthorization
			}
		case 6, 9:
			name := names[(i-6)/3]
			r := step.Start
			if step.Unit != name || step.Load != nil || step.Health != nil || r == nil || r.Schema != "HostUnitStartV1" || r.EngineSHA256 != files.SHA256() || r.Manager != manager || r.Unit != name || r.JobID == 0 || r.JobPath != "/org/freedesktop/systemd1/job/"+strconv.FormatUint(uint64(r.JobID), 10) || r.Result != "" || r.RunningVerified || r.MainPID != 0 || r.InvocationID != "" || !r.ObservedAt.Equal(step.ObservedAt) || queued != nil {
				return errBootAuthorization
			}
			copy := *r
			queued = &copy
		case 7, 10:
			name := names[(i-7)/3]
			r := step.Start
			if step.Unit != name || step.Load != nil || step.Health != nil || r == nil || queued == nil || r.Schema != "HostUnitStartV1" || r.EngineSHA256 != files.SHA256() || r.Manager != manager || r.Unit != name || r.JobID != queued.JobID || r.JobPath != queued.JobPath || r.Result != "done" || !r.RunningVerified || r.MainPID <= 1 || !r.ObservedAt.Equal(step.ObservedAt) || r.ObservedAt.Before(queued.ObservedAt) {
				return errBootAuthorization
			}
			invocation, err := hex.DecodeString(r.InvocationID)
			if err != nil || len(invocation) != 16 || bytes.Equal(invocation, make([]byte, 16)) || hex.EncodeToString(invocation) != r.InvocationID {
				return errBootAuthorization
			}
			completed = append(completed, *r)
			queued = nil
		case 11:
			h := step.Health
			if step.Unit != "" || step.Load != nil || step.Start != nil || h == nil || h.Schema != "HostDatabaseHealthV1" || h.AuthorizationSHA256 != authorizationSHA || !h.PrimaryAvailable || !h.PBMAgentAvailable || !h.PBMStorageReachable || !h.PBMStorageConfigured || h.ObservedAt.Before(completed[1].ObservedAt) || h.ObservedAt.After(step.ObservedAt) || h.EffectiveTLSExpiresAt.Location() != time.UTC || !h.EffectiveTLSExpiresAt.After(h.ObservedAt) {
				return errBootAuthorization
			}
		}
	}
	if len(loads) != 2 || len(completed) != 2 || queued != nil {
		return errBootAuthorization
	}
	return nil
}

// bootJournal owns only the current boot's create-only evidence. It does not
// acquire the cloud lock, check the VM or authorize systemd; its caller holds
// those prerequisites and rechecks them before every appended step.
type bootJournal struct {
	gate                            *automationGate
	root                            *os.Root
	parent                          *os.Root
	child                           *os.Root
	parentInfo, childInfo           os.FileInfo
	id, authorizationSHA, engineSHA string
	next                            int
	identities                      []os.FileInfo
	raw                             [][]byte
	resume                          *maintenanceResumeSession
}

func (j *bootJournal) close() {
	if j == nil {
		return
	}
	if j.child != nil {
		_ = j.child.Close()
	}
	if j.parent != nil {
		_ = j.parent.Close()
	}
}
func newBootJournal(ctx context.Context, gate *automationGate, root *os.Root, id, authorizationSHA string, files host.EngineFiles) (*bootJournal, error) {
	if gate.check(ctx) != nil || !noMaintenanceFence(root, authorizationSHA) || inspectPriorBootRuns(root, id, authorizationSHA, files) != nil {
		return nil, errBootAuthorization
	}
	if err := root.Mkdir(bootRunsDirectory, 0700); err == nil {
		if syncRoot(root) != nil {
			return nil, errBootAuthorization
		}
	} else if !os.IsExist(err) {
		return nil, errBootAuthorization
	}
	parent, err := openBootRuns(root)
	if err != nil {
		return nil, errBootAuthorization
	}
	j := &bootJournal{gate: gate, root: root, parent: parent, id: id, authorizationSHA: authorizationSHA, engineSHA: files.SHA256()}
	good := false
	defer func() {
		if !good {
			j.close()
		}
	}()
	j.parentInfo, err = parent.Stat(".")
	if err != nil || gate.check(ctx) != nil || !noMaintenanceFence(root, authorizationSHA) || inspectPriorBootRuns(root, id, authorizationSHA, files) != nil {
		return nil, errBootAuthorization
	}
	if err := parent.Mkdir(id, 0700); err != nil || syncRoot(parent) != nil {
		return nil, errBootAuthorization
	}
	j.child, err = openBootRun(parent, id)
	if err != nil {
		return nil, errBootAuthorization
	}
	j.childInfo, err = j.child.Stat(".")
	if err != nil {
		return nil, errBootAuthorization
	}
	if j.record(ctx, bootStep{Step: "intent", ObservedAt: walltime.Now()}) != nil {
		return nil, errBootAuthorization
	}
	good = true
	return j, nil
}
func (j *bootJournal) revalidate() error {
	if j == nil || j.parent == nil || j.child == nil || j.next < 0 || j.next > len(bootSteps) || len(j.identities) != j.next || len(j.raw) != j.next || verifyVisibleBootRoot(j.root) != nil {
		return errBootAuthorization
	}
	parent, err := j.root.Lstat(bootRunsDirectory)
	if err != nil || !os.SameFile(j.parentInfo, parent) {
		return errBootAuthorization
	}
	child, err := j.parent.Lstat(j.id)
	if err != nil || !os.SameFile(j.childInfo, child) {
		return errBootAuthorization
	}
	handle, err := j.child.Open(".")
	if err != nil {
		return errBootAuthorization
	}
	entries, readErr := handle.ReadDir(len(bootSteps) + 1)
	closeErr := handle.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(entries) != j.next {
		return errBootAuthorization
	}
	for i := 0; i < j.next; i++ {
		name := bootStepName(i)
		info, err := j.child.Lstat(name)
		if err != nil || !os.SameFile(info, j.identities[i]) {
			return errBootAuthorization
		}
		raw, err := readEnrollmentFile(j.child, name, 8192)
		if err != nil || !bytes.Equal(raw, j.raw[i]) {
			return errBootAuthorization
		}
	}
	return nil
}
func (j *bootJournal) record(ctx context.Context, step bootStep) error {
	return j.appendStep(ctx, step, true)
}

// Outcomes remain recordable after the cloud owner, gate or caller context was
// lost. Recording cannot initiate or repeat a manager effect.
func (j *bootJournal) recordOutcome(ctx context.Context, step bootStep) error {
	if j == nil || ctx == nil || (j.next != 2 && j.next != 3 && j.next != 6 && j.next != 7 && j.next != 9 && j.next != 10) {
		return errBootAuthorization
	}
	return j.appendStep(context.WithoutCancel(ctx), step, false)
}
func (j *bootJournal) appendStep(ctx context.Context, step bootStep, requireGate bool) error {
	if j == nil || ctx == nil || j.next == len(bootSteps) || j.revalidate() != nil || step.Step != bootSteps[j.next] {
		return errBootAuthorization
	}
	if requireGate && (j.gate.check(ctx) != nil || !j.effectFence(ctx)) {
		return errBootAuthorization
	}
	step.Schema = "HostBootStepV1"
	step.BootID = j.id
	step.AuthorizationSHA256 = j.authorizationSHA
	step.EngineSHA256 = j.engineSHA
	if step.ObservedAt.IsZero() || step.ObservedAt.Location() != time.UTC {
		return errBootAuthorization
	}
	name := bootStepName(j.next)
	if err := writeStageRecord(j.child, name, step); err != nil {
		return errBootAuthorization
	}
	raw, err := json.Marshal(step)
	if err != nil {
		return errBootAuthorization
	}
	info, err := j.child.Lstat(name)
	if err != nil {
		return errBootAuthorization
	}
	j.identities = append(j.identities, info)
	j.raw = append(j.raw, raw)
	j.next++
	if j.revalidate() != nil {
		return errBootAuthorization
	}
	return nil
}

func (j *bootJournal) effectFence(ctx context.Context) bool {
	if j == nil {
		return false
	}
	if j.resume == nil {
		return noMaintenanceFence(j.root, j.authorizationSHA)
	}
	s := j.resume
	return s.bootJournal == j && s.root == j.root && s.gate == j.gate &&
		s.bootID == j.id && s.engineAttempted && s.journal != nil && len(s.journal.records) > 0 &&
		s.expected.engine.SHA256() == j.engineSHA && s.native != nil &&
		s.native.proof != nil && s.native.proof.SHA256() == j.authorizationSHA && s.revalidate(ctx) == nil
}
