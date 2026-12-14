package ui

// A device's own limit on where its payloads run (Task 20553), as the hub
// handles it: the enrollment that asks for one and the commands that set it,
// the device's reported limit locking what the Sandbox panel may save, and
// the card saying when the two disagree.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

var gvisorOnly = &executor.SandboxPin{Mode: executor.SandboxModeContainer, Runtime: "runsc"}

// enrollWith posts an enrollment over HTTPS with body and returns the status
// and the decoded response.
func enrollWith(t *testing.T, dir, body string) (int, enrollResponse) {
	t.Helper()
	srv := New(dir, 0, "")
	srv.AllowedHosts = []string{"cloop.example.com"}
	ts := newTestServerFor(t, srv)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/executors/enroll", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "cloop.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST enroll: %v", err)
	}
	defer resp.Body.Close()
	var got enrollResponse
	_ = json.NewDecoder(resp.Body).Decode(&got)
	return resp.StatusCode, got
}

// The limit an administrator chooses at enrollment is in both commands as the
// flags that set it on the device, in the bundle for the device to check, and
// on the enrollment record.
func TestExecutorEnroll_AsksTheDeviceForASandboxLimit(t *testing.T) {
	withHubVersion(t, "dev+ga0f3870")
	withEdgeResolution(t, published(remote.ProtocolVersion))
	dir := setupProjectDir(t, "enroll limited", nil)

	code, got := enrollWith(t, dir, `{"name":"edge-limited","sandbox":{"mode":"container","runtime":"runsc"}}`)
	if code != http.StatusOK {
		t.Fatalf("POST enroll = %d", code)
	}
	const flags = "--sandbox container --sandbox-runtime runsc"
	if !strings.HasSuffix(got.InstallCommand, `install.sh --channel edge `+flags) {
		t.Errorf("the install command does not set the limit:\n  %s", got.InstallCommand)
	}
	if !strings.Contains(got.Command, flags) {
		t.Errorf("the foreground command does not set the limit: %s", got.Command)
	}
	if !got.Sandbox.Equal(gvisorOnly) || !strings.Contains(got.SandboxNote, "only root on the device") {
		t.Errorf("sandbox = %+v, note = %q", got.Sandbox, got.SandboxNote)
	}
	bundle, err := remote.DecodeBundle(got.Bundle)
	if err != nil || !bundle.Sandbox.Equal(gvisorOnly) || !strings.HasPrefix(got.Bundle, "cloopenroll2.") {
		t.Fatalf("the bundle does not ask for the limit: %+v, %v", bundle.Sandbox, err)
	}

	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rec, err := db.GetEnrollmentToken(got.ID)
	if err != nil || !rec.Sandbox.Equal(gvisorOnly) {
		t.Fatalf("the enrollment record holds %+v, %v", rec.Sandbox, err)
	}

	// No limit asked for: the commands are as they were.
	code, open := enrollWith(t, setupProjectDir(t, "enroll open", nil), `{"name":"edge-open"}`)
	if code != http.StatusOK || strings.Contains(open.InstallCommand, "--sandbox") || open.Sandbox != nil ||
		!strings.HasPrefix(open.Bundle, "cloopenroll1.") {
		t.Errorf("an enrollment with no limit = %d, %+v", code, open)
	}
}

func TestExecutorEnroll_RefusesALimitNoDeviceCouldEnforce(t *testing.T) {
	for _, body := range []string{
		`{"name":"e","sandbox":{"mode":"host","runtime":"runsc"}}`,
		`{"name":"e","sandbox":{"mode":"vm"}}`,
		`{"name":"e","sandbox":{"mode":"container","engine":"lxc"}}`,
		`{"name":"e","sandbox":{"mode":"container","runtime":"/usr/bin/runsc"}}`,
	} {
		if code, _ := enrollWith(t, setupProjectDir(t, "enroll bad limit", nil), body); code != http.StatusBadRequest {
			t.Errorf("POST %s = %d, want 400", body, code)
		}
	}
}

// seedLimitedDevice records an offline device whose last hello reported pin.
func seedLimitedDevice(t *testing.T, dir, id string, pin *executor.SandboxPin) {
	t.Helper()
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	caps, _ := json.Marshal(remote.AgentCapabilities{OS: "linux", Arch: "amd64",
		ContainerRuntimes: []string{"docker"}, SandboxPin: pin})
	if err := db.UpsertExecutor(statedb.ExecutorRow{
		ID: id, Name: id, Kind: executor.KindRemoteAgent, Status: statedb.ExecutorStatusOffline,
		CreatedAt: time.Now(), Capabilities: caps,
		Inventory: statedb.ExecutorInventory{AgentVersion: "dev+g1234567", OS: "linux", Arch: "amd64"},
	}); err != nil {
		t.Fatal(err)
	}
}

// The Sandbox panel shows the device's limit and saves only within it.
func TestExecutorSandbox_DeviceLimitBoundsWhatTheHubSaves(t *testing.T) {
	dir := setupProjectDir(t, "sandbox device limit", nil)
	ts := newTestServer(t, dir, nil)
	const id = "edge-limited-1"
	seedLimitedDevice(t, dir, id, gvisorOnly)

	view := sandboxGET(t, ts, id)
	if !view.DeviceLimit.Equal(gvisorOnly) || view.DeviceLimitLabel == "" {
		t.Fatalf("the panel does not show the device's limit: %+v", view)
	}
	if view.Effective == nil || view.Effective.Mode != executor.SandboxModeContainer || view.Effective.Runtime != "runsc" {
		t.Errorf("effective = %+v, want a container under runsc", view.Effective)
	}

	for _, body := range []map[string]any{
		{"mode": "host"},
		{"mode": "container", "runtime": "runc"},
	} {
		code, out := sandboxPUT(t, ts, id, body)
		if code != http.StatusConflict || out["code"] != "sandbox_pinned" {
			t.Errorf("PUT %v = %d %v, want 409 sandbox_pinned", body, code, out)
		}
	}
	// Within the limit: the image and network stay the hub's to choose.
	if code, out := sandboxPUT(t, ts, id, map[string]any{"mode": "container", "network": "bridge"}); code != http.StatusOK {
		t.Fatalf("PUT within the limit = %d %v", code, out)
	}
	view = sandboxGET(t, ts, id)
	if view.Effective == nil || view.Effective.Runtime != "runsc" || view.Effective.Network != "bridge" {
		t.Errorf("effective after the save = %+v", view.Effective)
	}
	if code, _ := sandboxPUT(t, ts, id, map[string]any{"clear": true}); code != http.StatusOK {
		t.Errorf("clearing the settings of a limited device = %d", code)
	}
}

// The card names the device's limit, and says when the hub's settings and the
// device disagree, and when the device no longer reports the limit it was
// enrolled with.
func TestExecutorsList_ShowsTheDeviceLimitAndDisagreements(t *testing.T) {
	dir := setupProjectDir(t, "list device limit", nil)
	ts := newTestServer(t, dir, nil)
	seedLimitedDevice(t, dir, "edge-agree", gvisorOnly)
	seedLimitedDevice(t, dir, "edge-conflict", gvisorOnly)
	seedLimitedDevice(t, dir, "edge-dropped", nil)

	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	// Saved before the device reported its limit, so nothing refused it.
	if err := db.SetExecutorSandbox("edge-conflict", executor.SandboxSettings{Mode: executor.SandboxModeHost}, "admin"); err != nil {
		t.Fatal(err)
	}
	// Enrolled with a limit its device no longer reports.
	if err := db.PutEnrollmentToken(statedb.EnrollmentTokenRow{ID: "enr-dropped", Name: "edge-dropped",
		SecretHash: "00", RedeemedAt: time.Now(), RedeemedAgentID: "edge-dropped", Sandbox: gvisorOnly}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	views := map[string]executorView{}
	for _, v := range executorsGET(t, ts, "").Executors {
		views[v.ID] = v
	}
	if v := views["edge-agree"]; !v.SandboxPin.Equal(gvisorOnly) || v.SandboxPinLabel == "" || v.SandboxPinIssue != "" {
		t.Errorf("edge-agree = pin %+v label %q issue %q", v.SandboxPin, v.SandboxPinLabel, v.SandboxPinIssue)
	}
	if v := views["edge-conflict"]; !strings.Contains(v.SandboxPinIssue, "Nothing is dispatched to it until they agree") {
		t.Errorf("edge-conflict issue = %q", v.SandboxPinIssue)
	}
	if v := views["edge-dropped"]; !v.EnrolledSandbox.Equal(gvisorOnly) ||
		!strings.Contains(v.SandboxPinIssue, "was enrolled to run payloads only in a container (runtime runsc)") ||
		!strings.Contains(v.SandboxPinIssue, "it now reports no limit") {
		t.Errorf("edge-dropped = enrolled %+v issue %q", v.EnrolledSandbox, v.SandboxPinIssue)
	}
}

// A virtual executor is a sandbox on its device, and its definition must keep
// within the device's limit.
func TestVirtualExecutors_KeepWithinTheDevicesLimit(t *testing.T) {
	dir := setupProjectDir(t, "virtual device limit", nil)
	ts := newTestServer(t, dir, nil)
	parent := seedDevice(t, dir, "edge-virt-limited")
	// The same device, now reporting a host-only limit.
	db, err := statedb.Open(state.DBPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	row, err := db.GetExecutor(parent)
	if err != nil {
		t.Fatal(err)
	}
	var caps remote.AgentCapabilities
	_ = json.Unmarshal(row.Capabilities, &caps)
	caps.SandboxPin = &executor.SandboxPin{Mode: executor.SandboxModeHost}
	row.Capabilities, _ = json.Marshal(caps)
	if err := db.UpsertExecutor(row); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	code, body := virtualDo(t, ts, http.MethodPost, "/api/executors/"+parent+"/virtuals", hsmRequest("refused"))
	if code != http.StatusConflict || !strings.Contains(string(body), "sandbox_pinned") {
		t.Fatalf("POST under a host-limited device = %d %s, want 409 sandbox_pinned", code, body)
	}
	code, body = virtualDo(t, ts, http.MethodGet, "/api/executors/"+parent+"/virtuals", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"device_limit"`) {
		t.Errorf("GET virtuals = %d, does not show the device's limit: %s", code, body)
	}
}
