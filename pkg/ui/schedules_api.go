package ui

// A project's schedules over REST (Task 20546):
//
//	GET    /api/projects/{idx}/schedules                  the project's schedules, each with its next and last firing
//	POST   /api/projects/{idx}/schedules                  add one: a schedule.Spec
//	GET    /api/projects/{idx}/schedules/preview          what a cron expression and zone fire: ?cron=&tz=
//	GET    /api/projects/{idx}/schedules/{id}             one schedule
//	PUT    /api/projects/{idx}/schedules/{id}             replace its definition: a schedule.Spec, and take_over
//	DELETE /api/projects/{idx}/schedules/{id}             delete it
//	POST   /api/projects/{idx}/schedules/{id}/enable      enable it: {"take_over": bool}
//	POST   /api/projects/{idx}/schedules/{id}/disable     disable it
//	POST   /api/projects/{idx}/schedules/{id}/run         fire it now, out of turn
//	GET    /api/projects/{idx}/schedules/{id}/history     its firings, newest first: ?limit=
//
// The store is pkg/statedb's (schedules.go, in the hub's control plane), the
// engine pkg/schedule's, and the hub's leader fires them (schedules_dispatch.go).
//
// # Who may do what
//
// Reading takes project.read: everybody on a project may see its schedules,
// whom each acts for, and why a firing was skipped — the reasons are written
// for the project's readers. A person sees only the schedules of the projects
// they can read, because every route resolves its project in the caller's own
// project list, and a schedule is looked up by its project and id together.
//
// Every change takes project.write on the project — a maintainer's — and
// creating, deleting and taking one over ask for a recent sign-in on a hub
// with single sign-on. Firing one now starts a run, so it takes run.start as
// well.
//
// # Whom a schedule acts for
//
// A schedule acts for its owner: the hub starts its firings' runs as the
// owner, with their Claude account, quota and budget. So the person who
// creates a schedule owns it, and a change that makes a schedule fire — an
// edit, an enabling — is its owner's to make: anyone else is refused with 409
// unless they take it over (take_over: true), which makes them its owner from
// then on. Nobody's authority runs a definition they did not write. Disabling
// and deleting act for nobody, and any maintainer may. A firing a person asks
// for now acts for that person, not for the schedule's owner, as their own
// Run would. On a hub without sign-in there is one operator, and ownership
// asks nothing.
//
// # Open dashboards
//
// A change, and every firing the leader settles, is pushed to the dashboards
// of the project whose credential may read it, on every hub member, as a
// schedules_update notice; the Schedules section reads the list again. Nothing
// polls.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/apierror"
	"github.com/blechschmidt/cloop/pkg/auditaction"
	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/hubcluster"
	"github.com/blechschmidt/cloop/pkg/hubmetrics"
	"github.com/blechschmidt/cloop/pkg/jsonbody"
	"github.com/blechschmidt/cloop/pkg/multiui"
	"github.com/blechschmidt/cloop/pkg/schedule"
	"github.com/blechschmidt/cloop/pkg/scheduler"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// maxScheduleBodyBytes bounds a schedule's body: a template's description is
// at most 64 KiB, and the rest is small.
const maxScheduleBodyBytes = schedule.MaxDescriptionBytes + 32<<10

// scheduleNextShown is how many next firings a schedule's view and a preview
// carry.
const scheduleNextShown = 5

// scheduleHistoryLimit is how many firings the history answers by default.
const scheduleHistoryLimit = 50

// busTopicSchedulesUpdate carries a schedules_update notice to the other
// members, whose dashboards of the project are told of it.
const busTopicSchedulesUpdate = "schedules_update"

// scheduleZoneLayout is how a time is written in a schedule's own zone.
const scheduleZoneLayout = "Mon 2 Jan 2006, 15:04 MST"

// scheduleView is a schedule as the API shows it.
type scheduleView struct {
	ID string `json:"id"`
	schedule.Spec
	// Owner is whom the schedule acts for; Yours reports that it is the
	// caller.
	Owner string `json:"owner"`
	Yours bool   `json:"yours"`
	// Describe says when it fires, in words, in its zone.
	Describe string `json:"describe,omitempty"`
	// NextRunAt is its next firing, in UTC; NextRunZone the same in its own
	// zone; Next the firings after now, up to scheduleNextShown, for a
	// schedule that is enabled.
	NextRunAt   time.Time          `json:"next_run_at,omitzero"`
	NextRunZone string             `json:"next_run_zone,omitempty"`
	Next        []scheduleTimeView `json:"next,omitempty"`
	// Due reports a next firing already past: the hub's leader is about to
	// fire it, or no member leads.
	Due bool `json:"due,omitempty"`
	// Last is its newest firing.
	Last *scheduleFiringView `json:"last,omitempty"`
	// Note says why cloop disabled it; Problem why its stored definition no
	// longer compiles.
	Note         string    `json:"note,omitempty"`
	Problem      string    `json:"problem,omitempty"`
	LegacyTaskID int       `json:"legacy_task_id,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	CreatedBy    string    `json:"created_by,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
	UpdatedBy    string    `json:"updated_by,omitempty"`
}

// scheduleTimeView is one firing time: in UTC, and in the schedule's zone.
type scheduleTimeView struct {
	At   time.Time `json:"at"`
	Zone string    `json:"zone"`
}

// scheduleFiringView is one firing of a schedule.
type scheduleFiringView struct {
	FireAt     time.Time `json:"fire_at"`
	FireAtZone string    `json:"fire_at_zone,omitempty"`
	// Outcome is created, a skipped_* one, or pending while its task is
	// being created.
	Outcome string `json:"outcome"`
	TaskID  int    `json:"task_id,omitempty"`
	// Run is what the firing did about a run of the project (schedule.Run).
	Run string `json:"run,omitempty"`
	// Reason says why it was skipped, or why its run was not started.
	Reason    string `json:"reason,omitempty"`
	Late      bool   `json:"late,omitempty"`
	Coalesced int    `json:"coalesced,omitempty"`
	// RequestedBy is who fired it out of turn; ActsFor whom its run acts for.
	RequestedBy string    `json:"requested_by,omitempty"`
	ActsFor     string    `json:"acts_for,omitempty"`
	ClaimedAt   time.Time `json:"claimed_at"`
}

// schedulesResponse is what the list answers.
type schedulesResponse struct {
	Project   string         `json:"project"`
	Path      string         `json:"path"`
	Schedules []scheduleView `json:"schedules"`
	// CanManage reports whether the caller may change the project's
	// schedules (project.write); CanRun whether they may fire one now
	// (run.start as well).
	CanManage bool `json:"can_manage"`
	CanRun    bool `json:"can_run"`
	// You is whom a schedule the caller makes acts for.
	You string `json:"you,omitempty"`
	// Presets are the built-in schedules to start from, for a caller who may
	// make one.
	Presets []schedule.Preset `json:"presets,omitempty"`
	// MinIntervalMinutes is the floor: no schedule fires more often.
	MinIntervalMinutes int `json:"min_interval_minutes"`
	MaxSchedules       int `json:"max_schedules"`
	// Feature is set for a feature, which has no schedules of its own.
	Feature bool   `json:"feature,omitempty"`
	Note    string `json:"note,omitempty"`
}

// scheduleRequest is a POST or PUT body: the definition, and for a PUT
// whether to take the schedule over.
type scheduleRequest struct {
	schedule.Spec
	TakeOver bool `json:"take_over,omitempty"`
}

// scheduleEnableRequest is the enable body.
type scheduleEnableRequest struct {
	TakeOver bool `json:"take_over,omitempty"`
}

// schedulesNotice is the schedules_update message: a project's schedules
// changed, or one of them fired.
type schedulesNotice struct {
	// Project is the project's path, as the recipient's projects list names
	// it.
	Project    string `json:"project"`
	ScheduleID string `json:"schedule_id,omitempty"`
	// Change is created, updated, enabled, disabled, deleted, run or fired.
	Change string `json:"change"`
}

// scheduleLimits is the floor schedules are held to.
func scheduleLimits() schedule.Limits { return schedule.Limits{} }

// ── handlers ────────────────────────────────────────────────────────────────

// handleSchedules serves GET /api/projects/{idx}/schedules.
func (s *Server) handleSchedules(w http.ResponseWriter, r *http.Request) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return
	}
	floor, _ := scheduleLimits().Floor()
	resp := schedulesResponse{Project: entry.Name, Path: entry.Path, Schedules: []scheduleView{},
		MinIntervalMinutes: int(floor / time.Minute), MaxSchedules: statedb.MaxSchedulesPerProject}
	if entry.IsFeature() {
		resp.Feature = true
		resp.Note = "A feature has no schedules of its own: a schedule creates tasks in " + s.featureParentLabel(entry) +
			", the project it belongs to."
		jsonOK(w, resp)
		return
	}
	d := s.grantFor(r).decide(s.entryScope(entry))
	resp.CanManage = d.Allows(authz.PermProjectWrite)
	resp.CanRun = resp.CanManage && d.Allows(authz.PermRunStart)
	caller := s.scheduleCaller(r)
	resp.You = caller
	if resp.CanManage {
		resp.Presets = schedule.Presets()
	}
	path, err := scheduleProjectPath(entry)
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	cp, err := s.controlPlaneDB()
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	defer cp.Close() //nolint:errcheck
	list, err := cp.Schedules(path)
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	last, err := cp.LastFirings(path)
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	now := s.scheduleNow()
	for _, sc := range list {
		v := scheduleViewOf(sc, caller, now)
		if f, ok := last[sc.ID]; ok {
			fv := scheduleFiringViewOf(f, sc)
			v.Last = &fv
		}
		resp.Schedules = append(resp.Schedules, v)
	}
	jsonOK(w, resp)
}

// handleSchedule serves GET /api/projects/{idx}/schedules/{id}.
func (s *Server) handleSchedule(w http.ResponseWriter, r *http.Request) {
	_, path, id, ok := s.scheduleTarget(w, r, false)
	if !ok {
		return
	}
	cp, err := s.controlPlaneDB()
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	defer cp.Close() //nolint:errcheck
	sc, err := cp.Schedule(path, id)
	if err == nil && !sc.Live() {
		err = fmt.Errorf("schedule %s was deleted: %w", id, statedb.ErrScheduleNotFound)
	}
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	v := scheduleViewOf(sc, s.scheduleCaller(r), s.scheduleNow())
	if fs, err := cp.ScheduleFirings(path, id, 1); err == nil && len(fs) == 1 {
		fv := scheduleFiringViewOf(fs[0], sc)
		v.Last = &fv
	}
	jsonOK(w, map[string]any{"schedule": v})
}

// handleScheduleCreate serves POST /api/projects/{idx}/schedules.
func (s *Server) handleScheduleCreate(w http.ResponseWriter, r *http.Request) {
	entry, path, ok := s.schedulesWriteTarget(w, r)
	if !ok {
		return
	}
	var req scheduleRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxScheduleBodyBytes, Strict: true}) {
		return
	}
	if req.TakeOver {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "take_over is for a schedule that exists"))
		return
	}
	owner, ok := s.scheduleOwnerOrRefuse(w, r)
	if !ok {
		return
	}
	cp, pdb, ok := s.scheduleDatabases(w, path, len(req.Template.Requirements) > 0)
	if !ok {
		return
	}
	defer cp.Close() //nolint:errcheck
	if pdb != nil {
		defer pdb.Close() //nolint:errcheck
	}
	sc, err := cp.CreateSchedule(path, owner, req.Spec, statedb.ScheduleChange{
		Actor: s.auditActor(r), Limits: scheduleLimits(), ProjectDB: pdb, Now: s.scheduleNow()})
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	s.afterScheduleChange(entry, sc.ID, "created", auditaction.ActionScheduleCreate)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"schedule": scheduleViewOf(sc, s.scheduleCaller(r), s.scheduleNow())})
}

// handleScheduleUpdate serves PUT /api/projects/{idx}/schedules/{id}.
func (s *Server) handleScheduleUpdate(w http.ResponseWriter, r *http.Request) {
	entry, path, id, ok := s.scheduleTarget(w, r, true)
	if !ok {
		return
	}
	var req scheduleRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: maxScheduleBodyBytes, Strict: true}) {
		return
	}
	// Taking a schedule over makes it act for the caller, as making one
	// does: it asks for the recent sign-in making one asks for.
	if req.TakeOver && !s.requireSudo(w, r) {
		return
	}
	ch, ok := s.scheduleFiringChange(w, r, req.TakeOver)
	if !ok {
		return
	}
	cp, pdb, ok := s.scheduleDatabases(w, path, len(req.Template.Requirements) > 0)
	if !ok {
		return
	}
	defer cp.Close() //nolint:errcheck
	if pdb != nil {
		defer pdb.Close() //nolint:errcheck
	}
	ch.ProjectDB = pdb
	sc, err := cp.UpdateSchedule(path, id, req.Spec, ch)
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	s.afterScheduleChange(entry, sc.ID, "updated", auditaction.ActionScheduleUpdate)
	jsonOK(w, map[string]any{"schedule": scheduleViewOf(sc, s.scheduleCaller(r), s.scheduleNow())})
}

// handleScheduleDelete serves DELETE /api/projects/{idx}/schedules/{id}.
func (s *Server) handleScheduleDelete(w http.ResponseWriter, r *http.Request) {
	entry, path, id, ok := s.scheduleTarget(w, r, true)
	if !ok {
		return
	}
	cp, err := s.controlPlaneDB()
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	defer cp.Close() //nolint:errcheck
	gone, err := cp.DeleteSchedule(path, id, statedb.ScheduleChange{Actor: s.auditActor(r), Now: s.scheduleNow()})
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	s.afterScheduleChange(entry, gone.ID, "deleted", auditaction.ActionScheduleDelete)
	jsonOK(w, map[string]any{"ok": true, "id": gone.ID, "name": gone.Name})
}

// handleScheduleEnable serves POST /api/projects/{idx}/schedules/{id}/enable.
func (s *Server) handleScheduleEnable(w http.ResponseWriter, r *http.Request) {
	entry, path, id, ok := s.scheduleTarget(w, r, true)
	if !ok {
		return
	}
	var req scheduleEnableRequest
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: 4 << 10, Strict: true, Optional: true}) {
		return
	}
	if req.TakeOver && !s.requireSudo(w, r) {
		return
	}
	ch, ok := s.scheduleFiringChange(w, r, req.TakeOver)
	if !ok {
		return
	}
	s.setScheduleEnabled(w, r, entry, path, id, true, ch)
}

// handleScheduleDisable serves POST /api/projects/{idx}/schedules/{id}/disable.
func (s *Server) handleScheduleDisable(w http.ResponseWriter, r *http.Request) {
	entry, path, id, ok := s.scheduleTarget(w, r, true)
	if !ok {
		return
	}
	var req struct{}
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: 4 << 10, Optional: true}) {
		return
	}
	s.setScheduleEnabled(w, r, entry, path, id, false, statedb.ScheduleChange{Actor: s.auditActor(r), Now: s.scheduleNow()})
}

func (s *Server) setScheduleEnabled(w http.ResponseWriter, r *http.Request, entry multiui.ProjectEntry, path, id string,
	enabled bool, ch statedb.ScheduleChange) {
	cp, err := s.controlPlaneDB()
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	defer cp.Close() //nolint:errcheck
	ch.Limits = scheduleLimits()
	sc, err := cp.SetScheduleEnabled(path, id, enabled, ch)
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	change := "disabled"
	if enabled {
		change = "enabled"
	}
	s.afterScheduleChange(entry, sc.ID, change, auditaction.ActionScheduleUpdate)
	jsonOK(w, map[string]any{"schedule": scheduleViewOf(sc, s.scheduleCaller(r), s.scheduleNow())})
}

// handleScheduleRunNow serves POST /api/projects/{idx}/schedules/{id}/run: a
// firing out of turn, which creates the schedule's task now and — as a
// firing at its time does — starts a run of the project when none is going,
// acting for the caller. The schedule's next firing stays where it was.
func (s *Server) handleScheduleRunNow(w http.ResponseWriter, r *http.Request) {
	entry, path, id, ok := s.scheduleTarget(w, r, true)
	if !ok {
		return
	}
	var req struct{}
	if !jsonbody.Decode(w, r, &req, jsonbody.Options{Limit: 4 << 10, Optional: true}) {
		return
	}
	if !s.grantFor(r).decide(s.entryScope(entry)).Allows(authz.PermRunStart) {
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"firing a schedule now starts a run, and you may not start runs of this project").
			WithDetails(map[string]any{"permission": string(authz.PermRunStart)}))
		return
	}
	requester, ok := s.scheduleOwnerOrRefuse(w, r)
	if !ok {
		return
	}
	cp, pdb, ok := s.scheduleDatabases(w, path, true)
	if !ok {
		return
	}
	defer cp.Close()  //nolint:errcheck
	defer pdb.Close() //nolint:errcheck
	inst, err := pdb.ScheduleInstances(id)
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	actor := s.auditActor(r)
	claim, err := cp.FireNow(path, id, inst, statedb.RunNowOptions{Now: s.scheduleNow(), ClaimedBy: s.scheduleMemberID(),
		RequestedBy: requester, Actor: actor, DecideRun: true})
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	s.broadcastAuditAppend(string(auditaction.ActionScheduleRun))
	done, err := statedb.FinishFiring(cp, pdb, claim, actor)
	switch {
	case errors.Is(err, statedb.ErrScheduleBusy):
		// Another firing's task got there first: settled, nothing created.
		s.schedulesChangedFor(entry.Path, id, "run")
		writeScheduleError(w, err)
		return
	case err != nil:
		// Claimed and not created: the leader's dispatcher finishes it, and
		// decides its run acting for the caller.
		s.schedulesChangedFor(entry.Path, id, "run")
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable,
			"the firing was recorded and its task could not be created yet; the hub creates it shortly").
			WithCause(err))
		return
	}
	if done.Recorded {
		hubmetrics.ScheduleFirings.Inc(string(schedule.OutcomeCreated))
		s.pushScheduleInstance(done)
		if ps, err := state.LoadLite(entry.Path); err == nil {
			s.broadcastStateDiff(entry.Path, ps)
		}
	}
	// The run, decided here rather than left to the leader's next pass: the
	// person asking hears what became of it. Not bound to the request — a
	// client that goes away mid-dispatch leaves nothing half-decided.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
	dec := s.scheduleDispatcher().DecideRun(ctx, cp, done)
	cancel()
	s.schedulesChangedFor(entry.Path, id, "run")
	sc, _ := cp.Schedule(path, id)
	fv := scheduleFiringViewOf(done, sc)
	fv.Run, fv.Reason = string(dec.Run), dec.Reason
	jsonOK(w, map[string]any{"ok": true, "firing": fv, "task_id": done.TaskID, "run": string(dec.Run),
		"reason": dec.Reason})
}

// handleScheduleHistory serves GET /api/projects/{idx}/schedules/{id}/history.
func (s *Server) handleScheduleHistory(w http.ResponseWriter, r *http.Request) {
	_, path, id, ok := s.scheduleTarget(w, r, false)
	if !ok {
		return
	}
	limit := scheduleHistoryLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "limit is a number from 1 to 1000"))
			return
		}
		limit = n
	}
	cp, err := s.controlPlaneDB()
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	defer cp.Close() //nolint:errcheck
	sc, err := cp.Schedule(path, id)
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	firings, err := cp.ScheduleFirings(path, id, limit)
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	out := make([]scheduleFiringView, 0, len(firings))
	for _, f := range firings {
		out = append(out, scheduleFiringViewOf(f, sc))
	}
	jsonOK(w, map[string]any{"id": sc.ID, "name": sc.Name, "tz": sc.TZ, "deleted": !sc.Live(), "firings": out})
}

// handleSchedulePreview serves GET /api/projects/{idx}/schedules/preview: what
// an expression fires in a zone — in words, and its next firings — or why the
// hub would refuse it, as a save would.
func (s *Server) handleSchedulePreview(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.projectAtIdx(w, r); !ok {
		return
	}
	q := r.URL.Query()
	cron, tz := q.Get("cron"), q.Get("tz")
	if len(cron) > schedule.MaxExprBytes*2 || len(tz) > schedule.MaxZoneBytes*2 {
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, "the expression or the zone is too long"))
		return
	}
	floor, _ := scheduleLimits().Floor()
	spec := schedule.Spec{Name: "preview", Cron: cron, TZ: tz, Enabled: true, Template: schedule.Template{Title: "preview"}}
	c, err := spec.Compile(scheduleLimits())
	if err != nil {
		writeScheduleError(w, err)
		return
	}
	next := scheduleTimes(c, c.NextTimes(s.scheduleNow(), scheduleNextShown))
	jsonOK(w, map[string]any{"cron": c.Spec.Cron, "tz": c.Spec.TZ, "describe": c.Describe(), "next": next,
		"min_interval_minutes": int(floor / time.Minute)})
}

// ── shared steps ────────────────────────────────────────────────────────────

// scheduleProjectPath is the path a project's schedules are keyed by: its
// absolute, cleaned path on the hub.
func scheduleProjectPath(e multiui.ProjectEntry) (string, error) {
	p, err := filepath.Abs(e.Path)
	if err != nil {
		return "", fmt.Errorf("resolve the project's path: %w", err)
	}
	return filepath.Clean(p), nil
}

// schedulesWriteTarget resolves the project a change is about, refusing a
// feature: it has no schedules of its own.
func (s *Server) schedulesWriteTarget(w http.ResponseWriter, r *http.Request) (multiui.ProjectEntry, string, bool) {
	entry, ok := s.projectAtIdx(w, r)
	if !ok {
		return multiui.ProjectEntry{}, "", false
	}
	if entry.IsFeature() {
		parent := s.featureParentLabel(entry)
		apierror.WriteError(w, apierror.New(apierror.CodeConflict,
			"a feature has no schedules of its own — add the schedule to "+parent+", the project it belongs to").
			WithDetails(map[string]any{"project": parent}))
		return multiui.ProjectEntry{}, "", false
	}
	path, err := scheduleProjectPath(entry)
	if err != nil {
		writeScheduleError(w, err)
		return multiui.ProjectEntry{}, "", false
	}
	return entry, path, true
}

// scheduleTarget resolves the project and the schedule id a request names;
// write refuses a feature. An id of the wrong shape names nothing: 404.
func (s *Server) scheduleTarget(w http.ResponseWriter, r *http.Request, write bool) (multiui.ProjectEntry, string, string, bool) {
	var (
		entry multiui.ProjectEntry
		path  string
		ok    bool
	)
	if write {
		entry, path, ok = s.schedulesWriteTarget(w, r)
	} else if entry, ok = s.projectAtIdx(w, r); ok {
		var err error
		if path, err = scheduleProjectPath(entry); err != nil {
			writeScheduleError(w, err)
			ok = false
		}
	}
	if !ok {
		return multiui.ProjectEntry{}, "", "", false
	}
	id := r.PathValue("id")
	if !statedb.ValidScheduleID(id) {
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "this project has no such schedule"))
		return multiui.ProjectEntry{}, "", "", false
	}
	return entry, path, id, true
}

// scheduleCaller is whom a schedule the request makes would act for: the
// person behind it, named as a schedule's owner is; on a hub without sign-in,
// its one operator. "" for a request that carries no person — the static
// token, or an API token bound to nobody — on a hub with sign-in.
func (s *Server) scheduleCaller(r *http.Request) string {
	if !s.oidcEnabled() {
		return schedule.LocalOwner
	}
	id := s.recipientIdentity(r)
	if id == nil {
		return ""
	}
	return secretbroker.NormalizeOwner(id.OwnerKey())
}

// scheduleOwnerOrRefuse is the caller a schedule acts for, or a 403 for a
// request that carries no person to act for.
func (s *Server) scheduleOwnerOrRefuse(w http.ResponseWriter, r *http.Request) (string, bool) {
	caller := s.scheduleCaller(r)
	if caller == "" {
		apierror.WriteError(w, apierror.New(apierror.CodeForbidden,
			"a schedule's runs act for a person, and this request carries none — the static token, or an API "+
				"token bound to nobody. Sign in, or use a token of your own."))
		return "", false
	}
	return caller, true
}

// scheduleFiringChange is the change of a request that makes a schedule fire
// — an edit, an enabling: made by the caller, who must own the schedule or
// take it over. On a hub without sign-in nobody owns anything.
func (s *Server) scheduleFiringChange(w http.ResponseWriter, r *http.Request, takeOver bool) (statedb.ScheduleChange, bool) {
	ch := statedb.ScheduleChange{Actor: s.auditActor(r), Limits: scheduleLimits(), Now: s.scheduleNow()}
	if !s.oidcEnabled() {
		return ch, true
	}
	owner, ok := s.scheduleOwnerOrRefuse(w, r)
	if !ok {
		return ch, false
	}
	ch.Owner, ch.TakeOver = owner, takeOver
	return ch, true
}

// scheduleDatabases opens the control plane and, when needed, the project's
// own database, where its tasks and requirements are. A project whose
// database is not there yet is refused only when one is needed.
func (s *Server) scheduleDatabases(w http.ResponseWriter, path string, needProject bool) (cp, pdb *statedb.DB, ok bool) {
	cp, err := s.controlPlaneDB()
	if err != nil {
		writeScheduleError(w, err)
		return nil, nil, false
	}
	pdb, err = openScheduleProject(path)
	if err != nil {
		if !needProject {
			return cp, nil, true
		}
		_ = cp.Close()
		apierror.WriteError(w, apierror.New(apierror.CodeConflict,
			"the project has no state database yet, so it has no tasks or requirements to work with: open it or "+
				"run it once first").WithCause(err))
		return nil, nil, false
	}
	return cp, pdb, true
}

// writeScheduleError answers a store or engine error: a refused definition
// 400, a schedule that is not there 404, a conflict 409 — a schedule someone
// else owns naming its owner — and anything else 500.
func writeScheduleError(w http.ResponseWriter, err error) {
	status := statedb.HTTPStatus(err)
	var owned *statedb.ScheduleOwnedError
	switch {
	case errors.As(err, &owned):
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, owned.Error()).
			WithDetails(map[string]any{"owner": owned.Owner, "take_over": true}))
	case errors.Is(err, schedule.ErrInvalid):
		apierror.WriteError(w, apierror.New(apierror.CodeInvalidInput, scheduleErrorText(err)))
	case errors.Is(err, statedb.ErrScheduleNotFound):
		apierror.WriteError(w, apierror.New(apierror.CodeNotFound, "this project has no such schedule"))
	case status == http.StatusConflict:
		apierror.WriteError(w, apierror.New(apierror.CodeConflict, scheduleErrorText(err)))
	case errors.Is(err, statedb.ErrDBLocked):
		apierror.WriteError(w, apierror.New(apierror.CodeUnavailable, "the hub's database is busy: try again").
			WithCause(err))
	default:
		apierror.WriteError(w, apierror.New(apierror.CodeInternal, "the schedules could not be read or written").
			WithCause(err))
	}
}

// scheduleErrorText is an error's message without the store's and the
// engine's prefixes, for a person.
func scheduleErrorText(err error) string {
	msg := err.Error()
	for _, p := range []string{"invalid schedule: ", "statedb: "} {
		msg = strings.ReplaceAll(msg, p, "")
	}
	return msg
}

// afterScheduleChange tells everyone a change concerns: the dispatcher, the
// project's dashboards on every member, and the Audit panels of a row written.
func (s *Server) afterScheduleChange(entry multiui.ProjectEntry, id, change string, action auditaction.Action) {
	s.schedulesChangedFor(entry.Path, id, change)
	s.broadcastAuditAppend(string(action))
}

// schedulesChangedFor wakes the dispatcher wherever it runs, and tells the
// dashboards of the project at path that may read it — on this member and,
// over the bus, on every other.
func (s *Server) schedulesChangedFor(path, id, change string) {
	s.schedulesChanged()
	n := schedulesNotice{Project: path, ScheduleID: id, Change: change}
	s.deliverSchedulesNotice(n)
	if node := s.clusterNode(); node != nil {
		node.Publish(busTopicSchedulesUpdate, path, n)
	}
}

// scheduleSettled tells the project's dashboards of a firing the leader's
// dispatcher dealt with: its schedule's next and last firing moved.
func (s *Server) scheduleSettled(res scheduler.Result) {
	if res.Outcome == "" && res.Run == "" {
		return // nothing of it was recorded
	}
	n := schedulesNotice{Project: res.Project, ScheduleID: res.ScheduleID, Change: "fired"}
	s.deliverSchedulesNotice(n)
	if node := s.clusterNode(); node != nil {
		node.Publish(busTopicSchedulesUpdate, res.Project, n)
	}
}

// onBusSchedulesUpdate delivers another member's notice to this member's
// dashboards.
func (s *Server) onBusSchedulesUpdate(ev hubcluster.Event) {
	var n schedulesNotice
	if err := ev.Decode(&n); err != nil || n.Project == "" {
		return
	}
	s.deliverSchedulesNotice(n)
}

// deliverSchedulesNotice sends n to this member's dashboards of its project
// whose credential may read it, as that credential stands now: one whose
// session ended or token was revoked, or that lost the project, hears
// nothing.
func (s *Server) deliverSchedulesNotice(n schedulesNotice) {
	entries := s.allProjectEntries()
	byPath := make(map[string]multiui.ProjectEntry, len(entries))
	var entry multiui.ProjectEntry
	found := false
	for _, e := range entries {
		byPath[e.Path] = e
		if p, err := scheduleProjectPath(e); err == nil && !found && (e.Path == n.Project || p == n.Project) {
			entry, found = e, true
		}
	}
	if !found || !s.hasStreamClients(entry.Path) {
		return
	}
	n.Project = entry.Path
	raw, err := json.Marshal(n)
	if err != nil {
		return
	}
	verdicts := map[streamCredential]bool{}
	s.deliverRendered(entry.Path,
		func(d json.RawMessage) wsMessage { return wsMessage{Type: "schedules_update", Data: d} },
		func(d string) sseEvent { return sseEvent{Event: "schedules_update", Data: d} },
		func(c streamCredential) json.RawMessage {
			may, seen := verdicts[c]
			if !seen {
				user, tok, _, live := s.credentialAuthority(c)
				may = live && s.streamCanRead(user, tok, entry, byPath)
				verdicts[c] = may
			}
			if !may {
				return nil
			}
			return raw
		})
}

// ── views ───────────────────────────────────────────────────────────────────

// scheduleViewOf is sc as caller sees it at now.
func scheduleViewOf(sc statedb.Schedule, caller string, now time.Time) scheduleView {
	v := scheduleView{
		ID: sc.ID, Spec: sc.Spec, Owner: sc.Owner, NextRunAt: sc.NextRunAt, Note: sc.Note,
		LegacyTaskID: sc.LegacyTaskID, CreatedAt: sc.CreatedAt, CreatedBy: sc.CreatedBy, UpdatedAt: sc.UpdatedAt,
		UpdatedBy: sc.UpdatedBy,
	}
	v.Yours = caller != "" && statedb.SameScheduleOwner(sc.Owner, caller)
	if v.Template.Tags == nil {
		v.Template.Tags = []string{}
	}
	c, err := sc.CompileForFiring()
	if err != nil {
		v.Problem = scheduleErrorText(err)
		return v
	}
	v.Describe = c.Describe()
	if !sc.NextRunAt.IsZero() {
		v.NextRunZone = scheduleZoneTime(sc.NextRunAt, c.Loc)
		v.Due = !sc.NextRunAt.After(now)
		// The firing it waits for, then the ones after it.
		v.Next = scheduleTimes(c, append([]time.Time{sc.NextRunAt}, c.NextTimes(sc.NextRunAt, scheduleNextShown-1)...))
	}
	return v
}

// scheduleFiringViewOf is firing f of schedule sc.
func scheduleFiringViewOf(f statedb.Firing, sc statedb.Schedule) scheduleFiringView {
	v := scheduleFiringView{FireAt: f.FireAt, Outcome: f.Outcome, TaskID: f.TaskID, Run: f.Run, Reason: f.Reason,
		Late: f.Late, Coalesced: f.Coalesced, RequestedBy: f.RequestedBy, ActsFor: f.Owner, ClaimedAt: f.ClaimedAt}
	switch {
	case v.ActsFor != "":
	case f.RequestedBy != "":
		v.ActsFor = f.RequestedBy
	default:
		v.ActsFor = sc.Owner
	}
	tz := sc.TZ
	if tz == "" {
		tz = f.TZ
	}
	if loc, err := schedule.LoadZone(tz); err == nil {
		v.FireAtZone = scheduleZoneTime(f.FireAt, loc)
	}
	return v
}

// scheduleTimes renders times in c's zone.
func scheduleTimes(c *schedule.Compiled, ts []time.Time) []scheduleTimeView {
	out := make([]scheduleTimeView, 0, len(ts))
	for _, t := range ts {
		out = append(out, scheduleTimeView{At: t.UTC(), Zone: scheduleZoneTime(t, c.Loc)})
	}
	return out
}

// scheduleZoneTime writes t as a person in loc reads their clock.
func scheduleZoneTime(t time.Time, loc *time.Location) string {
	return t.In(loc).Format(scheduleZoneLayout)
}
