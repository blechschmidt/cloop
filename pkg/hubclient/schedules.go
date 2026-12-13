package hubclient

// A project's schedules (Task 20546): listed, read, made, changed, paused,
// resumed, fired now and deleted, through the dashboard's own routes, so each
// is authorised as the Schedules section's buttons are for the same person.

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/blechschmidt/cloop/pkg/schedule"
)

// ScheduleTime is one firing time, in UTC and in the schedule's own zone.
type ScheduleTime struct {
	At   time.Time `json:"at"`
	Zone string    `json:"zone"`
}

// ScheduleFiring is one firing of a schedule.
type ScheduleFiring struct {
	FireAt      time.Time `json:"fire_at"`
	FireAtZone  string    `json:"fire_at_zone,omitempty"`
	Outcome     string    `json:"outcome"`
	TaskID      int       `json:"task_id,omitempty"`
	Run         string    `json:"run,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Late        bool      `json:"late,omitempty"`
	Coalesced   int       `json:"coalesced,omitempty"`
	RequestedBy string    `json:"requested_by,omitempty"`
	ActsFor     string    `json:"acts_for,omitempty"`
	ClaimedAt   time.Time `json:"claimed_at"`
}

// Schedule is one schedule as the hub shows it.
type Schedule struct {
	ID string `json:"id"`
	schedule.Spec
	Owner        string          `json:"owner"`
	Yours        bool            `json:"yours"`
	Describe     string          `json:"describe,omitempty"`
	NextRunAt    time.Time       `json:"next_run_at,omitzero"`
	NextRunZone  string          `json:"next_run_zone,omitempty"`
	Next         []ScheduleTime  `json:"next,omitempty"`
	Due          bool            `json:"due,omitempty"`
	Last         *ScheduleFiring `json:"last,omitempty"`
	Note         string          `json:"note,omitempty"`
	Problem      string          `json:"problem,omitempty"`
	LegacyTaskID int             `json:"legacy_task_id,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	CreatedBy    string          `json:"created_by,omitempty"`
	UpdatedAt    time.Time       `json:"updated_at"`
	UpdatedBy    string          `json:"updated_by,omitempty"`
}

// ScheduleList is GET /api/projects/{idx}/schedules.
type ScheduleList struct {
	Project            string            `json:"project"`
	Path               string            `json:"path"`
	Schedules          []Schedule        `json:"schedules"`
	CanManage          bool              `json:"can_manage"`
	CanRun             bool              `json:"can_run"`
	You                string            `json:"you,omitempty"`
	Presets            []schedule.Preset `json:"presets,omitempty"`
	MinIntervalMinutes int               `json:"min_interval_minutes"`
	MaxSchedules       int               `json:"max_schedules"`
	Feature            bool              `json:"feature,omitempty"`
	Note               string            `json:"note,omitempty"`
}

// ScheduleHistory is GET /api/projects/{idx}/schedules/{id}/history.
type ScheduleHistory struct {
	ID      string           `json:"id"`
	Name    string           `json:"name"`
	TZ      string           `json:"tz"`
	Deleted bool             `json:"deleted"`
	Firings []ScheduleFiring `json:"firings"`
}

// ScheduleRun is what firing a schedule now did.
type ScheduleRun struct {
	Firing ScheduleFiring `json:"firing"`
	TaskID int            `json:"task_id"`
	Run    string         `json:"run"`
	Reason string         `json:"reason"`
}

func schedulePath(idx int, id, rest string) string {
	p := projectPath(idx, "schedules")
	if id != "" {
		p += "/" + url.PathEscape(id)
	}
	if rest != "" {
		p += "/" + rest
	}
	return p
}

// Schedules lists the project's schedules.
func (c *Client) Schedules(ctx context.Context, idx int) (*ScheduleList, error) {
	var out ScheduleList
	if err := c.Do(ctx, http.MethodGet, schedulePath(idx, "", ""), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Schedule reads one schedule of the project.
func (c *Client) Schedule(ctx context.Context, idx int, id string) (*Schedule, error) {
	var out struct {
		Schedule Schedule `json:"schedule"`
	}
	if err := c.Do(ctx, http.MethodGet, schedulePath(idx, id, ""), nil, nil, &out); err != nil {
		return nil, err
	}
	return &out.Schedule, nil
}

// CreateSchedule adds a schedule to the project, acting for the caller.
func (c *Client) CreateSchedule(ctx context.Context, idx int, spec schedule.Spec) (*Schedule, error) {
	var out struct {
		Schedule Schedule `json:"schedule"`
	}
	if err := c.Do(ctx, http.MethodPost, schedulePath(idx, "", ""), nil, spec, &out); err != nil {
		return nil, err
	}
	return &out.Schedule, nil
}

// UpdateSchedule replaces a schedule's definition; takeOver makes the caller
// its owner when it is someone else's.
func (c *Client) UpdateSchedule(ctx context.Context, idx int, id string, spec schedule.Spec, takeOver bool) (*Schedule, error) {
	body := struct {
		schedule.Spec
		TakeOver bool `json:"take_over,omitempty"`
	}{spec, takeOver}
	var out struct {
		Schedule Schedule `json:"schedule"`
	}
	if err := c.Do(ctx, http.MethodPut, schedulePath(idx, id, ""), nil, body, &out); err != nil {
		return nil, err
	}
	return &out.Schedule, nil
}

// SetScheduleEnabled resumes or pauses a schedule; takeOver, when resuming,
// makes the caller its owner when it is someone else's.
func (c *Client) SetScheduleEnabled(ctx context.Context, idx int, id string, enabled, takeOver bool) (*Schedule, error) {
	verb, body := "disable", any(struct{}{})
	if enabled {
		verb = "enable"
		body = struct {
			TakeOver bool `json:"take_over,omitempty"`
		}{takeOver}
	}
	var out struct {
		Schedule Schedule `json:"schedule"`
	}
	if err := c.Do(ctx, http.MethodPost, schedulePath(idx, id, verb), nil, body, &out); err != nil {
		return nil, err
	}
	return &out.Schedule, nil
}

// DeleteSchedule deletes a schedule; the tasks it created stay.
func (c *Client) DeleteSchedule(ctx context.Context, idx int, id string) error {
	return c.Do(ctx, http.MethodDelete, schedulePath(idx, id, ""), nil, nil, nil)
}

// RunSchedule fires a schedule now, out of turn: its task is created now, and
// a run of the project started acting for the caller when none is going.
func (c *Client) RunSchedule(ctx context.Context, idx int, id string) (*ScheduleRun, error) {
	var out ScheduleRun
	if err := c.DoLong(ctx, http.MethodPost, schedulePath(idx, id, "run"), nil, struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ScheduleHistory reads a schedule's newest firings, at most limit (0: the
// hub's default).
func (c *Client) ScheduleHistory(ctx context.Context, idx int, id string, limit int) (*ScheduleHistory, error) {
	var q url.Values
	if limit > 0 {
		q = url.Values{"limit": {strconv.Itoa(limit)}}
	}
	var out ScheduleHistory
	if err := c.Do(ctx, http.MethodGet, schedulePath(idx, id, "history"), q, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
