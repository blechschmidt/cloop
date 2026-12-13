package statedb

import (
	"reflect"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/authz"
)

// TestPipelineSandboxes_AreAccessListEntries: a pipeline put on an executor is
// an ordinary entry of its access list, which a build that predates pipelines
// reads as a person's subject (Task 20548).
func TestPipelineSandboxes_AreAccessListEntries(t *testing.T) {
	db := openTestDB(t)
	if err := db.AddExecutorPipeline("edge-1", "0a1b2c", "admin@x"); err != nil {
		t.Fatalf("AddExecutorPipeline: %v", err)
	}
	if err := db.AddExecutorAudience("edge-1", "group", "platform", "admin@x"); err != nil {
		t.Fatalf("AddExecutorAudience: %v", err)
	}
	got, err := db.ExecutorAudience("edge-1")
	if err != nil || len(got) != 2 {
		t.Fatalf("ExecutorAudience = %+v, %v", got, err)
	}
	var pipelines []string
	for _, e := range got {
		if id, ok := e.PipelineRule(); ok {
			pipelines = append(pipelines, id)
			if e.Kind != "user" || e.Value != "ci-pipeline:0a1b2c" {
				t.Errorf("stored as %s/%s, want user/ci-pipeline:0a1b2c", e.Kind, e.Value)
			}
			if m := e.Member(); m.Kind != authz.ClaimPipeline || m.Value != "0a1b2c" {
				t.Errorf("Member() = %+v", m)
			}
		}
	}
	if !reflect.DeepEqual(pipelines, []string{"0a1b2c"}) {
		t.Fatalf("pipelines on the list = %v", pipelines)
	}
	if sb, err := db.PipelineSandboxes("0a1b2c"); err != nil || !reflect.DeepEqual(sb, []string{"edge-1"}) {
		t.Fatalf("PipelineSandboxes = %v, %v", sb, err)
	}
	if err := db.AddExecutorPipeline("edge-1", "Not An Id", "admin@x"); err == nil {
		t.Error("a malformed rule id was stored")
	}
	if err := db.RemoveExecutorPipeline("edge-1", "0a1b2c"); err != nil {
		t.Fatal(err)
	}
	if sb, _ := db.PipelineSandboxes("0a1b2c"); len(sb) != 0 {
		t.Fatalf("still on %v after removal", sb)
	}
	if got, _ := db.ExecutorAudience("edge-1"); len(got) != 1 || got[0].Kind != "group" {
		t.Fatalf("removing the pipeline touched the rest of the list: %+v", got)
	}
}

// TestPutCIPipelineRuleSandboxes_WritesRuleAndListsTogether: the rule and the
// access lists naming it change in one transaction, and only by the difference.
func TestPutCIPipelineRuleSandboxes_WritesRuleAndListsTogether(t *testing.T) {
	db := openTestDB(t)
	now := time.Now().UTC()
	row := CIPipelineRuleRow{ID: "0a1b2c", Name: "deploys", Enabled: true, Repository: "acme/app",
		Project: "/srv/app", CreatedAt: now, UpdatedAt: now}
	ch, err := db.PutCIPipelineRuleSandboxes(row, []string{"edge-2", "edge-1", " "}, "admin@x")
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if !reflect.DeepEqual(ch.Added, []string{"edge-1", "edge-2"}) || len(ch.Removed) != 0 {
		t.Fatalf("first change = %+v", ch)
	}
	if r, err := db.GetCIPipelineRule("0a1b2c"); err != nil || r.Project != "/srv/app" {
		t.Fatalf("rule = %+v, %v", r, err)
	}
	// nil leaves the lists alone.
	row.Name = "renamed"
	if ch, err = db.PutCIPipelineRuleSandboxes(row, nil, "admin@x"); err != nil || ch.Changed() {
		t.Fatalf("nil sandboxes changed %+v, %v", ch, err)
	}
	if sb, _ := db.PipelineSandboxes("0a1b2c"); !reflect.DeepEqual(sb, []string{"edge-1", "edge-2"}) {
		t.Fatalf("sandboxes after a nil edit = %v", sb)
	}
	// Only the difference moves.
	if ch, err = db.PutCIPipelineRuleSandboxes(row, []string{"edge-2", "edge-3"}, "admin@x"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ch.Added, []string{"edge-3"}) || !reflect.DeepEqual(ch.Removed, []string{"edge-1"}) {
		t.Fatalf("second change = %+v", ch)
	}
	all, err := db.AllPipelineSandboxes()
	if err != nil || !reflect.DeepEqual(all, map[string][]string{"0a1b2c": {"edge-2", "edge-3"}}) {
		t.Fatalf("AllPipelineSandboxes = %v, %v", all, err)
	}
	// Empty takes it off every list; the rule stays.
	if ch, err = db.SetPipelineSandboxes("0a1b2c", []string{}, "admin@x"); err != nil ||
		!reflect.DeepEqual(ch.Removed, []string{"edge-2", "edge-3"}) {
		t.Fatalf("clear = %+v, %v", ch, err)
	}
	if all, _ := db.AllPipelineSandboxes(); len(all) != 0 {
		t.Fatalf("left behind %v", all)
	}
}

// TestDeletingARuleLeavesItsEntries: an executor reserved for a pipeline that
// is gone stays closed until an administrator changes its list.
func TestDeletingARuleLeavesItsEntries(t *testing.T) {
	db := openTestDB(t)
	now := time.Now().UTC()
	if _, err := db.PutCIPipelineRuleSandboxes(CIPipelineRuleRow{ID: "0a1b2c", Name: "x", Enabled: true,
		Repository: "acme/app", CreatedAt: now, UpdatedAt: now}, []string{"edge-1"}, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DeleteCIPipelineRule("0a1b2c"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got, _ := db.ExecutorAudience("edge-1"); len(got) != 1 {
		t.Fatalf("deleting the rule changed the executor's list: %+v", got)
	}
}
