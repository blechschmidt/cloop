package statedb

// A project's egress log (Task 20542): the newest injection rows and proxy
// refusals of one project, read from the audit trail; allowed requests and
// other projects' rows are not in it, and the secret's id is the row's entity.

import (
	"fmt"
	"testing"
	"time"

	"github.com/blechschmidt/cloop/pkg/auditaction"
)

func TestProjectEgressActivity(t *testing.T) {
	db := openTestDB(t)
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	row := func(action auditaction.Action, entity string, payload map[string]any) {
		at = at.Add(time.Second)
		AuditSecretDecision(db, SecretAuditInput{Actor: "egress-proxy", EventType: action, EntityID: entity,
			Timestamp: at, Payload: payload})
	}
	for i := 0; i < 3; i++ {
		row(auditaction.ActionEgressCredentialUse, "sec_aaa", map[string]any{"decision": "allow", "project_id": "/p",
			"binding_id": "ibd_1", "secret_name": "api", "host": "api.example.com", "port": 443, "run_id": fmt.Sprint("run-", i),
			"constraints": "https://api.example.com:443"})
	}
	row(auditaction.ActionEgressCredentialRefuse, "ibd_2", map[string]any{"decision": "deny", "project_id": "/p",
		"binding_id": "ibd_2", "reason": "binding ibd_2 does not exist", "host": "api.example.com", "port": 443})
	row(auditaction.ActionEgressConnect, "egr_1", map[string]any{"decision": "deny", "project_id": "/p",
		"host": "evil.example.net", "port": 443, "reason": "not allowed"})
	row(auditaction.ActionEgressConnect, "egr_1", map[string]any{"decision": "allow", "project_id": "/p",
		"host": "ok.example.net", "port": 443})
	row(auditaction.ActionEgressConnect, "egr_2", map[string]any{"decision": "deny", "project_id": "/other",
		"host": "other.example.net", "port": 443})

	got, err := db.ProjectEgressActivity("/p", 2)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, e := range got {
		kinds = append(kinds, e.Action+":"+e.Host)
	}
	want := []string{"egress.connect:evil.example.net", "egress_credential.refuse:api.example.com",
		"egress_credential.use:api.example.com"}
	if fmt.Sprint(kinds) != fmt.Sprint(want) {
		t.Fatalf("rows %v, want %v (two injection rows at most, newest first, then merged by time)", kinds, want)
	}
	use := got[2]
	if use.SecretID != "sec_aaa" || use.BindingID != "ibd_1" || use.RunID != "run-2" || use.Constraints != "https://api.example.com:443" {
		t.Errorf("the use row: %+v", use)
	}
	if got[1].SecretID != "" || got[1].Reason == "" {
		t.Errorf("a refusal with no secret read: %+v", got[1])
	}
	if rows, err := db.ProjectEgressActivity("", 10); err != nil || rows != nil {
		t.Errorf("no project: %v %v", rows, err)
	}
}
