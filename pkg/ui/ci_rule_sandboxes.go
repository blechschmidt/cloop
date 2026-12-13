package ui

// ci_rule_sandboxes.go: the sandboxes of a CI/CD pipeline rule, as the CI/CD
// pipelines panel edits them (Task 20548).
//
// A rule's sandboxes are the executors whose access list names it
// (ci_sandbox.go). Saving a rule with sandboxes writes the rule and those
// access-list entries in one transaction, after the checks an administrator
// would meet doing the same from each executor's Access dialog, and a few that
// belong to the rule:
//
//   - every executor named must be able to run a pipeline's payload at all
//     (pipelineSandboxRefusal);
//   - whoever saves must manage each executor whose list changes: the rule's
//     permission, secret.grant, is not the right to reserve a device;
//   - a rule with sandboxes names a project that is registered here and that
//     the saver may write and run, since its pipelines add tasks to it and
//     start its runs, and the project's path is what is stored;
//   - an executor nobody restricted is reserved by being named, which the
//     saver confirms.

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/blechschmidt/cloop/pkg/authz"
	"github.com/blechschmidt/cloop/pkg/ciauth"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// maxCIRuleSandboxes bounds how many executors one rule names.
const maxCIRuleSandboxes = 32

// callerManagesExecutor reports whether r's caller may manage executor id —
// change who may use it — as the executor's own routes would decide.
func (s *Server) callerManagesExecutor(r *http.Request, id string) bool {
	// A role policy, or an API token, which carries its own roles on any hub.
	if s.authzActiveFor(r) {
		return s.grantFor(r).decide(authz.Scope{Executor: id}).Allows(authz.PermExecutorManage)
	}
	if !s.oidcEnabled() {
		return true
	}
	ident := s.sessionIdentity(r)
	if ident == nil {
		// The static bearer token: the deployment's own operator credential.
		return true
	}
	return s.OIDC.IsAdmin(ident)
}

// ciRuleProjectPath resolves a rule's project — a registered project's name or
// path, as the panel takes it — to the path of a project r's caller may see,
// "" when it names none.
func (s *Server) ciRuleProjectPath(r *http.Request, project string) string {
	project = strings.TrimSpace(project)
	if project == "" {
		return ""
	}
	clean := policyProjectPath(project)
	for _, e := range s.visibleProjectEntries(r) {
		if e.Path == clean || e.Path == project || e.Name == project {
			return e.Path
		}
	}
	return ""
}

// ciSandboxPlan is what a rule write asks of the access lists.
type ciSandboxPlan struct {
	// requested is the executors the request names, nil when it names none
	// (an edit that leaves them as they are).
	requested *[]string
	// wasSandboxed is the rule's flag before the write.
	wasSandboxed bool
	// confirmReserve and confirmOpen confirm reserving an executor nobody
	// restricted, and opening one whose only entry this rule was.
	confirmReserve, confirmOpen bool
}

// planCIRuleSandboxes decides what a rule write does to the access lists: the
// executors the rule will name, or nil to leave them as they are, having
// answered the request itself when it must be refused. rule.Sandboxed is set
// — from the sandboxes the request names, or kept — and rule.Project is
// rewritten to the project's path when the rule is sandboxed.
func (s *Server) planCIRuleSandboxes(w http.ResponseWriter, r *http.Request, db *statedb.DB, rule *ciauth.Rule,
	plan ciSandboxPlan) (sandboxes []string, ok bool) {
	current, err := db.PipelineSandboxes(rule.ID)
	if err != nil {
		jsonErr(w, "read the rule's sandboxes: "+err.Error(), http.StatusServiceUnavailable)
		return nil, false
	}
	rule.Sandboxed = plan.wasSandboxed
	if plan.requested != nil {
		seen := map[string]bool{}
		sandboxes = []string{}
		for _, id := range *plan.requested {
			if id = strings.TrimSpace(id); id != "" && !seen[id] {
				seen[id] = true
				sandboxes = append(sandboxes, id)
			}
		}
		sort.Strings(sandboxes)
		if len(sandboxes) > maxCIRuleSandboxes {
			jsonErr(w, fmt.Sprintf("a rule names at most %d sandboxes", maxCIRuleSandboxes), http.StatusBadRequest)
			return nil, false
		}
		// Naming sandboxes is what makes a rule's pipelines run there, and
		// naming none what makes them relay again.
		rule.Sandboxed = len(sandboxes) > 0
	}
	if rule.Sandboxed && !authz.ValidPipelineRuleID(rule.ID) {
		jsonErr(w, fmt.Sprintf("rule %q cannot name sandboxes: its id is not one the hub minted", rule.ID),
			http.StatusBadRequest)
		return nil, false
	}

	// Every executor whose list the write changes — named now, or no longer —
	// is one the caller must manage: the rule's permission is not the right
	// to reserve a device, nor to open one to the hub.
	keep := map[string]bool{}
	for _, id := range sandboxes {
		keep[id] = true
	}
	had := map[string]bool{}
	for _, id := range current {
		had[id] = true
	}
	var added, removed []string
	if plan.requested != nil {
		for _, id := range sandboxes {
			if !had[id] {
				added = append(added, id)
			}
		}
		for _, id := range current {
			if !keep[id] {
				removed = append(removed, id)
			}
		}
	}
	for _, id := range append(append([]string(nil), added...), removed...) {
		if !s.callerManagesExecutor(r, id) {
			writeJSONStatus(w, http.StatusForbidden, map[string]any{
				"error": fmt.Sprintf("you may not manage executor %q, so you cannot change which pipelines it runs", id),
				"code":  "executor_manage_denied", "executor_id": id,
			})
			return nil, false
		}
	}

	if rule.Sandboxed {
		// Its pipelines add tasks to the project and start its runs.
		path := s.ciRuleProjectPath(r, rule.Project)
		if path == "" {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{
				"error": "a rule with sandboxes must name a project registered on this hub: its pipelines' tasks " +
					"go there and run in its sandbox",
				"code": "ci_rule_project_required",
			})
			return nil, false
		}
		if !s.callerRunsProject(r, path) {
			writeJSONStatus(w, http.StatusForbidden, map[string]any{
				"error": "you may not add tasks to or start runs of the rule's project, so you cannot let a pipeline " +
					"do either",
				"code": "ci_rule_project_denied",
			})
			return nil, false
		}
		rule.Project = path
	}

	var reserved, opened []string
	for _, id := range added {
		if refusal := s.pipelineSandboxRefusal(r, id); refusal != nil {
			refusal.write(w)
			return nil, false
		}
		entries, err := db.ExecutorAudience(id)
		if err != nil {
			jsonErr(w, "read executor "+id+"'s access list: "+err.Error(), http.StatusServiceUnavailable)
			return nil, false
		}
		if len(entries) == 0 {
			reserved = append(reserved, id)
		} else if !pipelineOnly(audienceMembers(entries)) {
			writeExecutorSharedWithPeople(w, id)
			return nil, false
		}
	}
	for _, id := range removed {
		entries, err := db.ExecutorAudience(id)
		if err != nil {
			jsonErr(w, "read executor "+id+"'s access list: "+err.Error(), http.StatusServiceUnavailable)
			return nil, false
		}
		if len(entries) == 1 {
			opened = append(opened, id)
		}
	}
	if len(reserved) > 0 && !plan.confirmReserve {
		writeJSONStatus(w, http.StatusConflict, map[string]any{
			"error": fmt.Sprintf("%s open to everyone; naming %s here reserves %s for CI/CD pipelines: from then on "+
				"%s what the pipelines on %s access list start and nothing else",
				plural(len(reserved), "executor "+strings.Join(reserved, ", ")+" is", "executors "+strings.Join(reserved, ", ")+" are"),
				plural(len(reserved), "it", "them"), plural(len(reserved), "it", "them"),
				plural(len(reserved), "it runs", "they run"), plural(len(reserved), "its", "their")),
			"code":      "executor_reservation_unconfirmed",
			"executors": reserved,
			"remediation": "confirm the reservation (confirm_reserve: true), or pick executors nobody else needs: " +
				"one that runs pipelines runs nothing else",
		})
		return nil, false
	}
	if len(opened) > 0 && !plan.confirmOpen {
		writeJSONStatus(w, http.StatusConflict, map[string]any{
			"error": fmt.Sprintf("this rule is the only entry on the access list of %s; taking it off opens %s to "+
				"everyone on the hub",
				plural(len(opened), "executor "+strings.Join(opened, ", "), "executors "+strings.Join(opened, ", ")),
				plural(len(opened), "it", "them")),
			"code":      "executor_opening_unconfirmed",
			"executors": opened,
			"remediation": "confirm (confirm_open: true), or keep the rule on them: a list names pipelines or " +
				"people, so the people who should use an executor go on its list once it is open",
		})
		return nil, false
	}
	return sandboxes, true
}

// callerRunsProject reports whether r's caller may add tasks to and start runs
// of the project at path.
func (s *Server) callerRunsProject(r *http.Request, path string) bool {
	d := s.grantFor(r).decide(s.workDirScope(path))
	return d.Allows(authz.PermProjectWrite) && d.Allows(authz.PermRunStart)
}

// writeExecutorSharedWithPeople refuses a pipeline an executor whose access
// list names people: their runs would carry the pipeline's tasks out on their
// own accounts, so the hub keeps a list to people or to pipelines.
func writeExecutorSharedWithPeople(w http.ResponseWriter, id string) {
	writeJSONStatus(w, http.StatusConflict, map[string]any{
		"error": fmt.Sprintf("executor %q is shared with people; a CI/CD pipeline runs only in a sandbox "+
			"reserved for pipelines", id),
		"code":        "executor_shared_with_people",
		"executor_id": id,
		"remediation": "take the people off its access list first, or name another executor",
	})
}

// ciSandboxView is one of a rule's sandboxes as the panel lists it.
type ciSandboxView struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Kind string `json:"kind,omitempty"`
	// Missing: no such executor on this hub now. The entry is kept: an
	// executor re-enrolled under the id is still reserved.
	Missing bool `json:"missing,omitempty"`
}

// ciSandboxViews describes the executors ids names: from the registry, with
// the name the control plane recorded when there is one.
func ciSandboxViews(db *statedb.DB, ids []string) []ciSandboxView {
	out := make([]ciSandboxView, 0, len(ids))
	for _, id := range ids {
		v := ciSandboxView{ID: id}
		if ex, err := executor.Get(id); err == nil && ex != nil {
			v.Kind = ex.Kind()
		} else {
			v.Missing = true
		}
		if db != nil {
			if row, err := db.GetExecutor(id); err == nil {
				v.Name = row.Name
				if v.Kind == "" {
					v.Kind = row.Kind
				}
			}
		}
		out = append(out, v)
	}
	return out
}
