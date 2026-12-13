// executorpipelines.go stores which executors run the payload of which CI/CD
// pipelines (Task 20548).
//
// A pipeline is a principal on an executor's access list, beside the people,
// groups and roles there: the executor runs work a pipeline admitted by that
// rule starts, and an executor whose list names pipelines and nobody else runs
// nothing else. The entry is an ordinary executor_audience row — kind "user",
// value authz.PipelineEntryPrefix and the rule's id — so that one read of the
// list answers both who may use the executor and which pipelines may, and so
// that a build from before pipelines, reading the same database, keeps the
// executor closed (see authz.PipelineEntryPrefix). Seen from a rule, the same
// rows are its sandboxes.
//
// Deleting a rule leaves its entries where they are. An executor reserved for
// a pipeline that no longer exists runs nothing until an administrator changes
// its list; dropping the entry instead would open it to everyone.
package statedb

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/authz"
)

// PipelineRule reports the CI/CD pipeline rule e names, if it names one.
func (e ExecutorAudienceEntry) PipelineRule() (string, bool) {
	return authz.PipelineRuleOf(e.Kind, e.Value)
}

// AddExecutorPipeline puts CI/CD pipeline rule ruleID on executorID's access
// list. Adding one already there refreshes its provenance.
func (d *DB) AddExecutorPipeline(executorID, ruleID, addedBy string) error {
	if !authz.ValidPipelineRuleID(strings.TrimSpace(ruleID)) {
		return fmt.Errorf("statedb: %q is not a pipeline rule id", ruleID)
	}
	return d.AddExecutorAudience(executorID, "user", authz.PipelineEntryValue(ruleID), addedBy)
}

// RemoveExecutorPipeline takes CI/CD pipeline rule ruleID off executorID's
// access list. Removing one that is not there is not an error.
func (d *DB) RemoveExecutorPipeline(executorID, ruleID string) error {
	return d.RemoveExecutorAudience(executorID, "user", authz.PipelineEntryValue(ruleID))
}

// PipelineSandboxes lists the executors whose access list names CI/CD
// pipeline rule ruleID, sorted.
func (d *DB) PipelineSandboxes(ruleID string) ([]string, error) {
	ruleID = strings.TrimSpace(ruleID)
	if !authz.ValidPipelineRuleID(ruleID) {
		return nil, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return pipelineSandboxesQ(d.conn, ruleID)
}

// AllPipelineSandboxes maps every CI/CD pipeline rule named on some access
// list to the executors naming it, each list sorted. A rule nothing names is
// absent.
func (d *DB) AllPipelineSandboxes() (map[string][]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	rows, err := d.conn.Query(`SELECT executor_id, principal_value FROM executor_audience
		WHERE principal_kind = 'user' AND principal_value LIKE ? ESCAPE '\'
		ORDER BY executor_id`, likePrefix(authz.PipelineEntryPrefix)+"%")
	if err != nil {
		return nil, fmt.Errorf("statedb: list pipeline sandboxes: %w", classifyDriverErr(err))
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var executorID, value string
		if err := rows.Scan(&executorID, &value); err != nil {
			return nil, fmt.Errorf("statedb: scan pipeline sandbox: %w", classifyDriverErr(err))
		}
		if id, ok := authz.PipelineRuleOf("user", value); ok {
			out[id] = append(out[id], executorID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: list pipeline sandboxes: %w", classifyDriverErr(err))
	}
	return out, nil
}

// PipelineSandboxChange is what SetPipelineSandboxes changed: the executors
// that now name the rule and did not, and those that no longer do.
type PipelineSandboxChange struct {
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

// Changed reports whether anything was added or removed.
func (c PipelineSandboxChange) Changed() bool { return len(c.Added)+len(c.Removed) > 0 }

// PutCIPipelineRuleSandboxes writes rule row and makes the executors naming it
// exactly sandboxes, in one transaction: a rule is never stored with one set of
// sandboxes while the access lists say another.
//
// sandboxes nil leaves the access lists as they are (an edit that does not
// touch them); an empty, non-nil slice takes the rule off every list.
func (d *DB) PutCIPipelineRuleSandboxes(row CIPipelineRuleRow, sandboxes []string, addedBy string) (PipelineSandboxChange, error) {
	var change PipelineSandboxChange
	if strings.TrimSpace(row.ID) == "" {
		return change, fmt.Errorf("statedb: ci pipeline rule id is required")
	}
	if sandboxes != nil && !authz.ValidPipelineRuleID(row.ID) {
		return change, fmt.Errorf("statedb: %q is not a pipeline rule id", row.ID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.conn.Begin()
	if err != nil {
		return change, fmt.Errorf("statedb: put ci pipeline rule %s: %w", row.ID, classifyDriverErr(err))
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	if err := putCIPipelineRuleQ(tx, row); err != nil {
		return change, err
	}
	if sandboxes != nil {
		if change, err = setPipelineSandboxesTx(tx, row.ID, sandboxes, addedBy); err != nil {
			return PipelineSandboxChange{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return PipelineSandboxChange{}, fmt.Errorf("statedb: put ci pipeline rule %s: %w", row.ID, classifyDriverErr(err))
	}
	return change, nil
}

// SetPipelineSandboxes makes the executors whose access list names rule ruleID
// exactly executorIDs, in one transaction.
func (d *DB) SetPipelineSandboxes(ruleID string, executorIDs []string, addedBy string) (PipelineSandboxChange, error) {
	ruleID = strings.TrimSpace(ruleID)
	if !authz.ValidPipelineRuleID(ruleID) {
		return PipelineSandboxChange{}, fmt.Errorf("statedb: %q is not a pipeline rule id", ruleID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	tx, err := d.conn.Begin()
	if err != nil {
		return PipelineSandboxChange{}, fmt.Errorf("statedb: set pipeline sandboxes: %w", classifyDriverErr(err))
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	change, err := setPipelineSandboxesTx(tx, ruleID, executorIDs, addedBy)
	if err != nil {
		return PipelineSandboxChange{}, err
	}
	if err := tx.Commit(); err != nil {
		return PipelineSandboxChange{}, fmt.Errorf("statedb: set pipeline sandboxes: %w", classifyDriverErr(err))
	}
	return change, nil
}

func setPipelineSandboxesTx(tx *sql.Tx, ruleID string, executorIDs []string, addedBy string) (PipelineSandboxChange, error) {
	var change PipelineSandboxChange
	want := map[string]bool{}
	for _, id := range executorIDs {
		if id = strings.TrimSpace(id); id != "" {
			want[id] = true
		}
	}
	have, err := pipelineSandboxesQ(tx, ruleID)
	if err != nil {
		return change, err
	}
	value := authz.PipelineEntryValue(ruleID)
	had := map[string]bool{}
	for _, id := range have {
		had[id] = true
	}
	// The entries that are new, upserted; then the ones going away, deleted.
	// No row is deleted and put back.
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for id := range want {
		if had[id] {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO executor_audience(executor_id, principal_kind, principal_value, added_at, added_by)
			VALUES(?, 'user', ?, ?, ?)
			ON CONFLICT(executor_id, principal_kind, principal_value) DO UPDATE SET
			  added_at = excluded.added_at, added_by = excluded.added_by`,
			id, value, now, addedBy); err != nil {
			return change, fmt.Errorf("statedb: put pipeline rule %s on executor %s: %w", ruleID, id, classifyDriverErr(err))
		}
		change.Added = append(change.Added, id)
	}
	for _, id := range have {
		if want[id] {
			continue
		}
		if _, err := tx.Exec(`DELETE FROM executor_audience
			WHERE executor_id = ? AND principal_kind = 'user' AND principal_value = ?`, id, value); err != nil {
			return change, fmt.Errorf("statedb: take pipeline rule %s off executor %s: %w", ruleID, id, classifyDriverErr(err))
		}
		change.Removed = append(change.Removed, id)
	}
	sort.Strings(change.Added)
	sort.Strings(change.Removed)
	return change, nil
}

// pipelineSandboxesQ reads, through the connection or a transaction, the
// executors whose access list names rule ruleID.
func pipelineSandboxesQ(q queryer, ruleID string) ([]string, error) {
	rows, err := q.Query(`SELECT executor_id FROM executor_audience
		WHERE principal_kind = 'user' AND principal_value = ? ORDER BY executor_id`,
		authz.PipelineEntryValue(ruleID))
	if err != nil {
		return nil, fmt.Errorf("statedb: executors of pipeline rule %s: %w", ruleID, classifyDriverErr(err))
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("statedb: scan pipeline sandbox: %w", classifyDriverErr(err))
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("statedb: executors of pipeline rule %s: %w", ruleID, classifyDriverErr(err))
	}
	return out, nil
}
