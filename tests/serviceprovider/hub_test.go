package serviceprovider_test

// hub_test.go: the hub — `cloop ui` from the suite's build of the CLI — and
// how the phases read and drive it: its process, which a phase may kill and
// start again on the same address; the CLI an operator runs on the hub host;
// and the REST API.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// startHub starts `cloop ui` with the billing clock at offset, and waits for
// it to answer.
func (w *world) startHub(offset time.Duration) {
	t := w.root
	w.clock.set(offset)
	logFile, err := os.OpenFile(w.hubLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w.hubStarts++
	fmt.Fprintf(logFile, "\n──── hub start %d at %s, billing clock +%s ────\n", w.hubStarts,
		time.Now().UTC().Format(time.RFC3339), offset)
	args := []string{"ui", "--listen", w.addr, "--port", strconv.Itoa(w.hubPort), "--no-browser",
		"--tls-cert", w.leaf.CertFile, "--tls-key", w.leaf.KeyFile}
	for _, tn := range w.tenantList() {
		args = append(args, "--projects", tn.dir)
	}
	cmd := exec.Command(w.bin, args...)
	cmd.Dir = w.hubDir
	cmd.Env = append(append([]string(nil), w.cliEnv...), "CLOOP_UI_TOKEN="+w.adminToken,
		"CLOOP_SP_BILLING_CLOCK_OFFSET="+offset.String())
	cmd.Stdout, cmd.Stderr = logFile, logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the hub: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_, _ = cmd.Process.Wait()
		_ = logFile.Close()
		close(done)
	}()
	w.hub, w.hubDone = cmd, done
	waitFor(w.t, "the hub to answer at "+w.hubURL, time.Minute, func() (bool, string) {
		select {
		case <-done:
			t.Fatalf("the hub exited at start:\n%s", w.hubLogTail(40))
		default:
		}
		code, body, err := w.api.get("/healthz")
		if err != nil {
			return false, err.Error()
		}
		return code == http.StatusOK, fmt.Sprintf("%d %s", code, tail(body, 1))
	})
}

// killHub kills the hub's process group at once, as a crash or an OOM kill
// would: nothing it holds is released or recorded.
func (w *world) killHub() {
	if w.hub == nil {
		return
	}
	_ = syscall.Kill(-w.hub.Process.Pid, syscall.SIGKILL)
	select {
	case <-w.hubDone:
	case <-time.After(30 * time.Second):
		w.root.Fatal("the hub did not die of SIGKILL")
	}
	w.hub = nil
}

// stopHub stops the hub as an operator does, for the test's end.
func (w *world) stopHub() {
	if w.hub == nil {
		return
	}
	_ = syscall.Kill(-w.hub.Process.Pid, syscall.SIGTERM)
	select {
	case <-w.hubDone:
	case <-time.After(30 * time.Second):
		_ = syscall.Kill(-w.hub.Process.Pid, syscall.SIGKILL)
		<-w.hubDone
	}
	w.hub = nil
}

func (w *world) hubLogTail(n int) string {
	b, err := os.ReadFile(w.hubLog)
	if err != nil {
		return err.Error()
	}
	return tail(string(b), n)
}

// cli runs the CLI on the hub host, in the hub's directory, as its operator.
func (w *world) cli(args ...string) string {
	w.t.Helper()
	return runIn(w.ctx, w.t, w.hubDir, w.cliEnv, w.bin, args...)
}

// cliWith runs the CLI with extra environment.
func (w *world) cliWith(env []string, args ...string) string {
	w.t.Helper()
	return runIn(w.ctx, w.t, w.hubDir, append(append([]string(nil), w.cliEnv...), env...), w.bin, args...)
}

// cliJSON runs the CLI and decodes its stdout.
func (w *world) cliJSON(out any, args ...string) {
	w.t.Helper()
	raw := stdoutIn(w.ctx, w.t, w.hubDir, w.cliEnv, w.bin, args...)
	if err := json.Unmarshal([]byte(raw), out); err != nil {
		w.t.Fatalf("%s: decode %q: %v", strings.Join(args, " "), tail(raw, 5), err)
	}
}

// setHubConfig merges sections into the hub's .cloop/config.yaml. The hub
// reads its hub-scope settings on every pass, so a running hub takes them up.
func (w *world) setHubConfig(sections map[string]any) {
	t := w.t
	path := filepath.Join(w.hubDir, ".cloop", "config.yaml")
	cfg := map[string]any{}
	if b, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(b, &cfg); err != nil {
			t.Fatalf("the hub's config.yaml: %v", err)
		}
	}
	for k, v := range sections {
		if cur, ok := cfg[k].(map[string]any); ok {
			if add, ok := v.(map[string]any); ok {
				for kk, vv := range add {
					cur[kk] = vv
				}
				continue
			}
		}
		cfg[k] = v
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// ── projects, tasks and runs ──────────────────────────────────────────────

// projectIndex is the hub's index of a project directory.
func (w *world) projectIndex(dir string) int {
	w.t.Helper()
	idx := -1
	waitFor(w.t, "the hub to list "+dir, time.Minute, func() (bool, string) {
		var resp struct {
			Projects []struct {
				Path string `json:"path"`
			} `json:"projects"`
		}
		w.api.must("GET", "/api/projects", nil, &resp)
		for i, p := range resp.Projects {
			if p.Path == dir {
				idx = i
				return true, ""
			}
		}
		return false, fmt.Sprintf("%d projects", len(resp.Projects))
	})
	return idx
}

// addTask adds a task to tn's project and returns its id. hold, when set,
// keeps the task's harness running until the test releases it.
func (w *world) addTask(tn *tenant, title, hold string) int {
	w.t.Helper()
	desc := "SP-TASK: " + strings.ReplaceAll(strings.ToLower(title), " ", "-")
	if hold != "" {
		desc += "\nSP-HOLD: " + hold
	}
	var added struct {
		Task struct {
			ID int `json:"id"`
		} `json:"task"`
	}
	w.api.must("POST", fmt.Sprintf("/api/tasks?project_idx=%d", tn.idx), map[string]any{
		"title": title, "description": desc}, &added)
	if added.Task.ID <= 0 {
		w.t.Fatal("the hub did not report the added task's id")
	}
	return added.Task.ID
}

// tryRun presses Start on tn's project and returns the hub's answer.
func (w *world) tryRun(tn *tenant) (int, string) {
	w.t.Helper()
	return w.api.call("POST", fmt.Sprintf("/api/run?project_idx=%d", tn.idx), map[string]any{}, nil)
}

// startRun presses Start, which queues the run for the customer's pool.
func (w *world) startRun(tn *tenant) {
	w.t.Helper()
	code, body := w.tryRun(tn)
	if code != http.StatusAccepted || !strings.Contains(body, `"queued":true`) {
		w.t.Fatalf("POST /api/run for %s: %d %s; want the run queued for its pool", tn.slug, code, tail(body, 5))
	}
}

// hubTask is a task as the hub's plan shows it.
type hubTask struct {
	ID           int    `json:"id"`
	Title        string `json:"title"`
	Status       string `json:"status"`
	Result       string `json:"result"`
	ExecutorID   string `json:"executor_id"`
	ExecutorPool string `json:"executor_pool"`
	Runner       string `json:"executor_runner"`
}

// projectState is the part of a project's state the phases read.
type projectState struct {
	Status      string `json:"status"`
	PauseReason *struct {
		Code      string     `json:"code"`
		Detail    string     `json:"detail"`
		ResumesAt *time.Time `json:"resumes_at"`
	} `json:"pause_reason"`
	Plan *struct {
		Tasks []hubTask `json:"tasks"`
	} `json:"plan"`
}

func (w *world) state(tn *tenant) projectState {
	w.t.Helper()
	var st projectState
	w.api.must("GET", fmt.Sprintf("/api/state?project_idx=%d", tn.idx), nil, &st)
	return st
}

func (w *world) task(tn *tenant, id int) hubTask {
	w.t.Helper()
	if st := w.state(tn); st.Plan != nil {
		for _, task := range st.Plan.Tasks {
			if task.ID == id {
				return task
			}
		}
	}
	w.t.Fatalf("the hub's plan of %s has no task %d", tn.slug, id)
	return hubTask{}
}

// awaitTask waits for task id to reach status.
func (w *world) awaitTask(tn *tenant, id int, status string, timeout time.Duration) hubTask {
	w.t.Helper()
	var task hubTask
	waitFor(w.t, fmt.Sprintf("%s's task %d to be %s", tn.slug, id, status), timeout, func() (bool, string) {
		task = w.task(tn, id)
		if task.Status == "failed" && status != "failed" {
			w.t.Fatalf("%s's task %d failed: %s\n%s", tn.slug, id, tail(task.Result, 20), w.livelog(tn))
		}
		return task.Status == status, task.Status
	})
	return task
}

// livelog is the project's last run's output.
func (w *world) livelog(tn *tenant) string {
	w.t.Helper()
	var live struct {
		Lines   []string `json:"lines"`
		Running bool     `json:"running"`
	}
	w.api.must("GET", fmt.Sprintf("/api/livelog?project_idx=%d", tn.idx), nil, &live)
	return strings.Join(live.Lines, "")
}

// running reports whether tn's project has a run in flight.
func (w *world) running(tn *tenant) bool {
	w.t.Helper()
	var live struct {
		Running bool `json:"running"`
	}
	w.api.must("GET", fmt.Sprintf("/api/livelog?project_idx=%d", tn.idx), nil, &live)
	return live.Running
}

// awaitHeld waits until tn's run has started its harness on the task titled
// title. `cloop run` prints a harness's output only when it exits, so the
// run's announcement of the task is what says it is in flight.
func (w *world) awaitHeld(tn *tenant, title string) {
	w.t.Helper()
	waitFor(w.t, tn.slug+"'s run to hold "+title, 6*time.Minute, func() (bool, string) {
		log := w.livelog(tn)
		return strings.Contains(log, title) && strings.Contains(log, "Running claudecode on task"), tail(log, 2)
	})
}

// release lets a held harness in tn's runner finish.
func (w *world) release(tn *tenant, hold string) {
	w.t.Helper()
	pods := w.runnerPods(tn)
	var running []string
	for _, p := range pods {
		if p.Phase == "Running" && !p.Deleting {
			running = append(running, p.Name)
		}
	}
	if len(running) != 1 {
		w.t.Fatalf("%s has %d running runner Pods (%v), want the one holding its run", tn.slug, len(running), pods)
	}
	w.x.run(w.ctx, nil, false, "kubectl", "-n", w.ns, "exec", running[0], "-c", "runner", "--", "touch", "/tmp/"+hold)
}

// ── the cluster's view ─────────────────────────────────────────────────────

// runnerPod is a runner Pod as the suite reads it.
type runnerPod struct {
	Name     string
	Pool     string
	Node     string
	Phase    string
	Deleting bool
}

// runnerPods lists the runner Pods of tn's ExecutorPool.
func (w *world) runnerPods(tn *tenant) []runnerPod {
	w.t.Helper()
	pods, err := w.listRunnerPods("cloop.dev/executor-pool=" + tn.object)
	if err != nil {
		w.t.Fatal(err)
	}
	return pods
}

// listRunnerPods lists runner Pods matching selector, beside the managed-by
// label every runner carries.
func (w *world) listRunnerPods(selector string) ([]runnerPod, error) {
	sel := "app.kubernetes.io/managed-by=cloop-executor-controller,app.kubernetes.io/name=cloop-runner"
	if selector != "" {
		sel += "," + selector
	}
	out, err := w.x.may(w.ctx, "-n", w.ns, "get", "pods", "-l", sel, "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("list runner Pods: %v: %s", err, out)
	}
	return decodeRunnerPods(out)
}

// decodeRunnerPods reads `kubectl get pods -o json`.
func decodeRunnerPods(out string) ([]runnerPod, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				Labels            map[string]string `json:"labels"`
				DeletionTimestamp string            `json:"deletionTimestamp"`
			} `json:"metadata"`
			Spec struct {
				NodeName string `json:"nodeName"`
			} `json:"spec"`
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, fmt.Errorf("decode runner Pods: %v", err)
	}
	var pods []runnerPod
	for _, it := range list.Items {
		pods = append(pods, runnerPod{Name: it.Metadata.Name, Pool: it.Metadata.Labels["cloop.dev/executor-pool"],
			Node: it.Spec.NodeName, Phase: it.Status.Phase, Deleting: it.Metadata.DeletionTimestamp != ""})
	}
	return pods, nil
}

// ── billing, budgets and costs, as the hub reports them ───────────────────

// billingAccount is GET /api/customers/{id}/billing/account's account.
type billingAccount struct {
	Provider           string    `json:"provider"`
	ProviderCustomerID string    `json:"provider_customer_id"`
	State              string    `json:"state"`
	Status             string    `json:"status"`
	ReportFrom         time.Time `json:"report_from"`
	LinkError          string    `json:"link_error"`
}

func (w *world) account(tn *tenant) *billingAccount {
	w.t.Helper()
	var v struct {
		Account *billingAccount `json:"account"`
	}
	w.api.must("GET", "/api/customers/"+tn.id+"/billing/account", nil, &v)
	return v.Account
}

// budgetStatus is the part of GET /api/customers/{id}/budget the phases read.
type budgetStatus struct {
	Status struct {
		Spend   map[string]float64 `json:"spend"`
		Billing struct {
			Status string `json:"status"`
			Source string `json:"source"`
		} `json:"billing"`
		Hold *struct {
			Code    string   `json:"code"`
			Reasons []string `json:"reasons"`
			Detail  string   `json:"detail"`
		} `json:"hold"`
	} `json:"status"`
}

func (w *world) budget(tn *tenant) budgetStatus {
	w.t.Helper()
	var b budgetStatus
	w.api.must("GET", "/api/customers/"+tn.id+"/budget", nil, &b)
	return b
}

// heldFor is the code of tn's hold, "" when it is not held.
func (w *world) heldFor(tn *tenant) string {
	w.t.Helper()
	if h := w.budget(tn).Status.Hold; h != nil {
		return h.Code
	}
	return ""
}

// journalRow is one row of the billing journal.
type journalRow struct {
	Key            string    `json:"key"`
	CustomerID     string    `json:"customer_id"`
	Kind           string    `json:"kind"`
	Subject        string    `json:"subject"`
	PeriodStart    time.Time `json:"period_start"`
	PeriodEnd      time.Time `json:"period_end"`
	Revision       int       `json:"revision"`
	Quantity       float64   `json:"quantity"`
	Currency       string    `json:"currency"`
	State          string    `json:"state"`
	Attempts       int       `json:"attempts"`
	UncertainSince time.Time `json:"uncertain_since"`
	ProviderRef    string    `json:"provider_ref"`
	LastError      string    `json:"last_error"`
}

// journal is tn's billing journal, every row.
func (w *world) journal(tn *tenant) []journalRow {
	w.t.Helper()
	var v struct {
		Rows []journalRow `json:"rows"`
	}
	w.api.must("GET", "/api/billing/journal?limit=1000&customer="+tn.id, nil, &v)
	sort.Slice(v.Rows, func(i, j int) bool { return v.Rows[i].Key < v.Rows[j].Key })
	return v.Rows
}

// usage is tn's ledger over [from, to): quantity and amount per kind, as
// `cloop usage report` reports it.
type kindUsage struct {
	Quantity  float64
	AmountUSD float64
}

func (w *world) usage(tn *tenant, from, to time.Time) map[string]kindUsage {
	w.t.Helper()
	var rep struct {
		Customers []struct {
			CustomerID string `json:"customer_id"`
			Usage      []struct {
				Kind      string  `json:"kind"`
				Quantity  float64 `json:"quantity"`
				AmountUSD float64 `json:"amount_usd"`
			} `json:"usage"`
		} `json:"customers"`
	}
	w.cliJSON(&rep, "usage", "report", "--customer", tn.id, "--from", from.UTC().Format(time.RFC3339),
		"--to", to.UTC().Format(time.RFC3339), "--json")
	out := map[string]kindUsage{}
	for _, c := range rep.Customers {
		if c.CustomerID != tn.id {
			continue
		}
		for _, u := range c.Usage {
			k := out[u.Kind]
			k.Quantity += u.Quantity
			k.AmountUSD += u.AmountUSD
			out[u.Kind] = k
		}
	}
	return out
}

// cloudMoney is an amount in a currency.
type cloudMoney struct {
	Currency string  `json:"currency"`
	Amount   float64 `json:"amount"`
	USD      float64 `json:"usd"`
}

// cloudEstimate is node-hours and their price.
type cloudEstimate struct {
	NodeHours float64 `json:"node_hours"`
	USD       float64 `json:"usd"`
}

// cloudCustomer is one customer's cloud cost, as `cloop cost cloud report`
// reports it.
type cloudCustomer struct {
	CustomerID string        `json:"customer_id"`
	Billed     []cloudMoney  `json:"billed"`
	Markup     []cloudMoney  `json:"markup"`
	Estimated  cloudEstimate `json:"estimated"`
	Replaced   cloudEstimate `json:"replaced_estimate"`
	Days       []struct {
		Day       time.Time     `json:"day"`
		Status    string        `json:"status"`
		Billed    []cloudMoney  `json:"billed"`
		Markup    []cloudMoney  `json:"markup"`
		Estimated cloudEstimate `json:"estimated"`
	} `json:"days"`
}

// cloudReport is `cloop cost cloud report` from from to to.
type cloudReport struct {
	Customers []cloudCustomer `json:"customers"`
	Overhead  *struct {
		Billed []cloudMoney `json:"billed"`
	} `json:"overhead"`
}

func (w *world) cloudReport(from, to time.Time) cloudReport {
	w.t.Helper()
	var rep cloudReport
	w.cliJSON(&rep, "cost", "cloud", "report", "--port", strconv.Itoa(w.hubPort), "--from", from.Format("2006-01-02"),
		"--to", to.Format("2006-01-02"), "--json")
	return rep
}

func (r cloudReport) of(tn *tenant) cloudCustomer {
	for _, c := range r.Customers {
		if c.CustomerID == tn.id {
			return c
		}
	}
	return cloudCustomer{CustomerID: tn.id}
}

// usd is the USD amounts of ms, summed.
func usd(ms []cloudMoney) float64 {
	var sum float64
	for _, m := range ms {
		if strings.EqualFold(m.Currency, "usd") {
			sum += m.Amount
		}
	}
	return sum
}

// billingNode is a dedicated node as the hub records it.
type billingNode struct {
	PoolID       string    `json:"pool_id"`
	NodeName     string    `json:"node_name"`
	NodeUID      string    `json:"node_uid"`
	ResourceID   string    `json:"resource_id"`
	Provisioner  string    `json:"provisioner"`
	NodePool     string    `json:"node_pool"`
	VMSize       string    `json:"vm_size"`
	Region       string    `json:"region"`
	CreatedAt    time.Time `json:"created_at"`
	DeletedAt    time.Time `json:"deleted_at"`
	Live         bool      `json:"live"`
	Hours        float64   `json:"hours"`
	EstimatedUSD float64   `json:"estimated_usd"`
	ReplacedUSD  float64   `json:"replaced_usd"`
}

// hubNodes are tn's dedicated nodes this month, gone ones too, as the hub
// recorded them.
func (w *world) hubNodes(tn *tenant) []billingNode {
	w.t.Helper()
	var v struct {
		Nodes []billingNode `json:"nodes"`
	}
	w.cliJSON(&v, "customer", "nodes", tn.slug, "--all", "--json", "--port", strconv.Itoa(w.hubPort))
	return v.Nodes
}

// tenantList is the customers, in a fixed order.
func (w *world) tenantList() []*tenant { return []*tenant{w.acme, w.globex} }

// auditEvents are the hub's audit rows of event type typ, newest first, each
// as the API renders it.
func (w *world) auditEvents(typ string) []string {
	w.t.Helper()
	var v struct {
		Events []json.RawMessage `json:"events"`
	}
	w.api.must("GET", "/api/audit?limit=500&event_type="+typ, nil, &v)
	out := make([]string, 0, len(v.Events))
	for _, e := range v.Events {
		out = append(out, string(e))
	}
	return out
}

// auditCount is how many of the hub's audit rows of type typ hold every
// needle.
func (w *world) auditCount(typ string, needles ...string) int {
	w.t.Helper()
	n := 0
	for _, e := range w.auditEvents(typ) {
		ok := true
		for _, needle := range needles {
			ok = ok && strings.Contains(e, needle)
		}
		if ok {
			n++
		}
	}
	return n
}
