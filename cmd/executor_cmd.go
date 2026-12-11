package cmd

// executor_cmd.go is the operator's view of the execution backends: which
// ones exist, whether they actually work, and what to fix when they do not.
//
// `cloop executor test` is the important one. Configuring a container
// executor touches a container runtime, an image, a bind mount, a UID
// mapping, cgroup delegation and (on some hosts) SELinux — and when any of
// them is wrong the symptom is identical: a run that produces no output and
// dies instantly. The test command turns that into a checklist plus a real
// workload, so the operator learns which layer is broken before wiring a
// project to it.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/container"
	"github.com/blechschmidt/cloop/pkg/executor/kubernetes"
	"github.com/blechschmidt/cloop/pkg/executor/reconcile"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/orchestrator"
	"github.com/blechschmidt/cloop/pkg/pausereason"
)

var executorCmd = &cobra.Command{
	Use:   "executor",
	Short: "Inspect and test the execution backends that run cloop workloads",
	Long: `Execution backends ("executors") decide where a cloop workload actually
runs: as a child process on this host, in a container sandbox, or on a
remote agent.

Projects are pinned to an executor; a project bound to an executor that is
not available fails rather than silently falling back to host execution.`,
}

var executorListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the registered execution backends and what they isolate",
	RunE: func(cmd *cobra.Command, args []string) error {
		header := color.New(color.FgCyan, color.Bold)
		dim := color.New(color.Faint)

		executors := executor.List()
		if len(executors) == 0 {
			fmt.Println("No executors are registered.")
			return nil
		}

		defaultID := executor.DefaultRegistry.DefaultID()
		header.Printf("%-20s %-14s %-12s %-8s %s\n", "ID", "KIND", "ISOLATION", "EGRESS", "NOTES")
		for _, ex := range executors {
			caps := ex.Capabilities()
			egress := "no"
			if caps.NetworkEgress {
				egress = "yes"
			}
			notes := make([]string, 0, 3)
			if ex.ID() == defaultID {
				notes = append(notes, "default")
			}
			if c, ok := ex.(*container.Executor); ok {
				rt := c.Runtime().String()
				// "podman via kata-qemu" — the CLI alone does not say whether
				// the sandbox is a container or a VM, and that is the single
				// most consequential thing about this executor.
				if ocirt := c.OCIRuntime(); ocirt != "" {
					rt += " via " + ocirt
				}
				notes = append(notes, rt, c.Image())
			}
			if caps.Virtualized {
				notes = append(notes, "hypervisor-backed")
			}
			if caps.Isolation == executor.IsolationNone {
				notes = append(notes, "no isolation")
			}
			fmt.Printf("%-20s %-14s %-12s %-8s %s\n",
				ex.ID(), ex.Kind(), caps.Isolation, egress, strings.Join(notes, ", "))
		}
		// Not "`cloop executor bind`": that command has never existed, and this
		// line sent anyone who tried it to a usage dump listing every
		// subcommand except the one it had just named.
		dim.Println("\nBind a project to one of these in the Executors panel of the Web UI.")
		if inventory, _ := cmd.Flags().GetBool("inventory"); inventory {
			return printFleetInventory(header, dim)
		}
		return nil
	},
}

var executorTestCmd = &cobra.Command{
	Use:   "test <executor-id>",
	Short: "Preflight an executor and run `cloop version` inside it",
	Long: `Verify that an executor can actually run a workload.

Two phases:

  1. Preflight — checks the environment the executor depends on (runtime
     binary, daemon reachability, image presence, workspace permissions,
     SELinux labelling, network posture) and prints each finding with the
     command that fixes it.

  2. Smoke test — runs ` + "`cloop version`" + ` inside the sandbox and prints what
     it returned. For the container executor, the control plane's own binary
     is bind-mounted read-only into the sandbox, so the test is meaningful
     even against an image that does not yet ship cloop.

Exit codes:
  0  the executor ran the workload successfully
  1  the smoke test failed
  2  preflight found a fatal problem, so the smoke test was not attempted`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		id := args[0]
		workdir, _ := cmd.Flags().GetString("workdir")
		skipPreflight, _ := cmd.Flags().GetBool("skip-preflight")

		header := color.New(color.FgCyan, color.Bold)
		pass := color.New(color.FgGreen, color.Bold)
		warn := color.New(color.FgYellow, color.Bold)
		fail := color.New(color.FgRed, color.Bold)
		dim := color.New(color.Faint)

		ex, err := executor.Get(id)
		if err != nil {
			fail.Printf("No executor %q is registered.\n\n", id)
			dim.Println("Registered executors:")
			for _, e := range executor.List() {
				dim.Printf("  %s (%s)\n", e.ID(), e.Kind())
			}
			dim.Println("\nA container executor is registered only when executors.container.enabled")
			dim.Println("is true in .cloop/config.yaml. See `cloop config set executors.container.enabled true`.")
			return err
		}

		header.Printf("cloop executor test — %s (%s)\n\n", ex.ID(), ex.Kind())

		ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
		defer cancel()

		// --- phase 1: preflight ---------------------------------------
		cex, isContainer := ex.(*container.Executor)
		kex, isKubernetes := ex.(*kubernetes.Executor)
		rex, isRemote := ex.(*remote.Executor)
		switch {
		case skipPreflight:
			dim.Printf("Skipping preflight.\n\n")

		case isContainer:
			report := cex.Preflight(ctx, workdir)
			printPreflight(header, pass, warn, fail, dim, toFindings(report.Findings))
			if !report.OK() {
				fail.Println("Preflight failed; not attempting to run a workload.")
				dim.Println("Re-run with --skip-preflight to try anyway.")
				return errExit{code: 2, err: report.Err()}
			}

		case isKubernetes:
			report := kex.Preflight(ctx)
			printPreflight(header, pass, warn, fail, dim, toKubeFindings(report.Findings))
			if !report.OK() {
				fail.Println("Preflight failed; not attempting to run a workload.")
				dim.Println("Re-run with --skip-preflight to try anyway.")
				return errExit{code: 2, err: report.Err()}
			}
			dim.Printf("  server:    %s\n", report.Server)
			dim.Printf("  namespace: %s\n", report.Namespace)
			dim.Printf("  image:     %s\n\n", report.Image)

		case isRemote:
			report := rex.Preflight()
			printPreflight(header, pass, warn, fail, dim, toRemoteFindings(report.Findings))
			if !report.OK() {
				fail.Println("Preflight failed; not attempting to run a workload.")
				dim.Println("Re-run with --skip-preflight to try anyway.")
				return errExit{code: 2, err: report.Err()}
			}

		default:
			dim.Printf("This executor has no preflight; running the smoke test directly.\n\n")
		}

		// --- phase 2: smoke test --------------------------------------
		header.Println("Smoke test")
		started := time.Now()

		if isContainer {
			result, err := cex.SmokeTest(ctx, workdir)
			printSmokeOutput(result.Output)
			if err != nil {
				fail.Printf("\nFAILED after %s\n", result.Duration.Round(time.Millisecond))
				return err
			}
			pass.Printf("\nOK — the sandbox ran the workload in %s\n", result.Duration.Round(time.Millisecond))
			dim.Printf("  image:     %s\n", result.Image)
			dim.Printf("  runtime:   %s\n", result.Runtime)
			// Name the low-level runtime the workload actually ran under. The
			// line above is the engine (docker, podman), which is the same
			// whether the sandbox was a gVisor Sentry, a Kata VM, or plain
			// runc — so without this an operator cannot tell a successful run
			// from a silent fall back to the default, and the isolation they
			// configured is precisely what they cannot confirm.
			if result.OCIRuntime != "" {
				dim.Printf("  oci:       %s\n", result.OCIRuntime)
			}
			dim.Printf("  container: %s\n", result.ContainerName)
			if result.MountedBinary != "" {
				dim.Printf("  binary:    %s (bind-mounted read-only at %s)\n",
					result.MountedBinary, container.ContainerCloopPath)
			}
			return nil
		}

		// Generic path for non-container drivers: run the same workload
		// through the shared interface.
		self, err := os.Executable()
		if err != nil {
			self = "cloop"
		}
		if workdir == "" {
			workdir, _ = os.Getwd()
		}
		if isKubernetes {
			// A Pod has no host filesystem and no bind-mounted binary, so
			// the harness image is what supplies cloop. Naming the absolute
			// path of *this* binary would resolve inside the container to
			// something that almost certainly is not there.
			self = "cloop"
			dim.Printf("Running `cloop version` inside a Pod. The harness image must contain the\n")
			dim.Printf("cloop binary on PATH; there is no host binary to bind-mount.\n\n")
		}
		res, runErr := executor.Run(ctx, ex, executor.Spec{
			WorkDir: workdir,
			Argv:    []string{self, "version"},
			Labels:  map[string]string{"component": "smoke-test", "task_id": "smoke"},
		})
		printSmokeOutput(strings.TrimSpace(string(res.Output)))
		if runErr != nil {
			fail.Printf("\nFAILED after %s\n", time.Since(started).Round(time.Millisecond))
			return runErr
		}
		pass.Printf("\nOK — the executor ran the workload in %s\n", time.Since(started).Round(time.Millisecond))
		return nil
	},
}

var executorReapCmd = &cobra.Command{
	Use:   "reap <executor-id>",
	Short: "Remove sandbox containers or Pods left behind by earlier runs",
	Long: `Remove workloads this control plane created but no longer tracks — the
residue of a control plane that was killed mid-run.

Both backends remove terminated workloads immediately, and running ones once
they are older than the executor's orphan_grace_period_seconds (default 10
minutes) — executors.container.orphan_grace_period_seconds for containers,
executors.kubernetes.orphan_grace_period_seconds for Pods.

The grace period is what makes reaping a running workload safe. A container or
Pod that appeared moments ago may belong to a control plane that is starting
right now, or to this one between dispatching a workload and recording it, and
neither is an orphan. Anything older than the grace period has outlived both
windows.

A running orphan is the case that matters: it keeps consuming CPU — a node's
and a ResourceQuota slot, or the hub host's — with nobody reading its output.

Since Task 20191 a hub reaps on its own at startup, so this command is for
cleaning up after a hub that is not running, or for a runtime shared with one
that never will be.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		ex, err := executor.Get(args[0])
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
		defer cancel()

		var (
			removed []string
			noun    string
		)
		switch typed := ex.(type) {
		case *container.Executor:
			noun = "container"
			removed, err = typed.ReapOrphans(ctx)
		case *kubernetes.Executor:
			noun = "Pod"
			removed, err = typed.ReconcileOrphans(ctx)
		default:
			return fmt.Errorf("executor %q is a %s executor; reaping applies to container and kubernetes executors",
				ex.ID(), ex.Kind())
		}
		if err != nil {
			return err
		}
		if len(removed) == 0 {
			fmt.Printf("No orphaned %ss found.\n", noun)
			return nil
		}
		for _, name := range removed {
			fmt.Printf("removed %s\n", name)
		}
		color.New(color.FgGreen).Printf("\nReaped %d orphaned %s(s).\n", len(removed), noun)
		return nil
	},
}

// preflightFinding is the driver-independent shape `cloop executor test`
// renders. The two drivers keep their own Finding types — each is part of
// that package's public API — and this is the narrow seam between them, so
// adding a third driver means adding a converter, not a third print loop.
type preflightFinding struct {
	Name    string
	Level   string
	Message string
	Fix     string
}

func toFindings(in []container.Finding) []preflightFinding {
	out := make([]preflightFinding, 0, len(in))
	for _, f := range in {
		out = append(out, preflightFinding{Name: f.Name, Level: f.Level, Message: f.Message, Fix: f.Fix})
	}
	return out
}

func toRemoteFindings(in []remote.Finding) []preflightFinding {
	out := make([]preflightFinding, 0, len(in))
	for _, f := range in {
		out = append(out, preflightFinding{Name: f.Name, Level: f.Level, Message: f.Message, Fix: f.Fix})
	}
	return out
}

func toKubeFindings(in []kubernetes.Finding) []preflightFinding {
	out := make([]preflightFinding, 0, len(in))
	for _, f := range in {
		out = append(out, preflightFinding{Name: f.Name, Level: f.Level, Message: f.Message, Fix: f.Fix})
	}
	return out
}

// printPreflight renders a report as a checklist. Both drivers use the same
// level vocabulary ("ok"/"warn"/"fail"), which is what lets one function
// print either.
func printPreflight(header, pass, warn, fail, dim *color.Color, findings []preflightFinding) {
	header.Println("Preflight")
	for _, f := range findings {
		switch f.Level {
		case container.LevelOK:
			pass.Printf("  ok   ")
		case container.LevelWarn:
			warn.Printf("  warn ")
		default:
			fail.Printf("  FAIL ")
		}
		fmt.Printf("%-12s %s\n", f.Name, f.Message)
		if f.Fix != "" {
			dim.Printf("       %-12s fix: %s\n", "", f.Fix)
		}
	}
	fmt.Println()
}

// printSmokeOutput renders the workload's output indented, so it is visually
// distinct from cloop's own reporting.
func printSmokeOutput(out string) {
	dim := color.New(color.Faint)
	if strings.TrimSpace(out) == "" {
		dim.Println("  (no output)")
		return
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		dim.Printf("  | %s\n", line)
	}
}

// errExit carries a specific process exit code.
type errExit struct {
	code int
	err  error
}

func (e errExit) Error() string { return e.err.Error() }
func (e errExit) Unwrap() error { return e.err }

// exitCodeFor maps an error returned by any command onto a process exit
// code, so `cloop executor test` can distinguish "preflight found a problem"
// (2) from "the workload failed" (1). Everything else keeps the historical
// exit code of 1.
func exitCodeFor(err error) int {
	if err == nil {
		return 0
	}
	var ee errExit
	if errors.As(err, &ee) {
		return ee.code
	}
	// A run that stopped because the project database refused its writes
	// says so in its exit status too: when the database took not even the
	// run's own account of why it stopped, the status is what the hub reads.
	if errors.Is(err, orchestrator.ErrStateNotPersisted) {
		return pausereason.ExitStateNotPersisted
	}
	return 1
}

// reconcileExecutors brings up every executor the project config enables,
// through the same code path `cloop ui` and `cloop serve` use (Task 20170).
//
// It replaces two near-duplicate registration functions that lived here and
// were reachable only from the CLI. Sharing one implementation is the point:
// the previous split meant a hub started as a long-running server registered
// a different set of executors than the CLI did in the same directory, and
// only the CLI half ever ran preflight.
//
// A configured-but-unbuildable executor is a warning rather than a fatal
// error: cloop has many subcommands that never execute a workload, and
// failing every one of them because a container runtime is missing would be
// disproportionate. The failure surfaces where it matters — the diagnostic
// is recorded, `cloop executor test` reports it, /readyz refuses under strict
// mode, and executor.Resolve fails closed for any project bound to the
// missing ID rather than downgrading it to host execution.
//
// Preflight is skipped here. It costs a container-runtime round trip and a
// Kubernetes API call, which is the right price for a server that will
// dispatch workloads for hours and the wrong one for `cloop status`. The
// server entry points call reconcile.Bootstrap instead, which registers
// synchronously and preflights in the background.
func reconcileExecutors(dir string, cfg *config.Config, sweepOrphans bool) {
	if cfg == nil {
		return
	}
	reconcile.FromConfig(context.Background(), dir, cfg, reconcile.Options{
		SkipPreflight:    true,
		ReconcileOrphans: sweepOrphans,
		// Only problems: every cloop subcommand runs this, and a line
		// reading "executor container: ready" before the output of
		// `cloop status` would be noise on every invocation.
		QuietWhenHealthy: true,
		Logf: func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "warning: "+format+"\n", args...)
		},
	})
}

// The identity the Kubernetes executor authenticates with now lives in
// reconcile.BrokerCredentials, so the CLI and the two server entry points
// cannot disagree about it. It reads the broker out of the directory being
// reconciled rather than out of os.Getwd(), which is the bug that made a hub
// started with an explicit workdir look at the wrong state database.

// hostsControlPlane reports whether a command constructs a cloop server that
// runs its own executor reconciliation.
//
// Those commands must not be reconciled from the CLI's cwd first: whichever
// pass registers an executor ID owns it, and the server's pass — which reads
// the directory the server was actually given — would silently reuse the cwd
// one instead. Today the two directories happen to agree, which is precisely
// why this needs stating rather than leaving to luck.
func hostsControlPlane(cmdName string) bool {
	switch cmdName {
	case "ui", "serve":
		return true
	}
	return false
}

// recoversItsDatabase reports whether cmd exists to put the working
// directory's state database back — `cloop db restore`, and `cloop hub key
// escrow import` ahead of it (Task 20410). Reconciliation opens that database,
// and in a directory that has none yet creates it, so on a replacement host a
// restore found an empty database where there was none and asked for --force
// to replace it. A command recovering the database must not be the one that
// makes it up.
func recoversItsDatabase(cmd *cobra.Command) bool {
	return cmd == dbRestoreCmd || cmd == hubKeyEscrowImportCmd
}

// talksOnlyToAHub reports whether a command is a client of a remote hub and
// nothing else (Task 20412): `cloop login`, `logout`, `whoami`, the `cloop
// remote` and `cloop knowledge` families, `cloop executor move` and `cloop
// project readers` read the credential file and make HTTP calls, so reconciling
// executors against — and creating a state.db in — whatever directory the
// developer happened to run them from would be work for nobody, and a
// database left behind in it.
func talksOnlyToAHub(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		switch c {
		case loginCmd, logoutCmd, whoamiCmd, remoteCmd, knowledgeCmd, executorMoveCmd, projectReadersCmd,
			// Task 20542: proxy-only credentials and a project's bindings,
			// stored and changed through the hub's routes.
			projectEgressCmd, secretAddCmd,
			// A sandbox's ProxyCommand talks to the egress proxy alone, once per
			// SSH connection, and must not stop to open a database first.
			egressConnectCmd:
			return true
		}
	}
	return false
}

// wantsPodReconcile reports whether a command is long-running enough to be
// worth paying the startup orphan sweep for. These are the entry points a
// control plane actually restarts as; everything else is a short CLI call
// that would only add latency and API traffic.
func wantsPodReconcile(cmdName string) bool {
	switch cmdName {
	case "ui", "serve", "daemon", "run", "agent":
		return true
	}
	return false
}

func init() {
	executorTestCmd.Flags().String("workdir", "",
		"project directory to bind-mount and preflight (default: a temporary directory)")
	executorTestCmd.Flags().Bool("skip-preflight", false,
		"run the workload even if preflight reports a fatal problem")

	executorListCmd.Flags().Bool("inventory", false,
		"also show each enrolled device's hardware and build, and the tasks quarantined as suspected node killers")
	executorCmd.AddCommand(executorListCmd)
	executorCmd.AddCommand(executorTestCmd)
	executorCmd.AddCommand(executorReapCmd)
	rootCmd.AddCommand(executorCmd)
}
