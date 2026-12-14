package cmd

// executor_agent_cmd.go is the operator surface for remote executors: minting
// enrollment tokens on the control plane, running the agent on a device, and
// revoking either when something leaks.
//
// The design constraint that shapes all three commands is that the device is
// unreachable. Nothing here ever dials a device — enrollment produces a token
// the operator carries to the device, and the device dials back. That is why
// `enroll` prints a copy-pasteable command rather than doing anything itself.

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/atomicfile"
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/executor/agent"
	"github.com/blechschmidt/cloop/pkg/executor/container"
	"github.com/blechschmidt/cloop/pkg/executor/install"
	"github.com/blechschmidt/cloop/pkg/executor/remote"
	"github.com/blechschmidt/cloop/pkg/executorstore"
	"github.com/blechschmidt/cloop/pkg/hostsandbox"
	"github.com/blechschmidt/cloop/pkg/provenance"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/tlsconf"
	"github.com/blechschmidt/cloop/pkg/ui"
	"github.com/blechschmidt/cloop/pkg/version"
)

// openExecutorStore opens the control plane's enrollment storage for the
// current project directory.
//
// Enrollment lives in the control plane's own database rather than any managed
// project's, because an agent is not bound to a project: one device runs work
// for many, and most of them do not exist on it.
func openExecutorStore() (*executorstore.Store, *statedb.DB, error) {
	workdir, err := os.Getwd()
	if err != nil {
		return nil, nil, fmt.Errorf("determine working directory: %w", err)
	}
	db, err := statedb.Open(state.DBPath(workdir))
	if err != nil {
		return nil, nil, fmt.Errorf("open control-plane database: %w", err)
	}
	store, err := executorstore.New(db)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return store, db, nil
}

var executorEnrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Mint a single-use token for enrolling a remote executor agent",
	Long: `Create a single-use, time-limited enrollment token for a remote device.

Remote agents run on machines this control plane cannot dial — edge devices
behind NAT, build boxes on an office network, laptops on hotel wifi. They
enroll by connecting OUTWARD, so this command does not contact anything: it
mints a token and prints the command to run on the device.

The token is single-use and expires (default 15m). It is shown exactly once —
only its hash is stored, so it cannot be recovered afterwards. If it leaks, run
` + "`cloop executor revoke <id>`" + `; if the leak was already redeemed, that
also revokes the credential it produced.

Once redeemed the device receives a long-lived credential, persists it 0600 at
~/.cloop/agent.json, and reconnects with it from then on.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		name, _ := cmd.Flags().GetString("name")
		ttl, _ := cmd.Flags().GetDuration("ttl")
		root, _ := cmd.Flags().GetString("workdir-root")
		server, _ := cmd.Flags().GetString("server")
		pin, _ := cmd.Flags().GetString("pin")
		labelPairs, _ := cmd.Flags().GetStringSlice("label")
		bundleFile, _ := cmd.Flags().GetString("bundle-file")

		labels, err := parseLabelPairs(labelPairs)
		if err != nil {
			return err
		}
		// The limit to ask the device for (Task 20553). It goes into the
		// printed command as flags, and into the bundle for the device to
		// check before it enrolls.
		sandboxPin, err := sandboxPinFromFlags(cmd, false)
		if err != nil {
			return err
		}

		// Fill the server URL and the pin from this hub's own configuration
		// when the operator did not override them. Deriving the pin here is
		// the whole point: an operator who has to run a second command and
		// paste a fingerprint by hand will, sooner or later, not — and an
		// enrollment without a pin is an enrollment that trusts DNS.
		//
		// A certificate that is configured but unreadable is an error, not a
		// silent unpinned enrollment: the device would be handed a bundle that
		// looks complete, and the operator would never learn the pin was
		// dropped.
		server, pin, err = resolveEnrollTransport(server, pin)
		if err != nil {
			return err
		}

		store, db, err := openExecutorStore()
		if err != nil {
			return err
		}
		defer db.Close()

		bundle, rec, err := remote.MintBundle(store, remote.MintOptions{
			Name:        name,
			TTL:         ttl,
			WorkDirRoot: root,
			Labels:      labels,
			Server:      server,
			Pin:         pin,
			Sandbox:     sandboxPin,
		})
		if err != nil {
			return err
		}

		// --bundle-file exists for provisioning, where the device is started
		// by the same automation that mints the token and there is no human to
		// copy a command: a compose one-shot, an Ansible play, a cloud-init
		// script. Scraping the pretty output for the bundle is the alternative
		// and it is a bad one — the format is for people, and a parser of it
		// would break the first time a warning line moved.
		//
		// The file is written 0600 through cloop's atomic-write path, so a
		// single-use credential is never briefly world-readable and a crash
		// mid-write cannot leave a truncated bundle that fails at the device
		// with a decode error instead of at the hub.
		if path := strings.TrimSpace(bundleFile); path != "" {
			encoded, encErr := bundle.Encode()
			if encErr != nil {
				return fmt.Errorf("encode enrollment bundle: %w", encErr)
			}
			if writeErr := atomicfile.Write(path, []byte(encoded+"\n"), 0o600); writeErr != nil {
				return fmt.Errorf("write bundle to %s: %w", path, writeErr)
			}
		}

		header := color.New(color.FgCyan, color.Bold)
		warn := color.New(color.FgYellow, color.Bold)
		dim := color.New(color.Faint)

		header.Printf("Enrollment token for %q\n\n", rec.Name)
		fmt.Printf("  id:      %s\n", rec.ID)
		fmt.Printf("  expires: %s (in %s)\n",
			rec.ExpiresAt.Format(time.RFC3339), time.Until(rec.ExpiresAt).Round(time.Second))
		if rec.WorkDirRoot != "" {
			fmt.Printf("  root:    %s\n", rec.WorkDirRoot)
		}
		if bundle.Pin != "" {
			fmt.Printf("  pin:     %s\n", bundle.Pin)
		}
		if bundle.Sandbox != nil {
			fmt.Printf("  payloads: only %s, a limit the device enforces itself; the command below sets it "+
				"and the device refuses to enroll without it\n", bundle.Sandbox.Where())
		}
		fmt.Println()

		warn.Println("This token is shown once and cannot be recovered. Run on the device:")
		display := bundle
		if strings.TrimSpace(display.Server) == "" {
			display.Server = displayServer("")
		}
		fmt.Printf("\n  %s\n\n", display.Command())

		if bundle.Pin == "" {
			warn.Println("No certificate pin: this hub has no ui.tls certificate configured.")
			dim.Println("  The device will verify the hub against the system trust store only, and will")
			dim.Println("  refuse plaintext ws:// to a non-loopback host. Run `cloop hub tls-init` (dev)")
			dim.Println("  or point ui.tls at a real certificate to pin enrollments.")
			fmt.Println()
		}
		dim.Printf("Revoke with: cloop executor revoke %s\n", rec.ID)
		return nil
	},
}

// resolveEnrollTransport fills an unset --server / --pin from this control
// plane's own config: ui.external_url for the URL, and the SPKI of
// ui.tls.cert_file for the pin.
//
// Both stay best-effort. `cloop executor enroll` must keep working on a hub
// with no config file — printing a placeholder command the operator edits is a
// worse outcome than an error only in the sense that it is a smaller one.
func resolveEnrollTransport(server, pin string) (string, string, error) {
	if strings.TrimSpace(server) != "" && strings.TrimSpace(pin) != "" {
		return server, pin, nil
	}
	workdir, err := os.Getwd()
	if err != nil {
		return server, pin, nil
	}
	cfg, err := config.Load(workdir)
	if err != nil || cfg == nil {
		// Best-effort: `cloop executor enroll` must keep working on a hub with
		// no config file, where it prints a placeholder command the operator
		// completes by hand.
		return server, pin, nil
	}
	if strings.TrimSpace(server) == "" {
		if ext := strings.TrimSpace(cfg.UI.ExternalURL); ext != "" {
			server = wsEndpointFor(ext)
		}
	}
	if strings.TrimSpace(pin) == "" {
		if cert := strings.TrimSpace(cfg.UI.TLS.CertFile); cert != "" {
			p, pinErr := tlsconf.PinFromCertFile(cert)
			if pinErr != nil {
				return "", "", fmt.Errorf(
					"could not derive the pin from ui.tls.cert_file (%s): %w\n"+
						"Fix the certificate, or pass --pin explicitly to enroll without it",
					cert, pinErr)
			}
			pin = p
		}
	}
	return server, pin, nil
}

// wsEndpointFor turns a hub's external URL into the agent connect URL,
// mapping https→wss and http→ws so the operator configures one value and
// both the browser and the device get a working address from it.
func wsEndpointFor(external string) string {
	u, err := url.Parse(strings.TrimSpace(external))
	if err != nil || u.Host == "" {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		u.Scheme = "wss"
	default:
		u.Scheme = "ws"
	}
	u.Path = executorConnectPath
	u.RawQuery, u.Fragment = "", ""
	return u.String()
}

// executorConnectPath mirrors pkg/ui's constant. It is repeated rather than
// exported because cmd importing pkg/ui for one string would drag the whole
// dashboard into every command's link graph.
const executorConnectPath = "/api/executors/connect"

// displayServer renders the --server value for the printed command, falling
// back to an obvious placeholder so a copied command fails loudly at the
// device rather than silently connecting somewhere unintended.
func displayServer(server string) string {
	if s := strings.TrimSpace(server); s != "" {
		return s
	}
	return "wss://YOUR-CONTROL-PLANE/api/executors/connect"
}

var executorAgentCmd = &cobra.Command{
	Use:   "agent",
	Short: "Run this machine as a remote executor for a cloop control plane",
	Long: `Run the cloop executor agent on this device.

The agent dials OUT to the control plane and holds one multiplexed WebSocket
open, so the device works behind NAT with no inbound firewall rule, no port
forwarding, and no VPN. Work arrives over that connection; output streams back
over it.

First run needs an enrollment token:

    cloop executor agent --server wss://host/api/executors/connect --token <tok>

The token is redeemed for a long-lived credential saved 0600 at
~/.cloop/agent.json. After that, plain ` + "`cloop executor agent`" + ` is enough — the
server URL and identity come from the saved credential.

Every workload is confined beneath --workdir-root (default ~/.cloop/work). A
workdir that escapes that root is refused, so a compromised control plane
cannot make this device read or write arbitrary paths.

The agent reconnects indefinitely with capped exponential backoff and resumes
log streaming where the control plane left off. It exits only when interrupted
or when the control plane revokes its credential.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		server, _ := cmd.Flags().GetString("server")
		token, _ := cmd.Flags().GetString("token")
		credPath, _ := cmd.Flags().GetString("credential")
		root, _ := cmd.Flags().GetString("workdir-root")
		maxConc, _ := cmd.Flags().GetInt("max-concurrent")
		labelPairs, _ := cmd.Flags().GetStringSlice("label")
		pin, _ := cmd.Flags().GetString("pin")
		caFile, _ := cmd.Flags().GetString("ca-file")
		insecure, _ := cmd.Flags().GetBool("insecure-transport")
		bundleStr, _ := cmd.Flags().GetString("bundle")
		tokenFile, _ := cmd.Flags().GetString("token-file")
		ephemeral, _ := cmd.Flags().GetBool("ephemeral")
		workspaceRoot, _ := cmd.Flags().GetString("workspace-root")
		homeRoot, _ := cmd.Flags().GetString("home-root")
		secretDir, _ := cmd.Flags().GetString("secret-dir")
		cacheDir, _ := cmd.Flags().GetString("cache-dir")
		gitCacheDir, _ := cmd.Flags().GetString("git-cache-dir")
		holds, _ := cmd.Flags().GetString("holds")
		termLog, _ := cmd.Flags().GetString("termination-log")
		retireGrace, _ := cmd.Flags().GetDuration("retire-grace")
		if !ephemeral && (cmd.Flags().Changed("termination-log") || cmd.Flags().Changed("retire-grace")) {
			return errors.New("--termination-log and --retire-grace apply to --ephemeral runners only")
		}
		if ephemeral && !cmd.Flags().Changed("termination-log") {
			// Kubernetes mounts this file into every container; elsewhere the
			// runner writes no termination log unless it is asked to.
			if _, err := os.Stat(agent.DefaultTerminationLog); err == nil {
				termLog = agent.DefaultTerminationLog
			}
		}

		// Where this device lets payloads run (Task 20553): the flags, or
		// the installer's drop-in by way of the environment. Read before the
		// bundle, whose requested limit is checked against it.
		sandboxPin, err := sandboxPinFromFlags(cmd, true)
		if err != nil {
			return err
		}
		// The limit the enrollment asks for, from whichever bundle supplies
		// the token. Only checked while redeeming (agent.Config).
		var enrollmentSandbox *executor.SandboxPin

		// A bundle carries server, token and pin together, which is the
		// point: those three have to agree, and three separately-pasted
		// flags are three chances for them not to. Explicit flags still win,
		// so an operator can override one field without unpacking the blob.
		if strings.TrimSpace(bundleStr) != "" {
			b, err := remote.DecodeBundle(bundleStr)
			if err != nil {
				return err
			}
			applyBundleDefaults(b, &server, &token, &pin, &root)
			enrollmentSandbox = b.Sandbox
		}

		// --token-file is how an installed service receives its enrollment
		// material: the file is 0600 and the unit carries only its path, so
		// the token never appears in ExecStart, in `ps`, or in the shell
		// history of whoever provisioned the device.
		//
		// A missing file is not an error here — see loadEnrollmentFile. The
		// unit passes --token-file on every start, but the token behind it is
		// spent and deleted after the first, so whether this device can still
		// authenticate is a question about its credential. agent.New answers
		// it, and refuses only when there is neither.
		b, warning, _, err := loadEnrollmentFile(tokenFile)
		if err != nil {
			return err
		}
		if ephemeral && warning != "" && groupReadableOnly(tokenFile) {
			// A Kubernetes Secret volume is group-readable by the Pod's
			// fsGroup, which is the runner's own: nobody else is in the
			// container to read it (Task 20483).
			warning = ""
		}
		if warning != "" {
			color.New(color.FgYellow, color.Bold).Fprintf(os.Stderr, "warning: %s\n", warning)
		}
		applyBundleDefaults(b, &server, &token, &pin, &root)
		if enrollmentSandbox == nil {
			enrollmentSandbox = b.Sandbox
		}

		labels, err := parseLabelPairs(labelPairs)
		if err != nil {
			return err
		}

		// The update channel is the unit's channel drop-in, by way of the
		// environment (Task 20376): root's decision on this device, which
		// nothing the hub sends can change. An unreadable value is the stable
		// channel and a warning, not a refusal to start.
		channel, chErr := provenance.ParseChannel(os.Getenv(install.ChannelEnv))
		if chErr != nil {
			color.New(color.FgYellow, color.Bold).Fprintf(os.Stderr,
				"warning: %v; following the stable channel\n", chErr)
		}

		// What the agent restores on its host payloads when its unit gave it
		// up for rootless podman (Task 20554): asked for by the podman
		// drop-in, by way of the environment like the channel, or by the
		// agent itself when systemd started it without no_new_privs, as a
		// unit relaxed by hand for an engine does.
		restrictPayloads := agentRestrictsPayloads()
		// A rootless podman's sandboxes get their cgroups in the one the
		// unit delegated to the agent, laid out by the driver the first
		// time one starts; no other process's cgroup is rearranged.
		container.UseDelegatedCgroup()

		dim := color.New(color.Faint)
		a, err := agent.New(agent.Config{
			Channel:           channel,
			SandboxPin:        sandboxPin,
			EnrollmentSandbox: enrollmentSandbox,
			RestrictPayloads:  restrictPayloads,
			Server:            server,
			Token:             token,
			TokenFile:         strings.TrimSpace(tokenFile),
			Ephemeral:         ephemeral,
			TerminationLog:    termLog,
			RetireGrace:       retireGrace,
			CredentialPath:    credPath,
			WorkDirRoot:       root,
			WorkspaceRoot:     workspaceRoot,
			HomeRoot:          homeRoot,
			SecretDir:         secretDir,
			CacheDir:          cacheDir,
			GitCacheDir:       gitCacheDir,
			Holds:             holds,
			MaxConcurrent:     maxConc,
			Labels:            labels,
			Pin:               pin,
			RootCAFile:        caFile,
			InsecureTransport: insecure,
			HostProbes:        true,
			Logf: func(format string, args ...any) {
				dim.Fprintf(os.Stderr, "[agent] "+format+"\n", args...)
			},
		})
		if err != nil {
			return err
		}

		header := color.New(color.FgCyan, color.Bold)
		header.Printf("cloop executor agent\n")
		fmt.Printf("  root:    %s\n", a.WorkDirRoot())
		fmt.Printf("  link:    %s\n", a.TransportSummary())
		caps := a.Capabilities()
		fmt.Printf("  host:    %s/%s, %d CPU", caps.OS, caps.Arch, caps.CPUs)
		if caps.MemoryMB > 0 {
			fmt.Printf(", %d MB RAM", caps.MemoryMB)
		}
		fmt.Println()
		if len(caps.ContainerRuntimes) > 0 {
			fmt.Printf("  runtimes: %s\n", strings.Join(caps.ContainerRuntimes, ", "))
		}
		// An engine on PATH that this agent cannot drive, and why: the
		// journal is where the operator who can fix it looks (Task 20554).
		for _, engine := range sortedEngineIssues(caps.ContainerRuntimeIssues) {
			fmt.Printf("  %s: unavailable: %s\n", engine, caps.ContainerRuntimeIssues[engine])
		}
		if restrictPayloads {
			if err := hostsandbox.Available(); err != nil {
				fmt.Printf("  host payloads: refused: the agent keeps them in the host sandbox, its unit having "+
					"given up no_new_privs and user namespaces for rootless podman, and this machine cannot "+
					"give it (%v)\n", err)
			} else {
				fmt.Printf("  host payloads: kept to their project, with no_new_privs and no user namespaces, " +
					"by the agent (its unit gave them up for rootless podman)\n")
			}
		}
		if len(caps.Harnesses) > 0 {
			fmt.Printf("  harnesses: %s\n", strings.Join(caps.Harnesses, ", "))
		}
		// Where payloads run, and who decided: the question an operator
		// lending this machine to a hub most needs answered (Task 20553).
		fmt.Printf("  payloads: %s\n", describeSandboxPinLine(caps.SandboxPin))
		// Whether this device can install a sandbox's firewall, and if not
		// why: the one capability question an operator reads the journal
		// for, and otherwise answered only on the hub's Executors panel.
		switch {
		case caps.PacketFilter:
			fmt.Printf("  firewall: nft(8) — CAP_NET_ADMIN held by the agent, never by its workloads\n")
		case caps.PacketFilterIssue != "":
			fmt.Printf("  firewall: unavailable: %s\n", caps.PacketFilterIssue)
		}
		// Which builds the hub may move this device to, and whether it can.
		switch provenance.Channel(caps.UpdateChannel) {
		case provenance.ChannelEdge:
			fmt.Printf("  updates: edge channel — releases, and signed builds of main\n")
		default:
			fmt.Printf("  updates: stable channel — published releases\n")
		}
		if !caps.RemoteUpgrade && caps.RemoteUpgradeIssue != "" {
			fmt.Printf("  remote upgrade: unavailable: %s\n", caps.RemoteUpgradeIssue)
		}
		fmt.Println()

		// Ctrl-C and SIGTERM end the loop cleanly. Without this the agent's
		// reconnect loop would ignore a terminating signal until the process
		// was killed outright, orphaning any workload mid-write.
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		if err := a.Run(ctx); err != nil {
			// Every enrollment failure that has a known fix now carries it.
			// This used to cover only a revoked credential, which left the two
			// most common ways an enrolment actually fails — an expired token
			// and a replayed one — surfacing as a bare Go error on a device
			// that is frequently in another building. The replay case in
			// particular needs its sentence read: it can mean somebody else
			// redeemed the token first, and the response to that is not
			// "try again".
			if remedy := remote.EnrollmentRemediation(err); remedy != "" {
				return fmt.Errorf("%w\n\n%s", err, remedy)
			}
			return err
		}
		fmt.Println("agent stopped")
		return nil
	},
}

var executorRevokeCmd = &cobra.Command{
	Use:   "revoke <id>",
	Short: "Revoke an enrollment token or an enrolled agent's credential",
	Long: `Revoke a remote executor credential by ID.

The ID may be either an enrollment token ID (from ` + "`cloop executor enroll`" + `) or an
agent ID. Revoking an enrollment token ALSO revokes the agent it produced, if
it was already redeemed — a token that leaked before the real device used it
must not leave the attacker's credential live.

The running hubs are told on the hub bus. The member holding a revoked agent's
connection first takes back every lease the device holds — the device scrubs
its lease files while the link is still up — and then drops the connection
with a "do not reconnect" goodbye; every member drops the agent from its
registry. Each member's answer is printed: which one held the connection,
which leases came back, and which are still pending. A hub that reads no
announcements (ui.cluster.exclusive) drops the agent at its lease janitor's
next pass, within a minute. With no hub serving, the agent is refused when it
next connects, and the leases recorded as issued to it are recorded revoked so
no hub restores their sessions.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		store, db, err := openExecutorStore()
		if err != nil {
			return err
		}
		defer db.Close()

		// The agent a token minted, should the ID be a token's.
		agentID := ""
		if rec, err := store.GetEnrollment(args[0]); err == nil {
			agentID = rec.RedeemedAgentID
		}
		kind, err := remote.Revoke(store, args[0], time.Now())
		if err != nil {
			return err
		}
		ok := color.New(color.FgGreen, color.Bold)
		switch kind {
		case "enrollment+agent":
			ok.Printf("Revoked enrollment token %s and the agent credential it minted (%s).\n", args[0], agentID)
		case "enrollment":
			ok.Printf("Revoked enrollment token %s (it had not been redeemed).\n", args[0])
		default:
			agentID = args[0]
			ok.Printf("Revoked agent credential %s.\n", args[0])
		}
		if agentID == "" {
			return nil
		}
		// The executor.revoke row the dashboard writes for the same act.
		detail := map[string]any{}
		if row, err := db.GetExecutor(agentID); err == nil {
			detail["name"], detail["kind"] = row.Name, string(row.Kind)
		}
		statedb.AuditExecutorLifecycle(db, statedb.ExecutorAuditInput{
			Action: "revoke", ExecutorID: agentID, Actor: operatorActor(), Detail: detail,
		})
		// This process reaches no device: the running hubs do, and are told
		// (Task 20424).
		announceExecutorRevocation(db, agentID, ui.ExecutorOpRevoke, "")
		return nil
	},
}

var executorAgentsCmd = &cobra.Command{
	Use:   "agents",
	Short: "List enrolled remote agents and outstanding enrollment tokens",
	Long: `List enrolled remote agents, the cloop build each is running, and any
outstanding enrollment tokens.

The BUILD column is the version the device reported the last time it connected.
A leading "!" marks a build that materially trails this hub — a different major
or minor release, or one of the two kinds of unknown:

  unreported   the device has never reported a version (a very old build)
  legacy       the device reported the placeholder that agents sent before
               they knew their own version

Pass --inventory for each device's hardware and installed harnesses, which is
what placement matches on.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		store, db, err := openExecutorStore()
		if err != nil {
			return err
		}
		defer db.Close()

		header := color.New(color.FgCyan, color.Bold)
		dim := color.New(color.Faint)
		warn := color.New(color.FgYellow, color.Bold)
		showInventory, _ := cmd.Flags().GetBool("inventory")

		agents, err := store.ListAgents()
		if err != nil {
			return err
		}

		// Inventory lives on the executors table, keyed by the same ID. Indexed
		// rather than queried per agent so a large fleet costs one read, and
		// tolerant of a missing row: a credential can exist without an
		// executors row (an agent enrolled but never connected), and that agent
		// must still be listed.
		inventory := map[string]statedb.ExecutorInventory{}
		// And each device's place on main, from the advertisement stored with
		// its row (Task 20380): its installer refuses any build earlier.
		sequences := map[string]int{}
		if rows, lErr := db.ListExecutors(); lErr == nil {
			for _, r := range rows {
				inventory[r.ID] = r.Inventory
				sequences[r.ID] = remote.StoredBuildSequence(r.Capabilities)
			}
		} else {
			dim.Printf("  note: could not read device inventory: %v\n", lErr)
		}

		hub := Version()
		skewed := 0

		header.Println("Enrolled agents")
		if len(agents) == 0 {
			dim.Println("  none — mint a token with `cloop executor enroll --name <name>`")
		} else {
			fmt.Printf("  %-20s %-16s %-10s %-20s %s\n",
				"AGENT ID", "NAME", "STATE", "BUILD", "LAST SEEN")
			for _, a := range agents {
				st := "active"
				if a.Revoked() {
					st = "revoked"
				}
				last := "never"
				if !a.LastSeen.IsZero() {
					last = a.LastSeen.Format(time.RFC3339)
				}
				inv := inventory[a.AgentID]
				build := agentBuildCell(inv.AgentVersion)
				skew, _ := version.ClassifyBuilds(version.BuildRef{Version: hub, Sequence: executor.HubSequence()},
					version.BuildRef{Version: inv.AgentVersion, Sequence: sequences[a.AgentID]})
				// A revoked agent's build is not actionable — nobody is going
				// to upgrade a device that has been cut off — so it is shown
				// without being counted or flagged.
				if skew.Material() && !a.Revoked() {
					skewed++
					build = "!" + build
				}
				fmt.Printf("  %-20s %-16s %-10s %-20s %s\n", a.AgentID, a.Name, st, build, last)

				if showInventory {
					printAgentInventory(dim, inv, sequences[a.AgentID])
				}
			}
		}

		if len(agents) > 0 {
			fmt.Println()
			dim.Printf("  hub build: %s\n", hub)
			if skewed > 0 {
				// The remedy depends on this build: a release can hand its
				// devices that release, an unreleased build cannot (Task
				// 20371). The helper says which, and the command it names is
				// ui.AgentUpgradeCommand.
				warn.Printf("  %d of %d agents materially trail this hub.\n", skewed, len(agents))
				dim.Printf("  %s\n", executor.AgentUpgradeAdvice())
			}
		}

		tokens, err := store.ListEnrollments()
		if err != nil {
			return err
		}
		outstanding := make([]remote.EnrollmentRecord, 0, len(tokens))
		now := time.Now()
		for _, t := range tokens {
			// Only unusable-by-nobody tokens are worth showing: a redeemed,
			// revoked, or expired token is not something the operator can act
			// on, and listing them all buries the one that matters.
			if !t.Redeemed() && !t.Revoked() && !t.Expired(now) {
				outstanding = append(outstanding, t)
			}
		}
		fmt.Println()
		header.Println("Outstanding enrollment tokens")
		if len(outstanding) == 0 {
			dim.Println("  none")
			return nil
		}
		fmt.Printf("  %-20s %-16s %s\n", "TOKEN ID", "NAME", "EXPIRES IN")
		for _, t := range outstanding {
			fmt.Printf("  %-20s %-16s %s\n", t.ID, t.Name, time.Until(t.ExpiresAt).Round(time.Second))
		}
		return nil
	},
}

// agentBuildCell renders a reported build for the BUILD column.
//
// The two kinds of unknown are named rather than both rendered blank, because
// they call for different actions: a device that reported nothing predates
// version reporting entirely, while one reporting the placeholder is definitely
// running a build older than build-version reporting and is the first thing to
// upgrade. A blank cell would say neither.
func agentBuildCell(v string) string {
	switch v {
	case "":
		return "unreported"
	case version.LegacyAgentVersion:
		return "legacy"
	default:
		return v
	}
}

// printAgentInventory prints one device's hardware and harnesses beneath its
// row, for --inventory.
//
// Only fields the device actually reported are printed. A zero CPU count means
// the agent could not detect it, and rendering "0 cores" would report a fault
// that does not exist.
func printAgentInventory(dim *color.Color, inv statedb.ExecutorInventory, sequence int) {
	if !inv.Known() {
		dim.Printf("      (no inventory reported — the device has not connected since " +
			"this hub learned to record it)\n")
		return
	}
	if sequence > 0 {
		dim.Printf("      sequence:  %d on main (its installer refuses any earlier build)\n", sequence)
	}
	if inv.OS != "" || inv.Arch != "" {
		platform := strings.TrimPrefix(inv.OS+"/"+inv.Arch, "/")
		dim.Printf("      platform:  %s\n", strings.TrimSuffix(platform, "/"))
	}
	if inv.CPUs > 0 || inv.MemoryMB > 0 {
		parts := make([]string, 0, 2)
		if inv.CPUs > 0 {
			parts = append(parts, fmt.Sprintf("%d cores", inv.CPUs))
		}
		if inv.MemoryMB > 0 {
			if inv.MemoryMB < 1024 {
				parts = append(parts, fmt.Sprintf("%d MB", inv.MemoryMB))
			} else {
				parts = append(parts, fmt.Sprintf("%.1f GB", float64(inv.MemoryMB)/1024))
			}
		}
		dim.Printf("      resources: %s\n", strings.Join(parts, ", "))
	}
	if len(inv.Harnesses) > 0 {
		dim.Printf("      harnesses: %s\n", strings.Join(inv.Harnesses, ", "))
	}
	if len(inv.ContainerRuntimes) > 0 {
		dim.Printf("      runtimes:  %s\n", strings.Join(inv.ContainerRuntimes, ", "))
	}
	if inv.WorkDirRoot != "" {
		dim.Printf("      workdir:   %s\n", inv.WorkDirRoot)
	}
}

// applyBundleDefaults fills any of server/token/pin/root the operator did not
// set explicitly from a decoded bundle.
//
// Explicit flags win throughout, so an operator staging a certificate rotation
// can override the pin without re-minting the bundle, and one moving a device
// to a new hub can override the server.
func applyBundleDefaults(b remote.Bundle, server, token, pin, root *string) {
	if strings.TrimSpace(*server) == "" {
		*server = b.Server
	}
	if strings.TrimSpace(*token) == "" {
		*token = b.Token
	}
	if strings.TrimSpace(*pin) == "" {
		*pin = b.Pin
	}
	if strings.TrimSpace(*root) == "" {
		*root = b.WorkDirRoot
	}
}

// loadEnrollmentFile reads enrollment material from path, reporting a file
// that is simply absent as not-present rather than as an error.
//
// That distinction is the whole point. The agent deletes this file the instant
// enrollment succeeds (agent.retireTokenFile), because a redeemed single-use
// token lying around is a credential with no remaining purpose. So on every
// start after the first, the file being gone is the *expected* state, not a
// fault — and the durable credential written beside it is what the device
// authenticates with from then on.
//
// Anything else stays fatal. A file that exists but cannot be read, is empty,
// or does not parse is a provisioning mistake the operator needs told about;
// only ErrNotExist carries the "already enrolled" meaning.
// groupReadableOnly reports whether path is readable by its group but not by
// others: a Secret volume under a Pod's fsGroup.
func groupReadableOnly(path string) bool {
	info, err := os.Stat(strings.TrimSpace(path))
	if err != nil {
		return false
	}
	perm := info.Mode().Perm()
	return perm&0o007 == 0 && perm&0o070 != 0
}

func loadEnrollmentFile(path string) (b remote.Bundle, warning string, present bool, err error) {
	if strings.TrimSpace(path) == "" {
		return remote.Bundle{}, "", false, nil
	}
	b, warning, err = remote.ReadTokenFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return remote.Bundle{}, "", false, nil
		}
		return remote.Bundle{}, warning, false, err
	}
	return b, warning, true, nil
}

// parseLabelPairs converts repeated --label k=v flags into a map.
func parseLabelPairs(pairs []string) (map[string]string, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("invalid --label %q: expected key=value", p)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, nil
}

func init() {
	executorEnrollCmd.Flags().String("name", "", "operator-facing name for the device (required)")
	_ = executorEnrollCmd.MarkFlagRequired("name")
	executorEnrollCmd.Flags().Duration("ttl", remote.DefaultEnrollTTL,
		"how long the token may be redeemed for (max 24h)")
	executorEnrollCmd.Flags().String("workdir-root", "",
		"filesystem root on the device that every workload is confined beneath")
	executorEnrollCmd.Flags().String("server", "",
		"control-plane WebSocket URL to print in the device command")
	executorEnrollCmd.Flags().StringSlice("label", nil,
		"label as key=value (repeatable): what a grant to label:key=value is matched against")
	addSandboxPinFlags(executorEnrollCmd.Flags(),
		"Asks the device for this limit: the printed commands set it, the device refuses to enroll without "+
			"it, and once installed only root on the device can change it")

	executorAgentCmd.Flags().String("server", "",
		"control-plane WebSocket URL (default: from the saved credential)")
	executorAgentCmd.Flags().String("token", "", "enrollment token (first run only)")
	executorAgentCmd.Flags().String("token-file", "",
		"read the enrollment token or bundle from this 0600 file instead of the command line, "+
			"so it never appears in `ps` or in a unit file; the file is deleted once the token is redeemed")
	executorAgentCmd.Flags().String("credential", "",
		"path to the agent credential file (default: ~/.cloop/agent.json)")
	executorAgentCmd.Flags().String("workdir-root", "",
		"confine every workload beneath this directory (default: ~/.cloop/work)")
	executorAgentCmd.Flags().String("workspace-root", "",
		"keep workloads' trees beneath this directory instead of --workdir-root — a volume that outlives the agent, "+
			"where a project's next run fetches instead of cloning; --workdir-root keeps the agent's own scratch")
	executorAgentCmd.Flags().String("home-root", "",
		"put workloads' home directories beneath this directory (memory-backed, ideally) rather than beside their "+
			"trees; required with --ephemeral and a separate --workspace-root, so no login lands on the volume")
	executorAgentCmd.Flags().String("secret-dir", "",
		"write leased credential files beneath this directory first (memory-backed), ahead of the tmpfs the agent "+
			"looks for")
	executorAgentCmd.Flags().String("cache-dir", "",
		"point workloads' package-manager caches (Go, npm, Yarn, pip, uv) at directories beneath this one")
	executorAgentCmd.Flags().String("git-cache-dir", "",
		"keep a git object cache here that a fresh checkout takes its objects from before it fetches")
	executorAgentCmd.Flags().String("holds", "",
		"the tenant whose data this runner's persistent storage holds, as its controller declared it: a start "+
			"naming another project's tenant, or none, is refused (--ephemeral only; set by the controller)")
	_ = executorAgentCmd.Flags().MarkHidden("holds")
	executorAgentCmd.Flags().Int("max-concurrent", 0,
		"maximum simultaneous workloads (default: number of CPUs)")
	executorAgentCmd.Flags().StringSlice("label", nil,
		"label to advertise as key=value (repeatable); the device's own claim, which no grant is matched against — "+
			"set grant labels at enrollment or with Labels on the device's card")
	executorAgentCmd.Flags().String("pin", "",
		"expected control-plane SPKI fingerprint, sha256:<base64> (comma-separate several to stage a key rotation)")
	executorAgentCmd.Flags().String("ca-file", "",
		"PEM bundle to trust in addition to the system store, for a private CA or a `cloop hub tls-init` certificate")
	executorAgentCmd.Flags().Bool("insecure-transport", false,
		"permit plaintext ws:// to a non-loopback host — credentials travel in the clear")
	executorAgentCmd.Flags().String("bundle", "",
		"enrollment bundle from `cloop executor enroll` (supplies --server, --token and --pin together)")
	executorAgentCmd.Flags().Bool("ephemeral", false,
		"run as an executor pool's runner: enroll with a runner token, keep the credential in memory, take one run, "+
			"then exit, wiping what it held and reporting its retirement (what the executor controller starts)")
	executorAgentCmd.Flags().String("termination-log", "",
		"--ephemeral: write the retirement report to this file as the runner exits "+
			"(default: "+agent.DefaultTerminationLog+" when it exists, as in a Kubernetes container)")
	executorAgentCmd.Flags().Duration("retire-grace", agent.DefaultRetireGrace,
		"--ephemeral: how long a runner whose run is over waits for the hub to retire it before it exits on its own")
	addSandboxPinFlags(executorAgentCmd.Flags(),
		"Every start is held to it, whatever the hub asks. Default: "+executor.SandboxPinEnv+
			", which the installer's drop-in sets")

	executorEnrollCmd.Flags().String("bundle-file", "",
		"also write the enrollment bundle to this file (mode 0600), for provisioning that "+
			"starts the device without a human to copy the printed command")
	executorEnrollCmd.Flags().String("pin", "",
		"SPKI pin to record in the bundle (default: derived from ui.tls.cert_file)")

	executorCmd.AddCommand(executorEnrollCmd)
	executorCmd.AddCommand(executorAgentCmd)
	executorCmd.AddCommand(executorRevokeCmd)
	executorAgentsCmd.Flags().Bool("inventory", false,
		"show each device's hardware and installed harnesses")
	executorCmd.AddCommand(executorAgentsCmd)
}

// sortedEngineIssues orders the engines with an issue, for a stable banner.
func sortedEngineIssues(issues map[string]string) []string {
	out := make([]string, 0, len(issues))
	for engine := range issues {
		out = append(out, engine)
	}
	sort.Strings(out)
	return out
}

// agentRestrictsPayloads decides whether the agent restores on its host
// payloads what its unit gave up for rootless podman (Task 20554): when the
// installer's drop-in asks, or when systemd started the agent — a service,
// INVOCATION_ID set — without no_new_privs, which an unprivileged agent's
// unit only ever does for an engine. Not as root, whose payloads no flag
// would hold anyway, nor outside systemd, where nobody promised the flag.
func agentRestrictsPayloads() bool {
	if hostsandbox.RestrictPayloadsRequested(os.Getenv(hostsandbox.RestrictPayloadsEnv)) {
		return true
	}
	if os.Getenv("INVOCATION_ID") == "" || os.Geteuid() == 0 {
		return false
	}
	has, err := hostsandbox.ProcessHasNoNewPrivs()
	return err == nil && !has
}
