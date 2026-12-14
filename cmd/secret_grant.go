// Scoped secret grants (Task 20159).
//
// The legacy `cloop secret set/get/list/delete/export` subcommands in
// secret.go still manage the flat .cloop/secrets.enc store. These add the
// broker on top: kinded secrets, subject-scoped grants with enforced
// constraints, and TTLs.
//
// The two coexist deliberately during the transition. `cloop secret migrate`
// imports the flat store into the broker as unscoped env secrets, and until
// an operator runs it — and tightens the resulting grants — nothing about
// the old behaviour changes.

package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/executorstore"
	"github.com/blechschmidt/cloop/pkg/secretbroker"
	"github.com/blechschmidt/cloop/pkg/secretstore"
	"github.com/blechschmidt/cloop/pkg/state"
	"github.com/blechschmidt/cloop/pkg/statedb"
	"github.com/blechschmidt/cloop/pkg/ui"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var (
	grantToFlag         string
	grantReposFlag      []string
	grantDevicesFlag    []string
	grantInterfacesFlag []string
	grantPermsFlag      []string
	grantBranchesFlag   []string
	grantNamespacesFlag []string
	grantContextsFlag   []string
	grantVerbsFlag      []string
	grantHostsFlag      []string
	grantRegistriesFlag []string
	grantEnvKeysFlag    []string
	grantWritableFlag   bool
	grantTTLFlag        string
	grantScopeFlag      string

	grantsSubjectFlag string
	grantsSecretFlag  string
	grantsAllFlag     bool

	mintKindFlag       string
	mintFileFlag       string
	mintValueFlag      string
	mintGitHubHostFlag string
)

// openBroker builds a broker over the current project's state database,
// wired to the hash-chained audit log.
//
// The returned close function must be called. It closes the database, not
// the broker: leases hold no persistent resources, by design.
func openBroker() (*secretbroker.Broker, func(), error) {
	return openBrokerObserved(nil)
}

// openBrokerDB is openBrokerObserved returning the control-plane database
// too, for a command that also writes to the hub bus.
func openBrokerDB(observe secretbroker.Auditor) (*secretbroker.Broker, *statedb.DB, func(), error) {
	workDir, err := os.Getwd()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("secret: resolve working directory: %w", err)
	}
	db, err := statedb.Open(state.DBPath(workDir))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("secret: open state database: %w", err)
	}
	broker, err := brokerOver(db, observe)
	if err != nil {
		_ = db.Close()
		return nil, nil, nil, err
	}
	return broker, db, func() { _ = db.Close() }, nil
}

// openBrokerObserved is openBroker with an extra auditor that sees every event
// before it is recorded — how `secret lease` shows the reasons a grant was not
// delivered, which otherwise reach only the audit trail.
func openBrokerObserved(observe secretbroker.Auditor) (*secretbroker.Broker, func(), error) {
	workDir, err := os.Getwd()
	if err != nil {
		return nil, nil, fmt.Errorf("secret: resolve working directory: %w", err)
	}
	db, err := statedb.Open(state.DBPath(workDir))
	if err != nil {
		return nil, nil, fmt.Errorf("secret: open state database: %w", err)
	}
	broker, err := brokerOver(db, observe)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return broker, func() { _ = db.Close() }, nil
}

// brokerOver builds the CLI's broker over db.
func brokerOver(db *statedb.DB, observe secretbroker.Auditor) (*secretbroker.Broker, error) {
	store, err := secretstore.New(db)
	if err != nil {
		return nil, err
	}
	var auditor secretbroker.Auditor = secretstore.NewAuditor(db)
	if observe != nil {
		recorder := auditor
		auditor = secretbroker.AuditorFunc(func(ev secretbroker.Event) {
			observe.Audit(ev)
			recorder.Audit(ev)
		})
	}
	return secretbroker.New(store, secretbroker.WithAuditor(auditor))
}

// currentActor identifies who ran the command, for the audit trail. cloop
// has no CLI-side identity yet, so the OS user is the best available answer
// and is better than a constant "cli".
func currentActor() string {
	if u := os.Getenv("USER"); u != "" {
		return "cli:" + u
	}
	if u := os.Getenv("USERNAME"); u != "" {
		return "cli:" + u
	}
	return "cli"
}

var secretMintCmd = &cobra.Command{
	Use:   "mint <name>",
	Short: "Store a kinded secret in the broker",
	Long: `Seal a credential into the broker with a kind that determines how it is
constrained and delivered.

Kinds: github_pat, github_app, kubeconfig, registry, env, egress_proxy,
local_repo, host_device, host_interface, egress_credential, openrouter_api_key

An egress_credential is a JSON document naming an authentication scheme (see
docs/guides/secrets.md). It is never granted: the hub's egress proxy presents
it for the projects it is bound to, and no sandbox receives it.

An openrouter_api_key is one OpenRouter key (sk-or-v1-…). Granted to a project,
it is spent by the hub's model relay for the project's sandboxed runs, which
never receive it; on a hub with single sign-on a personal one counts only for
its owner's runs and for the runs of people they share it with, through grants
those people make themselves:

  cloop secret mint my-openrouter --kind openrouter_api_key --file key.txt
  cloop secret grant my-openrouter --to project:/srv/app --ttl 720h

The payload comes from --value, from --file, or from stdin. Prefer --file or
stdin: a --value argument is visible in the process table and in shell history.
local_repo and host_device are the exceptions: their payloads are references to
things on a host rather than credentials, so --value and --file are natural.

  cloop secret mint deploy-pat --kind github_pat --file token.txt
  cloop secret mint prod-kube  --kind kubeconfig --file ~/.kube/config
  cloop secret mint dev-src    --kind local_repo --value /home/dev/src
  cloop secret mint bench-hw   --kind host_device --file bench-hw.txt
  cat token | cloop secret mint ci-pat --kind github_pat

A github_pat is a github.com token. One issued by a GitHub Enterprise Server
names its host, which is sealed with it and is the only host it is ever
presented to:

  cloop secret mint ghes-pat --kind github_pat --github-host ghes.example.com --file token.txt

A host_device inventory is one 'name=/dev/path[:/dev/target][:mode]' per line,
where mode is r, rw (the default) or rwm. Grants then select from it by name:

  cloop secret grant bench-hw --to project:/srv/fw --devices serial0 --ttl 8h

A host_interface inventory is one 'name=ifname[,target=][,address=][,gateway=]
[,mtu=]' per line. Grants then select from it by name:

  cloop secret mint  bench-net --kind host_interface --file bench-net.txt
  cloop secret grant bench-net --to project:/srv/fw --interfaces dut --ttl 8h

Honouring one moves the interface out of the executor's namespace for the life
of the run, so the host cannot use it meanwhile.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		kind, err := secretbroker.ParseKind(mintKindFlag)
		if err != nil {
			return err
		}
		payload, err := readMintPayload(cmd)
		if err != nil {
			return err
		}
		if host := strings.TrimSpace(mintGitHubHostFlag); host != "" {
			if kind != secretbroker.KindGitHubPAT {
				return fmt.Errorf("secret: --github-host applies to a github_pat; a github_app names its host " +
					"in its payload's base_url")
			}
			// Sealed with the token, where nothing that can edit a row can
			// move it (Task 20423).
			doc, err := secretbroker.GitHubPATPayload(string(payload), host)
			for i := range payload {
				payload[i] = 0
			}
			if err != nil {
				return err
			}
			payload = doc
		}
		if err := validateMintPayload(kind, payload); err != nil {
			return err
		}

		broker, closeFn, err := openBroker()
		if err != nil {
			return err
		}
		defer closeFn()

		s, err := broker.Mint(cmd.Context(), secretbroker.MintRequest{
			Name:    args[0],
			Kind:    kind,
			Payload: payload,
			Actor:   currentActor(),
		})
		if err != nil {
			return err
		}
		color.Green("✓ minted %s (%s) as %s", s.Name, s.Kind, s.ID)
		// A certificate close to its end is stored, and said so (Task 20539).
		if end, ok := secretbroker.EgressCredentialNotAfter(s); ok {
			if note := secretbroker.CertificateExpiryNote(end, time.Now()); note != "" {
				color.Yellow("  warning: %s", note)
			}
		}
		if s.Kind.ProxyOnly() {
			color.New(color.Faint).Println("  not bound yet — the egress proxy presents it once it is bound to a project's destinations")
			return nil
		}
		color.New(color.Faint).Println("  no grant yet — nothing can use it until you run 'cloop secret grant'")
		return nil
	},
}

// validateMintPayload checks the payloads whose validity is knowable at mint
// time, so the mistake is caught in front of the person who typed it.
//
// Three of the eight kinds qualify. Two are the ones whose payload is a
// reference to something on a host rather than a credential: a local_repo root
// and a host_device inventory. The third is github_app, whose payload is a
// structured document the hub itself parses — an app ID, an installation ID and
// an RS256 signing key — so "is this well-formed" is answerable here and a
// malformed one can never mint anything. For the rest — a PAT, a kubeconfig, a
// registry login — "is this correct" is a question only the remote side can
// answer, and guessing here would refuse working credentials.
//
// Doing it before Mint rather than inside the broker is deliberate. Mint stores
// bytes and is not the layer that knows what they mean; the delivery rule is,
// and it already validates. What this adds is *when*: without it the refusal
// lands at lease time, which is during someone else's run, in a log they are not
// reading, an hour after the typo. The dashboard has done this since Task 20171
// (see pkg/ui/secrets_api.go); this brings the CLI to parity.
func validateMintPayload(kind secretbroker.Kind, payload []byte) error {
	switch kind {
	case secretbroker.KindLocalRepo:
		_, err := secretbroker.ParseLocalRepoRoot(payload)
		return err
	case secretbroker.KindHostDevice:
		// The one payload that can name something whose exposure would waive
		// the sandbox's isolation outright (/dev/mem), which is why catching it
		// here matters more than for any other kind.
		//
		// Existence is deliberately not checked, by the parser or here: the
		// device may belong to a container executor on another host, so "does
		// this path exist" is a question about the wrong machine. Preflight asks
		// it on the right one.
		_, err := secretbroker.ParseDeviceInventory(payload)
		return err
	case secretbroker.KindHostInterface:
		// Same reasoning as host_device, with a failure mode that is worse
		// than exposure: an inventory naming the host's own uplink would move
		// it into a sandbox and take the executor off the network. The driver
		// refuses that at attach time, where the routing table can be read;
		// this is the check that reaches the operator first.
		_, err := secretbroker.ParseInterfaceInventory(payload)
		return err
	case secretbroker.KindGitHubApp:
		// The kind whose payload is least likely to be right on the first try:
		// JSON assembled by hand out of two numbers from one GitHub page and a
		// PEM file from another. The classic mistake — pasting a PAT under
		// --kind github_app — used to be stored happily, because nothing ever
		// looked at the payload. It now cannot mint anything, so refusing it
		// here is the difference between a typo and a broken run.
		_, err := secretbroker.ParseGitHubApp(payload)
		return err
	}
	return nil
}

// readMintPayload collects the credential from the least-exposed source
// available, preferring a file or stdin over an argv value.
func readMintPayload(cmd *cobra.Command) ([]byte, error) {
	// "-" is the conventional spelling for stdin, and it is what anyone feeding
	// a heredoc in reaches for — a multi-line host_device inventory is the case
	// that invites it. Read literally it becomes a filename, and the run fails
	// with "open -: no such file or directory", which names neither the mistake
	// nor the fix.
	//
	// It takes precedence over --value rather than falling through to it: the
	// flag was passed explicitly, and silently sealing a different payload than
	// the one on stdin is the worst available outcome for a credential.
	stdinRequested := mintFileFlag == "-"
	switch {
	case mintFileFlag != "" && !stdinRequested:
		data, err := os.ReadFile(mintFileFlag)
		if err != nil {
			return nil, fmt.Errorf("secret: read payload file: %w", err)
		}
		return data, nil
	case mintValueFlag != "" && !stdinRequested:
		return []byte(mintValueFlag), nil
	default:
		info, err := os.Stdin.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice != 0 {
			if stdinRequested {
				return nil, fmt.Errorf("secret: --file - reads the payload from stdin, but stdin is a terminal — pipe the credential in, or pass a path")
			}
			return nil, fmt.Errorf("secret: no payload — pass --file, --value, or pipe the credential on stdin")
		}
		data, err := readAllStdin()
		if err != nil {
			return nil, err
		}
		if len(strings.TrimSpace(string(data))) == 0 {
			return nil, fmt.Errorf("secret: stdin payload is empty")
		}
		return data, nil
	}
}

var secretGrantCmd = &cobra.Command{
	Use:   "grant <secret>",
	Short: "Grant a subject scoped, expiring access to a secret",
	Long: `Authorise a project, an executor, or a labelled fleet to use a secret,
under constraints that are enforced at delivery.

  cloop secret grant deploy-pat --to project:/srv/app --repos 'org/*' --ttl 24h
  cloop secret grant prod-kube  --to executor:edge-01 --namespaces team-a --ttl 8h
  cloop secret grant proxy      --to label:region=eu --hosts '*.internal.example.com'
  cloop secret grant dev-src    --to project:/srv/app --repos api,shared-'*'

Constraints are required, not optional: a github grant needs --repos, a
kubeconfig grant needs --namespaces and/or --contexts, an egress_proxy grant
needs --hosts, a registry grant needs --registries, and a local_repo grant
needs --repos. Pass '*' explicitly if you really mean "everything" — there is
no implicit wildcard.

A local_repo grant is read-only unless --writable is given. Its --repos
patterns match repository *directory names* under the granted root, not
owner/repo as they do for github.

A kubeconfig grant is likewise read-only unless --verbs widens it. Omitting
--verbs means get, list and watch; naming any other verb is what authorises a
write. The two side by side:

  cloop secret grant prod-kube --to project:/srv/app --namespaces team-a
  cloop secret grant prod-kube --to project:/srv/app --namespaces team-a --verbs get,list,watch,create,patch

Verbs are the one kubeconfig constraint the delivered credential cannot carry
— a kubeconfig has no field for them, so unlike --namespaces and --contexts
they cannot be enforced by rewriting the document. They are enforced outside
the sandbox by the Kubernetes access monitor, executors.kube_guard. With that
monitor off, the verbs on a grant are recorded and audited but not enforced at
all, and the cluster's own RBAC is the only limit on what the credential does.

A github grant that authorises a push can be limited to certain branches:

  cloop secret grant deploy-app --to project:/srv/app --repos acme/api \
      --permissions contents:write --branches 'cloop/*,feature/**'

"*" matches within one path segment and a trailing "/**" matches any depth, so
the grant above may push cloop/fix-42 and feature/a/b but not main. Only
cloop's git proxy (executors.git_proxy) can enforce this, since git never tells
a credential which branch a push is for. On a hub without one, a github_app
grant with --branches is delivered read-only and a github_pat grant is not
delivered at all — never with an unrestricted push. Where the proxy runs, its
own allowed_refs is the ceiling and --branches narrows within it.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(grantToFlag) == "" {
			return fmt.Errorf("secret: --to is required (e.g. --to project:/srv/app)")
		}
		subject, err := secretbroker.ParseSubject(grantToFlag)
		if err != nil {
			return err
		}
		ttl, err := parseGrantTTL(grantTTLFlag)
		if err != nil {
			return err
		}

		broker, closeFn, err := openBroker()
		if err != nil {
			return err
		}
		defer closeFn()

		g, err := broker.Grant(cmd.Context(), secretbroker.GrantRequest{
			SecretRef: args[0],
			Subject:   subject,
			Scope:     grantScopeFlag,
			TTL:       ttl,
			Constraints: secretbroker.Constraints{
				Repos:       grantReposFlag,
				Devices:     grantDevicesFlag,
				Interfaces:  grantInterfacesFlag,
				Permissions: grantPermsFlag,
				Branches:    grantBranchesFlag,
				Namespaces:  grantNamespacesFlag,
				Contexts:    grantContextsFlag,
				Verbs:       grantVerbsFlag,
				Hosts:       grantHostsFlag,
				Registries:  grantRegistriesFlag,
				EnvKeys:     grantEnvKeysFlag,
				Writable:    grantWritableFlag,
			},
			Actor: currentActor(),
			// The same omission the hub had (Task 20323), with a milder
			// symptom that was still a lie: without a Viewer, a personal
			// secret is invisible, so granting one reported "secret not
			// found" for a credential `cloop secret list` had just printed.
			//
			// PrivilegedViewer confers visibility, never use — Secret.
			// SpendableBy ignores Admin on purpose — so this hands the CLI no
			// authority it lacked. What changes is the refusal: "this secret
			// belongs to alice@corp.example" instead of a denial of its
			// existence, which is the difference between an operator finding
			// the owner and an operator hunting a phantom typo.
			Viewer: secretbroker.PrivilegedViewer(currentActor()),
		})
		if err != nil {
			return err
		}

		color.Green("✓ granted %s to %s", args[0], g.Subject.String())
		fmt.Printf("  grant:       %s\n", g.ID)
		fmt.Printf("  constraints: %s\n", g.Constraints.Summary())
		printLabelReach(g.Subject, "  reaches:     ")
		if g.ExpiresAt.IsZero() {
			color.New(color.FgYellow).Println("  expires:     never")
		} else {
			fmt.Printf("  expires:     %s (in %s)\n",
				g.ExpiresAt.Format(time.RFC3339), time.Until(g.ExpiresAt).Round(time.Minute))
		}
		return nil
	},
}

// parseGrantTTL accepts a Go duration. An empty value means the broker's
// default; "never" is spelled out because an unexpiring grant should look
// deliberate in a shell history.
func parseGrantTTL(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("secret: invalid --ttl %q: %w (try 24h, 90m, 7d as 168h)", s, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("secret: --ttl must be positive, got %s", s)
	}
	return d, nil
}

var secretGrantsCmd = &cobra.Command{
	Use:   "grants",
	Short: "List secret grants",
	Long: `Show grants and their constraints.

By default only active grants are listed. --all includes expired and revoked
ones, which is what you want when answering "who had access to this".`,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		broker, closeFn, err := openBroker()
		if err != nil {
			return err
		}
		defer closeFn()

		filter := secretbroker.GrantFilter{
			SecretRef:  grantsSecretFlag,
			ActiveOnly: !grantsAllFlag,
		}
		if strings.TrimSpace(grantsSubjectFlag) != "" {
			subject, perr := secretbroker.ParseSubject(grantsSubjectFlag)
			if perr != nil {
				return perr
			}
			filter.Subject = subject.String()
		}

		grants, err := broker.ListGrants(filter)
		if err != nil {
			return err
		}
		if len(grants) == 0 {
			color.New(color.Faint).Println("No grants. Use 'cloop secret grant <secret> --to ...' to create one.")
			return nil
		}

		secrets, err := broker.ListSecrets()
		if err != nil {
			return err
		}
		names := make(map[string]string, len(secrets))
		kinds := make(map[string]string, len(secrets))
		for _, s := range secrets {
			names[s.ID] = s.Name
			kinds[s.ID] = string(s.Kind)
		}

		bold := color.New(color.Bold)
		fmt.Printf("%-32s %-18s %-13s %-24s %-10s %s\n",
			bold.Sprint("GRANT"), bold.Sprint("SECRET"), bold.Sprint("KIND"),
			bold.Sprint("SUBJECT"), bold.Sprint("EXPIRES"), bold.Sprint("CONSTRAINTS"))
		fmt.Println(strings.Repeat("─", 124))

		now := time.Now()
		for _, g := range grants {
			name := names[g.SecretID]
			if name == "" {
				name = "(deleted)"
			}
			fmt.Printf("%-32s %-18s %-13s %-24s %-10s %s\n",
				g.ID, truncateCol(name, 18), truncateCol(kinds[g.SecretID], 13),
				truncateCol(g.Subject.String(), 24), grantExpiryLabel(g, now),
				g.Constraints.Summary())
		}
		fmt.Printf("\n%d grant(s)\n", len(grants))
		return nil
	},
}

// grantExpiryLabel renders a grant's lifetime state compactly, colouring
// the states an operator needs to notice.
func grantExpiryLabel(g secretbroker.Grant, now time.Time) string {
	switch {
	case !g.RevokedAt.IsZero():
		return color.New(color.FgRed).Sprint("revoked")
	case g.ExpiresAt.IsZero():
		return color.New(color.FgYellow).Sprint("never")
	case !now.Before(g.ExpiresAt):
		return color.New(color.FgRed).Sprint("expired")
	default:
		return time.Until(g.ExpiresAt).Round(time.Minute).String()
	}
}

func truncateCol(s string, width int) string {
	if len(s) <= width {
		return s
	}
	if width <= 1 {
		return s[:width]
	}
	return s[:width-1] + "…"
}

// secretRevokeWait bounds how long `secret revoke` waits for running hubs to
// say what they took back.
var secretRevokeWait time.Duration

var secretRevokeCmd = &cobra.Command{
	Use:   "revoke <grant-id>",
	Short: "Revoke a grant, and take it back from the workloads holding it",
	Long: `Withdraw a grant. No lease issued from now on carries it, and the running
workloads already holding it give it back now: the hub's own copy, a host
process's lease files, a container's staged files, a Kubernetes Pod's lease
Secret, an edge device's lease directory, and the git proxy and Kubernetes
monitor sessions it fed. A lease that carries other grants keeps them.

This command revokes from outside the hub, so it tells the running hubs on the
hub bus and waits up to --wait for every hub member to say what it took back.
It prints each member's answer, and names any member that did not answer. A
hub started with ui.cluster.exclusive reads no bus: its lease janitor finds
the revocation at its next pass, within a minute.

What no revocation reaches is what is already inside a running sandbox: an
environment variable in a running process, a repository bind-mounted by a
local_repo grant, a device or network interface passed through. A host process
or a device's task keeps its variables until it exits; a container or a
Kubernetes Pod holding the grant in its environment is terminated, because its
runtime keeps a copy only removing the workload destroys. To stop the others
now, revoke their lease with action=kill from the Secrets panel, or stop the
run.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		broker, db, closeFn, err := openBrokerDB(nil)
		if err != nil {
			return err
		}
		defer closeFn()

		rev, revoked, err := broker.RevokeGrant(cmd.Context(), secretbroker.RevokeGrantRequest{
			GrantID: args[0], Actor: currentActor(),
		})
		if err != nil {
			return err
		}
		if !revoked {
			color.Yellow("grant %s was already revoked at %s; it was taken back from the workloads then",
				args[0], rev.At.UTC().Format(time.RFC3339))
			return nil
		}
		color.Green("✓ revoked grant %s (%s)", args[0], rev.SecretName)

		// This process holds no lease and reaches no workload: the running
		// hubs do, and are told (Task 20403).
		rep, aerr := ui.AnnounceGrantRevoked(db, cliOrigin(), ui.GrantRevocationAnnouncement{
			GrantID: rev.GrantID, Actor: rev.Actor,
		}, secretRevokeWait)
		printGrantRevocationReport(rep, aerr, secretRevokeWait)
		return nil
	},
}

// printGrantRevocationReport says, member by member, what the running hubs
// did about a revocation this process announced — and, as plainly, what is
// not known.
func printGrantRevocationReport(rep ui.GrantRevocationReport, err error, wait time.Duration) {
	faint := color.New(color.Faint)
	if err != nil {
		color.Yellow("  the running hubs could not be told: %v", err)
		faint.Println("  A hub's lease janitor finds the revocation at its next pass, within a minute, and takes the")
		faint.Println("  grant back then; until it does, a workload already holding it keeps it.")
		return
	}
	if rep.NoHub {
		faint.Println("  No hub is serving this control plane, so no workload holds a lease to take back.")
		return
	}
	for _, m := range rep.Answered {
		where := m.Member
		if m.Hostname != "" {
			where += " on " + m.Hostname
		}
		switch {
		case m.Leases == 0 && m.KeptLeases == 0:
			fmt.Printf("  hub member %s: no lease there carried the grant\n", where)
		case m.Leases == 0:
			fmt.Printf("  hub member %s: %d lease(s) carry a grant it superseded and stand on its successor\n",
				where, m.KeptLeases)
		default:
			fmt.Printf("  hub member %s: taken back from %d lease(s) — %s\n", where, m.Leases, m.State)
			for _, h := range m.Holders {
				fmt.Printf("    %s\n", h)
			}
		}
	}
	for _, id := range rep.Silent {
		color.Yellow("  hub member %s did not answer within %s: it may still be taking the grant back, and its lease "+
			"janitor finds the revocation at its next pass if it missed this announcement", id, wait)
	}
	if rep.Exclusive != "" {
		color.Yellow("  hub %s %s", rep.Exclusive, rep.ExclusiveDetail)
	}
}

var secretMigrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Import .cloop/secrets.enc entries into the broker",
	Long: `Copy every entry from the legacy flat secret store into the broker as an
unscoped 'env' secret with a matching wildcard grant.

The import preserves existing reach exactly — the entries were already
delivered to every workload, and narrowing them here would break running
projects at a moment nobody chose. Tighten them afterwards, one grant at a
time, with 'cloop secret revoke' and a new 'cloop secret grant'.

Safe to re-run: entries already present are skipped.`,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		workDir, err := os.Getwd()
		if err != nil {
			return err
		}
		broker, closeFn, err := openBroker()
		if err != nil {
			return err
		}
		defer closeFn()

		res, err := secretbroker.ImportLegacySecrets(cmd.Context(), broker, workDir, currentActor())
		if err != nil {
			return err
		}
		if len(res.Imported) == 0 && len(res.Skipped) == 0 {
			color.New(color.Faint).Println("Nothing to import — no legacy secrets found in .cloop/secrets.enc")
			return nil
		}
		if len(res.Imported) > 0 {
			color.Green("✓ imported %d secret(s): %s", len(res.Imported), strings.Join(res.Imported, ", "))
			color.New(color.FgYellow).Println("  these are unscoped (subject 'any', no expiry) — review with 'cloop secret grants'")
		}
		if len(res.Skipped) > 0 {
			color.New(color.Faint).Printf("  skipped %d already-imported: %s\n", len(res.Skipped), strings.Join(res.Skipped, ", "))
		}
		return nil
	},
}

var secretLeaseCmd = &cobra.Command{
	Use:   "lease",
	Short: "Show what an executor would receive for a project",
	Long: `Dry-run a lease: report which grants match a subject and what would be
delivered, without materialising any credential.

This is the "why is my token not arriving" command. It prints allowlists and
denial reasons, never payloads.

  cloop secret lease --executor edge-01 --project /srv/app`,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		executorID, _ := cmd.Flags().GetString("executor")
		projectID, _ := cmd.Flags().GetString("project")
		if strings.TrimSpace(projectID) == "" {
			projectID, _ = os.Getwd()
		}

		// Every grant aimed at this subject that the broker refused, with its
		// reason. A lease leaves them out, and "no grants match" is the wrong
		// answer for a grant that matched and was withheld — a branch-restricted
		// PAT on a hub with no git proxy, an expired grant, a mint GitHub
		// refused.
		var denied []secretbroker.Event
		broker, db, closeFn, err := openBrokerDB(secretbroker.AuditorFunc(func(ev secretbroker.Event) {
			if ev.Action == secretbroker.ActionLease && ev.Decision == secretbroker.DecisionDeny && ev.GrantID != "" {
				denied = append(denied, ev)
			}
		}))
		if err != nil {
			return err
		}
		defer closeFn()

		// As a dispatch asks: the executor as the hub records it, so a grant
		// issued to a label selector its labels match is in the dry run too
		// (Task 20432).
		wd, _ := os.Getwd()
		rec, err := secretbroker.LookupExecutor(cliExecutorRecords(db, wd), executorID)
		if err != nil {
			return err
		}
		if rec.HasLabels() {
			color.New(color.Faint).Printf("executor %s carries %s (from its %s)\n", rec.ID, rec.LabelString(), rec.Source)
		}
		lease, err := broker.LeaseFor(cmd.Context(),
			secretbroker.NewRequester(rec, secretbroker.RequestScope{ProjectID: projectID}), "")
		if err != nil {
			return err
		}
		// The lease is never materialised, so nothing to wipe; drop the
		// server-side record so this dry run cannot be renewed.
		defer broker.Release(lease.ID)

		for _, ev := range denied {
			color.New(color.FgYellow).Printf("✗ %s (%s) not delivered\n", ev.SecretName, ev.GrantID)
			fmt.Printf("    reason:      %s\n", ev.Reason)
		}
		if lease.Empty() {
			if len(denied) == 0 {
				color.New(color.Faint).Printf("No grants match executor=%q project=%q\n", executorID, projectID)
			}
			return nil
		}
		color.Green("%d material(s), lease expires %s", len(lease.Materials), lease.ExpiresAt.Format(time.RFC3339))
		for _, m := range lease.Materials {
			fmt.Printf("\n  %s (%s)\n", m.SecretName, m.Kind)
			fmt.Printf("    grant:       %s\n", m.GrantID)
			fmt.Printf("    constraints: %s\n", m.Constraints.Summary())
			fmt.Printf("    delivers:    %s\n", m.Summary)
			if names := materialEnvNames(m); names != "" {
				fmt.Printf("    env:         %s\n", names)
			}
			if files := materialFileNames(m); files != "" {
				fmt.Printf("    files:       %s\n", files)
			}
		}
		return printRenderedLease(lease)
	},
}

// printRenderedLease says what the workload is actually handed when that is
// not the sum of the materials above: several GitHub grants install their
// helpers through one gitconfig (Task 20349), and several kubeconfig grants are
// merged into one kubeconfig with a context each (Task 20413). Names only. A
// lease that cannot be rendered is reported, since its dispatch would fail the
// same way.
func printRenderedLease(lease *secretbroker.Lease) error {
	d, err := lease.Deliver(secretbroker.SandboxLeaseDir(lease.ID))
	if err != nil {
		color.New(color.FgYellow).Printf("\n✗ the lease cannot be rendered for a workload: %v\n", err)
		return nil
	}
	defer d.Close()
	var each, rendered []string
	for _, m := range lease.Materials {
		for _, f := range m.Files {
			each = append(each, f.Name)
		}
	}
	for _, f := range d.Files() {
		rendered = append(rendered, f.Name)
	}
	if strings.Join(sortedStrings(each), ",") == strings.Join(sortedStrings(rendered), ",") {
		return nil
	}
	env := make([]string, 0, len(d.Env()))
	for _, kv := range d.Env() {
		if k, _, ok := strings.Cut(kv, "="); ok {
			env = append(env, k)
		}
	}
	fmt.Printf("\n  delivered as one directory\n")
	fmt.Printf("    files:       %s\n", strings.Join(sortedStrings(rendered), ", "))
	fmt.Printf("    env:         %s\n", strings.Join(sortedStrings(env), ", "))
	return nil
}

// materialEnvNames lists the variable *names* a material would set. Values
// are credentials and are never printed.
func materialEnvNames(m secretbroker.Material) string {
	names := make([]string, 0, len(m.Env))
	for k := range m.Env {
		names = append(names, k)
	}
	return strings.Join(sortedStrings(names), ", ")
}

func materialFileNames(m secretbroker.Material) string {
	names := make([]string, 0, len(m.Files))
	for _, f := range m.Files {
		names = append(names, f.Name)
	}
	return strings.Join(sortedStrings(names), ", ")
}

func init() {
	secretMintCmd.Flags().StringVar(&mintKindFlag, "kind", "env",
		"secret kind: github_pat, github_app, kubeconfig, registry, env, egress_proxy, "+
			"local_repo, host_device, host_interface, egress_credential, openrouter_api_key")
	secretMintCmd.Flags().StringVar(&mintFileFlag, "file", "", "read the payload from a file (\"-\" for stdin)")
	secretMintCmd.Flags().StringVar(&mintGitHubHostFlag, "github-host", "",
		"for a github_pat issued by a GitHub Enterprise Server: its host (e.g. ghes.example.com); "+
			"the token is presented to that host and no other")
	secretMintCmd.Flags().StringVar(&mintValueFlag, "value", "",
		"payload as a literal (visible in the process table — prefer --file or stdin)")

	secretGrantCmd.Flags().StringVar(&grantToFlag, "to", "",
		"subject: project:<path>, executor:<id>, label:<k=v,...>, or any")
	secretGrantCmd.Flags().StringSliceVar(&grantReposFlag, "repos", nil,
		"repository allowlist: owner/repo globs for github, directory-name globs for local_repo")
	secretGrantCmd.Flags().StringSliceVar(&grantInterfacesFlag, "interfaces", nil,
		"host_interface allowlist: interface-name globs from the inventory (e.g. dut,can*)")
	secretGrantCmd.Flags().StringSliceVar(&grantDevicesFlag, "devices", nil,
		"host_device allowlist: device-name globs from the inventory (e.g. serial0,gpu*)")
	secretGrantCmd.Flags().BoolVar(&grantWritableFlag, "writable", false,
		"make a local_repo or host_device grant read-write (default read-only)")
	secretGrantCmd.Flags().StringSliceVar(&grantPermsFlag, "permissions", nil,
		"github permission set (e.g. contents:read,pull_requests:write)")
	secretGrantCmd.Flags().StringSliceVar(&grantBranchesFlag, "branches", nil,
		"github: branches a push may target (e.g. 'cloop/*,feature/**'); needs a write permission, "+
			"enforced by the git proxy")
	secretGrantCmd.Flags().StringSliceVar(&grantNamespacesFlag, "namespaces", nil,
		"kubernetes namespace allowlist")
	secretGrantCmd.Flags().StringSliceVar(&grantContextsFlag, "contexts", nil,
		"kubeconfig context allowlist")
	secretGrantCmd.Flags().StringSliceVar(&grantVerbsFlag, "verbs", nil,
		"kubeconfig RBAC verb allowlist (get,list,watch,create,update,patch,delete,deletecollection); "+
			"omit for read-only get,list,watch — enforced only where executors.kube_guard runs")
	secretGrantCmd.Flags().StringSliceVar(&grantHostsFlag, "hosts", nil,
		"egress host allowlist ('*.example.com' matches subdomains only)")
	secretGrantCmd.Flags().StringSliceVar(&grantRegistriesFlag, "registries", nil,
		"container registry allowlist")
	secretGrantCmd.Flags().StringSliceVar(&grantEnvKeysFlag, "env-keys", nil,
		"restrict an env secret to these keys")
	secretGrantCmd.Flags().StringVar(&grantTTLFlag, "ttl", "24h", "grant lifetime (e.g. 24h, 90m)")
	secretGrantCmd.Flags().StringVar(&grantScopeFlag, "scope", "", "operator-facing label for grouping (no authorisation effect)")

	secretGrantsCmd.Flags().StringVar(&grantsSubjectFlag, "subject", "", "only grants for this subject")
	secretGrantsCmd.Flags().StringVar(&grantsSecretFlag, "secret", "", "only grants for this secret (id or name)")
	secretGrantsCmd.Flags().BoolVar(&grantsAllFlag, "all", false, "include expired and revoked grants")

	secretRevokeCmd.Flags().DurationVar(&secretRevokeWait, "wait", 60*time.Second,
		"how long to wait for running hubs to report what they took back")

	secretLeaseCmd.Flags().String("executor", "", "executor id to simulate")
	secretLeaseCmd.Flags().String("project", "", "project path (default: working directory)")

	secretCmd.AddCommand(secretMintCmd)
	secretCmd.AddCommand(secretGrantCmd)
	secretCmd.AddCommand(secretGrantsCmd)
	secretCmd.AddCommand(secretRevokeCmd)
	secretCmd.AddCommand(secretMigrateCmd)
	secretCmd.AddCommand(secretLeaseCmd)
}

// sortedStrings returns a sorted copy.
func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// readAllStdin reads the whole of stdin. Split out so readMintPayload stays
// readable and so a test can exercise the size guard.
func readAllStdin() ([]byte, error) {
	const maxPayload = 1 << 20 // 1 MiB: a kubeconfig is the largest realistic payload
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := os.Stdin.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if len(buf) > maxPayload {
			return nil, fmt.Errorf("secret: payload exceeds %d bytes", maxPayload)
		}
		if err != nil {
			break
		}
	}
	return buf, nil
}

// cliExecutorRecords is the hub's record of its executors as a command run in
// workDir sees it: db's agent credentials and virtual executors, and the
// labels workDir's configuration gives its configured executors (Task 20432).
// A configuration that cannot be read gives them none.
func cliExecutorRecords(db *statedb.DB, workDir string) secretbroker.ExecutorRecords {
	var configured map[string]map[string]string
	if cfg, err := config.Load(workDir); err == nil && cfg != nil {
		configured = cfg.Executors.ConfiguredExecutorLabels()
	}
	return executorstore.Records{DB: db, Configured: func() (map[string]map[string]string, error) {
		return configured, nil
	}}
}

// printLabelReach says which executors a grant to sub reaches now, for a
// label selector (Task 20432): the executors whose recorded labels carry every
// pair it names — or that none does yet, which is why such a grant delivers
// nothing until one is labelled so. Nothing for any other subject.
func printLabelReach(sub secretbroker.Subject, label string) {
	if !sub.LabelSubject() {
		return
	}
	workDir, err := os.Getwd()
	if err != nil {
		return
	}
	db, err := statedb.Open(state.DBPath(workDir))
	if err != nil {
		color.New(color.FgYellow).Printf("%s(could not read the executors to say which this reaches: %v)\n", label, err)
		return
	}
	defer db.Close()
	var configured []executorstore.FleetMember
	if cfg, err := config.Load(workDir); err == nil && cfg != nil {
		for id := range cfg.Executors.ConfiguredExecutorLabels() {
			configured = append(configured, executorstore.FleetMember{ID: id, Name: id, Kind: "configured"})
		}
	}
	members, err := executorstore.Fleet(db, cliExecutorRecords(db, workDir), configured)
	if err != nil {
		color.New(color.FgYellow).Printf("%s(could not read the executors to say which this reaches: %v)\n", label, err)
		return
	}
	reach := executorstore.Reaches(members, sub)
	if len(reach) == 0 {
		color.New(color.FgYellow).Printf("%sno executor yet: it reaches one only when an executor carries %s\n",
			label, strings.TrimPrefix(sub.String(), "label:"))
		return
	}
	names := make([]string, 0, len(reach))
	for _, m := range reach {
		name := m.ID
		if m.Device != "" {
			name += " (on " + m.Device + ")"
		}
		names = append(names, name)
	}
	fmt.Printf("%s%s\n", label, strings.Join(names, ", "))
}
