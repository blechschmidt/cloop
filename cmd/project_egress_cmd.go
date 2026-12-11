package cmd

// `cloop project egress` (Task 20542): a project's egress proxy configuration,
// and its proxy-only credential bindings, from a terminal.
//
//	cloop project egress show   <project>                       how its runs use the proxy, and what it binds
//	cloop project egress bind   <project> <secret> <url>...      present a credential at these destinations
//	cloop project egress unbind <project> <binding-id>           stop presenting it
//
// A client of the hub, like `cloop project readers`: the dashboard's own routes
// made with this terminal's session, so the hub decides who may see and change
// what — and names a credential only to who may know it.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/blechschmidt/cloop/pkg/hubclient"
)

var (
	pegressHub   string
	pegressToken string
	pegressJSON  bool

	pegressMethods   []string
	pegressWebSocket bool
	pegressCleartext bool
	pegressCommands  bool
	pegressAgent     bool
	pegressX11       bool
	pegressPorts     bool
	pegressBranches  []string
)

// bindingIDPattern is the shape of a binding id the hub issues.
var bindingIDPattern = regexp.MustCompile(`^ibd_[0-9a-f]+$`)

var projectEgressCmd = &cobra.Command{
	Use:   "egress",
	Short: "Show a project's egress proxy configuration, and bind or unbind proxy-only credentials",
	Long: `A project binds proxy-only credentials — stored with ` + "`cloop secret add --egress-only`" + ` —
to destinations, and the hub's egress proxy presents each on the project's
runs' requests there. No run ever receives one.

  show     how the project's runs use the proxy: its endpoint and mode, each
           binding and whether the executor's firewall lets the proxy reach
           each destination, the SSH relay's hosts, the live sessions, and the
           newest credentials presented and refused
  bind     bind a credential to one or more destinations, each a URL:
           https://api.example.com/v1 (that path and below),
           https://*.api.example.com (its subdomains), ssh://git.example.com
  unbind   end a binding, by the id show prints

Anyone who can see a project may show it; a credential is named only to its
owner, to whoever may see the organisation's shared credentials, and to a hub
administrator. Binding your own credential takes secret.own on the project,
and a shared one secret.grant on the hub as well as on the project; binding
asks for a recent sign-in on a hub with single sign-on. Unbinding is the
credential's owner's, or secret.revoke's on the project.

The command talks to the hub: --hub, CLOOP_HUB_URL, the hub ` + "`cloop login`" + `
signed this terminal in to, or else the hub on this machine.`,
	Example: `  cloop project egress show shop
  cloop project egress bind shop vendor-api https://api.vendor.example.com/v1 --methods GET,POST
  cloop project egress bind shop git-deploy ssh://git.example.com --branch 'feature/*'
  cloop project egress unbind shop ibd_3f9c2a7d10b4e865a1b2c3d4`,
}

var projectEgressShowCmd = &cobra.Command{
	Use:   "show <project>",
	Short: "Show how a project's runs use the egress proxy, and the credentials it binds",
	Args:  cobra.ExactArgs(1),
	RunE:  runProjectEgressShow,
}

var projectEgressBindCmd = &cobra.Command{
	Use:   "bind <project> <secret> <destination-url>...",
	Short: "Bind a proxy-only credential to destinations of a project",
	Args:  cobra.MinimumNArgs(3),
	RunE:  runProjectEgressBind,
}

var projectEgressUnbindCmd = &cobra.Command{
	Use:   "unbind <project> <binding-id>",
	Short: "End a proxy-only credential's binding to a project",
	Args:  cobra.ExactArgs(2),
	RunE:  runProjectEgressUnbind,
}

func egressURL(idx int) string { return fmt.Sprintf("/api/projects/%d/egress", idx) }

// egressProjectClient is the hub this command acts on, and the project it
// names.
func egressProjectClient(ctx context.Context, ref string) (*hubclient.Client, hubclient.Project, error) {
	c, err := localOrLoginHubClient(pegressHub, pegressToken)
	if err != nil {
		return nil, hubclient.Project{}, err
	}
	p, err := c.ResolveProject(ctx, ref)
	if err != nil {
		return c, hubclient.Project{}, moveErr(c, err)
	}
	return c, p, nil
}

// egressAnswer is the part of GET /api/projects/{idx}/egress a terminal shows.
type egressAnswer struct {
	Project  string   `json:"project"`
	Path     string   `json:"path"`
	Feature  bool     `json:"feature"`
	Note     string   `json:"note"`
	Mode     string   `json:"mode"`
	ModeNote string   `json:"mode_note"`
	Blockers []string `json:"blockers"`
	Proxy    struct {
		Enabled  bool   `json:"enabled"`
		Running  bool   `json:"running"`
		Endpoint string `json:"endpoint"`
		Presents bool   `json:"presents"`
		Note     string `json:"note"`
	} `json:"proxy"`
	Executor *struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	} `json:"executor"`
	Grant *struct {
		ID      string `json:"id"`
		Summary string `json:"summary"`
	} `json:"grant"`
	CA struct {
		Hosts        []string `json:"hosts"`
		Fingerprints []string `json:"fingerprints"`
	} `json:"ca"`
	Bindings []struct {
		ID           string    `json:"id"`
		SecretName   string    `json:"secret_name"`
		NameHidden   bool      `json:"name_hidden"`
		Scheme       string    `json:"scheme"`
		Owner        string    `json:"owner"`
		Personal     bool      `json:"personal"`
		CreatedAt    time.Time `json:"created_at"`
		CreatedBy    string    `json:"created_by"`
		State        string    `json:"state"`
		StateNote    string    `json:"state_note"`
		ExpiryNote   string    `json:"expiry_note"`
		CanUnbind    bool      `json:"can_unbind"`
		Destinations []struct {
			URL      string   `json:"url"`
			Methods  []string `json:"methods"`
			Flags    []string `json:"flags"`
			Branches []string `json:"branches"`
			Reach    struct {
				OK     bool   `json:"ok"`
				Via    string `json:"via"`
				Detail string `json:"detail"`
			} `json:"reach"`
		} `json:"destinations"`
	} `json:"bindings"`
	SSHRelay []struct {
		Host string `json:"host"`
		Port int    `json:"port"`
		Pin  string `json:"pin"`
	} `json:"ssh_relay"`
	Superset struct {
		Note string `json:"note"`
		Name string `json:"name"`
	} `json:"superset"`
	Sessions []struct {
		ID            string    `json:"id"`
		RunID         string    `json:"run_id"`
		ExecutorID    string    `json:"executor_id"`
		ExpiresAt     time.Time `json:"expires_at"`
		BindingsOnly  bool      `json:"bindings_only"`
		GrantID       string    `json:"grant_id"`
		CAFingerprint string    `json:"ca_fingerprint"`
		BytesUp       int64     `json:"bytes_up"`
		BytesDown     int64     `json:"bytes_down"`
	} `json:"sessions"`
	Activity []struct {
		At          time.Time `json:"at"`
		Kind        string    `json:"kind"`
		Host        string    `json:"host"`
		Port        int       `json:"port"`
		Destination string    `json:"destination"`
		SecretName  string    `json:"secret_name"`
		NameHidden  bool      `json:"name_hidden"`
		Reason      string    `json:"reason"`
		RunID       string    `json:"run_id"`
	} `json:"activity"`
	CanBind bool `json:"can_bind"`
}

func runProjectEgressShow(cmd *cobra.Command, args []string) error {
	ctx := remoteContext(cmd)
	c, p, err := egressProjectClient(ctx, args[0])
	if err != nil {
		return err
	}
	var raw map[string]any
	if pegressJSON {
		if err := c.Do(ctx, http.MethodGet, egressURL(p.Idx), nil, nil, &raw); err != nil {
			return moveErr(c, err)
		}
		return writeJSON(cmd.OutOrStdout(), raw)
	}
	var ans egressAnswer
	if err := c.Do(ctx, http.MethodGet, egressURL(p.Idx), nil, nil, &ans); err != nil {
		return moveErr(c, err)
	}
	writeEgressConfig(cmd.OutOrStdout(), ans)
	return nil
}

// writeEgressConfig prints a project's configuration for a terminal.
func writeEgressConfig(out io.Writer, a egressAnswer) {
	fmt.Fprintf(out, "Egress proxy of %s (%s): %s\n", a.Project, a.Path, strings.ReplaceAll(a.Mode, "_", " "))
	if a.Note != "" {
		fmt.Fprintln(out, a.Note)
	}
	fmt.Fprintln(out, a.ModeNote)
	for _, b := range a.Blockers {
		fmt.Fprintf(out, "  refused: %s\n", b)
	}
	switch {
	case a.Proxy.Running:
		fmt.Fprintf(out, "Proxy:     listening; runs reach it at %s", a.Proxy.Endpoint)
		if !a.Proxy.Presents {
			fmt.Fprintf(out, " (%s)", a.Proxy.Note)
		}
		fmt.Fprintln(out)
	default:
		fmt.Fprintf(out, "Proxy:     %s\n", a.Proxy.Note)
	}
	if a.Executor != nil {
		fmt.Fprintf(out, "Executor:  %s (%s)\n", a.Executor.ID, a.Executor.Kind)
	}
	if a.Grant != nil {
		fmt.Fprintf(out, "Grant:     %s — %s\n", a.Grant.ID, a.Grant.Summary)
	}
	if a.Superset.Note != "" {
		line := a.Superset.Note
		if a.Superset.Name != "" {
			line += " (" + a.Superset.Name + ")"
		}
		fmt.Fprintf(out, "Firewall:  %s\n", line)
	}
	if len(a.CA.Hosts) > 0 {
		fmt.Fprintf(out, "CA:        a new one for each run, valid for %s alone\n", strings.Join(a.CA.Hosts, ", "))
	}

	fmt.Fprintln(out)
	if len(a.Bindings) == 0 {
		fmt.Fprintln(out, "No credential is bound.")
	} else {
		fmt.Fprintln(out, "Bindings:")
		for _, b := range a.Bindings {
			name := b.SecretName
			if b.NameHidden {
				name = "(a credential you cannot see)"
			}
			whose := "shared"
			if b.Personal {
				whose = "personal, " + b.Owner
			}
			fmt.Fprintf(out, "  %s  %s  %s (%s)", b.ID, name, b.Scheme, whose)
			if b.State != "" && b.State != "active" {
				fmt.Fprintf(out, "  [%s: %s]", b.State, b.StateNote)
			}
			fmt.Fprintln(out)
			for _, d := range b.Destinations {
				opts := append([]string(nil), d.Methods...)
				opts = append(opts, d.Flags...)
				if len(d.Branches) > 0 {
					opts = append(opts, "branches "+strings.Join(d.Branches, ","))
				}
				reach := "reached via " + d.Reach.Via
				if !d.Reach.OK {
					reach = "OUT OF REACH: " + d.Reach.Detail
				}
				line := "    " + d.URL
				if len(opts) > 0 {
					line += "  " + strings.Join(opts, " ")
				}
				fmt.Fprintf(out, "%s  — %s\n", line, reach)
			}
			if b.ExpiryNote != "" {
				fmt.Fprintf(out, "    %s\n", b.ExpiryNote)
			}
		}
	}
	if len(a.SSHRelay) > 0 {
		fmt.Fprintln(out, "SSH relay:")
		for _, s := range a.SSHRelay {
			fmt.Fprintf(out, "  %s:%d  %s\n", s.Host, s.Port, s.Pin)
		}
	}
	if len(a.Sessions) > 0 {
		fmt.Fprintln(out, "Live sessions:")
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, s := range a.Sessions {
			under := s.GrantID
			if s.BindingsOnly {
				under = "bindings only"
			}
			fmt.Fprintf(w, "  %s\trun %s\ton %s\t%s\t↑%d ↓%d bytes\tCA %s\n", s.ID, s.RunID, s.ExecutorID, under,
				s.BytesUp, s.BytesDown, s.CAFingerprint)
		}
		_ = w.Flush()
	}
	if len(a.Activity) > 0 {
		fmt.Fprintln(out, "Latest presented and refused:")
		for _, e := range a.Activity {
			name := e.SecretName
			if e.NameHidden {
				name = "(a credential you cannot see)"
			}
			where := e.Destination
			if where == "" {
				where = fmt.Sprintf("%s:%d", e.Host, e.Port)
			}
			line := fmt.Sprintf("  %s  %-13s %s", e.At.Local().Format("2006-01-02 15:04:05"), e.Kind, where)
			if name != "" {
				line += "  " + name
			}
			if e.Reason != "" {
				line += "  — " + e.Reason
			}
			fmt.Fprintln(out, line)
		}
	}
	if !a.CanBind {
		fmt.Fprintln(out, "You may not bind credentials to this project.")
	}
}

func runProjectEgressBind(cmd *cobra.Command, args []string) error {
	ctx := remoteContext(cmd)
	c, p, err := egressProjectClient(ctx, args[0])
	if err != nil {
		return err
	}
	var methods []string
	for _, m := range pegressMethods {
		for _, part := range strings.Split(m, ",") {
			if part = strings.ToUpper(strings.TrimSpace(part)); part != "" {
				methods = append(methods, part)
			}
		}
	}
	var dests []map[string]any
	for _, raw := range args[2:] {
		d := map[string]any{"url": raw}
		ssh := strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "ssh://")
		if !ssh {
			if len(methods) > 0 {
				d["methods"] = methods
			}
			if pegressWebSocket {
				d["websocket"] = true
			}
			if pegressCleartext {
				d["cleartext"] = true
			}
		} else {
			for k, on := range map[string]bool{"commands": pegressCommands, "agent_forwarding": pegressAgent,
				"x11_forwarding": pegressX11, "port_forwarding": pegressPorts} {
				if on {
					d[k] = true
				}
			}
			if len(pegressBranches) > 0 {
				d["branches"] = pegressBranches
			}
		}
		dests = append(dests, d)
	}
	var ans struct {
		Binding map[string]any `json:"binding"`
		Note    string         `json:"note"`
	}
	// The project's path goes with its index, so a list that moved since
	// it was read cannot put the credential on another project.
	if err := c.Do(ctx, http.MethodPost, egressURL(p.Idx)+"/bindings", nil,
		map[string]any{"secret": args[1], "destinations": dests, "path": p.Path}, &ans); err != nil {
		return moveErr(c, err)
	}
	out := cmd.OutOrStdout()
	if pegressJSON {
		return writeJSON(out, ans)
	}
	fmt.Fprintf(out, "Bound %s to %s as %v. %s\n", args[1], p.Name, ans.Binding["id"], ans.Note)
	return nil
}

func runProjectEgressUnbind(cmd *cobra.Command, args []string) error {
	ctx := remoteContext(cmd)
	id := strings.TrimSpace(args[1])
	if !bindingIDPattern.MatchString(id) {
		return fmt.Errorf("%q is not a binding id: `cloop project egress show %s` lists them (ibd_…)", id, args[0])
	}
	c, p, err := egressProjectClient(ctx, args[0])
	if err != nil {
		return err
	}
	var ans map[string]any
	if err := c.Do(ctx, http.MethodDelete, egressURL(p.Idx)+"/bindings/"+url.PathEscape(id), nil, nil, &ans); err != nil {
		return moveErr(c, err)
	}
	out := cmd.OutOrStdout()
	if pegressJSON {
		return writeJSON(out, ans)
	}
	fmt.Fprintf(out, "Unbound %s from %s: the egress proxy no longer presents it to its runs.\n", id, p.Name)
	return nil
}

func init() {
	for _, c := range []*cobra.Command{projectEgressShowCmd, projectEgressBindCmd, projectEgressUnbindCmd} {
		c.Flags().StringVar(&pegressHub, "hub", "", "the hub's URL (default: CLOOP_HUB_URL, the hub you signed in to, or this machine's)")
		c.Flags().StringVar(&pegressToken, "token", "", "an API token for --hub, instead of your session")
		c.Flags().BoolVar(&pegressJSON, "json", false, "print the hub's answer as JSON")
	}
	fl := projectEgressBindCmd.Flags()
	fl.StringSliceVar(&pegressMethods, "methods", nil, "limit https destinations to these methods (GET,POST,…); all when unset")
	fl.BoolVar(&pegressWebSocket, "websocket", false, "present it on WebSocket upgrades to the https destinations too")
	fl.BoolVar(&pegressCleartext, "cleartext", false, "accept http:// destinations, where every hop can read the credential")
	fl.BoolVar(&pegressCommands, "commands", false, "ssh: let the relay run any command, not only git's own")
	fl.BoolVar(&pegressAgent, "agent-forwarding", false, "ssh: carry the run's agent forwarding")
	fl.BoolVar(&pegressX11, "x11-forwarding", false, "ssh: carry X11 forwarding")
	fl.BoolVar(&pegressPorts, "port-forwarding", false, "ssh: carry port forwarding")
	fl.StringArrayVar(&pegressBranches, "branch", nil, "ssh: a branch pattern a git push may update (repeat for several)")
	projectEgressCmd.AddCommand(projectEgressShowCmd, projectEgressBindCmd, projectEgressUnbindCmd)
	projectCmd.AddCommand(projectEgressCmd)
}
