package cmd

// `cloop secret add --egress-only` (Task 20542): store a proxy-only credential
// on a hub, from a terminal.
//
// A proxy-only credential (an egress_credential secret) is presented by the
// hub's egress proxy on a run's requests to the destinations its project binds
// it to, and no sandbox ever receives it. Its payload is a typed document — a
// scheme and that scheme's fields — which this command builds from flags, so
// nobody writes the JSON by hand. It is a client of the hub, like `cloop
// project readers`: the dashboard's own route (POST /api/secrets), made with
// this terminal's session, so the hub decides who may store what and whose it
// is, and a hub with single sign-on asks for a recent sign-in.
//
// Values never come from the command line, where the process table and the
// shell's history would keep them. The secret value of the scheme — the
// token, the password, the client secret, the header's value — is read from
// --value-file or from stdin, or asked for at the terminal without echo;
// certificates and keys from the files their flags name.
//
// An SSH scheme needs the server's host key. --fetch-host-key asks the hub to
// read the keys the server offers (the hub, because its egress proxy is what
// will connect there) and pins them once the person has compared a
// fingerprint: at the terminal, or with --fingerprint naming the one they
// compared, which a script must pass.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/blechschmidt/cloop/pkg/hubclient"
)

// egressAddFlags are `secret add`'s flags.
type egressAddFlags struct {
	egressOnly bool
	scheme     string
	file       string
	hub, token string
	personal   bool
	shared     bool
	jsonOut    bool

	valueFile string
	username  string
	headers   []string
	params    []string
	cookies   []string

	tokenURL         string
	clientID         string
	clientSecretFile string
	scopes           []string
	audience         string
	clientAuth       string

	accessKeyID      string
	sessionTokenFile string
	region           string
	service          string
	unsignedPayload  bool

	certFile       string
	keyFile        string
	passphraseFile string
	serverCAFile   string

	knownHostsFile string
	hostKey        string
	fetchHostKey   string
	fingerprints   []string
}

var saddFlags egressAddFlags

var secretAddCmd = &cobra.Command{
	Use:   "add <name> --egress-only --scheme <scheme>",
	Short: "Store a proxy-only credential on the hub, for its egress proxy to present",
	Long: `Store a proxy-only credential: one the hub's egress proxy presents on a run's
requests to the destinations a project binds it to, and that no sandbox ever
receives. Bind it afterwards with ` + "`cloop project egress bind`" + `.

The scheme says how it authenticates, and which flags it takes:

  bearer                      the token
  basic, digest               --username, and the password
  header, query, cookie       --header / --param / --cookie NAME (repeat for
                              several), and the values, one per line, in order
  oauth2_client_credentials   --token-url, --client-id, [--scope]…,
                              [--audience], [--client-auth basic|post], and
                              the client secret
  oauth2_refresh_token        --token-url, --client-id, [--client-secret-file],
                              [--scope]…, [--client-auth none|basic|post], and
                              the refresh token
  aws_sigv4                   --access-key-id, --region, --service,
                              [--session-token-file], [--unsigned-payload],
                              and the secret access key
  mtls_client_cert            --cert-file and --key-file (PEM)
  ssh_private_key             --username, --key-file, [--passphrase-file]
  ssh_password                --username, and the password
  ssh_certificate             --username, --cert-file, --key-file,
                              [--passphrase-file]

"The password", "the token" and the rest are the scheme's secret value: read
from --value-file, from stdin, or asked for at the terminal without echo —
never from an argument. An HTTP scheme takes --server-ca-file for a
destination with a private CA. --file reads a whole document instead (see
docs/guides/secrets.md).

Every SSH scheme pins the server: --known-hosts-file, --host-key, or
--fetch-host-key HOST[:PORT], which has the hub read the keys the server offers
and shows their fingerprints. Compare one with the fingerprint the server's
operator publishes, then confirm it at the prompt, or pass --fingerprint with
it — a script must.

The credential is yours (--personal) by default when you are signed in, and
the organisation's with --shared, which takes secret.grant. On a hub with
single sign-on storing one asks for a recent sign-in.

The command talks to the hub: --hub, CLOOP_HUB_URL, the hub ` + "`cloop login`" + `
signed this terminal in to, or else the hub on this machine.`,
	Example: `  cloop secret add vendor-api --egress-only --scheme bearer --value-file token.txt
  printf '%s' "$PASSWORD" | cloop secret add svc-basic --egress-only --scheme basic --username svc
  cloop secret add idp --egress-only --scheme oauth2_client_credentials \
      --token-url https://auth.example.com/oauth/token --client-id cloop --scope read < secret.txt
  cloop secret add git-deploy --egress-only --scheme ssh_private_key --username git \
      --key-file ~/.ssh/deploy_ed25519 --fetch-host-key git.example.com \
      --fingerprint SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runSecretAdd,
}

func runSecretAdd(cmd *cobra.Command, args []string) error {
	f := saddFlags
	if !f.egressOnly {
		return errors.New("`cloop secret add` stores proxy-only credentials: pass --egress-only, or store " +
			"another kind with `cloop secret mint`")
	}
	if f.personal && f.shared {
		return errors.New("--personal and --shared contradict each other")
	}
	ctx := remoteContext(cmd)
	c, err := localOrLoginHubClient(f.hub, f.token)
	if err != nil {
		return err
	}
	in := &valueReader{file: f.valueFile, stdin: os.Stdin, prompt: cmd.ErrOrStderr()}

	var doc map[string]any
	if f.file != "" {
		raw, err := os.ReadFile(f.file)
		if err != nil {
			return fmt.Errorf("secret: read --file: %w", err)
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("secret: --file is not a JSON document: %v", err)
		}
	} else {
		pin := func(scheme string) (map[string]any, error) {
			return sshPinFromFlags(ctx, cmd, c, f)
		}
		doc, err = egressCredentialDoc(f, in, os.ReadFile, pin)
		if err != nil {
			return err
		}
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	body := map[string]any{"name": args[0], "kind": "egress_credential", "payload": string(payload)}
	switch {
	case f.shared:
		body["personal"] = false
	case f.personal:
		body["personal"] = true
	}
	var ans struct {
		ID          string            `json:"id"`
		Name        string            `json:"name"`
		Fingerprint string            `json:"fingerprint"`
		Metadata    map[string]string `json:"metadata"`
		Owner       string            `json:"owner"`
	}
	if err := c.Do(ctx, http.MethodPost, "/api/secrets", nil, body, &ans); err != nil {
		return moveErr(c, err)
	}
	out := cmd.OutOrStdout()
	if f.jsonOut {
		return writeJSON(out, ans)
	}
	whose := "the organisation's"
	if ans.Owner != "" {
		whose = "yours"
	}
	color.New(color.FgGreen).Fprintf(out, "✓ stored %s (%s, %s) as %s\n", ans.Name,
		ans.Metadata["egress_credential.scheme"], whose, ans.ID)
	fmt.Fprintf(out, "  fingerprint %s — the value is never shown again\n", ans.Fingerprint)
	fmt.Fprintf(out, "  bind it: cloop project egress bind <project> %s <https://host/path | ssh://host>\n", ans.Name)
	return nil
}

// valueReader reads a scheme's secret values: from a file or from stdin when
// it is not a terminal, one line each in order, or from the terminal without
// echo, one prompt each.
type valueReader struct {
	file   string
	stdin  *os.File
	prompt io.Writer
	lines  []string
	loaded bool
}

// interactive reports whether values are asked for at the terminal.
func (v *valueReader) interactive() bool {
	return v.file == "" && v.stdin != nil && term.IsTerminal(int(v.stdin.Fd()))
}

// next returns the next value; what names it in a prompt and an error.
func (v *valueReader) next(what string) (string, error) {
	if v.interactive() {
		fmt.Fprintf(v.prompt, "%s (not echoed): ", what)
		b, err := term.ReadPassword(int(v.stdin.Fd()))
		fmt.Fprintln(v.prompt)
		if err != nil {
			return "", fmt.Errorf("secret: read %s: %w", what, err)
		}
		s := strings.TrimRight(string(b), "\r\n")
		for i := range b {
			b[i] = 0
		}
		if s == "" {
			return "", fmt.Errorf("secret: %s is empty", what)
		}
		return s, nil
	}
	if !v.loaded {
		v.loaded = true
		if err := v.load(); err != nil {
			return "", err
		}
	}
	if len(v.lines) == 0 {
		return "", fmt.Errorf("secret: no value for %s: give one line per value, in order", what)
	}
	s := v.lines[0]
	v.lines = v.lines[1:]
	return s, nil
}

func (v *valueReader) load() error {
	var raw []byte
	switch {
	case v.file != "" && v.file != "-":
		b, err := os.ReadFile(v.file)
		if err != nil {
			return fmt.Errorf("secret: read --value-file: %w", err)
		}
		raw = b
	case v.stdin != nil:
		b, err := io.ReadAll(io.LimitReader(v.stdin, 1<<20))
		if err != nil {
			return fmt.Errorf("secret: read stdin: %w", err)
		}
		raw = b
	default:
		return errors.New("secret: no value given: pass --value-file or pipe it on stdin")
	}
	text := strings.TrimRight(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for i := range raw {
		raw[i] = 0
	}
	if text == "" {
		return errors.New("secret: the value given is empty")
	}
	v.lines = strings.Split(text, "\n")
	return nil
}

// egressCredentialDoc builds the document a scheme's flags describe. read
// reads the files flags name; pin answers an SSH scheme's host pin.
func egressCredentialDoc(f egressAddFlags, in interface{ next(string) (string, error) },
	read func(string) ([]byte, error), pin func(scheme string) (map[string]any, error)) (map[string]any, error) {
	scheme := strings.TrimSpace(f.scheme)
	obj := map[string]any{}
	need := func(flag, v string) error {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("secret: --scheme %s needs %s", scheme, flag)
		}
		return nil
	}
	file := func(flag, path string, optional bool) (string, error) {
		if path == "" {
			if optional {
				return "", nil
			}
			return "", fmt.Errorf("secret: --scheme %s needs %s", scheme, flag)
		}
		b, err := read(path)
		if err != nil {
			return "", fmt.Errorf("secret: read %s: %w", flag, err)
		}
		return string(b), nil
	}
	secretValue := func(what string) (string, error) { return in.next(what) }
	named := func(field, flag string, names []string, max int) error {
		if len(names) == 0 {
			return fmt.Errorf("secret: --scheme %s needs %s NAME at least once", scheme, flag)
		}
		if len(names) > max {
			return fmt.Errorf("secret: --scheme %s takes at most %d %s", scheme, max, flag)
		}
		var list []map[string]any
		for _, n := range names {
			v, err := secretValue("the value of " + n)
			if err != nil {
				return err
			}
			list = append(list, map[string]any{"name": strings.TrimSpace(n), "value": v})
		}
		obj[field] = list
		return nil
	}
	var err error
	switch scheme {
	case "bearer":
		if obj["token"], err = secretValue("the token"); err != nil {
			return nil, err
		}
	case "basic", "digest", "ssh_password":
		if err := need("--username", f.username); err != nil {
			return nil, err
		}
		obj["username"] = f.username
		if obj["password"], err = secretValue("the password"); err != nil {
			return nil, err
		}
	case "header":
		err = named("headers", "--header", f.headers, 16)
	case "query":
		err = named("params", "--param", f.params, 8)
	case "cookie":
		err = named("cookies", "--cookie", f.cookies, 16)
	case "oauth2_client_credentials", "oauth2_refresh_token":
		if err := need("--token-url", f.tokenURL); err != nil {
			return nil, err
		}
		if err := need("--client-id", f.clientID); err != nil {
			return nil, err
		}
		obj["token_url"], obj["client_id"] = f.tokenURL, f.clientID
		if len(f.scopes) > 0 {
			obj["scopes"] = f.scopes
		}
		if f.clientAuth != "" {
			obj["client_auth"] = f.clientAuth
		}
		if scheme == "oauth2_client_credentials" {
			if f.audience != "" {
				obj["audience"] = f.audience
			}
			if obj["client_secret"], err = secretValue("the client secret"); err != nil {
				return nil, err
			}
			break
		}
		if s, err := file("--client-secret-file", f.clientSecretFile, true); err != nil {
			return nil, err
		} else if s = strings.TrimSpace(s); s != "" {
			obj["client_secret"] = s
		}
		if obj["refresh_token"], err = secretValue("the refresh token"); err != nil {
			return nil, err
		}
	case "aws_sigv4":
		for flag, v := range map[string]string{"--access-key-id": f.accessKeyID, "--region": f.region, "--service": f.service} {
			if err := need(flag, v); err != nil {
				return nil, err
			}
		}
		obj["access_key_id"], obj["region"], obj["service"] = f.accessKeyID, f.region, f.service
		if f.unsignedPayload {
			obj["unsigned_payload"] = true
		}
		if s, err := file("--session-token-file", f.sessionTokenFile, true); err != nil {
			return nil, err
		} else if s = strings.TrimSpace(s); s != "" {
			obj["session_token"] = s
		}
		if obj["secret_access_key"], err = secretValue("the secret access key"); err != nil {
			return nil, err
		}
	case "mtls_client_cert":
		if obj["certificate"], err = file("--cert-file", f.certFile, false); err != nil {
			return nil, err
		}
		if obj["private_key"], err = file("--key-file", f.keyFile, false); err != nil {
			return nil, err
		}
	case "ssh_private_key", "ssh_certificate":
		if err := need("--username", f.username); err != nil {
			return nil, err
		}
		obj["username"] = f.username
		if obj["private_key"], err = file("--key-file", f.keyFile, false); err != nil {
			return nil, err
		}
		if scheme == "ssh_certificate" {
			cert, err := file("--cert-file", f.certFile, false)
			if err != nil {
				return nil, err
			}
			obj["certificate"] = strings.TrimSpace(cert)
		}
		if p, err := file("--passphrase-file", f.passphraseFile, true); err != nil {
			return nil, err
		} else if p = strings.TrimRight(p, "\r\n"); p != "" {
			obj["passphrase"] = p
		}
	case "":
		return nil, errors.New("secret: --scheme is required (bearer, basic, header, query, cookie, digest, " +
			"oauth2_client_credentials, oauth2_refresh_token, aws_sigv4, mtls_client_cert, ssh_private_key, " +
			"ssh_password, ssh_certificate), or --file with a whole document")
	default:
		return nil, fmt.Errorf("secret: unknown --scheme %q", scheme)
	}
	if err != nil {
		return nil, err
	}
	ssh := strings.HasPrefix(scheme, "ssh_")
	if ssh {
		p, err := pin(scheme)
		if err != nil {
			return nil, err
		}
		for k, v := range p {
			obj[k] = v
		}
	} else if f.knownHostsFile != "" || f.hostKey != "" || f.fetchHostKey != "" {
		return nil, fmt.Errorf("secret: --scheme %s is an HTTP scheme; a host pin is an SSH scheme's", scheme)
	}
	doc := map[string]any{"scheme": scheme, scheme: obj}
	if f.serverCAFile != "" {
		if ssh {
			return nil, errors.New("secret: --server-ca-file is an HTTP scheme's; an SSH scheme pins the server's host key")
		}
		ca, err := read(f.serverCAFile)
		if err != nil {
			return nil, fmt.Errorf("secret: read --server-ca-file: %w", err)
		}
		doc["server_ca"] = string(ca)
	}
	return doc, nil
}

// hostKeysAnswer is POST /api/egress/ssh-host-keys.
type hostKeysAnswer struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Address string `json:"address"`
	Keys    []struct {
		Type        string `json:"type"`
		Fingerprint string `json:"fingerprint"`
		KnownHosts  string `json:"known_hosts"`
	} `json:"keys"`
	Note string `json:"note"`
}

// sshPinFromFlags is an SSH scheme's host pin: a known_hosts file, one host
// key, or the keys the hub fetched from the server and the person confirmed.
func sshPinFromFlags(ctx context.Context, cmd *cobra.Command, c *hubclient.Client, f egressAddFlags) (map[string]any, error) {
	set := 0
	for _, v := range []string{f.knownHostsFile, f.hostKey, f.fetchHostKey} {
		if strings.TrimSpace(v) != "" {
			set++
		}
	}
	if set != 1 {
		return nil, errors.New("secret: an SSH scheme pins the server with exactly one of --known-hosts-file, " +
			"--host-key or --fetch-host-key")
	}
	switch {
	case f.knownHostsFile != "":
		b, err := os.ReadFile(f.knownHostsFile)
		if err != nil {
			return nil, fmt.Errorf("secret: read --known-hosts-file: %w", err)
		}
		return map[string]any{"known_hosts": string(b)}, nil
	case f.hostKey != "":
		return map[string]any{"host_key": strings.TrimSpace(f.hostKey)}, nil
	}
	host, port, err := splitHostKeyTarget(f.fetchHostKey)
	if err != nil {
		return nil, err
	}
	var ans hostKeysAnswer
	if err := c.Do(ctx, http.MethodPost, "/api/egress/ssh-host-keys", nil,
		map[string]any{"host": host, "port": port}, &ans); err != nil {
		return nil, moveErr(c, err)
	}
	errOut := cmd.ErrOrStderr()
	fmt.Fprintf(errOut, "%s offered the hub these host keys (from %s):\n", hostPortText(ans.Host, ans.Port), ans.Address)
	for _, k := range ans.Keys {
		fmt.Fprintf(errOut, "  %-20s %s\n", k.Type, k.Fingerprint)
	}
	var lines []string
	if len(f.fingerprints) > 0 {
		for _, want := range f.fingerprints {
			found := false
			for _, k := range ans.Keys {
				if strings.TrimSpace(want) == k.Fingerprint {
					lines = append(lines, k.KnownHosts)
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("secret: %s offered no key with the fingerprint %s — it is not the server you "+
					"compared, or the fingerprint is another key type's; nothing was stored", hostPortText(ans.Host, ans.Port), want)
			}
		}
	} else {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return nil, errors.New("secret: compare a fingerprint above with the one the server's operator publishes, " +
				"then pass it with --fingerprint; nothing was stored")
		}
		fmt.Fprint(errOut, "Compare them with the fingerprints the server's operator publishes. Pin all of them? [y/N] ")
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return nil, errors.New("secret: not confirmed; nothing was stored")
		}
		for _, k := range ans.Keys {
			lines = append(lines, k.KnownHosts)
		}
	}
	return map[string]any{"known_hosts": strings.Join(lines, "\n")}, nil
}

// splitHostKeyTarget reads HOST[:PORT], with an IPv6 literal in brackets.
func splitHostKeyTarget(s string) (string, int, error) {
	s = strings.TrimSpace(s)
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("secret: --fetch-host-key %q has an invalid port", s)
		}
		return h, n, nil
	}
	return strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), 22, nil
}

func hostPortText(host string, port int) string {
	if port == 22 || port == 0 {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func init() {
	fl := secretAddCmd.Flags()
	f := &saddFlags
	fl.BoolVar(&f.egressOnly, "egress-only", false, "store a proxy-only credential: presented by the hub's egress proxy, never delivered to a sandbox")
	fl.StringVar(&f.scheme, "scheme", "", "how it authenticates (see above)")
	fl.StringVar(&f.file, "file", "", "a whole credential document (JSON) instead of the scheme flags")
	fl.StringVar(&f.hub, "hub", "", "the hub's URL (default: CLOOP_HUB_URL, the hub you signed in to, or this machine's)")
	fl.StringVar(&f.token, "token", "", "an API token for --hub, instead of your session")
	fl.BoolVar(&f.personal, "personal", false, "yours alone (the default when you are signed in)")
	fl.BoolVar(&f.shared, "shared", false, "the organisation's (takes secret.grant)")
	fl.BoolVar(&f.jsonOut, "json", false, "print the hub's answer as JSON")
	fl.StringVar(&f.valueFile, "value-file", "", "read the scheme's secret value from this file (- for stdin)")
	fl.StringVar(&f.username, "username", "", "the username (basic, digest and SSH schemes)")
	fl.StringArrayVar(&f.headers, "header", nil, "a header's name (header scheme; repeat for several)")
	fl.StringArrayVar(&f.params, "param", nil, "a query parameter's name (query scheme; repeat for several)")
	fl.StringArrayVar(&f.cookies, "cookie", nil, "a cookie's name (cookie scheme; repeat for several)")
	fl.StringVar(&f.tokenURL, "token-url", "", "the OAuth 2.0 token endpoint")
	fl.StringVar(&f.clientID, "client-id", "", "the OAuth 2.0 client id")
	fl.StringVar(&f.clientSecretFile, "client-secret-file", "", "the OAuth 2.0 client secret, for oauth2_refresh_token")
	fl.StringArrayVar(&f.scopes, "scope", nil, "an OAuth 2.0 scope (repeat for several)")
	fl.StringVar(&f.audience, "audience", "", "the OAuth 2.0 audience (oauth2_client_credentials)")
	fl.StringVar(&f.clientAuth, "client-auth", "", "how the client authenticates to the token endpoint: none, basic or post")
	fl.StringVar(&f.accessKeyID, "access-key-id", "", "the AWS access key id")
	fl.StringVar(&f.sessionTokenFile, "session-token-file", "", "an AWS session token, for temporary credentials")
	fl.StringVar(&f.region, "region", "", "the AWS region")
	fl.StringVar(&f.service, "service", "", "the AWS service, such as s3")
	fl.BoolVar(&f.unsignedPayload, "unsigned-payload", false, "sign with UNSIGNED-PAYLOAD (Amazon S3 uploads larger than the proxy holds)")
	fl.StringVar(&f.certFile, "cert-file", "", "the client certificate (mtls_client_cert, PEM) or the SSH user certificate")
	fl.StringVar(&f.keyFile, "key-file", "", "the private key (mtls_client_cert, PEM; SSH schemes)")
	fl.StringVar(&f.passphraseFile, "passphrase-file", "", "the SSH key's passphrase, if it is encrypted")
	fl.StringVar(&f.serverCAFile, "server-ca-file", "", "PEM certificates to verify the destination against (HTTP schemes)")
	fl.StringVar(&f.knownHostsFile, "known-hosts-file", "", "known_hosts entries pinning the SSH servers")
	fl.StringVar(&f.hostKey, "host-key", "", "one SSH host key, as an authorized_keys line or its SHA256 fingerprint")
	fl.StringVar(&f.fetchHostKey, "fetch-host-key", "", "HOST[:PORT]: have the hub read the server's host keys")
	fl.StringArrayVar(&f.fingerprints, "fingerprint", nil, "with --fetch-host-key, a fingerprint you compared (repeat for several)")
	secretCmd.AddCommand(secretAddCmd)
}
