package ui

// Browser gate for proxy-only credentials (Task 20542): the Secrets tab's form
// per scheme and its host-key fetch, and the Overview's Egress proxy section,
// driven in real Chrome against a real hub. See testdata/egress_browser.js for
// what it presses and why a browser. Skips when Chrome or node is missing,
// like the other browser gates; egress_config_api_test.go and
// egress_keyscan_test.go hold the hub's side.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/blechschmidt/cloop/pkg/multiui"
)

func TestEgressCredentials_InBrowser(t *testing.T) {
	chrome := findChrome()
	if chrome == "" {
		t.Skip("no Chrome/Chromium installed; cannot press the buttons a user sees")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; cannot drive the browser")
	}
	t.Setenv(multiui.EnvRoot, t.TempDir())
	t.Setenv("CLOOP_SECRET_KEY", "egress-browser-test-passphrase")
	withTestSSHHost(t)
	sshd := startTestSSHServer(t)

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(block))

	values := &egressSecretValues{}
	values.add("zzBRtoken0123456789abcdef", "zzHDRvalue0123456789abcd", "zzHDRorg0123456789abcdef",
		"zzOAUTHsecret0123456789xy", "zzAWSsecret0123456789abcdefXYZ")
	for _, line := range strings.Split(keyPEM, "\n") {
		if len(line) > 40 && !strings.HasPrefix(line, "-----") {
			values.add(line)
		}
	}

	dir := setupProjectDir(t, "proxy-only credentials in a browser", nil)
	srv := New(dir, 0, "")
	// The driver stores five credentials and binds one, and every store
	// reloads the Secrets panel: more than the per-address limit lets one
	// page make in a burst.
	srv.RPS, srv.Burst = 10000, 10000
	ts := newTestServerFor(t, srv)
	fix := map[string]any{
		"bindName": "vendor-api",
		"bindURL":  "https://api.vendor.example.com/v1",
		"cases": []map[string]any{
			{"name": "vendor-api", "scheme": "bearer", "fields": [][]any{{"#ecF_token", "zzBRtoken0123456789abcdef"}}},
			{"name": "vendor-headers", "scheme": "header",
				"pairs": [][]string{{"X-Api-Key", "zzHDRvalue0123456789abcd"}, {"X-Org", "zzHDRorg0123456789abcdef"}}},
			{"name": "idp-client", "scheme": "oauth2_client_credentials", "fields": [][]any{
				{"#ecF_token_url", "https://auth.example.com/oauth/token"}, {"#ecF_client_id", "cloop-runner"},
				{"#ecF_client_secret", "zzOAUTHsecret0123456789xy"}, {"#ecF_scopes", "read:items, write:items"},
				{"#ecF_client_auth", "post"}}},
			{"name": "bucket", "scheme": "aws_sigv4", "fields": [][]any{
				{"#ecF_access_key_id", "TESTKEYID0123456789"}, {"#ecF_secret_access_key", "zzAWSsecret0123456789abcdefXYZ"},
				{"#ecF_region", "eu-central-1"}, {"#ecF_service", "s3"}, {"#ecF_unsigned_payload", true}}},
			{"name": "git-deploy", "scheme": "ssh_private_key", "fields": [][]any{
				{"#ecF_username", "git"}, {"#ecF_private_key", keyPEM}},
				"fetch": map[string]any{"host": testSSHHost, "port": sshd.port}},
		},
	}
	rawFix, err := json.Marshal(fix)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	args := []string{mustAbs(t, "testdata/egress_browser.js"), chrome, ts.URL, string(rawFix)}
	if shots := os.Getenv("CLOOP_EGRESS_SHOTS"); shots != "" {
		args = append(args, shots)
	}
	out, err := exec.CommandContext(ctx, node, args...).Output()
	var got struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
		Stored map[string]struct {
			PayloadHidden     bool     `json:"payload_hidden"`
			Body              string   `json:"body"`
			Fingerprints      []string `json:"fingerprints"`
			UseDisabledBefore bool     `json:"use_disabled_before"`
			KnownHosts        string   `json:"known_hosts"`
		} `json:"stored"`
		Reopened struct {
			Scheme string   `json:"scheme"`
			Filled []string `json:"filled"`
		} `json:"reopened"`
		ListRow     string `json:"list_row"`
		ListHTML    string `json:"list_html"`
		Section     string `json:"section"`
		BindClosed  bool   `json:"bind_closed"`
		AfterUnbind string `json:"after_unbind"`
		Phone       struct {
			Scroll int `json:"scroll"`
			Inner  int `json:"inner"`
			Right  int `json:"right"`
		} `json:"phone"`
		PhoneDialog struct {
			Left  int `json:"left"`
			Right int `json:"right"`
			Inner int `json:"inner"`
		} `json:"phone_dialog"`
	}
	if jerr := json.Unmarshal(out, &got); jerr != nil {
		stderr := ""
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = string(ee.Stderr)
		}
		t.Fatalf("driving the browser failed: %v / %v\nstdout:\n%s\nstderr:\n%s", err, jerr, out, stderr)
	}
	if got.Error != nil {
		t.Fatalf("the driver reported an error: %s\nraw:\n%s", got.Error.Message, out)
	}

	t.Run("each scheme's fields make the document the hub takes", func(t *testing.T) {
		knownHostsPrefix := "[" + testSSHHost + "]:" + strconv.Itoa(sshd.port) + " " + ssh.KeyAlgoED25519 + " "
		want := map[string]map[string]any{
			"vendor-api": {"scheme": "bearer", "bearer": map[string]any{"token": "zzBRtoken0123456789abcdef"}},
			"vendor-headers": {"scheme": "header", "header": map[string]any{"headers": []any{
				map[string]any{"name": "X-Api-Key", "value": "zzHDRvalue0123456789abcd"},
				map[string]any{"name": "X-Org", "value": "zzHDRorg0123456789abcdef"}}}},
			"idp-client": {"scheme": "oauth2_client_credentials", "oauth2_client_credentials": map[string]any{
				"token_url": "https://auth.example.com/oauth/token", "client_id": "cloop-runner",
				"client_secret": "zzOAUTHsecret0123456789xy", "scopes": []any{"read:items", "write:items"},
				"client_auth": "post"}},
			"bucket": {"scheme": "aws_sigv4", "aws_sigv4": map[string]any{
				"access_key_id": "TESTKEYID0123456789", "secret_access_key": "zzAWSsecret0123456789abcdefXYZ",
				"region": "eu-central-1", "service": "s3", "unsigned_payload": true}},
		}
		for name, c := range got.Stored {
			if !c.PayloadHidden {
				t.Errorf("%s: the payload box stayed on screen beside the form", name)
			}
			var body struct {
				Name, Kind, Payload string
				Personal            bool
			}
			if err := json.Unmarshal([]byte(c.Body), &body); err != nil {
				t.Fatalf("%s: the request body %q: %v", name, c.Body, err)
			}
			var doc map[string]any
			if err := json.Unmarshal([]byte(body.Payload), &doc); err != nil {
				t.Fatalf("%s: the payload %q: %v", name, body.Payload, err)
			}
			if body.Kind != "egress_credential" || body.Name != name {
				t.Errorf("%s: sent as %s %q", name, body.Kind, body.Name)
			}
			if name == "git-deploy" {
				inner, _ := doc["ssh_private_key"].(map[string]any)
				if doc["scheme"] != "ssh_private_key" || inner["username"] != "git" || inner["private_key"] != keyPEM {
					t.Errorf("the SSH key's document: %v", doc)
				}
				if kh, _ := inner["known_hosts"].(string); !strings.HasPrefix(kh, knownHostsPrefix) || strings.Count(kh, "\n") != 0 {
					t.Errorf("known_hosts %q, want the one key ticked, %s…", kh, knownHostsPrefix)
				}
				continue
			}
			if !reflect.DeepEqual(doc, want[name]) {
				t.Errorf("%s: document %v, want %v", name, doc, want[name])
			}
		}
		if len(got.Stored) != 5 {
			t.Errorf("stored %d credentials, want 5", len(got.Stored))
		}
	})

	t.Run("fetch shows the server's fingerprints and uses only a ticked key", func(t *testing.T) {
		c := got.Stored["git-deploy"]
		var fps []string
		for _, k := range sshd.keys {
			fps = append(fps, ssh.FingerprintSHA256(k))
		}
		if len(c.Fingerprints) != 2 || !reflect.DeepEqual(c.Fingerprints, fps) {
			t.Errorf("fingerprints shown %v, want the server's %v", c.Fingerprints, fps)
		}
		if !c.UseDisabledBefore {
			t.Errorf("the keys could be used before any was ticked")
		}
	})

	t.Run("the form keeps no value, and the list shows none", func(t *testing.T) {
		if got.Reopened.Scheme != "bearer" || len(got.Reopened.Filled) != 0 {
			t.Errorf("the form opened again: %+v", got.Reopened)
		}
		if !strings.Contains(got.ListRow, "egress proxy · bearer") || !strings.Contains(got.ListRow, "sha256:") ||
			!strings.Contains(got.ListRow, "changed") || !strings.Contains(got.ListRow, "0 bound") {
			t.Errorf("the credential's row: %q", got.ListRow)
		}
		if leak := values.leaked(got.ListHTML); leak != "" {
			t.Errorf("the secrets list shows a value (%q)", leak)
		}
	})

	t.Run("the section binds and unbinds it", func(t *testing.T) {
		// What the mode says depends on whether this process hosts an egress
		// proxy, which another test may have left listening: not asserted.
		for _, want := range []string{"vendor-api", "https://api.vendor.example.com:443/v1", "GET, POST"} {
			if !strings.Contains(got.Section, want) {
				t.Errorf("the section after binding has no %q:\n%s", want, got.Section)
			}
		}
		if !got.BindClosed {
			t.Errorf("the bind dialog stayed open after binding")
		}
		if strings.Contains(got.AfterUnbind, "vendor-api") {
			t.Errorf("after unbinding the section still lists it: %q", got.AfterUnbind)
		}
		if leak := values.leaked(got.Section); leak != "" {
			t.Errorf("the section shows a value (%q)", leak)
		}
	})

	t.Run("the section and the dialog fit a 360px phone", func(t *testing.T) {
		if got.Phone.Inner != 360 || got.Phone.Scroll > got.Phone.Inner || got.Phone.Right > got.Phone.Inner {
			t.Errorf("at 360px: %+v", got.Phone)
		}
		if got.PhoneDialog.Left < 0 || got.PhoneDialog.Right > got.PhoneDialog.Inner {
			t.Errorf("the bind dialog at 360px: %+v", got.PhoneDialog)
		}
	})

	t.Run("no answer the hub gives carries a value", func(t *testing.T) {
		for _, path := range []string{"/api/secrets", "/api/projects/0/egress"} {
			resp, err := http.Get(ts.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: %d %s", path, resp.StatusCode, b)
			}
			if leak := values.leaked(string(b)); leak != "" {
				t.Errorf("%s carries a value (%q)", path, leak)
			}
		}
	})
}
