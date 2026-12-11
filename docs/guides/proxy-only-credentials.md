# Proxy-only credentials

A proxy-only credential is a password, token, key or certificate that the
hub's egress proxy uses on behalf of a run. You store it on the hub and bind it
to a project and to the services it is for. When one of the project's runs
sends a request to such a service through the proxy, the proxy adds the
credential to the request. The agent in the run never receives the value: it is
not in the sandbox's environment or files, and when a service sends it back in
an answer, the proxy masks it before the agent sees the answer.

This guide shows how to set up each kind of credential, what the arrangement
protects against and what it does not, and how to find out why a request did
not work. How the proxy presents each scheme, step by step, is described in the
secrets guide under
[Credentials only the egress proxy holds](secrets.md#credentials-only-the-egress-proxy-holds).

## When to use one

A [grant](secrets.md) puts a credential into the sandbox. The agent can read
it, print it, and send it anywhere the sandbox can reach, for as long as the
grant lasts. A proxy-only credential stays on the hub. The agent can use it
only for the services you bound it to, only through the proxy, and only while
its run lasts.

Use one for:

- an API token for a vendor's API, or a service account's password for an
  internal service;
- an AWS access key, used for one service endpoint;
- a client certificate for a service that wants mutual TLS;
- a deploy key or password for a git server, used over SSH or HTTPS.

Some services keep their own path. The hub refuses to start a run whose
project binds a credential to one of them:

- the model API the run's harness uses (`api.anthropic.com` and its sign-in
  hosts for Claude, or the gateway in `ANTHROPIC_BASE_URL`), which the
  harness's own credential or the [model relay](../reference/configuration.md#the-model-relay-for-sandboxed-runs) covers;
- a GitHub host the [git proxy](../git-interception-proxy.md) already serves
  for the run's repository grants;
- the hub's own endpoints.

## Before you start

- The hub runs the egress proxy: `executors.egress.enabled: true`, with a
  `listen_addr` the sandboxes reach (see the
  [configuration reference](../reference/configuration.md)). It also needs its
  secret key, which it needs for any secret.
- The project's runs must be able to reach each service through the proxy. A
  service at a public address needs nothing more. A service at a private
  address (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and the rest) is
  reached only where an [egress grant](secrets.md#egress-leases) of the
  project names its address and port, because the proxy connects from the
  hub's network, not the sandbox's. The executor's firewall must allow the
  destination too.
- A run on an enrolled device needs an agent that speaks protocol v33 or
  later, unless the project binds only cleartext `http` destinations.

## The common steps

Every credential is set up the same way:

1. **Store it.** In the dashboard, open **Secrets**, press **+ Secret** and
   choose **Injected by egress proxy**. From a terminal, use
   [`cloop secret add --egress-only`](../reference/commands.md#cloop-secret-add---egress-only).
   The secret value (a password, token or client secret) is read from
   `--value-file`, from standard input, or from a prompt that does not echo.
   It is never passed as an argument.
2. **Bind it.** In the project's **Overview**, under **Egress proxy**, press
   **Bind a credential**. From a terminal, use
   [`cloop project egress bind`](../reference/commands.md#cloop-project-egress)
   with one URL per destination.
3. **Check it.** `cloop project egress show <project>` lists the bindings,
   whether the executor's firewall lets the proxy reach each destination, and
   the newest credentials presented and refused.
4. **Start a run.** A run that is already going keeps the destinations it
   started with. Runs started after the bind present the credential.

```bash
cloop secret add vendor-api --egress-only --scheme bearer --value-file token.txt
cloop project egress bind shop vendor-api https://api.vendor.example.com/v1 --methods GET,POST
cloop project egress show shop
```

A destination URL names a scheme, a host (or a wildcard over one leftmost
label, `*.api.example.com`), a port, and for `https` an optional path prefix:
`https://api.vendor.example.com/v1` covers `/v1` and everything below it, but
not `/v10` or `/admin`. `--methods` limits an `https` destination to some
request methods. Each value the proxy writes into a request must be at least 8
bytes long, or the hub refuses to store it: anything shorter could not be told
apart from ordinary text when the proxy masks answers.

Binding your own credential takes `secret.own` on the project. A shared one,
stored with `--shared`, also takes `secret.grant` on the hub. On a hub with
single sign-on, storing and binding ask for a recent sign-in.

## Setting up each scheme

The commands below use the terminal. The dashboard's form asks for the same
fields. Instead of the flags, `--file` takes a whole credential document in
JSON; the fields of each scheme are listed in the
[secrets guide](secrets.md#credentials-only-the-egress-proxy-holds).

### Basic authentication

For a service that wants `Authorization: Basic …`:

```bash
printf '%s' "$PASSWORD" | cloop secret add billing-basic --egress-only --scheme basic --username svc-billing
cloop project egress bind shop billing-basic https://billing.internal.example.com/api
```

The proxy masks the password and the encoded `user:password` in answers.

### A bearer token

```bash
cloop secret add vendor-api --egress-only --scheme bearer --value-file token.txt
cloop project egress bind shop vendor-api https://api.vendor.example.com/v1
```

Store the token alone, without the word `Bearer`.

### An API key in a header, a query parameter or a cookie

Name the header, parameter or cookie, and give its value on standard input or
in the value file. Several names take their values one per line, in the same
order.

```bash
cloop secret add maps-key --egress-only --scheme header --header X-Api-Key --value-file key.txt
cloop secret add geo-key --egress-only --scheme query --param api_key --value-file key.txt
cloop secret add legacy-session --egress-only --scheme cookie --cookie session --value-file cookie.txt
```

Before it adds the credential, the proxy removes any header, parameter or
cookie of the same name that the agent sent, so the agent cannot put its own
value next to the stored one. Every request to a bound host also loses the
agent's other cookies, and every answer loses its `Set-Cookie`.

### HTTP Digest

```bash
printf '%s' "$PASSWORD" | cloop secret add camera-admin --egress-only --scheme digest --username admin
cloop project egress bind shop camera-admin https://camera.internal.example.com
```

The proxy answers the service's challenge itself. The password never leaves
the hub, and neither does the response the proxy computes for each request.

### OAuth 2.0 client credentials

The proxy fetches an access token from the token endpoint and sends it as a
bearer token. The client secret is the secret value:

```bash
cloop secret add crm --egress-only --scheme oauth2_client_credentials \
    --token-url https://auth.crm.example.com/oauth/token --client-id cloop-runs \
    --scope contacts.read --value-file client-secret.txt
cloop project egress bind shop crm https://api.crm.example.com/v2
```

The project's runs must be able to reach the token endpoint through the proxy
as well as the API itself. The proxy caches each access token and renews it in
the background before it expires.

### OAuth 2.0 refresh token

The refresh token is the secret value; a confidential client adds its secret
from a file:

```bash
cloop secret add calendar --egress-only --scheme oauth2_refresh_token \
    --token-url https://oauth2.example.com/token --client-id 1234.apps.example.com \
    --client-secret-file client-secret.txt --value-file refresh-token.txt
cloop project egress bind shop calendar https://calendar.example.com/api
```

When the provider issues a new refresh token, the hub stores it in the secret
in place of the old one.

### AWS Signature Version 4

The secret access key is the secret value. A session token for temporary
credentials comes from its own file:

```bash
cloop secret add reports-bucket --egress-only --scheme aws_sigv4 \
    --access-key-id "$AWS_ACCESS_KEY_ID" --region eu-west-1 --service s3 \
    --session-token-file session-token.txt --value-file secret-key.txt
cloop project egress bind shop reports-bucket https://reports.s3.eu-west-1.amazonaws.com
```

The proxy removes whatever signature the agent's SDK made and signs each
request itself, so the agent's tools can use placeholder AWS credentials, or
the AWS CLI's `--no-sign-request`. A body is signed whole, which limits uploads
to 8 MiB; for larger S3 uploads, see `--unsigned-payload` in the
[secrets guide](secrets.md#aws-sigv4).

### A client certificate (mutual TLS)

```bash
cloop secret add ledger-mtls --egress-only --scheme mtls_client_cert \
    --cert-file client.crt --key-file client.key
cloop project egress bind shop ledger-mtls https://ledger.internal.example.com:8443
```

The key must be unencrypted PEM: the hub's secret store seals it. A
certificate binding covers a host and port only, without a path prefix or
methods, because one TLS handshake covers every request on the connection.

### SSH: a key, a password or a certificate

The proxy's SSH relay logs in to the server with the stored credential, and the
agent's own `ssh` and `git` log in to the relay with nothing. Every SSH
credential pins the server's host key. `--fetch-host-key` has the hub read the
keys the server offers; compare the fingerprint with the one the server's
operator publishes before you pass it:

```bash
cloop secret add git-deploy --egress-only --scheme ssh_private_key --username git \
    --key-file ~/.ssh/deploy_ed25519 --fetch-host-key git.internal.example.com \
    --fingerprint SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
cloop project egress bind shop git-deploy ssh://git.internal.example.com --branch 'cloop/**'
```

`--scheme ssh_password` takes a password as the secret value, and `--scheme
ssh_certificate` an OpenSSH user certificate (`--cert-file`) with its key. A
server on another port is `ssh://host:2222`.

By default the relay runs git's own services (`git-upload-pack`,
`git-receive-pack`, `git-upload-archive`) and nothing else. `--commands` lets
it run any command, a shell and sftp; `--agent-forwarding`,
`--x11-forwarding` and `--port-forwarding` allow what they name. A push is held
to the git proxy's branch policy (by default `refs/heads/cloop/**`) and push
scan, and `--branch` narrows the branches further. See
[SSH through the relay](secrets.md#ssh-through-the-relay).

### Git over HTTPS

A git server that takes a password or token over HTTPS is bound like any
other service, with the `basic` or `bearer` scheme:

```bash
printf '%s' "$TOKEN" | cloop secret add gitea-bot --egress-only --scheme basic --username cloop-bot
cloop project egress bind shop gitea-bot https://gitea.internal.example.com
```

The agent clones and pushes with plain `https://` URLs and no credential
helper. The run's git trusts the proxy's certificate for that host alone.
Pushes over HTTPS are limited by the binding only: see
[What it does not protect against](#what-it-does-not-protect-against).

### A service with a private certificate authority

The proxy verifies every service's certificate. For a service whose
certificate comes from your own CA, give the CA with the credential:

```bash
cloop secret add billing-basic --egress-only --scheme basic --username svc-billing \
    --server-ca-file corp-root-ca.pem --value-file password.txt
```

The CA is used only for requests the binding covers. A request to the same
host that no binding covers is verified against the hub's system roots, so
add the CA to the hub's trust store as well if the agent should reach other
paths of that host (see [Troubleshooting](#troubleshooting)).

### Plain HTTP and WebSockets

A credential is presented on plain `http` only when the destination is marked
cleartext, where every network hop between the hub and the service can read
it:

```bash
cloop project egress bind shop camera-admin http://camera.lab.example.com --cleartext
```

A client certificate is never presented on plain HTTP. `--websocket` lets the
proxy present the credential on WebSocket upgrades to an `https` destination.

## What the agent sees

The agent's tools work as they always do. Each run gets `HTTPS_PROXY` and its
lower-case form pointing at the proxy, a trust store that includes the proxy's
certificate authority for the bound hosts, and an `ssh_config` that sends ssh
to the bound hosts through the relay. curl, git, ssh, Python, Node and the AWS
CLI pick these up from their usual variables. The full list is in the secrets
guide, under [What a run is given](secrets.md#what-a-run-is-given).

The agent's requests to a bound service succeed although it holds no
credential. If a service sends the credential back, for example from a page
that echoes the request's headers, the agent sees a mask of the same length:

```
"Authorization": ["Bearer [redacted]******************************"]
```

## What it protects against

No value of a proxy-only credential reaches the run: not its environment, its
files, the memory of its processes, the answers it gets, its output, the
task's attachments, the project's event history or audit trail, or the commits
it pushes. That holds when the agent tries to get the value:

- sending its own `Authorization`, key, cookie or parameter to a path that
  echoes the request back, which gets the agent's own value removed and the
  stored one masked;
- following a redirect from a bound service to a host of its own, where the
  proxy presents nothing, because it presents a credential only to the host,
  port, path and methods its binding names and follows no redirect itself;
- using the SSH relay for a host no binding names, which is a plain tunnel
  with no credential, or as a user the credential is not for, which the relay
  refuses;
- keeping the run's proxy session credential for later, which the proxy
  refuses with 407 once the run has ended.

The suite in `tests/egressinject` runs all of this for real: a hub, a
container executor, a credential of every scheme above bound to local
services, and an agent that uses them and then attacks them. It then searches
every place listed above, including the live sandbox's memory, for every
encoding of every value. Run it with `make test-egressinject` (it needs Docker
and git).

## What it does not protect against

**The agent can use the credential through the proxy while its run lasts.**
The proxy keeps the value from the agent, not its use. Any request the agent
makes to a bound destination, within the binding's host, port, path prefix and
methods, goes out authenticated, whatever the agent wants it for. An agent that
goes wrong can read, change or delete whatever the credential allows on that
service. Narrow each binding with path prefixes and `--methods`, and give the
credential only the rights the runs need at the service. When the run ends,
its proxy session ends, and the proxy refuses the session's credential from
then on.

**The proxy reads the traffic to bound HTTPS hosts, and only theirs.** To add
a credential, the proxy ends the run's TLS connection to each bound `https`
host itself, with a certificate authority made for the run's session and
limited to the bound hosts. It sees those requests and answers in plaintext,
and so does anyone who controls the hub. Connections to every other host are
tunnels the proxy does not read: it presents nothing there and masks nothing
there. A host bound after a run started is a tunnel for that run.

**Masking knows a few encodings.** The proxy masks a value in an answer as
written, base64-encoded, percent-encoded and JSON-escaped, including what it
computed for the request, such as a Digest response or a SigV4 signature. A
service that sends a value back in another encoding (hex, reversed,
compressed), in pieces more than 100 ms apart, or that exchanges it for a new
token of its own in an answer, hands it to the agent. Binding a credential to a
service means trusting that service with it.

**Only the stored values have a second layer.** If the proxy's masking failed,
the run's output redaction and its push scan would still catch the stored
values of each credential the proxy presented, and the OAuth access tokens it
obtained. They do not know the values computed for each request, such as
Digest responses and SigV4 signatures. For those, the proxy's masking is the
only protection.

**HTTPS pushes to a bound git server are limited by the binding alone.** The
git proxy's branch policy and push scan hold pushes over the SSH relay and
pushes through the git proxy. A push to a git server you bound over `https` is
forwarded like any other request. To keep runs from pushing there, bind with
`--methods GET`; to limit which branches they push to, bind the server over
SSH with `--branch`.

**The session credential is sent in the clear between the sandbox and the
proxy.** Whoever can read that network hop can use the run's session, and
derive its certificate authority, while the run lasts. Keep the proxy's
listener on a network you trust.

**An OAuth access token outlives its binding at the provider.** When you unbind
a credential, the proxy stops presenting it within two seconds, but an access
token it already obtained stays valid at the provider until it expires.

The security model lists these limits with the tests that pin them, under
[What is not mitigated](../security/model.md#what-is-not-mitigated).

## Troubleshooting

Start with the project's **Overview**, section **Egress proxy**, or
`cloop project egress show <project>`. They show how the project's runs use the
proxy, each binding, whether the executor's firewall lets the proxy reach each
destination, the live sessions, and the newest credentials presented and
refused, with the reason. A task's **Network** section shows what its run
sent through the proxy. The audit trail records the first use of each binding
in a session as
[`egress_credential.use`](../reference/audit-events.md#egress_credential) and
each refused request as
[`egress.request`](../reference/audit-events.md#egress).

### The run is refused with `proxy_credentials_unavailable`

The hub refuses to start a run of a project with bindings when it cannot give
the run what the bindings need. The message names the cause and what to do:

| The message says | What to do |
| --- | --- |
| the hub's egress proxy cannot open the project's secrets | The hub has no secret key, or the proxy is off. Set `executors.egress.enabled` and the hub's secret key. |
| the run has no network, or the executor gives its sandboxes no network | Give the run a route to the proxy: an egress grant, or a firewall that lets it out. |
| a binding names a private address | Grant the project an egress grant whose `--cidrs` names the address, with the port. |
| a binding names a destination outside the executor's firewall superset | Allow the destination in the executor's firewall, or name it in an egress grant. |
| the device's agent is too old | Upgrade the agent to protocol v33 or later. |
| a bound host is one another proxy already authenticates the run to | Unbind it: the model API, a forge the git proxy serves and the hub's own endpoints keep their own credentials. |

### `cloop project egress bind` is refused

The bind names the reason. The common ones: the project's runs cannot reach
the destination (add an egress grant or firewall rule first, then bind), the
destination overlaps another of the project's bindings, the host is a wildcard
over a public suffix such as `*.com`, the host is a loopback, link-local or
metadata address, or an SSH credential's host pin has no entry for the host.

### The service answers 401

The proxy presented the credential and the service did not accept it. The
section's activity list shows `credential_rejected`. Check the stored fields:
the username, the scheme the service wants, the header or parameter name, the
token's expiry. To change a credential, store a new secret, bind it, and delete
the old one.

### The proxy answers instead of the service

An answer from the proxy carries `X-Cloop-Egress-Verdict`. The verdicts for
Digest, OAuth 2.0, SigV4 and client certificates are listed in the secrets
guide under [When a scheme fails](secrets.md#when-a-scheme-fails). Others:

- **407 Proxy Authentication Required.** The request carried no session
  credential, or the session has ended: a tool that kept an `HTTPS_PROXY` value
  from an earlier run is using a session that is closed.
- **429 Too Many Requests.** A session can have 32 connections to bound hosts
  open at once, and 8 relayed SSH connections. Close some, or open fewer in
  parallel.
- **502 for a path the binding does not cover, on a host with a private CA.**
  Requests the binding does not cover are verified against the hub's system
  roots, not the credential's CA. Add the CA to the hub's trust store, or bind
  that path too.

### A host bound during a run gets no credential

A run's session is limited to the hosts bound when it started. Start the run
again.

### TLS errors inside the sandbox

A tool that reports an unknown certificate authority for a bound host does not
read the trust store variables the run sets (`SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, git's
per-host `sslCAInfo`). Point it at the file in `CLOOP_EGRESS_CA_FILE`; a Java
tool needs the CA imported into the keystore it uses.

### SSH: `No user exists for uid 1000`

OpenSSH will not start for a user id that has no entry in the image's
`/etc/passwd`. The container executor runs the sandbox as the user that owns
the project's directory, so that user id needs an entry in the sandbox image.
The harness image based on `node:22` has `node` as uid 1000. For another uid,
add a user to your image, for example `RUN adduser -D -u 1001 agent` on Alpine
or `RUN useradd --uid 1001 agent` on Debian.

### SSH: other refusals

- **`Host key verification failed`.** ssh did not use the run's
  `ssh_config`. Use `GIT_SSH_COMMAND`, which the run sets, or
  `ssh -F "$CLOOP_EGRESS_SSH_CONFIG"`. If the server's key changed, the
  credential's host pin is out of date: store the credential again with the new
  key.
- **`the SSH login names another user than the credential's`.** Log in as the
  user the credential is for.
- **`exec request failed on channel 0`.** The binding allows git's services
  only. Bind with `--commands` if the run should run other commands there.
- **`cloop git proxy refused this push`.** The branch is outside the git
  proxy's branch policy or the binding's `--branch` patterns, or the push
  carried a credential the run was given.

### Checking the whole path

`make test-egressinject` builds cloop, starts a hub and a container executor,
and runs a stand-in agent through every scheme and attack in this guide. When
something works there and not on your hub, compare your hub's
`executors.egress` settings, the executor's firewall and the project's egress
grant with the suite's.
