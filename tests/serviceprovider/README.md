# A hub run for several customers, end to end

[`serviceprovider_test.go`](serviceprovider_test.go) runs a hub the way a
service provider runs one for two customers, and checks what the provider and
the customers rely on: that each customer's work runs on its own cloud nodes,
that the cloud's bill for those nodes reaches the right customer, that usage
and cloud cost reach the billing systems exactly once even when the hub dies
mid-send, that a budget or an unpaid account holds one customer and not the
other, and that the billing systems' notifications cannot be forged or
replayed.

The package suites check each of these pieces against fakes in-process. This
suite checks them together, with the processes a provider runs: a real hub,
the executor controller its Helm chart installs in a Kubernetes cluster,
runner Pods on nodes that come and go, and Azure, Stripe and PayPal stand-ins
reached over the network.

## What it builds

| Piece | What it is |
| --- | --- |
| the hub | `cloop ui`, over TLS with a static admin token, listening on this host's address on the cluster's docker network (a private IPv4 address, never loopback). It is built from [`sphub`](sphub/main.go): cloop's whole CLI, which runs `cmd.Main` exactly as `main.go` does, except that the hub's billing may run ahead of the wall clock (see below) |
| two customers | Acme and Globex, each with a team, a project shared with that team, and an executor pool of its own with a controller credential. Acme is billed through Stripe, Globex through PayPal, both from the start of yesterday |
| the cluster | k3s in docker: a server node on a docker network of its own, which runs the controller. Every other node is a k3s agent that the fake Azure starts when the controller asks for an AKS agent pool or grows one, and removes when the controller deletes its machine |
| the controller | the chart (`deploy/helm/cloop-executor-controller`) with `dedicatedNodes.provisioner=aks` and workload identity. A patch adds what the Azure Workload Identity webhook would: the ServiceAccount token projected for Entra's audience, and the variables that name it. One ExecutorPool per customer, `maxNodes` 2 and a node scale-down delay of 20 seconds; Acme's keeps one node warm (`minNodes` 1) |
| [`runner.Dockerfile`](runner.Dockerfile) | one image for the controller and the runners: the suite's cloop, git, the stand-in [`claude`](claude), and the suite's CA among the system's roots. Every node imports it when it starts |
| the fake Azure ([`azure_test.go`](azure_test.go)) | Entra's token endpoint (a client secret for the hub; for the controller, a federated token checked against the cluster's published keys, issuer, subject and audience), role assignments (the controller may manage agent pools, the hub may query Cost Management, and each is refused the other), Resource Manager's agent pools with real nodes, Cost Management's Query API and the Retail Prices API |
| Stripe and PayPal | `pkg/billing/stripe/stripetest` and `pkg/billing/paypal/paypaltest`, served on the private address with the suite's certificate. Each sits behind a gate ([`billing_test.go`](billing_test.go)) that can let the fake apply one request and then never answer it |

### The two clocks

Three things in billing take longer than a test can wait. The hub reports an
hour's usage only once the hour is over and has had ten minutes to settle; a
hub process that died while sending holds its claim on what it was sending
for ten minutes; and a cloud cost sync never asks Cost Management about the
day in progress, so a day's estimates are replaced only after it ends.
`sphub` takes two variables for them, and cloop itself never sets either
clock:

- `CLOOP_SP_BILLING_CLOCK_OFFSET` (`ui.SetBillingClock`): the hub's billing
  engines, and its Stripe and PayPal clients, run two hours ahead of the wall
  clock, and each restart moves them a further quarter of an hour, as if the
  hub had been down that long. The fakes keep the same time, so a meter
  event's timestamp, a webhook's signature and an invoice's date all agree.
- `CLOOP_SP_CLOUD_CLOCK_OFFSET` (`cloudcost.SetClock`): the one
  `cloop cost cloud sync` the test runs to bring in the day's billed figures
  runs a day ahead, as the leader's sync would run the next morning. The
  hub's own leader keeps the wall clock, so it never treats today as over
  before the estimates of today's nodes are recorded.

Everything else in the hub, and every other process, keeps the wall clock.
`tests/arch` fails if anything but `sphub` calls either hook.

## The phases

Each phase is a subtest, run in order; a failed phase stops the rest. Through
all of them, a watcher records the node every runner Pod was scheduled on,
and after each phase the suite fails on any runner of one customer's pool
found on a node that was not made for that pool, or not labelled and tainted
for its customer.

| Phase | Passes when |
| --- | --- |
| `placement` | a run of each customer finishes on its own pool: Acme's on the node it keeps warm, Globex's on a node the controller asked the cloud for when the run was queued, and which goes again 20 seconds after it held no runner. The controller signed in to Azure with its federated token only, and tagged every agent pool it wrote with its customer and pool. Azure refused nothing for want of a role |
| `budget-hold` | with a hard cap of 0, Acme's Start is refused (409 `customer_budget`) and its project paused; its warm node is removed and not replaced, its minimum notwithstanding, and the controller never asks the cloud to grow its pool. Meanwhile Globex's run scales Globex's pool up and keeps running on its task through Acme's hold and its lifting. Lifting the cap brings Acme's node back, the refused run does not start by itself, and it finishes once Start is pressed again |
| `past-due-and-paid` | while Acme's run holds its first task, a signed `customer.subscription.updated` notification says Acme is past due: the hub reads that back from Stripe and holds Acme (`billing_past_due`). The run finishes the task, stops before the second, and Acme's node goes. A signed `invoice.paid` releases Acme, and the hub resumes the run itself; the second task finishes |
| `forged-and-replayed-webhooks` | with Acme's subscription past due at Stripe, notifications signed with another secret, signed over another body, signed eleven minutes too early or too late, or unsigned, are each refused with 401, recorded as `billing.webhook.refuse`, and make the hub read nothing from Stripe. The genuine one is applied; the same delivery again is answered as a replay without a second read. At PayPal, a delivery changed after it was signed is refused by PayPal's verification API, one transmitted five days ago is refused without asking the API, and a genuine one delivered twice is acted on once |
| `node-lifetimes` | once no node is kept warm, every node the cloud made is in the hub's record under its own customer's pool, with its scale set instance, size and region, created between the cloud's request and the node coming up and deleted within 90 seconds of the cloud removing it. The hub's estimate of each customer's node-hours today is those lives exactly, at the price list's price |
| `actuals-replace-estimates` | Cost Management bills today's hours of each customer's scale set, a disk tagged with Globex's pool today and yesterday, a public IP tagged with Acme alone yesterday, and an untagged load balancer. After a sync, each customer's days are billed at exactly what the cloud billed for its own resources and are final, the disk is Globex's and the public IP Acme's, Acme's markup (10%) is a line of its own, no estimate stands for today, the estimates replaced are the ones made, the estimate events and their reversals net to zero in the ledger, and the load balancer is the provider's overhead |
| `exactly-once-across-restarts` | a run of Acme's holds its task, so its executor time is metered while the hub is killed after Stripe applied a meter event of it and before the hub heard back. The hub is started again, adopts the run, and the run finishes. Every report in Acme's journal is sent; each usage report is one meter event under its own identifier, for Acme's Stripe customer, at the end of its hour, and the reports of each hour and kind add up to the ledger's; each pass-through report is one invoice item, and they add up to the billed figure and markup of each final day. The held request was applied once and answered again from Stripe's idempotency memory. Then Globex is unlinked from PayPal: its closing invoice is held the same way after PayPal made it, the hub is killed and restarted, and the hub has made one invoice for Globex at PayPal, sent once to its billing contact, whose executor time line matches the ledger and whose Azure lines match the final days before the one it was made on. Nothing of Acme's is at PayPal, and nothing of Globex's at Stripe |

## Running it

```bash
make test-serviceprovider
```

or, with the knobs:

```bash
CLOOP_SERVICEPROVIDER_E2E=1 \
  go test ./tests/serviceprovider/ -run '^TestServiceProviderEndToEnd$' -count=1 -v -timeout 40m
```

| variable | meaning |
| --- | --- |
| `CLOOP_SERVICEPROVIDER_E2E` | required: without it the test skips |
| `CLOOP_SERVICEPROVIDER_E2E_BIN` | a static build of `./tests/serviceprovider/sphub` (`CGO_ENABLED=0 go build -o … ./tests/serviceprovider/sphub`); unset, one is built |
| `CLOOP_SERVICEPROVIDER_E2E_DATA_DIR` | a directory for the nodes' data: their image stores and the cluster's database. Unset, docker's anonymous volumes, removed with each node |
| `CLOOP_SERVICEPROVIDER_E2E_KEEP` | leave the cluster, its network and the hub's directory behind |

It needs docker that can run privileged containers, `kubectl`, `helm`, and
the `rancher/k3s` image the suite pins (pulled on first use, about 250 MB).
Each node takes a few hundred megabytes of memory; at most four run at once.
It takes about ten minutes, most of it nodes coming up and going, and the
hub's billing passes, which run once a minute. CI runs it in the
`service-provider` job.

The test makes one docker network, `cloop-sp-<stamp>`, and every container on
it carries the label `cloop.e2e=cloop-sp-<stamp>`. It removes them all, with
their volumes, when it ends, and the runner image is removed from the docker
daemon as soon as it is saved for the nodes.
