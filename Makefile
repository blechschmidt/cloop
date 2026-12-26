.PHONY: build test test-unit test-e2e test-e2e-update test-isolation test-egressinject test-demo test-projectmove test-serviceprovider test-schedule test-openrouter e2e-stack fuzz bench lint lint-tool lint-version clean \
        docs-api docs-audit docs-credentials docs-check docs-stage docs-site docs-demo demo-fixtures docs-serve docs-freshness \
        release-dist changelog-check requirements-check \
        terraform-test terraform-validate

BINARY := cloop

# The Go toolchain, taken from PATH rather than hardcoded to an absolute path.
#
# It was /usr/local/go/bin/go, which is where this project's toolchain lives on
# a developer box and nowhere on a GitHub runner: setup-go installs into the
# tool cache and puts that on PATH. So `make bench` died with "no such file or
# directory" before running a single benchmark, and the Benchmarks job had
# never once passed — failing in 0.0s, which looks nothing like the benchmark
# regression the job exists to catch. The docs jobs kept passing throughout,
# because their targets are pure Python and never expand $(GO).
#
# PATH is also the more correct source on CI even where an absolute path would
# resolve: it yields the toolchain setup-go pinned from go.mod, whereas
# /usr/local/go/bin/go would be whatever the runner image ships, quietly
# bypassing the pin that ci.yml's vulnerability scan asserts is in effect.
#
# Override when the toolchain is not on PATH:  make build GO=/usr/local/go/bin/go
GO ?= go

# Documentation site. The toolchain is pure Python and pinned in
# website/requirements.txt; no Go is involved, and the venv lives under dist/
# so `make clean` and .gitignore only need to know about one directory.
DIST := dist
DOCS_VENV := $(DIST)/docs-venv
DOCS_MKDOCS := $(DOCS_VENV)/bin/mkdocs
DOCS_PORT ?= 8000
# How far the published site may lag main's docs-touching commits before
# `make docs-freshness` (and the scheduled workflow that runs it) fails.
DOCS_MAX_LAG_HOURS ?= 6

# golangci-lint, pinned: CI's Lint job installs it with `make lint-tool` and runs
# `make lint`, so a finding there is a finding here. Bump it in this one place,
# and fix what the new version reports in the same change. Installed into
# dist/tools under a versioned name, so a bump reinstalls and nothing on PATH is
# consulted.
GOLANGCI_LINT_VERSION := v2.14.0
GOLANGCI_LINT := $(DIST)/tools/golangci-lint-$(GOLANGCI_LINT_VERSION)

# Per-target fuzz time. 30s is enough to catch shallow panics on every parser
# without making the target painful to run locally; CI may set a longer budget.
FUZZTIME ?= 30s

## build: compile the cloop binary
build:
	$(GO) build -o $(BINARY) .

## icons: re-rasterise the favicon set from pkg/ui/assets/icon.svg
##
## Only needed after editing icon.svg — the rendered PNGs and the ICO are
## committed, because `go build` must work without an SVG toolchain and
## //go:embed cannot run a converter. TestIconsAreInSyncWithTheirSource fails
## if the mark is edited without running this.
##
## Requires librsvg2-bin and python3-pil.
icons:
	@./scripts/build-icons.sh

## test: run all tests (unit + e2e + the hostile-run suite + the proxy-only
##       credential suite + the schedules suite + the OpenRouter suite + the
##       docs demo)
test: test-unit test-e2e test-isolation test-egressinject test-schedule test-openrouter test-demo

## test-unit: run unit tests with race detector and coverage, the packages
##            CI's race step tests in the order it tests them (longest first;
##            see scripts/race-packages.sh), under the same -timeout. CI
##            splits pkg/ui and pkg/orchestrator into shard jobs of their own
##            (scripts/test-shards.py); here each runs whole, in one binary.
RACE_TIMEOUT ?= 30m
test-unit:
	pkgs=$$(GO=$(GO) ./scripts/race-packages.sh) && \
		$(GO) test -race -timeout $(RACE_TIMEOUT) -coverprofile=coverage.out -covermode=atomic $$pkgs

## test-e2e: run end-to-end integration tests against the built binary
test-e2e: build
	$(GO) test -v -timeout 120s ./tests/e2e/

## test-e2e-update: regenerate golden files from current binary output
test-e2e-update: build
	$(GO) test -v -timeout 120s ./tests/e2e/ -update

## test-isolation: attack one project from another's run on the hub's own
##                 host, a device and a container executor, with a stand-in
##                 harness that has turned hostile (tests/isolation; needs git
##                 and Landlock, and docker for the container). Builds cloop
##                 unless CLOOP_ISOLATION_BIN names one.
test-isolation:
	CLOOP_ISOLATION_CONTAINER_E2E=1 $(GO) test ./tests/isolation/ -count=1 -v -timeout 20m

## test-egressinject: a run on a container executor uses proxy-only credentials
##                    of every scheme against local services, and attacks
##                    them, and no value of any credential is anywhere in its
##                    sandbox (files, environments, memory), its logs,
##                    attachments, event history or pushed commits
##                    (tests/egressinject; needs docker and git). Builds a
##                    static cloop unless CLOOP_EGRESSINJECT_BIN names one.
test-egressinject:
	CLOOP_EGRESSINJECT_E2E=1 $(GO) test ./tests/egressinject/ -count=1 -v -timeout 20m

## test-demo: the documentation site's dashboard demo (tests/demo). Its
##            fixtures answer every read the dashboard makes and give nothing
##            away, and in headless Chrome every tab and admin dialog draws,
##            fits at phone, tablet and desktop widths, sends nothing off the
##            local server and refuses every write. The browser half needs
##            Chrome, node and python3, and skips without them.
test-demo:
	$(GO) test ./tests/demo/ -count=1 -v -timeout 20m

## test-projectmove: move a project with work in flight from the hub to a
##                   container executor, on to a device and back, and kill the
##                   hub mid-seed (tests/projectmove; needs git, and docker for
##                   the round trip). Builds a static cloop unless
##                   CLOOP_PROJECTMOVE_BIN names one.
test-projectmove:
	CLOOP_PROJECTMOVE_E2E=1 $(GO) test ./tests/projectmove/ -count=1 -v -timeout 20m

## test-schedule: a project's schedules end to end (tests/schedule), on hub
##                processes with single sign-on that fire schedules by a clock
##                the suite moves: a firing on time creates one task, whose run
##                finishes on the project's executor acting for the schedule's
##                owner; a firing while that task runs is skipped; a hub
##                stopped across two firings creates one catch-up task; an
##                owner removed from the project turns the schedule off; a
##                held customer and a spent budget skip a firing with that
##                reason; two members never fire twice, with the leader killed
##                or frozen mid-firing. Needs sh and Landlock (Linux 6.2 or
##                later); builds the suite's cloop unless CLOOP_SCHEDULE_BIN
##                names one.
test-schedule:
	CLOOP_SCHEDULE_E2E=1 $(GO) test ./tests/schedule/ -run '^TestSchedulesEndToEnd$$' -count=1 -v -timeout 15m

## test-openrouter: OpenRouter runs end to end (tests/openrouter), on a hub
##                  with single sign-on, an enrolled device and a stand-in for
##                  openrouter.ai with TLS: a run completes through the hub's
##                  model relay with its starter's own key, which is in no
##                  sandbox environment, file, log, event row or provider call
##                  row; each generation is charged once on the usage ledger;
##                  a 402 fails the task with the reason; a person with no key
##                  is refused with a 409 before anything is dispatched. Needs
##                  only Linux; builds cloop unless CLOOP_OPENROUTER_BIN names
##                  one.
test-openrouter:
	CLOOP_OPENROUTER_E2E=1 $(GO) test ./tests/openrouter/ -run '^TestOpenRouterEndToEnd$$' -count=1 -v -timeout 15m

## test-serviceprovider: a hub one provider runs for two customers, end to end
##                       (tests/serviceprovider): each customer's runs on its
##                       own tainted nodes, which a fake Azure brings up as k3s
##                       agents for the executor controller; node-hour
##                       estimates replaced one for one by the fake Cost
##                       Management's figures; usage and cloud cost reaching
##                       fake Stripe and PayPal exactly once across hub
##                       restarts; a hard budget holding one customer while
##                       the other's run goes on, and a past-due account
##                       holding its customer until it pays; forged and stale
##                       webhooks refused, and a repeated one acted on once.
##                       Needs docker (privileged containers), kubectl and
##                       helm; builds the suite's cloop unless
##                       CLOOP_SERVICEPROVIDER_E2E_BIN names one.
test-serviceprovider:
	CLOOP_SERVICEPROVIDER_E2E=1 $(GO) test ./tests/serviceprovider/ -run '^TestServiceProviderEndToEnd$$' -count=1 -v -timeout 40m

## e2e-stack: bring up the docker-compose evaluation stack, run one real task
##            through a remote executor, and tear it down.
##
## This is the test the unit suite cannot be: it boots the hub, the identity
## provider, the TLS proxy and an executor as separate containers, and proves
## the thing they exist for end to end — the readiness gate goes red with
## nothing to dispatch to, an executor enrolls itself with a bootstrap token,
## and a task runs on it against a source tree it fetched over https.
##
## Needs docker with the compose plugin. KEEP=1 leaves the stack up for
## poking at afterwards.
e2e-stack:
	./deploy/eval/e2e.sh

## fuzz: run each fuzz target for $(FUZZTIME) (default 30s) — see CONTRIBUTING.md
##       targets: pkg/config, pkg/planio (yaml/json/toml), pkg/state, pkg/pm,
##                pkg/configvalidate, none of which should panic on hostile
##                input; two agreements — the doctor's redirect verdict is
##                startup's (pkg/hubdoctor), and every callback path startup
##                accepts is one the router serves (pkg/ui); and one guarantee —
##                no listen address lets a hub without sign-in off loopback
##                (pkg/exposure); the frame a Kubernetes Pod returns its
##                project result in, read out of a log the workload writes
##                (pkg/executor/resultframe); and the forge-host binding — no
##                workspace credential is bound to a host other than its
##                grant's (pkg/executor/gitcreds), and the one host comparison
##                every path uses is stable and folds nothing a resolver would
##                not (pkg/forgehost); and the git proxy's pack reader, which
##                never hands the forge a pack it refused (pkg/gitproxy); and
##                the requirements spec file, which the hub parses as an
##                executor sent it and an export must write back exactly
##                (pkg/requirements); and the model's drafted requirements,
##                read strictly and held to a requirement's bounds whatever
##                the answer (pkg/requirements, Task 20462); and the cron
##                engine behind schedules, whose expressions a person types
##                and whose firings must land on a matching wall-clock time
##                or the instant the clocks jump past one, in every zone
##                (pkg/schedule, Task 20544).
##
## This list is the single source of truth. CI's Parser fuzzing job runs this
## same target with a shorter budget rather than repeating the targets in YAML,
## so a target added here is gated there without a second edit — which is what
## CONTRIBUTING.md has always told contributors to expect, and what was not
## previously true: the first seven were defined, documented, and run by nothing.
FUZZ_TARGETS := \
	./pkg/config/:FuzzLoadConfig \
	./pkg/planio/:FuzzImportYAML \
	./pkg/planio/:FuzzImportJSON \
	./pkg/planio/:FuzzImportTOML \
	./pkg/state/:FuzzMigrateLegacyJSON \
	./pkg/pm/:FuzzParseDeadline \
	./pkg/configvalidate/:FuzzValidate \
	./pkg/hubdoctor/:FuzzRedirectVerdictMatchesStartup \
	./pkg/ui/:FuzzOIDCCallbackRoutes \
	./pkg/exposure/:FuzzDecideNeverOpensAnOpenHub \
	./pkg/executor/resultframe/:FuzzScanner \
	./pkg/executor/resultframe/:FuzzRoundTrip \
	./pkg/executor/gitcreds/:FuzzNoCredentialLeavesItsGrantsHost \
	./pkg/forgehost/:FuzzCanonical \
	./pkg/gitproxy/:FuzzPackScan \
	./pkg/requirements/:FuzzParseSpecFile \
	./pkg/requirements/:FuzzSpecFileRoundTrip \
	./pkg/requirements/:FuzzParseDraftAnswer \
	./pkg/egressbroker/:FuzzParseAuthChallenges \
	./pkg/schedule/:FuzzParse \
	./pkg/schedule/:FuzzNext \
	./pkg/provider/claudecode/:FuzzEventStream

## Through scripts/fuzz-ci.sh rather than a `go test -fuzz` per line, because
## two of its distinctions matter locally as much as in CI: Go intermittently
## reports a clean -fuzztime expiry as a failure (golang/go#72104), and a
## committed regression seed is not a fresh finding. Both are in the script's
## header.
fuzz:
	@GO=$(GO) FUZZTIME=$(FUZZTIME) ./scripts/fuzz-ci.sh $(FUZZ_TARGETS)

## bench: benchmark the hub control-plane hot paths
##
## Covers the things whose cost scales with something no operator sets
## deliberately: the wire snapshot and WebSocket fanout (pkg/ui), the
## hash-chained audit trail and plan persistence (pkg/statedb), per-identity
## quota admission (pkg/quota), and a page of a project's Event History at two
## journal sizes ten times apart (pkg/ui), which should cost the same.
##
## Deliberately not run under -race: the detector inflates every number by
## roughly an order of magnitude and unevenly, so a race-instrumented
## benchmark measures the instrumentation. Correctness under concurrency is
## the unit suite's job (see TestConcurrentAdmissionNeverOverAdmits).
##
## BENCHTIME tunes the per-benchmark budget. The default is what CI uses —
## enough to keep them compiling and to catch an order-of-magnitude blowup,
## not enough for a number worth quoting. For a real measurement, run with a
## time budget on an idle machine:
##
##     make bench BENCHTIME=2s BENCH=BenchmarkBroadcastStateDiff
##
## BENCH selects a subset by regexp (default: all).
BENCHTIME ?= 10x
BENCH ?= .
bench:
	$(GO) test -run='^$$' -bench='$(BENCH)' -benchtime=$(BENCHTIME) -benchmem \
		-timeout 30m ./pkg/ui/ ./pkg/statedb/ ./pkg/quota/

## lint: staticcheck's SA checks, unused and ineffassign over the whole module,
##       tests included, as CI's Lint job runs them (.golangci.yml says what is
##       enabled and why errcheck is not). Installs the pinned linter first.
##
## The first run on a machine type-checks the module and its dependencies and
## takes a minute or two; later runs reuse golangci-lint's cache and take
## seconds. LINT_ARGS passes extra flags, e.g. LINT_ARGS=--new-from-rev=origin/main.
LINT_ARGS ?=
lint: $(GOLANGCI_LINT)
	$(GOLANGCI_LINT) run $(LINT_ARGS) ./...

## lint-tool: install the pinned golangci-lint into dist/tools (once per version)
lint-tool: $(GOLANGCI_LINT)

## lint-version: print the pinned golangci-lint version (CI keys its caches on it)
lint-version:
	@echo $(GOLANGCI_LINT_VERSION)

# `go install` with a GOBIN of its own, then a rename: the binary carries its
# version in its name, so `make lint` after a bump cannot run the old one.
$(GOLANGCI_LINT):
	@mkdir -p $(DIST)/tools/.install
	GOBIN=$(abspath $(DIST)/tools/.install) $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv $(DIST)/tools/.install/golangci-lint $@
	@rmdir $(DIST)/tools/.install

# ---------------------------------------------------------------------------
# Documentation site (https://blechschmidt.github.io/cloop/)
# ---------------------------------------------------------------------------
# The site is not a second copy of the docs: scripts/build-docs.py stages this
# repository's own Markdown, mirroring the repository layout so the relative
# links between pages survive, and derives the navigation from docs/README.md.
# CI runs these same targets, so a local build and the published site cannot
# drift.

$(DOCS_VENV): website/requirements.txt
	@echo "==> creating the documentation venv from website/requirements.txt"
	@python3 -m venv $(DOCS_VENV)
	@$(DOCS_VENV)/bin/pip install --quiet --upgrade pip
	@$(DOCS_VENV)/bin/pip install --quiet -r website/requirements.txt
	@touch $(DOCS_VENV)

## docs-api: regenerate docs/reference/http-api.md from the route tables
#
# The page is generated rather than written, so this is the only correct way to
# change it. `go test ./tests/docs` fails when the checked-in copy no longer
# matches the routes pkg/ui and pkg/apiserver register.
docs-api:
	@$(GO) test ./tests/docs -run TestHTTPAPIReference -update -count=1
	@echo "==> regenerated docs/reference/http-api.md"

## docs-audit: regenerate docs/reference/audit-events.md from the action registry
#
# Same arrangement as docs-api, for the same reason: the page is rendered from
# pkg/auditaction rather than written, so this is the only correct way to change
# it. `go test ./tests/docs` fails when the checked-in copy stops matching the
# registry, and `go test ./tests/arch` fails when an emission site names an
# action the registry does not have.
docs-audit:
	@$(GO) test ./tests/docs -run TestAuditEventsReference -update-audit -count=1
	@echo "==> regenerated docs/reference/audit-events.md"

## docs-credentials: regenerate docs/reference/credential-patterns.md from the
## credential registry
#
# Same arrangement again: the page lists what pkg/redact's detectors match, so
# it is rendered from them, and `go test ./tests/docs` fails when the checked-in
# copy stops matching.
docs-credentials:
	@$(GO) test ./tests/docs -run TestCredentialPatternsReference -update-credentials -count=1
	@echo "==> regenerated docs/reference/credential-patterns.md"

## docs-check: structural check — every page indexed, every relative link resolves
docs-check:
	@./scripts/check-docs.sh

## terraform-validate: fmt and validate the deployment Terraform modules
## terraform-test:     the above, plus their unit tests
##
## The modules provision an identity provider, not cloop, so `go test` cannot
## see them at all — and a broken one fails at `terraform apply` on an
## operator's tenant, which is the worst place to find out. `terraform test`
## mocks the provider, so this needs no Azure credentials and no network beyond
## the provider download.
##
## Two targets because they have different floors, and the difference is a
## claim worth checking. A *consumer* needs whatever the module's
## required_version says (1.5); running the tests needs 1.7, where
## mock_provider was introduced. CI runs validate at the declared floor and the
## full suite at 1.7 and at latest — which is not belt-and-braces: `&&`
## short-circuits on 1.15 and not on 1.9, and a test that read an optional
## attribute passed locally and failed in CI for exactly that reason.
##
## Neither replaces tests/docs/terraform_azure_test.go: that gates the module
## against *cloop* (the callback route, the role ladder, the config keys),
## which Terraform cannot check and Go can. These gate it against itself.
TF ?= terraform
TF_MODULES := deploy/terraform/azure-entra-id deploy/terraform/azure-entra-id/modules/key-vault-kms

terraform-validate:
	@command -v $(TF) >/dev/null 2>&1 || { \
	  echo "==> $(TF) not installed — skipping (CI gates this; see .github/workflows/ci.yml)"; \
	  exit 0; \
	}
	@$(TF) version | head -1
	@for m in $(TF_MODULES); do \
	  echo "==> $$m: fmt"; \
	  $(TF) fmt -check -recursive -diff $$m || { \
	    echo "::error::$$m is not terraform-fmt clean — run: $(TF) fmt -recursive $$m"; exit 1; }; \
	  echo "==> $$m: init"; \
	  $(TF) -chdir=$$m init -backend=false -input=false >/dev/null || exit 1; \
	  echo "==> $$m: validate"; \
	  $(TF) -chdir=$$m validate || exit 1; \
	  for ex in $$m/examples/*/; do \
	    [ -d "$$ex" ] || continue; \
	    echo "==> $$ex: validate"; \
	    $(TF) -chdir=$$ex init -backend=false -input=false >/dev/null || exit 1; \
	    $(TF) -chdir=$$ex validate || exit 1; \
	  done; \
	done

terraform-test: terraform-validate
	@command -v $(TF) >/dev/null 2>&1 || exit 0
	@for m in $(TF_MODULES); do \
	  echo "==> $$m: test"; \
	  $(TF) -chdir=$$m test || exit 1; \
	done

## docs-stage: assemble dist/docs-src and dist/mkdocs.yml from docs/ and README.md
docs-stage:
	@python3 scripts/build-docs.py

## docs-site: build the documentation site into dist/docs-site (strict),
##            the dashboard demo at dist/docs-site/demo included
docs-site: $(DOCS_VENV) docs-check docs-stage
	@echo "==> mkdocs build --strict"
	@$(DOCS_MKDOCS) build --strict -f $(DIST)/mkdocs.yml
	@$(MAKE) --no-print-directory docs-demo
	@echo "==> site built: $(DIST)/docs-site/index.html"

## docs-demo: build the dashboard demo into dist/docs-site/demo
##
## The real dashboard, copied out of pkg/ui/assets the way pkg/ui/static.go
## assembles it, behind website/demo/shim.js: a stand-in for the hub that
## answers reads from website/demo/fixtures, refuses every write and lets
## nothing leave the page. scripts/build-demo.py says what it adds and why.
## docs-site runs this after mkdocs, which empties the site directory first;
## run alone, it rebuilds only the demo. Python only, like the rest of the site.
## To look at it, serve the site directory and open /demo/:
##
##     python3 -m http.server -d dist/docs-site 8000
docs-demo:
	@python3 scripts/build-demo.py --out $(DIST)/docs-site/demo

## demo-fixtures: record the demo's fixtures (website/demo/fixtures) again
##
## Runs three made-up projects through a throwaway hub with single sign-on in
## a fresh directory under /tmp, fills its admin surfaces through its API,
## walks the dashboard as an administrator in headless Chrome, and writes what
## the hub answered, scrubbed of paths, hosts, credentials and real times.
## Needs root, Chrome and node 22, and about ten minutes; see
## scripts/demo/README.md. tests/demo fails when the dashboard gains a read
## the fixtures do not answer. Not a CI job, for the reason screenshots is not.
demo-fixtures:
	@./scripts/demo/record-fixtures.sh

## docs-freshness: fail when the published site lags main's docs-touching
##                 commits by more than DOCS_MAX_LAG_HOURS (default 6)
##
## Reads the build stamp (build.json, written by scripts/build-docs.py) off
## https://blechschmidt.github.io/cloop/, fetches main, and names any docs.yml
## run that is waiting or pending, and since when. A deploy GitHub holds fails
## nothing — the site just stops changing — so this is how a held or failing
## deploy becomes visible. .github/workflows/docs-freshness.yml runs it every
## three hours; it is deliberately not part of CI, because a hold on GitHub's
## side is not something a diff can fix. Set GITHUB_TOKEN to lift the
## unauthenticated API limit.
docs-freshness:
	@python3 scripts/docs-freshness.py --max-lag-hours $(DOCS_MAX_LAG_HOURS)

## changelog-check: fail when a feat, fix or perf commit since the latest release
##                  tag names a task no line added to CHANGELOG.md names
##
## CI's changelog job, run locally before pushing. The release notes and the
## Released installer workflow's 14-day gate on security fixes both read
## CHANGELOG.md, and neither can see an entry nobody wrote. Needs the whole
## history and the tags; reads git only.
changelog-check:
	@python3 scripts/changelog-coverage.py

## requirements-check: check cloop's own requirements, .cloop/requirements.yaml,
##                     as CI's requirements job does
##
## Every guarantee cloop's documentation makes that a test can show — the hub
## starts no process on its own host but through an executor, every mutating
## route enforces RBAC through authz.Enforced, migrations stay additive, … — is
## a requirement there, pointing at the test that proves it (Task 20466). This
## builds cloop from the checkout, lints the spec and runs
## `cloop requirements check --file .cloop/requirements.yaml --json`, which
## exits 1 when a requirement is unfulfilled or could not be checked. It runs
## hermetically: a fresh HOME, every CLOOP_* variable unset, Go's caches kept
## (scripts/requirements-check.sh says what and why). Needs the whole history and
## the tags, as changelog-check does. A new guarantee needs a requirement and a
## test: CONTRIBUTING.md, "Guarantees are requirements".
requirements-check:
	@GO=$(GO) ./scripts/requirements-check.sh

## screenshots: rebuild docs/screenshots/ from a throwaway demo hub
##
## Boots a hub that has never seen a real project, photographs it with headless
## Chromium, and destroys it — so a published image cannot carry somebody's
## work. Needs Chrome and node; see scripts/screenshots/README.md. Deliberately
## not a CI job: images that regenerate on every push are a binary diff on
## every push.
screenshots:
	@GO=$(GO) ./scripts/screenshots/capture.sh

## docs-serve: live-preview the documentation site (http://127.0.0.1:$(DOCS_PORT)),
##             without the dashboard demo, which mkdocs does not build (see docs-demo)
docs-serve: $(DOCS_VENV) docs-stage
	@echo "==> mkdocs serve on http://127.0.0.1:$(DOCS_PORT)  (re-run to pick up docs/ edits)"
	@$(DOCS_MKDOCS) serve --strict -f $(DIST)/mkdocs.yml -a 127.0.0.1:$(DOCS_PORT)

## release-dist: build the release artifacts for VERSION into dist/release
##
## The same script the Release workflow runs, so a release can be reproduced
## and inspected locally before a tag is pushed — which is the only way to
## find out that a platform stopped compiling before users do.
##
##     make release-dist VERSION=v0.0.1
##
## Produces one cloop_<version>_<os>_<arch>.tar.gz per platform plus a
## checksums.txt, in the layout `cloop upgrade` expects to find on the release.
## Tarballs are reproducible: the same commit and version yield identical
## bytes, so these checksums can be compared against the published ones.
release-dist:
	@test -n "$(VERSION)" || { echo "usage: make release-dist VERSION=v0.0.1"; exit 2; }
	@GO=$(GO) ./scripts/build-release.sh $(VERSION) $(DIST)/release

## clean: remove build artifacts, coverage reports, the documentation site and
##        the pinned linter (all under dist/)
clean:
	rm -f $(BINARY) coverage.out
	rm -rf $(DIST)
