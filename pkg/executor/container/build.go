package container

// build.go implements the two image operations a per-project sandbox needs:
// pinning a reference to a digest, and baking a project's `setup:` commands
// into a derived image.
//
// # Why pin
//
// `image: python:3.12` names a moving target. The tag is repointed on every
// patch release, so the same task, the same commit and the same sandbox.yaml
// produce a different environment depending on when they ran — and the run that
// worked in March is not reproducible in June. Resolving the tag once and
// running the digest makes the task artifact a record of what actually
// executed rather than of what was asked for.
//
// # Why build here rather than expect a pre-built image
//
// The alternative to `setup:` is telling every project to publish its own image
// to a registry the hub can pull from, which means a registry, credentials, and
// a CI pipeline before a repo can pin `pip install -r requirements.txt`. The
// build is content-addressed and therefore happens once per unique (base,
// setup) pair; steady state is an `image inspect` that hits the local store.
//
// The build inherits the run's network posture rather than the daemon's
// default. That is load-bearing: `setup:` is repo-controlled, and a build with
// unconditional egress would be a way for a pull request to reach the network
// from inside a deployment whose whole configuration says it may not.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/blechschmidt/cloop/pkg/executor"
	"github.com/blechschmidt/cloop/pkg/imagepolicy"
)

// DerivedImagePrefix is the repository derived sandbox images are tagged under.
// "localhost/" keeps podman from treating the name as a Docker Hub reference
// and trying to pull it.
const DerivedImagePrefix = "localhost/cloop-sandbox"

// LabelDerivedFrom and LabelSetupHash are stamped onto derived images so an
// operator running `podman images --filter label=...` can tell what a
// cloop-sandbox tag was built from, and `podman image prune` decisions are
// informed rather than guessed.
const (
	LabelDerivedFrom = "io.cloop.sandbox.base"
	LabelSetupHash   = "io.cloop.sandbox.setup"
)

// buildTimeout bounds a derived-image build. Dependency installs are genuinely
// slow — a cold `pip install` on a large requirements file is minutes — so the
// bound is generous, but it must exist: a `setup:` command that reads stdin or
// waits on a lock would otherwise hang the build forever, and with it whichever
// caller triggered the first run of that sandbox.
const buildTimeout = 30 * time.Minute

// imageInspectTimeout bounds the digest lookups, which are local store reads.
const imageInspectTimeout = 30 * time.Second

// ImageIdentity is what a reference resolved to locally.
type ImageIdentity struct {
	// Ref is the reference as requested.
	Ref string
	// RepoDigest is the registry-reproducible "repo@sha256:..." form, empty
	// when the image has none — true for locally-built images, and for images
	// loaded from a tarball.
	RepoDigest string
	// ID is the local content ID ("sha256:..."), always present for an image
	// that exists locally.
	ID string
	// Labels are the image's own labels, nil when it has none. Read for
	// org.cloop.harnesses (imagepolicy.HarnessesLabel): what the image says it
	// carries, checked against the harness a workload needs (Task 20450).
	Labels map[string]string
	// Provenance is what the check of one of cloop's own images found (Task
	// 20453): the digest that runs, and whether cosign verified it. Nil for
	// any other image. A derived image built over a verified base carries the
	// base's: setup: adds layers, it cannot change what they were built on.
	Provenance *imagepolicy.Provenance
}

// Pinned returns the strongest reference that still resolves to this exact
// image: the repo digest when there is one, otherwise the reference as given.
//
// It deliberately does not fall back to the bare image ID. Running by ID works,
// but it produces a container whose image field is a hash with no repository,
// which makes every downstream artifact — logs, `podman ps`, the run record —
// unable to say what was executed. A tag that could move is a worse pin but a
// better record, and the artifact stores the ID alongside it either way.
func (i ImageIdentity) Pinned() string {
	if i.RepoDigest != "" {
		return i.RepoDigest
	}
	return i.Ref
}

// InspectImage resolves ref against the local image store.
//
// A missing image is an error naming the pull command, because the driver never
// pulls implicitly: an implicit pull turns a cold start into an unbounded
// network wait inside an HTTP handler, and turns a typo'd sandbox.yaml into a
// registry request from the hub.
func InspectImage(ctx context.Context, rt Runtime, ref string) (ImageIdentity, error) {
	if err := ValidateImageRef(ref); err != nil {
		return ImageIdentity{}, err
	}
	// Both runtimes expose .RepoDigests, .Id and .Config on `image inspect`;
	// unlike the `info` schema, this part of the API is common to them. The
	// separator keeps the values apart; the configuration is the one that needs
	// a JSON decode, and comes last so nothing in it can split the others.
	//
	// The whole configuration rather than {{json .Config.Labels}}: docker
	// renders .Config as a map and its templates fail on a missing key, and an
	// image with no labels at all — alpine:3.20 among them — has no Labels key,
	// so the narrower template made every such image read as absent.
	//
	// Every repo digest, not the first (Task 20453): an image held under two
	// repositories, or podman's index and platform digests for one pull, list
	// several, and the one that names ref's own repository is the one a
	// signature on that repository is over.
	const format = "{{json .RepoDigests}}\x1f{{.Id}}\x1f{{json .Config}}"
	res, err := runCLITimeout(ctx, rt, imageInspectTimeout, "image", "inspect", "--format", format, "--", ref)
	if err != nil {
		return ImageIdentity{}, fmt.Errorf("container: inspect image %s: %w", ref, err)
	}
	if res.ExitCode != 0 {
		// "This image is absent" is only one of the two things a failed
		// inspect can mean, and it was reported for both. An engine that
		// cannot be driven at all — a rootless podman under a unit that
		// forbids user namespaces, a docker socket the caller cannot open —
		// fails this command the same way an absent image does, and the
		// operator was told to pull an image that was already in the store,
		// with the engine's real complaint trailing after a diagnosis that
		// contradicted it. So before blaming the image, ask whether the
		// engine answers at all. One extra call, on the failure path only.
		if why, down := engineUnreachable(ctx, rt); down {
			return ImageIdentity{}, fmt.Errorf(
				"container: %s cannot be driven from here, so image %s could not be looked up "+
					"(the image may well be present): %s", rt.Name, ref, why)
		}
		return ImageIdentity{}, fmt.Errorf(
			"container: image %s is not present locally (fix: %s pull %s): %s",
			ref, rt.Name, ref, firstLine(res.Stderr))
	}
	parts := strings.SplitN(strings.TrimSpace(res.Stdout), "\x1f", 3)
	id := ImageIdentity{Ref: ref, RepoDigest: pickRepoDigest(ref, strings.TrimSpace(parts[0]))}
	if len(parts) >= 2 {
		id.ID = normalizeImageID(strings.TrimSpace(parts[1]))
	}
	if len(parts) == 3 {
		// Unreadable labels are no labels: the image carries what it carries
		// either way, and "unknown" is the answer an image without the label
		// gets too.
		var cfg struct {
			Labels map[string]string `json:"Labels"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(parts[2])), &cfg) == nil {
			id.Labels = cfg.Labels
		}
	}
	return id, nil
}

// pickRepoDigest chooses, from the repo digests an inspect printed, the one
// for ref's own repository, else the first. raw is the JSON list the template
// renders — or, from a runtime stand-in that prints one digest, that digest.
func pickRepoDigest(ref, raw string) string {
	var digests []string
	switch {
	case raw == "" || raw == "null" || raw == "[]":
		return ""
	case strings.HasPrefix(raw, "["):
		if json.Unmarshal([]byte(raw), &digests) != nil {
			return ""
		}
	default:
		digests = []string{raw}
	}
	want := ""
	if parsed, err := imagepolicy.ParseReference(ref); err == nil {
		want = parsed.Name()
	}
	for _, d := range digests {
		if name, _, ok := strings.Cut(strings.TrimSpace(d), "@"); ok && want != "" && name == want {
			return strings.TrimSpace(d)
		}
	}
	for _, d := range digests {
		if d = strings.TrimSpace(d); d != "" {
			return d
		}
	}
	return ""
}

// normalizeImageID puts a content ID in the algorithm-prefixed form.
//
// The two runtimes disagree: `docker image inspect --format {{.Id}}` yields
// "sha256:bf85…" and podman yields a bare "bf85…". Both are accepted as
// references by their own runtime, so the difference is invisible until
// something downstream tries to *read* the value — SandboxRecord.Pinned()
// looking for a digest, an operator diffing two artifacts — and then the same
// image looks like two different ones depending on which runtime ran it.
func normalizeImageID(id string) string {
	if id == "" || strings.Contains(id, ":") {
		return id
	}
	return "sha256:" + id
}

// ResolveImage implements executor.ImageResolver: it returns ref pinned to a
// digest where one is available.
func (e *Executor) ResolveImage(ctx context.Context, ref string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(ref) == "" {
		ref = e.opts.Image
	}
	id, err := InspectImage(ctx, e.rt, ref)
	if err != nil {
		return "", err
	}
	return id.Pinned(), nil
}

// ResolveDigest implements imagepolicy.Resolver against the local image store.
//
// It reports imagepolicy.ErrNoDigest rather than an error when the image is
// present but carries no repo digest, which is the case for anything built
// locally or loaded from a tarball. The two outcomes need opposite handling —
// one means "nothing to pin to", the other means "the image is not here" — and
// collapsing them would make a missing image look like an unsigned one.
func (e *Executor) ResolveDigest(ctx context.Context, ref string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	id, err := InspectImage(ctx, e.rt, ref)
	if err != nil {
		return "", err
	}
	_, digest, ok := strings.Cut(id.RepoDigest, "@")
	if !ok || digest == "" {
		return "", fmt.Errorf("%w: %s has no repo digest in the local store", imagepolicy.ErrNoDigest, ref)
	}
	return digest, nil
}

// authorizeImage applies the hub's image trust policy to a project-supplied
// image reference, returning the reference the workload must actually run.
//
// It is called before the image is inspected, built from, or run — "before
// pull/run" in the literal sense that nothing has touched the reference yet.
// The returned string is digest-pinned whenever the store can resolve one, and
// everything downstream uses that rather than the project's original text: the
// tag stops existing at this line, so nothing later can accidentally use it.
func (e *Executor) authorizeImage(ctx context.Context, ref string) (string, error) {
	enforcer := imagepolicy.Enforcer{
		Policy:   e.opts.ImagePolicy,
		Resolver: e,
		Verifier: e.verifier,
	}
	res, err := enforcer.Authorize(ctx, ref)
	if err != nil {
		// A reference that is not a reference is a broken file: it carries
		// ErrInvalidSpec so the API renders it as 400 and the author fixes the
		// repo. Every other rule is a well-formed request the operator's
		// configuration forbids, and stays a *imagepolicy.DenyError so the UI
		// renders the rule and its remediation as a conflict.
		var denied *imagepolicy.DenyError
		if errors.As(err, &denied) && denied.Malformed() {
			return "", fmt.Errorf("%w: sandbox image: %w", executor.ErrInvalidSpec, err)
		}
		return "", err
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "[container] %s: %s\n", FileNameHint, w)
	}
	return res.Ref, nil
}

// sandboxImage returns the image a Spec should actually run, resolving the
// per-project override and building a derived image when the spec carries
// setup commands.
//
// The returned identity is what gets recorded in the handle and the task
// artifact, so it describes the image the workload really ran — after the
// override, after the build, after the digest resolution.
func (e *Executor) sandboxImage(ctx context.Context, spec executor.Spec) (ImageIdentity, error) {
	base := strings.TrimSpace(spec.Image)
	field := "image: in the project's " + FileNameHint
	if base == "" {
		base = e.opts.Image
		field = "executors.container.image"
		// The operator's own image, exempt from the project policy unless the
		// operator asked for it to be governed too (Task 20453) — and never by
		// it when it is one of cloop's own, which is held to its publishing
		// workflow's pin below instead.
		if e.opts.ImagePolicy.GovernsOperatorImage(base) {
			authorized, err := e.authorizeImage(ctx, base)
			if err != nil {
				return ImageIdentity{}, err
			}
			base = authorized
		}
	} else {
		// A project-supplied override. This is the untrusted one — it came out
		// of a repo — so it goes through the trust policy before it is
		// inspected, built from, or run, and what comes back is what the rest
		// of this function uses. The original tag is not carried forward.
		authorized, err := e.authorizeImage(ctx, base)
		if err != nil {
			return ImageIdentity{}, err
		}
		base = authorized
	}
	// One of cloop's own images, however it was chosen: resolved to the
	// digest the local store holds, verified against the workflow that
	// publishes it, and run by that digest (Task 20453).
	var prov *imagepolicy.Provenance
	if e.opts.VerifyOwnImages && imagepolicy.IsOwnImage(base) {
		p, err := e.checkOwnImage(ctx, base, field)
		if err != nil {
			return ImageIdentity{}, err
		}
		prov, base = &p, p.Ref
	}
	baseID, err := InspectImage(ctx, e.rt, base)
	if err != nil {
		return ImageIdentity{}, err
	}
	baseID.Provenance = prov
	// The harness the project's provider drives, against what the image says
	// it carries (Task 20450): refused here, before anything runs, rather than
	// by `exec: "copilot": executable file not found` from inside the sandbox
	// once the run has its credentials. The image is named as it was
	// configured, not by the digest it was pinned to. A setup: build cannot
	// remove a program, so the base's word stands for the derived image too.
	shown := strings.TrimSpace(spec.Image)
	if shown == "" {
		shown = e.opts.Image
	}
	if err := imagepolicy.CheckHarness(shown, baseID.Labels, spec.Harness,
		executor.HarnessImageRemedy(spec.Harness)); err != nil {
		return ImageIdentity{}, err
	}
	if len(spec.SetupCommands) == 0 {
		return baseID, nil
	}
	derived, err := e.ensureDerivedImage(ctx, baseID, spec)
	if err != nil {
		return ImageIdentity{}, err
	}
	derived.Provenance = prov
	return derived, nil
}

// VerifyOwnImage checks this executor's configured image the way a start
// would, when it is one of cloop's own, and records the verdict (Task 20453).
// It starts nothing. `cloop hub doctor` calls it, so the report says what the
// next run would find; a nil Provenance means the image is not cloop's.
func (e *Executor) VerifyOwnImage(ctx context.Context) (*imagepolicy.Provenance, error) {
	if !imagepolicy.IsOwnImage(e.opts.Image) {
		return nil, nil
	}
	p, err := e.checkOwnImage(ctx, e.opts.Image, "executors.container.image")
	return &p, err
}

// checkOwnImage verifies one of cloop's own images before it runs (Task
// 20453): the digest comes from the local store, where the operator's pull put
// it — ResolveDigest — and cosign checks it against provenance.ImagesIdentity.
// The verdict is recorded for the hub's doctor, and a warning is printed where
// the driver prints its others.
func (e *Executor) checkOwnImage(ctx context.Context, image, field string) (imagepolicy.Provenance, error) {
	p, err := imagepolicy.OwnImageCheck{
		Image:    image,
		Resolver: e,
		Verifier: e.provenance,
		Required: executor.ImageProvenanceRequired(),
		Subject:  "container executor " + e.id,
		Field:    field,
	}.Run(ctx)
	if err != nil {
		var denied *imagepolicy.DenyError
		if errors.As(err, &denied) && denied.Malformed() {
			return p, fmt.Errorf("%w: sandbox image: %w", executor.ErrInvalidSpec, err)
		}
		if errors.As(err, &denied) {
			imagepolicy.RecordProvenance(e.id, p)
		}
		return p, err
	}
	imagepolicy.RecordProvenance(e.id, p)
	if p.Warning != "" {
		fmt.Fprintf(os.Stderr, "[container] %s\n", p.Warning)
	}
	return p, nil
}

// ensureDerivedImage returns a derived image built from base plus the spec's
// setup commands, building it if it is not already present.
//
// The tag is a hash of exactly the inputs that affect the result — the base's
// content identity and the command list — so the cache cannot serve a stale
// image after a `setup:` edit, and editing an unrelated part of sandbox.yaml
// cannot force a rebuild.
func (e *Executor) ensureDerivedImage(ctx context.Context, base ImageIdentity, spec executor.Spec) (ImageIdentity, error) {
	from := base.Pinned()
	if base.ID != "" {
		// Prefer the local content ID for the FROM: it is exact, it cannot be
		// repointed between the inspect above and the build below, and unlike
		// a repo digest it never sends the builder to a registry.
		from = base.ID
	}
	key := derivedKey(base, spec.SetupCommands, derivedProject(spec.WorkDir))
	tag := DerivedImagePrefix + ":" + key

	// Cache hit: the image exists, so the setup already ran.
	if id, err := InspectImage(ctx, e.rt, tag); err == nil {
		return id, nil
	}

	dockerfile, err := renderDockerfile(from, base, key, spec.SetupCommands)
	if err != nil {
		return ImageIdentity{}, err
	}

	// An empty build context. The Dockerfile has no COPY and must not: the
	// context would be the project tree, which would let a repo bake its own
	// files — and anything it had fetched — into a cached image that later
	// tasks inherit.
	contextDir, err := os.MkdirTemp("", "cloop-sandbox-ctx-")
	if err != nil {
		return ImageIdentity{}, fmt.Errorf("container: build context: %w", err)
	}
	defer func() { _ = os.RemoveAll(contextDir) }()

	args := []string{
		"build",
		"--file", "-",
		"--tag", tag,
		// Never reach a registry for the base: it is already resolved above.
		"--pull=false",
		// Never take a layer from the builder's own cache either (Task 20500).
		// The tag above is the project's, but a builder keys its layer cache
		// by the base and the command alone, so without this one project's
		// build would reuse the layer another project's identical setup:
		// produced — whatever that build happened to fetch. Within a project
		// the tag is the cache, and a rebuild happens only when the setup
		// changed.
		"--no-cache",
		// The build inherits the workload's network posture. See the file
		// header — this is the boundary that keeps `setup:` from being an
		// egress channel a no-network deployment did not sign up for.
		"--network", "",
		contextDir,
	}
	buildNet, removeNet, err := e.derivedBuildNetwork(ctx, spec)
	if err != nil {
		return ImageIdentity{}, err
	}
	defer removeNet()
	for i := range args {
		if args[i] == "--network" {
			args[i+1] = buildNet
		}
	}

	buildCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), buildTimeout)
	defer cancel()

	res, err := runCLIStdin(buildCtx, e.rt, dockerfile, args...)
	if err != nil {
		if errors.Is(buildCtx.Err(), context.DeadlineExceeded) {
			return ImageIdentity{}, fmt.Errorf(
				"container: building the sandbox image for %s timed out after %s — "+
					"a setup: command is probably waiting on input or a lock", FileNameHint, buildTimeout)
		}
		return ImageIdentity{}, fmt.Errorf("container: build sandbox image: %w", err)
	}
	if res.ExitCode != 0 {
		// Untag a half-built image so the next attempt is a clean build rather
		// than a cache hit on a broken layer.
		e.removeImage(context.WithoutCancel(ctx), tag)
		return ImageIdentity{}, fmt.Errorf(
			"container: %s setup failed (exit %d): %s", FileNameHint, res.ExitCode,
			lastLines(res.Stderr+res.Stdout, 12))
	}
	return InspectImage(ctx, e.rt, tag)
}

// derivedBuildNetwork returns the --network a derived-image build runs with,
// and what removes a network made for it.
//
// On podman a build "on the bridge" would run the project's setup on the
// default network, which podman's isolate does not keep apart from the sandbox
// networks — so it runs on an isolated network of its own, removed with the
// build (Task 20502). docker keeps its default bridge apart from user-defined
// networks already.
//
// A rootless podman cannot put a build on a named network at all (buildah:
// "setup network: cannot use networks as rootless"), and needs none (Task
// 20554): "private" gives the build a user-mode network stack of its own
// (slirp4netns or pasta), which reaches out through this user's sockets and has
// no route to the sandbox bridges, which exist only inside podman's rootless
// network namespace.
func (e *Executor) derivedBuildNetwork(ctx context.Context, spec executor.Spec) (string, func(), error) {
	network := e.buildNetwork(spec)
	if network != NetworkBridge || e.rt.Name != RuntimePodman {
		return network, func() {}, nil
	}
	if e.rt.Rootless {
		return podmanRootlessBuildNetwork, func() {}, nil
	}
	return e.isolatedBuildNetwork(ctx)
}

// podmanRootlessBuildNetwork is the network a rootless podman builds on when
// the workload may reach the network: a user-mode stack of the build's own.
const podmanRootlessBuildNetwork = "private"

// FileNameHint names the file a build failure came from. It is a string here
// rather than an import of pkg/sandbox because that package imports pkg/config,
// which imports this one.
const FileNameHint = ".cloop/sandbox.yaml"

// buildNetwork returns the network the derived-image build runs with.
func (e *Executor) buildNetwork(spec executor.Spec) string {
	if spec.DisableNetwork || e.opts.Network == "" || e.opts.Network == NetworkNone {
		return NetworkNone
	}
	return e.opts.Network
}

// derivedKey is the tag suffix for a derived image: content-addressed by the
// base and the setup commands, and keyed by the project it was built for
// (Task 20500).
//
// The project is part of the key because `setup:` is repo-controlled and the
// image is a cache another workload starts from. Shared across projects, a
// project whose sandbox.yaml repeated another's setup would run on whatever
// the other project's build produced, and could learn from a cache hit what
// that project installs. Each project builds its own.
func derivedKey(base ImageIdentity, setup []string, project string) string {
	var b strings.Builder
	// The base's content identity, not its tag: rebuilding when the base tag
	// moves is the entire reason the digest is resolved first.
	b.WriteString(base.ID)
	b.WriteString("\x00")
	b.WriteString(base.RepoDigest)
	for _, cmd := range setup {
		b.WriteString("\x00")
		b.WriteString(cmd)
	}
	b.WriteString("\x00project\x00")
	b.WriteString(project)
	return shortHash(b.String())
}

// derivedProject is the project a workload in workDir builds its derived
// image for: a feature's is its project's, whose sandbox.yaml it runs under.
func derivedProject(workDir string) string {
	workDir = strings.TrimSpace(workDir)
	if workDir == "" {
		return ""
	}
	return filepath.Clean(executor.PolicyProjectPath(workDir))
}

// renderDockerfile builds the Dockerfile for a derived image.
//
// It emits nothing but FROM, LABEL and RUN. No COPY (see the build context
// note), no USER (the run decides that, and changing it here would silently
// re-privilege every task in the project), no ENV (values belong in the run's
// environment, not baked into a layer any later task can read).
func renderDockerfile(from string, base ImageIdentity, key string, setup []string) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "FROM %s\n", from)
	fmt.Fprintf(&b, "LABEL %s=%q\n", LabelDerivedFrom, base.Ref)
	fmt.Fprintf(&b, "LABEL %s=%q\n", LabelSetupHash, key)
	for i, cmd := range setup {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			return "", fmt.Errorf("%w: setup_commands[%d] is blank", executor.ErrInvalidSpec, i)
		}
		// Re-checked rather than assumed: this is the last point before a
		// repo-supplied string becomes a Dockerfile instruction, and the cost
		// of being wrong is an attacker-chosen FROM or COPY.
		if strings.ContainsAny(cmd, "\n\r") {
			return "", fmt.Errorf("%w: setup_commands[%d] spans multiple lines", executor.ErrInvalidSpec, i)
		}
		fmt.Fprintf(&b, "RUN %s\n", cmd)
	}
	return b.String(), nil
}

// removeImage untags an image, ignoring failures — it is cleanup, and a
// failure to untag is never worth surfacing over whatever went wrong first.
func (e *Executor) removeImage(ctx context.Context, ref string) {
	rmCtx, cancel := context.WithTimeout(ctx, imageInspectTimeout)
	defer cancel()
	_, _ = runCLITimeout(rmCtx, e.rt, imageInspectTimeout, "image", "rm", "--force", "--", ref)
}

// lastLines returns the final n lines of s, which is where a build failure's
// actual error lives — the preceding hundreds of lines are layer chatter.
func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// engineServerQuery is the `info` field each engine can only answer from its
// server side: docker's and nerdctl's daemon, and for podman its own re-exec
// into the user namespace its store lives in. A client-only field such as
// docker's .Client.Version is answered by the binary alone and would call an
// unreachable daemon healthy.
var engineServerQuery = map[string]string{
	RuntimePodman: "{{.Host.Kernel}}",
	RuntimeDocker: "{{.ServerVersion}}",
}

// engineUnreachable reports whether the engine itself cannot be driven from
// this process, and what it said.
//
// Used to tell "the image is not here" apart from "nothing could be asked",
// which are the same exit code from `image inspect`. It answers false — not
// unreachable — for anything it cannot establish, including an engine it has
// no query for: the caller's existing diagnosis is then left alone rather than
// replaced by a guess.
func engineUnreachable(ctx context.Context, rt Runtime) (string, bool) {
	query, ok := engineServerQuery[rt.Name]
	if !ok {
		return "", false
	}
	// A caller whose context is already done would fail this probe too, and
	// "the engine cannot be driven" is the wrong thing to conclude from the
	// caller's own deadline.
	if ctx != nil && ctx.Err() != nil {
		return "", false
	}
	res, err := runCLITimeout(ctx, rt, preflightCmdTimeout, "info", "--format", query)
	switch {
	case err != nil:
		return err.Error(), true
	case res.ExitCode != 0:
		detail := firstLine(res.Stderr)
		if detail == "" {
			detail = fmt.Sprintf("`%s info` exited %d", rt.Name, res.ExitCode)
		}
		return detail, true
	case strings.TrimSpace(res.Stdout) == "":
		return fmt.Sprintf("`%s info` exited 0 but reported no server", rt.Name), true
	}
	return "", false
}
