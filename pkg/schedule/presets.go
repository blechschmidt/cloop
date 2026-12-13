package schedule

// Built-in presets (Task 20546): schedules cloop offers ready-made, for the
// three kinds of routine work a project most often wants done without anyone
// remembering to ask — a security scan, dependency patching, and deploying the
// latest update. The dashboard's dialog and `cloop schedule add --preset` both
// start from these definitions, so the two never disagree about what a preset
// is. A preset is a starting point: whoever creates the schedule may change
// any of it before it is saved, and the zone is theirs to fill in.

import "slices"

// Preset is a ready-made schedule.
type Preset struct {
	// Key names it on the command line and in the API.
	Key string `json:"key"`
	// Label is its name in the dashboard's picker.
	Label string `json:"label"`
	// Summary says in one sentence what its schedule does.
	Summary string `json:"summary"`
	// Spec is the schedule it makes, with no zone: the creator's is used.
	Spec Spec `json:"spec"`
}

// The keys of the built-in presets.
const (
	PresetSecurityScan     = "security-scan"
	PresetPatchManagement  = "patch-management"
	PresetUpdateDeployment = "update-deployment"
)

const securityScanBrief = `Scan this project for security problems and file each one you find as a task. Change no code in this task.

1. Dependencies and known vulnerabilities: run the scanners the project's ecosystems offer — for example govulncheck for Go, npm audit for Node.js, pip-audit for Python, cargo audit for Rust, or osv-scanner for any lockfile — and note every vulnerable dependency with its advisory, its severity and the version that fixes it.
2. Secrets: scan the working tree and the git history for committed credentials, for example with gitleaks or trufflehog.
3. File each finding as its own task in this project, titled for what has to be done, with where the problem is, how severe it is and how to fix it in its description:
   cloop task add "<what to do>" --no-ai --desc "<where, severity, fix>"
   Do not file a finding that is already a task in the plan.
4. If a scanner is not installed and cannot be installed, say which one and why.

Finish with what was scanned and how many tasks you filed.`

const patchManagementBrief = `Bring this project's dependencies up to date within the versions it already allows, and propose the change as a pull request.

1. Start a new branch from the default branch.
2. Update each dependency to the newest version its declared semver range allows — for example go get -u ./... with go mod tidy (which stays within each module's major version), npm update, cargo update, or the ecosystem's lockfile refresh. Never cross a major version, and never widen a declared range.
3. Build the project and run its full test suite. Fix what an update breaks; if a fix is out of reach, revert that update and say why.
4. Commit, push the branch and open a pull request against the default branch that lists each update (from which version to which) and the test results. Do not merge it.

If nothing needs updating, say so and open no pull request.`

const updateDeploymentBrief = `Deploy the newest release of this project, the way its documentation or deployment scripts say to. A person approved this firing at the review gate ahead of this task.

1. Find what would be deployed — the newest tagged release, or the default branch's head if the project deploys from it — and what the environment runs now. If they are the same, say so and stop.
2. Deploy it with the project's own deployment procedure. Do not change the procedure.
3. Check that the deployment is healthy with the procedure's own verification, health checks or smoke tests, and roll back at once if it is not.

Finish with what was deployed, from which version to which, and how its health was checked.`

// presets are the built-in presets, in the order they are offered.
var presets = []Preset{
	{
		Key:     PresetSecurityScan,
		Label:   "Security scan",
		Summary: "Every week, run the dependency and vulnerability scanners and secret scanning, and file each finding as a task.",
		Spec: Spec{
			Name: "Security scan", Cron: "0 3 * * 1", Enabled: true, Overlap: OverlapSkip, Missed: MissedRunOnce,
			Template: Template{
				Title:       "Security scan: dependencies, known vulnerabilities and secrets",
				Description: securityScanBrief,
				Tags:        []string{"security", "scheduled"},
			},
		},
	},
	{
		Key:   PresetPatchManagement,
		Label: "Patch management",
		Summary: "Every week, update dependencies within their semver ranges, build and test, and open a pull " +
			"request with the result.",
		Spec: Spec{
			Name: "Patch management", Cron: "0 4 * * 2", Enabled: true, Overlap: OverlapSkip, Missed: MissedRunOnce,
			Template: Template{
				Title:       "Patch dependencies within their semver ranges",
				Description: patchManagementBrief,
				Tags:        []string{"dependencies", "maintenance", "scheduled"},
			},
		},
	},
	{
		Key:   PresetUpdateDeployment,
		Label: "Automated update deployment",
		Summary: "Every week, deploy the latest release — behind a human review gate, so nothing deploys until a " +
			"person approves. Off until you turn it on.",
		Spec: Spec{
			// Off by default, and every firing waits for a person: nothing
			// deploys because a schedule was saved.
			Name: "Automated update deployment", Cron: "0 6 * * 4", Enabled: false, Overlap: OverlapSkip,
			// A deployment that was due while the hub was down is not caught
			// up on later: the next firing deploys what is newest then.
			Missed: MissedSkip,
			Template: Template{
				Title:       "Deploy the latest update",
				Description: updateDeploymentBrief,
				Tags:        []string{"deployment", "scheduled"},
				HumanGate:   true,
				GateBefore:  true,
			},
		},
	},
}

// Presets returns the built-in presets, in the order they are offered. The
// caller may change what it is given.
func Presets() []Preset {
	out := make([]Preset, len(presets))
	for i, p := range presets {
		p.Spec.Template.Tags = slices.Clone(p.Spec.Template.Tags)
		p.Spec.Template.Requirements = slices.Clone(p.Spec.Template.Requirements)
		out[i] = p
	}
	return out
}

// PresetByKey returns the built-in preset named key.
func PresetByKey(key string) (Preset, bool) {
	for _, p := range Presets() {
		if p.Key == key {
			return p, true
		}
	}
	return Preset{}, false
}

// PresetKeys returns the presets' keys, in order.
func PresetKeys() []string {
	out := make([]string, len(presets))
	for i, p := range presets {
		out[i] = p.Key
	}
	return out
}
