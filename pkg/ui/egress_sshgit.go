package ui

// egress_sshgit.go holds git over the egress proxy's SSH relay to the git
// proxy's policy (Task 20540).
//
// The relay logs in to an SSH server with a credential the hub holds, so a
// run's push over it is a push the hub makes, exactly as one through the git
// proxy is: it gets the git proxy's branch policy (executors.git_proxy's
// allowed_refs and allow_delete) and push scan (push_scan and its limits,
// tightened by the project's own setting), scanned for the values the run was
// given, and its decisions go to the same audit trail and run history. That
// holds whether or not the hub runs a git proxy: the settings have their
// defaults either way, so SSH is never the way around them.

import (
	"github.com/blechschmidt/cloop/pkg/config"
	"github.com/blechschmidt/cloop/pkg/egressbroker"
	"github.com/blechschmidt/cloop/pkg/gitproxy"
	"github.com/blechschmidt/cloop/pkg/statedb"
)

// egressSSHGit is the egress proxy's SSHGit hook for a hub configured by cfg,
// recording through db.
func egressSSHGit(cfg *config.Config, db *statedb.DB) func(*egressbroker.Session) egressbroker.SSHGit {
	var g config.GitProxyConfig
	if cfg != nil {
		g = cfg.Executors.GitProxy
	}
	policy := g.Policy()
	mode, limits := g.PushScanMode(), g.PushScanLimits()
	sink := withPushScanJournal(gitProxyAuditSink(db))
	return func(sess *egressbroker.Session) egressbroker.SSHGit {
		workDir, secrets, tokens := runPushScanByRun(sess.RunID)
		scan := gitproxy.PushScan{Mode: mode, Limits: limits, Secrets: secrets, Tokens: tokens}
		// A project may ask for a stricter scan than the hub's, never a
		// weaker one, as it may of the git proxy's.
		if m, ok := projectPushScanMode(pushScanProjectDir(workDir, sess.ProjectID)); ok {
			scan.Mode = gitproxy.StricterScanMode(scan.Mode, m)
		}
		return egressbroker.SSHGit{Policy: policy, Scan: scan, Emit: sink}
	}
}
