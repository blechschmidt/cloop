//go:build !linux

package hostsandbox

// nsProbeArg and probeUserNamespaces exist on Linux, where there are user
// namespaces to probe; elsewhere TestMain still names them.
const nsProbeArg = "__hostsandbox-test-userns"

func probeUserNamespaces() int { return 0 }
