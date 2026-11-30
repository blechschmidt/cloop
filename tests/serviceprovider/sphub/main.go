// Command sphub is cloop as tests/serviceprovider builds it: the whole CLI,
// run by cmd.Main exactly as main.go runs it, except for two clocks a test
// cannot wait for.
//
//   - CLOOP_SP_BILLING_CLOCK_OFFSET: a hub started with it bills that far
//     ahead of the wall clock (ui.SetBillingClock). Usage is reported per
//     hour once the hour is over, and a sender that died holds its claim for
//     ten minutes; the suite's fake billing systems keep the same time.
//   - CLOOP_SP_CLOUD_CLOCK_OFFSET: a `cloop cost cloud sync` run with it
//     syncs as if that much later (cloudcost.SetClock). A sync never asks
//     Cost Management about the day in progress.
//
// Everything else keeps the wall clock, and every other process the suite
// starts (the executor controller, the runners) is this same binary with
// neither variable set.
package main

import (
	"fmt"
	"os"
	"time"

	"github.com/blechschmidt/cloop/cmd"
	// As main.go: before bubbletea's init can query the terminal.
	_ "github.com/blechschmidt/cloop/internal/termquery"
	"github.com/blechschmidt/cloop/pkg/cloudcost"
	"github.com/blechschmidt/cloop/pkg/ui"
)

// The variables naming how far ahead of the wall clock each clock runs, as Go
// durations.
const (
	billingOffsetEnv = "CLOOP_SP_BILLING_CLOCK_OFFSET"
	cloudOffsetEnv   = "CLOOP_SP_CLOUD_CLOCK_OFFSET"
)

func main() {
	if d, ok := offset(billingOffsetEnv); ok {
		ui.SetBillingClock(func() time.Time { return time.Now().Add(d) })
	}
	if d, ok := offset(cloudOffsetEnv); ok {
		cloudcost.SetClock(func() time.Time { return time.Now().Add(d) })
	}
	cmd.Main()
}

// offset reads one of the variables.
func offset(name string) (time.Duration, bool) {
	v := os.Getenv(name)
	if v == "" {
		return 0, false
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sphub: %s=%q is not a duration: %v\n", name, v, err)
		os.Exit(2)
	}
	return d, true
}
