package orchestrator

// expose.go shows what an agent thinks and does while it does it, for a project
// that opted in (Task 20559).
//
// Every call a run makes to a model goes through a provider this file wrapped:
// a task's own, its retries and diagnosis, a sub-agent pipeline's passes, the
// review gate's reviewer, planning and evolving. With the option on, the call
// is given an activity callback — which is what makes claudecode stream the
// CLI's events — and what it reports is printed to the run's output as
// pkg/activity's lines. That output is what already reaches the dashboard live
// from every kind of executor.
//
// With the option off nothing is wrapped around the call and nothing about it
// changes. The option is read from the project's database at every call, and
// every few seconds in between: switched on, it takes effect at the next call,
// since the CLI's output format is decided when it starts; switched off, it
// stops what is being shown within deadlinePollInterval.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"github.com/fatih/color"

	"github.com/blechschmidt/cloop/pkg/activity"
	"github.com/blechschmidt/cloop/pkg/logger"
	"github.com/blechschmidt/cloop/pkg/provider"
	"github.com/blechschmidt/cloop/pkg/provideraudit"
	"github.com/blechschmidt/cloop/pkg/redact"
)

// exposure is a run's side of the project's "expose thinking" option.
type exposure struct {
	// on is the option as last read.
	on atomic.Bool
	// read reads it from the project's database. An error keeps what was read
	// last: a busy database is no reason to stop, or to start.
	read func() (bool, error)
	// write prints lines.
	write   func([]activity.Line)
	printer *activity.Printer
}

func newExposure() *exposure {
	e := &exposure{write: writeActivity}
	e.printer = activity.NewPrinter(activity.Options{
		On: e.on.Load,
		// The provider already scrubbed every credential the run was lent. This
		// is for the ones nobody lent it: an agent that reads a project's .env
		// may think aloud about what is in it. Lines are for people only, so
		// masking one too many costs nothing.
		Scrub: redact.Scrub,
		Write: func(lines []activity.Line) { e.write(lines) },
	})
	return e
}

// shows reports the option as last read.
func (e *exposure) shows() bool { return e != nil && e.on.Load() }

// refresh reads the option again and reports it.
func (e *exposure) refresh() bool {
	if e == nil {
		return false
	}
	if e.read != nil {
		if on, err := e.read(); err == nil {
			e.on.Store(on)
		}
	}
	return e.on.Load()
}

// wrap returns p showing what its calls do while the option is on. who names
// the agent when it is not the task's own — a reviewer — and is empty otherwise.
func (e *exposure) wrap(p provider.Provider, who string) provider.Provider {
	if e == nil || p == nil {
		return p
	}
	return &exposedProvider{Provider: p, exposure: e, who: who}
}

type exposedProvider struct {
	provider.Provider
	exposure *exposure
	who      string
}

func (p *exposedProvider) Complete(ctx context.Context, prompt string, opts provider.Options) (*provider.Result, error) {
	if opts.OnActivity != nil || !p.exposure.refresh() {
		return p.Provider.Complete(ctx, prompt, opts)
	}
	task, _ := provideraudit.TaskFromContext(ctx)
	show, end := p.exposure.printer.Call(task, p.who)
	defer end()
	answered := false
	opts.OnActivity = func(a provider.Activity) {
		if a.Kind == provider.ActivityText && a.Agent == "" {
			answered = true
		}
		show(a)
	}
	res, err := p.Provider.Complete(ctx, prompt, opts)
	if res != nil && answered && p.exposure.on.Load() {
		// The answer is the last thing it said. Not claimed when the option was
		// switched off meanwhile, which cut the showing short.
		res.Shown = true
	}
	return res, err
}

// printAnswer prints what a finished call returned, unless it has been read
// already: token by token (--stream), or as the model said it.
func (o *Orchestrator) printAnswer(res *provider.Result, streamed bool, dimColor *color.Color) {
	switch {
	case streamed:
		fmt.Println()
	case res.Shown:
	default:
		printOutput(res.Output, dimColor, o.config.Verbose)
	}
}

// writeActivity prints lines to the run's output, in one write so that they
// stay together whatever else the run is printing.
func writeActivity(lines []activity.Line) {
	var b strings.Builder
	for _, l := range lines {
		s := l.String()
		// Plain text where the output is not a terminal, as everything the run
		// prints in color is.
		switch l.Kind {
		case provider.ActivityThinking:
			s = color.New(color.Faint).Sprint(strings.TrimSuffix(s, "\n")) + "\n"
		case provider.ActivityTool:
			s = color.New(color.FgCyan).Sprint(strings.TrimSuffix(s, "\n")) + "\n"
		case provider.ActivityToolError:
			s = color.New(color.FgYellow).Sprint(strings.TrimSuffix(s, "\n")) + "\n"
		}
		b.WriteString(s)
	}
	_, _ = os.Stdout.WriteString(b.String())
}

// logActivity is writeActivity for a run whose output is structured log
// entries (--log-json): one entry per line.
func logActivity(log logger.Logger, lines []activity.Line) {
	for _, l := range lines {
		data := map[string]interface{}{"kind": string(l.Kind)}
		if l.Agent != "" {
			data["agent"] = l.Agent
		}
		if l.Tool != "" {
			data["tool"] = l.Tool
		}
		if l.More {
			data["more"] = true
		}
		log.Info(logger.EventActivity, l.Task, l.Said(), data)
	}
}
