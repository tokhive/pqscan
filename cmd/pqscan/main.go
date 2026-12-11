// Command pqscan finds cryptography affected by the December 2026
// elliptic-curve weakness reports and post-quantum migration needs, and
// writes a ranked report, CycloneDX 1.6 CBOM or SARIF.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tokhive/pqscan/internal/engine"
	"github.com/tokhive/pqscan/internal/report"
	"github.com/tokhive/pqscan/internal/rules"
)

var version = "dev"

const usage = `pqscan: find cryptography at risk from the Dec 2026 elliptic-curve reports and plan post-quantum migration.

Usage:
  pqscan scan   [path ...] [--endpoint host[:port]] [flags]   scan code, dependencies, certificates, configs, endpoints
  pqscan gate   [path ...] [--fail-on P0] [flags]             like scan, for CI: exit 1 when findings reach the tier
  pqscan report --in result.json [flags]                      re-score saved JSON results with the current rule pack
  pqscan rules  [--rules file] [--format table|json]          show the risk rule pack
  pqscan version

Common flags:
  --format table|json|cbom|sarif|markdown   output format (default table)
  -o, --output FILE                write output to FILE instead of stdout
  --rules FILE                     use a rule pack file instead of the built-in one
  --exclude GLOB                   skip matching paths (repeatable)
  --relative-to DIR                report file paths relative to DIR, e.g. the repository root
  --endpoint TARGET                probe tls://host:port or ssh://host:port (repeatable); only scan endpoints you own or may test
  --fail-on P0|P1|P2|legacy|none   exit 1 when a finding is at or above this tier
  --include-safe                   also list post-quantum algorithms found (table output)
  --progress                       stream progress events as JSON lines on stderr
  --timeout 10s                    per-endpoint timeout

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 error.
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type opts struct {
	format, output, rulesPath, failOn, in string
	relativeTo                            string
	exclude, endpoints                    multi
	includeSafe, progress                 bool
	timeout                               time.Duration
	positional                            []string
}

func newFlags(name string, o *opts, defaultFailOn string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.format, "format", "table", "")
	fs.StringVar(&o.output, "output", "", "")
	fs.StringVar(&o.output, "o", "", "")
	fs.StringVar(&o.rulesPath, "rules", "", "")
	fs.StringVar(&o.failOn, "fail-on", defaultFailOn, "")
	fs.StringVar(&o.in, "in", "", "")
	fs.StringVar(&o.relativeTo, "relative-to", "", "")
	fs.Var(&o.exclude, "exclude", "")
	fs.Var(&o.endpoints, "endpoint", "")
	fs.BoolVar(&o.includeSafe, "include-safe", false, "")
	fs.BoolVar(&o.progress, "progress", false, "")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Second, "")
	return fs
}

// parseInterspersed lets flags and paths mix: `pqscan scan . --format json`.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	engine.Version = version
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	var o opts
	defFail := "none"
	if cmd == "gate" {
		defFail = "P0"
	}
	fs := newFlags(cmd, &o, defFail)
	switch cmd {
	case "version", "--version":
		fmt.Fprintln(stdout, "pqscan", version)
		return 0
	case "scan", "gate", "report", "rules":
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	pos, err := parseInterspersed(fs, rest)
	if err != nil {
		if err == flag.ErrHelp {
			fmt.Fprint(stdout, usage)
			return 0
		}
		fmt.Fprintf(stderr, "pqscan %s: %v\n", cmd, err)
		return 2
	}
	o.positional = pos
	if o.failOn != "none" && rules.TierRank(o.failOn) > 3 {
		fmt.Fprintf(stderr, "pqscan: --fail-on must be P0, P1, P2, legacy or none\n")
		return 2
	}
	pack, err := rules.Load(o.rulesPath)
	if err != nil {
		fmt.Fprintf(stderr, "pqscan: %v\n", err)
		return 2
	}

	switch cmd {
	case "rules":
		return showRules(stdout, stderr, pack, o.format)
	case "report":
		return doReport(stdout, stderr, pack, o)
	default:
		return doScan(stdout, stderr, pack, o, cmd == "gate")
	}
}

func doScan(stdout, stderr io.Writer, pack *rules.Pack, o opts, gate bool) int {
	paths := o.positional
	if len(paths) == 0 && len(o.endpoints) == 0 {
		paths = []string{"."}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	eo := engine.Options{Paths: paths, Endpoints: o.endpoints, Exclude: o.exclude, Timeout: o.timeout, RelativeTo: o.relativeTo}
	if o.progress {
		enc := json.NewEncoder(stderr)
		eo.OnEvent = func(e engine.Event) { _ = enc.Encode(e) }
	}
	res, err := engine.Scan(ctx, pack, eo)
	if err != nil {
		fmt.Fprintf(stderr, "pqscan: %v\n", err)
		return 2
	}
	if err := emit(stdout, pack, res, o); err != nil {
		fmt.Fprintf(stderr, "pqscan: %v\n", err)
		return 2
	}
	return gateExit(stderr, res, o.failOn, gate)
}

func doReport(stdout, stderr io.Writer, pack *rules.Pack, o opts) int {
	in := o.in
	if in == "" && len(o.positional) > 0 {
		in = o.positional[0]
	}
	if in == "" {
		fmt.Fprintln(stderr, "pqscan report: --in result.json is required (JSON from `pqscan scan --format json`)")
		return 2
	}
	b, err := os.ReadFile(in)
	if err != nil {
		fmt.Fprintf(stderr, "pqscan: %v\n", err)
		return 2
	}
	var res engine.Result
	if err := json.Unmarshal(b, &res); err != nil || res.Tool != "pqscan" {
		fmt.Fprintf(stderr, "pqscan report: %s is not pqscan JSON output\n", in)
		return 2
	}
	old := res.RulePack
	engine.Assess(pack, &res)
	if old != pack.Version && o.format == "table" {
		fmt.Fprintf(stderr, "Re-scored with rule pack %s (scan used %s).\n", pack.Version, old)
	}
	if err := emit(stdout, pack, &res, o); err != nil {
		fmt.Fprintf(stderr, "pqscan: %v\n", err)
		return 2
	}
	return gateExit(stderr, &res, o.failOn, false)
}

func emit(stdout io.Writer, pack *rules.Pack, res *engine.Result, o opts) error {
	w := stdout
	if o.output != "" {
		f, err := os.Create(o.output)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	return report.Write(w, o.format, pack, res, o.includeSafe)
}

func gateExit(stderr io.Writer, res *engine.Result, failOn string, gate bool) int {
	if failOn == "none" {
		return 0
	}
	hits := engine.AtOrAbove(res, failOn)
	if len(hits) == 0 {
		if gate {
			fmt.Fprintf(stderr, "pqscan gate: passed (no findings at or above %s)\n", failOn)
		}
		return 0
	}
	fmt.Fprintf(stderr, "pqscan: %d finding(s) at or above %s\n", len(hits), failOn)
	return 1
}

func showRules(stdout, stderr io.Writer, pack *rules.Pack, format string) int {
	if format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(pack)
		return 0
	}
	fmt.Fprintf(stdout, "Rule pack %s: %s\n%s\n\n", pack.Version, pack.Name, pack.Note)
	keys := make([]string, 0, len(pack.Algorithms))
	for k := range pack.Algorithms {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ri, rj := rules.TierRank(pack.Algorithms[keys[i]].Tier), rules.TierRank(pack.Algorithms[keys[j]].Tier)
		if ri != rj {
			return ri < rj
		}
		return keys[i] < keys[j]
	})
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIER\tALGORITHM\tNAME")
	for _, k := range keys {
		a := pack.Algorithms[k]
		fmt.Fprintf(tw, "%s\t%s\t%s\n", a.Tier, k, a.Name)
	}
	tw.Flush()
	fmt.Fprintf(stdout, "\n%d source patterns, %d dependency entries.\nSources:\n", len(pack.Patterns), len(pack.Dependencies))
	for _, s := range pack.Sources {
		fmt.Fprintf(stdout, "  - %s\n    %s\n", s.Title, s.URL)
	}
	return 0
}
