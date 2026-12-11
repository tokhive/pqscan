// Package report renders scan results: a human table, JSON, CycloneDX 1.6
// CBOM, SARIF 2.1.0 and a Markdown summary.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/tokhive/pqscan/internal/engine"
	"github.com/tokhive/pqscan/internal/rules"
)

// Formats lists the supported output formats.
var Formats = []string{"table", "json", "cbom", "sarif", "markdown"}

// Write renders res in the given format.
func Write(w io.Writer, format string, pack *rules.Pack, res *engine.Result, includeSafe bool) error {
	switch format {
	case "table", "":
		return Table(w, res, includeSafe)
	case "json":
		return writeJSON(w, res)
	case "cbom":
		return writeJSON(w, CBOM(pack, res))
	case "sarif":
		return writeJSON(w, SARIF(pack, res))
	case "markdown", "md":
		return Markdown(w, res, includeSafe)
	}
	return fmt.Errorf("unknown format %q (want one of %s)", format, strings.Join(Formats, ", "))
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// Table prints a ranked, human-readable list.
func Table(w io.Writer, res *engine.Result, includeSafe bool) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "TIER\tSCORE\tALGORITHM\tDETECTOR\tLOCATION\tEVIDENCE\n")
	shown := 0
	for _, f := range res.Findings {
		if f.Tier == "safe" && !includeSafe {
			continue
		}
		shown++
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\n", f.Tier, f.Score, f.Algorithm, f.Detector, f.Location.String(), clip(f.Evidence, 70))
	}
	tw.Flush()
	if shown == 0 {
		fmt.Fprintln(w, "No affected cryptography found.")
	}
	fmt.Fprintf(w, "\n%s\n", summaryLine(res))
	if top := firstAdvice(res); top != "" {
		fmt.Fprintf(w, "\nTop action: %s\n", top)
	}
	fmt.Fprintf(w, "Rule pack %s. Tiers are inferences from public reporting; see `pqscan rules`.\n", res.RulePack)
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warn)
	}
	return nil
}

func summaryLine(res *engine.Result) string {
	var parts []string
	for _, t := range rules.TierOrder {
		if n := res.Summary.ByTier[t]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", t, n))
		}
	}
	if len(parts) == 0 {
		return "0 findings"
	}
	return fmt.Sprintf("%d findings (%s)", len(res.Findings), strings.Join(parts, ", "))
}

func firstAdvice(res *engine.Result) string {
	for _, f := range res.Findings {
		if f.Tier != "safe" && f.Migrate != "" {
			return f.Algorithm + " at " + f.Location.String() + ". " + f.Migrate
		}
	}
	return ""
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
