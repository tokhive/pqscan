package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/tokhive/pqscan/internal/engine"
	"github.com/tokhive/pqscan/internal/rules"
)

// markdownLimit caps the findings table so a large repo does not produce a
// summary bigger than GitHub's 1 MiB step-summary limit.
const markdownLimit = 50

// Markdown renders a short report for a GitHub Actions job summary or a pull
// request comment: tier counts, the top findings and the first fix.
func Markdown(w io.Writer, res *engine.Result, includeSafe bool) error {
	fmt.Fprintf(w, "## pqscan\n\n")
	fmt.Fprintf(w, "| Tier | Findings |\n|---|---:|\n")
	for _, t := range rules.TierOrder {
		if t == "safe" && !includeSafe {
			continue
		}
		fmt.Fprintf(w, "| %s | %d |\n", t, res.Summary.ByTier[t])
	}
	fmt.Fprintln(w)

	var shown []engine.Finding
	for _, f := range res.Findings {
		if f.Tier == "safe" && !includeSafe {
			continue
		}
		shown = append(shown, f)
	}
	if len(shown) == 0 {
		fmt.Fprintf(w, "No affected cryptography found.\n\n")
	} else {
		fmt.Fprintf(w, "| Tier | Score | Algorithm | Detector | Location | Evidence |\n|---|---:|---|---|---|---|\n")
		for i, f := range shown {
			if i == markdownLimit {
				break
			}
			fmt.Fprintf(w, "| %s | %d | %s | %s | %s | %s |\n", f.Tier, f.Score, mdCell(f.Algorithm), f.Detector,
				mdCode(f.Location.String()), mdCode(clip(f.Evidence, 80)))
		}
		if len(shown) > markdownLimit {
			fmt.Fprintf(w, "\n%d more finding(s) not shown; see the SARIF or JSON output.\n", len(shown)-markdownLimit)
		}
		fmt.Fprintln(w)
	}
	if top := firstAdvice(res); top != "" {
		fmt.Fprintf(w, "**Top action:** %s\n\n", mdCell(top))
	}
	fmt.Fprintf(w, "Rule pack %s. Tiers are inferences from public reporting; run `pqscan rules` for sources.\n", res.RulePack)
	for _, warn := range res.Warnings {
		fmt.Fprintf(w, "\n> warning: %s\n", mdCell(warn))
	}
	return nil
}

// mdCell makes s safe inside a Markdown table cell.
func mdCell(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ", "|", `\|`, "<", "&lt;", ">", "&gt;").Replace(s)
	return s
}

// mdCode wraps s in a code span, which also stops it rendering as Markdown.
func mdCode(s string) string {
	if s == "" {
		return ""
	}
	s = strings.NewReplacer("\r", " ", "\n", " ", "|", `\|`).Replace(s)
	fence := "`"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	pad := ""
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		pad = " "
	}
	return fence + pad + s + pad + fence
}
