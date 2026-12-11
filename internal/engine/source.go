package engine

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/tokhive/pqscan/internal/rules"
)

// IgnoreMarker on a line suppresses findings on that line.
const IgnoreMarker = "pqscan:ignore"

// scanSource runs the rule pack's patterns for a language over a file.
func scanSource(pack *rules.Pack, lang, rel string, data []byte) []Finding {
	text := string(data)
	lineStarts := []int{0}
	for i, c := range data {
		if c == '\n' {
			lineStarts = append(lineStarts, i+1)
		}
	}
	lineOf := func(off int) int {
		lo, hi := 0, len(lineStarts)-1
		for lo < hi {
			mid := (lo + hi + 1) / 2
			if lineStarts[mid] <= off {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		return lo + 1
	}
	lineText := func(n int) string {
		start := lineStarts[n-1]
		end := len(data)
		if n < len(lineStarts) {
			end = lineStarts[n] - 1
		}
		return string(bytes.TrimRight(data[start:end], "\r"))
	}

	var out []Finding
	seen := map[string]bool{} // one finding per rule per line
	for _, p := range pack.Patterns {
		if !p.AppliesTo(lang) {
			continue
		}
		for _, m := range p.Re().FindAllStringSubmatchIndex(text, -1) {
			ln := lineOf(m[0])
			lt := lineText(ln)
			if strings.Contains(lt, IgnoreMarker) {
				continue
			}
			alg := p.Algorithm
			if p.SizeGroup > 0 && len(m) > 2*p.SizeGroup+1 && m[2*p.SizeGroup] >= 0 {
				alg = rules.RSAFromString(text[m[2*p.SizeGroup]:m[2*p.SizeGroup+1]])
			}
			key := p.ID + "|" + alg + "|" + strconv.Itoa(ln)
			if seen[key] {
				continue
			}
			seen[key] = true
			det := DetSource
			if lang == "config" {
				det = DetConfig
			}
			f := Finding{
				Detector:   det,
				RuleID:     p.ID,
				Algorithm:  alg,
				Primitive:  p.Primitive,
				Location:   Location{File: rel, Line: ln},
				Evidence:   clip(strings.TrimSpace(lt), 160),
				Confidence: p.Confidence,
			}
			if p.Note != "" {
				f.Context = map[string]string{"note": p.Note}
			}
			out = append(out, f)
		}
	}
	return out
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
