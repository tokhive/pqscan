package engine

import (
	"math"

	"github.com/tokhive/pqscan/internal/rules"
)

// Assess fills tiers and scores from the rule pack. It is pure over the
// findings, so a new rule pack re-scores old results without re-scanning.
func Assess(pack *rules.Pack, res *Result) {
	res.RulePack = pack.Version
	res.Summary = Summary{ByTier: map[string]int{}}
	for i := range res.Findings {
		f := &res.Findings[i]
		a := pack.Lookup(f.Algorithm)
		f.Tier = a.Tier
		f.TierLabel = pack.Tiers[a.Tier].Label
		f.Name = a.Name
		f.Migrate = a.Migrate
		f.Sources = pack.SourceURLs(a)
		f.Score = Score(pack, f)
		res.Summary.ByTier[f.Tier]++
		if f.Tier != "safe" {
			res.Summary.Total++
		}
	}
	Sort(res.Findings)
}

// Score is a 0-100 priority combining algorithm risk, exposure, external
// deadline, and ease of migration (easier first), per the design doc.
func Score(pack *rules.Pack, f *Finding) int {
	risk := pack.Tiers[f.Tier].Weight
	if risk == 0 {
		return 0
	}

	exposure := map[string]float64{
		DetEndpoint: 1.0, DetCertificate: 0.7, DetConfig: 0.7, DetSource: 0.5, DetDependency: 0.4,
	}[f.Detector]

	deadline := 0.0
	// Chrome distrusts P-256 CA keys on 2027-03-15.
	if f.Algorithm == "P-256" && f.Cert != nil && f.Cert.IsCA {
		deadline = 1.0
	}
	if f.Algorithm == "classical-kex-only" && f.Detector == DetEndpoint {
		deadline = 0.5
	}

	ease := map[string]float64{
		DetConfig: 1.0, DetEndpoint: 0.8, DetSource: 0.6, DetDependency: 0.6, DetCertificate: 0.6,
	}[f.Detector]

	conf := map[string]float64{Confirmed: 1.0, High: 0.9, Inferred: 0.6}[f.Confidence]
	if conf == 0 {
		conf = 0.6
	}

	s := (0.5*risk + 0.2*exposure + 0.2*deadline + 0.1*ease) * conf
	return int(math.Round(s * 100))
}

// AtOrAbove reports whether any finding is at or above the given tier.
func AtOrAbove(res *Result, tier string) []Finding {
	limit := rules.TierRank(tier)
	var out []Finding
	for _, f := range res.Findings {
		if f.Tier != "safe" && rules.TierRank(f.Tier) <= limit {
			out = append(out, f)
		}
	}
	return out
}
