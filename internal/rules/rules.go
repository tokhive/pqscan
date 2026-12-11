// Package rules loads the versioned risk rule pack. Tiers live in data, not
// code, so new information about the December 2026 event only needs a new
// rule pack, and existing scan results can be re-scored without re-scanning.
package rules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

//go:embed rulepack.json
var defaultPack []byte

// Tier order, most urgent first.
var TierOrder = []string{"P0", "P1", "P2", "legacy", "safe"}

// TierRank returns 0 for P0 … 4 for safe, and 99 for unknown tiers.
func TierRank(t string) int {
	for i, x := range TierOrder {
		if x == t {
			return i
		}
	}
	return 99
}

type Source struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	URL   string `json:"url"`
}

type Tier struct {
	Label  string  `json:"label"`
	Weight float64 `json:"weight"`
}

type Algorithm struct {
	Tier    string   `json:"tier"`
	Name    string   `json:"name"`
	OID     string   `json:"oid,omitempty"`
	Family  string   `json:"family"`
	Migrate string   `json:"migrate"`
	Sources []string `json:"sources"`
}

type Pattern struct {
	ID         string   `json:"id"`
	Langs      []string `json:"langs"`
	Regex      string   `json:"regex"`
	Algorithm  string   `json:"algorithm"`
	SizeGroup  int      `json:"sizeGroup,omitempty"`
	Primitive  string   `json:"primitive"`
	Confidence string   `json:"confidence"`
	Note       string   `json:"note,omitempty"`
	Multiline  bool     `json:"multiline,omitempty"`

	re *regexp.Regexp
}

// Re returns the compiled expression.
func (p *Pattern) Re() *regexp.Regexp { return p.re }

// AppliesTo reports whether the pattern runs on files of the given language.
func (p *Pattern) AppliesTo(lang string) bool {
	for _, l := range p.Langs {
		if l == lang || (l == "*" && lang != "") {
			return true
		}
	}
	return false
}

type Dependency struct {
	Ecosystem  string   `json:"ecosystem"`
	Name       string   `json:"name"`
	Algorithms []string `json:"algorithms"`
}

type Pack struct {
	Version      string               `json:"version"`
	Name         string               `json:"name"`
	Note         string               `json:"note"`
	Sources      []Source             `json:"sources"`
	Tiers        map[string]Tier      `json:"tiers"`
	Algorithms   map[string]Algorithm `json:"algorithms"`
	Groups       map[string]string    `json:"groups"`
	Patterns     []*Pattern           `json:"patterns"`
	Dependencies []Dependency         `json:"dependencies"`
}

// Default returns the rule pack built into the binary.
func Default() (*Pack, error) { return Parse(defaultPack) }

// Load reads a rule pack from disk, or the built-in one when path is empty.
func Load(path string) (*Pack, error) {
	if path == "" {
		return Default()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes and validates a rule pack.
func Parse(b []byte) (*Pack, error) {
	var p Pack
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("rule pack: %w", err)
	}
	if p.Version == "" {
		return nil, fmt.Errorf("rule pack: missing version")
	}
	for k, a := range p.Algorithms {
		if _, ok := p.Tiers[a.Tier]; !ok {
			return nil, fmt.Errorf("rule pack: algorithm %q has unknown tier %q", k, a.Tier)
		}
	}
	for _, pt := range p.Patterns {
		re, err := regexp.Compile(pt.Regex)
		if err != nil {
			return nil, fmt.Errorf("rule pack: pattern %s: %w", pt.ID, err)
		}
		pt.re = re
		if _, ok := p.Algorithms[pt.Algorithm]; !ok && pt.SizeGroup == 0 {
			return nil, fmt.Errorf("rule pack: pattern %s references unknown algorithm %q", pt.ID, pt.Algorithm)
		}
	}
	for g, a := range p.Groups {
		if _, ok := p.Algorithms[a]; !ok {
			return nil, fmt.Errorf("rule pack: group %q references unknown algorithm %q", g, a)
		}
	}
	for _, d := range p.Dependencies {
		for _, a := range d.Algorithms {
			if _, ok := p.Algorithms[a]; !ok {
				return nil, fmt.Errorf("rule pack: dependency %s references unknown algorithm %q", d.Name, a)
			}
		}
	}
	return &p, nil
}

// Group maps a TLS/SSH group or algorithm name to an algorithm key.
func (p *Pack) Group(name string) (string, bool) {
	a, ok := p.Groups[strings.ToLower(strings.TrimSpace(name))]
	return a, ok
}

// RSABySize maps an RSA modulus size to an algorithm key.
func RSABySize(bits int) string {
	switch {
	case bits <= 0:
		return "RSA"
	case bits < 2048:
		return "RSA-1024"
	case bits < 3072:
		return "RSA-2048"
	default:
		return "RSA-3072+"
	}
}

// RSAFromString parses a size captured by a pattern.
func RSAFromString(s string) string {
	n, err := strconv.Atoi(s)
	if err != nil {
		return "RSA"
	}
	return RSABySize(n)
}

// Lookup returns the algorithm entry, falling back to an unknown P1 entry.
func (p *Pack) Lookup(key string) Algorithm {
	if a, ok := p.Algorithms[key]; ok {
		return a
	}
	return Algorithm{Tier: "P1", Name: key, Family: "unknown"}
}

// SourceURLs returns the URLs behind an algorithm's tier.
func (p *Pack) SourceURLs(a Algorithm) []string {
	var out []string
	for _, id := range a.Sources {
		for _, s := range p.Sources {
			if s.ID == id {
				out = append(out, s.URL)
			}
		}
	}
	return out
}
