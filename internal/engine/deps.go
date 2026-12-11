package engine

import (
	"bufio"
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/tokhive/pqscan/internal/rules"
)

// scanDependencies matches declared dependencies against the rule pack's
// library knowledge base. Confidence is "inferred": a library being present
// does not prove which algorithm the code actually calls.
func scanDependencies(pack *rules.Pack, rel, name string, data []byte) []Finding {
	lower := strings.ToLower(name)
	var eco string
	var deps map[string]int // name -> line
	switch {
	case lower == "package.json":
		eco, deps = "npm", npmDeps(data)
	case lower == "go.mod":
		eco, deps = "go", goModDeps(data)
	default:
		eco, deps = "pypi", pyDeps(data)
	}
	var out []Finding
	for _, d := range pack.Dependencies {
		if d.Ecosystem != eco {
			continue
		}
		ln, ok := deps[normalizeDep(eco, d.Name)]
		if !ok && eco == "go" {
			// match module path prefixes, e.g. gnark-crypto vs a /v2 suffix
			for k, v := range deps {
				if strings.HasPrefix(k, d.Name) || strings.HasPrefix(d.Name, k+"/") {
					ln, ok = v, true
					break
				}
			}
		}
		if !ok {
			continue
		}
		for _, alg := range d.Algorithms {
			out = append(out, Finding{
				Detector:   DetDependency,
				RuleID:     "dep." + eco,
				Algorithm:  alg,
				Location:   Location{File: rel, Line: ln},
				Evidence:   eco + " dependency " + d.Name,
				Confidence: Inferred,
				Context:    map[string]string{"package": d.Name, "ecosystem": eco},
			})
		}
	}
	return out
}

func normalizeDep(eco, n string) string {
	n = strings.ToLower(n)
	if eco == "pypi" {
		n = strings.NewReplacer("_", "-", ".", "-").Replace(n)
	}
	return n
}

func lineIndex(data []byte, needle string) int {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	ln := 0
	for sc.Scan() {
		ln++
		if strings.Contains(sc.Text(), needle) {
			return ln
		}
	}
	return 0
}

func npmDeps(data []byte) map[string]int {
	var pj struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	out := map[string]int{}
	if json.Unmarshal(data, &pj) != nil {
		return out
	}
	for _, m := range []map[string]string{pj.Dependencies, pj.DevDependencies, pj.PeerDependencies, pj.OptionalDependencies} {
		for k := range m {
			out[strings.ToLower(k)] = lineIndex(data, `"`+k+`"`)
		}
	}
	return out
}

var goReqLine = regexp.MustCompile(`^\s*(?:require\s+)?([a-zA-Z0-9.\-_~/]+\.[a-z]{2,}[a-zA-Z0-9.\-_~/]*)\s+v\d`)

func goModDeps(data []byte) map[string]int {
	out := map[string]int{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	ln := 0
	for sc.Scan() {
		ln++
		line := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "module ") {
			continue
		}
		if m := goReqLine.FindStringSubmatch(line); m != nil {
			out[strings.ToLower(m[1])] = ln
		}
	}
	return out
}

var pyReqName = regexp.MustCompile(`^\s*["']?([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<|=|;|"|'|$|\s)`)

func pyDeps(data []byte) map[string]int {
	out := map[string]int{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	ln := 0
	for sc.Scan() {
		ln++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "-") {
			continue
		}
		// pyproject: dependencies = ["a>=1", "b"] on one line
		if i := strings.Index(line, "["); i > 0 && strings.Contains(line[:i], "=") {
			for _, part := range strings.Split(line[i+1:], ",") {
				part = strings.Trim(strings.TrimSpace(part), `"'] `)
				if m := pyReqName.FindStringSubmatch(part); m != nil {
					out[normalizeDep("pypi", m[1])] = ln
				}
			}
			continue
		}
		if m := pyReqName.FindStringSubmatch(line); m != nil {
			out[normalizeDep("pypi", m[1])] = ln
		}
	}
	return out
}
