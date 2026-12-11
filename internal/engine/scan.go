package engine

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tokhive/pqscan/internal/rules"
)

// Options configures a scan.
type Options struct {
	Paths     []string      // directories or files to scan
	Endpoints []string      // host:port, tls://host:port or ssh://host:port
	Exclude   []string      // glob patterns matched against slash paths and base names
	MaxBytes  int64         // skip files larger than this (default 2 MiB)
	Timeout   time.Duration // per-endpoint timeout (default 10s)
	// RelativeTo, if set, is the directory file locations are reported
	// relative to (for example the repository root, so SARIF paths resolve
	// in GitHub code scanning). Default: each scanned path.
	RelativeTo string
	OnEvent    func(Event)
}

// Result is the output of a scan.
type Result struct {
	Tool        string    `json:"tool"`
	ToolVersion string    `json:"toolVersion"`
	RulePack    string    `json:"rulePack"`
	StartedAt   time.Time `json:"startedAt"`
	FinishedAt  time.Time `json:"finishedAt"`
	Targets     []string  `json:"targets"`
	Findings    []Finding `json:"findings"`
	Summary     Summary   `json:"summary"`
	Warnings    []string  `json:"warnings,omitempty"`
}

// Summary counts findings by tier.
type Summary struct {
	Total  int            `json:"total"`
	ByTier map[string]int `json:"byTier"`
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, "dist": true, "build": true, "target": true, ".next": true,
	".tox": true, ".mypy_cache": true, ".pytest_cache": true, "out": true, "coverage": true,
}

// Version is set by the CLI at build time.
var Version = "dev"

// Scan runs every detector over the given paths and endpoints.
func Scan(ctx context.Context, pack *rules.Pack, opt Options) (*Result, error) {
	if opt.MaxBytes == 0 {
		opt.MaxBytes = 2 << 20
	}
	if opt.Timeout == 0 {
		opt.Timeout = 10 * time.Second
	}
	emit := func(e Event) {
		if opt.OnEvent != nil {
			opt.OnEvent(e)
		}
	}
	res := &Result{Tool: "pqscan", ToolVersion: Version, RulePack: pack.Version, StartedAt: time.Now().UTC()}
	var out []Finding
	add := func(fs ...Finding) {
		for _, f := range fs {
			f.setID()
			out = append(out, f)
			emit(Event{Kind: "finding", Detector: f.Detector, Target: f.Location.String(), Message: f.Algorithm})
		}
	}
	warn := func(msg string) {
		res.Warnings = append(res.Warnings, msg)
		emit(Event{Kind: "warn", Message: msg})
	}

	for _, root := range opt.Paths {
		res.Targets = append(res.Targets, root)
		emit(Event{Kind: "start", Target: root})
		info, err := os.Stat(root)
		if err != nil {
			return nil, err
		}
		base := root
		if !info.IsDir() {
			base = filepath.Dir(root)
		}
		if opt.RelativeTo != "" {
			if b, err := filepath.Abs(opt.RelativeTo); err == nil {
				if r, err := filepath.Abs(root); err == nil {
					root = r
				}
				base = b
			}
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				warn(err.Error())
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			rel, _ := filepath.Rel(base, path)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if path != root && (skipDirs[d.Name()] || excluded(rel, d.Name(), opt.Exclude)) {
					return filepath.SkipDir
				}
				return nil
			}
			if excluded(rel, d.Name(), opt.Exclude) || !d.Type().IsRegular() {
				return nil
			}
			fi, err := d.Info()
			if err != nil || fi.Size() > opt.MaxBytes {
				return nil
			}
			kind := classify(d.Name())
			if kind == "" {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				warn(err.Error())
				return nil
			}
			if looksBinary(data) && kind != "cert" {
				return nil
			}
			emit(Event{Kind: "file", Target: rel})
			switch kind {
			case "cert":
				add(scanCertFile(rel, data)...)
			case "dep":
				add(scanDependencies(pack, rel, d.Name(), data)...)
			case "nginx", "sshd", "openssl":
				add(scanServerConfig(pack, kind, rel, data)...)
				add(scanSource(pack, "config", rel, data)...)
			default:
				add(scanSource(pack, kind, rel, data)...)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	for _, ep := range opt.Endpoints {
		res.Targets = append(res.Targets, ep)
		emit(Event{Kind: "endpoint", Target: ep})
		fs, err := scanEndpoint(ctx, ep, opt.Timeout)
		if err != nil {
			warn(ep + ": " + err.Error())
		}
		add(fs...)
	}

	res.Findings = dedupe(out)
	Assess(pack, res)
	res.FinishedAt = time.Now().UTC()
	emit(Event{Kind: "done", Count: len(res.Findings)})
	return res, nil
}

func excluded(rel, name string, globs []string) bool {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, name); ok {
			return true
		}
		if ok, _ := filepath.Match(g, rel); ok {
			return true
		}
		if strings.HasPrefix(rel, strings.TrimSuffix(g, "/**")+"/") && strings.HasSuffix(g, "/**") {
			return true
		}
	}
	return false
}

// classify maps a file name to the detector that reads it.
func classify(name string) string {
	lower := strings.ToLower(name)
	switch lower {
	case "package.json", "go.mod", "pyproject.toml", "pipfile", "setup.cfg":
		return "dep"
	case "sshd_config", "ssh_config":
		return "sshd"
	case "nginx.conf":
		return "nginx"
	case "openssl.cnf", "openssl.conf":
		return "openssl"
	}
	if strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt") {
		return "dep"
	}
	if strings.HasPrefix(lower, "sshd_config") {
		return "sshd"
	}
	switch filepath.Ext(lower) {
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		return "javascript"
	case ".sol":
		return "solidity"
	case ".pem", ".crt", ".cer", ".der", ".key", ".pub":
		return "cert"
	case ".tf", ".hcl", ".yaml", ".yml", ".toml":
		return "config"
	case ".conf":
		if strings.Contains(lower, "nginx") || strings.Contains(lower, "ssl") || strings.Contains(lower, "tls") {
			return "nginx"
		}
		return "config"
	}
	return ""
}

func looksBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	for _, c := range b[:n] {
		if c == 0 {
			return true
		}
	}
	return false
}

func dedupe(in []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range in {
		if seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		out = append(out, f)
	}
	return out
}

// Sort orders findings by tier, then score, then location.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		if ri, rj := rules.TierRank(fs[i].Tier), rules.TierRank(fs[j].Tier); ri != rj {
			return ri < rj
		}
		if fs[i].Score != fs[j].Score {
			return fs[i].Score > fs[j].Score
		}
		return fs[i].Location.String() < fs[j].Location.String()
	})
}
