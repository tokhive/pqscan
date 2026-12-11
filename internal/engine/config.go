package engine

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"

	"github.com/tokhive/pqscan/internal/rules"
)

var (
	nginxCurve     = regexp.MustCompile(`^\s*ssl_ecdh_curve\s+([^;]+);`)
	nginxProtocols = regexp.MustCompile(`^\s*ssl_protocols\s+([^;]+);`)
	nginxCiphers   = regexp.MustCompile(`^\s*ssl_ciphers\s+([^;]+);`)
	nginxListenSSL = regexp.MustCompile(`^\s*(listen\s+[^;]*\bssl\b|ssl_certificate\s)`)
	sshdList       = regexp.MustCompile(`(?i)^\s*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)\s+(\S+)`)
	sshdHostKey    = regexp.MustCompile(`(?i)^\s*HostKey\s+(\S+)`)
	opensslGroups  = regexp.MustCompile(`(?i)^\s*(Groups|Curves|ECDHParameters)\s*=\s*(.+)$`)
)

// scanServerConfig reads nginx, sshd and OpenSSL configuration.
func scanServerConfig(pack *rules.Pack, kind, rel string, data []byte) []Finding {
	var out []Finding
	add := func(ln int, alg, rule, ev string, conf string) {
		out = append(out, Finding{
			Detector: DetConfig, RuleID: rule, Algorithm: alg, Primitive: "key-agree",
			Location: Location{File: rel, Line: ln}, Evidence: clip(strings.TrimSpace(ev), 160), Confidence: conf,
		})
	}
	groupList := func(ln int, list, rule, line string) (sawHybrid bool, sawAny bool) {
		for _, g := range strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == ',' || r == ' ' }) {
			g = strings.TrimPrefix(strings.TrimPrefix(g, "+"), "-")
			if g == "" {
				continue
			}
			alg, ok := pack.Group(g)
			if !ok {
				continue
			}
			sawAny = true
			if alg == "X25519MLKEM768" || alg == "ML-KEM" {
				sawHybrid = true
			}
			add(ln, alg, rule, line, High)
		}
		return
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	ln := 0
	tlsServer, curveSet, hybrid := 0, false, false
	kexSet, sshHybrid := false, false
	for sc.Scan() {
		ln++
		line := sc.Text()
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") || strings.Contains(line, IgnoreMarker) {
			continue
		}
		switch kind {
		case "nginx":
			if tlsServer == 0 && nginxListenSSL.MatchString(line) {
				tlsServer = ln
			}
			if m := nginxCurve.FindStringSubmatch(line); m != nil {
				curveSet = true
				h, _ := groupList(ln, m[1], "nginx.ssl_ecdh_curve", line)
				hybrid = hybrid || h
			}
			if m := nginxProtocols.FindStringSubmatch(line); m != nil {
				for _, p := range strings.Fields(m[1]) {
					if p == "TLSv1" || p == "TLSv1.1" || p == "SSLv3" {
						add(ln, "TLS-legacy", "nginx.ssl_protocols", line, High)
						break
					}
				}
			}
			if m := nginxCiphers.FindStringSubmatch(line); m != nil {
				c := strings.ToUpper(m[1])
				for _, part := range strings.Split(c, ":") {
					if strings.HasPrefix(part, "!") || strings.HasPrefix(part, "-") {
						continue
					}
					if strings.Contains(part, "3DES") || strings.Contains(part, "DES-CBC3") {
						add(ln, "3DES", "nginx.ssl_ciphers", line, High)
					}
					if strings.Contains(part, "RC4") {
						add(ln, "RC4", "nginx.ssl_ciphers", line, High)
					}
				}
			}
		case "sshd":
			if m := sshdList.FindStringSubmatch(line); m != nil {
				name := strings.ToLower(m[1])
				h, _ := groupList(ln, m[2], "sshd."+name, line)
				if name == "kexalgorithms" {
					kexSet = true
					sshHybrid = sshHybrid || h
				}
			}
			if m := sshdHostKey.FindStringSubmatch(line); m != nil {
				p := strings.ToLower(m[1])
				switch {
				case strings.Contains(p, "ecdsa"):
					add(ln, "P-256", "sshd.hostkey", line+"  (ssh-keygen default for ECDSA is nistp256)", Inferred)
				case strings.Contains(p, "ed25519"):
					add(ln, "Ed25519", "sshd.hostkey", line, High)
				case strings.Contains(p, "rsa"):
					add(ln, "RSA", "sshd.hostkey", line, Inferred)
				case strings.Contains(p, "dsa"):
					add(ln, "DSA", "sshd.hostkey", line, High)
				}
			}
		case "openssl":
			if m := opensslGroups.FindStringSubmatch(line); m != nil {
				curveSet = true
				h, _ := groupList(ln, m[2], "openssl.groups", line)
				hybrid = hybrid || h
			}
		}
	}
	if kind == "nginx" && tlsServer > 0 && !hybrid {
		ev := "TLS server without ssl_ecdh_curve: key exchange falls back to OpenSSL defaults"
		if curveSet {
			ev = "ssl_ecdh_curve lists no X25519MLKEM768 hybrid group"
		}
		add(tlsServer, "classical-kex-only", "nginx.no_hybrid", ev, map[bool]string{true: High, false: Inferred}[curveSet])
	}
	if kind == "openssl" && curveSet && !hybrid {
		add(1, "classical-kex-only", "openssl.no_hybrid", "Groups lists no X25519MLKEM768 hybrid group", High)
	}
	if kind == "sshd" && kexSet && !sshHybrid {
		add(1, "classical-kex-only", "sshd.no_hybrid", "KexAlgorithms lists no mlkem768x25519-sha256 / sntrup761x25519 hybrid", High)
	}
	return out
}
