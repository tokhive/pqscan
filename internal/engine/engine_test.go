package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tokhive/pqscan/internal/rules"
)

func pack(t *testing.T) *rules.Pack {
	t.Helper()
	p, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type key struct{ file, alg string }

func index(fs []Finding) map[key]Finding {
	m := map[key]Finding{}
	for _, f := range fs {
		m[key{f.Location.String(), f.Algorithm}] = f
	}
	return m
}

func TestScanFixtureRepo(t *testing.T) {
	res, err := Scan(context.Background(), pack(t), Options{Paths: []string{"../../testdata/repo"}})
	if err != nil {
		t.Fatal(err)
	}
	got := index(res.Findings)
	want := []key{
		{"api/server.go:12", "P-256"},
		{"api/server.go:13", "RSA-1024"},
		{"api/server.go:14", "ML-KEM"},
		{"api/keys.py:5", "P-256"},
		{"api/keys.py:8", "RSA-3072+"},
		{"api/keys.py:11", "MD5"},
		{"api/keys.py:13", "Ed25519"},
		{"wallet/sign.ts:1", "secp256k1"},
		{"wallet/sign.ts:6", "P-256"},
		{"wallet/sign.ts:10", "RSA-2048"},
		{"wallet/sign.ts:14", "P-256"},
		{"contracts/Vault.sol:9", "secp256k1"},
		{"contracts/Vault.sol:12", "P-256"},
		{"package.json:4", "secp256k1"},
		{"package.json:5", "Ed25519"},
		{"requirements.txt:2", "secp256k1"},
		{"requirements.txt:4", "BN254"},
		{"go.mod:6", "secp256k1"},
		{"go.mod:7", "BLS12-381"},
		{"infra/nginx.conf:5", "P-256"},
		{"infra/nginx.conf:4", "TLS-legacy"},
		{"infra/nginx.conf:2", "classical-kex-only"},
		{"infra/kms.tf:2", "P-256"},
		{"ssh/sshd_config:1", "P-256"},
		{"ssh/sshd_config:3", "P-256"},
		{"ssh/sshd_config:1", "classical-kex-only"},
	}
	for _, k := range want {
		if _, ok := got[k]; !ok {
			t.Errorf("missing finding %s %s", k.file, k.alg)
		}
	}
	// ignore marker and skipped directories
	if _, ok := got[key{"wallet/sign.ts:13", "SHA-1"}]; ok {
		t.Error("pqscan:ignore line was reported")
	}
	for _, f := range res.Findings {
		if filepath.Dir(f.Location.File) == "node_modules/x" {
			t.Error("node_modules was scanned")
		}
		if f.Tier == "" || f.ID == "" {
			t.Errorf("unassessed finding %+v", f)
		}
	}
	// tier order
	for i := 1; i < len(res.Findings); i++ {
		if rules.TierRank(res.Findings[i-1].Tier) > rules.TierRank(res.Findings[i].Tier) {
			t.Fatalf("findings not sorted by tier at %d", i)
		}
	}
	if res.Findings[0].Tier != "P0" {
		t.Errorf("first finding tier = %s", res.Findings[0].Tier)
	}
}

func TestExclude(t *testing.T) {
	res, err := Scan(context.Background(), pack(t), Options{Paths: []string{"../../testdata/repo"}, Exclude: []string{"wallet", "*.py"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if filepath.Dir(f.Location.File) == "wallet" || filepath.Ext(f.Location.File) == ".py" {
			t.Errorf("excluded file reported: %s", f.Location)
		}
	}
}

func makeCert(t *testing.T, tmpl *x509.Certificate, pub any, parent *x509.Certificate, signer any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// testChain returns leaf (RSA-2048) <- intermediate (P-256 CA) <- root (P-384).
func testChain(t *testing.T) []*x509.Certificate {
	rootKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now()
	ca := func(n int64, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn}, NotBefore: now, NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	rootT := ca(1, "Test Root")
	root := makeCert(t, rootT, &rootKey.PublicKey, rootT, rootKey)
	inter := makeCert(t, ca(2, "Test P256 CA"), &interKey.PublicKey, root, rootKey)
	leaf := makeCert(t, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "example.test"}, DNSNames: []string{"example.test"},
		NotBefore: now, NotAfter: now.Add(time.Hour)}, &leafKey.PublicKey, inter, interKey)
	return []*x509.Certificate{leaf, inter, root}
}

func TestCertificateChain(t *testing.T) {
	dir := t.TempDir()
	var pemData []byte
	for _, c := range testChain(t) {
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kb, _ := x509.MarshalECPrivateKey(k)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	os.WriteFile(filepath.Join(dir, "chain.pem"), pemData, 0o600)
	os.WriteFile(filepath.Join(dir, "site.key"), keyPEM, 0o600)

	res, err := Scan(context.Background(), pack(t), Options{Paths: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	var sawCA, sawLeaf, sawRoot, sawKey bool
	for _, f := range res.Findings {
		switch {
		case f.Cert != nil && f.Cert.Role == "intermediate" && f.Algorithm == "P-256":
			sawCA = true
			if f.Score < 80 {
				t.Errorf("P-256 CA score = %d, want >= 80 (deadline factor)", f.Score)
			}
			if f.Context["deadline"] == "" {
				t.Error("P-256 CA finding lacks deadline context")
			}
		case f.Cert != nil && f.Cert.Role == "leaf" && f.Algorithm == "RSA-2048":
			sawLeaf = true
		case f.Cert != nil && f.Cert.Role == "root" && f.Algorithm == "P-384":
			sawRoot = true
		case f.RuleID == "key.private" && f.Algorithm == "P-256":
			sawKey = true
			if f.Evidence != "private key ECDSA P-256" {
				t.Errorf("private key evidence leaks or changed: %q", f.Evidence)
			}
		}
	}
	if !sawCA || !sawLeaf || !sawRoot || !sawKey {
		t.Errorf("ca=%v leaf=%v root=%v key=%v; findings=%+v", sawCA, sawLeaf, sawRoot, sawKey, res.Findings)
	}
	if res.Findings[0].Algorithm != "P-256" || res.Findings[0].Cert == nil || !res.Findings[0].Cert.IsCA {
		t.Errorf("P-256 CA should rank first, got %s %s", res.Findings[0].Algorithm, res.Findings[0].Location)
	}
}

func TestReassessWithNewRulePack(t *testing.T) {
	p := pack(t)
	res, _ := Scan(context.Background(), p, Options{Paths: []string{"../../testdata/repo/contracts"}})
	for _, f := range res.Findings {
		if f.Algorithm == "secp256k1" && f.Tier != "P1" {
			t.Fatalf("secp256k1 tier = %s", f.Tier)
		}
	}
	// Simulate news: secp256k1 escalated to P0.
	a := p.Algorithms["secp256k1"]
	a.Tier = "P0"
	p.Algorithms["secp256k1"] = a
	p.Version = "test-escalation"
	Assess(p, res)
	if res.RulePack != "test-escalation" {
		t.Error("rule pack version not updated")
	}
	for _, f := range res.Findings {
		if f.Algorithm == "secp256k1" && f.Tier != "P0" {
			t.Errorf("re-assessed secp256k1 tier = %s", f.Tier)
		}
	}
}

func TestParseEndpoint(t *testing.T) {
	cases := map[string][2]string{
		"example.com":            {"tls", "example.com:443"},
		"https://example.com/x":  {"tls", "example.com:443"},
		"tls://example.com:8443": {"tls", "example.com:8443"},
		"ssh://git.example.com":  {"ssh", "git.example.com:22"},
		"[::1]:2222":             {"tls", "[::1]:2222"},
	}
	for in, want := range cases {
		s, a, err := parseEndpoint(in)
		if err != nil || s != want[0] || a != want[1] {
			t.Errorf("parseEndpoint(%q) = %s %s %v, want %v", in, s, a, err, want)
		}
	}
	if _, _, err := parseEndpoint("ftp://x"); err == nil {
		t.Error("ftp scheme accepted")
	}
}
