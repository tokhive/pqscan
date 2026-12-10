package rules

import "testing"

func TestDefaultPackParses(t *testing.T) {
	p, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if p.Lookup("P-256").Tier != "P0" {
		t.Error("P-256 should be P0 in the default pack")
	}
	if a, ok := p.Group("X25519MLKEM768"); !ok || a != "X25519MLKEM768" {
		t.Error("group lookup is not case-insensitive")
	}
}

func TestRSABySize(t *testing.T) {
	for bits, want := range map[int]string{0: "RSA", 1024: "RSA-1024", 2048: "RSA-2048", 3072: "RSA-3072+", 4096: "RSA-3072+"} {
		if got := RSABySize(bits); got != want {
			t.Errorf("RSABySize(%d) = %s, want %s", bits, got, want)
		}
	}
}

func TestParseRejectsBadPack(t *testing.T) {
	if _, err := Parse([]byte(`{"version":"x","tiers":{"P0":{}},"algorithms":{"A":{"tier":"P9"}}}`)); err == nil {
		t.Error("unknown tier accepted")
	}
}
