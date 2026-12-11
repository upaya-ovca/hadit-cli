package main

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func headers(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

func TestAuditFullMarks(t *testing.T) {
	h := headers(
		"Content-Security-Policy", "default-src 'self'",
		"Strict-Transport-Security", "max-age=63072000",
		"X-Frame-Options", "DENY",
		"X-Content-Type-Options", "nosniff",
		"Referrer-Policy", "no-referrer",
		"Permissions-Policy", "geolocation=()",
		"Cross-Origin-Opener-Policy", "same-origin",
	)
	res := Audit("https://a.test", h, DefaultRules())
	if res.Score != res.MaxScore {
		t.Fatalf("score = %d, want %d", res.Score, res.MaxScore)
	}
	if got := Grade(res.Score, res.MaxScore); got != "A" {
		t.Fatalf("grade = %q, want A", got)
	}
}

func TestAuditMissingHeaders(t *testing.T) {
	res := Audit("https://b.test", headers("X-Content-Type-Options", "nosniff"), DefaultRules())
	if res.Score != 1 {
		t.Fatalf("score = %d, want 1", res.Score)
	}
	if res.MaxScore != 12 {
		t.Fatalf("max = %d, want 12", res.MaxScore)
	}
	missing := strings.Join(MissingHeaders(res), ",")
	if !strings.Contains(missing, "Content-Security-Policy") {
		t.Fatalf("missing list = %q", missing)
	}
}

func TestGradeBoundaries(t *testing.T) {
	cases := []struct {
		score int
		max   int
		want  string
	}{
		{12, 12, "A"},
		{9, 12, "B"},
		{6, 12, "C"},
		{1, 12, "D"},
		{0, 12, "F"},
	}
	for _, c := range cases {
		if got := Grade(c.score, c.max); got != c.want {
			t.Errorf("Grade(%d,%d) = %q, want %q", c.score, c.max, got, c.want)
		}
	}
}

func TestWriteCSV(t *testing.T) {
	res := Audit("https://c.test", headers("X-Frame-Options", "SAMEORIGIN"), DefaultRules())
	var buf bytes.Buffer
	if err := WriteCSV(&buf, []Result{res}); err != nil {
		t.Fatalf("WriteCSV: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines: %q", len(lines), buf.String())
	}
	if !strings.HasPrefix(lines[0], "url,score,max_score,grade") {
		t.Fatalf("header = %q", lines[0])
	}
	if !strings.Contains(lines[1], "https://c.test") {
		t.Fatalf("row = %q", lines[1])
	}
}

func TestReadTargets(t *testing.T) {
	in := strings.NewReader("# hosts\n\nhttps://a.test\n https://b.test \n")
	got, err := readTargets(in)
	if err != nil {
		t.Fatalf("readTargets: %v", err)
	}
	if len(got) != 2 || got[1] != "https://b.test" {
		t.Fatalf("targets = %v", got)
	}
	if _, err := readTargets(strings.NewReader("\n# only comments\n")); err == nil {
		t.Fatal("expected an error for an empty list")
	}
}
