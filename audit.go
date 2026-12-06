package main

import (
	"context"
	"io"
	"net/http"
	"strings"
)

// Rule is one header check plus the weight it carries in the score.
type Rule struct {
	Header string
	Weight int
	Note   string
	Check  func(string) bool
}

// Finding records what a single header looked like for one URL.
type Finding struct {
	Header string
	Value  string
	Weight int
	OK     bool
	Note   string
}

// Result is the scored outcome for one target.
type Result struct {
	URL      string
	Score    int
	MaxScore int
	Findings []Finding
	Err      error
}

func present(v string) bool {
	return strings.TrimSpace(v) != ""
}

// DefaultRules returns the checks hadit runs, heaviest first.
func DefaultRules() []Rule {
	return []Rule{
		{Header: "Content-Security-Policy", Weight: 3, Note: "restricts script and style sources", Check: present},
		{Header: "Strict-Transport-Security", Weight: 3, Note: "needs a max-age", Check: func(v string) bool {
			return strings.Contains(strings.ToLower(v), "max-age=")
		}},
		{Header: "X-Frame-Options", Weight: 2, Note: "deny or sameorigin", Check: func(v string) bool {
			v = strings.ToLower(strings.TrimSpace(v))
			return v == "deny" || v == "sameorigin"
		}},
		{Header: "X-Content-Type-Options", Weight: 1, Note: "must be nosniff", Check: func(v string) bool {
			return strings.EqualFold(strings.TrimSpace(v), "nosniff")
		}},
		{Header: "Referrer-Policy", Weight: 1, Note: "trims referrer leakage", Check: present},
		{Header: "Permissions-Policy", Weight: 1, Note: "scopes browser features", Check: present},
		{Header: "Cross-Origin-Opener-Policy", Weight: 1, Note: "isolates the browsing context", Check: present},
	}
}

// Audit scores one header set against the rule table.
func Audit(url string, h http.Header, rules []Rule) Result {
	res := Result{URL: url}
	for _, r := range rules {
		res.MaxScore += r.Weight
		v := h.Get(r.Header)
		ok := v != "" && (r.Check == nil || r.Check(v))
		res.Findings = append(res.Findings, Finding{
			Header: r.Header,
			Value:  v,
			Weight: r.Weight,
			OK:     ok,
			Note:   r.Note,
		})
		if ok {
			res.Score += r.Weight
		}
	}
	return res
}

// Grade maps a score to a letter so reports stay readable.
func Grade(score, max int) string {
	if max <= 0 {
		return "F"
	}
	pct := score * 100 / max
	switch {
	case pct >= 90:
		return "A"
	case pct >= 75:
		return "B"
	case pct >= 50:
		return "C"
	case pct > 0:
		return "D"
	default:
		return "F"
	}
}

// Fetch performs one GET and hands back the response headers.
func Fetch(ctx context.Context, client *http.Client, url string) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "hadit/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)); err != nil {
		return resp.Header, err
	}
	return resp.Header, nil
}
