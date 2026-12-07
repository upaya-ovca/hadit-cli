package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const usage = `hadit - score security headers for a list of urls

usage: hadit urls.txt [flags]

flags:
  --min-score int     fail when a url scores below this (default 3)
  --csv string        write one row per url to this file, - for stdout
  --timeout duration  per-request timeout (default 10s)
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "hadit:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("hadit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	minScore := fs.Int("min-score", 3, "minimum passing score")
	csvPath := fs.String("csv", "", "csv output path")
	timeout := fs.Duration("timeout", 10*time.Second, "per-request timeout")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%v\n%s", err, usage)
	}
	if fs.NArg() != 1 {
		return errors.New("expected exactly one urls file\n" + usage)
	}

	src, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer src.Close()

	targets, err := readTargets(src)
	if err != nil {
		return err
	}

	client := &http.Client{Timeout: *timeout}
	rules := DefaultRules()
	results := make([]Result, 0, len(targets))
	failed := false
	for _, target := range targets {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		h, err := Fetch(ctx, client, target)
		cancel()
		res := Audit(target, h, rules)
		res.Err = err
		results = append(results, res)
		if res.Score < *minScore {
			failed = true
		}
	}

	if err := WriteText(stdout, results); err != nil {
		return err
	}
	if *csvPath != "" {
		if err := writeCSVFile(*csvPath, results, stdout); err != nil {
			return err
		}
	}
	if failed {
		return fmt.Errorf("one or more urls scored below %d", *minScore)
	}
	return nil
}

func readTargets(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("no urls found in the input file")
	}
	return out, nil
}
