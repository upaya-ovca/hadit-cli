package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

var csvHeader = []string{"url", "score", "max_score", "grade", "missing_headers"}

// WriteText prints one block per target, listing what each one lacks.
func WriteText(w io.Writer, results []Result) error {
	for _, r := range results {
		if r.Err != nil {
			if _, err := fmt.Fprintf(w, "%-40s error  %v\n", r.URL, r.Err); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(w, "%-40s %2d/%2d  %s\n", r.URL, r.Score, r.MaxScore, Grade(r.Score, r.MaxScore)); err != nil {
			return err
		}
		for _, f := range r.Findings {
			if f.OK {
				continue
			}
			if _, err := fmt.Fprintf(w, "  missing %-28s (%s)\n", f.Header, f.Note); err != nil {
				return err
			}
		}
	}
	return nil
}

// MissingHeaders lists the failed checks in rule order.
func MissingHeaders(r Result) []string {
	var out []string
	for _, f := range r.Findings {
		if !f.OK {
			out = append(out, f.Header)
		}
	}
	return out
}

// WriteCSV writes the export rows used by spreadsheets and dashboards.
func WriteCSV(w io.Writer, results []Result) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, r := range results {
		row := []string{
			r.URL,
			strconv.Itoa(r.Score),
			strconv.Itoa(r.MaxScore),
			Grade(r.Score, r.MaxScore),
			strings.Join(MissingHeaders(r), " "),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func writeCSVFile(path string, results []Result, stdout io.Writer) error {
	if path == "-" {
		return WriteCSV(stdout, results)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return WriteCSV(f, results)
}
