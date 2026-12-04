package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"gmproxy/internal/audit"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, audit.NewSM3Hasher()))
}

func run(args []string, stdout, stderr io.Writer, hasher audit.Hasher) int {
	flags := flag.NewFlagSet("auditverify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	filePath := flags.String("file", "", "audit JSONL file to verify")
	jsonOutput := flags.Bool("json", false, "emit machine-readable JSON")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *filePath == "" {
		fmt.Fprintln(stderr, "auditverify: -file is required")
		return 2
	}
	file, err := os.Open(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "auditverify: open %s: %v\n", *filePath, err)
		return 2
	}
	defer file.Close()

	report := audit.VerifyChain(file, hasher)
	if *jsonOutput {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "auditverify: encode report: %v\n", err)
			return 2
		}
	} else if report.OK {
		fmt.Fprintf(stdout, "OK entries=%d last_hash=%s\n", report.Entries, report.LastHash)
	} else {
		fmt.Fprintf(stdout, "FAIL entries=%d issues=%d\n", report.Entries, len(report.Issues))
		for index, issue := range report.Issues {
			if index == 10 {
				fmt.Fprintf(stdout, "... %d more issue(s)\n", len(report.Issues)-index)
				break
			}
			fmt.Fprintf(stdout, "line=%d code=%s message=%s\n", issue.Line, issue.Code, issue.Message)
			if issue.Expected != "" {
				fmt.Fprintf(stdout, "  expected=%s\n", issue.Expected)
			}
			if issue.Actual != "" {
				fmt.Fprintf(stdout, "  actual=%s\n", issue.Actual)
			}
		}
	}
	if report.OK {
		return 0
	}
	return 1
}
