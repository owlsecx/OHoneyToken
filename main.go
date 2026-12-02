// ============================================================
//
//	OHoneyToken — Honeytoken/Canary Forge
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only) — OWL suite
//
// ============================================================
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

const APPNAME = "OHoneyToken"

const SUITE = "Owl Deception Suite"

const TAGLINE = "Honeytoken / Canary Forge"

const SUBLINE = "Decoy AWS/Slack/GitHub/Stripe creds · deployable files · manifest · trigger correlation"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

const VERSION = "1.0"

func writeUsageHeader(w io.Writer, extra string) {
	fmt.Fprintf(w, "%s — %s\n", APPNAME, TAGLINE)
	fmt.Fprintf(w, "Author: khaled.s.haddad  |  https://owlsec.org  |  v%s\n\n", VERSION)
	fmt.Fprintf(w, "USAGE:\n  %s [options]\n  %s --demo\n  %s  (no args → interactive TUI)\n\n", APPNAME, APPNAME, APPNAME)
	fmt.Fprintf(w, "COMMON OPTIONS:\n")
	fmt.Fprintf(w, "  -h, --help            Show this help\n")
	fmt.Fprintf(w, "  --version             Print version\n")
	fmt.Fprintf(w, "  --demo                Run self-contained demo with synthetic data\n")
	fmt.Fprintf(w, "  --format FMT          Output format: txt|md|json|csv|sarif (default txt)\n")
	fmt.Fprintf(w, "  --output FILE         Write report to FILE (default stdout)\n")
	fmt.Fprintf(w, "  --no-color            Disable ANSI colors\n")
	if extra != "" {
		fmt.Fprintf(w, "\nTOOL OPTIONS:\n%s\n", extra)
	}
	fmt.Fprintf(w, "\nEXAMPLES:\n")
	fmt.Fprintf(w, "  %s --forge all --out-dir ./canaries\n", APPNAME)
	fmt.Fprintf(w, "  %s --forge aws-akid,slack,github-pat\n", APPNAME)
	fmt.Fprintf(w, "  %s --analyze access.log --manifest ./canaries/manifest.json\n", APPNAME)
	fmt.Fprintf(w, "  %s --analyze audit.log --format sarif --output triggers.sarif\n", APPNAME)
	fmt.Fprintf(w, "  %s --demo\n\n", APPNAME)
	fmt.Fprintf(w, "EXPORTS: TXT, Markdown, JSON, CSV, SARIF 2.1.0\n")
	fmt.Fprintf(w, "MITRE ATT&CK tags included on findings where applicable.\n")
	fmt.Fprintf(w, "Grading scale: A+ … F based on finding severity weights.\n")
}

func runDemo() *Report {
	r := newReport("demo")
	kinds := []string{"aws-akid", "aws-secret", "slack", "github-pat", "stripe", "gcp-key", "db-conn", "url", "dns"}
	for _, t := range forgeSet(kinds) {
		r.add(Finding{Severity: "info", Title: "Forged " + t.Kind, Evidence: truncate(firstLine(t.Value), 64),
			Category: "forge", Mitre: []string{"T1552"}, Location: t.TrackURL, Tags: []string{t.Kind},
			Extra: map[string]string{"fingerprint": t.Fingerprint}})
	}
	for _, f := range placementPlan("~", kinds) {
		r.add(f)
	}
	// Simulated trigger with a manifest match.
	man := &Manifest{Tokens: []HoneyToken{{ID: "deadbeef", Kind: "url", Value: "x", TrackURL: "https://" + canaryDomain + "/t/deadbeef"}}}
	analyzeLog(r, []byte("GET https://"+canaryDomain+"/t/deadbeef from 203.0.113.10\nnormal line\n"), man)
	r.finalize()
	return r
}

func runAnalyze(path, format, output string) int {
	return runAnalyzeM(path, "", format, output)
}

func runAnalyzeM(path, manifestPath, format, output string) int {
	r := newReport(path)
	var man *Manifest
	if manifestPath != "" {
		m, err := loadManifest(manifestPath)
		if err != nil {
			errMsg("manifest: " + err.Error())
			return 1
		}
		man = m
		r.Meta["manifest_tokens"] = strconv.Itoa(len(m.Tokens))
	}
	data, err := readFileLimited(path, 64<<20)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	analyzeLog(r, data, man)
	r.finalize()
	_ = exportReport(r, format, output)
	if output != "" || format == "txt" {
		printReportSummary(r)
	}
	return 0
}

func printHelp() {
	extra := `  --forge KINDS         Forge canary tokens (comma list, or "all")
  --out-dir DIR         Write deployable canary files + manifest.json to DIR
  --analyze LOG         Scan a log/text file for honeytoken triggers
  --manifest FILE       Correlate --analyze hits against this manifest.json
  --list-kinds          List supported token kinds
  --list-attck          Show ATT&CK techniques
  --selftest            Run internal self-tests

Kinds: ` + strings.Join(tokenKinds, ", ") + `
`
	writeUsageHeader(os.Stdout, extra)
}

func kindsFromArg(s string) []string {
	if s == "" || strings.EqualFold(s, "all") {
		return tokenKinds
	}
	var out []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	return out
}

func runCLI(args []string) int {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var showHelp, showVersion, demo, noColorFlag, listAttck, listKinds, selfTest bool
	var format, output, forge, outDir, analyze, manifest string
	fs.BoolVar(&showHelp, "help", false, "")
	fs.BoolVar(&showHelp, "h", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&demo, "demo", false, "")
	fs.BoolVar(&noColorFlag, "no-color", false, "")
	fs.StringVar(&format, "format", "txt", "")
	fs.StringVar(&output, "output", "", "")
	fs.StringVar(&forge, "forge", "", "")
	fs.StringVar(&outDir, "out-dir", "", "")
	fs.StringVar(&analyze, "analyze", "", "")
	fs.StringVar(&analyze, "input", "", "")
	fs.StringVar(&analyze, "path", "", "")
	fs.StringVar(&manifest, "manifest", "", "")
	fs.BoolVar(&listAttck, "list-attck", false, "")
	fs.BoolVar(&listKinds, "list-kinds", false, "")
	fs.BoolVar(&selfTest, "selftest", false, "")
	if err := fs.Parse(args); err != nil {
		errMsg(err.Error())
		printHelp()
		return 2
	}
	if noColorFlag {
		noColor = true
	}
	switch {
	case showHelp:
		printHelp()
		return 0
	case showVersion:
		fmt.Printf("%s %s\n", APPNAME, VERSION)
		return 0
	case selfTest:
		return runSelfTest()
	case listKinds:
		for _, k := range tokenKinds {
			fmt.Println("  " + k)
		}
		return 0
	case listAttck:
		table([]string{"ID", "Tactic", "Name"}, attckRows())
		return 0
	case demo:
		r := runDemo()
		_ = exportReport(r, format, output)
		if output != "" || format == "txt" {
			printReportSummary(r)
		}
		return 0
	case analyze != "":
		return runAnalyzeM(analyze, manifest, format, output)
	case forge != "" || outDir != "":
		kinds := kindsFromArg(forge)
		if outDir != "" {
			man, err := writeCanaries(outDir, kinds)
			if err != nil {
				errMsg(err.Error())
				return 1
			}
			okMsg(fmt.Sprintf("Wrote %d canary files + manifest.json to %s", len(man.Tokens), outDir))
			table([]string{"Kind", "ID", "File"}, manifestRows(man))
			return 0
		}
		rows := [][]string{}
		for _, t := range forgeSet(kinds) {
			rows = append(rows, []string{t.Kind, truncate(firstLine(t.Value), 56), t.TrackURL})
		}
		table([]string{"Kind", "Value", "Track URL"}, rows)
		return 0
	}
	printHelp()
	return 2
}

func manifestRows(m *Manifest) [][]string {
	rows := [][]string{}
	for _, t := range m.Tokens {
		rows = append(rows, []string{t.Kind, t.ID, t.File})
	}
	return rows
}

func runTUI() {
	for {
		choice := menu("Main Menu", [][2]string{
			{"Forge tokens (preview)", "generate decoy tokens, show only"},
			{"Forge & write canaries", "write canary files + manifest.json"},
			{"Analyze trigger log", "scan a log for honeytoken use"},
			{"ATT&CK techniques", "techniques this detection supports"},
			{"Run demo", "forge + scan a synthetic log"},
		})
		switch choice {
		case "0", "00", "q", "Q", "":
			okMsg("Goodbye.")
			return
		case "h", "H", "help", "?":
			tuiHelp()
		case "1":
			k := prompt("kinds (comma list, blank=all)")
			rows := [][]string{}
			for _, t := range forgeSet(kindsFromArg(k)) {
				rows = append(rows, []string{t.Kind, truncate(firstLine(t.Value), 52), t.Fingerprint})
			}
			table([]string{"Kind", "Value", "Fingerprint"}, rows)
			pause()
		case "2":
			dir := prompt("output directory")
			if dir == "" {
				warnMsg("cancelled")
				pause()
				continue
			}
			man, err := writeCanaries(dir, tokenKinds)
			if err != nil {
				errMsg(err.Error())
			} else {
				okMsg(fmt.Sprintf("Wrote %d canaries + manifest.json", len(man.Tokens)))
				table([]string{"Kind", "ID", "File"}, manifestRows(man))
			}
			pause()
		case "3":
			p := prompt("log file")
			m := prompt("manifest.json (blank = heuristics only)")
			runAnalyzeM(p, m, "txt", "")
			pause()
		case "4":
			table([]string{"ID", "Tactic", "Name"}, attckRows())
			pause()
		case "5":
			printReportSummary(runDemo())
			pause()
		default:
			warnMsg("Invalid selection")
			pause()
		}
	}
}

func main() {
	if len(os.Args) <= 1 {
		runTUI()
		return
	}
	for _, a := range os.Args[1:] {
		if a == "--no-color" {
			noColor = true
		}
	}
	os.Exit(runCLI(os.Args[1:]))
}
