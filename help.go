package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OHoneyToken forges honeytokens (canary credentials) and detects when they are used. A honeytoken is a fake secret you plant where an intruder would look — a decoy AWS key, Slack token, GitHub PAT, Stripe key, database connection string, URL, DNS name or document. It is never real, so any use of it is a reliable sign of intrusion.",
	"It generates realistic-looking tokens (correct prefixes and formats), writes deployable canary files with a manifest, and scans log or text files for triggers. With the manifest it tells you exactly which planted token fired and where it was placed.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Use [1] to preview tokens, [2] to write real canary files, and [3] to scan a log for triggers. [4] and [5] are reference / demo. [H] opens this help, [0] or q quits.",
	"Workflow: forge canaries with [2], plant the files where an attacker would snoop (config dirs, repos, shares, wikis), keep the manifest safe, then feed your access / audit logs to [3] to catch any use.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Forge tokens (preview): enter the kinds as a comma list (blank = all). Shows the generated values and their fingerprints without writing any files."},
	{"2", "Forge & write canaries: enter an output directory. Writes one deployable canary per kind plus a manifest.json. Keep the manifest private; it links each token to where you planted it."},
	{"3", "Analyze trigger log: enter a log / text file and, optionally, the manifest.json. Reports which honeytokens appear in the log. With the manifest it names the exact token and its placement; without it, heuristics only."},
	{"4", "ATT&CK techniques: the MITRE techniques this detection supports."},
	{"5", "Run demo: forges a set, then scans a synthetic log that triggers some of them."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Kinds: " + strings.Join(tokenKinds, ", ") + "."},
	{"*", "A honeytoken only works if it is never used legitimately. Plant it, record it in the manifest, and leave it alone."},
	{"*", "Feed the logs of the system where you planted the tokens (cloud audit log, web server log, DNS log). A hit means someone found and tried your decoy."},
	{"*", "On the command line: --forge all --out-dir ./canaries, then --analyze access.log --manifest ./canaries/manifest.json."},
}

func owlHelpCLI() { printHelp() }
