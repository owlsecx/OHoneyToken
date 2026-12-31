package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ============================================================
//  Self-test — token formats, manifest round-trip, correlation
// ============================================================

func runSelfTest() int {
	pass, fail := 0, 0
	check := func(name string, cond bool, detail string) {
		if cond {
			pass++
			okMsg(name)
		} else {
			fail++
			errMsg(name + " — " + detail)
		}
	}
	fmt.Println()
	line(66)
	fmt.Println("  " + col("⬡  OHoneyToken self-test", B+CY))
	line(66)
	fmt.Println()

	// Token formats.
	ak := forgeToken("aws-akid")
	check("AWS AKID starts with AKIA", strings.HasPrefix(ak.Value, "AKIA"), ak.Value)
	check("AWS AKID length 20", len(ak.Value) == 20, strconv.Itoa(len(ak.Value)))
	sec := forgeToken("aws-secret")
	check("AWS secret length 40", len(sec.Value) == 40, strconv.Itoa(len(sec.Value)))
	gh := forgeToken("github-pat")
	check("GitHub PAT ghp_ + 36", strings.HasPrefix(gh.Value, "ghp_") && len(gh.Value) == 40, gh.Value)
	st := forgeToken("stripe")
	check("Stripe sk_live_ prefix", strings.HasPrefix(st.Value, "sk_live_"), st.Value)
	sl := forgeToken("slack")
	check("Slack xoxb- prefix", strings.HasPrefix(sl.Value, "xoxb-"), sl.Value)
	dns := forgeToken("dns")
	check("DNS token under canary domain", strings.HasSuffix(dns.Value, canaryDomain), dns.Value)

	// Uniqueness + fingerprint.
	a, b := forgeToken("api-bearer"), forgeToken("api-bearer")
	check("tokens are unique", a.Value != b.Value && a.ID != b.ID, "")
	check("fingerprint is stable", hmacFingerprint(a.ID, a.Value) == a.Fingerprint, a.Fingerprint)

	// Manifest write + reload round-trip.
	dir, _ := os.MkdirTemp("", "ohoney")
	defer os.RemoveAll(dir)
	man, err := writeCanaries(dir, []string{"aws-creds", "db-conn", "url"})
	check("writeCanaries succeeds", err == nil && man != nil, errStr(err))
	if man != nil {
		check("3 tokens written", len(man.Tokens) == 3, strconv.Itoa(len(man.Tokens)))
		for _, t := range man.Tokens {
			if _, e := os.Stat(t.File); e != nil {
				check("canary file exists: "+t.Kind, false, t.File)
			}
		}
		check("all canary files on disk", allFilesExist(man), "")
		rl, e := loadManifest(dir + "/manifest.json")
		check("manifest reloads", e == nil && rl != nil && len(rl.Tokens) == 3, errStr(e))

		// Correlation: a log line containing an issued token id → CRITICAL.
		r := newReport("t")
		_ = analyzeLog(r, strings.NewReader("GET "+man.Tokens[2].TrackURL+" 1.2.3.4\n"), rl)
		got := false
		for _, f := range r.Findings {
			if f.Severity == "critical" && f.Title == "Confirmed honeytoken trigger" {
				got = true
			}
		}
		check("manifest correlation fires CRITICAL", got, "")

		// Clean log → no trigger.
		r2 := newReport("t")
		_ = analyzeLog(r2, strings.NewReader("just a normal boring log line\n"), rl)
		clean := true
		for _, f := range r2.Findings {
			if f.Category == "trigger" && f.Severity != "info" {
				clean = false
			}
		}
		check("clean log → no false trigger", clean, "")
	}

	// Heuristic (no manifest).
	r3 := newReport("t")
	_ = analyzeLog(r3, strings.NewReader("curl https://"+canaryDomain+"/t/abc\n"), nil)
	h := false
	for _, f := range r3.Findings {
		if f.Severity == "high" {
			h = true
		}
	}
	check("heuristic domain hit → HIGH", h, "")

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("All %d checks passed.", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d failed.", pass, fail))
	return 1
}

func allFilesExist(m *Manifest) bool {
	for _, t := range m.Tokens {
		if _, e := os.Stat(t.File); e != nil {
			return false
		}
	}
	return true
}

func errStr(e error) string {
	if e == nil {
		return "nil"
	}
	return e.Error()
}
