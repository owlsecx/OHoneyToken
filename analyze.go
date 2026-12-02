package main

import (
	"fmt"
	"strings"
)

// analyzeLog scans a log/text file for honeytoken triggers. With a manifest,
// an exact token/ID/track match is a confirmed CRITICAL alert; otherwise
// heuristic canary patterns raise HIGH findings.
func analyzeLog(r *Report, data []byte, man *Manifest) {
	lines := strings.Split(string(data), "\n")
	hits := 0
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if man != nil {
			for _, t := range man.Tokens {
				if (t.ID != "" && strings.Contains(line, t.ID)) ||
					(len(t.Value) >= 8 && strings.Contains(line, firstLine(t.Value))) ||
					strings.Contains(line, t.TrackURL) {
					hits++
					r.add(Finding{Severity: "critical", Title: "Confirmed honeytoken trigger",
						Evidence: fmt.Sprintf("%s (%s) seen: %s", t.ID, t.Kind, truncate(strings.TrimSpace(line), 100)),
						Category: "trigger", Mitre: []string{"T1552", "T1530"}, Location: "log",
						Tags: []string{t.Kind}, Extra: map[string]string{"token_id": t.ID, "track": t.TrackURL}})
					break
				}
			}
		}
		for _, f := range heuristicTrigger(line) {
			hits++
			r.add(f)
		}
	}
	if hits == 0 {
		r.add(Finding{Severity: "info", Title: "No honeytoken triggers detected", Category: "trigger", Mitre: []string{"T1552"}, Location: "log"})
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func heuristicTrigger(line string) []Finding {
	needles := []struct{ pat, title string }{
		{canaryDomain, "Canary domain contacted"},
		{"OWLTOKEN-", "OWL token string observed"},
		{"OWL-CANARY-", "OWL canary document marker observed"},
	}
	var out []Finding
	for _, n := range needles {
		if strings.Contains(line, n.pat) {
			out = append(out, Finding{Severity: "high", Title: n.title,
				Evidence: truncate(strings.TrimSpace(line), 110), Category: "trigger",
				Mitre: []string{"T1552", "T1530"}, Location: "log"})
		}
	}
	return out
}

func placementPlan(root string, kinds []string) []Finding {
	spots := []string{
		"~/.aws/credentials", "~/.ssh/known-backup", "/srv/shares/finance/",
		"C:\\Users\\Public\\Documents\\", "repo/.env", "/var/backups/",
	}
	out := []Finding{}
	for i, k := range kinds {
		t := forgeToken(k)
		spot := spots[i%len(spots)]
		out = append(out, Finding{Severity: "info", Title: "Placement suggestion: " + k,
			Description: "deploy near " + spot, Evidence: truncate(firstLine(t.Value), 60),
			Category: "placement", Mitre: []string{"T1552"}, Location: spot, Tags: []string{k},
			Extra: map[string]string{"track": t.TrackURL}})
	}
	return out
}
