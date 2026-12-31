package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
)

// tokenSecrets lists the parts of a token that appear nowhere else: a hit on
// one of them is a use of this token. "[default]" of a credentials file or the
// word Bearer are no such parts.
func tokenSecrets(t HoneyToken) []string {
	parts := []string{t.ID, strings.TrimPrefix(t.TrackURL, "https://")}
	switch strings.ToLower(t.Kind) {
	case "aws-creds":
		for _, l := range strings.Split(t.Value, "\n") {
			if name, v, ok := strings.Cut(l, " = "); ok && name != "region" {
				parts = append(parts, v)
			}
		}
	case "gcp-key":
		var key struct {
			ID string `json:"private_key_id"`
		}
		if json.Unmarshal([]byte(t.Value), &key) == nil {
			parts = append(parts, key.ID)
		}
	case "api-bearer":
		parts = append(parts, strings.TrimPrefix(t.Value, "Bearer "))
	case "db-conn":
		if u, err := url.Parse(t.Value); err == nil && u.User != nil {
			pass, _ := u.User.Password()
			parts = append(parts, pass)
		}
	case "doc", "doc-docx", "doc-pdf", "doc-xlsx":
		// its ID is in the text
	default:
		parts = append(parts, t.Value)
	}
	out := []string{}
	for _, p := range parts {
		if len(p) >= 8 {
			out = append(out, p)
		}
	}
	return out
}

// analyzeLog scans a log or text for honeytoken triggers, line by line and of
// any size. With a manifest, a match is a confirmed CRITICAL alert; without a
// match, canary patterns raise HIGH findings.
func analyzeLog(r *Report, in io.Reader, man *Manifest) error {
	type known struct {
		token HoneyToken
		parts []string
	}
	var tokens []known
	if man != nil {
		for _, t := range man.Tokens {
			tokens = append(tokens, known{t, tokenSecrets(t)})
		}
	}
	lines, hits, binary := 0, 0, false
	br := bufio.NewReaderSize(in, 1<<16)
	for {
		line, err := br.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		last := err == io.EOF
		if strings.TrimSpace(line) != "" {
			lines++
			binary = binary || lines < 50 && strings.IndexByte(line, 0) >= 0
			where := fmt.Sprintf("%s:%d", r.Subject, lines)
			found := false
			for _, k := range tokens {
				for _, p := range k.parts {
					if strings.Contains(line, p) {
						found = true
						r.add(Finding{Severity: "critical", Title: "Confirmed honeytoken trigger",
							Evidence: fmt.Sprintf("%s (%s) seen: %s", k.token.ID, k.token.Kind, truncate(strings.TrimSpace(line), 200)),
							Category: "trigger", Mitre: []string{"T1552", "T1530"}, Location: where,
							Tags: []string{k.token.Kind}, Extra: map[string]string{"token_id": k.token.ID, "file": k.token.File}})
						break
					}
				}
			}
			if !found {
				for _, f := range heuristicTrigger(line) {
					f.Location = where
					found = true
					r.add(f)
				}
			}
			if found {
				hits++
			}
		} else if !last {
			lines++
		}
		if last {
			break
		}
	}
	r.Meta["lines"] = strconv.Itoa(lines)
	switch {
	case hits > 0:
	case lines == 0:
		r.Unknown = true
		r.add(Finding{Severity: "info", Title: "The file is empty", Category: "trigger", Location: r.Subject})
	case binary:
		r.Unknown = true
		r.add(Finding{Severity: "info", Title: "Not a text log", Evidence: "binary data; unpack compressed logs first", Category: "trigger", Location: r.Subject})
	default:
		r.add(Finding{Severity: "info", Title: "No honeytoken triggers detected", Evidence: fmt.Sprintf("%d lines", lines), Category: "trigger", Mitre: []string{"T1552"}, Location: r.Subject})
	}
	return nil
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
