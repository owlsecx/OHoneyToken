package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ============================================================
//  Honeytoken / canary forge — authentic decoy credentials,
//  deployable files + manifest, and manifest-correlated alerts.
//  All values are SYNTHETIC decoys pointing at example infra.
// ============================================================

type HoneyToken struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	TrackURL    string `json:"track_url"`
	Fingerprint string `json:"fingerprint"`
	File        string `json:"file,omitempty"`
	Notes       string `json:"notes"`
	Created     string `json:"created"`
}

type Manifest struct {
	Tool    string       `json:"tool"`
	Version string       `json:"version"`
	Created string       `json:"created"`
	Tokens  []HoneyToken `json:"tokens"`
}

const canaryDomain = "canary.owlsec.example"

var tokenKinds = []string{
	"aws-akid", "aws-secret", "aws-creds", "slack", "github-pat",
	"stripe", "gcp-key", "api-bearer", "db-conn", "url", "dns", "doc",
}

func base32Upper(n int) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b := randomBytes(n)
	out := make([]byte, n)
	for i := range out {
		out[i] = a[int(b[i])%len(a)]
	}
	return string(out)
}

func base62(n int) string {
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := randomBytes(n)
	out := make([]byte, n)
	for i := range out {
		out[i] = a[int(b[i])%len(a)]
	}
	return string(out)
}

func base64ish(n int) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := randomBytes(n)
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = alpha[int(b[i])%len(alpha)]
	}
	return string(out)
}

// forgeToken builds one synthetic canary of the requested kind.
func forgeToken(kind string) HoneyToken {
	id := randomHex(8)
	track := fmt.Sprintf("https://%s/t/%s", canaryDomain, id)
	val := ""
	switch strings.ToLower(kind) {
	case "aws-akid", "aws":
		val = "AKIA" + base32Upper(16) // 20 chars, AWS access-key-id shape
	case "aws-secret":
		val = base64ish(40) // 40-char secret shape
	case "aws-creds":
		val = fmt.Sprintf("[default]\naws_access_key_id = AKIA%s\naws_secret_access_key = %s\nregion = us-east-1",
			base32Upper(16), base64ish(40))
	case "slack":
		val = fmt.Sprintf("xoxb-%s-%s-%s", randDigits(12), randDigits(13), base62(24))
	case "github-pat":
		val = "ghp_" + base62(36)
	case "stripe":
		val = "sk_live_" + base62(24)
	case "gcp-key":
		val = fmt.Sprintf(`{"type":"service_account","project_id":"owlsec-canary","private_key_id":"%s","client_email":"canary@%s"}`,
			randomHex(20), canaryDomain)
	case "api-bearer":
		val = "Bearer " + base62(40)
	case "db-conn":
		val = fmt.Sprintf("postgres://canary:%s@db.%s:5432/app", base62(12), canaryDomain)
	case "url", "url-http":
		val = track
	case "dns":
		val = fmt.Sprintf("%s.%s", id, canaryDomain)
	case "doc", "doc-docx", "doc-pdf", "doc-xlsx":
		val = fmt.Sprintf("OWL-CANARY-%s (beacon: %s)", id, track)
	default: // kindsFromArg lets only known kinds through
		val = "OWLTOKEN-" + id
	}
	fp := hmacFingerprint(id, val)
	return HoneyToken{
		ID: id, Kind: kind, Value: val, TrackURL: track, Fingerprint: fp,
		Notes:   "synthetic canary — decoy only, do not use on real infrastructure",
		Created: time.Now().UTC().Format(time.RFC3339),
	}
}

func randDigits(n int) string {
	b := randomBytes(n)
	out := make([]byte, n)
	for i := range out {
		out[i] = '0' + b[i]%10
	}
	return string(out)
}

// hmacFingerprint is a short stable tag used to correlate a trigger log line
// back to a specific issued token in the manifest.
func hmacFingerprint(key, msg string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))[:12]
}

// forgeSet issues one token per requested kind.
func forgeSet(kinds []string) []HoneyToken {
	var out []HoneyToken
	for _, k := range kinds {
		out = append(out, forgeToken(k))
	}
	return out
}

// fileContent renders the on-disk decoy for a token kind.
func fileContent(t HoneyToken) (string, string) {
	switch strings.ToLower(t.Kind) {
	case "aws-creds", "aws-akid", "aws", "aws-secret":
		return "credentials", t.Value + "\n"
	case "gcp-key":
		return t.ID + "-sa.json", t.Value + "\n"
	case "db-conn":
		return ".env", "DATABASE_URL=" + t.Value + "\n"
	case "url", "dns", "doc":
		return "README-backup.txt", "Backup endpoint: " + t.Value + "\n"
	default:
		return "token-" + t.Kind + "-" + t.ID + ".txt", t.Value + "\n"
	}
}

// writeCanaries forges and writes deployable decoy files + a manifest.
func writeCanaries(outDir string, kinds []string) (*Manifest, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	file := filepath.Join(outDir, "manifest.json")
	man := &Manifest{Tool: APPNAME, Version: VERSION, Created: time.Now().UTC().Format(time.RFC3339)}
	if fileExists(file) { // earlier decoys of this folder stay known
		old, err := loadManifest(file)
		if err != nil {
			return nil, fmt.Errorf("%s exists and cannot be read: %v", file, err)
		}
		man.Created, man.Tokens = old.Created, old.Tokens
	}
	for _, k := range kinds {
		t := forgeToken(k)
		base, content := fileContent(t)
		fp := filepath.Join(outDir, fmt.Sprintf("%s-%s", t.ID, base))
		if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
			return nil, err
		}
		t.File = fp
		man.Tokens = append(man.Tokens, t)
	}
	mb, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(file, mb, 0o600); err != nil {
		return nil, err
	}
	readme := "OWL Honeytoken canaries — SYNTHETIC DECOYS ONLY.\n" +
		"Place these files where an intruder would find them (home dirs, repos, shares).\n" +
		"Any read/use of a value here is suspicious. Correlate hits against manifest.json\n" +
		"with:  " + APPNAME + " --analyze <log> --manifest manifest.json\n"
	_ = os.WriteFile(filepath.Join(outDir, "README.txt"), []byte(readme), 0o644)
	return man, nil
}

func loadManifest(path string) (*Manifest, error) {
	b, err := readFileLimited(path, 8<<20)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("not a manifest of %s: %v", APPNAME, err)
	}
	if len(m.Tokens) == 0 {
		return nil, fmt.Errorf("no tokens in %s", path)
	}
	return &m, nil
}
