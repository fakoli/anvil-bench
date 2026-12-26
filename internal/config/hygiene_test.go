package config

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

type hygieneRule struct {
	name string
	re   *regexp.Regexp
}

// Patterns are assembled from fragments so this file never matches itself.
var hygieneRules = []hygieneRule{
	{"personal path", regexp.MustCompile(`/ho` + `me/[A-Za-z0-9_.-]+`)},
	{"workspace path", regexp.MustCompile(`/da` + `ta/work` + `spaces/`)},
	{"private org", regexp.MustCompile(`(?i)fakoli` + `-lab`)},
	{"tailnet host", regexp.MustCompile(`(?i)\b[a-z0-9-]+\.ts` + `\.net\b`)},
	{"tailnet ip", regexp.MustCompile(`\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b`)},
	{"localhost url", regexp.MustCompile(`(?i)(?:https?|wss?)://local` + `host\b`)},
	{"credential", regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{32,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[A-Za-z0-9-]{10,})`)},
}

var (
	versionLikeRe = regexp.MustCompile(`^\d+(\.\d+)+$`)
	emailRe       = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
	allowedMails  = regexp.MustCompile(`(?i)(?:^|\.)(example\.(?:test|com|org|net)|invalid|test)$`)
)

// syntheticRe strips documented synthetic placeholders before scanning.
var syntheticRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)*example\.ts` + `\.net\b|\b100\.64\.0\.(?:10\b|0/10)`)

// fixtureAllow lists tracked negative test fixtures that deliberately contain
// a rule's pattern to prove validators reject it.
var fixtureAllow = map[string][]string{
	"internal/config/manifest_test.go":          {"localhost url"},
	"internal/config/systemd_test.go":           {"localhost url", "credential", "personal path", "tailnet host"},
	"internal/db/store_test.go":                 {"credential"},
	"internal/egress/egress_test.go":            {"tailnet ip", "localhost url"},
	"internal/initcli/wizard_test.go":           {"localhost url"},
	"internal/sandbox/openshell_test.go":        {"personal path"},
	"adapters/pi-roam/operator/test_install.py": {"localhost url"},
	"adapters/pi-roam/plugin/server.test.mjs":   {"localhost url"},
	"adapters/pi-roam/swarm/wake.test.ts":       {"credential"},
}

func allowedFixture(file, finding string) bool {
	for _, r := range fixtureAllow[file] {
		if strings.HasSuffix(finding, ": "+r) {
			return true
		}
	}
	return false
}

// scanHygiene returns findings for one file's content.
func scanHygiene(name string, data []byte) []string {
	var out []string
	for i, line := range strings.Split(string(data), "\n") {
		line = syntheticRe.ReplaceAllString(line, "")
		for _, r := range hygieneRules {
			if r.re.MatchString(line) {
				out = append(out, name+":"+strconv.Itoa(i+1)+": "+r.name)
			}
		}
		for _, m := range emailRe.FindAllStringSubmatch(line, -1) {
			dom := m[1]
			// Skip file-like tokens and npm-style scoped versions (e.g. pkg@1.2.3).
			if allowedMails.MatchString(dom) || versionLikeRe.MatchString(dom) {
				continue
			}
			out = append(out, name+":"+strconv.Itoa(i+1)+": non-synthetic email")
		}
	}
	return out
}

func isText(b []byte) bool { return !bytes.Contains(b, []byte{0}) }

func repoRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func TestHygieneTrackedFiles(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.Command("git", "ls-files", "-z")
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	for _, f := range strings.Split(string(out), "\x00") {
		if f == "" || strings.HasSuffix(f, "package-lock.json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Errorf("read %s: %v", f, err)
			continue
		}
		if !isText(data) {
			continue
		}
		for _, finding := range scanHygiene(f, data) {
			if !allowedFixture(f, finding) {
				t.Error(finding)
			}
		}
	}
}

func TestHygieneScannerCatchesPlantedStrings(t *testing.T) {
	bad := map[string]string{
		"personal path":       "cfg=/ho" + "me/alice/.config",
		"workspace path":      "cd /da" + "ta/work" + "spaces/x",
		"private org":         "org fakoli" + "-lab",
		"tailnet host":        "host box.tail1234.ts" + ".net",
		"tailnet ip":          "ip 100.100" + ".1.2",
		"localhost url":       "curl http://local" + "host:8080/",
		"credential":          "t=ghp_" + strings.Repeat("a", 36),
		"non-synthetic email": "mail bob@corp" + "mail.io",
	}
	for want, line := range bad {
		got := scanHygiene("x", []byte(line))
		found := false
		for _, g := range got {
			if strings.HasSuffix(g, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("scanner missed %q in %q (got %v)", want, line, got)
		}
	}
	good := "IPAddressAllow=local" + "host\nhttps://bench.example.test 127.0.0.1 alice@example.test 100.1.2.3"
	if got := scanHygiene("x", []byte(good)); len(got) != 0 {
		t.Errorf("false positives: %v", got)
	}
}
