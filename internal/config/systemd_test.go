package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	unitProxy       = "anvil-bench-proxy.service"
	unitEgress      = "anvil-bench-egress.service"
	unitAPI         = "anvil-bench-api.service"
	unitProvisioner = "anvil-bench-provisioner.service"
)

var expectedSystemdUnits = []string{
	unitProxy,
	unitEgress,
	unitAPI,
	unitProvisioner,
}

type systemdEntry struct {
	Key   string
	Value string
}

type systemdUnit struct {
	sections map[string][]systemdEntry
}

// parseSystemdUnit parses a systemd unit file per systemd.syntax(7):
// section headers ([Unit], [Service], [Install]), '#' and ';' comments,
// trailing-backslash line continuations (skipping interspersed comment lines),
// and ordered repeated key=value entries per section.
func parseSystemdUnit(content string) (*systemdUnit, error) {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.TrimSuffix(normalized, "\n")
	if normalized == "" {
		return &systemdUnit{sections: make(map[string][]systemdEntry)}, nil
	}
	rawLines := strings.Split(normalized, "\n")

	unit := &systemdUnit{
		sections: make(map[string][]systemdEntry),
	}

	var (
		currentSection string
		continuing     bool
		contBuf        strings.Builder
		contStartLine  int
	)

	flushLine := func(line string, lineNum int) error {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			return nil
		}
		if strings.HasPrefix(trimmed, "[") {
			if !strings.HasSuffix(trimmed, "]") {
				return fmt.Errorf("line %d: unclosed section header %q", lineNum, trimmed)
			}
			sec := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if sec == "" || strings.ContainsAny(sec, "[]") {
				return fmt.Errorf("line %d: invalid section header %q", lineNum, trimmed)
			}
			currentSection = sec
			if _, exists := unit.sections[sec]; !exists {
				unit.sections[sec] = nil
			}
			return nil
		}

		if currentSection == "" {
			return fmt.Errorf("line %d: assignment outside any [Section]: %q", lineNum, trimmed)
		}

		eqIdx := strings.IndexByte(trimmed, '=')
		if eqIdx < 0 {
			return fmt.Errorf("line %d: expected key=value in [%s], got %q", lineNum, currentSection, trimmed)
		}
		key := strings.TrimSpace(trimmed[:eqIdx])
		val := strings.TrimSpace(trimmed[eqIdx+1:])
		if key == "" {
			return fmt.Errorf("line %d: empty key in [%s]", lineNum, currentSection)
		}

		unit.sections[currentSection] = append(unit.sections[currentSection], systemdEntry{
			Key:   key,
			Value: val,
		})
		return nil
	}

	for idx, raw := range rawLines {
		lineNum := idx + 1
		trimmedLeft := strings.TrimLeft(raw, " \t")
		isComment := strings.HasPrefix(trimmedLeft, "#") || strings.HasPrefix(trimmedLeft, ";")

		if continuing {
			// Per systemd.syntax(7), comment lines inside a continuation are ignored.
			if isComment {
				continue
			}
			if strings.HasSuffix(raw, `\`) {
				contBuf.WriteString(strings.TrimSuffix(raw, `\`))
				contBuf.WriteByte(' ')
				continue
			}
			contBuf.WriteString(raw)
			continuing = false
			if err := flushLine(contBuf.String(), contStartLine); err != nil {
				return nil, err
			}
			contBuf.Reset()
			continue
		}

		if isComment || strings.TrimSpace(raw) == "" {
			continue
		}

		if strings.HasSuffix(raw, `\`) {
			continuing = true
			contStartLine = lineNum
			contBuf.Reset()
			contBuf.WriteString(strings.TrimSuffix(raw, `\`))
			contBuf.WriteByte(' ')
			continue
		}

		if err := flushLine(raw, lineNum); err != nil {
			return nil, err
		}
	}

	if continuing {
		return nil, fmt.Errorf("line %d: unterminated trailing line continuation", contStartLine)
	}

	return unit, nil
}

func (u *systemdUnit) hasSection(section string) bool {
	_, ok := u.sections[section]
	return ok
}

func (u *systemdUnit) entries(section, key string) []systemdEntry {
	var out []systemdEntry
	for _, e := range u.sections[section] {
		if e.Key == key {
			out = append(out, e)
		}
	}
	return out
}

func (u *systemdUnit) hasKey(section, key string) bool {
	return len(u.entries(section, key)) > 0
}

// scalar returns the last assigned value for (section, key), matching systemd
// last-assignment-wins semantics for scalar directives.
func (u *systemdUnit) scalar(section, key string) (string, bool) {
	es := u.entries(section, key)
	if len(es) == 0 {
		return "", false
	}
	return es[len(es)-1].Value, true
}

// effectiveList evaluates space-separated list directives with systemd's
// empty-assignment reset semantics (e.g., "InaccessiblePaths=" clears earlier values).
func (u *systemdUnit) effectiveList(section, key string) []string {
	var list []string
	for _, e := range u.entries(section, key) {
		if e.Value == "" {
			list = nil
			continue
		}
		list = append(list, splitSystemdTokens(e.Value)...)
	}
	return list
}

// effectiveSingleValues evaluates repeated single-path directives (such as
// EnvironmentFile=) where each non-empty assignment adds one entry and an
// empty assignment resets previous entries.
func (u *systemdUnit) effectiveSingleValues(section, key string) []string {
	var out []string
	for _, e := range u.entries(section, key) {
		if e.Value == "" {
			out = nil
			continue
		}
		out = append(out, e.Value)
	}
	return out
}

func splitSystemdTokens(s string) []string {
	var (
		tokens []string
		cur    strings.Builder
		quote  byte
	)
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '"', '\'':
			quote = ch
		case ' ', '\t':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return tokens
}

// pathCovered reports whether target is covered by at least one strict
// (non-optional, absolute) path in paths, either directly or via an ancestor.
func pathCovered(paths []string, target string) bool {
	cleanTarget := path.Clean(target)
	for _, raw := range paths {
		// Reject optional '-' or '+' prefixes for strict fail-closed isolation checks.
		if strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "+") || !strings.HasPrefix(raw, "/") {
			continue
		}
		cleanP := path.Clean(raw)
		if cleanP == "/" || cleanP == cleanTarget || strings.HasPrefix(cleanTarget, cleanP+"/") {
			return true
		}
	}
	return false
}

func isLoopbackIPAllowToken(tok string) bool {
	switch strings.ToLower(tok) {
	case "localhost", "127.0.0.1", "127.0.0.1/32", "127.0.0.0/8", "::1", "::1/128":
		return true
	default:
		return false
	}
}

var (
	reLocalhostURL     = regexp.MustCompile(`(?i)\b(?:https?|wss?)://localhost(?::\d+)?(?:/|\b)`)
	reHTTPURL          = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s"']+`)
	reEmailLike        = regexp.MustCompile(`\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b`)
	reIPv4Literal      = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reSecretPatterns   = regexp.MustCompile(`(?i)(?:BEGIN [A-Z ]*PRIVATE KEY|\bacai1\.|\bari1\.|\bhrt1\.|\bsk-[a-z0-9]{8,}|\bghp_[a-z0-9]{8,}|\bxox[baprs]-[a-z0-9-]+)`)
	reInlineSecretEnv  = regexp.MustCompile(`(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|HMAC_KEY)\s*=\s*\S+`)
	rePersonalHomePath = regexp.MustCompile(`(?:/home/|/Users/)[a-zA-Z0-9._-]+`)
	reTailnetHost      = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+ts\.net\b`)
)

func hasConfigFlag(tokens []string, wantPath string) bool {
	for i := 0; i < len(tokens); i++ {
		if tokens[i] == "--config" && i+1 < len(tokens) && tokens[i+1] == wantPath {
			return true
		}
		if tokens[i] == "--config="+wantPath {
			return true
		}
	}
	return false
}

func validateSystemdUnits(units map[string]string) []string {
	var violations []string
	addf := func(unitName, format string, args ...any) {
		violations = append(violations, fmt.Sprintf("%s: %s", unitName, fmt.Sprintf(format, args...)))
	}

	parsed := make(map[string]*systemdUnit, len(expectedSystemdUnits))
	for _, name := range expectedSystemdUnits {
		raw, ok := units[name]
		if !ok {
			addf(name, "missing required systemd unit")
			continue
		}
		u, err := parseSystemdUnit(raw)
		if err != nil {
			addf(name, "parse error: %v", err)
			continue
		}
		parsed[name] = u

		// Global raw & hygiene checks across every unit file.
		if strings.Contains(strings.ToLower(raw), "gateway.env") {
			addf(name, "must never reference shared multi-resource gateway.env")
		}
		if reLocalhostURL.MatchString(raw) {
			addf(name, "must not contain localhost URLs (use 127.0.0.1 instead)")
		}
		if reSecretPatterns.MatchString(raw) {
			addf(name, "contains literal secret or private key material")
		}
		if reEmailLike.MatchString(raw) {
			addf(name, "must not contain email addresses")
		}
		if rePersonalHomePath.MatchString(raw) {
			addf(name, "must not contain personal home directory paths")
		}
		for _, m := range reTailnetHost.FindAllString(raw, -1) {
			if !strings.HasSuffix(strings.ToLower(m), ".example.ts.net") {
				addf(name, "must not contain non-synthetic tailnet host %q", m)
			}
		}
		for _, match := range reHTTPURL.FindAllString(raw, -1) {
			parsedURL, err := url.Parse(match)
			if err != nil {
				addf(name, "invalid URL %q", match)
				continue
			}
			host := strings.ToLower(parsedURL.Hostname())
			if host != "127.0.0.1" && host != "example.test" && !strings.HasSuffix(host, ".example.test") {
				addf(name, "URL %q uses non-synthetic host %q", match, host)
			}
		}
		for _, ipStr := range reIPv4Literal.FindAllString(raw, -1) {
			ip := net.ParseIP(ipStr)
			if ip == nil {
				continue
			}
			if ipStr != "127.0.0.1" {
				addf(name, "contains disallowed non-loopback IPv4 literal %q", ipStr)
			}
		}
		for _, envEntry := range u.entries("Service", "Environment") {
			if reInlineSecretEnv.MatchString(envEntry.Value) {
				addf(name, "Environment directive must not embed literal secrets (%q)", envEntry.Value)
			}
		}

		// Required baseline sections and fields.
		for _, sec := range []string{"Unit", "Service", "Install"} {
			if !u.hasSection(sec) {
				addf(name, "missing required [%s] section", sec)
			}
		}
		if desc, ok := u.scalar("Unit", "Description"); !ok || desc == "" {
			addf(name, "[Unit] missing non-empty Description")
		}
		if wantedBy := u.effectiveList("Install", "WantedBy"); !slices.Contains(wantedBy, "multi-user.target") {
			addf(name, "[Install] WantedBy must include multi-user.target")
		}
	}

	if len(parsed) != len(expectedSystemdUnits) {
		return violations
	}

	type unitExpectation struct {
		user       string
		group      string
		subcommand string
		nonRoot    bool
	}
	expectations := map[string]unitExpectation{
		unitProxy:       {user: "bench-proxy", group: "bench-proxy", subcommand: "proxy", nonRoot: true},
		unitEgress:      {user: "bench-egress", group: "bench-egress", subcommand: "egress", nonRoot: true},
		unitAPI:         {user: "bench-api", group: "bench-api", subcommand: "api", nonRoot: true},
		unitProvisioner: {user: "root", group: "root", subcommand: "provisioner", nonRoot: false},
	}

	seenUsers := make(map[string]string, len(expectedSystemdUnits))
	for _, name := range expectedSystemdUnits {
		u := parsed[name]
		exp := expectations[name]

		userVal, hasUser := u.scalar("Service", "User")
		if !hasUser || userVal == "" {
			addf(name, "[Service] missing User")
		} else {
			if prev, dup := seenUsers[userVal]; dup {
				addf(name, "User=%q duplicates %s (must have four distinct OS users)", userVal, prev)
			}
			seenUsers[userVal] = name
			if exp.nonRoot && (userVal == "root" || userVal == "0") {
				addf(name, "non-root unit must not run as User=%q", userVal)
			}
			if userVal != exp.user {
				addf(name, "User=%q, want %q", userVal, exp.user)
			}
		}

		groupVal, hasGroup := u.scalar("Service", "Group")
		if !hasGroup || groupVal != exp.group {
			addf(name, "Group=%q, want %q", groupVal, exp.group)
		}

		execStart, hasExec := u.scalar("Service", "ExecStart")
		if !hasExec || execStart == "" {
			addf(name, "[Service] missing ExecStart")
		} else {
			tokens := splitSystemdTokens(execStart)
			if len(tokens) < 2 || tokens[0] != "/usr/local/bin/anvil-bench" || tokens[1] != exp.subcommand {
				addf(name, "ExecStart=%q must invoke /usr/local/bin/anvil-bench %s", execStart, exp.subcommand)
			} else if !hasConfigFlag(tokens[2:], "/etc/anvil-bench/manifest.json") {
				addf(name, "ExecStart=%q must pass --config /etc/anvil-bench/manifest.json", execStart)
			}
		}

		if exp.nonRoot {
			requireScalar(u, name, "NoNewPrivileges", "true", addf)
			requireScalar(u, name, "ProtectSystem", "strict", addf)
			requireScalar(u, name, "ProtectHome", "true", addf)
			requireScalar(u, name, "PrivateTmp", "true", addf)
			requireScalar(u, name, "PrivateDevices", "true", addf)
			requireScalar(u, name, "ProtectKernelTunables", "true", addf)
			requireScalar(u, name, "ProtectKernelModules", "true", addf)
			requireScalar(u, name, "ProtectControlGroups", "true", addf)
			requireScalar(u, name, "RestrictSUIDSGID", "true", addf)
			requireScalar(u, name, "LockPersonality", "true", addf)
			requireScalar(u, name, "UMask", "0077", addf)

			if !u.hasKey("Service", "CapabilityBoundingSet") {
				addf(name, "missing explicit empty CapabilityBoundingSet=")
			} else if caps := u.effectiveList("Service", "CapabilityBoundingSet"); len(caps) != 0 {
				addf(name, "CapabilityBoundingSet must be empty, got %v", caps)
			}

			if !u.hasKey("Service", "AmbientCapabilities") {
				addf(name, "missing explicit empty AmbientCapabilities=")
			} else if caps := u.effectiveList("Service", "AmbientCapabilities"); len(caps) != 0 {
				addf(name, "AmbientCapabilities must be empty, got %v", caps)
			}
		}
	}

	if len(seenUsers) != 4 {
		violations = append(violations, fmt.Sprintf("fleet: expected 4 distinct OS users, got %d (%v)", len(seenUsers), seenUsers))
	}

	// Unit-specific boundary assertions.
	checkLoopbackOnlyNetwork := func(unitName string, u *systemdUnit) {
		deny := u.effectiveList("Service", "IPAddressDeny")
		if !slices.Contains(deny, "any") {
			addf(unitName, "IPAddressDeny must include \"any\", got %v", deny)
		}
		allow := u.effectiveList("Service", "IPAddressAllow")
		if !slices.Contains(allow, "localhost") {
			addf(unitName, "IPAddressAllow must include \"localhost\", got %v", allow)
		}
		for _, tok := range allow {
			if !isLoopbackIPAllowToken(tok) {
				addf(unitName, "IPAddressAllow contains non-loopback target %q", tok)
			}
		}
	}

	// 1. anvil-bench-proxy.service
	proxyUnit := parsed[unitProxy]
	checkLoopbackOnlyNetwork(unitProxy, proxyUnit)
	requireScalar(proxyUnit, unitProxy, "RuntimeDirectory", "anvil-bench/proxy", addf)
	requireScalar(proxyUnit, unitProxy, "RuntimeDirectoryMode", "0750", addf)
	requireScalar(proxyUnit, unitProxy, "RuntimeDirectoryPreserve", "yes", addf)
	if after := proxyUnit.effectiveList("Unit", "After"); !slices.Contains(after, unitProvisioner) {
		addf(unitProxy, "[Unit] After must include %s to prevent /run/anvil-bench/provisioner race, got %v", unitProvisioner, after)
	}
	if wants := proxyUnit.effectiveList("Unit", "Wants"); !slices.Contains(wants, unitProvisioner) {
		addf(unitProxy, "[Unit] Wants must include %s, got %v", unitProvisioner, wants)
	}
	for _, downstream := range []string{unitEgress, unitAPI} {
		if after := proxyUnit.effectiveList("Unit", "After"); slices.Contains(after, downstream) {
			addf(unitProxy, "[Unit] After must not create ordering cycle with %s", downstream)
		}
	}
	if envFiles := proxyUnit.effectiveSingleValues("Service", "EnvironmentFile"); len(envFiles) != 0 {
		addf(unitProxy, "bench-proxy must read 0640 key files under /etc/anvil-bench/proxy/, not EnvironmentFile=%v", envFiles)
	}
	proxyRO := proxyUnit.effectiveList("Service", "ReadOnlyPaths")
	if !pathCovered(proxyRO, "/etc/anvil-bench/proxy") {
		addf(unitProxy, "ReadOnlyPaths must include /etc/anvil-bench/proxy, got %v", proxyRO)
	}
	proxyInaccessible := proxyUnit.effectiveList("Service", "InaccessiblePaths")
	for _, forbidden := range []string{"/etc/anvil-bench/api", "/etc/anvil-bench/provisioner", "/var/lib/anvil-bench/volumes"} {
		if !pathCovered(proxyInaccessible, forbidden) {
			addf(unitProxy, "InaccessiblePaths must cover %s, got %v", forbidden, proxyInaccessible)
		}
	}

	// 2. anvil-bench-egress.service
	egressUnit := parsed[unitEgress]
	requireScalar(egressUnit, unitEgress, "RuntimeDirectory", "anvil-bench/egress", addf)
	requireScalar(egressUnit, unitEgress, "RuntimeDirectoryMode", "0750", addf)
	requireScalar(egressUnit, unitEgress, "RuntimeDirectoryPreserve", "yes", addf)
	for _, dep := range []string{unitProxy, unitProvisioner} {
		if after := egressUnit.effectiveList("Unit", "After"); !slices.Contains(after, dep) {
			addf(unitEgress, "[Unit] After must include %s to prevent cross-unit /run namespace race, got %v", dep, after)
		}
		if wants := egressUnit.effectiveList("Unit", "Wants"); !slices.Contains(wants, dep) {
			addf(unitEgress, "[Unit] Wants must include %s, got %v", dep, wants)
		}
	}
	if deny := egressUnit.effectiveList("Service", "IPAddressDeny"); slices.Contains(deny, "any") {
		addf(unitEgress, "bench-egress must not set IPAddressDeny=any (needs outbound public 80/443 filtered by Go SSRF dialer)")
	}
	if envFiles := egressUnit.effectiveSingleValues("Service", "EnvironmentFile"); len(envFiles) != 0 {
		addf(unitEgress, "bench-egress holds zero secrets and must not set EnvironmentFile=%v", envFiles)
	}
	egressInaccessible := egressUnit.effectiveList("Service", "InaccessiblePaths")
	egressRequiredInaccessible := []string{
		"/etc/anvil-bench/proxy",
		"/run/anvil-bench/proxy",
		"/run/anvil-bench/provisioner",
		"/etc/anvil-bench/api",
		"/etc/anvil-bench/provisioner",
	}
	for _, forbidden := range egressRequiredInaccessible {
		if !pathCovered(egressInaccessible, forbidden) {
			addf(unitEgress, "InaccessiblePaths must cover %s, got %v", forbidden, egressInaccessible)
		}
	}

	// 3. anvil-bench-api.service
	apiUnit := parsed[unitAPI]
	checkLoopbackOnlyNetwork(unitAPI, apiUnit)
	requireScalar(apiUnit, unitAPI, "RuntimeDirectory", "anvil-bench/api", addf)
	requireScalar(apiUnit, unitAPI, "RuntimeDirectoryMode", "0750", addf)
	requireScalar(apiUnit, unitAPI, "RuntimeDirectoryPreserve", "yes", addf)
	for _, dep := range []string{unitProxy, unitProvisioner} {
		if after := apiUnit.effectiveList("Unit", "After"); !slices.Contains(after, dep) {
			addf(unitAPI, "[Unit] After must include %s to prevent cross-unit /run namespace race, got %v", dep, after)
		}
		if wants := apiUnit.effectiveList("Unit", "Wants"); !slices.Contains(wants, dep) {
			addf(unitAPI, "[Unit] Wants must include %s, got %v", dep, wants)
		}
	}
	apiEnvFiles := apiUnit.effectiveSingleValues("Service", "EnvironmentFile")
	const wantAPIEnvFile = "/etc/anvil-bench/api/bench-api-identity.env"
	if len(apiEnvFiles) != 1 || apiEnvFiles[0] != wantAPIEnvFile {
		addf(unitAPI, "EnvironmentFile must bind strictly to [%s], got %v", wantAPIEnvFile, apiEnvFiles)
	}
	apiInaccessible := apiUnit.effectiveList("Service", "InaccessiblePaths")
	apiRequiredInaccessible := []string{
		"/etc/anvil-bench/proxy",
		"/run/anvil-bench/proxy",
		"/run/anvil-bench/provisioner",
		"/etc/anvil-bench/provisioner",
	}
	for _, forbidden := range apiRequiredInaccessible {
		if !pathCovered(apiInaccessible, forbidden) {
			addf(unitAPI, "InaccessiblePaths must cover %s, got %v", forbidden, apiInaccessible)
		}
	}

	// 4. anvil-bench-provisioner.service
	provUnit := parsed[unitProvisioner]
	requireScalar(provUnit, unitProvisioner, "RuntimeDirectory", "anvil-bench/provisioner", addf)
	requireScalar(provUnit, unitProvisioner, "RuntimeDirectoryMode", "0750", addf)
	requireScalar(provUnit, unitProvisioner, "RuntimeDirectoryPreserve", "yes", addf)
	provStateDirs := provUnit.effectiveList("Service", "StateDirectory")
	if slices.Contains(provStateDirs, "anvil-bench") {
		addf(unitProvisioner, "StateDirectory must not claim bare anvil-bench (0750 root:root blocks bench-api traversal), got %v", provStateDirs)
	}
	for _, wantDir := range []string{"anvil-bench/provisioner", "anvil-bench/volumes"} {
		if !slices.Contains(provStateDirs, wantDir) {
			addf(unitProvisioner, "StateDirectory must include %s, got %v", wantDir, provStateDirs)
		}
	}
	requireScalar(provUnit, unitProvisioner, "StateDirectoryMode", "0750", addf)
	provExecPre := provUnit.effectiveSingleValues("Service", "ExecStartPre")
	const wantChgrp = "+/usr/bin/chgrp bench-proxy /run/anvil-bench/provisioner"
	if !slices.Contains(provExecPre, wantChgrp) {
		addf(unitProvisioner, "ExecStartPre must include %q so bench-proxy can traverse /run/anvil-bench/provisioner, got %v", wantChgrp, provExecPre)
	}
	for _, downstream := range []string{unitProxy, unitEgress, unitAPI} {
		if after := provUnit.effectiveList("Unit", "After"); slices.Contains(after, downstream) {
			addf(unitProvisioner, "[Unit] After must not create ordering cycle with %s", downstream)
		}
	}
	requireScalar(provUnit, unitProvisioner, "NoNewPrivileges", "true", addf)
	requireScalar(provUnit, unitProvisioner, "ProtectHome", "true", addf)
	requireScalar(provUnit, unitProvisioner, "PrivateTmp", "true", addf)
	requireScalar(provUnit, unitProvisioner, "UMask", "0077", addf)
	if envFiles := provUnit.effectiveSingleValues("Service", "EnvironmentFile"); len(envFiles) != 0 {
		addf(unitProvisioner, "bench-provisioner must not mount shared EnvironmentFile=%v", envFiles)
	}

	return violations
}

func requireScalar(u *systemdUnit, unitName, key, want string, addf func(string, string, ...any)) {
	got, ok := u.scalar("Service", key)
	if !ok || got != want {
		addf(unitName, "%s=%q, want %q", key, got, want)
	}
}

func repoSystemdDir(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "deploy", "systemd"))
}

func loadRepoSystemdUnits(t *testing.T) map[string]string {
	t.Helper()
	dir := repoSystemdDir(t)
	units := make(map[string]string, len(expectedSystemdUnits))
	for _, name := range expectedSystemdUnits {
		fullPath := filepath.Join(dir, name)
		info, err := os.Lstat(fullPath)
		if err != nil {
			t.Fatalf("failed to stat %s: %v", fullPath, err)
		}
		if !info.Mode().IsRegular() {
			t.Fatalf("%s must be a regular file (mode=%v)", fullPath, info.Mode())
		}
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			t.Fatalf("failed to read %s: %v", fullPath, err)
		}
		units[name] = string(raw)
	}
	return units
}

func cloneUnits(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func TestSystemdUnitTemplatesHardeningInvariants(t *testing.T) {
	units := loadRepoSystemdUnits(t)
	if violations := validateSystemdUnits(units); len(violations) > 0 {
		t.Fatalf("systemd hardening guard failed with %d violation(s):\n  - %s",
			len(violations), strings.Join(violations, "\n  - "))
	}

	t.Run("synthetic router.example.ts.net host is allowed", func(t *testing.T) {
		mutated := cloneUnits(units)
		mutated[unitEgress] += "\n# Synthetic upstream example: router.example.ts.net\n"
		if violations := validateSystemdUnits(mutated); len(violations) > 0 {
			t.Fatalf("expected synthetic router.example.ts.net to be allowed, got violations:\n  - %s",
				strings.Join(violations, "\n  - "))
		}
	})
}

func TestSystemdParserEdgeCases(t *testing.T) {
	t.Run("repeated keys, comments, line continuations, and list resets", func(t *testing.T) {
		raw := `
# Leading hash comment
; Leading semicolon comment
[Unit]
Description=Synthetic Parser Test

[Service]
User=bench-egress
InaccessiblePaths=/etc/anvil-bench/proxy \
# Comment inside continuation per systemd.syntax(7)
  /run/anvil-bench/proxy
InaccessiblePaths=/run/anvil-bench/provisioner
ReadWritePaths=/tmp/one /tmp/two
ReadWritePaths=
ReadWritePaths=/run/anvil-bench/egress
EnvironmentFile=/etc/anvil-bench/a.env
EnvironmentFile=
EnvironmentFile=/etc/anvil-bench/b.env
NoNewPrivileges=false
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`
		u, err := parseSystemdUnit(raw)
		if err != nil {
			t.Fatalf("parseSystemdUnit failed: %v", err)
		}

		gotInacc := u.effectiveList("Service", "InaccessiblePaths")
		wantInacc := []string{"/etc/anvil-bench/proxy", "/run/anvil-bench/proxy", "/run/anvil-bench/provisioner"}
		if !slices.Equal(gotInacc, wantInacc) {
			t.Errorf("InaccessiblePaths = %v, want %v", gotInacc, wantInacc)
		}

		gotRW := u.effectiveList("Service", "ReadWritePaths")
		wantRW := []string{"/run/anvil-bench/egress"}
		if !slices.Equal(gotRW, wantRW) {
			t.Errorf("ReadWritePaths after reset = %v, want %v", gotRW, wantRW)
		}

		gotEnv := u.effectiveSingleValues("Service", "EnvironmentFile")
		wantEnv := []string{"/etc/anvil-bench/b.env"}
		if !slices.Equal(gotEnv, wantEnv) {
			t.Errorf("EnvironmentFile after reset = %v, want %v", gotEnv, wantEnv)
		}

		if got, ok := u.scalar("Service", "NoNewPrivileges"); !ok || got != "true" {
			t.Errorf("NoNewPrivileges = (%q, %v), want (\"true\", true)", got, ok)
		}
	})

	malformedCases := []struct {
		name string
		raw  string
	}{
		{
			name: "assignment before any section",
			raw:  "User=bench-proxy\n[Service]\n",
		},
		{
			name: "unclosed section header",
			raw:  "[Service\nUser=bench-proxy\n",
		},
		{
			name: "empty section header",
			raw:  "[]\nUser=bench-proxy\n",
		},
		{
			name: "missing equals sign",
			raw:  "[Service]\nNoNewPrivileges\n",
		},
		{
			name: "empty key",
			raw:  "[Service]\n=true\n",
		},
		{
			name: "unterminated line continuation",
			raw:  "[Service]\nInaccessiblePaths=/etc/anvil-bench/proxy \\\n",
		},
	}

	for _, tc := range malformedCases {
		t.Run("malformed: "+tc.name, func(t *testing.T) {
			if _, err := parseSystemdUnit(tc.raw); err == nil {
				t.Fatalf("expected parseSystemdUnit to reject %s, got nil error", tc.name)
			}
		})
	}
}

func TestSystemdHardeningGuardCatchesViolations(t *testing.T) {
	baseline := loadRepoSystemdUnits(t)

	// Confirm clean baseline first.
	if v := validateSystemdUnits(baseline); len(v) != 0 {
		t.Fatalf("baseline units unexpectedly failed validation: %v", v)
	}

	cases := []struct {
		name        string
		mutate      func(units map[string]string)
		wantSubstr  string
		wantUnitKey string
	}{
		{
			name: "duplicate OS user across units",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(u[unitEgress], "User=bench-egress", "User=bench-proxy", 1)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  "duplicates",
		},
		{
			name: "non-root unit running as root",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], "User=bench-api", "User=root", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "non-root unit must not run as User",
		},
		{
			name: "NoNewPrivileges overridden to false",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(u[unitProxy], "NoNewPrivileges=true", "NoNewPrivileges=true\nNoNewPrivileges=false", 1)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  `NoNewPrivileges="false"`,
		},
		{
			name: "ProtectSystem relaxed from strict to full",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(u[unitEgress], "ProtectSystem=strict", "ProtectSystem=full", 1)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  `ProtectSystem="full"`,
		},
		{
			name: "ProtectHome disabled",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], "ProtectHome=true", "ProtectHome=false", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  `ProtectHome="false"`,
		},
		{
			name: "PrivateTmp disabled",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(u[unitProxy], "PrivateTmp=true", "PrivateTmp=false", 1)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  `PrivateTmp="false"`,
		},
		{
			name: "non-empty CapabilityBoundingSet on non-root unit",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(u[unitProxy], "CapabilityBoundingSet=", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", 1)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  "CapabilityBoundingSet must be empty",
		},
		{
			name: "missing CapabilityBoundingSet on non-root unit",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(u[unitEgress], "CapabilityBoundingSet=\n", "", 1)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  "missing explicit empty CapabilityBoundingSet=",
		},
		{
			name: "non-empty AmbientCapabilities on non-root unit",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], "AmbientCapabilities=", "AmbientCapabilities=CAP_NET_RAW", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "AmbientCapabilities must be empty",
		},
		{
			name: "bench-proxy missing IPAddressDeny=any",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(u[unitProxy], "IPAddressDeny=any\n", "", 1)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  `IPAddressDeny must include "any"`,
		},
		{
			name: "bench-proxy missing IPAddressAllow=localhost",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(u[unitProxy], "IPAddressAllow=localhost\n", "", 1)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  `IPAddressAllow must include "localhost"`,
		},
		{
			name: "bench-proxy allows non-loopback IP range",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(u[unitProxy], "IPAddressAllow=localhost", "IPAddressAllow=localhost 10.0.0.0/8", 1)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  "non-loopback target",
		},
		{
			name: "bench-egress sets IPAddressDeny=any",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(u[unitEgress], "[Install]", "IPAddressDeny=any\n\n[Install]", 1)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  "must not set IPAddressDeny=any",
		},
		{
			name: "bench-egress missing /etc/anvil-bench/proxy in InaccessiblePaths",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(u[unitEgress], "/etc/anvil-bench/proxy ", "", 1)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "bench-egress missing /run/anvil-bench/provisioner in InaccessiblePaths",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(u[unitEgress], " /run/anvil-bench/provisioner", "", 1)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  "InaccessiblePaths must cover /run/anvil-bench/provisioner",
		},
		{
			name: "bench-egress resets InaccessiblePaths with empty directive",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(
					u[unitEgress],
					"[Install]",
					"InaccessiblePaths=\n\n[Install]",
					1,
				)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "bench-egress uses optional dash prefix on InaccessiblePaths",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(u[unitEgress], "/etc/anvil-bench/proxy", "-/etc/anvil-bench/proxy", 1)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "bench-api missing IPAddressDeny=any",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], "IPAddressDeny=any\n", "", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  `IPAddressDeny must include "any"`,
		},
		{
			name: "bench-api missing InaccessiblePaths for proxy secrets",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], "/etc/anvil-bench/proxy ", "", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "InaccessiblePaths must cover /etc/anvil-bench/proxy",
		},
		{
			name: "bench-api references shared gateway.env",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(
					u[unitAPI],
					"EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env",
					"EnvironmentFile=/etc/anvil-connect/gateway.env",
					1,
				)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "gateway.env",
		},
		{
			name: "any unit mentions gateway.env even in a comment",
			mutate: func(u map[string]string) {
				u[unitProxy] += "\n# Do not use gateway.env\n"
			},
			wantUnitKey: unitProxy,
			wantSubstr:  "gateway.env",
		},
		{
			name: "bench-api mounts extra EnvironmentFile",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(
					u[unitAPI],
					"EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env",
					"EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env\nEnvironmentFile=/etc/anvil-bench/api/extra.env",
					1,
				)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "EnvironmentFile must bind strictly to",
		},
		{
			name: "bench-api uses optional dash prefix on EnvironmentFile",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(
					u[unitAPI],
					"EnvironmentFile=/etc/anvil-bench/api/bench-api-identity.env",
					"EnvironmentFile=-/etc/anvil-bench/api/bench-api-identity.env",
					1,
				)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "EnvironmentFile must bind strictly to",
		},
		{
			name: "bench-provisioner wrong user",
			mutate: func(u map[string]string) {
				u[unitProvisioner] = strings.Replace(u[unitProvisioner], "User=root", "User=bench-provisioner", 1)
			},
			wantUnitKey: unitProvisioner,
			wantSubstr:  `User="bench-provisioner", want "root"`,
		},
		{
			name: "bench-provisioner missing RuntimeDirectoryMode=0750",
			mutate: func(u map[string]string) {
				u[unitProvisioner] = strings.Replace(u[unitProvisioner], "RuntimeDirectoryMode=0750", "RuntimeDirectoryMode=0777", 1)
			},
			wantUnitKey: unitProvisioner,
			wantSubstr:  `RuntimeDirectoryMode="0777"`,
		},
		{
			name: "localhost URL rejected",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], "Documentation=https://bench.example.test/docs/architecture", "Documentation=http://localhost:18468/docs", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "localhost URLs",
		},
		{
			name: "non-synthetic external URL rejected",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(u[unitProxy], "https://bench.example.test/docs/architecture", "https://not-synthetic.invalid/docs", 1)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  "non-synthetic host",
		},
		{
			name: "literal secret in Environment directive rejected",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], "[Install]", "Environment=ANVIL_HMAC_SECRET=deadbeef1234\n\n[Install]", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "must not embed literal secrets",
		},
		{
			name: "literal private key marker rejected",
			mutate: func(u map[string]string) {
				u[unitProxy] += "\n# -----BEGIN PRIVATE KEY-----\n"
			},
			wantUnitKey: unitProxy,
			wantSubstr:  "literal secret or private key material",
		},
		{
			name: "email address rejected",
			mutate: func(u map[string]string) {
				u[unitProvisioner] += "\n# maintainer: operator@example.invalid\n"
			},
			wantUnitKey: unitProvisioner,
			wantSubstr:  "email addresses",
		},
		{
			name: "personal home directory rejected",
			mutate: func(u map[string]string) {
				u[unitProvisioner] += "\n# /home/alice/bin\n"
			},
			wantUnitKey: unitProvisioner,
			wantSubstr:  "personal home directory",
		},
		{
			name: "non-loopback IPv4 rejected",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], "127.0.0.1:18468", "0.0.0.0:18468", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "disallowed non-loopback IPv4 literal",
		},
		{
			name: "disallowed tailnet host after allowed router.example.ts.net rejected",
			mutate: func(u map[string]string) {
				u[unitEgress] += "\n# router.example.ts.net -> prod.private-net.ts.net\n"
			},
			wantUnitKey: unitEgress,
			wantSubstr:  `non-synthetic tailnet host "prod.private-net.ts.net"`,
		},
		{
			name: "bare example.ts.net without subdomain rejected",
			mutate: func(u map[string]string) {
				u[unitEgress] += "\n# example.ts.net\n"
			},
			wantUnitKey: unitEgress,
			wantSubstr:  `non-synthetic tailnet host "example.ts.net"`,
		},
		{
			name: "provisioner bare StateDirectory=anvil-bench rejected",
			mutate: func(u map[string]string) {
				u[unitProvisioner] = strings.Replace(
					u[unitProvisioner],
					"StateDirectory=anvil-bench/provisioner anvil-bench/volumes",
					"StateDirectory=anvil-bench",
					1,
				)
			},
			wantUnitKey: unitProvisioner,
			wantSubstr:  "must not claim bare anvil-bench",
		},
		{
			name: "provisioner missing bench-proxy chgrp ExecStartPre rejected",
			mutate: func(u map[string]string) {
				u[unitProvisioner] = strings.Replace(
					u[unitProvisioner],
					"ExecStartPre=+/usr/bin/chgrp bench-proxy /run/anvil-bench/provisioner\n",
					"",
					1,
				)
			},
			wantUnitKey: unitProvisioner,
			wantSubstr:  "ExecStartPre must include",
		},
		{
			name: "provisioner missing RuntimeDirectoryPreserve=yes rejected",
			mutate: func(u map[string]string) {
				u[unitProvisioner] = strings.Replace(u[unitProvisioner], "RuntimeDirectoryPreserve=yes\n", "", 1)
			},
			wantUnitKey: unitProvisioner,
			wantSubstr:  `RuntimeDirectoryPreserve="", want "yes"`,
		},
		{
			name: "proxy missing After=anvil-bench-provisioner.service rejected",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(u[unitProxy], "After=network-online.target anvil-bench-provisioner.service", "After=network-online.target", 1)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  "After must include anvil-bench-provisioner.service",
		},
		{
			name: "egress missing After=anvil-bench-proxy.service rejected",
			mutate: func(u map[string]string) {
				u[unitEgress] = strings.Replace(u[unitEgress], " anvil-bench-proxy.service", "", 1)
			},
			wantUnitKey: unitEgress,
			wantSubstr:  "After must include anvil-bench-proxy.service",
		},
		{
			name: "api missing After=anvil-bench-provisioner.service rejected",
			mutate: func(u map[string]string) {
				u[unitAPI] = strings.Replace(u[unitAPI], " anvil-bench-provisioner.service", "", 1)
			},
			wantUnitKey: unitAPI,
			wantSubstr:  "After must include anvil-bench-provisioner.service",
		},
		{
			name: "ExecStart config path suffix spoofing rejected",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(
					u[unitProxy],
					"--config /etc/anvil-bench/manifest.json",
					"--config /etc/anvil-bench/manifest.json.evil",
					1,
				)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  "must pass --config /etc/anvil-bench/manifest.json",
		},
		{
			name: "ExecStart missing subcommand rejected without panic",
			mutate: func(u map[string]string) {
				u[unitProxy] = strings.Replace(
					u[unitProxy],
					"ExecStart=/usr/local/bin/anvil-bench proxy --config /etc/anvil-bench/manifest.json --listen 127.0.0.1:18470",
					"ExecStart=/usr/local/bin/anvil-bench",
					1,
				)
			},
			wantUnitKey: unitProxy,
			wantSubstr:  "must invoke /usr/local/bin/anvil-bench proxy",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := cloneUnits(baseline)
			tc.mutate(mutated)
			violations := validateSystemdUnits(mutated)
			if len(violations) == 0 {
				t.Fatalf("expected violation containing %q for %s, got none", tc.wantSubstr, tc.wantUnitKey)
			}
			matched := false
			for _, v := range violations {
				if strings.Contains(v, tc.wantUnitKey) && strings.Contains(v, tc.wantSubstr) {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("expected violation matching unit=%q substr=%q, got:\n  - %s",
					tc.wantUnitKey, tc.wantSubstr, strings.Join(violations, "\n  - "))
			}
		})
	}
}
