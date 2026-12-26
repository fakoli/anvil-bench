package config

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Canonical systemd unit filenames deployed by Anvil Bench.
const (
	SystemdUnitProxy           = "anvil-bench-proxy.service"
	SystemdUnitEgress          = "anvil-bench-egress.service"
	SystemdUnitAPI             = "anvil-bench-api.service"
	SystemdUnitProvisioner     = "anvil-bench-provisioner.service"
	SystemdUnitBackup          = "anvil-bench-backup.service"
	SystemdUnitForwardTemplate = "anvil-bench-forward@.service"
)

var expectedSystemdUnits = []string{
	SystemdUnitProxy,
	SystemdUnitEgress,
	SystemdUnitAPI,
	SystemdUnitProvisioner,
	SystemdUnitBackup,
	SystemdUnitForwardTemplate,
}

var coreDaemonSystemdUnits = []string{
	SystemdUnitProxy,
	SystemdUnitEgress,
	SystemdUnitAPI,
	SystemdUnitProvisioner,
}

// ExpectedSystemdUnits returns a fresh slice of the six canonical Anvil Bench
// systemd service unit filenames validated by ValidateSystemdUnitMap.
func ExpectedSystemdUnits() []string {
	out := make([]string, len(expectedSystemdUnits))
	copy(out, expectedSystemdUnits)
	return out
}

// ValidateSystemdUnitMap parses and validates all six canonical Anvil Bench
// systemd units (four isolated-UID daemons plus backup.service and
// forward@.service) for four-UID privilege separation, loop device allowances,
// api-bridge/sandboxes/proxy-state wiring, peer secret/mount isolation,
// NoNewPrivileges=true hardening, and public-safe hygiene.
//
// Any additional companion units in units (such as anvil-bench-backup.timer)
// are also syntax-parsed and checked for public-safe hygiene.
func ValidateSystemdUnitMap(units map[string]string) error {
	violations := validateSystemdUnits(units)
	if len(violations) == 0 {
		return nil
	}
	return fmt.Errorf("systemd unit validation failed with %d violation(s):\n  - %s",
		len(violations), strings.Join(violations, "\n  - "))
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

// effectiveSingleValues evaluates repeated single-value directives (such as
// EnvironmentFile=, ExecStartPre=, DeviceAllow=, LoadCredential=) where each
// non-empty assignment adds one entry and an empty assignment resets previous entries.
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

// pathMaskedAny reports whether target is masked by any path in paths
// (including optional '-' or '+' prefixed entries) directly or via an ancestor.
func pathMaskedAny(paths []string, target string) bool {
	cleanTarget := path.Clean(target)
	for _, raw := range paths {
		trimmed := strings.TrimLeft(raw, "-+")
		if !strings.HasPrefix(trimmed, "/") {
			continue
		}
		cleanP := path.Clean(trimmed)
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

func isSystemdBoolFalse(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "0", "no", "false", "off":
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

// hasFlagValue reports whether flagName appears at least once in tokens and
// every occurrence (including Go flag single-dash aliases when flagName starts
// with "--") carries wantValue, preventing trailing flag-override smuggling.
func hasFlagValue(tokens []string, flagName, wantValue string) bool {
	aliases := []string{flagName}
	if strings.HasPrefix(flagName, "--") {
		aliases = append(aliases, strings.TrimPrefix(flagName, "-"))
	}
	found := false
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		matchedExact := false
		for _, alias := range aliases {
			if tok == alias {
				matchedExact = true
				break
			}
		}
		if matchedExact {
			if i+1 >= len(tokens) || tokens[i+1] != wantValue {
				return false
			}
			found = true
			i++
			continue
		}
		for _, alias := range aliases {
			prefix := alias + "="
			if strings.HasPrefix(tok, prefix) {
				if tok != prefix+wantValue {
					return false
				}
				found = true
				break
			}
		}
	}
	return found
}

func hasConfigFlag(tokens []string, wantPath string) bool {
	return hasFlagValue(tokens, "--config", wantPath)
}

func normalizeWhitespaceTokens(s string) string {
	return strings.Join(splitSystemdTokens(s), " ")
}

func validateSystemdHygiene(name, raw string, u *systemdUnit, addf func(string, string, ...any)) {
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
	for _, entry := range u.entries("Service", "SetCredential") {
		if strings.TrimSpace(entry.Value) != "" {
			addf(name, "must not embed inline secrets via SetCredential")
			break
		}
	}
	for _, entry := range u.entries("Service", "SetCredentialEncrypted") {
		if strings.TrimSpace(entry.Value) != "" {
			addf(name, "must not embed inline secrets via SetCredentialEncrypted")
			break
		}
	}
}

func validateSystemdUnits(units map[string]string) []string {
	var violations []string
	addf := func(unitName, format string, args ...any) {
		violations = append(violations, fmt.Sprintf("%s: %s", unitName, fmt.Sprintf(format, args...)))
	}

	parsed := make(map[string]*systemdUnit, len(expectedSystemdUnits))
	expectedSet := make(map[string]struct{}, len(expectedSystemdUnits))
	for _, name := range expectedSystemdUnits {
		expectedSet[name] = struct{}{}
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

		validateSystemdHygiene(name, raw, u, addf)

		// Required baseline sections and fields for every service unit.
		for _, sec := range []string{"Unit", "Service"} {
			if !u.hasSection(sec) {
				addf(name, "missing required [%s] section", sec)
			}
		}
		if desc, ok := u.scalar("Unit", "Description"); !ok || desc == "" {
			addf(name, "[Unit] missing non-empty Description")
		}
	}

	// Parse and hygiene-check any extra companion units (e.g., backup.timer).
	var extraNames []string
	for name := range units {
		if _, isReq := expectedSet[name]; !isReq {
			extraNames = append(extraNames, name)
		}
	}
	sort.Strings(extraNames)
	for _, name := range extraNames {
		raw := units[name]
		u, err := parseSystemdUnit(raw)
		if err != nil {
			addf(name, "parse error: %v", err)
			continue
		}
		validateSystemdHygiene(name, raw, u, addf)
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
		SystemdUnitProxy:       {user: "bench-proxy", group: "bench-proxy", subcommand: "proxy", nonRoot: true},
		SystemdUnitEgress:      {user: "bench-egress", group: "bench-egress", subcommand: "egress", nonRoot: true},
		SystemdUnitAPI:         {user: "bench-api", group: "bench-api", subcommand: "api", nonRoot: true},
		SystemdUnitProvisioner: {user: "root", group: "root", subcommand: "provisioner", nonRoot: false},
	}

	seenUsers := make(map[string]string, len(coreDaemonSystemdUnits))
	for _, name := range coreDaemonSystemdUnits {
		u := parsed[name]
		exp := expectations[name]

		if !u.hasSection("Install") {
			addf(name, "missing required [Install] section")
		}
		if wantedBy := u.effectiveList("Install", "WantedBy"); !slices.Contains(wantedBy, "multi-user.target") {
			addf(name, "[Install] WantedBy must include multi-user.target")
		}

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

	if len(seenUsers) != len(coreDaemonSystemdUnits) {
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
	proxyUnit := parsed[SystemdUnitProxy]
	checkLoopbackOnlyNetwork(SystemdUnitProxy, proxyUnit)
	requireScalar(proxyUnit, SystemdUnitProxy, "RuntimeDirectory", "anvil-bench/proxy", addf)
	requireScalar(proxyUnit, SystemdUnitProxy, "RuntimeDirectoryMode", "0750", addf)
	requireScalar(proxyUnit, SystemdUnitProxy, "RuntimeDirectoryPreserve", "yes", addf)
	requireScalar(proxyUnit, SystemdUnitProxy, "StateDirectory", "anvil-bench/proxy", addf)
	requireScalar(proxyUnit, SystemdUnitProxy, "StateDirectoryMode", "0700", addf)
	if after := proxyUnit.effectiveList("Unit", "After"); !slices.Contains(after, SystemdUnitProvisioner) {
		addf(SystemdUnitProxy, "[Unit] After must include %s to prevent /run/anvil-bench/provisioner race, got %v", SystemdUnitProvisioner, after)
	}
	if wants := proxyUnit.effectiveList("Unit", "Wants"); !slices.Contains(wants, SystemdUnitProvisioner) {
		addf(SystemdUnitProxy, "[Unit] Wants must include %s, got %v", SystemdUnitProvisioner, wants)
	}
	for _, downstream := range []string{SystemdUnitEgress, SystemdUnitAPI} {
		if after := proxyUnit.effectiveList("Unit", "After"); slices.Contains(after, downstream) {
			addf(SystemdUnitProxy, "[Unit] After must not create ordering cycle with %s", downstream)
		}
	}
	if envFiles := proxyUnit.effectiveSingleValues("Service", "EnvironmentFile"); len(envFiles) != 0 {
		addf(SystemdUnitProxy, "bench-proxy must read 0640 key files under /etc/anvil-bench/proxy/, not EnvironmentFile=%v", envFiles)
	}
	if creds := append(proxyUnit.effectiveSingleValues("Service", "LoadCredential"), proxyUnit.effectiveSingleValues("Service", "LoadCredentialEncrypted")...); len(creds) != 0 {
		addf(SystemdUnitProxy, "bench-proxy must not declare unexpected LoadCredential=%v", creds)
	}
	proxyRO := proxyUnit.effectiveList("Service", "ReadOnlyPaths")
	for _, wantRO := range []string{"/etc/anvil-bench/manifest.json", "/etc/anvil-bench/proxy"} {
		if !pathCovered(proxyRO, wantRO) {
			addf(SystemdUnitProxy, "ReadOnlyPaths must include %s, got %v", wantRO, proxyRO)
		}
	}
	proxyRW := proxyUnit.effectiveList("Service", "ReadWritePaths")
	for _, wantRW := range []string{"/var/lib/anvil-bench/proxy", "/run/anvil-bench/proxy", "/run/anvil-bench/provisioner"} {
		if !pathCovered(proxyRW, wantRW) {
			addf(SystemdUnitProxy, "ReadWritePaths must include %s, got %v", wantRW, proxyRW)
		}
	}
	proxyInaccessible := proxyUnit.effectiveList("Service", "InaccessiblePaths")
	proxyRequiredInaccessible := []string{
		"/etc/anvil-bench/api",
		"/etc/anvil-bench/provisioner",
		"/var/lib/anvil-bench/volumes",
		"/var/lib/anvil-bench/mounts",
		"/var/lib/anvil-bench/provisioner",
		"/run/anvil-bench/sandboxes",
		"/run/anvil-bench/api-bridge",
		"/run/anvil-bench/egress",
	}
	for _, forbidden := range proxyRequiredInaccessible {
		if !pathCovered(proxyInaccessible, forbidden) {
			addf(SystemdUnitProxy, "InaccessiblePaths must cover %s, got %v", forbidden, proxyInaccessible)
		}
	}

	// 2. anvil-bench-egress.service
	egressUnit := parsed[SystemdUnitEgress]
	requireScalar(egressUnit, SystemdUnitEgress, "RuntimeDirectory", "anvil-bench/egress", addf)
	requireScalar(egressUnit, SystemdUnitEgress, "RuntimeDirectoryMode", "0750", addf)
	requireScalar(egressUnit, SystemdUnitEgress, "RuntimeDirectoryPreserve", "yes", addf)
	for _, dep := range []string{SystemdUnitProxy, SystemdUnitProvisioner} {
		if after := egressUnit.effectiveList("Unit", "After"); !slices.Contains(after, dep) {
			addf(SystemdUnitEgress, "[Unit] After must include %s to prevent cross-unit /run namespace race, got %v", dep, after)
		}
		if wants := egressUnit.effectiveList("Unit", "Wants"); !slices.Contains(wants, dep) {
			addf(SystemdUnitEgress, "[Unit] Wants must include %s, got %v", dep, wants)
		}
	}
	if deny := egressUnit.effectiveList("Service", "IPAddressDeny"); slices.Contains(deny, "any") {
		addf(SystemdUnitEgress, "bench-egress must not set IPAddressDeny=any (needs outbound public 80/443 filtered by Go SSRF dialer)")
	}
	if envFiles := egressUnit.effectiveSingleValues("Service", "EnvironmentFile"); len(envFiles) != 0 {
		addf(SystemdUnitEgress, "bench-egress holds zero secrets and must not set EnvironmentFile=%v", envFiles)
	}
	if creds := append(egressUnit.effectiveSingleValues("Service", "LoadCredential"), egressUnit.effectiveSingleValues("Service", "LoadCredentialEncrypted")...); len(creds) != 0 {
		addf(SystemdUnitEgress, "bench-egress holds zero secrets and must not declare LoadCredential=%v", creds)
	}
	egressRO := egressUnit.effectiveList("Service", "ReadOnlyPaths")
	if !pathCovered(egressRO, "/etc/anvil-bench/manifest.json") {
		addf(SystemdUnitEgress, "ReadOnlyPaths must include /etc/anvil-bench/manifest.json, got %v", egressRO)
	}
	egressRW := egressUnit.effectiveList("Service", "ReadWritePaths")
	if !pathCovered(egressRW, "/run/anvil-bench/egress") {
		addf(SystemdUnitEgress, "ReadWritePaths must include /run/anvil-bench/egress, got %v", egressRW)
	}
	egressInaccessible := egressUnit.effectiveList("Service", "InaccessiblePaths")
	egressRequiredInaccessible := []string{
		"/etc/anvil-bench/proxy",
		"/etc/anvil-bench/api",
		"/etc/anvil-bench/provisioner",
		"/run/anvil-bench/proxy",
		"/run/anvil-bench/provisioner",
		"/run/anvil-bench/api-bridge",
		"/run/anvil-bench/sandboxes",
		"/var/lib/anvil-bench/proxy",
		"/var/lib/anvil-bench/provisioner",
		"/var/lib/anvil-bench/volumes",
		"/var/lib/anvil-bench/mounts",
	}
	for _, forbidden := range egressRequiredInaccessible {
		if !pathCovered(egressInaccessible, forbidden) {
			addf(SystemdUnitEgress, "InaccessiblePaths must cover %s, got %v", forbidden, egressInaccessible)
		}
	}

	// 3. anvil-bench-api.service
	apiUnit := parsed[SystemdUnitAPI]
	checkLoopbackOnlyNetwork(SystemdUnitAPI, apiUnit)
	requireScalar(apiUnit, SystemdUnitAPI, "RuntimeDirectory", "anvil-bench/api", addf)
	requireScalar(apiUnit, SystemdUnitAPI, "RuntimeDirectoryMode", "0750", addf)
	requireScalar(apiUnit, SystemdUnitAPI, "RuntimeDirectoryPreserve", "yes", addf)
	requireScalar(apiUnit, SystemdUnitAPI, "StateDirectory", "anvil-bench/api", addf)
	requireScalar(apiUnit, SystemdUnitAPI, "StateDirectoryMode", "0750", addf)
	for _, dep := range []string{SystemdUnitProxy, SystemdUnitProvisioner} {
		if after := apiUnit.effectiveList("Unit", "After"); !slices.Contains(after, dep) {
			addf(SystemdUnitAPI, "[Unit] After must include %s to prevent cross-unit /run namespace race, got %v", dep, after)
		}
		if wants := apiUnit.effectiveList("Unit", "Wants"); !slices.Contains(wants, dep) {
			addf(SystemdUnitAPI, "[Unit] Wants must include %s, got %v", dep, wants)
		}
	}
	apiEnvFiles := apiUnit.effectiveSingleValues("Service", "EnvironmentFile")
	const wantAPIEnvFile = "/etc/anvil-bench/api/bench-api-identity.env"
	if len(apiEnvFiles) != 1 || apiEnvFiles[0] != wantAPIEnvFile {
		addf(SystemdUnitAPI, "EnvironmentFile must bind strictly to [%s], got %v", wantAPIEnvFile, apiEnvFiles)
	}
	apiRO := apiUnit.effectiveList("Service", "ReadOnlyPaths")
	for _, wantRO := range []string{"/etc/anvil-bench/manifest.json", "/etc/anvil-bench/api"} {
		if !pathCovered(apiRO, wantRO) {
			addf(SystemdUnitAPI, "ReadOnlyPaths must include %s, got %v", wantRO, apiRO)
		}
	}
	apiRW := apiUnit.effectiveList("Service", "ReadWritePaths")
	for _, wantRW := range []string{
		"/var/lib/anvil-bench/api",
		"/run/anvil-bench/api",
		"/run/anvil-bench/api-bridge",
		"/run/anvil-bench/sandboxes",
	} {
		if !pathCovered(apiRW, wantRW) {
			addf(SystemdUnitAPI, "ReadWritePaths must include %s, got %v", wantRW, apiRW)
		}
	}
	apiInaccessible := apiUnit.effectiveList("Service", "InaccessiblePaths")
	for _, mustAllow := range []string{"/run/anvil-bench/api-bridge", "/run/anvil-bench/sandboxes"} {
		if pathMaskedAny(apiInaccessible, mustAllow) {
			addf(SystemdUnitAPI, "InaccessiblePaths must not mask %s, got %v", mustAllow, apiInaccessible)
		}
	}
	apiRequiredInaccessible := []string{
		"/etc/anvil-bench/proxy",
		"/etc/anvil-bench/provisioner",
		"/run/anvil-bench/proxy",
		"/run/anvil-bench/provisioner",
		"/run/anvil-bench/egress",
		"/var/lib/anvil-bench/proxy",
		"/var/lib/anvil-bench/provisioner",
		"/var/lib/anvil-bench/volumes",
		"/var/lib/anvil-bench/mounts",
	}
	if creds := append(apiUnit.effectiveSingleValues("Service", "LoadCredential"), apiUnit.effectiveSingleValues("Service", "LoadCredentialEncrypted")...); len(creds) != 0 {
		addf(SystemdUnitAPI, "bench-api must not declare unexpected LoadCredential=%v", creds)
	}
	for _, forbidden := range apiRequiredInaccessible {
		if !pathCovered(apiInaccessible, forbidden) {
			addf(SystemdUnitAPI, "InaccessiblePaths must cover %s, got %v", forbidden, apiInaccessible)
		}
	}

	// 4. anvil-bench-provisioner.service
	provUnit := parsed[SystemdUnitProvisioner]
	provRuntimeDirs := provUnit.effectiveList("Service", "RuntimeDirectory")
	if slices.Contains(provRuntimeDirs, "anvil-bench") {
		addf(SystemdUnitProvisioner, "RuntimeDirectory must not claim bare anvil-bench, got %v", provRuntimeDirs)
	}
	for _, wantDir := range []string{"anvil-bench/provisioner", "anvil-bench/api-bridge", "anvil-bench/sandboxes"} {
		if !slices.Contains(provRuntimeDirs, wantDir) {
			addf(SystemdUnitProvisioner, "RuntimeDirectory must include %s, got %v", wantDir, provRuntimeDirs)
		}
	}
	requireScalar(provUnit, SystemdUnitProvisioner, "RuntimeDirectoryMode", "0750", addf)
	requireScalar(provUnit, SystemdUnitProvisioner, "RuntimeDirectoryPreserve", "yes", addf)

	provStateDirs := provUnit.effectiveList("Service", "StateDirectory")
	if slices.Contains(provStateDirs, "anvil-bench") {
		addf(SystemdUnitProvisioner, "StateDirectory must not claim bare anvil-bench (0750 root:root blocks bench-api traversal), got %v", provStateDirs)
	}
	for _, wantDir := range []string{"anvil-bench/provisioner", "anvil-bench/volumes", "anvil-bench/mounts"} {
		if !slices.Contains(provStateDirs, wantDir) {
			addf(SystemdUnitProvisioner, "StateDirectory must include %s, got %v", wantDir, provStateDirs)
		}
	}
	requireScalar(provUnit, SystemdUnitProvisioner, "StateDirectoryMode", "0750", addf)

	provExecPre := provUnit.effectiveSingleValues("Service", "ExecStartPre")
	for _, wantPre := range []string{
		"+/usr/bin/chgrp bench-proxy /run/anvil-bench/provisioner",
		"+/usr/bin/chgrp bench-api /run/anvil-bench/api-bridge",
		"+/usr/bin/chmod 0711 /run/anvil-bench/sandboxes",
	} {
		if !slices.Contains(provExecPre, wantPre) {
			addf(SystemdUnitProvisioner, "ExecStartPre must include %q, got %v", wantPre, provExecPre)
		}
	}
	for _, downstream := range []string{SystemdUnitProxy, SystemdUnitEgress, SystemdUnitAPI} {
		if after := provUnit.effectiveList("Unit", "After"); slices.Contains(after, downstream) {
			addf(SystemdUnitProvisioner, "[Unit] After must not create ordering cycle with %s", downstream)
		}
	}

	requireScalar(provUnit, SystemdUnitProvisioner, "DevicePolicy", "closed", addf)
	provDeviceAllowRaw := provUnit.effectiveSingleValues("Service", "DeviceAllow")
	provDeviceAllow := make([]string, 0, len(provDeviceAllowRaw))
	for _, entry := range provDeviceAllowRaw {
		provDeviceAllow = append(provDeviceAllow, normalizeWhitespaceTokens(entry))
	}
	for _, wantDev := range []string{"/dev/loop-control rw", "block-loop rw"} {
		if !slices.Contains(provDeviceAllow, wantDev) {
			addf(SystemdUnitProvisioner, "DeviceAllow must include %q, got %v", wantDev, provDeviceAllow)
		}
	}

	if v, ok := provUnit.scalar("Service", "ProtectClock"); ok && !isSystemdBoolFalse(v) {
		addf(SystemdUnitProvisioner, "ProtectClock=%q breaks loop device mounts and must not be enabled", v)
	}
	if v, ok := provUnit.scalar("Service", "PrivateDevices"); ok && !isSystemdBoolFalse(v) {
		addf(SystemdUnitProvisioner, "PrivateDevices=%q blocks /dev/loop-control and block-loop devices", v)
	}
	if v, ok := provUnit.scalar("Service", "ProtectHome"); ok && !isSystemdBoolFalse(v) {
		addf(SystemdUnitProvisioner, "ProtectHome=%q masks /run/user/1000 and home paths; use InaccessiblePaths=/root instead", v)
	}
	provInaccessible := provUnit.effectiveList("Service", "InaccessiblePaths")
	if !pathCovered(provInaccessible, "/root") {
		addf(SystemdUnitProvisioner, "InaccessiblePaths must cover /root, got %v", provInaccessible)
	}
	for _, mustAllow := range []string{"/home", "/run/user/1000", "/var/lib/anvil-bench/volumes", "/var/lib/anvil-bench/mounts"} {
		if pathMaskedAny(provInaccessible, mustAllow) {
			addf(SystemdUnitProvisioner, "InaccessiblePaths must not mask %s, got %v", mustAllow, provInaccessible)
		}
	}
	requireScalar(provUnit, SystemdUnitProvisioner, "NoNewPrivileges", "true", addf)
	requireScalar(provUnit, SystemdUnitProvisioner, "PrivateTmp", "true", addf)
	requireScalar(provUnit, SystemdUnitProvisioner, "UMask", "0077", addf)
	if envFiles := provUnit.effectiveSingleValues("Service", "EnvironmentFile"); len(envFiles) != 0 {
		addf(SystemdUnitProvisioner, "bench-provisioner must not mount shared EnvironmentFile=%v", envFiles)
	}

	// 5. anvil-bench-backup.service
	backupUnit := parsed[SystemdUnitBackup]
	requireScalar(backupUnit, SystemdUnitBackup, "Type", "oneshot", addf)
	requireScalar(backupUnit, SystemdUnitBackup, "User", "root", addf)
	requireScalar(backupUnit, SystemdUnitBackup, "Group", "root", addf)
	requireScalar(backupUnit, SystemdUnitBackup, "NoNewPrivileges", "true", addf)
	requireScalar(backupUnit, SystemdUnitBackup, "ProtectSystem", "strict", addf)
	requireScalar(backupUnit, SystemdUnitBackup, "ProtectHome", "true", addf)
	requireScalar(backupUnit, SystemdUnitBackup, "PrivateTmp", "false", addf)
	requireScalar(backupUnit, SystemdUnitBackup, "UMask", "0077", addf)
	if wantedBy := backupUnit.effectiveList("Install", "WantedBy"); slices.Contains(wantedBy, "multi-user.target") {
		addf(SystemdUnitBackup, "oneshot backup service must be timer-triggered, not WantedBy=multi-user.target")
	}
	if envFiles := backupUnit.effectiveSingleValues("Service", "EnvironmentFile"); len(envFiles) != 0 {
		addf(SystemdUnitBackup, "backup service must load backup.key via LoadCredential, not EnvironmentFile=%v", envFiles)
	}
	backupPlainCreds := backupUnit.effectiveSingleValues("Service", "LoadCredential")
	backupEncCreds := backupUnit.effectiveSingleValues("Service", "LoadCredentialEncrypted")
	totalBackupCreds := len(backupPlainCreds) + len(backupEncCreds)
	hasOnlyBackupKeyCred := totalBackupCreds == 1 &&
		((len(backupPlainCreds) == 1 && backupPlainCreds[0] == "backup.key:/etc/anvil-bench/provisioner/backup.key") ||
			(len(backupEncCreds) == 1 && backupEncCreds[0] == "backup.key:/etc/credstore.encrypted/backup.key"))
	if !hasOnlyBackupKeyCred {
		addf(SystemdUnitBackup, "must declare strictly LoadCredential=backup.key:/etc/anvil-bench/provisioner/backup.key (or LoadCredentialEncrypted=backup.key:/etc/credstore.encrypted/backup.key), got LoadCredential=%v LoadCredentialEncrypted=%v", backupPlainCreds, backupEncCreds)
	}
	backupExec, hasBackupExec := backupUnit.scalar("Service", "ExecStart")
	if !hasBackupExec || backupExec == "" {
		addf(SystemdUnitBackup, "[Service] missing ExecStart")
	} else {
		tokens := splitSystemdTokens(backupExec)
		if len(tokens) < 2 || tokens[0] != "/usr/local/bin/anvil-bench" || tokens[1] != "backup" {
			addf(SystemdUnitBackup, "ExecStart=%q must invoke /usr/local/bin/anvil-bench backup", backupExec)
		} else {
			if !hasConfigFlag(tokens[2:], "/etc/anvil-bench/manifest.json") {
				addf(SystemdUnitBackup, "ExecStart=%q must pass --config /etc/anvil-bench/manifest.json", backupExec)
			}
			if !hasFlagValue(tokens[2:], "--output", "/var/backups/anvil-bench") {
				addf(SystemdUnitBackup, "ExecStart=%q must pass --output /var/backups/anvil-bench", backupExec)
			}
			if !hasFlagValue(tokens[2:], "--password-file", "%d/backup.key") {
				addf(SystemdUnitBackup, "ExecStart=%q must pass --password-file %%d/backup.key", backupExec)
			}
		}
	}
	backupRO := backupUnit.effectiveList("Service", "ReadOnlyPaths")
	if !pathCovered(backupRO, "/etc/anvil-bench/manifest.json") {
		addf(SystemdUnitBackup, "ReadOnlyPaths must include /etc/anvil-bench/manifest.json, got %v", backupRO)
	}
	backupRW := backupUnit.effectiveList("Service", "ReadWritePaths")
	for _, wantRW := range []string{
		"/var/backups/anvil-bench",
		"/var/lib/anvil-bench/provisioner",
		"/var/lib/anvil-bench/volumes",
		"/var/lib/anvil-bench/mounts",
	} {
		if !pathCovered(backupRW, wantRW) {
			addf(SystemdUnitBackup, "ReadWritePaths must include %s, got %v", wantRW, backupRW)
		}
	}
	backupInaccessible := backupUnit.effectiveList("Service", "InaccessiblePaths")
	for _, forbidden := range []string{
		"/etc/anvil-bench/proxy",
		"/etc/anvil-bench/api",
		"/run/anvil-bench/proxy",
		"/run/anvil-bench/provisioner",
		"/run/anvil-bench/api-bridge",
		"/run/anvil-bench/egress",
		"/run/anvil-bench/sandboxes",
		"/var/lib/anvil-bench/proxy",
	} {
		if !pathCovered(backupInaccessible, forbidden) {
			addf(SystemdUnitBackup, "InaccessiblePaths must cover %s, got %v", forbidden, backupInaccessible)
		}
	}

	// 6. anvil-bench-forward@.service (systemd --user template unit for UID 1000)
	fwdUnit := parsed[SystemdUnitForwardTemplate]
	if userVal, ok := fwdUnit.scalar("Service", "User"); ok && userVal != "" {
		addf(SystemdUnitForwardTemplate, "systemd --user template unit must not set User=%q", userVal)
	}
	if groupVal, ok := fwdUnit.scalar("Service", "Group"); ok && groupVal != "" {
		addf(SystemdUnitForwardTemplate, "systemd --user template unit must not set Group=%q", groupVal)
	}
	requireScalar(fwdUnit, SystemdUnitForwardTemplate, "Type", "simple", addf)
	requireScalar(fwdUnit, SystemdUnitForwardTemplate, "Restart", "on-failure", addf)
	requireScalar(fwdUnit, SystemdUnitForwardTemplate, "NoNewPrivileges", "true", addf)
	requireScalar(fwdUnit, SystemdUnitForwardTemplate, "ProtectSystem", "strict", addf)
	requireScalar(fwdUnit, SystemdUnitForwardTemplate, "PrivateTmp", "true", addf)
	requireScalar(fwdUnit, SystemdUnitForwardTemplate, "UMask", "0077", addf)

	fwdEnvs := fwdUnit.effectiveList("Service", "Environment")
	if !slices.Contains(fwdEnvs, "ANVIL_BENCH_GUEST_PORT=18471") {
		addf(SystemdUnitForwardTemplate, "Environment must include ANVIL_BENCH_GUEST_PORT=18471, got %v", fwdEnvs)
	}
	fwdEnvFiles := fwdUnit.effectiveSingleValues("Service", "EnvironmentFile")
	const wantFwdEnvFile = "%E/anvil-bench/forward-%i.env"
	if len(fwdEnvFiles) != 1 || fwdEnvFiles[0] != wantFwdEnvFile {
		addf(SystemdUnitForwardTemplate, "EnvironmentFile must bind strictly to [%s], got %v", wantFwdEnvFile, fwdEnvFiles)
	}
	fwdExec, hasFwdExec := fwdUnit.scalar("Service", "ExecStart")
	if !hasFwdExec || fwdExec == "" {
		addf(SystemdUnitForwardTemplate, "[Service] missing ExecStart")
	} else {
		tokens := splitSystemdTokens(fwdExec)
		if len(tokens) < 4 || tokens[0] != "/usr/local/bin/openshell" || tokens[1] != "forward" || tokens[2] != "start" {
			addf(SystemdUnitForwardTemplate, "ExecStart=%q must invoke /usr/local/bin/openshell forward start", fwdExec)
		} else {
			if !hasFlagValue(tokens[3:], "--bind", "127.0.0.1") {
				addf(SystemdUnitForwardTemplate, "ExecStart=%q must pass --bind 127.0.0.1", fwdExec)
			}
			if !hasFlagValue(tokens[3:], "--host-port", "${ANVIL_BENCH_PORT}") {
				addf(SystemdUnitForwardTemplate, "ExecStart=%q must pass --host-port ${ANVIL_BENCH_PORT}", fwdExec)
			}
			if !hasFlagValue(tokens[3:], "--guest-port", "${ANVIL_BENCH_GUEST_PORT}") {
				addf(SystemdUnitForwardTemplate, "ExecStart=%q must pass --guest-port ${ANVIL_BENCH_GUEST_PORT}", fwdExec)
			}
			if !slices.Contains(tokens[3:], "${ANVIL_BENCH_WORKSPACE}") {
				addf(SystemdUnitForwardTemplate, "ExecStart=%q must pass ${ANVIL_BENCH_WORKSPACE}", fwdExec)
			}
		}
	}
	if creds := append(fwdUnit.effectiveSingleValues("Service", "LoadCredential"), fwdUnit.effectiveSingleValues("Service", "LoadCredentialEncrypted")...); len(creds) != 0 {
		addf(SystemdUnitForwardTemplate, "forward template must not declare LoadCredential=%v", creds)
	}
	if !fwdUnit.hasSection("Install") {
		addf(SystemdUnitForwardTemplate, "missing required [Install] section")
	}
	if wantedBy := fwdUnit.effectiveList("Install", "WantedBy"); !slices.Contains(wantedBy, "default.target") {
		addf(SystemdUnitForwardTemplate, "[Install] WantedBy must include default.target, got %v", wantedBy)
	}

	return violations
}

func requireScalar(u *systemdUnit, unitName, key, want string, addf func(string, string, ...any)) {
	got, ok := u.scalar("Service", key)
	if !ok || got != want {
		addf(unitName, "%s=%q, want %q", key, got, want)
	}
}
