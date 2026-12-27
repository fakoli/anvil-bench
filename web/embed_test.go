package web

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

var (
	uriSchemeRe = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*:`)
	metaNonceRe = regexp.MustCompile(`(?i)<meta\b[^>]*\bname\s*=\s*["']?csp-nonce["']?`)
)

type forbiddenPattern struct {
	label   string
	needle  string
	regex   *regexp.Regexp
	ciMatch bool
}

var forbiddenBundlePatterns = []forbiddenPattern{
	{label: "external font CDN (fonts.googleapis.com)", needle: "fonts.googleapis.com", ciMatch: true},
	{label: "external font CDN (fonts.gstatic.com)", needle: "fonts.gstatic.com", ciMatch: true},
	{label: "external CDN (cdn.jsdelivr.net)", needle: "cdn.jsdelivr.net", ciMatch: true},
	{label: "external CDN (unpkg.com)", needle: "unpkg.com", ciMatch: true},
	{label: "external CDN (cdnjs.cloudflare.com)", needle: "cdnjs.cloudflare.com", ciMatch: true},
	{label: "external CDN (esm.sh)", needle: "esm.sh", ciMatch: true},
	{label: "external CDN (cdn.skypack.dev)", needle: "cdn.skypack.dev", ciMatch: true},
	{label: "external CDN (ajax.googleapis.com)", needle: "ajax.googleapis.com", ciMatch: true},
	{label: "external font CDN (use.typekit.net)", needle: "use.typekit.net", ciMatch: true},
	{label: "external CDN (cdn.tailwindcss.com)", needle: "cdn.tailwindcss.com", ciMatch: true},
	{label: "legacy cross-origin runtime.bench. reference", needle: "runtime.bench.", ciMatch: true},
	{label: "CSP nonce meta tag", regex: metaNonceRe},
	{label: "CSP nonce placeholder", needle: "__ANVIL_CSP_NONCE__", ciMatch: false},
	{label: "http localhost URL", needle: "http://local" + "host", ciMatch: true},
	{label: "https localhost URL", needle: "https://local" + "host", ciMatch: true},
}

type htmlTag struct {
	name  string
	attrs map[string]string
	body  string
}

func parseHTMLAttributes(raw string) map[string]string {
	attrs := make(map[string]string)
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n' || raw[i] == '/') {
			i++
		}
		if i >= n {
			break
		}
		nameStart := i
		for i < n && raw[i] != '=' && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != '/' {
			i++
		}
		name := strings.ToLower(raw[nameStart:i])
		if name == "" {
			i++
			continue
		}
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n') {
			i++
		}
		if i >= n || raw[i] != '=' {
			attrs[name] = ""
			continue
		}
		i++ // skip '='
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n') {
			i++
		}
		if i >= n {
			attrs[name] = ""
			break
		}
		var val string
		if raw[i] == '"' || raw[i] == '\'' {
			quote := raw[i]
			i++
			valStart := i
			for i < n && raw[i] != quote {
				i++
			}
			val = raw[valStart:i]
			if i < n && raw[i] == quote {
				i++
			}
		} else {
			valStart := i
			for i < n && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' && raw[i] != '/' {
				i++
			}
			val = raw[valStart:i]
		}
		attrs[name] = val
	}
	return attrs
}

// scanHTMLTags extracts <script> and <link> tags from HTML while skipping
// comments and accurately capturing quoted attribute values and script bodies.
func scanHTMLTags(doc string) ([]htmlTag, error) {
	var tags []htmlTag
	lowerDoc := strings.ToLower(doc)
	n := len(doc)
	i := 0
	for i < n {
		lt := strings.IndexByte(doc[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		// Skip HTML comments.
		if strings.HasPrefix(doc[i:], "<!--") {
			end := strings.Index(doc[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		// Find matching '>' outside quotes.
		j := i + 1
		var quote byte
		for j < n {
			c := doc[j]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
			} else if c == '"' || c == '\'' {
				quote = c
			} else if c == '>' {
				break
			}
			j++
		}
		if j >= n {
			return nil, fmt.Errorf("unterminated HTML tag starting at offset %d", i)
		}

		inner := strings.TrimSpace(doc[i+1 : j])
		i = j + 1
		if inner == "" || strings.HasPrefix(inner, "/") || strings.HasPrefix(inner, "!") || strings.HasPrefix(inner, "?") {
			continue
		}

		// Split tag name from attribute text.
		nameEnd := 0
		for nameEnd < len(inner) && inner[nameEnd] != ' ' && inner[nameEnd] != '\t' && inner[nameEnd] != '\r' && inner[nameEnd] != '\n' && inner[nameEnd] != '/' {
			nameEnd++
		}
		tagName := strings.ToLower(inner[:nameEnd])
		attrRaw := ""
		if nameEnd < len(inner) {
			attrRaw = inner[nameEnd:]
		}

		switch tagName {
		case "script":
			closeIdx := strings.Index(lowerDoc[i:], "</script")
			if closeIdx < 0 {
				return nil, fmt.Errorf("unclosed <script> tag in index.html")
			}
			body := doc[i : i+closeIdx]
			closeEnd := strings.IndexByte(doc[i+closeIdx:], '>')
			if closeEnd < 0 {
				return nil, fmt.Errorf("unterminated </script> closing tag in index.html")
			}
			i = i + closeIdx + closeEnd + 1
			tags = append(tags, htmlTag{
				name:  "script",
				attrs: parseHTMLAttributes(attrRaw),
				body:  body,
			})
		case "link":
			tags = append(tags, htmlTag{
				name:  "link",
				attrs: parseHTMLAttributes(attrRaw),
			})
		}
	}
	return tags, nil
}

func validateAssetRef(fsys fs.FS, tagName, rawRef string) error {
	ref := strings.TrimSpace(rawRef)
	if ref == "" {
		return fmt.Errorf("<%s> has empty asset reference", tagName)
	}
	if strings.HasPrefix(ref, "//") {
		return fmt.Errorf("<%s> uses forbidden protocol-relative URL %q", tagName, ref)
	}
	if uriSchemeRe.MatchString(ref) {
		return fmt.Errorf("<%s> uses forbidden external or non-relative URL %q", tagName, ref)
	}
	if strings.ContainsRune(ref, '\\') {
		return fmt.Errorf("<%s> uses forbidden backslash in path %q", tagName, ref)
	}

	pathOnly := ref
	if cut := strings.IndexAny(pathOnly, "?#"); cut >= 0 {
		pathOnly = pathOnly[:cut]
	}
	for _, seg := range strings.Split(pathOnly, "/") {
		if seg == ".." {
			return fmt.Errorf("<%s> uses forbidden path traversal in %q", tagName, ref)
		}
	}

	relPath := strings.TrimPrefix(pathOnly, "/")
	if relPath == "" {
		return fmt.Errorf("<%s> asset reference %q resolves to empty path", tagName, ref)
	}
	if !fs.ValidPath(relPath) || path.Clean(relPath) != relPath {
		return fmt.Errorf("<%s> asset reference %q is not a clean relative path (%q)", tagName, ref, relPath)
	}

	info, err := fs.Stat(fsys, relPath)
	if err != nil {
		return fmt.Errorf("<%s> asset %q (%q) missing from embedded dist: %w", tagName, ref, relPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("<%s> asset %q (%q) is not a regular file", tagName, ref, relPath)
	}
	if info.Size() == 0 {
		return fmt.Errorf("<%s> asset %q (%q) is empty (0 bytes)", tagName, ref, relPath)
	}
	return nil
}

func isAllowedDataFavicon(tag htmlTag, href string) bool {
	lowerHref := strings.ToLower(strings.TrimSpace(href))
	if !strings.HasPrefix(lowerHref, "data:image/svg+xml") {
		return false
	}
	for _, token := range strings.Fields(strings.ToLower(tag.attrs["rel"])) {
		if token == "icon" {
			return true
		}
	}
	return false
}

func validateEmbeddedDist(fsys fs.FS) error {
	if fsys == nil {
		return fmt.Errorf("embedded dist filesystem is nil")
	}

	// 1. Verify index.html exists and is a non-empty regular file.
	indexInfo, err := fs.Stat(fsys, "index.html")
	if err != nil {
		return fmt.Errorf("index.html missing from embedded dist: %w", err)
	}
	if !indexInfo.Mode().IsRegular() {
		return fmt.Errorf("index.html is not a regular file")
	}
	indexBytes, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		return fmt.Errorf("read index.html: %w", err)
	}
	indexHTML := string(indexBytes)
	if strings.TrimSpace(indexHTML) == "" {
		return fmt.Errorf("index.html is empty")
	}

	// 2. Parse every <script> and <link> tag in index.html.
	tags, err := scanHTMLTags(indexHTML)
	if err != nil {
		return fmt.Errorf("parse index.html tags: %w", err)
	}

	scriptCount := 0
	linkAssetCount := 0
	for _, tag := range tags {
		switch tag.name {
		case "script":
			src, hasSrc := tag.attrs["src"]
			if !hasSrc || strings.TrimSpace(src) == "" {
				return fmt.Errorf("forbidden inline <script> without src attribute in index.html")
			}
			if strings.TrimSpace(tag.body) != "" {
				return fmt.Errorf("forbidden inline body inside <script src=%q> in index.html", src)
			}
			if err := validateAssetRef(fsys, "script", src); err != nil {
				return err
			}
			scriptCount++
		case "link":
			href, hasHref := tag.attrs["href"]
			if !hasHref || strings.TrimSpace(href) == "" {
				return fmt.Errorf("<link> tag missing href attribute in index.html")
			}
			if isAllowedDataFavicon(tag, href) {
				continue
			}
			if err := validateAssetRef(fsys, "link", href); err != nil {
				return err
			}
			linkAssetCount++
		}
	}
	if scriptCount == 0 {
		return fmt.Errorf("index.html contains zero <script src=...> assets")
	}
	if linkAssetCount == 0 {
		return fmt.Errorf("index.html contains zero non-data <link href=...> assets")
	}

	// 3. Walk all files inside SubDistFS and enforce hygiene/security invariants.
	return fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "node_modules" {
				return fmt.Errorf("embedded dist contains forbidden node_modules entry %q", p)
			}
		}
		if d.IsDir() {
			return nil
		}
		lowerPath := strings.ToLower(p)
		if strings.HasSuffix(lowerPath, ".map") || strings.HasSuffix(lowerPath, ".ts") || strings.HasSuffix(lowerPath, ".tsx") {
			return fmt.Errorf("embedded dist contains forbidden dev artifact %q", p)
		}

		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return fmt.Errorf("read embedded file %q: %w", p, err)
		}
		content := string(data)
		lowerContent := strings.ToLower(content)

		for _, pat := range forbiddenBundlePatterns {
			matched := false
			if pat.regex != nil {
				matched = pat.regex.MatchString(content)
			} else if pat.ciMatch {
				matched = strings.Contains(lowerContent, strings.ToLower(pat.needle))
			} else {
				matched = strings.Contains(content, pat.needle)
			}
			if matched {
				return fmt.Errorf("embedded file %q contains forbidden %s", p, pat.label)
			}
		}
		return nil
	})
}

func TestSubDistFSIntegrity(t *testing.T) {
	t.Parallel()

	sub, err := SubDistFS()
	if err != nil {
		t.Fatalf("SubDistFS() failed: %v", err)
	}
	if err := validateEmbeddedDist(sub); err != nil {
		t.Fatalf("embedded web/dist integrity check failed: %v", err)
	}
}

func minimalValidDistFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html": &fstest.MapFile{
			Data: []byte(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg/%3E">
  <script type="module" crossorigin src="/assets/app.js"></script>
  <link rel="stylesheet" crossorigin href="/assets/app.css">
</head>
<body><div id="root"></div></body>
</html>`),
		},
		"assets/app.js":  &fstest.MapFile{Data: []byte(`console.log("anvil bench");`)},
		"assets/app.css": &fstest.MapFile{Data: []byte(`body { margin: 0; }`)},
	}
}

func TestValidateEmbeddedDistAcceptsValidSyntheticBundle(t *testing.T) {
	t.Parallel()

	if err := validateEmbeddedDist(minimalValidDistFS()); err != nil {
		t.Fatalf("expected valid synthetic dist to pass, got: %v", err)
	}
}

func TestValidateEmbeddedDistRejectsViolations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(m fstest.MapFS)
		wantErr string
	}{
		{
			name: "missing index.html",
			mutate: func(m fstest.MapFS) {
				delete(m, "index.html")
			},
			wantErr: "index.html missing",
		},
		{
			name: "empty index.html",
			mutate: func(m fstest.MapFS) {
				m["index.html"] = &fstest.MapFile{Data: []byte("   \n\t ")}
			},
			wantErr: "index.html is empty",
		},
		{
			name: "missing script asset",
			mutate: func(m fstest.MapFS) {
				delete(m, "assets/app.js")
			},
			wantErr: "missing from embedded dist",
		},
		{
			name: "empty css asset",
			mutate: func(m fstest.MapFS) {
				m["assets/app.css"] = &fstest.MapFile{Data: nil}
			},
			wantErr: "is empty (0 bytes)",
		},
		{
			name: "protocol-relative script url",
			mutate: func(m fstest.MapFS) {
				m["index.html"] = &fstest.MapFile{
					Data: []byte(`<html><head><script src="//cdn.example.test/app.js"></script><link rel="stylesheet" href="/assets/app.css"></head></html>`),
				}
			},
			wantErr: "protocol-relative URL",
		},
		{
			name: "external https link url",
			mutate: func(m fstest.MapFS) {
				m["index.html"] = &fstest.MapFile{
					Data: []byte(`<html><head><script src="/assets/app.js"></script><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter"></head></html>`),
				}
			},
			wantErr: "external or non-relative URL",
		},
		{
			name: "path traversal in script src",
			mutate: func(m fstest.MapFS) {
				m["index.html"] = &fstest.MapFile{
					Data: []byte(`<html><head><script src="/assets/../secret.js"></script><link rel="stylesheet" href="/assets/app.css"></head></html>`),
				}
			},
			wantErr: "path traversal",
		},
		{
			name: "inline script without src",
			mutate: func(m fstest.MapFS) {
				m["index.html"] = &fstest.MapFile{
					Data: []byte(`<html><head><script>window.x = 1;</script><script src="/assets/app.js"></script><link rel="stylesheet" href="/assets/app.css"></head></html>`),
				}
			},
			wantErr: "inline <script> without src",
		},
		{
			name: "inline body inside script with src",
			mutate: func(m fstest.MapFS) {
				m["index.html"] = &fstest.MapFile{
					Data: []byte(`<html><head><script src="/assets/app.js">alert(1)</script><link rel="stylesheet" href="/assets/app.css"></head></html>`),
				}
			},
			wantErr: "inline body inside <script",
		},
		{
			name: "external CDN inside JS bundle",
			mutate: func(m fstest.MapFS) {
				m["assets/app.js"] = &fstest.MapFile{Data: []byte(`const u = "https://cdn.jsdelivr.net/npm/foo";`)}
			},
			wantErr: "cdn.jsdelivr.net",
		},
		{
			name: "legacy runtime.bench.example.test reference",
			mutate: func(m fstest.MapFS) {
				m["assets/app.js"] = &fstest.MapFile{Data: []byte(`const origin = "https://runtime.bench.example.test";`)}
			},
			wantErr: "runtime.bench.",
		},
		{
			name: "csp-nonce meta tag in index.html",
			mutate: func(m fstest.MapFS) {
				m["index.html"] = &fstest.MapFile{
					Data: []byte(`<html><head><meta name="csp-nonce" content="abc"><script src="/assets/app.js"></script><link rel="stylesheet" href="/assets/app.css"></head></html>`),
				}
			},
			wantErr: "CSP nonce meta tag",
		},
		{
			name: "csp-nonce placeholder in JS bundle",
			mutate: func(m fstest.MapFS) {
				m["assets/app.js"] = &fstest.MapFile{Data: []byte(`const n = "__ANVIL_CSP_NONCE__";`)}
			},
			wantErr: "CSP nonce placeholder",
		},
		{
			name: "http localhost url in asset",
			mutate: func(m fstest.MapFS) {
				m["assets/app.js"] = &fstest.MapFile{Data: []byte(`const api = "http://local` + `host:18468";`)}
			},
			wantErr: "http localhost URL",
		},
		{
			name: "https localhost url in asset",
			mutate: func(m fstest.MapFS) {
				m["assets/app.js"] = &fstest.MapFile{Data: []byte(`const api = "https://local` + `host:8443";`)}
			},
			wantErr: "https localhost URL",
		},
		{
			name: "embedded node_modules entry",
			mutate: func(m fstest.MapFS) {
				m["node_modules/pkg/index.js"] = &fstest.MapFile{Data: []byte(`module.exports = {};`)}
			},
			wantErr: "node_modules",
		},
		{
			name: "embedded sourcemap artifact",
			mutate: func(m fstest.MapFS) {
				m["assets/app.js.map"] = &fstest.MapFile{Data: []byte(`{"version":3}`)}
			},
			wantErr: "dev artifact",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := minimalValidDistFS()
			tc.mutate(m)
			err := validateEmbeddedDist(m)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}
