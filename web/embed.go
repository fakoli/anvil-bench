// Package web embeds the compiled static production frontend (web/dist/)
// so anvil-bench api can serve the Operate shell without a runtime Node dependency.
package web

import (
	"embed"
	"io/fs"
)

// DistFS embeds the static production web bundle rooted at "dist".
//
//go:embed dist
var DistFS embed.FS

// SubDistFS returns an fs.FS rooted inside the embedded dist/ directory.
func SubDistFS() (fs.FS, error) {
	return fs.Sub(DistFS, "dist")
}
