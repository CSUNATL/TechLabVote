// Package assets embeds the pages and styles in the program, so that what is
// served is exactly what was built and nothing is loaded from elsewhere.
package assets

import (
	"embed"
	"fmt"
	"io/fs"
)

// Files holds templates/ and static/.
//
//go:embed templates static
var Files embed.FS

// CheckComplete returns an error if the files that deploy/build.sh generates are
// missing. Without them the site would work, but nobody could vote.
func CheckComplete() error {
	for _, name := range []string{"static/blind.wasm", "static/wasm_exec.js"} {
		if _, err := fs.Stat(Files, name); err != nil {
			return fmt.Errorf("built without voting support; use deploy/build.sh: %w", err)
		}
	}
	return nil
}
