// Package assets embeds the pages and styles in the program, so that what is
// served is exactly what was built and nothing is loaded from elsewhere.
package assets

import "embed"

// Files holds templates/ and static/.
//
//go:embed templates static
var Files embed.FS
