package config

import (
	"fmt"
	"io"
)

// redactedText replaces a secret wherever one would otherwise be printed.
const redactedText = "[redacted]"

// Secret holds a sensitive value and keeps it out of logs. Formatting it with
// any fmt verb prints a placeholder, and encoding it as JSON yields an empty
// object, so the value is reachable only through an explicit call to Reveal.
type Secret struct {
	value string
}

// Reveal returns the sensitive value. Callers must not log or store the result.
func (secret Secret) Reveal() string {
	return secret.value
}

// Format implements fmt.Formatter. It is used rather than String because String
// is bypassed by verbs such as %d and %#v, which would expose the value.
func (secret Secret) Format(state fmt.State, _ rune) {
	io.WriteString(state, redactedText)
}
