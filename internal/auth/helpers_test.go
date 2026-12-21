package auth

import (
	"os"
	"testing"
)

// writeTestFile creates a file only its owner can access.
func writeTestFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}
