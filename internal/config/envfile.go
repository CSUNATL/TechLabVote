package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// permissionsBeyondOwner selects the mode bits that grant access to anyone
// other than the file's owner.
const permissionsBeyondOwner = 0o077

// settingNamePattern is the only accepted form of a setting name. Text that does
// not match may be a misplaced secret, so it is never repeated in an error.
var settingNamePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// readEnvFile returns the settings in the file at path, keyed by name. It
// refuses a file that anyone but its owner can access, because the file holds
// the data encryption key and the client secret.
func readEnvFile(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open configuration: %w", err)
	}
	defer file.Close()

	if err := requireOwnerOnlyFile(file); err != nil {
		return nil, fmt.Errorf("configuration file %s: %w", path, err)
	}

	settings, err := parseEnv(file)
	if err != nil {
		return nil, fmt.Errorf("configuration file %s: %w", path, err)
	}
	return settings, nil
}

// requireOwnerOnlyFile checks the already open file, not its path, so the file
// checked is certain to be the file read.
func requireOwnerOnlyFile(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("is not a regular file")
	}
	if info.Mode().Perm()&permissionsBeyondOwner != 0 {
		return fmt.Errorf("has mode %04o; it must be accessible only by its owner (chmod 600)", info.Mode().Perm())
	}
	return nil
}

// parseEnv reads NAME=value lines, skipping blank lines and lines starting with
// '#'. A repeated name is an error, since either value could be the intended one.
// Errors give line numbers and never line contents, which may be secret.
func parseEnv(source io.Reader) (map[string]string, error) {
	settings := make(map[string]string)
	scanner := bufio.NewScanner(source)

	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		name, value, err := parseSetting(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNumber, err)
		}
		if _, alreadySet := settings[name]; alreadySet {
			return nil, fmt.Errorf("line %d: %s is set more than once", lineNumber, name)
		}
		settings[name] = value
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read settings: %w", err)
	}
	return settings, nil
}

// parseSetting splits one NAME=value line at the first '='. Later '=' characters
// belong to the value, as in base64 padding.
func parseSetting(line string) (name, value string, err error) {
	name, value, hasSeparator := strings.Cut(line, "=")
	name = strings.TrimSpace(name)
	if !hasSeparator || !settingNamePattern.MatchString(name) {
		return "", "", errors.New("expected NAME=value with an upper-case name")
	}

	value, err = removeQuotes(strings.TrimSpace(value))
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", name, err)
	}
	return name, value, nil
}

// removeQuotes strips one pair of matching surrounding quotes, if present. A
// value that opens with a quote but does not close with it is an error, because
// it usually means the value was cut short or followed by a comment.
func removeQuotes(value string) (string, error) {
	if value == "" || (value[0] != '"' && value[0] != '\'') {
		return value, nil
	}
	if len(value) < 2 || value[len(value)-1] != value[0] {
		return "", errors.New("opening quote has no matching closing quote at the end of the value")
	}
	return value[1 : len(value)-1], nil
}
