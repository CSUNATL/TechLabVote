package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// encryptionKeyLength is the key size of AES-256, in bytes.
	encryptionKeyLength = 32
	// maximumHostnameLength is the DNS limit, in characters.
	maximumHostnameLength = 253
)

// hostnamePattern matches a lower-case, fully qualified DNS name: two or more
// labels of letters, digits, and inner hyphens. Requiring a letter first in the
// last label excludes IP addresses, for which no certificate could be issued.
var hostnamePattern = regexp.MustCompile(
	`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// valueParser checks one raw setting value and returns its normalised form. Its
// errors must not quote the value, which may be secret.
type valueParser func(rawValue string) (string, error)

// settingReader looks up settings and collects every problem it meets, so that
// an operator can correct them all in one pass.
type settingReader struct {
	settings map[string]string
	problems []error
}

// required returns the parsed value of a setting that must be present. On
// failure it records the problem and returns "". An empty value counts as
// missing, as in an unfilled copy of .env.example.
func (reader *settingReader) required(name string, parse valueParser) string {
	if reader.settings[name] == "" {
		reader.problems = append(reader.problems, fmt.Errorf("%s is required", name))
		return ""
	}
	return reader.optional(name, parse)
}

// optional returns the parsed value of a setting, or "" if it is absent or
// empty. An invalid value is recorded as a problem.
func (reader *settingReader) optional(name string, parse valueParser) string {
	rawValue := reader.settings[name]
	if rawValue == "" {
		return ""
	}

	value, err := parse(rawValue)
	if err != nil {
		reader.problems = append(reader.problems, fmt.Errorf("%s %w", name, err))
		return ""
	}
	return value
}

// acceptAnyText is the parser for opaque values issued by another system, such
// as a client secret, whose format this application does not define.
func acceptAnyText(rawValue string) (string, error) {
	return rawValue, nil
}

// parseHostname accepts a bare DNS name, without scheme, port, or path, and
// returns it in lower case.
func parseHostname(rawValue string) (string, error) {
	hostname := strings.ToLower(rawValue)
	if len(hostname) > maximumHostnameLength || !hostnamePattern.MatchString(hostname) {
		return "", errors.New("must be a fully qualified host name without scheme, port, or path")
	}
	return hostname, nil
}

// parseEmail accepts a bare email address and returns it in lower case, because
// identities are compared case-insensitively (AUTH-3).
func parseEmail(rawValue string) (string, error) {
	address, err := mail.ParseAddress(rawValue)
	// ParseAddress also accepts "Name <user@host>"; only the bare form is wanted.
	if err != nil || address.Address != rawValue {
		return "", errors.New("must be a plain email address")
	}
	return strings.ToLower(rawValue), nil
}

// parseHTTPSURL accepts an absolute https URL and returns it unchanged. Embedded
// credentials, queries, and fragments are refused; none belongs in an OIDC
// issuer or ACME directory address.
func parseHTTPSURL(rawValue string) (string, error) {
	parsed, err := url.Parse(rawValue)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
		return "", errors.New("must be an absolute https:// URL")
	}
	if parsed.User != nil || strings.ContainsAny(rawValue, "?#") {
		return "", errors.New("must not contain credentials, a query, or a fragment")
	}
	return rawValue, nil
}

// parseAbsolutePath refuses relative paths, whose meaning would depend on the
// directory the service was started from. It does not check that the path exists.
func parseAbsolutePath(rawValue string) (string, error) {
	if !filepath.IsAbs(rawValue) {
		return "", errors.New("must be an absolute path")
	}
	return filepath.Clean(rawValue), nil
}

// parseEncryptionKey decodes the base64 key and returns its raw bytes.
func parseEncryptionKey(rawValue string) (string, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(rawValue)
	if err != nil || len(key) != encryptionKeyLength {
		return "", fmt.Errorf("must be %d bytes in base64 (generate with: openssl rand -base64 %d)",
			encryptionKeyLength, encryptionKeyLength)
	}
	return string(key), nil
}

// parseTLSMode accepts the name of a supported TLSMode.
func parseTLSMode(rawValue string) (string, error) {
	switch TLSMode(rawValue) {
	case TLSModeACME, TLSModeFiles:
		return rawValue, nil
	default:
		return "", fmt.Errorf("must be %q or %q", TLSModeACME, TLSModeFiles)
	}
}
