// Package config loads and validates the application's settings from its .env
// file.
//
// Settings are read directly from the file and never placed in the process
// environment, where child processes and diagnostic tools could see the secrets.
// Validation is strict and happens once, at startup, so that a mistake stops the
// service instead of surfacing during a vote.
package config

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"vote.techlab.csun.edu/votingapp/internal/email"
	"vote.techlab.csun.edu/votingapp/internal/roles"
)

// Names of the settings accepted in the .env file.
const (
	settingPublicHostname    = "PUBLIC_HOSTNAME"
	settingOIDCIssuerURL     = "OIDC_ISSUER_URL"
	settingOIDCClientID      = "OIDC_CLIENT_ID"
	settingOIDCClientSecret  = "OIDC_CLIENT_SECRET"
	settingRootAdminEmail    = "ROOT_ADMIN_EMAIL"
	settingRootAdminRole     = "ROOT_ADMIN_EMAIL_ROLE"
	settingDataDir           = "DATA_DIR"
	settingDataEncryptionKey = "DATA_ENCRYPTION_KEY"
	settingBackupDir         = "BACKUP_DIR"
	settingTLSMode           = "TLS_MODE"
	settingTLSCertFile       = "TLS_CERT_FILE"
	settingTLSKeyFile        = "TLS_KEY_FILE"
	settingACMEContactEmail  = "ACME_CONTACT_EMAIL"
	settingACMEDirectoryURL  = "ACME_DIRECTORY_URL"
)

// defaultBackupDir is used if no backup directory is set. deploy/install.sh creates
// it, and the service unit makes it writable.
const defaultBackupDir = "/var/backups/votingapp"

// knownSettings lists every accepted name, so that a misspelt one is reported
// rather than silently ignored.
var knownSettings = []string{
	settingPublicHostname,
	settingOIDCIssuerURL,
	settingOIDCClientID,
	settingOIDCClientSecret,
	settingRootAdminEmail,
	settingRootAdminRole,
	settingDataDir,
	settingDataEncryptionKey,
	settingBackupDir,
	settingTLSMode,
	settingTLSCertFile,
	settingTLSKeyFile,
	settingACMEContactEmail,
	settingACMEDirectoryURL,
}

// TLSMode selects where the server's certificate comes from.
type TLSMode string

const (
	// TLSModeACME obtains and renews certificates from Let's Encrypt.
	TLSModeACME TLSMode = "acme"
	// TLSModeFiles uses certificate files supplied by the operator.
	TLSModeFiles TLSMode = "files"
)

// Config is the complete, validated configuration of the application.
type Config struct {
	// PublicHostname is the lower-case name at which browsers reach the service.
	PublicHostname string
	OIDC           OIDCConfig
	// RootAdminEmail is lower-cased. This person is always an administrator.
	RootAdminEmail string
	// RootAdminRole limits what the root administrator may see and do.
	RootAdminRole roles.RootRole
	// DataDir is an absolute path. Its existence is not checked here.
	DataDir string
	// DataEncryptionKey reveals exactly 32 raw bytes, already base64-decoded.
	DataEncryptionKey Secret
	// BackupDir is an absolute path. Its existence is not checked here.
	BackupDir string
	TLS       TLSConfig
}

// OIDCConfig describes the Keycloak client used for login.
type OIDCConfig struct {
	// IssuerURL is kept exactly as written, because OIDC compares it literally
	// with the issuer named in every ID token.
	IssuerURL    string
	ClientID     string
	ClientSecret Secret
}

// TLSConfig describes the certificate source. Only the fields belonging to Mode
// are filled in; settings for the other mode are ignored, so an operator can
// switch modes without deleting them.
type TLSConfig struct {
	Mode TLSMode

	// CertFile and KeyFile are absolute paths, set for TLSModeFiles.
	CertFile string
	KeyFile  string

	// ACMEContactEmail is set for TLSModeACME.
	ACMEContactEmail string
	// ACMEDirectoryURL is optional for TLSModeACME. Empty means production
	// Let's Encrypt.
	ACMEDirectoryURL string
}

// Load reads the .env file at path and returns the validated configuration. If
// settings are missing or invalid, the error describes all of them at once.
// Errors never contain setting values.
func Load(path string) (Config, error) {
	settings, err := readEnvFile(path)
	if err != nil {
		return Config{}, err
	}

	config, err := buildConfig(settings)
	if err != nil {
		return Config{}, fmt.Errorf("configuration file %s:\n%w", path, err)
	}
	return config, nil
}

// buildConfig converts raw settings into a Config, or reports every problem
// found in them.
func buildConfig(settings map[string]string) (Config, error) {
	reader := &settingReader{settings: settings}

	config := Config{
		PublicHostname:    reader.required(settingPublicHostname, parseHostname),
		OIDC:              buildOIDCConfig(reader),
		RootAdminEmail:    reader.required(settingRootAdminEmail, email.Normalize),
		RootAdminRole:     roles.RootRole(cmp.Or(reader.optional(settingRootAdminRole, parseRootRole), string(roles.RootRoleAdmin))),
		DataDir:           reader.required(settingDataDir, parseAbsolutePath),
		DataEncryptionKey: Secret{reader.required(settingDataEncryptionKey, parseEncryptionKey)},
		BackupDir:         cmp.Or(reader.optional(settingBackupDir, parseAbsolutePath), defaultBackupDir),
		TLS:               buildTLSConfig(reader),
	}

	problems := append(unknownSettingProblems(settings), reader.problems...)
	if len(problems) > 0 {
		return Config{}, errors.Join(problems...)
	}
	return config, nil
}

// buildOIDCConfig reads the Keycloak settings, recording problems in reader.
func buildOIDCConfig(reader *settingReader) OIDCConfig {
	return OIDCConfig{
		IssuerURL:    reader.required(settingOIDCIssuerURL, parseHTTPSURL),
		ClientID:     reader.required(settingOIDCClientID, acceptAnyText),
		ClientSecret: Secret{reader.required(settingOIDCClientSecret, acceptAnyText)},
	}
}

// buildTLSConfig reads the settings of the selected TLS mode only, recording
// problems in reader.
func buildTLSConfig(reader *settingReader) TLSConfig {
	mode := TLSMode(reader.required(settingTLSMode, parseTLSMode))

	switch mode {
	case TLSModeACME:
		return TLSConfig{
			Mode:             mode,
			ACMEContactEmail: reader.required(settingACMEContactEmail, email.Normalize),
			ACMEDirectoryURL: reader.optional(settingACMEDirectoryURL, parseHTTPSURL),
		}
	case TLSModeFiles:
		return TLSConfig{
			Mode:     mode,
			CertFile: reader.required(settingTLSCertFile, parseAbsolutePath),
			KeyFile:  reader.required(settingTLSKeyFile, parseAbsolutePath),
		}
	default:
		// The mode was missing or invalid, which reader has already recorded.
		return TLSConfig{}
	}
}

// unknownSettingProblems reports each setting whose name is not recognised, in
// alphabetical order so that the message is the same on every run.
func unknownSettingProblems(settings map[string]string) []error {
	var unknownNames []string
	for name := range settings {
		if !slices.Contains(knownSettings, name) {
			unknownNames = append(unknownNames, name)
		}
	}
	slices.Sort(unknownNames)

	var problems []error
	for _, name := range unknownNames {
		problems = append(problems, fmt.Errorf("%s is not a recognised setting", name))
	}
	return problems
}
