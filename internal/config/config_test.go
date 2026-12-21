package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/roles"
)

const testClientSecret = "test-client-secret"

// testKeyBytes is a recognisable 32-byte encryption key.
var testKeyBytes = strings.Repeat("K", encryptionKeyLength)

// validSettings returns a complete ACME configuration for tests to alter.
func validSettings() map[string]string {
	return map[string]string{
		settingPublicHostname:    "vote.example.edu",
		settingOIDCIssuerURL:     "https://sso.example.edu/realms/lab",
		settingOIDCClientID:      "voting",
		settingOIDCClientSecret:  testClientSecret,
		settingRootAdminEmail:    "Root.Admin@Example.edu",
		settingDataDir:           "/var/lib/votingapp",
		settingDataEncryptionKey: base64.StdEncoding.EncodeToString([]byte(testKeyBytes)),
		settingTLSMode:           "acme",
		settingACMEContactEmail:  "ops@example.edu",
	}
}

// settingsWith returns the valid settings with the given ones replaced or added.
func settingsWith(changes map[string]string) map[string]string {
	settings := validSettings()
	maps.Copy(settings, changes)
	return settings
}

// writeEnvFile writes contents to a temporary file with exactly the given mode.
func writeEnvFile(t *testing.T, contents string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	// Set separately because WriteFile's mode is reduced by the umask.
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// formatEnv renders settings in .env syntax.
func formatEnv(settings map[string]string) string {
	var contents strings.Builder
	for name, value := range settings {
		fmt.Fprintf(&contents, "%s=%s\n", name, value)
	}
	return contents.String()
}

func TestLoadReturnsNormalisedConfiguration(t *testing.T) {
	config, err := Load(writeEnvFile(t, formatEnv(validSettings()), 0o600))
	if err != nil {
		t.Fatal(err)
	}

	expected := Config{
		PublicHostname: "vote.example.edu",
		OIDC: OIDCConfig{
			IssuerURL:    "https://sso.example.edu/realms/lab",
			ClientID:     "voting",
			ClientSecret: Secret{testClientSecret},
		},
		RootAdminEmail:    "root.admin@example.edu",
		RootAdminRole:     roles.RootRoleAdmin,
		DataDir:           "/var/lib/votingapp",
		DataEncryptionKey: Secret{testKeyBytes},
		BackupDir:         defaultBackupDir,
		TLS:               TLSConfig{Mode: TLSModeACME, ACMEContactEmail: "ops@example.edu"},
	}
	if config != expected {
		t.Error("loaded configuration differs from the expected one")
	}
}

func TestLoadRefusesFileAccessibleToOthers(t *testing.T) {
	contents := formatEnv(validSettings())
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o644} {
		if _, err := Load(writeEnvFile(t, contents, mode)); err == nil {
			t.Errorf("mode %04o was accepted", mode)
		}
	}
	if _, err := Load(writeEnvFile(t, contents, 0o400)); err != nil {
		t.Errorf("owner-only mode 0400 was refused: %v", err)
	}
}

func TestLoadReportsMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("missing file was accepted")
	}
}

func TestBuildConfigFilesMode(t *testing.T) {
	config, err := buildConfig(settingsWith(map[string]string{
		settingTLSMode:     "files",
		settingTLSCertFile: "/etc/votingapp/cert.pem",
		settingTLSKeyFile:  "/etc/votingapp/key.pem",
	}))
	if err != nil {
		t.Fatal(err)
	}
	// The ACME contact is still in the settings and must be ignored.
	expected := TLSConfig{
		Mode:     TLSModeFiles,
		CertFile: "/etc/votingapp/cert.pem",
		KeyFile:  "/etc/votingapp/key.pem",
	}
	if config.TLS != expected {
		t.Errorf("TLS = %+v, expected %+v", config.TLS, expected)
	}
}

func TestBuildConfigKeepsRootAdminRole(t *testing.T) {
	for _, role := range []roles.RootRole{roles.RootRoleAdmin, roles.RootRoleManager, roles.RootRoleUser} {
		config, err := buildConfig(settingsWith(map[string]string{settingRootAdminRole: string(role)}))
		if err != nil || config.RootAdminRole != role {
			t.Errorf("%s: role %q, error %v", role, config.RootAdminRole, err)
		}
	}
	if _, err := buildConfig(settingsWith(map[string]string{settingRootAdminRole: "voter"})); err == nil {
		t.Error("an unknown role was accepted")
	}
}

func TestBuildConfigKeepsBackupDir(t *testing.T) {
	config, err := buildConfig(settingsWith(map[string]string{settingBackupDir: "/srv/backups"}))
	if err != nil {
		t.Fatal(err)
	}
	if config.BackupDir != "/srv/backups" {
		t.Errorf("BackupDir = %q", config.BackupDir)
	}
	if _, err := buildConfig(settingsWith(map[string]string{settingBackupDir: "backups"})); err == nil {
		t.Error("a relative path was accepted")
	}
}

func TestBuildConfigKeepsACMEDirectoryURL(t *testing.T) {
	const staging = "https://acme-staging-v02.api.letsencrypt.org/directory"
	config, err := buildConfig(settingsWith(map[string]string{settingACMEDirectoryURL: staging}))
	if err != nil {
		t.Fatal(err)
	}
	if config.TLS.ACMEDirectoryURL != staging {
		t.Errorf("ACMEDirectoryURL = %q", config.TLS.ACMEDirectoryURL)
	}
}

// TestBuildConfigRejectsInvalidSettings changes one setting at a time and
// expects an error naming that setting.
func TestBuildConfigRejectsInvalidSettings(t *testing.T) {
	invalidValues := map[string][]string{
		settingPublicHostname: {"", "https://vote.example.edu", "vote.example.edu:443", "localhost", "192.0.2.1", "-a.example.edu"},
		settingOIDCIssuerURL: {"", "http://sso.example.edu", "sso.example.edu", "https://", "https://:443",
			"https://user:pw@sso.example.edu", "https://sso.example.edu?", "https://sso.example.edu#x"},
		settingOIDCClientID:     {""},
		settingOIDCClientSecret: {""},
		settingRootAdminEmail:   {"", "root", "Root <root@example.edu>", "a@example.edu, b@example.edu"},
		settingDataDir:          {"", "data", "./data"},
		settingDataEncryptionKey: {"", "not base64!",
			base64.StdEncoding.EncodeToString([]byte("too short")),
			base64.StdEncoding.EncodeToString([]byte(testKeyBytes + "K"))},
		settingTLSMode:          {"", "ACME", "none"},
		settingACMEContactEmail: {"", "ops"},
		settingACMEDirectoryURL: {"http://acme.example.edu"},
		"PUBLIC_HOSTNAM":        {"vote.example.edu"},
	}

	for name, values := range invalidValues {
		for _, value := range values {
			_, err := buildConfig(settingsWith(map[string]string{name: value}))
			if err == nil {
				t.Errorf("%s=%q was accepted", name, value)
			} else if !strings.Contains(err.Error(), name) {
				t.Errorf("%s=%q: error does not name the setting: %v", name, value, err)
			}
		}
	}
}

func TestBuildConfigFilesModeRequiresAbsolutePaths(t *testing.T) {
	_, err := buildConfig(settingsWith(map[string]string{
		settingTLSMode:    "files",
		settingTLSKeyFile: "key.pem",
	}))
	if err == nil {
		t.Fatal("missing certificate and relative key path were accepted")
	}
	for _, name := range []string{settingTLSCertFile, settingTLSKeyFile} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
}

func TestBuildConfigReportsAllProblemsTogether(t *testing.T) {
	_, err := buildConfig(map[string]string{})
	if err == nil {
		t.Fatal("empty settings were accepted")
	}
	// ACME_CONTACT_EMAIL is absent from the list: it is demanded only once
	// TLS_MODE is known.
	for _, name := range []string{
		settingPublicHostname, settingOIDCIssuerURL, settingOIDCClientID, settingOIDCClientSecret,
		settingRootAdminEmail, settingDataDir, settingDataEncryptionKey, settingTLSMode,
	} {
		if !strings.Contains(err.Error(), name+" is required") {
			t.Errorf("error does not report missing %s", name)
		}
	}
}

func TestParseEnvAcceptsDocumentedSyntax(t *testing.T) {
	source := "# comment\r\n\n  PLAIN = a=b== \nDOUBLE=\"x # y\"\nSINGLE=' z '\nEMPTY=\n"
	settings, err := parseEnv(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{"PLAIN": "a=b==", "DOUBLE": "x # y", "SINGLE": " z ", "EMPTY": ""}
	if !maps.Equal(settings, expected) {
		t.Errorf("settings = %q, expected %q", settings, expected)
	}
}

// TestParseEnvRejectsMalformedLines also checks that errors locate the line
// without quoting it, since the text may be a misplaced secret.
func TestParseEnvRejectsMalformedLines(t *testing.T) {
	malformedLines := []string{
		"hunter2",
		"hunter2==",
		"export NAME=hunter2",
		`NAME="hunter2`,
		`NAME="hunter2" # comment`,
		`NAME="`,
		"FIRST=hunter2",
	}
	for _, line := range malformedLines {
		_, err := parseEnv(strings.NewReader("FIRST=1\n" + line + "\n"))
		if err == nil {
			t.Errorf("%q was accepted", line)
			continue
		}
		if !strings.Contains(err.Error(), "line 2") {
			t.Errorf("%q: error does not give the line number: %v", line, err)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: error repeats the line contents: %v", line, err)
		}
	}
}

func TestSecretIsNotPrinted(t *testing.T) {
	config, err := buildConfig(validSettings())
	if err != nil {
		t.Fatal(err)
	}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		output := fmt.Sprintf(verb, config.OIDC.ClientSecret)
		if output != redactedText {
			t.Errorf("%s printed %q", verb, output)
		}
	}

	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{string(encoded), fmt.Sprintf("%+v", config)} {
		if strings.Contains(output, testClientSecret) || strings.Contains(output, testKeyBytes) {
			t.Errorf("a secret appears in %s", output)
		}
	}
}

// TestExampleFileMatchesKnownSettings keeps .env.example in step with the code.
func TestExampleFileMatchesKnownSettings(t *testing.T) {
	file, err := os.Open("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	settings, err := parseEnv(file)
	if err != nil {
		t.Fatal(err)
	}
	if problems := unknownSettingProblems(settings); len(problems) > 0 {
		t.Errorf("unknown settings: %v", problems)
	}
	for _, name := range knownSettings {
		if _, present := settings[name]; !present {
			t.Errorf("%s is missing from .env.example", name)
		}
	}
}
