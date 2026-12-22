package version

import (
	"runtime/debug"
	"testing"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func TestIdentifierAndAddress(t *testing.T) {
	published := repositoryURL + "/tree/" + testCommit
	cases := []struct {
		version         Version
		text, sourceURL string
	}{
		{Version{Branch: "main", Commit: testCommit}, "main @ 0123456789ab", published},
		{Version{Commit: testCommit}, "0123456789ab", published},
		{Version{Branch: "main", Commit: testCommit, Modified: true}, "main @ 0123456789ab with unpublished changes", published},
		{Version{Branch: "main"}, "unpublished development version", repositoryURL},
	}
	for _, testCase := range cases {
		if text := testCase.version.String(); text != testCase.text {
			t.Errorf("%+v is shown as %q, expected %q", testCase.version, text, testCase.text)
		}
		if address := testCase.version.SourceURL(); address != testCase.sourceURL {
			t.Errorf("%+v links to %q, expected %q", testCase.version, address, testCase.sourceURL)
		}
	}
}

func TestFileURL(t *testing.T) {
	if address := (Version{Commit: testCommit}).FileURL("A.md"); address != repositoryURL+"/blob/"+testCommit+"/A.md" {
		t.Errorf("known commit: %q", address)
	}
	if address := (Version{}).FileURL("A.md"); address != repositoryURL+"/blob/main/A.md" {
		t.Errorf("unknown commit: %q", address)
	}
}

func TestVersionIsReadFromBuildSettings(t *testing.T) {
	version := fromSettings("main", []debug.BuildSetting{
		{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: testCommit}, {Key: "vcs.modified", Value: "true"},
	})
	if expected := (Version{Branch: "main", Commit: testCommit, Modified: true}); version != expected {
		t.Errorf("version = %+v, expected %+v", version, expected)
	}
}
