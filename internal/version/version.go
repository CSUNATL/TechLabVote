// Package version identifies the source code from which the running program was
// built, so that people can review that code.
//
// It is the program's own statement. It lets honest operators show what they run,
// but cannot prove it: altered code could claim any version.
package version

import (
	"runtime/debug"
	"strings"
)

// repositoryURL is where the source code is published.
const repositoryURL = "https://github.com/CSUNATL/TechLabVote"

// shortCommitLength is how much of the commit hash is displayed.
const shortCommitLength = 12

// branch is set by deploy/install.sh through the linker. The Go toolchain records
// the commit by itself, but not the branch.
var branch string

// Version names one state of the source code.
type Version struct {
	// Branch is empty if the program was built without the install script.
	Branch string
	// Commit is the full hash, or empty if it was not recorded, as in tests.
	Commit string
	// Modified is true if the code differed from the commit.
	Modified bool
}

// Current returns the version of the running program.
func Current() Version {
	information, available := debug.ReadBuildInfo()
	if !available {
		return Version{Branch: branch}
	}
	return fromSettings(branch, information.Settings)
}

// fromSettings picks the commit out of what the Go toolchain recorded.
func fromSettings(branch string, settings []debug.BuildSetting) Version {
	version := Version{Branch: branch}
	for _, setting := range settings {
		switch setting.Key {
		case "vcs.revision":
			version.Commit = setting.Value
		case "vcs.modified":
			version.Modified = setting.Value == "true"
		}
	}
	return version
}

// String returns the identifier shown to people, such as "main @ 0123456789ab".
func (version Version) String() string {
	if version.Commit == "" {
		return "unpublished development version"
	}
	parts := []string{version.Commit[:min(shortCommitLength, len(version.Commit))]}
	if version.Branch != "" {
		parts = []string{version.Branch, "@", parts[0]}
	}
	if version.Modified {
		parts = append(parts, "with unpublished changes")
	}
	return strings.Join(parts, " ")
}

// FileURL returns the address of one file of exactly this version of the code, or
// of its latest version if the commit is unknown.
func (version Version) FileURL(name string) string {
	revision := version.Commit
	if revision == "" {
		revision = "main"
	}
	return repositoryURL + "/blob/" + revision + "/" + name
}

// SourceURL returns the address of exactly this version of the code, or of the
// repository as a whole if the commit is unknown.
func (version Version) SourceURL() string {
	if version.Commit == "" {
		return repositoryURL
	}
	return repositoryURL + "/tree/" + version.Commit
}
