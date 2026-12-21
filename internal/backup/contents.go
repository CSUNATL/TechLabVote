// Package backup writes a copy of the data every night to a local directory, from
// which the operator's own tools take it to another host. deploy/restore.sh puts
// one back.
//
// The running service makes the copy itself, because it alone may use the data
// directory. The files in it are still encrypted; the key is not included.
package backup

import (
	"fmt"
	"regexp"
	"slices"
)

// issueFilePattern matches the store name of any file belonging to one issue and
// captures the last part.
var issueFilePattern = regexp.MustCompile(`^issues/[0-9]+/([a-z-]+\.json)$`)

// votingData are the files that hold an issue's votes. They are never copied, in
// whatever state the issue is (STOR-7): two copies made at different times could
// show which voter cast which ballot, and even a single one says who voted. The
// signing key is among them because, restored without the record of who used it, it
// would let everyone vote a second time.
var votingData = []string{"signing-key.json", "issuance.json", "ballots.json"}

// isBackedUp decides whether a stored file belongs in a backup. A file it does not
// know is an error, so that a kind of file added later can be neither copied nor
// forgotten without a decision.
func isBackedUp(name string) (bool, error) {
	if name == "site/users.json" || name == "audit/audit.jsonl" {
		return true, nil
	}
	if match := issueFilePattern.FindStringSubmatch(name); match != nil {
		if match[1] == "issue.json" {
			return true, nil
		}
		if slices.Contains(votingData, match[1]) {
			return false, nil
		}
	}
	return false, fmt.Errorf("it is not decided whether %s belongs in a backup", name)
}
