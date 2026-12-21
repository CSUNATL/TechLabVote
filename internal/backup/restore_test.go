package backup

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/ballot"
	"vote.techlab.csun.edu/votingapp/internal/credential"
	"vote.techlab.csun.edu/votingapp/internal/issue"
	"vote.techlab.csun.edu/votingapp/internal/roles"
	"vote.techlab.csun.edu/votingapp/internal/store"
	"vote.techlab.csun.edu/votingapp/internal/voting"
)

const (
	root  = "root@example.edu"
	alice = "alice@example.edu"
)

// application is the part of the program that keeps data.
type application struct {
	store       *store.Store
	log         *audit.Log
	directory   *roles.Directory
	issues      *issue.Registry
	credentials *credential.Issuer
}

// startApplication loads the data in a directory, as the program does.
func startApplication(t *testing.T, dataDirectory string) application {
	t.Helper()
	dataStore := openStore(t, dataDirectory)
	log, err := audit.Open(dataStore)
	must(t, err)
	var issues *issue.Registry
	activeMembership := func(emailAddress string) roles.Membership { return issues.ActiveMembership(emailAddress) }
	directory, err := roles.OpenDirectory(dataStore, log, root, roles.RootRoleAdmin, activeMembership)
	must(t, err)
	smallKey := func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) }
	credentials := credential.NewIssuer(dataStore, smallKey)
	issues, err = issue.OpenRegistry(dataStore, log, directory, voting.Data{Credentials: credentials, Ballots: ballot.NewBox(dataStore)})
	must(t, err)
	return application{dataStore, log, directory, issues, credentials}
}

// holdVote creates an issue with alice as its voter and opens it.
func (running application) holdVote(t *testing.T) (id string) {
	t.Helper()
	created, err := running.issues.Create(root, "Shall we?", []string{"Yes", "No"})
	must(t, err)
	_, err = running.issues.AddVoters(root, created.ID, []string{alice})
	must(t, err)
	must(t, running.issues.Open(root, created.ID))
	return created.ID
}

// TestRestoredOpenIssueNeverResumes follows a backup made during a vote back into
// service. An earlier, finished issue must return complete, but the open one void.
func TestRestoredOpenIssueNeverResumes(t *testing.T) {
	original := startApplication(t, privateDirectory(t))
	_, err := original.directory.AddUsers(root, []string{alice})
	must(t, err)
	finished := original.holdVote(t)
	for _, step := range []func(actor, id string) error{original.issues.Close, original.issues.Reveal, original.issues.Archive} {
		must(t, step(root, finished))
	}
	open := original.holdVote(t)
	_, err = original.credentials.Issue(open, alice, bytes.Repeat([]byte{1}, 256))
	must(t, err)

	keeper := newTestKeeper(t, original.store)
	must(t, keeper.backUpIfDue())
	archive := filepath.Join(keeper.directory, "votingapp-2026-12-21.tar")
	listing, err := exec.Command("tar", "--list", "--file", archive).Output()
	must(t, err)
	expected := []string{
		"audit/", "audit/audit.jsonl.enc", "issues/", "issues/1/", "issues/1/issue.json.enc",
		"issues/2/", "issues/2/issue.json.enc", "site/", "site/users.json.enc",
	}
	if contents := strings.Fields(string(listing)); !slices.Equal(contents, expected) {
		t.Errorf("the backup contains %v", contents)
	}

	// The same command as in deploy/restore.sh.
	restoredDirectory := privateDirectory(t)
	must(t, exec.Command("tar", "--extract", "--preserve-permissions", "--directory", restoredDirectory, "--file", archive).Run())
	restored := startApplication(t, restoredDirectory)

	if !restored.directory.Identify(alice).SiteUser {
		t.Error("the site users were not restored")
	}
	if found, _ := restored.issues.Find(finished); found.State != issue.StateArchived || len(found.Counts) != 2 {
		t.Errorf("finished issue: %+v", found)
	}
	if found, _ := restored.issues.Find(open); found.State != issue.StateVoid || found.Counts != nil {
		t.Errorf("open issue: %+v", found)
	}
	for name, step := range map[string]func(actor, id string) error{
		"close": restored.issues.Close, "reopen": restored.issues.Reopen, "reveal": restored.issues.Reveal, "archive": restored.issues.Archive,
	} {
		if step(root, open) == nil {
			t.Errorf("%s was possible on the void issue", name)
		}
	}
	entries, err := restored.log.ForIssue(open)
	must(t, err)
	if last := entries[len(entries)-1]; last.Action != audit.ActionVoidIssue || last.Actor != audit.ActorService {
		t.Errorf("last audit entry: %+v", last)
	}
	if again := restored.holdVote(t); again != "3" {
		t.Errorf("the vote was held again as issue %s", again)
	}
	must(t, restored.issues.Delete(root, open))
}
