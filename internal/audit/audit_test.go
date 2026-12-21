package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"vote.techlab.csun.edu/votingapp/internal/store"
)

var testTime = time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)

// openTestLog opens the log in directory with a fixed clock. The returned
// function closes its store, so that a test can open the directory again.
func openTestLog(t *testing.T, directory string) (log *Log, closeStore func()) {
	t.Helper()
	dataStore, err := store.Open(directory, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dataStore.Close() })
	log, err = Open(dataStore)
	if err != nil {
		t.Fatal(err)
	}
	log.now = func() time.Time { return testTime.Add(123 * time.Millisecond) }
	return log, func() { dataStore.Close() }
}

// newDataDirectory returns an empty directory with the permissions store needs.
func newDataDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return directory
}

// issueEvent returns a valid event on the given issue.
func issueEvent(issueID string) Event {
	return Event{Actor: "manager@example.edu", Action: ActionOpenIssue, IssueID: issueID}
}

func mustAppend(t *testing.T, log *Log, event Event) {
	t.Helper()
	if err := log.Append(event); err != nil {
		t.Fatal(err)
	}
}

func TestEntriesSurviveReopening(t *testing.T) {
	directory := newDataDirectory(t)
	addUsers := Event{
		Actor:   "admin@example.edu",
		Action:  ActionAddUsers,
		Targets: []string{"a@example.edu", "b@example.edu"},
		Detail:  "autumn intake",
	}
	first, closeStore := openTestLog(t, directory)
	mustAppend(t, first, addUsers)
	closeStore()

	// Appending after reopening checks that the chain is continued correctly.
	second, _ := openTestLog(t, directory)
	mustAppend(t, second, issueEvent("one"))
	entries, err := second.All()
	if err != nil {
		t.Fatal(err)
	}
	expected := []Entry{{testTime, addUsers}, {testTime, issueEvent("one")}}
	if !reflect.DeepEqual(entries, expected) {
		t.Errorf("entries = %+v, expected %+v", entries, expected)
	}
}

func TestForIssueReturnsOnlyThatIssue(t *testing.T) {
	log, _ := openTestLog(t, newDataDirectory(t))
	mustAppend(t, log, issueEvent("one"))
	mustAppend(t, log, issueEvent("two"))
	mustAppend(t, log, Event{Actor: "admin@example.edu", Action: ActionPromoteAdmin})

	entries, err := log.ForIssue("two")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].IssueID != "two" {
		t.Errorf("entries = %+v", entries)
	}
	if _, err := log.ForIssue(""); err == nil {
		t.Error("an empty issue identifier was accepted")
	}
}

func TestAppendRefusesInvalidEvents(t *testing.T) {
	log, _ := openTestLog(t, newDataDirectory(t))
	invalidEvents := []Event{
		{Action: ActionAddUsers},
		{Actor: "a@example.edu"},
		{Actor: "a@example.edu", Action: "ballot.cast", IssueID: "one"},
		{Actor: "a@example.edu", Action: ActionOpenIssue},
		{Actor: "a@example.edu", Action: ActionAddUsers, IssueID: "one"},
	}
	for _, event := range invalidEvents {
		if err := log.Append(event); err == nil {
			t.Errorf("%+v was accepted", event)
		}
	}
	if entries, err := log.All(); err != nil || len(entries) != 0 {
		t.Errorf("entries = %+v, error %v", entries, err)
	}
}

// TestNoActionConcernsVoting guards AUD-2 against a later addition to the list.
func TestNoActionConcernsVoting(t *testing.T) {
	for action := range actionConcernsIssue {
		for _, forbidden := range []string{"ballot", "credential", "cast", "login"} {
			if strings.Contains(string(action), forbidden) {
				t.Errorf("action %q must not be recorded", action)
			}
		}
	}
}

// TestAlteredChainIsDetected rearranges the stored lines. Each line is still
// validly encrypted, so only the chain can reveal the change.
func TestAlteredChainIsDetected(t *testing.T) {
	directory := newDataDirectory(t)
	log, _ := openTestLog(t, directory)
	for _, issueID := range []string{"one", "two", "three"} {
		mustAppend(t, log, issueEvent(issueID))
	}
	path := filepath.Join(directory, logName+".enc")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := slices.Collect(bytes.Lines(contents))

	alterations := map[string][][]byte{
		"first record removed":  {lines[1], lines[2]},
		"middle record removed": {lines[0], lines[2]},
		"records reordered":     {lines[1], lines[0], lines[2]},
		"record repeated":       {lines[0], lines[1], lines[1], lines[2]},
	}
	for description, altered := range alterations {
		if err := os.WriteFile(path, slices.Concat(altered...), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := log.All(); err == nil {
			t.Errorf("%s: not detected", description)
		}
		if _, err := Open(log.store); err == nil {
			t.Errorf("%s: not detected on opening", description)
		}
	}
}

// TestAppendRecoversAfterFailure makes the log unwritable for one append, then
// checks that the chain is still sound.
func TestAppendRecoversAfterFailure(t *testing.T) {
	directory := newDataDirectory(t)
	log, _ := openTestLog(t, directory)
	mustAppend(t, log, issueEvent("one"))

	path := filepath.Join(directory, logName+".enc")
	if err := os.Rename(path, path+".aside"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := log.Append(issueEvent("two")); err == nil {
		t.Fatal("append to an unusable log succeeded")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".aside", path); err != nil {
		t.Fatal(err)
	}

	mustAppend(t, log, issueEvent("three"))
	if entries, err := log.All(); err != nil || len(entries) != 2 {
		t.Errorf("%d entries, error %v", len(entries), err)
	}
}

func TestConcurrentAppendsKeepChain(t *testing.T) {
	log, _ := openTestLog(t, newDataDirectory(t))
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 5 {
				if err := log.Append(issueEvent("one")); err != nil {
					t.Error(err)
				}
				if _, err := log.All(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	workers.Wait()
	if entries, err := log.All(); err != nil || len(entries) != 40 {
		t.Errorf("%d entries, error %v", len(entries), err)
	}
}
