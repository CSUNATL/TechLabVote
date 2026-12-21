package backup

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vote.techlab.csun.edu/votingapp/internal/store"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// privateDirectory returns an empty directory that only its owner can access.
func privateDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	must(t, os.Chmod(directory, 0o700))
	return directory
}

func openStore(t *testing.T, directory string) *store.Store {
	t.Helper()
	dataStore, err := store.Open(directory, bytes.Repeat([]byte{1}, 32))
	must(t, err)
	t.Cleanup(func() { dataStore.Close() })
	return dataStore
}

// testKeeper is a keeper whose clock the test moves.
type testKeeper struct {
	*Keeper
	clock time.Time
	log   *bytes.Buffer
}

func newTestKeeper(t *testing.T, dataStore *store.Store) *testKeeper {
	t.Helper()
	keeper := &testKeeper{clock: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC), log: &bytes.Buffer{}}
	keeper.Keeper = NewKeeper(dataStore, privateDirectory(t), slog.New(slog.NewTextHandler(keeper.log, nil)))
	keeper.now = func() time.Time { return keeper.clock }
	return keeper
}

// names returns the names of all files in the backup directory.
func (keeper *testKeeper) names(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(keeper.directory)
	must(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestLatestDueDay(t *testing.T) {
	cases := map[string]string{
		"2026-12-21T09:59:59Z":      "2026-12-20",
		"2026-12-21T10:00:00Z":      "2026-12-21",
		"2026-12-22T00:30:00Z":      "2026-12-21",
		"2027-01-01T03:00:00-08:00": "2027-01-01",
	}
	for moment, expected := range cases {
		now, err := time.Parse(time.RFC3339, moment)
		must(t, err)
		if day := latestDueDay(now).Format(time.DateOnly); day != expected {
			t.Errorf("%s: %s, expected %s", moment, day, expected)
		}
	}
}

func TestOneBackupPerDayAndOldOnesAreDeleted(t *testing.T) {
	dataStore := openStore(t, privateDirectory(t))
	must(t, dataStore.WriteJSON("site/users.json", "first"))
	keeper := newTestKeeper(t, dataStore)
	must(t, os.WriteFile(filepath.Join(keeper.directory, "notes.txt"), nil, 0o600))

	must(t, keeper.backUpIfDue())
	first, err := os.ReadFile(filepath.Join(keeper.directory, "votingapp-2026-12-21.tar"))
	must(t, err)
	must(t, dataStore.WriteJSON("site/users.json", "second"))
	must(t, keeper.backUpIfDue())
	again, err := os.ReadFile(filepath.Join(keeper.directory, "votingapp-2026-12-21.tar"))
	must(t, err)
	if !bytes.Equal(first, again) {
		t.Error("a backup that existed was replaced")
	}

	for range daysKept {
		keeper.clock = keeper.clock.AddDate(0, 0, 1)
		must(t, keeper.backUpIfDue())
	}
	names := keeper.names(t)
	if len(names) != daysKept+1 || names[0] != "notes.txt" || names[1] != "votingapp-2026-12-22.tar" {
		t.Errorf("kept %v", names)
	}
	info, err := os.Stat(filepath.Join(keeper.directory, names[1]))
	must(t, err)
	if info.Mode().Perm() != ownerOnlyFile {
		t.Errorf("mode %v", info.Mode())
	}
}

// TestFailedBackupKeepsOldOnes uses a stored file for which nobody has decided
// whether it may be copied.
func TestFailedBackupKeepsOldOnes(t *testing.T) {
	dataStore := openStore(t, privateDirectory(t))
	keeper := newTestKeeper(t, dataStore)
	must(t, keeper.backUpIfDue())
	must(t, dataStore.WriteJSON("issues/1/unknown.json", 1))
	keeper.clock = keeper.clock.AddDate(0, 1, 0)

	ended, end := context.WithCancel(context.Background())
	end()
	keeper.Run(ended) // Makes one attempt before it notices that it should end.
	if names := keeper.names(t); !slices.Equal(names, []string{"votingapp-2026-12-21.tar"}) {
		t.Errorf("backups: %v", names)
	}
	if !strings.Contains(keeper.log.String(), "backup failed") || !strings.Contains(keeper.log.String(), "issues/1/unknown.json") {
		t.Errorf("log: %s", keeper.log)
	}
}

func TestVotingDataIsNeverBackedUp(t *testing.T) {
	expected := map[string]bool{
		"site/users.json": true, "audit/audit.jsonl": true, "issues/12/issue.json": true,
		"issues/12/signing-key.json": false, "issues/12/issuance.json": false, "issues/12/ballots.json": false,
	}
	for name, wanted := range expected {
		if included, err := isBackedUp(name); err != nil || included != wanted {
			t.Errorf("%s: included %t, error %v", name, included, err)
		}
	}
	for _, name := range []string{"site/other.json", "issues/12/other.json", "issues/x/issue.json", "issue.json"} {
		if included, err := isBackedUp(name); err == nil || included {
			t.Errorf("%s: included %t, error %v", name, included, err)
		}
	}
}
