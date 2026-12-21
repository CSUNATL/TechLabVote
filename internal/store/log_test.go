package store

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const testLogName = "audit/audit.jsonl"

func mustAppend(t *testing.T, store *Store, record string) {
	t.Helper()
	if err := store.AppendRecord(testLogName, []byte(record)); err != nil {
		t.Fatal(err)
	}
}

func expectRecords(t *testing.T, store *Store, expected ...string) {
	t.Helper()
	records, err := store.ReadRecords(testLogName)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, record := range records {
		texts = append(texts, string(record))
	}
	if !slices.Equal(texts, expected) {
		t.Errorf("records = %q, expected %q", texts, expected)
	}
}

func TestRecordsKeepOrderAcrossReopening(t *testing.T) {
	directory := newDataDirectory(t)
	first := openStore(t, directory, testKey(1))
	expectRecords(t, first)
	mustAppend(t, first, "one")
	mustAppend(t, first, "two\nlines")
	first.Close()

	second := openStore(t, directory, testKey(1))
	mustAppend(t, second, "three")
	expectRecords(t, second, "one", "two\nlines", "three")
}

func TestLogIsEncryptedAndOwnerOnly(t *testing.T) {
	directory := newDataDirectory(t)
	mustAppend(t, openStore(t, directory, testKey(1)), "recognisable")
	path := filepath.Join(directory, testLogName+encryptedSuffix)
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(contents, []byte("recognisable")) {
		t.Error("the log contains plaintext")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != ownerOnlyFile {
		t.Errorf("the log has mode %04o", info.Mode().Perm())
	}
}

// TestUnfinishedRecordIsDiscarded cuts the last line at every possible length, as
// a crash during an append could, and checks that the log remains usable.
func TestUnfinishedRecordIsDiscarded(t *testing.T) {
	directory := newDataDirectory(t)
	store := openStore(t, directory, testKey(1))
	path := filepath.Join(directory, testLogName+encryptedSuffix)
	mustAppend(t, store, "one")
	firstLine, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	for length := range len(firstLine) {
		if err := os.WriteFile(path, slices.Concat(firstLine, firstLine[:length]), ownerOnlyFile); err != nil {
			t.Fatal(err)
		}
		expectRecords(t, store, "one")
		mustAppend(t, store, "two")
		expectRecords(t, store, "one", "two")
	}
}

func TestReadRecordsDetectsDamage(t *testing.T) {
	directory := newDataDirectory(t)
	store := openStore(t, directory, testKey(1))
	mustAppend(t, store, "one")
	path := filepath.Join(directory, testLogName+encryptedSuffix)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// The final line break is excluded: without it the record counts as unfinished.
	for position := range len(original) - 1 {
		altered := bytes.Clone(original)
		altered[position] ^= 1
		if err := os.WriteFile(path, altered, ownerOnlyFile); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ReadRecords(testLogName); err == nil {
			t.Errorf("alteration at byte %d was accepted", position)
		}
	}
}

func TestLogNamesAreKeptApartFromValueNames(t *testing.T) {
	store := openStore(t, newDataDirectory(t), testKey(1))
	for _, name := range []string{"audit.json", "../audit.jsonl", "lock", ""} {
		if err := store.AppendRecord(name, nil); err == nil {
			t.Errorf("AppendRecord accepted %q", name)
		}
		if _, err := store.ReadRecords(name); err == nil {
			t.Errorf("ReadRecords accepted %q", name)
		}
	}
}
