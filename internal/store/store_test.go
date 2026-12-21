package store

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const testName = "issues/one/issue.json"

// record is a stand-in for the application's stored types.
type record struct {
	Text string
}

// testKey returns a 32-byte key made of one repeated byte.
func testKey(fill byte) []byte {
	return bytes.Repeat([]byte{fill}, encryptionKeyLength)
}

// newDataDirectory returns an empty directory with the required permissions.
func newDataDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, ownerOnlyDirectory); err != nil {
		t.Fatal(err)
	}
	return directory
}

// openStore opens directory and closes it when the test ends.
func openStore(t *testing.T, directory string, key []byte) *Store {
	t.Helper()
	store, err := Open(directory, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func mustWrite(t *testing.T, store *Store, name, text string) {
	t.Helper()
	if err := store.WriteJSON(name, record{text}); err != nil {
		t.Fatal(err)
	}
}

func expectText(t *testing.T, store *Store, name, expected string) {
	t.Helper()
	var stored record
	if err := store.ReadJSON(name, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Text != expected {
		t.Errorf("%s holds %q, expected %q", name, stored.Text, expected)
	}
}

func TestValuesSurviveReopening(t *testing.T) {
	directory := newDataDirectory(t)
	first := openStore(t, directory, testKey(1))
	mustWrite(t, first, testName, "old")
	mustWrite(t, first, testName, "new")
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	expectText(t, openStore(t, directory, testKey(1)), testName, "new")
}

func TestReadReportsMissingValue(t *testing.T) {
	store := openStore(t, newDataDirectory(t), testKey(1))
	if err := store.ReadJSON(testName, &record{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("error = %v, expected ErrNotFound", err)
	}
}

func TestReadRefusesUnknownFields(t *testing.T) {
	store := openStore(t, newDataDirectory(t), testKey(1))
	mustWrite(t, store, testName, "x")
	if err := store.ReadJSON(testName, &struct{ Other string }{}); err == nil {
		t.Error("a field unknown to the destination was ignored")
	}
}

func TestReadDetectsAlteration(t *testing.T) {
	directory := newDataDirectory(t)
	store := openStore(t, directory, testKey(1))
	mustWrite(t, store, testName, "x")
	path := filepath.Join(directory, testName+encryptedSuffix)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	expectRefused := func(description string, contents []byte) {
		if err := os.WriteFile(path, contents, ownerOnlyFile); err != nil {
			t.Fatal(err)
		}
		if err := store.ReadJSON(testName, &record{}); err == nil {
			t.Errorf("%s was accepted", description)
		}
	}
	for position := range original {
		altered := bytes.Clone(original)
		altered[position] ^= 1
		expectRefused(fmt.Sprintf("file altered at byte %d", position), altered)
		expectRefused(fmt.Sprintf("file cut to %d bytes", position), original[:position])
	}
}

func TestReadDetectsSubstitutedFile(t *testing.T) {
	directory := newDataDirectory(t)
	store := openStore(t, directory, testKey(1))
	mustWrite(t, store, "issues/one/issue.json", "one")
	mustWrite(t, store, "issues/two/issue.json", "two")

	err := os.Rename(filepath.Join(directory, "issues/one/issue.json.enc"),
		filepath.Join(directory, "issues/two/issue.json.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ReadJSON("issues/two/issue.json", &record{}); !errors.Is(err, errUndecryptable) {
		t.Errorf("error = %v, expected errUndecryptable", err)
	}
}

func TestReadRefusesWrongKey(t *testing.T) {
	directory := newDataDirectory(t)
	first := openStore(t, directory, testKey(1))
	mustWrite(t, first, testName, "x")
	first.Close()

	second := openStore(t, directory, testKey(2))
	if err := second.ReadJSON(testName, &record{}); !errors.Is(err, errUndecryptable) {
		t.Errorf("error = %v, expected errUndecryptable", err)
	}
}

func TestFilesAreEncryptedAndOwnerOnly(t *testing.T) {
	directory := newDataDirectory(t)
	store := openStore(t, directory, testKey(1))
	mustWrite(t, store, testName, "recognisable")

	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode().Perm()&permissionsBeyondOwner != 0 {
			t.Errorf("%s has mode %04o", path, info.Mode().Perm())
		}
		if strings.HasSuffix(path, temporarySuffix) {
			t.Errorf("temporary file %s was left behind", path)
		}
		if entry.IsDir() {
			return nil
		}
		contents, err := os.ReadFile(path)
		if bytes.Contains(contents, []byte("recognisable")) {
			t.Errorf("%s contains plaintext", path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestInterruptedWriteKeepsOldValue recreates what a crash during a write leaves
// behind: a partial temporary file beside the previous version.
func TestInterruptedWriteKeepsOldValue(t *testing.T) {
	directory := newDataDirectory(t)
	store := openStore(t, directory, testKey(1))
	mustWrite(t, store, testName, "old")

	leftover := filepath.Join(directory, testName+encryptedSuffix+temporarySuffix)
	if err := os.WriteFile(leftover, bytes.Repeat([]byte("partial"), 100), ownerOnlyFile); err != nil {
		t.Fatal(err)
	}
	expectText(t, store, testName, "old")
	mustWrite(t, store, testName, "new")
	expectText(t, store, testName, "new")
}

func TestDeleteRemovesValueAndLeftovers(t *testing.T) {
	directory := newDataDirectory(t)
	store := openStore(t, directory, testKey(1))
	mustWrite(t, store, testName, "x")
	leftover := filepath.Join(directory, testName+encryptedSuffix+temporarySuffix)
	if err := os.WriteFile(leftover, []byte("partial"), ownerOnlyFile); err != nil {
		t.Fatal(err)
	}

	// The second deletion checks that repeating an interrupted archive is safe.
	for range 2 {
		if err := store.Delete(testName); err != nil {
			t.Fatal(err)
		}
	}
	remaining, err := os.ReadDir(filepath.Join(directory, "issues/one"))
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 0 {
		t.Errorf("files remain after deletion: %v", remaining)
	}
	if err := store.Delete("issues/never-created/issue.json"); err != nil {
		t.Errorf("deleting from an absent directory: %v", err)
	}
}

func TestInvalidNamesAreRefused(t *testing.T) {
	store := openStore(t, newDataDirectory(t), testKey(1))
	for _, name := range []string{"", "lock", ".json", "../x.json", "a/../x.json", "/x.json", "a//x.json",
		"./x.json", "x.json.enc", "x.jsonl", "x.json/", "a b.json", "x.json\n"} {
		if err := store.WriteJSON(name, record{}); err == nil {
			t.Errorf("WriteJSON accepted %q", name)
		}
		if err := store.ReadJSON(name, &record{}); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("ReadJSON did not refuse %q", name)
		}
		if err := store.Delete(name); err == nil {
			t.Errorf("Delete accepted %q", name)
		}
	}
}

func TestSymbolicLinkCannotLeaveDirectory(t *testing.T) {
	directory, outside := newDataDirectory(t), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(directory, "issues")); err != nil {
		t.Fatal(err)
	}
	store := openStore(t, directory, testKey(1))
	if err := store.WriteJSON("issues/issue.json", record{"x"}); err == nil {
		t.Error("a write followed a link out of the data directory")
	}
}

func TestOpenRefusesUnsafeConditions(t *testing.T) {
	directory := newDataDirectory(t)
	if _, err := Open(filepath.Join(directory, "absent"), testKey(1)); err == nil {
		t.Error("an absent directory was accepted")
	}
	if _, err := Open(directory, testKey(1)[1:]); err == nil {
		t.Error("a short key was accepted")
	}
	if err := os.Chmod(directory, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(directory, testKey(1)); err == nil {
		t.Error("a directory accessible to the group was accepted")
	}
}

func TestOpenRefusesSecondInstance(t *testing.T) {
	directory := newDataDirectory(t)
	first := openStore(t, directory, testKey(1))
	if _, err := Open(directory, testKey(1)); err == nil {
		t.Fatal("a second instance opened the same directory")
	}
	first.Close()
	openStore(t, directory, testKey(1))
}

func TestConcurrentUse(t *testing.T) {
	store := openStore(t, newDataDirectory(t), testKey(1))
	mustWrite(t, store, testName, "value")

	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 10 {
				if err := store.WriteJSON(testName, record{"value"}); err != nil {
					t.Error(err)
				}
				var stored record
				if err := store.ReadJSON(testName, &stored); err != nil || stored.Text != "value" {
					t.Errorf("read %q, error %v", stored.Text, err)
				}
			}
		})
	}
	workers.Wait()
}
