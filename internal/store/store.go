// Package store keeps the application's data as encrypted files: JSON values that
// are replaced whole, and logs that only grow.
//
// A completed write survives a crash or power loss, and an interrupted write
// leaves the previous version intact, so voting can resume after a restart.
//
// What encryption does not provide: replacing a file with an older version of
// itself is not detected, and overwritten or deleted versions may remain
// readable on the disk to someone who also has the key. The effect on anonymity
// is described in ARCHITECTURE.md section 2.1.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sync"
	"syscall"
)

const (
	// lockFileName is the file whose lock marks the directory as in use.
	lockFileName = "lock"
	// encryptedSuffix is added to every logical name to form its file name.
	encryptedSuffix = ".enc"
	// valueExtension ends the name of a value that is replaced whole.
	valueExtension = ".json"
	// logExtension ends the name of an append-only log.
	logExtension = ".jsonl"
	// temporarySuffix marks a file that is still being written.
	temporarySuffix = ".tmp"

	ownerOnlyFile      = 0o600
	ownerOnlyDirectory = 0o700
	// permissionsBeyondOwner selects the mode bits granting access to others.
	permissionsBeyondOwner = 0o077
)

// ErrNotFound is returned by ReadJSON when nothing is stored under a name.
var ErrNotFound = errors.New("not found in store")

// ErrUnavailable is wrapped by every failure to read or write the disk. It tells
// such failures, which concern the operator, from refusals that concern the user.
var ErrUnavailable = errors.New("storage failure")

// namePattern matches logical names such as "issues/1f3a/issue.json". Every part
// starts with a letter or digit, which excludes "..", hidden files, and absolute
// paths; the ending keeps names apart from the lock and temporary files, and
// values (.json) apart from logs (.jsonl).
var namePattern = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_-]*/)*[A-Za-z0-9][A-Za-z0-9_-]*(\.jsonl?)$`)

// Store is an open data directory. Its methods may be called concurrently. A
// caller that reads a value, changes it, and writes it back must do its own
// locking around the whole sequence.
type Store struct {
	// root confines every file operation to the data directory, even through
	// symbolic links.
	root   *os.Root
	cipher fileCipher
	// lockFile holds the single-instance lock for as long as it stays open.
	lockFile *os.File
	// changing serialises writes, appends, and deletions.
	changing sync.Mutex
}

// Open prepares the existing directory for use and locks it against a second
// instance. The directory must be accessible only by its owner. The key must be
// 32 bytes. The caller must Close the store.
func Open(directory string, encryptionKey []byte) (*Store, error) {
	cipher, err := newFileCipher(encryptionKey)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open data directory: %w", err)
	}

	lockFile, err := claimDirectory(root)
	if err != nil {
		root.Close()
		return nil, fmt.Errorf("data directory %s: %w", directory, err)
	}
	return &Store{root: root, cipher: cipher, lockFile: lockFile}, nil
}

// Close releases the lock and the directory. The store is unusable afterwards.
func (store *Store) Close() error {
	store.changing.Lock()
	defer store.changing.Unlock()
	return errors.Join(store.root.Close(), store.lockFile.Close())
}

// WriteJSON stores value under name, replacing any earlier value. When it
// returns nil the value is on disk. If it returns an error, either the old or
// the new value is stored, never a mixture.
func (store *Store) WriteJSON(name string, value any) error {
	if err := validateName(name, valueExtension); err != nil {
		return err
	}
	plaintext, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}

	store.changing.Lock()
	defer store.changing.Unlock()
	if err := replaceFile(store.root, name+encryptedSuffix, store.cipher.encrypt(name, plaintext)); err != nil {
		return fmt.Errorf("%w: write %s: %w", ErrUnavailable, name, err)
	}
	return nil
}

// ReadJSON decodes the value stored under name into destination, a pointer. It
// returns ErrNotFound if there is none. Fields unknown to destination are an
// error: an older program would otherwise drop them at its next write.
func (store *Store) ReadJSON(name string, destination any) error {
	if err := validateName(name, valueExtension); err != nil {
		return err
	}

	ciphertext, err := store.root.ReadFile(name + encryptedSuffix)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("%w: read %s: %w", ErrUnavailable, name, err)
	}

	plaintext, err := store.cipher.decrypt(name, ciphertext)
	if err != nil {
		return fmt.Errorf("%w: read %s: %w", ErrUnavailable, name, err)
	}

	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("decode %s: %w", name, err)
	}
	return nil
}

// Delete removes the value stored under name. Deleting an absent value succeeds,
// so that an archive interrupted by a crash can simply be repeated. The old
// contents may still be recoverable from the disk.
func (store *Store) Delete(name string) error {
	if err := validateName(name, valueExtension); err != nil {
		return err
	}

	store.changing.Lock()
	defer store.changing.Unlock()
	fileName := name + encryptedSuffix

	// An interrupted write may have left a temporary copy of the same data.
	for _, target := range []string{fileName + temporarySuffix, fileName} {
		if err := store.root.Remove(target); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: delete %s: %w", ErrUnavailable, name, err)
		}
	}

	err := syncDirectoryAndParents(store.root, path.Dir(fileName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: delete %s: %w", ErrUnavailable, name, err)
	}
	return nil
}

// validateName rejects names that are not simple relative paths with the given
// extension.
func validateName(name, extension string) error {
	if !namePattern.MatchString(name) || path.Ext(name) != extension {
		return fmt.Errorf("invalid store name %q", name)
	}
	return nil
}

// claimDirectory checks that only the owner can access the directory, then takes
// its single-instance lock. The returned file must stay open to keep the lock;
// the kernel releases it if the process dies, so no stale lock can remain.
func claimDirectory(root *os.Root) (*os.File, error) {
	info, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&permissionsBeyondOwner != 0 {
		return nil, fmt.Errorf("has mode %04o; it must be accessible only by its owner (chmod 700)", info.Mode().Perm())
	}

	lockFile, err := root.OpenFile(lockFileName, os.O_CREATE|os.O_RDWR, ownerOnlyFile)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lockFile.Close()
		return nil, fmt.Errorf("already in use by another instance: %w", err)
	}
	return lockFile, nil
}

// replaceFile durably puts contents at fileName. The new version is completed
// under a temporary name and then renamed over the old one, so a reader or a
// crash sees one whole version or the other. A temporary file left by an earlier
// crash is overwritten.
func replaceFile(root *os.Root, fileName string, contents []byte) error {
	directory := path.Dir(fileName)
	if err := root.MkdirAll(directory, ownerOnlyDirectory); err != nil {
		return err
	}

	temporaryName := fileName + temporarySuffix
	if err := writeAndSync(root, temporaryName, contents); err != nil {
		return err
	}
	if err := root.Rename(temporaryName, fileName); err != nil {
		return err
	}
	return syncDirectoryAndParents(root, directory)
}

// writeAndSync writes contents to fileName, truncating it first, and waits for
// them to reach the disk.
func writeAndSync(root *os.Root, fileName string, contents []byte) error {
	file, err := root.OpenFile(fileName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, ownerOnlyFile)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(contents)
	return errors.Join(writeErr, file.Sync(), file.Close())
}

// syncDirectoryAndParents makes renames, deletions, and new directories durable.
// It continues up to the data directory because a newly created directory is
// itself an entry in its parent.
func syncDirectoryAndParents(root *os.Root, directory string) error {
	for {
		if err := syncDirectory(root, directory); err != nil {
			return err
		}
		if directory == "." {
			return nil
		}
		directory = path.Dir(directory)
	}
}

// syncDirectory waits for one directory's entries to reach the disk.
func syncDirectory(root *os.Root, directory string) error {
	handle, err := root.Open(directory)
	if err != nil {
		return err
	}
	return errors.Join(handle.Sync(), handle.Close())
}
