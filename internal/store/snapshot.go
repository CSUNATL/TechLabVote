package store

import (
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// SnapshotFile is one stored file, still encrypted.
type SnapshotFile struct {
	// FileName is the path within the data directory. The file can be decrypted
	// only under this name.
	FileName string
	Contents []byte
}

// Snapshot returns the chosen files as they all were at one moment, in
// alphabetical order. It asks include about every stored name, such as
// "site/users.json"; an error from include ends the snapshot. No write can happen
// meanwhile, so the result is what a crash at that moment would have left behind,
// which every user of the store must be able to cope with anyway.
func (store *Store) Snapshot(include func(name string) (bool, error)) ([]SnapshotFile, error) {
	store.changing.Lock()
	defer store.changing.Unlock()

	var files []SnapshotFile
	err := fs.WalkDir(store.root.FS(), ".", func(fileName string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// Anything else, such as the lock file, was not written by this package.
		if entry.IsDir() || path.Ext(fileName) != encryptedSuffix {
			return nil
		}
		included, err := include(strings.TrimSuffix(fileName, encryptedSuffix))
		if err != nil || !included {
			return err
		}
		contents, err := store.root.ReadFile(fileName)
		if err != nil {
			return err
		}
		files = append(files, SnapshotFile{FileName: fileName, Contents: contents})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: take snapshot: %w", ErrUnavailable, err)
	}
	return files, nil
}
