package backup

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"time"

	"vote.techlab.csun.edu/votingapp/internal/store"
)

const (
	ownerOnlyFile      = 0o600
	ownerOnlyDirectory = 0o700
	// temporarySuffix marks an archive that is not complete.
	temporarySuffix = ".tmp"
)

// packArchive returns a tar archive of the files. Every entry carries the time of
// the backup instead of its own, which would say when the data last changed.
func packArchive(files []store.SnapshotFile, moment time.Time) ([]byte, error) {
	var packed bytes.Buffer
	writer := tar.NewWriter(&packed)
	directories := map[string]bool{".": true}
	for _, file := range files {
		if err := addDirectories(writer, path.Dir(file.FileName), directories, moment); err != nil {
			return nil, err
		}
		header := &tar.Header{
			Typeflag: tar.TypeReg, Name: file.FileName, Size: int64(len(file.Contents)), Mode: ownerOnlyFile, ModTime: moment,
		}
		if err := writer.WriteHeader(header); err != nil {
			return nil, fmt.Errorf("pack %s: %w", file.FileName, err)
		}
		if _, err := writer.Write(file.Contents); err != nil {
			return nil, fmt.Errorf("pack %s: %w", file.FileName, err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish archive: %w", err)
	}
	return packed.Bytes(), nil
}

// addDirectories adds a directory and those above it, unless they are in added.
// They have entries of their own so that they are restored accessible to the owner
// only.
func addDirectories(writer *tar.Writer, directory string, added map[string]bool, moment time.Time) error {
	if added[directory] {
		return nil
	}
	if err := addDirectories(writer, path.Dir(directory), added, moment); err != nil {
		return err
	}
	added[directory] = true
	header := &tar.Header{Typeflag: tar.TypeDir, Name: directory + "/", Mode: ownerOnlyDirectory, ModTime: moment}
	if err := writer.WriteHeader(header); err != nil {
		return fmt.Errorf("pack %s: %w", directory, err)
	}
	return nil
}

// writeArchive durably stores an archive under a name in the directory. A tool that
// copies the directory meanwhile sees either the whole archive or only a file whose
// name ends in temporarySuffix.
func writeArchive(directory *os.Root, name string, contents []byte) error {
	temporaryName := name + temporarySuffix
	file, err := directory.OpenFile(temporaryName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, ownerOnlyFile)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(contents)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := directory.Rename(temporaryName, name); err != nil {
		return err
	}
	handle, err := directory.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(handle.Sync(), handle.Close())
}
