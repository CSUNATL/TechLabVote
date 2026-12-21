package store

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
)

// A log file holds one record per line. Each record is encrypted separately and
// written in base64, so that appending never rewrites earlier records and a line
// break can only mean the end of a record.

// AppendRecord durably adds one record to the end of the named log, creating the
// log if necessary. If it returns an error the record may or may not have been
// stored; the caller must read the log again before relying on its contents.
func (store *Store) AppendRecord(name string, record []byte) error {
	if err := validateName(name, logExtension); err != nil {
		return err
	}
	line := base64.StdEncoding.AppendEncode(nil, store.cipher.encrypt(name, record))
	line = append(line, '\n')

	store.changing.Lock()
	defer store.changing.Unlock()
	if err := appendLine(store.root, name+encryptedSuffix, line); err != nil {
		return fmt.Errorf("%w: append to %s: %w", ErrUnavailable, name, err)
	}
	return nil
}

// ReadRecords returns every record of the named log, oldest first. A log that
// was never written has no records. An unfinished last line, left by a crash, is
// ignored because AppendRecord never reported it as stored.
//
// Records that were removed, reordered, or repeated are not detected here; the
// caller must link records to each other if that matters.
func (store *Store) ReadRecords(name string) ([][]byte, error) {
	if err := validateName(name, logExtension); err != nil {
		return nil, err
	}

	// Excludes a concurrent append, whose line could otherwise be read in part.
	store.changing.Lock()
	contents, err := store.root.ReadFile(name + encryptedSuffix)
	store.changing.Unlock()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %w", ErrUnavailable, name, err)
	}

	var records [][]byte
	for line := range bytes.Lines(contents[:completeLength(contents)]) {
		record, err := store.decryptLine(name, line)
		if err != nil {
			return nil, fmt.Errorf("%w: read %s, record %d: %w", ErrUnavailable, name, len(records)+1, err)
		}
		records = append(records, record)
	}
	return records, nil
}

// decryptLine returns the record held in one line of the named log.
func (store *Store) decryptLine(name string, line []byte) ([]byte, error) {
	encrypted, err := base64.StdEncoding.Strict().DecodeString(string(bytes.TrimSuffix(line, []byte{'\n'})))
	if err != nil {
		return nil, errors.New("is not valid base64")
	}
	return store.cipher.decrypt(name, encrypted)
}

// appendLine adds one complete line to fileName and waits for it to reach the
// disk, first discarding any unfinished line left by an earlier failure.
func appendLine(root *os.Root, fileName string, line []byte) error {
	directory := path.Dir(fileName)
	if err := root.MkdirAll(directory, ownerOnlyDirectory); err != nil {
		return err
	}
	if err := discardUnfinishedLine(root, fileName); err != nil {
		return fmt.Errorf("repair unfinished last record: %w", err)
	}

	file, err := root.OpenFile(fileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, ownerOnlyFile)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(line)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	return syncDirectoryAndParents(root, directory)
}

// discardUnfinishedLine cuts the file back to its last complete line. Without
// this, the next record would be joined to the fragment and both would be
// unreadable. An absent file needs no repair.
func discardUnfinishedLine(root *os.Root, fileName string) error {
	contents, err := root.ReadFile(fileName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	length := completeLength(contents)
	if length == len(contents) {
		return nil
	}

	file, err := root.OpenFile(fileName, os.O_WRONLY, ownerOnlyFile)
	if err != nil {
		return err
	}
	return errors.Join(file.Truncate(int64(length)), file.Close())
}

// completeLength returns the length of contents up to and including its last
// line break, which is 0 if there is none.
func completeLength(contents []byte) int {
	return bytes.LastIndexByte(contents, '\n') + 1
}
