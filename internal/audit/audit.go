// Package audit records every administrator and manager action (AUD-1).
//
// Each record contains the hash of the record before it, so changing, removing,
// inserting, or reordering records breaks the chain and is detected. Two things
// are not detected: removing the newest records, or the whole log, since nothing
// later refers to them; and a complete rewrite by someone holding the encryption
// key.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"vote.techlab.csun.edu/votingapp/internal/store"
)

// logName is where the log is kept in the store.
const logName = "audit/audit.jsonl"

// chainedEntry is the stored form of an entry.
type chainedEntry struct {
	// PreviousHash is the hash of the preceding record's exact bytes, or empty
	// for the first record.
	PreviousHash string `json:"previousHash"`
	Entry
}

// Log is the audit log. Its methods may be called concurrently.
type Log struct {
	store *store.Store
	// now supplies the time of new entries; tests replace it.
	now func() time.Time

	// appending protects the fields below and keeps the chain in order.
	appending sync.Mutex
	// lastHash is the hash of the newest record, which the next one must contain.
	lastHash string
	// lastHashKnown is false after a failed append, when it is uncertain whether
	// the record was stored and so what the newest record is.
	lastHashKnown bool
}

// Open verifies the existing log in dataStore and prepares it for appending. A
// log that fails verification is an error, so that tampering or damage is noticed
// when the service starts.
func Open(dataStore *store.Store) (*Log, error) {
	log := &Log{store: dataStore, now: time.Now}
	if err := log.refreshLastHash(); err != nil {
		return nil, err
	}
	return log, nil
}

// Append durably records an event with the current time.
//
// Call it before carrying out the action, and abandon the action if it fails.
// Then nothing can happen unrecorded; at worst, a crash leaves an entry for an
// action that was not completed.
func (log *Log) Append(event Event) error {
	if err := event.validate(); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}

	log.appending.Lock()
	defer log.appending.Unlock()
	if !log.lastHashKnown {
		if err := log.refreshLastHash(); err != nil {
			return err
		}
	}

	record, err := json.Marshal(chainedEntry{
		PreviousHash: log.lastHash,
		Entry:        Entry{Time: log.now().UTC().Truncate(time.Second), Event: event},
	})
	if err != nil {
		return fmt.Errorf("audit log: encode entry: %w", err)
	}

	if err := log.store.AppendRecord(logName, record); err != nil {
		log.lastHashKnown = false
		return fmt.Errorf("audit log: %w", err)
	}
	log.lastHash = hashRecord(record)
	return nil
}

// All returns every entry, oldest first, after verifying the chain. Only
// administrators may see the result (AUD-3).
func (log *Log) All() ([]Entry, error) {
	entries, _, err := log.readAndVerify()
	return entries, err
}

// ForIssue returns the entries concerning one issue, oldest first, after
// verifying the whole chain. That issue's managers may see the result (AUD-3).
func (log *Log) ForIssue(issueID string) ([]Entry, error) {
	if issueID == "" {
		// Site-wide entries have an empty identifier and would all match.
		return nil, fmt.Errorf("audit log: no issue identifier given")
	}
	entries, err := log.All()
	if err != nil {
		return nil, err
	}

	var issueEntries []Entry
	for _, entry := range entries {
		if entry.IssueID == issueID {
			issueEntries = append(issueEntries, entry)
		}
	}
	return issueEntries, nil
}

// refreshLastHash sets lastHash from the stored log. The caller must hold
// appending, or be the only user of log.
func (log *Log) refreshLastHash() error {
	_, lastHash, err := log.readAndVerify()
	if err != nil {
		return err
	}
	log.lastHash = lastHash
	log.lastHashKnown = true
	return nil
}

// readAndVerify returns all stored entries and the hash of the newest record. It
// fails if any record does not contain the hash of the one before it.
func (log *Log) readAndVerify() (entries []Entry, lastHash string, err error) {
	records, err := log.store.ReadRecords(logName)
	if err != nil {
		return nil, "", fmt.Errorf("audit log: %w", err)
	}

	for index, record := range records {
		stored, err := decodeRecord(record)
		if err != nil {
			return nil, "", fmt.Errorf("audit log: record %d: %w", index+1, err)
		}
		if stored.PreviousHash != lastHash {
			return nil, "", fmt.Errorf("audit log: record %d does not follow the one before it: the log was altered", index+1)
		}
		entries = append(entries, stored.Entry)
		lastHash = hashRecord(record)
	}
	return entries, lastHash, nil
}

// decodeRecord parses a stored record, refusing fields this program does not know
// and therefore could not show to a reader.
func decodeRecord(record []byte) (chainedEntry, error) {
	var stored chainedEntry
	decoder := json.NewDecoder(bytes.NewReader(record))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&stored)
	return stored, err
}

// hashRecord returns the SHA-256 hash of a record's exact stored bytes, in hex.
func hashRecord(record []byte) string {
	hash := sha256.Sum256(record)
	return hex.EncodeToString(hash[:])
}
