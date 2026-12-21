// Package credential gives each voter of an issue one anonymous credential: the
// server's blind signature over a ballot access key that only the voter's browser knows.
//
// This is the side of voting that knows who people are. It must never handle a
// ballot, and must share nothing with the code that does. What it stores tells who
// asked for a credential, which in practice means who voted, but never how. No part
// of the application may display, log, or audit that (ANON-3, AUD-2).
package credential

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"sync"

	"vote.techlab.csun.edu/votingapp/internal/blind"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

var (
	// ErrAlreadyIssued means that the voter's one credential was issued for another
	// ballot access key, held in another browser or lost. A second would allow two votes.
	ErrAlreadyIssued = errors.New("you started voting on this issue in another browser; restore your ballot access key file here to see or change your vote, or submit again from that browser if voting was interrupted")
	// ErrMalformedRequest means that the blinded value cannot be signed.
	ErrMalformedRequest = errors.New("the blinded ballot access key is malformed")
	// ErrNoKey means that the issue has no signing key: it was never opened, or it
	// is archived.
	ErrNoKey = errors.New("the issue has no signing key")
)

// issuance records one voter's credential, so that the same request can be answered
// again but a different one refused. Neither value reveals the ballot access key.
type issuance struct {
	BlindedKey     []byte `json:"blindedKey"`
	BlindSignature []byte `json:"blindSignature"`
}

// storedKey is the stored form of an issue's signing key.
type storedKey struct {
	// PrivateKey is in PKCS #8 form.
	PrivateKey []byte `json:"privateKey"`
}

// issueData is what the issuer holds in memory for one issue.
type issueData struct {
	key *rsa.PrivateKey
	// issued is keyed by email address. It changes only after the store has.
	issued map[string]issuance
}

// Issuer issues credentials for all issues. Its methods may be called concurrently.
type Issuer struct {
	store       *store.Store
	generateKey func() (*rsa.PrivateKey, error)

	mutex sync.Mutex
	// loaded holds the issues used since the program started.
	loaded map[string]*issueData
}

// NewIssuer returns an issuer that creates signing keys with generateKey, normally
// blind.GenerateKey.
func NewIssuer(dataStore *store.Store, generateKey func() (*rsa.PrivateKey, error)) *Issuer {
	return &Issuer{store: dataStore, generateKey: generateKey, loaded: make(map[string]*issueData)}
}

func keyName(issueID string) string      { return "issues/" + issueID + "/signing-key.json" }
func issuanceName(issueID string) string { return "issues/" + issueID + "/issuance.json" }

// Prepare makes sure that an issue has a signing key. It must succeed before the
// issue is opened, and can take several seconds. An existing key is kept.
func (issuer *Issuer) Prepare(issueID string) error {
	issuer.mutex.Lock()
	defer issuer.mutex.Unlock()
	if _, err := issuer.load(issueID); !errors.Is(err, ErrNoKey) {
		return err
	}

	key, err := issuer.generateKey()
	if err != nil {
		return fmt.Errorf("generate signing key: %w", err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("encode signing key: %w", err)
	}
	return issuer.store.WriteJSON(keyName(issueID), storedKey{PrivateKey: encoded})
}

// PublicKey returns the key against which an issue's credentials are verified.
func (issuer *Issuer) PublicKey(issueID string) (*rsa.PublicKey, error) {
	issuer.mutex.Lock()
	defer issuer.mutex.Unlock()
	data, err := issuer.load(issueID)
	if err != nil {
		return nil, err
	}
	return &data.key.PublicKey, nil
}

// Issue signs a voter's blinded ballot access key. The caller must have established that
// the person is a voter on the issue and that it is open, and must keep both true
// until Issue returns.
//
// Repeating a request gives the same answer, so a lost response does no harm. The
// record is on disk before the signature is returned: otherwise a crash could let
// the voter obtain a second credential.
func (issuer *Issuer) Issue(issueID, voter string, blindedKey []byte) (blindSignature []byte, err error) {
	issuer.mutex.Lock()
	defer issuer.mutex.Unlock()
	data, err := issuer.load(issueID)
	if err != nil {
		return nil, err
	}
	if earlier, exists := data.issued[voter]; exists {
		if !bytes.Equal(earlier.BlindedKey, blindedKey) {
			return nil, ErrAlreadyIssued
		}
		return earlier.BlindSignature, nil
	}

	blindSignature, err = blind.Sign(data.key, blindedKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedRequest, err)
	}
	changed := maps.Clone(data.issued)
	changed[voter] = issuance{BlindedKey: blindedKey, BlindSignature: blindSignature}
	// Maps are stored in alphabetical order, which hides the order of voting.
	if err := issuer.store.WriteJSON(issuanceName(issueID), changed); err != nil {
		return nil, err
	}
	data.issued = changed
	return blindSignature, nil
}

// HasIssued reports whether a voter has obtained their credential. Only the
// voter is told: it lets the voting page say that a vote was recorded, when the
// browser lacks the ballot access key that alone can change it.
func (issuer *Issuer) HasIssued(issueID, voter string) (bool, error) {
	issuer.mutex.Lock()
	defer issuer.mutex.Unlock()
	data, err := issuer.load(issueID)
	if errors.Is(err, ErrNoKey) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, issued := data.issued[voter]
	return issued, nil
}

// CountIssued returns how many voters obtained a credential. It serves only to
// check a count of ballots, and must not be shown, as it reveals the turnout.
func (issuer *Issuer) CountIssued(issueID string) (int, error) {
	issuer.mutex.Lock()
	defer issuer.mutex.Unlock()
	data, err := issuer.load(issueID)
	if errors.Is(err, ErrNoKey) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return len(data.issued), nil
}

// HasKey reports whether an issue has a signing key.
func (issuer *Issuer) HasKey(issueID string) (bool, error) {
	_, err := issuer.PublicKey(issueID)
	if errors.Is(err, ErrNoKey) {
		return false, nil
	}
	return err == nil, err
}

// HasRecord reports whether a record of issued credentials is stored, also if the
// signing key is missing.
func (issuer *Issuer) HasRecord(issueID string) (bool, error) {
	var issued map[string]issuance
	err := issuer.store.ReadJSON(issuanceName(issueID), &issued)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Discard deletes an issue's signing key and the record of who obtained a
// credential (STOR-4). It is meant for archived issues and may be repeated.
func (issuer *Issuer) Discard(issueID string) error {
	issuer.mutex.Lock()
	defer issuer.mutex.Unlock()
	delete(issuer.loaded, issueID)
	return errors.Join(issuer.store.Delete(keyName(issueID)), issuer.store.Delete(issuanceName(issueID)))
}

// load returns an issue's data, reading it from the store on first use. It returns
// ErrNoKey if the issue has no signing key. The caller must hold the mutex.
func (issuer *Issuer) load(issueID string) (*issueData, error) {
	if data, loaded := issuer.loaded[issueID]; loaded {
		return data, nil
	}

	var stored storedKey
	err := issuer.store.ReadJSON(keyName(issueID), &stored)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoKey
	}
	if err != nil {
		return nil, err
	}
	key, err := parseKey(stored.PrivateKey)
	if err != nil {
		return nil, err
	}

	issued := make(map[string]issuance)
	err = issuer.store.ReadJSON(issuanceName(issueID), &issued)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	data := &issueData{key: key, issued: issued}
	issuer.loaded[issueID] = data
	return data, nil
}

// parseKey decodes a stored signing key.
func parseKey(encoded []byte) (*rsa.PrivateKey, error) {
	parsed, err := x509.ParsePKCS8PrivateKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode signing key: %w", err)
	}
	key, isRSA := parsed.(*rsa.PrivateKey)
	if !isRSA {
		return nil, errors.New("decode signing key: not an RSA key")
	}
	return key, nil
}
