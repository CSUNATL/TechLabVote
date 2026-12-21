// Package ballot accepts, replaces, and counts anonymous ballots.
//
// This is the side of voting that must never learn who people are. It must not
// import the packages that deal with identity, and nothing it stores or returns
// may say when a ballot arrived or in which order (ANON-14).
package ballot

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"sync"

	"vote.techlab.csun.edu/votingapp/internal/blind"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

// signatureLength is the size of a ballot signature: two numbers of 32 bytes, the
// form in which browsers produce it.
const signatureLength = 64

// ErrInvalid covers every ballot that is not genuine or not well formed.
var ErrInvalid = errors.New("the ballot is not valid for this issue")

// ErrTooManyChanges refuses a ballot that was changed too often within a minute.
var ErrTooManyChanges = errors.New("this ballot was changed too many times; please wait a minute and try again")

// StaleCounterError means that a ballot does not directly follow the stored
// version. It is returned only for ballots signed by the owner's key. An owner who
// voted from another browser, or restored a key file, learns from it how to
// continue.
type StaleCounterError struct {
	// Stored is the counter of the stored version, or 0 if there is none. The next
	// version must have exactly the following number.
	Stored uint64
}

func (stale StaleCounterError) Error() string {
	return "this ballot does not follow the version already stored"
}

// Submission is a ballot as sent by a voter's browser.
type Submission struct {
	// BallotKey is the public half of the voter's P-256 ballot access key, in PKIX form.
	BallotKey []byte `json:"ballotKey"`
	// Credential is the issue's signature over BallotKey. It shows that the ballot
	// belongs to some voter on the issue, without showing to whom.
	Credential []byte `json:"credential"`
	// Option is the position of the chosen option, counting from 1.
	Option int `json:"option"`
	// Counter is 1 for the first version and increases by exactly 1 with every
	// change, so that an old ballot cannot be sent again to undo a newer one.
	Counter uint64 `json:"counter"`
	// Signature is the ballot access key's signature over signedText.
	Signature []byte `json:"signature"`
}

// storedBallot is the current version of one ballot.
type storedBallot struct {
	Option  int    `json:"option"`
	Counter uint64 `json:"counter"`
}

// Box holds the ballots of all issues. Its methods may be called concurrently.
type Box struct {
	store *store.Store

	mutex sync.Mutex
	// loaded holds, for each issue used since the program started, the ballots by
	// identifier. It changes only after the store has.
	loaded  map[string]map[string]storedBallot
	limiter *changeLimiter
}

// NewBox returns the ballot box kept in the given store.
func NewBox(dataStore *store.Store) *Box {
	return &Box{store: dataStore, loaded: make(map[string]map[string]storedBallot), limiter: newChangeLimiter()}
}

// ballotsName returns where an issue's ballots are stored. They share one file,
// since separate files would each show when their ballot arrived.
func ballotsName(issueID string) string { return "issues/" + issueID + "/ballots.json" }

// Cast stores a ballot, or replaces the earlier version cast with the same key. The
// new version's counter must directly follow the stored one: a client that could
// skip ahead could choose the highest number there is, after which nobody, not even
// the voter, could change the ballot.
//
// The caller must keep the issue open until Cast returns. The key is the issue's
// public signing key, and optionCount the number of options.
//
// When Cast returns nil the ballot is on disk.
func (box *Box) Cast(issueID string, issueKey *rsa.PublicKey, optionCount int, submission Submission) error {
	// Forgeries are refused here, before any lock is taken or file is read.
	if err := submission.verify(issueID, issueKey, optionCount); err != nil {
		return err
	}

	box.mutex.Lock()
	defer box.mutex.Unlock()
	ballots, err := box.load(issueID)
	if err != nil {
		return err
	}
	identifier := submission.identifier()
	// A ballot that is not stored yet has the counter 0.
	storedCounter := ballots[identifier].Counter
	if submission.Counter != storedCounter+1 {
		return StaleCounterError{Stored: storedCounter}
	}
	if !box.limiter.allow(identifier) {
		return ErrTooManyChanges
	}

	changed := maps.Clone(ballots)
	changed[identifier] = storedBallot{Option: submission.Option, Counter: submission.Counter}
	// Maps are stored in order of identifier, which is random, so the file does not
	// show the order of arrival.
	if err := box.store.WriteJSON(ballotsName(issueID), changed); err != nil {
		return err
	}
	box.loaded[issueID] = changed
	return nil
}

// Count returns the number of ballots for each option, in order of position. The
// caller must make sure that voting is closed, as nobody may see a tally before.
func (box *Box) Count(issueID string, optionCount int) ([]int, error) {
	box.mutex.Lock()
	defer box.mutex.Unlock()
	ballots, err := box.load(issueID)
	if err != nil {
		return nil, err
	}
	counts := make([]int, optionCount)
	for _, ballot := range ballots {
		if ballot.Option < 1 || ballot.Option > optionCount {
			return nil, fmt.Errorf("issue %s: a stored ballot names option %d of %d", issueID, ballot.Option, optionCount)
		}
		counts[ballot.Option-1]++
	}
	return counts, nil
}

// HasBallots reports whether any ballot is stored for an issue.
func (box *Box) HasBallots(issueID string) (bool, error) {
	box.mutex.Lock()
	defer box.mutex.Unlock()
	ballots, err := box.load(issueID)
	return len(ballots) > 0, err
}

// LookupRequest asks for the current version of a ballot. Only the holder of the
// ballot access key can make one, and the answer reveals nothing the holder could
// not already change.
type LookupRequest struct {
	// BallotKey is the public half of the ballot access key, in PKIX form.
	BallotKey []byte `json:"ballotKey"`
	// Challenge is a fresh value from the server, so that a request cannot be
	// replayed later. The caller checks that it is fresh.
	Challenge []byte `json:"challenge"`
	// Signature is the ballot access key's signature over lookupText.
	Signature []byte `json:"signature"`
}

// Found is the current version of a ballot, as a lookup returns it.
type Found struct {
	Option  int    `json:"option"`
	Counter uint64 `json:"counter"`
}

// Lookup returns the current version of the ballot cast with the request's key,
// or found false if none was cast. It returns ErrInvalid unless the key signed
// the request.
func (box *Box) Lookup(issueID string, request LookupRequest) (current Found, found bool, err error) {
	text := lookupText(issueID, request.Challenge)
	if !isSignedBy(request.BallotKey, text, request.Signature) {
		return Found{}, false, ErrInvalid
	}
	box.mutex.Lock()
	defer box.mutex.Unlock()
	ballots, err := box.load(issueID)
	if err != nil {
		return Found{}, false, err
	}
	stored, found := ballots[identifierOf(request.BallotKey)]
	return Found{Option: stored.Option, Counter: stored.Counter}, found, nil
}

// lookupText is what the ballot access key signs to look up its ballot.
// web/static/voting/ballotkey.js must produce the same text. It differs from
// signedText, so that neither signature can stand in for the other.
func lookupText(issueID string, challenge []byte) string {
	return fmt.Sprintf("TechLab Vote ballot lookup, version 1\nissue %s\nchallenge %s",
		issueID, base64.StdEncoding.EncodeToString(challenge))
}

// Discard deletes an issue's ballots (STOR-4). It is meant for archived issues,
// whose counts are kept elsewhere, and may be repeated.
func (box *Box) Discard(issueID string) error {
	box.mutex.Lock()
	defer box.mutex.Unlock()
	delete(box.loaded, issueID)
	return box.store.Delete(ballotsName(issueID))
}

// load returns an issue's ballots, reading them from the store on first use. The
// caller must hold the mutex and must not change the map.
func (box *Box) load(issueID string) (map[string]storedBallot, error) {
	if ballots, loaded := box.loaded[issueID]; loaded {
		return ballots, nil
	}
	ballots := make(map[string]storedBallot)
	err := box.store.ReadJSON(ballotsName(issueID), &ballots)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	box.loaded[issueID] = ballots
	return ballots, nil
}

// verify returns ErrInvalid unless the ballot names an existing option, belongs to
// some voter on the issue, and was signed by that voter's ballot access key.
func (submission Submission) verify(issueID string, issueKey *rsa.PublicKey, optionCount int) error {
	if submission.Option < 1 || submission.Option > optionCount || submission.Counter < 1 {
		return ErrInvalid
	}
	if blind.Verify(issueKey, submission.BallotKey, submission.Credential) != nil {
		return ErrInvalid
	}
	text := signedText(issueID, submission.Option, submission.Counter)
	if !isSignedBy(submission.BallotKey, text, submission.Signature) {
		return ErrInvalid
	}
	return nil
}

// isSignedBy reports whether signature is a ballot access key's signature over
// text. The key must be P-256, in PKIX form.
func isSignedBy(ballotKey []byte, text string, signature []byte) bool {
	parsed, err := x509.ParsePKIXPublicKey(ballotKey)
	if err != nil {
		return false
	}
	key, isECDSA := parsed.(*ecdsa.PublicKey)
	if !isECDSA || key.Curve != elliptic.P256() || len(signature) != signatureLength {
		return false
	}
	digest := sha256.Sum256([]byte(text))
	r := new(big.Int).SetBytes(signature[:signatureLength/2])
	s := new(big.Int).SetBytes(signature[signatureLength/2:])
	return ecdsa.Verify(key, digest[:], r, s)
}

// signedText is what the ballot access key signs. web/static/voting/ballotkey.js must
// produce the same text. It names its purpose and the issue, so that a signature
// cannot be used for anything else.
func signedText(issueID string, option int, counter uint64) string {
	return fmt.Sprintf("TechLab Vote ballot, version 1\nissue %s\noption %d\ncounter %d", issueID, option, counter)
}

// identifier returns the name under which a ballot is stored.
func (submission Submission) identifier() string {
	return identifierOf(submission.BallotKey)
}

// identifierOf returns the name under which the ballot of a key is stored.
func identifierOf(ballotKey []byte) string {
	hash := sha256.Sum256(ballotKey)
	return hex.EncodeToString(hash[:])
}
