package ballot

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"vote.techlab.csun.edu/votingapp/internal/blind"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

const optionCount = 3

// issueKey is a small key shared by all tests, as generating keys is slow.
var issueKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
})

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// owner is a voter's browser holding a ballot access key and credential.
type owner struct {
	key        *ecdsa.PrivateKey
	publicKey  []byte
	credential []byte
}

// newOwner obtains a credential from the given issue key.
func newOwner(t *testing.T, issueKey *rsa.PrivateKey, curve elliptic.Curve) owner {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	must(t, err)
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	must(t, err)
	blinding, err := blind.Blind(&issueKey.PublicKey, publicKey)
	must(t, err)
	blindSignature, err := blind.Sign(issueKey, blinding.BlindedMessage)
	must(t, err)
	credential, err := blind.Unblind(&issueKey.PublicKey, publicKey, blinding.Secret, blindSignature)
	must(t, err)
	return owner{key, publicKey, credential}
}

// vote returns a signed ballot.
func (owner owner) vote(t *testing.T, issueID string, option int, counter uint64) Submission {
	t.Helper()
	digest := sha256.Sum256([]byte(signedText(issueID, option, counter)))
	r, s, err := ecdsa.Sign(rand.Reader, owner.key, digest[:])
	must(t, err)
	size := (owner.key.Params().BitSize + 7) / 8
	signature := slices.Concat(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size)))
	return Submission{owner.publicKey, owner.credential, option, counter, signature}
}

func openStore(t *testing.T, directory string) *store.Store {
	t.Helper()
	dataStore, err := store.Open(directory, bytes.Repeat([]byte{1}, 32))
	must(t, err)
	t.Cleanup(func() { dataStore.Close() })
	return dataStore
}

func newBox(t *testing.T) (box *Box, directory string) {
	t.Helper()
	directory = t.TempDir()
	must(t, os.Chmod(directory, 0o700))
	return NewBox(openStore(t, directory)), directory
}

func (box *Box) cast(submission Submission) error {
	return box.Cast("1", &issueKey().PublicKey, optionCount, submission)
}

func expectCounts(t *testing.T, box *Box, expected ...int) {
	t.Helper()
	counts, err := box.Count("1", optionCount)
	if err != nil || !slices.Equal(counts, expected) {
		t.Errorf("counts = %v, error %v, expected %v", counts, err, expected)
	}
}

// TestVotesAreCountedOnce covers casting, changing, and a restart.
func TestVotesAreCountedOnce(t *testing.T) {
	box, directory := newBox(t)
	expectCounts(t, box, 0, 0, 0)
	first, second := newOwner(t, issueKey(), elliptic.P256()), newOwner(t, issueKey(), elliptic.P256())
	must(t, box.cast(first.vote(t, "1", 1, 1)))
	must(t, box.cast(second.vote(t, "1", 1, 1)))
	expectCounts(t, box, 2, 0, 0)
	must(t, box.cast(first.vote(t, "1", 3, 2)))
	expectCounts(t, box, 1, 0, 1)

	box.store.Close()
	box = NewBox(openStore(t, directory))
	expectCounts(t, box, 1, 0, 1)
	must(t, box.cast(second.vote(t, "1", 2, 2)))
	expectCounts(t, box, 0, 1, 1)
}

func TestOldBallotCannotBeReplayed(t *testing.T) {
	box, _ := newBox(t)
	owner := newOwner(t, issueKey(), elliptic.P256())
	old := owner.vote(t, "1", 1, 1)
	must(t, box.cast(old))
	must(t, box.cast(owner.vote(t, "1", 2, 2)))
	var stale StaleCounterError
	if err := box.cast(old); !errors.As(err, &stale) || stale.Stored != 2 {
		t.Errorf("error = %v", err)
	}
	expectCounts(t, box, 0, 1, 0)
}

// TestCounterCannotSkipAhead checks that nobody can make a ballot unchangeable by
// giving it the highest counter.
func TestCounterCannotSkipAhead(t *testing.T) {
	box, _ := newBox(t)
	owner := newOwner(t, issueKey(), elliptic.P256())
	expectStale := func(counter, stored uint64) {
		t.Helper()
		var stale StaleCounterError
		if err := box.cast(owner.vote(t, "1", 1, counter)); !errors.As(err, &stale) || stale.Stored != stored {
			t.Errorf("counter %d: error = %v", counter, err)
		}
	}
	expectStale(math.MaxUint64, 0)
	expectStale(2, 0)
	expectCounts(t, box, 0, 0, 0)
	must(t, box.cast(owner.vote(t, "1", 1, 1)))
	expectStale(math.MaxUint64, 1)
	expectStale(3, 1)
	must(t, box.cast(owner.vote(t, "1", 2, 2)))
	expectCounts(t, box, 0, 1, 0)
}

// TestChangesArePerBallotLimited checks that one voter's changes are limited
// without affecting others, and that refused changes leave the counter alone.
func TestChangesArePerBallotLimited(t *testing.T) {
	box, _ := newBox(t)
	clock := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	box.limiter.now = func() time.Time { return clock }
	busy, other := newOwner(t, issueKey(), elliptic.P256()), newOwner(t, issueKey(), elliptic.P256())

	for counter := uint64(1); counter <= maximumChangesPerMinute; counter++ {
		must(t, box.cast(busy.vote(t, "1", 1, counter)))
	}
	next := busy.vote(t, "1", 2, maximumChangesPerMinute+1)
	if err := box.cast(next); !errors.Is(err, ErrTooManyChanges) {
		t.Errorf("error = %v", err)
	}
	must(t, box.cast(other.vote(t, "1", 3, 1)))
	expectCounts(t, box, 1, 0, 1)
	clock = clock.Add(time.Minute)
	must(t, box.cast(next))
	expectCounts(t, box, 0, 1, 1)
}

func TestInvalidBallotsAreRefused(t *testing.T) {
	box, _ := newBox(t)
	genuine, other := newOwner(t, issueKey(), elliptic.P256()), newOwner(t, issueKey(), elliptic.P256())
	otherIssueKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)

	altered := func(change func(submission *Submission)) Submission {
		submission := genuine.vote(t, "1", 1, 1)
		change(&submission)
		return submission
	}
	invalid := map[string]Submission{
		"empty":                        {},
		"option zero":                  genuine.vote(t, "1", 0, 1),
		"option too high":              genuine.vote(t, "1", optionCount+1, 1),
		"counter zero":                 genuine.vote(t, "1", 1, 0),
		"signed for another issue":     genuine.vote(t, "2", 1, 1),
		"credential for another issue": newOwner(t, otherIssueKey, elliptic.P256()).vote(t, "1", 1, 1),
		"key on another curve":         newOwner(t, issueKey(), elliptic.P384()).vote(t, "1", 1, 1),
		"option altered":               altered(func(submission *Submission) { submission.Option = 2 }),
		"counter altered":              altered(func(submission *Submission) { submission.Counter = 2 }),
		"signature missing":            altered(func(submission *Submission) { submission.Signature = nil }),
		"credential of another voter":  altered(func(submission *Submission) { submission.Credential = other.credential }),
		"key of another voter": altered(func(submission *Submission) {
			submission.BallotKey, submission.Credential = other.publicKey, other.credential
		}),
	}
	for description, submission := range invalid {
		if err := box.cast(submission); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v", description, err)
		}
	}
	expectCounts(t, box, 0, 0, 0)
}

func TestConcurrentBallotsAreAllKept(t *testing.T) {
	box, _ := newBox(t)
	var submissions []Submission
	for range 12 {
		submissions = append(submissions, newOwner(t, issueKey(), elliptic.P256()).vote(t, "1", 2, 1))
	}
	var workers sync.WaitGroup
	for _, submission := range submissions {
		workers.Go(func() {
			if err := box.cast(submission); err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
	expectCounts(t, box, 0, 12, 0)
}

func TestDiscardDeletesBallots(t *testing.T) {
	box, _ := newBox(t)
	must(t, box.cast(newOwner(t, issueKey(), elliptic.P256()).vote(t, "1", 1, 1)))
	must(t, box.Discard("1"))
	must(t, box.Discard("1"))
	expectCounts(t, box, 0, 0, 0)
}

// lookup returns a lookup request signed by the owner.
func (owner owner) lookup(t *testing.T, issueID string, challenge []byte) LookupRequest {
	t.Helper()
	digest := sha256.Sum256([]byte(lookupText(issueID, challenge)))
	r, s, err := ecdsa.Sign(rand.Reader, owner.key, digest[:])
	must(t, err)
	signature := slices.Concat(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32)))
	return LookupRequest{owner.publicKey, challenge, signature}
}

func TestLookupReturnsOnlyTheOwnersCurrentBallot(t *testing.T) {
	box, _ := newBox(t)
	owner, other := newOwner(t, issueKey(), elliptic.P256()), newOwner(t, issueKey(), elliptic.P256())
	challenge := []byte("fresh")

	if _, found, err := box.Lookup("1", owner.lookup(t, "1", challenge)); found || err != nil {
		t.Errorf("before voting: found %t, error %v", found, err)
	}
	must(t, box.cast(owner.vote(t, "1", 1, 1)))
	must(t, box.cast(owner.vote(t, "1", 3, 2)))
	current, found, err := box.Lookup("1", owner.lookup(t, "1", challenge))
	if !found || err != nil || current != (Found{Option: 3, Counter: 2}) {
		t.Errorf("found %v %t, error %v", current, found, err)
	}

	forged := owner.lookup(t, "1", challenge)
	forged.BallotKey = other.publicKey
	refused := map[string]LookupRequest{
		"other key": forged,
		"other challenge": func() LookupRequest {
			request := owner.lookup(t, "1", challenge)
			request.Challenge = []byte("old")
			return request
		}(),
		"other issue":      owner.lookup(t, "2", challenge),
		"ballot signature": {owner.publicKey, challenge, owner.vote(t, "1", 3, 4).Signature},
	}
	for description, request := range refused {
		if _, _, err := box.Lookup("1", request); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error %v", description, err)
		}
	}
}
