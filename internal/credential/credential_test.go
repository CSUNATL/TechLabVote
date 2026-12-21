package credential

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/blind"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

const (
	alice = "alice@example.edu"
	bob   = "bob@example.edu"
)

// generateSmallKey stands in for blind.GenerateKey, which is slow.
func generateSmallKey() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func openStore(t *testing.T, directory string) *store.Store {
	t.Helper()
	dataStore, err := store.Open(directory, bytes.Repeat([]byte{1}, 32))
	must(t, err)
	t.Cleanup(func() { dataStore.Close() })
	return dataStore
}

// newIssuer returns an issuer in a new directory with issue "1" prepared.
func newIssuer(t *testing.T) (issuer *Issuer, directory string) {
	t.Helper()
	directory = t.TempDir()
	must(t, os.Chmod(directory, 0o700))
	issuer = NewIssuer(openStore(t, directory), generateSmallKey)
	must(t, issuer.Prepare("1"))
	return issuer, directory
}

// blindKey blinds a ballot access key for issue "1", as a browser would.
func blindKey(t *testing.T, issuer *Issuer, ballotKey string) blind.Blinding {
	t.Helper()
	publicKey, err := issuer.PublicKey("1")
	must(t, err)
	blinding, err := blind.Blind(publicKey, []byte(ballotKey))
	must(t, err)
	return blinding
}

func TestIssuedCredentialIsValid(t *testing.T) {
	issuer, _ := newIssuer(t)
	blinding := blindKey(t, issuer, "key")
	blindSignature, err := issuer.Issue("1", alice, blinding.BlindedMessage)
	must(t, err)
	publicKey, err := issuer.PublicKey("1")
	must(t, err)
	credential, err := blind.Unblind(publicKey, []byte("key"), blinding.Secret, blindSignature)
	must(t, err)
	must(t, blind.Verify(publicKey, []byte("key"), credential))
}

// TestOneCredentialPerVoter includes a restart between the requests.
func TestOneCredentialPerVoter(t *testing.T) {
	issuer, directory := newIssuer(t)
	first, second := blindKey(t, issuer, "first"), blindKey(t, issuer, "second")
	answer, err := issuer.Issue("1", alice, first.BlindedMessage)
	must(t, err)

	check := func(moment string, issuer *Issuer) {
		repeated, err := issuer.Issue("1", alice, first.BlindedMessage)
		if err != nil || !bytes.Equal(repeated, answer) {
			t.Errorf("%s: the same request was answered differently, error %v", moment, err)
		}
		if _, err := issuer.Issue("1", alice, second.BlindedMessage); !errors.Is(err, ErrAlreadyIssued) {
			t.Errorf("%s: second credential: error = %v", moment, err)
		}
	}
	check("before restart", issuer)
	issuer.store.Close()
	issuer = NewIssuer(openStore(t, directory), generateSmallKey)
	check("after restart", issuer)
	if _, err := issuer.Issue("1", bob, second.BlindedMessage); err != nil {
		t.Errorf("another voter: %v", err)
	}
}

func TestConcurrentRequestsGiveOneCredential(t *testing.T) {
	issuer, _ := newIssuer(t)
	var blindedKeys [6][]byte
	for position := range blindedKeys {
		blindedKeys[position] = blindKey(t, issuer, "key").BlindedMessage
	}
	var succeeded sync.Map
	var workers sync.WaitGroup
	for position, blindedKey := range blindedKeys {
		workers.Go(func() {
			if _, err := issuer.Issue("1", alice, blindedKey); err == nil {
				succeeded.Store(position, true)
			}
		})
	}
	workers.Wait()
	count := 0
	succeeded.Range(func(any, any) bool { count++; return true })
	if count != 1 {
		t.Errorf("%d credentials were issued to one voter", count)
	}
}

func TestPrepareKeepsExistingKey(t *testing.T) {
	issuer, _ := newIssuer(t)
	before, err := issuer.PublicKey("1")
	must(t, err)
	must(t, issuer.Prepare("1"))
	after, err := issuer.PublicKey("1")
	must(t, err)
	if !before.Equal(after) {
		t.Error("the key was replaced, which would invalidate issued credentials")
	}
}

func TestEachIssueHasItsOwnKey(t *testing.T) {
	issuer, _ := newIssuer(t)
	must(t, issuer.Prepare("2"))
	first, err := issuer.PublicKey("1")
	must(t, err)
	second, err := issuer.PublicKey("2")
	must(t, err)
	if first.Equal(second) {
		t.Error("a credential for one issue would be valid for the other")
	}
}

func TestMalformedRequestLeavesNoRecord(t *testing.T) {
	issuer, _ := newIssuer(t)
	if _, err := issuer.Issue("1", alice, []byte("short")); !errors.Is(err, ErrMalformedRequest) {
		t.Errorf("error = %v", err)
	}
	if _, err := issuer.Issue("1", alice, blindKey(t, issuer, "key").BlindedMessage); err != nil {
		t.Errorf("a malformed request used up the voter's credential: %v", err)
	}
}

func TestDiscardDeletesEverything(t *testing.T) {
	issuer, directory := newIssuer(t)
	_, err := issuer.Issue("1", alice, blindKey(t, issuer, "key").BlindedMessage)
	must(t, err)
	must(t, issuer.Discard("1"))
	must(t, issuer.Discard("1"))
	if _, err := issuer.PublicKey("1"); !errors.Is(err, ErrNoKey) {
		t.Errorf("error = %v", err)
	}
	must(t, filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && !strings.HasSuffix(path, "lock") {
			t.Errorf("%s remains", path)
		}
		return err
	}))
}
