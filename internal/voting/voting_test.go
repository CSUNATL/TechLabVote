package voting

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/ballot"
	"vote.techlab.csun.edu/votingapp/internal/credential"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

// TestIsLost covers voting data that is complete, gone, and damaged.
func TestIsLost(t *testing.T) {
	directory := t.TempDir()
	must(t, os.Chmod(directory, 0o700))
	dataStore, err := store.Open(directory, bytes.Repeat([]byte{1}, 32))
	must(t, err)
	defer dataStore.Close()
	smallKey := func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) }
	// Each check uses new objects, as after a restart.
	isLost := func(issueID string) (bool, error) {
		return Data{credential.NewIssuer(dataStore, smallKey), ballot.NewBox(dataStore)}.IsLost(issueID)
	}

	if lost, err := isLost("1"); !lost || err != nil {
		t.Errorf("no data: lost %t, error %v", lost, err)
	}
	must(t, credential.NewIssuer(dataStore, smallKey).Prepare("1"))
	if lost, err := isLost("1"); lost || err != nil {
		t.Errorf("nobody has voted yet: lost %t, error %v", lost, err)
	}
	must(t, dataStore.WriteJSON("issues/2/issuance.json", map[string]any{}))
	if _, err := isLost("2"); err == nil {
		t.Error("a record of credentials without a key was not reported")
	}
	must(t, dataStore.WriteJSON("issues/3/ballots.json", map[string]any{"a": map[string]int{"option": 1, "counter": 1}}))
	if _, err := isLost("3"); err == nil {
		t.Error("ballots without a key were not reported")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
