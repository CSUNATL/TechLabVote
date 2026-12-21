package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"time"
)

// challengeLifetime is how long a challenge for a ballot lookup may be used.
const challengeLifetime = 2 * time.Minute

// challengeMaker creates and checks the fresh values that ballot lookups sign,
// so that a signed lookup cannot be replayed later.
//
// A challenge is the time it was made followed by a MAC over that time and the
// issue, keyed with a secret made at startup. It can therefore be checked without
// storing anything; a restart makes outstanding challenges invalid, and the page
// simply asks again.
type challengeMaker struct {
	secret []byte
	// now returns the current time; tests replace it.
	now func() time.Time
}

func newChallengeMaker() *challengeMaker {
	return &challengeMaker{secret: []byte(rand.Text() + rand.Text()), now: time.Now}
}

// make returns a new challenge for an issue.
func (maker *challengeMaker) make(issueID string) []byte {
	stamp := binary.BigEndian.AppendUint64(nil, uint64(maker.now().Unix()))
	return append(stamp, maker.mac(issueID, stamp)...)
}

// isFresh reports whether a challenge was made by this program for this issue
// within its lifetime.
func (maker *challengeMaker) isFresh(issueID string, challenge []byte) bool {
	if len(challenge) != 8+sha256.Size {
		return false
	}
	stamp, mac := challenge[:8], challenge[8:]
	if !hmac.Equal(mac, maker.mac(issueID, stamp)) {
		return false
	}
	made := time.Unix(int64(binary.BigEndian.Uint64(stamp)), 0)
	age := maker.now().Sub(made)
	return age >= 0 && age <= challengeLifetime
}

// mac binds a time stamp to an issue.
func (maker *challengeMaker) mac(issueID string, stamp []byte) []byte {
	hash := hmac.New(sha256.New, maker.secret)
	hash.Write(stamp)
	hash.Write([]byte(issueID))
	return hash.Sum(nil)
}
