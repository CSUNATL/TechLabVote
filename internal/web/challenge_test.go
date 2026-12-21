package web

import (
	"testing"
	"time"
)

func TestChallengesExpireAndBelongToOneIssue(t *testing.T) {
	maker := newChallengeMaker()
	clock := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	maker.now = func() time.Time { return clock }
	challenge := maker.make("1")
	if !maker.isFresh("1", challenge) {
		t.Fatal("a new challenge was refused")
	}
	if maker.isFresh("2", challenge) {
		t.Error("a challenge for another issue was accepted")
	}
	altered := append([]byte(nil), challenge...)
	altered[7]++ // A later time stamp, without the matching MAC.
	if maker.isFresh("1", altered) {
		t.Error("an altered challenge was accepted")
	}
	if newChallengeMaker().isFresh("1", challenge) {
		t.Error("a challenge from before a restart was accepted")
	}
	clock = clock.Add(challengeLifetime + time.Second)
	if maker.isFresh("1", challenge) {
		t.Error("an expired challenge was accepted")
	}
}
