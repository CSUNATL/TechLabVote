package ballot

import "time"

// maximumChangesPerMinute limits how often one ballot may be cast and changed.
// Every accepted version is written to disk, so without a limit a single voter
// could keep the disk busy. No voter changes their mind this often.
const maximumChangesPerMinute = 20

// changeLimiter counts how many versions of each ballot were accepted in the
// current minute.
//
// It keeps one time for all ballots instead of one for each, and only in memory,
// so that it holds no record of when a particular ballot arrived (ANON-14). A
// voter whose changes fall on both sides of a new minute can make up to twice the
// limit, which does no harm.
type changeLimiter struct {
	// now returns the current time; tests replace it.
	now func() time.Time

	minuteStarted time.Time
	// changes is keyed by ballot identifier.
	changes map[string]int
}

func newChangeLimiter() *changeLimiter {
	return &changeLimiter{now: time.Now, changes: make(map[string]int)}
}

// allow reports whether the ballot may be changed once more now, and if so counts
// the change. The caller must not call it from two places at once.
func (limiter *changeLimiter) allow(identifier string) bool {
	now := limiter.now()
	if now.Sub(limiter.minuteStarted) >= time.Minute {
		limiter.minuteStarted = now
		clear(limiter.changes)
	}
	if limiter.changes[identifier] >= maximumChangesPerMinute {
		return false
	}
	limiter.changes[identifier]++
	return true
}
