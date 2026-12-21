package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"
)

const (
	// sessionIdleLimit ends a session that has not been used for this long, to
	// protect people who walk away from a shared computer.
	sessionIdleLimit = 30 * time.Minute
	// sessionTotalLimit ends a session however active it is.
	sessionTotalLimit = 8 * time.Hour
	// randomTokenBytes gives identifiers and tokens 256 bits of randomness.
	randomTokenBytes = 32
)

// Session describes a logged-in person. It establishes who they are, not what
// they may do.
type Session struct {
	// Email is in the form returned by email.Normalize.
	Email string
	// AntiForgeryToken must accompany every request that changes something. Pages
	// include it in their forms; other sites cannot read it.
	AntiForgeryToken string
}

// acceptsToken reports whether token is this session's anti-forgery token. The
// comparison takes the same time wherever the first difference is.
func (session Session) acceptsToken(token string) bool {
	return subtle.ConstantTimeCompare([]byte(token), []byte(session.AntiForgeryToken)) == 1
}

// trackedSession is a session with the times that decide when it ends.
type trackedSession struct {
	Session
	// idToken is kept out of Session because only logging out needs it.
	idToken  string
	started  time.Time
	lastUsed time.Time
}

// expired reports whether the session has passed either limit.
func (tracked trackedSession) expired(now time.Time) bool {
	return now.Sub(tracked.lastUsed) >= sessionIdleLimit || now.Sub(tracked.started) >= sessionTotalLimit
}

// sessionTable holds all sessions in memory only. Nothing about who is logged in
// reaches the disk, and a restart logs everyone out.
type sessionTable struct {
	// now supplies the current time; tests replace it.
	now func() time.Time

	mutex sync.Mutex
	// sessions is keyed by the secret identifier held in the browser's cookie.
	sessions map[string]trackedSession
}

// newSessionTable returns an empty table.
func newSessionTable() *sessionTable {
	return &sessionTable{now: time.Now, sessions: make(map[string]trackedSession)}
}

// start creates a session for a person who has just logged in and returns its
// secret identifier. It also discards expired sessions, so the table does not
// grow with sessions that were abandoned.
func (table *sessionTable) start(person identity) (identifier string) {
	table.mutex.Lock()
	defer table.mutex.Unlock()

	now := table.now()
	for existing, tracked := range table.sessions {
		if tracked.expired(now) {
			delete(table.sessions, existing)
		}
	}

	identifier = newRandomToken()
	table.sessions[identifier] = trackedSession{
		Session:  Session{Email: person.email, AntiForgeryToken: newRandomToken()},
		idToken:  person.idToken,
		started:  now,
		lastUsed: now,
	}
	return identifier
}

// use returns the live session with the given identifier and restarts its idle
// period. It reports false if there is none.
func (table *sessionTable) use(identifier string) (Session, bool) {
	table.mutex.Lock()
	defer table.mutex.Unlock()

	tracked, exists := table.sessions[identifier]
	if !exists {
		return Session{}, false
	}
	now := table.now()
	if tracked.expired(now) {
		delete(table.sessions, identifier)
		return Session{}, false
	}
	tracked.lastUsed = now
	table.sessions[identifier] = tracked
	return tracked.Session, true
}

// end removes a session and returns the ID token it was started with, or "" if
// there was no such session.
func (table *sessionTable) end(identifier string) (idToken string) {
	table.mutex.Lock()
	defer table.mutex.Unlock()
	idToken = table.sessions[identifier].idToken
	delete(table.sessions, identifier)
	return idToken
}

// newRandomToken returns an unguessable text safe for cookies and URLs.
func newRandomToken() string {
	random := make([]byte, randomTokenBytes)
	rand.Read(random) // Never fails; the program aborts if the system has no randomness.
	return base64.RawURLEncoding.EncodeToString(random)
}
