package auth

import (
	"testing"
	"time"
)

// newTestTable returns a table whose clock is moved with advance.
func newTestTable() (table *sessionTable, advance func(time.Duration)) {
	table = newSessionTable()
	now := time.Date(2026, 12, 21, 20, 0, 0, 0, time.UTC)
	table.now = func() time.Time { return now }
	return table, func(step time.Duration) { now = now.Add(step) }
}

func TestSessionEndsWhenIdle(t *testing.T) {
	table, advance := newTestTable()
	identifier := table.start(identity{email: "a@example.edu"})

	advance(sessionIdleLimit - time.Second)
	if session, found := table.use(identifier); !found || session.Email != "a@example.edu" {
		t.Fatal("session ended before the idle limit")
	}
	// The use above restarted the idle period.
	advance(sessionIdleLimit - time.Second)
	if _, found := table.use(identifier); !found {
		t.Fatal("use did not restart the idle period")
	}
	advance(sessionIdleLimit)
	if _, found := table.use(identifier); found {
		t.Error("session outlived the idle limit")
	}
}

func TestSessionEndsAtTotalLimitDespiteUse(t *testing.T) {
	table, advance := newTestTable()
	identifier := table.start(identity{email: "a@example.edu"})
	const step = sessionIdleLimit / 2
	for elapsed := step; elapsed < sessionTotalLimit; elapsed += step {
		advance(step)
		if _, found := table.use(identifier); !found {
			t.Fatalf("session ended after %v", elapsed)
		}
	}
	advance(step)
	if _, found := table.use(identifier); found {
		t.Error("session outlived the total limit")
	}
}

func TestStartDiscardsExpiredSessions(t *testing.T) {
	table, advance := newTestTable()
	table.start(identity{email: "a@example.edu"})
	advance(sessionIdleLimit)
	table.start(identity{email: "b@example.edu"})
	if len(table.sessions) != 1 {
		t.Errorf("%d sessions are held, expected 1", len(table.sessions))
	}
}

func TestSessionsAreDistinct(t *testing.T) {
	table, _ := newTestTable()
	first, second := table.start(identity{email: "a@example.edu"}), table.start(identity{email: "a@example.edu"})
	firstSession, _ := table.use(first)
	secondSession, _ := table.use(second)
	if first == second || firstSession.AntiForgeryToken == secondSession.AntiForgeryToken {
		t.Error("two sessions share a secret")
	}
	table.end(first)
	if _, found := table.use(first); found {
		t.Error("ended session is still usable")
	}
	if _, found := table.use(second); !found {
		t.Error("ending one session ended another")
	}
}

func TestEmptyTokenIsNeverAccepted(t *testing.T) {
	table, _ := newTestTable()
	session, _ := table.use(table.start(identity{email: "a@example.edu"}))
	if session.acceptsToken("") || !session.acceptsToken(session.AntiForgeryToken) {
		t.Error("anti-forgery token check is wrong")
	}
}
