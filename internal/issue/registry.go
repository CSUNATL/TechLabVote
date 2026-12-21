// Package issue keeps the issues put to a vote and enforces the rules for changing
// them: who may act, in which state, and that only one issue is active at a time.
package issue

import (
	"errors"
	"fmt"
	"strconv"
	"sync"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/roles"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

// Reasons for refusing a change. Their texts are suitable for showing to the
// person who asked.
var (
	// ErrNotPermitted also covers issues that do not exist, so that the answer
	// tells an outsider nothing (AUTH-6).
	ErrNotPermitted = errors.New("you may not do this, or there is no such issue")
	ErrIssueActive  = errors.New("the current issue must be archived before a new one is created")
	ErrWrongState   = errors.New("not possible in the issue's present state")
	ErrVotersFrozen = errors.New("voters cannot be added once the issue has been closed for the first time")
)

// VotingData is what other packages keep for an issue while it is put to the vote.
type VotingData interface {
	// Prepare creates what voting needs. It is called before an issue is first
	// opened, may be slow, and may be repeated.
	Prepare(issueID string) error
	// Count returns the votes for each option. It is called when voting is closed,
	// while no vote can arrive.
	Count(issueID string, optionCount int) ([]int, error)
	// IsLost reports whether the votes and everything needed for voting are gone,
	// although Prepare was called and Discard was not. It returns an error if only a
	// part is missing.
	IsLost(issueID string) (bool, error)
	// Discard deletes everything that is no longer needed once an issue is
	// archived. It may be repeated.
	Discard(issueID string) error
}

// Registry holds all issues. Its methods may be called concurrently. Issues it
// returns are copies.
type Registry struct {
	store      *store.Store
	auditLog   *audit.Log
	directory  *roles.Directory
	votingData VotingData

	// mutex must be taken inside directory.WhileUnchanged when both are needed.
	mutex sync.RWMutex
	// issues are in order of creation. Only the last can be unfinished.
	// It changes only after the store has.
	issues []Issue
}

// OpenRegistry loads all issues, of which there are none on first use.
//
// The directory in turn needs this registry's ActiveMembership. The caller breaks
// the circle by giving the directory a function that refers to a variable, and
// assigning the registry to that variable before anything else is called.
//
// The voting data of every finished issue is discarded again, in case that failed or
// the program stopped when the issue was archived. Deleted issues are included, as
// one may have been deleted before its voting data was. An issue whose votes were
// lost becomes void.
func OpenRegistry(dataStore *store.Store, auditLog *audit.Log, directory *roles.Directory, votingData VotingData) (*Registry, error) {
	issues, err := loadIssues(dataStore)
	if err != nil {
		return nil, err
	}
	for _, issue := range issues {
		if !issue.State.IsFinished() {
			continue
		}
		if err := votingData.Discard(issue.ID); err != nil {
			return nil, fmt.Errorf("discard voting data of issue %s: %w", issue.ID, err)
		}
	}
	registry := &Registry{
		store: dataStore, auditLog: auditLog, directory: directory, votingData: votingData, issues: issues,
	}
	if err := registry.voidIssuesWithoutVotes(); err != nil {
		return nil, err
	}
	return registry, nil
}

// voidIssuesWithoutVotes gives the state StateVoid to every issue that was opened
// but whose votes are gone. This is so after a backup was restored. Such an issue
// must never resume: people who voted before the loss would hold credentials for a
// key that no longer exists, and closing it would show a result of zero votes.
//
// If only part of the voting data is missing, the directory is damaged. That is an
// error and keeps the service from starting, so that the operator can save the rest.
func (registry *Registry) voidIssuesWithoutVotes() error {
	for position, issue := range registry.issues {
		if issue.State != StateOpen && issue.State != StateClosed {
			continue
		}
		lost, err := registry.votingData.IsLost(issue.ID)
		if err != nil {
			return fmt.Errorf("voting data of issue %s: %w", issue.ID, err)
		}
		if !lost {
			continue
		}
		issue.State = StateVoid
		event := audit.Event{
			Actor: audit.ActorService, Action: audit.ActionVoidIssue, IssueID: issue.ID,
			Detail: "no voting data was found when the service started, as after restoring a backup",
		}
		if err := registry.recordAndSave(event, issue); err != nil {
			return err
		}
		registry.issues[position] = issue
	}
	return nil
}

// loadIssues reads issues 1, 2, 3, … until there are no more. A deleted issue
// keeps its record, so the first missing number marks the end.
func loadIssues(dataStore *store.Store) ([]Issue, error) {
	var issues []Issue
	for {
		id := strconv.Itoa(len(issues) + 1)
		var stored Issue
		err := dataStore.ReadJSON(storeName(id), &stored)
		if errors.Is(err, store.ErrNotFound) {
			return issues, nil
		}
		if err != nil {
			return nil, fmt.Errorf("load issue %s: %w", id, err)
		}
		if len(issues) > 0 && !issues[len(issues)-1].State.IsFinished() {
			return nil, fmt.Errorf("issue %s exists although the one before it is not archived", id)
		}
		issues = append(issues, stored)
	}
}

// storeName returns the name under which an issue is stored.
func storeName(id string) string {
	return "issues/" + id + "/issue.json"
}

// All returns every issue in order of creation, except deleted ones. The caller must decide what the
// person asking may see.
func (registry *Registry) All() []Issue {
	registry.mutex.RLock()
	defer registry.mutex.RUnlock()
	copies := make([]Issue, 0, len(registry.issues))
	for _, issue := range registry.issues {
		if issue.State != StateDeleted {
			copies = append(copies, issue.clone())
		}
	}
	return copies
}

// Find returns one issue, or false if there is none with that identifier. The
// caller must decide what the person asking may see.
func (registry *Registry) Find(id string) (Issue, bool) {
	registry.mutex.RLock()
	defer registry.mutex.RUnlock()
	position, found := registry.position(id)
	if !found {
		return Issue{}, false
	}
	return registry.issues[position].clone(), true
}

// ActiveMembership returns the roles a person has on issues that are not archived.
// It has the form of a roles.ActiveMembershipCheck.
func (registry *Registry) ActiveMembership(emailAddress string) roles.Membership {
	registry.mutex.RLock()
	defer registry.mutex.RUnlock()
	var active roles.Membership
	for _, issue := range registry.issues {
		if issue.State.IsFinished() {
			continue
		}
		membership := issue.MembershipOf(emailAddress)
		active.Manager = active.Manager || membership.Manager
		active.Voter = active.Voter || membership.Voter
	}
	return active
}

// WhileVoting runs action if a person may vote on an issue now. Until action ends,
// the issue stays open and the person stays a voter. The action must not call the
// registry or the directory, which could wait forever.
func (registry *Registry) WhileVoting(emailAddress, id string, action func() error) error {
	return registry.directory.WhileUnchanged(func(identify roles.Identifier) error {
		registry.mutex.RLock()
		defer registry.mutex.RUnlock()
		position, found := registry.position(id)
		if !found {
			return ErrNotPermitted
		}
		issue := registry.issues[position]
		// Voters are not told that they are on the list of a draft.
		if !identify(emailAddress).MayVote(issue.MembershipOf(emailAddress)) || issue.State == StateDraft {
			return ErrNotPermitted
		}
		if issue.State != StateOpen {
			return ErrWrongState
		}
		return action()
	})
}

// WhileOpen runs action if voting on an issue is open, and keeps it open until
// action ends. It is for anonymous requests, so it takes no person. The action must
// not call the registry, which could wait forever.
func (registry *Registry) WhileOpen(id string, action func(issue Issue) error) error {
	registry.mutex.RLock()
	defer registry.mutex.RUnlock()
	position, found := registry.position(id)
	if !found || registry.issues[position].State != StateOpen {
		return ErrWrongState
	}
	return action(registry.issues[position].clone())
}

// position returns where an issue is in the list. A deleted issue is not found,
// which keeps every method from showing or changing it. The caller must hold the
// mutex.
func (registry *Registry) position(id string) (int, bool) {
	for position, issue := range registry.issues {
		if issue.ID == id && issue.State != StateDeleted {
			return position, true
		}
	}
	return 0, false
}

// updater alters an issue, or returns an error to refuse. It returns the audit
// event describing what it did, without actor and issue identifier. An event with
// no action means that there was nothing to change.
type updater func(issue *Issue, identify roles.Identifier) (audit.Event, error)

// change applies update to one issue on behalf of actor, who must be an
// administrator or a manager of that issue. The audit entry is written before the
// change is stored; if it cannot be, nothing changes.
func (registry *Registry) change(actor, id string, update updater) error {
	return registry.directory.WhileUnchanged(func(identify roles.Identifier) error {
		registry.mutex.Lock()
		defer registry.mutex.Unlock()

		position, found := registry.position(id)
		if !found {
			return ErrNotPermitted
		}
		changed := registry.issues[position].clone()
		if !identify(actor).MayAdministerIssue(changed.MembershipOf(actor)) {
			return ErrNotPermitted
		}

		event, err := update(&changed, identify)
		if err != nil || event.Action == "" {
			return err
		}
		event.Actor = actor
		event.IssueID = id
		if err := registry.recordAndSave(event, changed); err != nil {
			return err
		}
		registry.issues[position] = changed
		return nil
	})
}

// recordAndSave writes the audit entry and then stores the issue.
func (registry *Registry) recordAndSave(event audit.Event, issue Issue) error {
	if err := registry.auditLog.Append(event); err != nil {
		return err
	}
	if err := registry.store.WriteJSON(storeName(issue.ID), issue); err != nil {
		return fmt.Errorf("save issue %s: %w", issue.ID, err)
	}
	return nil
}
