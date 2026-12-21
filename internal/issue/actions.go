package issue

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/roles"
)

// Create adds a draft issue and returns it. Only administrators may do this, and
// only when every earlier issue is archived (ISS-12). The wording may be
// unfinished; it is checked when the issue is opened.
func (registry *Registry) Create(actor, text string, options []string) (Issue, error) {
	var created Issue
	err := registry.directory.WhileUnchanged(func(identify roles.Identifier) error {
		if !identify(actor).MayAdministerSite() {
			return ErrNotPermitted
		}
		registry.mutex.Lock()
		defer registry.mutex.Unlock()

		count := len(registry.issues)
		if count > 0 && !registry.issues[count-1].State.isFinished() {
			return ErrIssueActive
		}

		issue := Issue{ID: strconv.Itoa(count + 1), State: StateDraft}
		issue.setWording(text, options)
		event := audit.Event{
			Actor:   actor,
			Action:  audit.ActionCreateIssue,
			IssueID: issue.ID,
			Detail:  issue.describeWording(),
		}
		if err := registry.recordAndSave(event, issue); err != nil {
			return err
		}
		registry.issues = append(registry.issues, issue)
		created = issue.clone()
		return nil
	})
	return created, err
}

// Edit replaces the wording of a draft. Once an issue has been opened its wording
// is frozen for good, because it never returns to draft (ISS-7).
func (registry *Registry) Edit(actor, id, text string, options []string) error {
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		if issue.State != StateDraft {
			return audit.Event{}, ErrWrongState
		}
		issue.setWording(text, options)
		return audit.Event{Action: audit.ActionEditIssue, Detail: issue.describeWording()}, nil
	})
}

// maximumReferenceBytes limits reference material, which is stored with the issue
// and loaded with every issue.
const maximumReferenceBytes = 256 << 10

// maximumReferenceTitleLength limits the title of reference material, in bytes.
const maximumReferenceTitleLength = 200

// SetReference sets the title and text of a draft's reference material, or
// removes both if markdown is empty. The audit entry records the title, and the
// text's size and hash rather than the text, which may be long; the text itself is
// in the issue until it is deleted.
func (registry *Registry) SetReference(actor, id, title, markdown string) error {
	title = strings.TrimSpace(title)
	if markdown == "" {
		title = ""
	} else if title == "" {
		return errors.New("the reference material needs a title")
	}
	if len(title) > maximumReferenceTitleLength {
		return fmt.Errorf("the title is longer than %d characters", maximumReferenceTitleLength)
	}
	if len(markdown) > maximumReferenceBytes {
		return fmt.Errorf("the reference material is larger than %d KiB", maximumReferenceBytes>>10)
	}
	if !utf8.ValidString(markdown) {
		return errors.New("the reference material is not a text file in UTF-8")
	}
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		if issue.State != StateDraft {
			return audit.Event{}, ErrWrongState
		}
		if issue.Reference == markdown && issue.ReferenceTitle == title {
			return audit.Event{}, nil
		}
		issue.Reference, issue.ReferenceTitle = markdown, title
		detail := "reference material removed"
		if markdown != "" {
			detail = fmt.Sprintf("reference material set: %q, %d bytes, SHA-256 %x",
				title, len(markdown), sha256.Sum256([]byte(markdown)))
		}
		return audit.Event{Action: audit.ActionEditIssue, Detail: detail}, nil
	})
}

// Open starts voting on a draft whose wording is complete.
//
// The voting data is prepared first and without holding any lock, as it can take
// seconds. The preliminary check only avoids doing that for nothing; the deciding
// check is made with the change itself.
func (registry *Registry) Open(actor, id string) error {
	issue, found := registry.Find(id)
	if !found || !registry.directory.Identify(actor).MayAdministerIssue(issue.MembershipOf(actor)) {
		return ErrNotPermitted
	}
	if issue.State != StateDraft {
		return ErrWrongState
	}
	if err := issue.checkWording(); err != nil {
		return err
	}
	if err := registry.votingData.Prepare(id); err != nil {
		return fmt.Errorf("prepare voting: %w", err)
	}
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		if err := issue.moveState(StateDraft, StateOpen); err != nil {
			return audit.Event{}, err
		}
		return audit.Event{Action: audit.ActionOpenIssue}, issue.checkWording()
	})
}

// Close ends voting. The votes are not counted yet, so nobody learns how they stand
// before deciding between Reopen and Reveal.
func (registry *Registry) Close(actor, id string) error {
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		if err := issue.moveState(StateOpen, StateClosed); err != nil {
			return audit.Event{}, err
		}
		issue.ClosedBefore = true
		return audit.Event{Action: audit.ActionCloseIssue}, nil
	})
}

// Reopen resumes voting on a closed issue, keeping the votes already cast. It is
// refused once the results are revealed: comparing two tallies could show how
// someone voted in between (ISS-5).
func (registry *Registry) Reopen(actor, id string) error {
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		// Versions before the reveal step counted at closing.
		issue.Counts = nil
		return audit.Event{Action: audit.ActionReopenIssue}, issue.moveState(StateClosed, StateOpen)
	})
}

// Reveal counts the votes of a closed issue and makes the results visible for good.
// If the votes cannot be counted, the issue stays closed.
func (registry *Registry) Reveal(actor, id string) error {
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		if err := issue.moveState(StateClosed, StateRevealed); err != nil {
			return audit.Event{}, err
		}
		var err error
		if issue.Counts, err = registry.votingData.Count(id, len(issue.Options)); err != nil {
			return audit.Event{}, fmt.Errorf("count votes: %w", err)
		}
		return audit.Event{Action: audit.ActionRevealResults}, nil
	})
}

// Archive makes an issue with revealed results permanent, deletes its voting data (STOR-4), and
// allows a new issue to be created. If only the deletion fails, the issue is
// archived all the same and the deletion is repeated when the program next starts.
func (registry *Registry) Archive(actor, id string) error {
	err := registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		return audit.Event{Action: audit.ActionArchiveIssue}, issue.moveState(StateRevealed, StateArchived)
	})
	if err != nil {
		return err
	}
	if err := registry.votingData.Discard(id); err != nil {
		return fmt.Errorf("the issue is archived, but its voting data could not be deleted: %w", err)
	}
	return nil
}

// Delete erases an archived issue: its wording, voters, managers, and results.
// Only administrators may. The record of its number remains, and so do the audit
// entries about it, as the audit log cannot be altered.
func (registry *Registry) Delete(actor, id string) error {
	return registry.change(actor, id, func(issue *Issue, identify roles.Identifier) (audit.Event, error) {
		if !identify(actor).MayAdministerSite() {
			return audit.Event{}, ErrNotPermitted
		}
		if issue.State != StateArchived {
			return audit.Event{}, ErrWrongState
		}
		*issue = Issue{ID: issue.ID, State: StateDeleted}
		return audit.Event{Action: audit.ActionDeleteIssue}, nil
	})
}

// SetResultsPublic decides whether anyone, or only the people concerned, may see
// the results once they are revealed. It cannot be changed after archiving.
func (registry *Registry) SetResultsPublic(actor, id string, public bool) error {
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		if issue.State == StateArchived {
			return audit.Event{}, ErrWrongState
		}
		if issue.ResultsPublic == public {
			return audit.Event{}, nil
		}
		issue.ResultsPublic = public
		if public {
			return audit.Event{Action: audit.ActionMakeResultsPublic}, nil
		}
		return audit.Event{Action: audit.ActionMakeResultsPrivate}, nil
	})
}

// AddVoters gives site users a vote on the issue and returns those who did not
// have one already. If anyone named is not a site user, nobody is added.
func (registry *Registry) AddVoters(actor, id string, emailAddresses []string) (added []string, err error) {
	err = registry.change(actor, id, func(issue *Issue, identify roles.Identifier) (audit.Event, error) {
		if err := issue.checkVotersMayBeAdded(); err != nil {
			return audit.Event{}, err
		}
		if err := requireSiteUsers(emailAddresses, identify); err != nil {
			return audit.Event{}, err
		}
		for _, emailAddress := range emailAddresses {
			if !slices.Contains(issue.Voters, emailAddress) {
				issue.Voters = append(issue.Voters, emailAddress)
				added = append(added, emailAddress)
			}
		}
		if len(added) == 0 {
			return audit.Event{}, nil
		}
		slices.Sort(issue.Voters)
		if issue.State == StateOpen {
			issue.VotersAddedAfterOpening += len(added)
		}
		return audit.Event{Action: audit.ActionAddVoters, Targets: added}, nil
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}

// RemoveVoter takes a person's vote away. It is possible only in a draft: later,
// a ballot they had cast could be neither found nor withdrawn (ISS-10).
func (registry *Registry) RemoveVoter(actor, id, emailAddress string) error {
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		if issue.State != StateDraft {
			return audit.Event{}, ErrWrongState
		}
		if !issue.MembershipOf(emailAddress).Voter {
			return audit.Event{}, fmt.Errorf("%s is not a voter on this issue", emailAddress)
		}
		issue.Voters = withoutAddress(issue.Voters, emailAddress)
		return audit.Event{Action: audit.ActionRemoveVoters, Targets: []string{emailAddress}}, nil
	})
}

// PromoteManager makes a site user a manager of the issue.
func (registry *Registry) PromoteManager(actor, id, emailAddress string) error {
	return registry.change(actor, id, func(issue *Issue, identify roles.Identifier) (audit.Event, error) {
		if issue.State == StateArchived {
			return audit.Event{}, ErrWrongState
		}
		if err := requireSiteUsers([]string{emailAddress}, identify); err != nil {
			return audit.Event{}, err
		}
		if issue.MembershipOf(emailAddress).Manager {
			return audit.Event{}, fmt.Errorf("%s is already a manager of this issue", emailAddress)
		}
		issue.Managers = append(issue.Managers, emailAddress)
		slices.Sort(issue.Managers)
		return audit.Event{Action: audit.ActionPromoteIssueManager, Targets: []string{emailAddress}}, nil
	})
}

// DemoteManager withdraws a manager's rights over the issue. Managers may demote
// each other and themselves. The person need not still be a site user.
func (registry *Registry) DemoteManager(actor, id, emailAddress string) error {
	return registry.change(actor, id, func(issue *Issue, _ roles.Identifier) (audit.Event, error) {
		if issue.State == StateArchived {
			return audit.Event{}, ErrWrongState
		}
		if !issue.MembershipOf(emailAddress).Manager {
			return audit.Event{}, fmt.Errorf("%s is not a manager of this issue", emailAddress)
		}
		issue.Managers = withoutAddress(issue.Managers, emailAddress)
		return audit.Event{Action: audit.ActionDemoteIssueManager, Targets: []string{emailAddress}}, nil
	})
}

// moveState changes the state, refusing if the issue is not in the state from.
func (issue *Issue) moveState(from, to State) error {
	if issue.State != from {
		return ErrWrongState
	}
	issue.State = to
	return nil
}

// checkVotersMayBeAdded distinguishes the two reasons for refusing new voters.
func (issue Issue) checkVotersMayBeAdded() error {
	if issue.AcceptsNewVoters() {
		return nil
	}
	if issue.State == StateArchived {
		return ErrWrongState
	}
	return ErrVotersFrozen
}

// requireSiteUsers returns an error naming everyone who is not a site user.
func requireSiteUsers(emailAddresses []string, identify roles.Identifier) error {
	var strangers []string
	for _, emailAddress := range emailAddresses {
		if !identify(emailAddress).SiteUser {
			strangers = append(strangers, emailAddress)
		}
	}
	if len(strangers) > 0 {
		return fmt.Errorf("%s: %w", strings.Join(strangers, ", "), roles.ErrNotSiteUser)
	}
	return nil
}

// withoutAddress returns the list with one address left out.
func withoutAddress(emailAddresses []string, unwanted string) []string {
	return slices.DeleteFunc(emailAddresses, func(emailAddress string) bool { return emailAddress == unwanted })
}
