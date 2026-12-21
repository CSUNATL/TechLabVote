package issue

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"vote.techlab.csun.edu/votingapp/internal/roles"
)

// State is a stage in an issue's life: draft → open ⇄ closed → revealed →
// archived. An issue whose votes were lost ends as void instead.
type State string

const (
	// StateDraft allows the wording and voter list to be changed freely.
	StateDraft State = "draft"
	// StateOpen accepts votes.
	StateOpen State = "open"
	// StateClosed accepts no votes. Nothing has been counted yet, so the issue can
	// be reopened without anyone having seen how the vote stood.
	StateClosed State = "closed"
	// StateRevealed shows results. Voting can never be reopened.
	StateRevealed State = "revealed"
	// StateArchived keeps the issue and its results. Only deletion can follow.
	StateArchived State = "archived"
	// StateVoid marks an issue whose votes were lost before they were counted, as
	// after restoring a backup, which never holds votes. It has no results, and only
	// deletion can follow. The vote must be held again as a new issue.
	StateVoid State = "void"
	// StateDeleted marks an archived or void issue an administrator deleted. Only its
	// number is kept, so that numbers are never reused; everything else is erased.
	// Deleted issues are invisible to every method of the registry.
	StateDeleted State = "deleted"
)

// IsFinished reports whether an issue can no longer change, apart from being
// deleted, and so no longer blocks the creation of the next.
func (state State) IsFinished() bool {
	return state == StateArchived || state == StateVoid || state == StateDeleted
}

// ShowsResults reports whether the results may be seen in this state, by those who
// may see the issue's results at all.
func (state State) ShowsResults() bool {
	return state == StateRevealed || state == StateArchived
}

// minimumOptions is the fewest options that make a choice (ISS-14).
const minimumOptions = 2

// Issue is one question put to a vote. Managers can see everything in it, so it
// must never hold individual ballots or who has voted, nor counts before they are
// revealed.
type Issue struct {
	// ID is the issue's number, counting from 1 in order of creation.
	ID   string `json:"id"`
	Text string `json:"text"`
	// Options are the choices offered. A ballot refers to an option by its
	// position, which cannot change because the wording is frozen at first open.
	Options []string `json:"options"`
	// Reference is optional reference material in Markdown, shown to voters on a
	// page of its own. Like the wording, it is fixed once voting opens.
	Reference string `json:"reference,omitempty"`
	// ReferenceTitle names the reference material in the link voters see.
	ReferenceTitle string `json:"referenceTitle,omitempty"`
	State          State  `json:"state"`
	// ClosedBefore becomes true at the first close and stays true. From then on no
	// voter may be added, even after a reopen (ISS-15).
	ClosedBefore bool `json:"closedBefore"`
	// Counts are the votes for each option, in the order of Options. They exist only
	// once the results are revealed.
	Counts []int `json:"counts,omitempty"`
	// ResultsPublic lets anyone see the results once they are revealed.
	ResultsPublic bool `json:"resultsPublic"`
	// Managers and Voters are normalised addresses in alphabetical order.
	Managers []string `json:"managers"`
	Voters   []string `json:"voters"`
	// VotersAddedAfterOpening counts the voters added while voting was open. It is
	// shown with the results, so that voters can judge such additions.
	VotersAddedAfterOpening int `json:"votersAddedAfterOpening,omitempty"`
}

// MembershipOf returns the roles that this issue's own lists give a person.
func (issue Issue) MembershipOf(emailAddress string) roles.Membership {
	return roles.Membership{
		Manager: slices.Contains(issue.Managers, emailAddress),
		Voter:   slices.Contains(issue.Voters, emailAddress),
	}
}

// AcceptsNewVoters reports whether voters may still be added (ISS-9, ISS-15).
func (issue Issue) AcceptsNewVoters() bool {
	return issue.State == StateDraft || (issue.State == StateOpen && !issue.ClosedBefore)
}

// clone returns a copy that shares no lists with the original.
func (issue Issue) clone() Issue {
	issue.Options = slices.Clone(issue.Options)
	issue.Counts = slices.Clone(issue.Counts)
	issue.Managers = slices.Clone(issue.Managers)
	issue.Voters = slices.Clone(issue.Voters)
	return issue
}

// setWording replaces the text and options, without surrounding blank space. An
// unfinished wording is accepted here and refused when the issue is opened.
func (issue *Issue) setWording(text string, options []string) {
	issue.Text = strings.TrimSpace(text)
	issue.Options = make([]string, 0, len(options))
	for _, option := range options {
		issue.Options = append(issue.Options, strings.TrimSpace(option))
	}
}

// checkWording reports why the wording cannot be put to a vote, or nil.
func (issue Issue) checkWording() error {
	if issue.Text == "" {
		return errors.New("the issue has no text")
	}
	if len(issue.Options) < minimumOptions {
		return fmt.Errorf("the issue needs at least %d options", minimumOptions)
	}
	for position, option := range issue.Options {
		if option == "" {
			return fmt.Errorf("option %d is blank", position+1)
		}
		isSameOption := func(earlier string) bool { return strings.EqualFold(earlier, option) }
		if slices.ContainsFunc(issue.Options[:position], isSameOption) {
			return fmt.Errorf("option %q appears more than once", option)
		}
	}
	return nil
}

// describeWording renders the text and numbered options for the audit log.
func (issue Issue) describeWording() string {
	var description strings.Builder
	description.WriteString(issue.Text)
	for position, option := range issue.Options {
		fmt.Fprintf(&description, "\n%d. %s", position+1, option)
	}
	return description.String()
}
