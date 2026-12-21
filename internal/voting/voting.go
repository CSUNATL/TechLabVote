// Package voting joins the two halves of voting for the one purpose of managing an
// issue's life. The halves are the credentials, which are given to known people,
// and the ballots, which are anonymous.
//
// It is the only package that may use both. It must never read their contents, let
// alone compare them: it may only create, count, and delete.
package voting

import (
	"errors"
	"fmt"

	"vote.techlab.csun.edu/votingapp/internal/ballot"
	"vote.techlab.csun.edu/votingapp/internal/credential"
)

// Data implements issue.VotingData.
type Data struct {
	Credentials *credential.Issuer
	Ballots     *ballot.Box
}

// Prepare creates the issue's signing key.
func (data Data) Prepare(issueID string) error {
	return data.Credentials.Prepare(issueID)
}

// Count returns the number of ballots for each option. It refuses if there are
// more ballots than credentials, which can only result from tampering or a fault.
// The numbers are not in the error, because they would reveal the turnout.
func (data Data) Count(issueID string, optionCount int) ([]int, error) {
	counts, err := data.Ballots.Count(issueID, optionCount)
	if err != nil {
		return nil, err
	}
	issued, err := data.Credentials.CountIssued(issueID)
	if err != nil {
		return nil, err
	}
	total := 0
	for _, count := range counts {
		total += count
	}
	if total > issued {
		return nil, fmt.Errorf("issue %s has more ballots than voters who obtained a credential", issueID)
	}
	return counts, nil
}

// Discard deletes the signing key, the record of issued credentials, and the
// ballots.
func (data Data) Discard(issueID string) error {
	return errors.Join(data.Credentials.Discard(issueID), data.Ballots.Discard(issueID))
}
