package web

import (
	"net/http"
	"slices"

	"vote.techlab.csun.edu/votingapp/internal/issue"
)

// Addresses of the pages reached from the menu.
const (
	adminPath           = "/u/admin"
	memberResultsPath   = "/u/results"
	publicResultsPath   = "/results"
	memberIntegrityPath = "/u/integrity"
	publicIntegrityPath = "/integrity"
)

// currentIssue returns the issue that is not finished, if there is one. There is
// never more than one, as a new issue can only be created once the last one is
// finished.
func (site *site) currentIssue() (issue.Issue, bool) {
	for _, existing := range site.Issues.All() {
		if !existing.State.IsFinished() {
			return existing, true
		}
	}
	return issue.Issue{}, false
}

// voteContent is what the voting page shows: the question and the form, and
// nothing about administering the issue, whoever the voter is.
type voteContent struct {
	Issue issue.Issue
	// Options are in a new random order each time (ISS-16).
	Options []votingOption
	// HasCredential tells whether the voter has obtained their credential, which
	// happens when they submit their first vote; whether a ballot followed is unknown. Without the ballot access key it belongs to, the page
	// then offers only to restore the key file.
	HasCredential bool
}

// showHome is where every login ends, so that voters need no further click. A
// voter on the open issue sees the voting page, also if they are an administrator.
// Other administrators go to the administration page, and everyone else learns
// that there is nothing to vote on. It also records the root administrator's
// first login.
func (site *site) showHome(response http.ResponseWriter, request *http.Request, visitor visitor) {
	if err := site.Directory.RecordLogin(visitor.Email); err != nil {
		// Their rights do not depend on the record, so the page is still shown.
		site.logger.Error("root administrator's record could not be stored", "reason", err)
	}

	current, exists := site.currentIssue()
	if exists && current.State == issue.StateOpen && visitor.MayVote(current.MembershipOf(visitor.Email)) {
		site.showVote(response, visitor, current)
		return
	}
	if visitor.MayAdministerSite() {
		http.Redirect(response, request, adminPath, http.StatusSeeOther)
		return
	}
	site.show(response, http.StatusOK, pageNothingOpen, pageData{Title: "No voting open", Visitor: &visitor})
}

// showVote shows the voting page for the open issue.
func (site *site) showVote(response http.ResponseWriter, visitor visitor, open issue.Issue) {
	hasCredential, err := site.Credentials.HasIssued(open.ID, visitor.Email)
	if err != nil {
		// Guessing could lead the page to make a second ballot access key, which the
		// server would refuse.
		site.logger.Error("issuance record could not be read", "reason", err)
		site.showMessage(response, http.StatusInternalServerError, &visitor, "Vote",
			"The server could not load your ballot. Please try again later.")
		return
	}
	content := voteContent{Issue: open, Options: shuffled(open.Options), HasCredential: hasCredential}
	site.show(response, http.StatusOK, pageVote, pageData{Title: "Vote", Visitor: &visitor, Content: content, NoHeading: true})
}

// adminContent is what the administration page shows.
type adminContent struct {
	// Current is the issue that is not archived; HasCurrent tells whether it exists.
	Current    issue.Issue
	HasCurrent bool
	// Past are the archived and void issues, newest first.
	Past []issue.Issue
}

// showAdmin gives administrators the current issue, or the form for a new one,
// and the way to the site users, the audit log, and past issues.
func (site *site) showAdmin(response http.ResponseWriter, _ *http.Request, visitor visitor) {
	if !visitor.MayAdministerSite() {
		site.showDenied(response, visitor)
		return
	}
	var content adminContent
	for _, existing := range site.Issues.All() {
		if existing.State.IsFinished() {
			content.Past = append(content.Past, existing)
		} else {
			content.Current, content.HasCurrent = existing, true
		}
	}
	slices.Reverse(content.Past)
	site.show(response, http.StatusOK, pageAdmin, pageData{Title: "Administration", Visitor: &visitor, Content: content})
}

// showMemberResults shows the results a logged-in person may see: public ones,
// and private ones of issues they vote on or administer (RES-3), newest first.
func (site *site) showMemberResults(response http.ResponseWriter, _ *http.Request, visitor visitor) {
	results := site.revealedResults(func(revealed issue.Issue) (visible, private bool) {
		if revealed.ResultsPublic {
			return true, false
		}
		return visitor.MayViewPrivateResults(revealed.MembershipOf(visitor.Email)), true
	})
	site.show(response, http.StatusOK, pageResults, pageData{Title: "Results", Visitor: &visitor, Content: results})
}

// showPublicResults shows issues whose results are public to anyone, without a
// login, newest first (RES-5).
func (site *site) showPublicResults(response http.ResponseWriter, _ *http.Request) {
	results := site.revealedResults(func(revealed issue.Issue) (visible, private bool) {
		return revealed.ResultsPublic, false
	})
	site.show(response, http.StatusOK, pageResults, pageData{Title: "Public results", Content: results})
}

// shownResult is what a results page may know about an issue. It is a separate
// type, so that voter and manager lists cannot reach the page by mistake.
type shownResult struct {
	ID      string
	Text    string
	Results issueResults
	// Private marks results that not everyone may see.
	Private bool
}

// revealedResults returns the results of all issues that have been revealed and
// that the given rule makes visible, newest first.
func (site *site) revealedResults(rule func(revealed issue.Issue) (visible, private bool)) []shownResult {
	var results []shownResult
	for _, existing := range site.Issues.All() {
		if !existing.State.ShowsResults() {
			continue
		}
		if visible, private := rule(existing); visible {
			results = append(results, shownResult{existing.ID, existing.Text, resultsOf(existing), private})
		}
	}
	slices.Reverse(results)
	return results
}
