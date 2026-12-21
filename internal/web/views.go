package web

import (
	"math/rand/v2"
	"net/http"
	"slices"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/issue"
	"vote.techlab.csun.edu/votingapp/internal/roles"
)

// usersContent is what the site user page shows.
type usersContent struct {
	Users             []roles.User
	RootAdministrator string
}

// showUsers lists the site users for administrators.
func (site *site) showUsers(response http.ResponseWriter, _ *http.Request, visitor visitor) {
	if !visitor.MayAdministerSite() {
		site.showDenied(response, visitor)
		return
	}
	content := usersContent{Users: site.Directory.Users(), RootAdministrator: site.RootAdministrator}
	site.show(response, http.StatusOK, pageUsers, pageData{Title: "Site users", Visitor: &visitor, Content: content})
}

// issueContent is what an issue's page shows.
type issueContent struct {
	Issue issue.Issue
	// Results have no options until they are revealed.
	Results issueResults
	SiteURL string
	// MayDelete offers deletion: to administrators, for archived issues.
	MayDelete bool
}

// showIssue shows the page for managing one issue, to its managers and to
// administrators. Voters vote on the home page, and must not see who the other
// voters are. The answer for an issue that does not exist is the same as for one
// the visitor may not see.
func (site *site) showIssue(response http.ResponseWriter, request *http.Request, visitor visitor) {
	shown, found := site.Issues.Find(request.PathValue("id"))
	if !found || !visitor.MayAdministerIssue(shown.MembershipOf(visitor.Email)) {
		site.showDenied(response, visitor)
		return
	}
	content := issueContent{
		Issue:     shown,
		Results:   resultsOf(shown),
		SiteURL:   "https://" + site.PublicHostname + "/",
		MayDelete: visitor.MayAdministerSite() && shown.State == issue.StateArchived,
	}
	site.show(response, http.StatusOK, pageIssue, pageData{Title: "Manage issue " + shown.ID, Visitor: &visitor, Content: content})
}

// votingOption is one choice on the voting form.
type votingOption struct {
	// Position is the option's place in the original order, counting from 1. It is
	// what a ballot refers to.
	Position int
	Text     string
}

// countedOption is one line of an issue's results.
type countedOption struct {
	Text  string
	Votes int
}

// issueResults are an issue's results, with the numbers that let voters judge them:
// how many people could vote, and how many of those were added late (RES-2).
type issueResults struct {
	// Options are in their original order.
	Options                 []countedOption
	VotesCounted            int
	EligibleVoters          int
	VotersAddedAfterOpening int
}

// resultsOf returns an issue's results, or no options and only zeros unless they
// are revealed.
func resultsOf(shown issue.Issue) issueResults {
	if !shown.State.ShowsResults() || len(shown.Counts) != len(shown.Options) {
		return issueResults{}
	}
	results := issueResults{
		EligibleVoters:          len(shown.Voters),
		VotersAddedAfterOpening: shown.VotersAddedAfterOpening,
	}
	for index, text := range shown.Options {
		results.Options = append(results.Options, countedOption{Text: text, Votes: shown.Counts[index]})
		results.VotesCounted += shown.Counts[index]
	}
	return results
}

// shuffled returns the options in a new random order each time, so that no option
// gains from being listed first or last (ISS-16).
func shuffled(options []string) []votingOption {
	reordered := make([]votingOption, 0, len(options))
	for index, text := range options {
		reordered = append(reordered, votingOption{Position: index + 1, Text: text})
	}
	rand.Shuffle(len(reordered), func(first, second int) {
		reordered[first], reordered[second] = reordered[second], reordered[first]
	})
	return reordered
}

// showSiteAudit shows the whole audit log to administrators (AUD-3).
func (site *site) showSiteAudit(response http.ResponseWriter, _ *http.Request, visitor visitor) {
	if !visitor.MayAdministerSite() {
		site.showDenied(response, visitor)
		return
	}
	entries, err := site.AuditLog.All()
	site.showAudit(response, visitor, "Audit log", entries, err)
}

// showIssueAudit shows one issue's entries to those who administer it (AUD-3).
func (site *site) showIssueAudit(response http.ResponseWriter, request *http.Request, visitor visitor) {
	shown, found := site.Issues.Find(request.PathValue("id"))
	if !found || !visitor.MayAdministerIssue(shown.MembershipOf(visitor.Email)) {
		site.showDenied(response, visitor)
		return
	}
	entries, err := site.AuditLog.ForIssue(shown.ID)
	site.showAudit(response, visitor, "Audit log of issue "+shown.ID, entries, err)
}

// showAudit shows entries, newest first, or reports that the log is unreadable or
// was altered.
func (site *site) showAudit(response http.ResponseWriter, visitor visitor, title string, entries []audit.Entry, err error) {
	if err != nil {
		site.logger.Error("audit log could not be read", "reason", err)
		site.showMessage(response, http.StatusInternalServerError, &visitor, title,
			"The audit log is damaged or was altered. Please tell the operator.")
		return
	}
	slices.Reverse(entries)
	site.show(response, http.StatusOK, pageAudit, pageData{Title: title, Visitor: &visitor, Content: entries})
}
