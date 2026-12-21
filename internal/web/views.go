package web

import (
	"math/rand/v2"
	"net/http"
	"slices"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/issue"
	"vote.techlab.csun.edu/votingapp/internal/roles"
)

// maySee reports whether a person may see an issue at all. Voters do not see
// drafts, whose wording is not settled.
func maySee(person roles.Person, shown issue.Issue) bool {
	membership := shown.MembershipOf(person.Email)
	if person.MayAdministerIssue(membership) {
		return true
	}
	return person.MayVote(membership) && shown.State != issue.StateDraft
}

// issueSummary is one line of the home page.
type issueSummary struct {
	Issue      issue.Issue
	Membership roles.Membership
}

// homeContent is what the home page shows.
type homeContent struct {
	// Issues are those the visitor may see, newest first.
	Issues []issueSummary
	// MayCreate tells whether to offer the form for a new issue.
	MayCreate bool
}

// showHome lists the visitor's issues. It is where a login ends, so it also
// records the root administrator's first login.
func (site *site) showHome(response http.ResponseWriter, _ *http.Request, visitor visitor) {
	if err := site.Directory.RecordLogin(visitor.Email); err != nil {
		// Their rights do not depend on the record, so the page is still shown.
		site.logger.Error("root administrator's record could not be stored", "reason", err)
	}

	content := homeContent{MayCreate: visitor.MayAdministerSite()}
	for _, existing := range site.Issues.All() {
		if existing.State != issue.StateArchived {
			content.MayCreate = false
		}
		if maySee(visitor.Person, existing) {
			content.Issues = append(content.Issues, issueSummary{existing, existing.MembershipOf(visitor.Email)})
		}
	}
	slices.Reverse(content.Issues)
	site.show(response, http.StatusOK, pageHome, pageData{Title: "Issues", Visitor: &visitor, Content: content})
}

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
	// ShuffledOptions are the options in random order, for a visitor who is a voter,
	// and empty for anyone else.
	ShuffledOptions []string
	// MayAdminister tells whether to show the lists and controls. Voters must not
	// see who the other voters are.
	MayAdminister bool
	SiteURL       string
}

// showIssue shows one issue to those concerned. The answer for an issue that does
// not exist is the same as for one the visitor may not see.
func (site *site) showIssue(response http.ResponseWriter, request *http.Request, visitor visitor) {
	shown, found := site.Issues.Find(request.PathValue("id"))
	if !found || !maySee(visitor.Person, shown) {
		site.showDenied(response, visitor)
		return
	}
	membership := shown.MembershipOf(visitor.Email)
	content := issueContent{
		Issue:         shown,
		MayAdminister: visitor.MayAdministerIssue(membership),
		SiteURL:       "https://" + site.PublicHostname + "/",
	}
	if visitor.MayVote(membership) {
		content.ShuffledOptions = shuffled(shown.Options)
	}
	site.show(response, http.StatusOK, pageIssue, pageData{Title: "Issue " + shown.ID, Visitor: &visitor, Content: content})
}

// shuffled returns the options in a new random order each time, so that no option
// gains from being listed first or last (ISS-16).
func shuffled(options []string) []string {
	reordered := slices.Clone(options)
	rand.Shuffle(len(reordered), func(first, second int) {
		reordered[first], reordered[second] = reordered[second], reordered[first]
	})
	return reordered
}

// publicResult is what the public may know about an issue. It is a separate type,
// so that voter and manager lists cannot reach the public page by mistake.
type publicResult struct {
	ID      string
	Text    string
	Options []string
}

// showPublicResults shows issues whose results are public to anyone, without a
// login, newest first (RES-5). An issue disappears from it while reopened.
func (site *site) showPublicResults(response http.ResponseWriter, _ *http.Request) {
	var results []publicResult
	for _, existing := range site.Issues.All() {
		finished := existing.State == issue.StateClosed || existing.State == issue.StateArchived
		if existing.ResultsPublic && finished {
			results = append(results, publicResult{existing.ID, existing.Text, existing.Options})
		}
	}
	slices.Reverse(results)
	site.show(response, http.StatusOK, pageResults, pageData{Title: "Public results", Content: results})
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
