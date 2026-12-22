// Package web turns the application's rules into pages and forms. It decides what
// each visitor is shown; whether a change is allowed is decided by the packages
// that make it.
package web

import (
	"fmt"
	"log/slog"
	"net/http"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/auth"
	"vote.techlab.csun.edu/votingapp/internal/ballot"
	"vote.techlab.csun.edu/votingapp/internal/credential"
	"vote.techlab.csun.edu/votingapp/internal/issue"
	"vote.techlab.csun.edu/votingapp/internal/roles"
	assets "vote.techlab.csun.edu/votingapp/web"
)

// maximumRequestBytes limits what a request may upload. It leaves room for lists
// of tens of thousands of addresses.
const maximumRequestBytes = 1 << 20

// maximumAnonymousRequestBytes limits requests that need no login. The largest, a
// ballot, takes about one kilobyte.
const maximumAnonymousRequestBytes = 8 << 10

// Parts are the components the pages present.
type Parts struct {
	PublicHostname    string
	RootAdministrator string
	Login             *auth.Authenticator
	Directory         *roles.Directory
	Issues            *issue.Registry
	AuditLog          *audit.Log
	Credentials       *credential.Issuer
	Ballots           *ballot.Box
	// Logger must never be given identities or network addresses.
	Logger *slog.Logger
}

// site is Parts with the loaded pages.
type site struct {
	Parts
	logger *slog.Logger
	pages  pageSet
	// keyRequests and lookupRequests limit the anonymous endpoints other than the
	// one for ballots; see ratelimit.go.
	keyRequests, lookupRequests *rateLimiter
	// challenges makes the fresh values that ballot lookups sign.
	challenges *challengeMaker
}

// New returns the handler for the whole site.
func New(parts Parts) (http.Handler, error) {
	pages, err := loadPages(assets.Files)
	if err != nil {
		return nil, err
	}
	static, err := newStaticHandler()
	if err != nil {
		return nil, fmt.Errorf("load static files: %w", err)
	}
	site := &site{
		Parts: parts, logger: parts.Logger, pages: pages,
		keyRequests:    newRateLimiter(keyRequestsPerMinute),
		lookupRequests: newRateLimiter(lookupRequestsPerMinute),
		challenges:     newChallengeMaker(),
	}

	parts.Login.ShowMessage = func(response http.ResponseWriter, status int, title, message string) {
		site.showMessage(response, status, nil, title, message)
	}

	routes := http.NewServeMux()
	routes.HandleFunc("GET "+auth.AfterLogoutPath+"{$}", enterSite)
	routes.HandleFunc("GET "+auth.LoggedOutPath, site.showLoggedOut)
	routes.HandleFunc("GET "+publicResultsPath, site.showPublicResults)
	routes.HandleFunc("GET "+publicIntegrityPath, site.showPublicIntegrity)
	routes.HandleFunc("/", site.showNotFound)
	routes.Handle("GET /static/", static)
	routes.HandleFunc("GET "+auth.LoginPath, parts.Login.BeginLogin)
	routes.HandleFunc("GET "+auth.CallbackPath, parts.Login.CompleteLogin)
	routes.HandleFunc("GET /anon/issues/{id}/key", anonymousOnly(site.rateLimited(site.keyRequests, site.showSigningKey)))
	routes.HandleFunc("POST /anon/issues/{id}/ballot", anonymousOnly(site.castBallot))
	routes.HandleFunc("GET /anon/issues/{id}/challenge", anonymousOnly(site.rateLimited(site.lookupRequests, site.giveChallenge)))
	routes.HandleFunc("POST /anon/issues/{id}/ballot/lookup", anonymousOnly(site.rateLimited(site.lookupRequests, site.lookUpBallot)))
	routes.HandleFunc("POST /u/logout", parts.Login.Logout)
	routes.Handle("/u/", parts.Login.RequireSession(site.memberRoutes()))

	return site.recoverFromPanic(withSecurityHeaders(http.MaxBytesHandler(routes, maximumRequestBytes))), nil
}

// memberRoutes returns the addresses that need a login.
func (site *site) memberRoutes() http.Handler {
	routes := http.NewServeMux()
	routes.HandleFunc("/u/", site.showNotFound)
	routes.Handle("GET "+auth.HomePath+"{$}", site.forMembers(site.showHome))

	routes.Handle("GET "+adminPath, site.forMembers(site.showAdmin))
	routes.Handle("GET "+memberResultsPath, site.forMembers(site.showMemberResults))
	routes.Handle("GET "+memberIntegrityPath, site.forMembers(site.showMemberIntegrity))
	routes.Handle("GET /u/users", site.forMembers(site.showUsers))
	routes.Handle("POST /u/users/add", site.forMembers(site.addUsers))
	routes.Handle("POST /u/users/remove", site.changeUser(site.Directory.RemoveUser))
	routes.Handle("POST /u/users/promote", site.changeUser(site.Directory.PromoteAdministrator))
	routes.Handle("POST /u/users/demote", site.changeUser(site.Directory.DemoteAdministrator))
	routes.Handle("GET /u/audit", site.forMembers(site.showSiteAudit))

	routes.Handle("POST /u/issues", site.forMembers(site.createIssue))
	routes.Handle("GET /u/issues/{id}", site.forMembers(site.showIssue))
	routes.Handle("POST /u/issues/{id}/credential", site.forMembers(site.issueCredential))
	routes.Handle("GET /u/issues/{id}/audit", site.forMembers(site.showIssueAudit))
	routes.Handle("POST /u/issues/{id}/edit", site.changeIssue(site.editIssue))
	routes.Handle("POST /u/issues/{id}/open", site.changeIssue(ignoringForm(site.Issues.Open)))
	routes.Handle("POST /u/issues/{id}/close", site.changeIssue(ignoringForm(site.Issues.Close)))
	routes.Handle("POST /u/issues/{id}/reveal", site.changeIssue(ignoringForm(site.Issues.Reveal)))
	routes.Handle("POST /u/issues/{id}/reopen", site.changeIssue(ignoringForm(site.Issues.Reopen)))
	routes.Handle("POST /u/issues/{id}/archive", site.changeIssue(ignoringForm(site.Issues.Archive)))
	routes.Handle("GET /u/issues/{id}/reference", site.forMembers(site.showReference))
	routes.Handle("POST /u/issues/{id}/reference", site.changeIssue(site.setReference))
	routes.Handle("POST /u/issues/{id}/reference/remove", site.changeIssue(site.removeReference))
	routes.Handle("POST /u/issues/{id}/delete", site.changeIssue(ignoringForm(site.Issues.Delete)))
	routes.Handle("POST /u/issues/{id}/make-public", site.changeIssue(site.makeResultsPublic))
	routes.Handle("POST /u/issues/{id}/make-private", site.changeIssue(site.makeResultsPrivate))
	routes.Handle("POST /u/issues/{id}/voters/add", site.changeIssue(site.addVoters))
	routes.Handle("POST /u/issues/{id}/voters/remove", site.changeIssue(withFormEmail(site.Issues.RemoveVoter)))
	routes.Handle("POST /u/issues/{id}/managers/promote", site.changeIssue(withFormEmail(site.Issues.PromoteManager)))
	routes.Handle("POST /u/issues/{id}/managers/demote", site.changeIssue(withFormEmail(site.Issues.DemoteManager)))
	return routes
}

// enterSite handles the bare address of the site. It leads to the home page, which
// sends anyone not logged in straight to the login. People returning from a logout
// are the exception: campus login might otherwise log them in again at once.
func enterSite(response http.ResponseWriter, request *http.Request) {
	destination := auth.HomePath
	if request.URL.Query().Get("state") == auth.AfterLogoutState {
		destination = auth.LoggedOutPath
	}
	http.Redirect(response, request, destination, http.StatusSeeOther)
}

// showLoggedOut confirms a logout.
func (site *site) showLoggedOut(response http.ResponseWriter, _ *http.Request) {
	site.show(response, http.StatusOK, pageLoggedOut, pageData{Title: "Logged out"})
}

// showNotFound answers requests for addresses that do not exist.
func (site *site) showNotFound(response http.ResponseWriter, _ *http.Request) {
	site.showMessage(response, http.StatusNotFound, nil, "Page not found", "There is no page at this address.")
}
