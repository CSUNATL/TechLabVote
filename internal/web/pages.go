package web

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"

	"vote.techlab.csun.edu/votingapp/internal/roles"
	"vote.techlab.csun.edu/votingapp/internal/version"
)

// Names of the page templates, without the ".html" ending.
const (
	pageLoggedOut   = "loggedout"
	pageResults     = "results"
	pageMessage     = "message"
	pageVote        = "vote"
	pageNothingOpen = "nothingopen"
	pageAdmin       = "admin"
	pageReference   = "reference"
	pageUsers       = "users"
	pageIssue       = "issue"
	pageAudit       = "audit"
	pageIntegrity   = "integrity"
)

// visitor is the logged-in person as pages and handlers see them.
type visitor struct {
	roles.Person
	AntiForgeryToken string
}

// pageData is what every template receives.
type pageData struct {
	Title string
	// Version identifies the running code. It is filled in by show, so that no page
	// can omit it.
	Version version.Version
	// Visitor is nil on pages shown without logging in.
	Visitor *visitor
	// Menu holds the links that depend on the visitor. It is filled in by show.
	Menu menu
	// NoHeading leaves out the page heading, for pages whose sections have their own.
	NoHeading bool
	// Content depends on the page.
	Content any
}

// pageSet holds the parsed templates by page name.
type pageSet map[string]*template.Template

// loadPages parses every page together with the common layout, so that a faulty
// template stops the program at startup.
func loadPages(files fs.FS) (pageSet, error) {
	pages := make(pageSet)
	for _, name := range []string{pageLoggedOut, pageResults, pageMessage, pageVote, pageNothingOpen, pageAdmin, pageReference, pageUsers, pageIssue, pageAudit, pageIntegrity} {
		page, err := template.ParseFS(files, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("load page %s: %w", name, err)
		}
		pages[name] = page
	}
	return pages, nil
}

// menu holds the links of the page header that depend on who is visiting.
type menu struct {
	// ResultsAddress leads to the results the visitor may see.
	ResultsAddress string
	// IntegrityAddress leads to the explanation of how votes are protected.
	IntegrityAddress string
	// Admin tells whether to link to the administration page.
	Admin bool
	// ManageAddress leads to the current issue's page for its managers, and is
	// empty for everyone else.
	ManageAddress string
}

// menuFor returns the header links for a visitor, or for the public if nil.
func (site *site) menuFor(visitor *visitor) menu {
	if visitor == nil {
		return menu{ResultsAddress: publicResultsPath, IntegrityAddress: publicIntegrityPath}
	}
	links := menu{ResultsAddress: memberResultsPath, IntegrityAddress: memberIntegrityPath, Admin: visitor.MayAdministerSite()}
	if current, exists := site.currentIssue(); exists && visitor.Manages(current.MembershipOf(visitor.Email)) {
		links.ManageAddress = issueAddress(current.ID)
	}
	return links
}

// show sends a page. It is completed in memory first, so that a failure cannot
// leave the browser with half a page.
func (site *site) show(response http.ResponseWriter, status int, name string, data pageData) {
	data.Version = version.Current()
	data.Menu = site.menuFor(data.Visitor)
	var page bytes.Buffer
	if err := site.pages[name].ExecuteTemplate(&page, "layout.html", data); err != nil {
		site.logger.Error("page could not be rendered", "page", name, "reason", err)
		http.Error(response, "Something went wrong.", http.StatusInternalServerError)
		return
	}
	response.Header().Set("Content-Type", "text/html; charset=utf-8")
	response.WriteHeader(status)
	page.WriteTo(response)
}

// showMessage sends a page consisting of a title and one sentence.
func (site *site) showMessage(response http.ResponseWriter, status int, visitor *visitor, title, message string) {
	site.show(response, status, pageMessage, pageData{Title: title, Visitor: visitor, Content: message})
}
