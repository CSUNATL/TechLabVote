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
	pageLoggedOut = "loggedout"
	pageResults   = "results"
	pageMessage   = "message"
	pageHome      = "home"
	pageUsers     = "users"
	pageIssue     = "issue"
	pageAudit     = "audit"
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
	// Content depends on the page.
	Content any
}

// pageSet holds the parsed templates by page name.
type pageSet map[string]*template.Template

// loadPages parses every page together with the common layout, so that a faulty
// template stops the program at startup.
func loadPages(files fs.FS) (pageSet, error) {
	pages := make(pageSet)
	for _, name := range []string{pageLoggedOut, pageResults, pageMessage, pageHome, pageUsers, pageIssue, pageAudit} {
		page, err := template.ParseFS(files, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, fmt.Errorf("load page %s: %w", name, err)
		}
		pages[name] = page
	}
	return pages, nil
}

// show sends a page. It is completed in memory first, so that a failure cannot
// leave the browser with half a page.
func (site *site) show(response http.ResponseWriter, status int, name string, data pageData) {
	data.Version = version.Current()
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
