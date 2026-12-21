package web

import (
	"bytes"
	"errors"
	"html/template"
	"io"
	"net/http"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"

	"vote.techlab.csun.edu/votingapp/internal/issue"
)

// markdown converts reference material to HTML. goldmark leaves out raw HTML and
// links with dangerous schemes such as javascript: unless told otherwise, so the
// result is safe to place in a page; the Content-Security-Policy would also block
// any script. GitHub's extensions add tables, strikethrough, and task lists.
var markdown = goldmark.New(goldmark.WithExtensions(extension.GFM))

// renderMarkdown returns reference material as HTML.
func renderMarkdown(source string) (template.HTML, error) {
	var output bytes.Buffer
	if err := markdown.Convert([]byte(source), &output); err != nil {
		return "", err
	}
	// goldmark escapes everything it does not convert, as checked by the tests.
	return template.HTML(output.String()), nil
}

// referenceContent is what the reference material page shows.
type referenceContent struct {
	Material template.HTML
}

// showReference shows an issue's reference material to those who may see the
// issue: its voters once it is open, and those who administer it.
func (site *site) showReference(response http.ResponseWriter, request *http.Request, visitor visitor) {
	shown, found := site.Issues.Find(request.PathValue("id"))
	membership := shown.MembershipOf(visitor.Email)
	mayRead := visitor.MayAdministerIssue(membership) || (visitor.MayVote(membership) && shown.State != issue.StateDraft)
	if !found || !mayRead || shown.Reference == "" {
		site.showDenied(response, visitor)
		return
	}
	material, err := renderMarkdown(shown.Reference)
	if err != nil {
		site.logger.Error("reference material could not be rendered", "reason", err)
		site.showMessage(response, http.StatusInternalServerError, &visitor, "Reference material",
			"The reference material could not be shown. Please tell the operator.")
		return
	}
	title := "Reference Material: " + shown.ReferenceTitle
	site.show(response, http.StatusOK, pageReference, pageData{Title: title, Visitor: &visitor, Content: referenceContent{material}})
}

// setReference handles the form that attaches a Markdown file and its title.
func (site *site) setReference(request *http.Request, actor, id string) error {
	file, _, err := request.FormFile("file")
	if err != nil {
		return errors.New("choose a Markdown file")
	}
	defer file.Close()
	contents, err := io.ReadAll(file)
	if err != nil {
		return errors.New("the file could not be read")
	}
	if len(contents) == 0 {
		return errors.New("the file is empty")
	}
	return site.Issues.SetReference(actor, id, request.PostFormValue("title"), string(contents))
}

// removeReference handles the button that removes reference material.
func (site *site) removeReference(_ *http.Request, actor, id string) error {
	return site.Issues.SetReference(actor, id, "", "")
}
