package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
)

// uploadReference posts the reference material form, as a browser sends it.
func (browser *browser) uploadReference(title, contents string) result {
	browser.t.Helper()
	token := tokenPattern.FindStringSubmatch(browser.get(memberResultsPath).body)[1]
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	form.WriteField("anti_forgery_token", token)
	form.WriteField("title", title)
	file, err := form.CreateFormFile("file", "background.md")
	must(browser.t, err)
	file.Write([]byte(contents))
	must(browser.t, form.Close())
	request, err := http.NewRequest(http.MethodPost, browser.site.server.URL+"/u/issues/1/reference", &body)
	must(browser.t, err)
	request.Header.Set("Content-Type", form.FormDataContentType())
	return browser.send(request)
}

func TestReferenceMaterial(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	voter := site.logIn(t, bob)

	material := "# Background\n\n| Cost | Time |\n|---|---|\n| low | long |\n\n" +
		"<script>alert(1)</script>\n\n[bad](javascript:alert(1)) [good](https://example.edu/)\n"
	if uploaded := admin.uploadReference("Paint costs", material); uploaded.status != http.StatusSeeOther {
		t.Fatalf("upload: status %d: %s", uploaded.status, uploaded.body)
	}
	expectContains(t, admin.get("/u/issues/1"), "Reference Material: Paint costs", "Replace reference material")
	if draft := voter.get("/u/issues/1/reference"); draft.status != http.StatusForbidden {
		t.Errorf("a voter read the material of a draft: status %d", draft.status)
	}

	admin.mustPost("/u/issues/1/open", nil)
	expectContains(t, voter.get("/u/"), `href="/u/issues/1/reference">Reference Material: Paint costs</a>`)
	page := voter.get("/u/issues/1/reference")
	expectContains(t, page, "<h1>Reference Material: Paint costs</h1>", "<h1>Background</h1>", "<td>low</td>",
		`href="https://example.edu/"`, `<a href="/u/">Back to vote</a>`)
	expectLacks(t, page, "<script>alert", "javascript:")
	if refused := admin.uploadReference("Changed", "# New"); refused.status != http.StatusBadRequest {
		t.Errorf("material changed after opening: status %d", refused.status)
	}
	if outsider := site.logIn(t, alice).get("/u/issues/1/reference"); outsider.status != http.StatusOK {
		t.Errorf("the issue's manager cannot read it: status %d", outsider.status)
	}
}

func TestReferenceMaterialCanBeRemovedFromDraft(t *testing.T) {
	site := newTestSite(t)
	admin := site.logIn(t, root)
	site.createIssue(t, admin)
	if refused := admin.uploadReference(" ", "# Text"); refused.status != http.StatusBadRequest || !strings.Contains(refused.body, "title") {
		t.Errorf("material without a title: status %d", refused.status)
	}
	admin.uploadReference("Notes", "# Notes")
	admin.mustPost("/u/issues/1/reference/remove", nil)
	expectLacks(t, admin.get("/u/issues/1"), "Reference Material: Notes")
	expectContains(t, admin.get("/u/audit"), "reference material removed")
}
