package web

import "net/http"

// integrityTitle is the heading of the page that explains to voters how
// their vote is protected. Its text is in web/templates/integrity.html and must
// claim no more than ARCHITECTURE.md section 2 supports.
const integrityTitle = "Site Integrity"

// showPublicIntegrity shows the explanation to anyone, so that voters can read it
// before they log in.
func (site *site) showPublicIntegrity(response http.ResponseWriter, _ *http.Request) {
	site.show(response, http.StatusOK, pageIntegrity, pageData{Title: integrityTitle})
}

// showMemberIntegrity shows the same explanation with the menu of a logged-in
// person, who would otherwise appear to be logged out while reading it.
func (site *site) showMemberIntegrity(response http.ResponseWriter, _ *http.Request, visitor visitor) {
	site.show(response, http.StatusOK, pageIntegrity, pageData{Title: integrityTitle, Visitor: &visitor})
}
