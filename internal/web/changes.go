package web

import (
	"errors"
	"net/http"
	"strings"

	"vote.techlab.csun.edu/votingapp/internal/auth"
	"vote.techlab.csun.edu/votingapp/internal/email"
	"vote.techlab.csun.edu/votingapp/internal/issue"
	"vote.techlab.csun.edu/votingapp/internal/roles"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

// Every change ends in a redirect to a page, so that reloading does not repeat it.

// addUsers handles the form for adding site users.
func (site *site) addUsers(response http.ResponseWriter, request *http.Request, visitor visitor) {
	addresses, err := email.ParseList(request.PostFormValue("emails"))
	if err == nil {
		_, err = site.Directory.AddUsers(visitor.Email, addresses)
	}
	site.finishUserChange(response, request, visitor, err)
}

// changeUser handles a form that names one site user in the field "email".
func (site *site) changeUser(change func(actor, emailAddress string) error) http.Handler {
	return site.forMembers(func(response http.ResponseWriter, request *http.Request, visitor visitor) {
		emailAddress, err := formEmail(request)
		if err == nil {
			err = change(visitor.Email, emailAddress)
		}
		site.finishUserChange(response, request, visitor, err)
	})
}

// finishUserChange returns to the user list, or to the home page if visitors have
// just given up their own right to see that list.
func (site *site) finishUserChange(response http.ResponseWriter, request *http.Request, visitor visitor, err error) {
	if err != nil {
		site.showRefusal(response, visitor, err)
		return
	}
	destination := auth.HomePath
	if site.Directory.Identify(visitor.Email).MayAdministerSite() {
		destination = "/u/users"
	}
	http.Redirect(response, request, destination, http.StatusSeeOther)
}

// createIssue handles the form for a new issue.
func (site *site) createIssue(response http.ResponseWriter, request *http.Request, visitor visitor) {
	created, err := site.Issues.Create(visitor.Email, request.PostFormValue("text"), formOptions(request))
	if err != nil {
		site.showRefusal(response, visitor, err)
		return
	}
	http.Redirect(response, request, issueAddress(created.ID), http.StatusSeeOther)
}

// issueChange makes one change to an issue, taking what it needs from the form.
type issueChange func(request *http.Request, actor, id string) error

// changeIssue handles a form that changes the issue named in the address. It then
// returns to the issue, or to the home page if visitors have just given up their
// own right to manage it.
func (site *site) changeIssue(change issueChange) http.Handler {
	return site.forMembers(func(response http.ResponseWriter, request *http.Request, visitor visitor) {
		id := request.PathValue("id")
		if err := change(request, visitor.Email, id); err != nil {
			site.showRefusal(response, visitor, err)
			return
		}
		destination := auth.HomePath
		if changed, found := site.Issues.Find(id); found && visitor.MayAdministerIssue(changed.MembershipOf(visitor.Email)) {
			destination = issueAddress(id)
		}
		http.Redirect(response, request, destination, http.StatusSeeOther)
	})
}

// ignoringForm adapts a change that needs nothing from the form.
func ignoringForm(change func(actor, id string) error) issueChange {
	return func(_ *http.Request, actor, id string) error { return change(actor, id) }
}

// withFormEmail adapts a change to one person, named in the field "email".
func withFormEmail(change func(actor, id, emailAddress string) error) issueChange {
	return func(request *http.Request, actor, id string) error {
		emailAddress, err := formEmail(request)
		if err != nil {
			return err
		}
		return change(actor, id, emailAddress)
	}
}

func (site *site) editIssue(request *http.Request, actor, id string) error {
	return site.Issues.Edit(actor, id, request.PostFormValue("text"), formOptions(request))
}

func (site *site) makeResultsPublic(_ *http.Request, actor, id string) error {
	return site.Issues.SetResultsPublic(actor, id, true)
}

func (site *site) makeResultsPrivate(_ *http.Request, actor, id string) error {
	return site.Issues.SetResultsPublic(actor, id, false)
}

func (site *site) addVoters(request *http.Request, actor, id string) error {
	addresses, err := email.ParseList(request.PostFormValue("emails"))
	if err != nil {
		return err
	}
	_, err = site.Issues.AddVoters(actor, id, addresses)
	return err
}

// formEmail returns the normalised address in the field "email".
func formEmail(request *http.Request) (string, error) {
	emailAddress, err := email.Normalize(strings.TrimSpace(request.PostFormValue("email")))
	if err != nil {
		return "", errors.New("that is not an email address")
	}
	return emailAddress, nil
}

// formOptions returns the lines of the field "options" that are not blank.
func formOptions(request *http.Request) []string {
	var options []string
	for line := range strings.Lines(request.PostFormValue("options")) {
		if option := strings.TrimSpace(line); option != "" {
			options = append(options, option)
		}
	}
	return options
}

// issueAddress returns the address of an issue's page.
func issueAddress(id string) string {
	return "/u/issues/" + id
}

// showRefusal explains why a change was not made. A storage failure is logged for
// the operator, and the visitor learns only that it happened.
func (site *site) showRefusal(response http.ResponseWriter, visitor visitor, err error) {
	switch {
	case errors.Is(err, store.ErrUnavailable):
		site.logger.Error("change could not be stored", "reason", err)
		site.showMessage(response, http.StatusInternalServerError, &visitor, "Not saved",
			"The server could not save this change. Please tell the operator.")
	case errors.Is(err, issue.ErrNotPermitted), errors.Is(err, roles.ErrNotAdministrator):
		site.showDenied(response, visitor)
	default:
		site.showMessage(response, http.StatusBadRequest, &visitor, "Not done",
			"Nothing was changed: "+err.Error()+". Use your browser's Back button to return to the form.")
	}
}
