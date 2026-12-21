package roles

// RootRole selects the rights of the root administrator. The operator sets it in the
// configuration, so that the root administrator can use the site exactly as people
// with fewer rights do (ROLE-10).
type RootRole string

const (
	// RootRoleAdmin gives the root administrator their normal rights.
	RootRoleAdmin RootRole = "admin"
	// RootRoleManager takes away the rights over the site and makes them a manager of
	// every issue, whether or not they are on its list.
	RootRoleManager RootRole = "manager"
	// RootRoleUser leaves only the rights of a site user, even on issues whose
	// manager list names them.
	RootRoleUser RootRole = "user"
)

// Person is what the site user list says about someone who has logged in.
type Person struct {
	Email string
	// SiteUser is false for someone who can log in but is not on the list. Such a
	// person has no rights at all, whatever an issue's lists say (ROLE-1).
	SiteUser      bool
	Administrator bool
	// RootRole is set only for the root administrator.
	RootRole RootRole
}

// Membership is what one issue's own lists say about a person.
type Membership struct {
	Manager bool
	Voter   bool
}

// The functions below are the role part of the table in ARCHITECTURE.md section 5.
// Rules that depend on an issue's state, such as editing only drafts, are applied
// by the issue itself.

// MayAdministerSite covers maintaining site users and administrators, creating
// issues, and reading the whole audit log.
func (person Person) MayAdministerSite() bool {
	return person.SiteUser && person.Administrator
}

// Manages reports whether the person is a manager of an issue, given what its lists
// say about them.
func (person Person) Manages(membership Membership) bool {
	switch person.RootRole {
	case RootRoleManager:
		return true
	case RootRoleUser:
		return false
	default:
		return person.SiteUser && membership.Manager
	}
}

// MayAdministerIssue covers everything done to one issue except voting: its text,
// voters, managers, state, and public flag, and reading its audit entries.
func (person Person) MayAdministerIssue(membership Membership) bool {
	return person.MayAdministerSite() || person.Manages(membership)
}

// MayVote is true only for listed voters. Administrators and managers have no
// vote by virtue of those roles (ROLE-8).
func (person Person) MayVote(membership Membership) bool {
	return person.SiteUser && membership.Voter
}

// MayViewPrivateResults covers results that are not tagged public (RES-3). The
// caller must also check that the issue is closed or archived.
func (person Person) MayViewPrivateResults(membership Membership) bool {
	return person.MayAdministerIssue(membership) || person.MayVote(membership)
}
