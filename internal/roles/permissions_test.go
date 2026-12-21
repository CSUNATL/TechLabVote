package roles

import "testing"

// TestPermissionTable states the expected rights of every kind of person.
func TestPermissionTable(t *testing.T) {
	type rights struct{ site, issue, vote, results bool }
	administrator := Person{SiteUser: true, Administrator: true}
	siteUser := Person{SiteUser: true}
	outsider := Person{}
	rootAsManager := Person{SiteUser: true, RootRole: RootRoleManager}
	rootAsUser := Person{SiteUser: true, RootRole: RootRoleUser}
	manager, voter := Membership{Manager: true}, Membership{Voter: true}

	cases := []struct {
		description string
		person      Person
		membership  Membership
		expected    rights
	}{
		{"administrator", administrator, Membership{}, rights{site: true, issue: true, results: true}},
		{"administrator who votes", administrator, voter, rights{site: true, issue: true, vote: true, results: true}},
		{"manager", siteUser, manager, rights{issue: true, results: true}},
		{"voter", siteUser, voter, rights{vote: true, results: true}},
		{"manager who votes", siteUser, Membership{Manager: true, Voter: true}, rights{issue: true, vote: true, results: true}},
		{"unrelated site user", siteUser, Membership{}, rights{}},
		{"root as manager, not listed", rootAsManager, Membership{}, rights{issue: true, results: true}},
		{"root as manager who votes", rootAsManager, voter, rights{issue: true, vote: true, results: true}},
		{"root as user, listed as manager", rootAsUser, manager, rights{}},
		{"root as user who votes", rootAsUser, voter, rights{vote: true, results: true}},
		{"outsider", outsider, Membership{}, rights{}},
		{"listed on the issue but no longer a site user", outsider, Membership{Manager: true, Voter: true}, rights{}},
	}
	for _, testCase := range cases {
		actual := rights{
			site:    testCase.person.MayAdministerSite(),
			issue:   testCase.person.MayAdministerIssue(testCase.membership),
			vote:    testCase.person.MayVote(testCase.membership),
			results: testCase.person.MayViewPrivateResults(testCase.membership),
		}
		if actual != testCase.expected {
			t.Errorf("%s: rights = %+v, expected %+v", testCase.description, actual, testCase.expected)
		}
	}
}
