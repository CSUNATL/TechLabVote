package roles

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"vote.techlab.csun.edu/votingapp/internal/audit"
	"vote.techlab.csun.edu/votingapp/internal/store"
)

const (
	root  = "root@example.edu"
	alice = "alice@example.edu"
	bob   = "bob@example.edu"
)

// testSite is a directory with the parts it depends on.
type testSite struct {
	*Directory
	path  string
	store *store.Store
	log   *audit.Log
	// active holds the roles people have on unarchived issues.
	active map[string]Membership
}

// newTestSite returns a site on which nobody but the root administrator is known.
func newTestSite(t *testing.T) *testSite {
	t.Helper()
	site := &testSite{path: t.TempDir()}
	if err := os.Chmod(site.path, 0o700); err != nil {
		t.Fatal(err)
	}
	site.open(t)
	t.Cleanup(func() { site.store.Close() })
	return site
}

// open loads the site from disk, as at startup.
func (site *testSite) open(t *testing.T) {
	t.Helper()
	var err error
	if site.store, err = store.Open(site.path, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if site.log, err = audit.Open(site.store); err != nil {
		t.Fatal(err)
	}
	activeMembership := func(emailAddress string) Membership { return site.active[emailAddress] }
	if site.Directory, err = OpenDirectory(site.store, site.log, root, RootRoleAdmin, activeMembership); err != nil {
		t.Fatal(err)
	}
}

func (site *testSite) mustAdd(t *testing.T, emailAddresses ...string) {
	t.Helper()
	if _, err := site.AddUsers(root, emailAddresses); err != nil {
		t.Fatal(err)
	}
}

func (site *testSite) mustPromote(t *testing.T, emailAddress string) {
	t.Helper()
	if err := site.PromoteAdministrator(root, emailAddress); err != nil {
		t.Fatal(err)
	}
}

func expectError(t *testing.T, description string, actual, expected error) {
	t.Helper()
	if !errors.Is(actual, expected) {
		t.Errorf("%s: error = %v, expected %v", description, actual, expected)
	}
}

func TestListSurvivesRestart(t *testing.T) {
	site := newTestSite(t)
	site.mustAdd(t, bob, alice)
	site.mustPromote(t, alice)
	site.store.Close()
	site.open(t)
	expected := []User{{alice, true}, {bob, false}, {root, true}}
	if users := site.Users(); !reflect.DeepEqual(users, expected) {
		t.Errorf("users = %v, expected %v", users, expected)
	}
}

func TestAddUsersReportsOnlyNewOnes(t *testing.T) {
	site := newTestSite(t)
	site.mustAdd(t, alice)
	added, err := site.AddUsers(root, []string{alice, bob, bob, root})
	if err != nil || !reflect.DeepEqual(added, []string{bob}) {
		t.Errorf("added %v, error %v", added, err)
	}
	if _, err := site.AddUsers(root, []string{"Carol@Example.edu"}); err == nil {
		t.Error("an address that was not normalised was accepted")
	}
}

func TestAddingAgainKeepsAdministratorRight(t *testing.T) {
	site := newTestSite(t)
	site.mustAdd(t, alice)
	site.mustPromote(t, alice)
	site.mustAdd(t, alice, bob)
	if !site.Identify(alice).Administrator {
		t.Error("adding an administrator again demoted them")
	}
}

func TestRootAdministratorCannotLoseRights(t *testing.T) {
	site := newTestSite(t)
	site.mustAdd(t, alice)
	site.mustPromote(t, alice)
	if err := site.RecordLogin(root); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{alice, root} {
		expectError(t, "demotion by "+actor, site.DemoteAdministrator(actor, root), ErrRootAdministrator)
		expectError(t, "removal by "+actor, site.RemoveUser(actor, root), ErrRootAdministrator)
	}

	// Even stored data that says otherwise must have no effect.
	if err := site.store.WriteJSON(usersName, userList{Users: []User{{root, false}}}); err != nil {
		t.Fatal(err)
	}
	site.store.Close()
	site.open(t)
	if !site.Identify(root).MayAdministerSite() {
		t.Error("stored data removed the root administrator's rights")
	}
}

func TestRecordLoginStoresOnlyRootAdministrator(t *testing.T) {
	site := newTestSite(t)
	for _, emailAddress := range []string{alice, root, root} {
		if err := site.RecordLogin(emailAddress); err != nil {
			t.Fatal(err)
		}
	}
	var stored userList
	if err := site.store.ReadJSON(usersName, &stored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stored.Users, []User{{root, true}}) {
		t.Errorf("stored users = %v", stored.Users)
	}
}

func TestOnlyAdministratorsMakeChanges(t *testing.T) {
	site := newTestSite(t)
	site.mustAdd(t, alice, bob)
	for _, actor := range []string{alice, "stranger@example.edu", ""} {
		_, err := site.AddUsers(actor, []string{"new@example.edu"})
		expectError(t, "add", err, ErrNotAdministrator)
		expectError(t, "remove", site.RemoveUser(actor, bob), ErrNotAdministrator)
		expectError(t, "promote", site.PromoteAdministrator(actor, actor), ErrNotAdministrator)
		expectError(t, "demote", site.DemoteAdministrator(actor, root), ErrNotAdministrator)
	}
}

func TestAdministratorsMayDemoteThemselves(t *testing.T) {
	site := newTestSite(t)
	site.mustAdd(t, alice)
	site.mustPromote(t, alice)
	if err := site.DemoteAdministrator(alice, alice); err != nil {
		t.Fatal(err)
	}
	_, err := site.AddUsers(alice, []string{bob})
	expectError(t, "change after demotion", err, ErrNotAdministrator)
	if !site.Identify(alice).SiteUser {
		t.Error("demotion also removed the person from the list")
	}
}

// TestRootRoleLimitsOnlyRoot checks that a limited root administrator loses every
// right over the site, even with an administrator's record from an earlier login,
// and that other administrators can neither lose rights by it nor promote them.
func TestRootRoleLimitsOnlyRoot(t *testing.T) {
	site := newTestSite(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(site.RecordLogin(root))
	site.mustAdd(t, alice)
	site.mustPromote(t, alice)
	for _, role := range []RootRole{RootRoleManager, RootRoleUser} {
		limited, err := OpenDirectory(site.store, site.log, root, role, func(string) Membership { return Membership{} })
		must(err)
		if person := limited.Identify(root); person.MayAdministerSite() || !person.SiteUser {
			t.Errorf("%s: root is %+v", role, person)
		}
		_, err = limited.AddUsers(root, []string{bob})
		expectError(t, string(role)+" adds a user", err, ErrNotAdministrator)
		expectError(t, string(role)+" promotes themselves", limited.PromoteAdministrator(root, root), ErrNotAdministrator)
		expectError(t, "promote root", limited.PromoteAdministrator(alice, root), ErrAlreadyAdministrator)
		if !limited.Identify(alice).MayAdministerSite() {
			t.Errorf("%s: another administrator lost their rights", role)
		}
	}
}

func TestActiveVoterOrManagerCannotBeRemoved(t *testing.T) {
	site := newTestSite(t)
	site.mustAdd(t, alice, bob)
	site.active = map[string]Membership{alice: {Manager: true}}
	expectError(t, "active manager", site.RemoveUser(root, alice), ErrActiveManager)
	site.active = map[string]Membership{alice: {Voter: true}}
	expectError(t, "active voter", site.RemoveUser(root, alice), ErrActiveVoter)
	if err := site.RemoveUser(root, bob); err != nil {
		t.Error(err)
	}
	if site.Identify(bob).SiteUser || !site.Identify(alice).SiteUser {
		t.Error("the wrong person was removed")
	}
}

func TestChangesThatDoNotApplyAreRefused(t *testing.T) {
	site := newTestSite(t)
	expectError(t, "promote a stranger", site.PromoteAdministrator(root, alice), ErrNotSiteUser)
	expectError(t, "remove a stranger", site.RemoveUser(root, alice), ErrNotSiteUser)
	site.mustAdd(t, alice)
	expectError(t, "demote a non-administrator", site.DemoteAdministrator(root, alice), ErrNotAnAdministrator)
	expectError(t, "promote the root administrator", site.PromoteAdministrator(root, root), ErrAlreadyAdministrator)
}

func TestEveryChangeIsAudited(t *testing.T) {
	site := newTestSite(t)
	site.mustAdd(t, alice, bob)
	site.mustAdd(t, alice) // No change, so no entry.
	site.mustPromote(t, alice)
	if err := site.DemoteAdministrator(root, alice); err != nil {
		t.Fatal(err)
	}
	site.mustPromote(t, bob)
	if err := site.RemoveUser(root, bob); err != nil {
		t.Fatal(err)
	}

	entries, err := site.log.All()
	if err != nil {
		t.Fatal(err)
	}
	var events []audit.Event
	for _, entry := range entries {
		events = append(events, entry.Event)
	}
	expected := []audit.Event{
		{Actor: root, Action: audit.ActionAddUsers, Targets: []string{alice, bob}},
		{Actor: root, Action: audit.ActionPromoteAdmin, Targets: []string{alice}},
		{Actor: root, Action: audit.ActionDemoteAdmin, Targets: []string{alice}},
		{Actor: root, Action: audit.ActionPromoteAdmin, Targets: []string{bob}},
		{Actor: root, Action: audit.ActionRemoveUsers, Targets: []string{bob}, Detail: "was an administrator"},
	}
	if !reflect.DeepEqual(events, expected) {
		t.Errorf("events = %+v, expected %+v", events, expected)
	}
}

// TestNothingChangesUnlessAudited makes the audit log unwritable by putting a
// directory where its file belongs.
func TestNothingChangesUnlessAudited(t *testing.T) {
	site := newTestSite(t)
	if err := os.MkdirAll(filepath.Join(site.path, "audit/audit.jsonl.enc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := site.AddUsers(root, []string{alice}); err == nil {
		t.Error("a change succeeded without an audit entry")
	}
	if site.Identify(alice).SiteUser {
		t.Error("the change took effect without an audit entry")
	}
}
